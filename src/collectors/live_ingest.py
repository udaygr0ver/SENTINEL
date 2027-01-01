from __future__ import annotations

import ipaddress
import json
import re
import socket
import threading
import time
from typing import Any, Callable

from src.db.case_manager import get_db_connection
from src.parsers.sigma_scanner import scan_artifacts_with_sigma
from src.parsers.yara_scanner import scan_data_with_yara
from src.schema import ForensicArtifact, get_default_llm_model, utc_now_iso

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PRI_RE = re.compile(r"^<\d+>(?:\d+\s+)?")
_KV_RE = re.compile(r"([A-Za-z0-9_.-]+)=([^\s]+(?:\s+(?![A-Za-z0-9_.-]+=)[^\s]+)*)")
_MAX_LIVE_EVENTS = 500
_BUFFER_LOCK = threading.Lock()
_ESCALATION_CALLBACK: Callable[[str, list[ForensicArtifact], bool], str] | None = None


def set_burst_escalation_callback(cb: Callable[[str, list[ForensicArtifact], bool], str] | None) -> None:
    """Register callback invoked when live telemetry breaches burst auto-escalation thresholds."""
    global _ESCALATION_CALLBACK
    _ESCALATION_CALLBACK = cb


def init_live_tables() -> None:
    """Create persistent SQLite tables for rolling live telemetry and burst auto-escalation config."""
    conn = get_db_connection()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS live_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_type TEXT NOT NULL,
            host TEXT,
            user TEXT,
            details TEXT NOT NULL,
            ioc_detected TEXT,
            artifact_json TEXT NOT NULL,
            created_epoch REAL NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS burst_config (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            enabled INTEGER NOT NULL DEFAULT 0,
            threshold INTEGER NOT NULL DEFAULT 3,
            window_minutes INTEGER NOT NULL DEFAULT 10,
            cooldown_minutes INTEGER NOT NULL DEFAULT 5,
            fast_mode INTEGER NOT NULL DEFAULT 1,
            llm_model TEXT NOT NULL DEFAULT 'qwen3.5:9b',
            last_escalated_epoch REAL NOT NULL DEFAULT 0
        )
        """
    )
    default_model = get_default_llm_model()
    conn.execute(
        "INSERT OR IGNORE INTO burst_config (id, enabled, threshold, window_minutes, cooldown_minutes, fast_mode, llm_model, last_escalated_epoch) "
        "VALUES (1, 0, 3, 10, 5, 1, ?, 0)",
        (default_model,),
    )
    if default_model != "llama3.1":
        conn.execute(
            "UPDATE burst_config SET llm_model = ? WHERE id = 1 AND enabled = 0 AND llm_model = 'llama3.1'",
            (default_model,),
        )
    conn.commit()
    conn.close()


def get_burst_config() -> dict[str, Any]:
    """Return current persistent burst auto-escalation configuration."""
    init_live_tables()
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM burst_config WHERE id = 1").fetchone()
    conn.close()
    d = dict(row)
    d["enabled"] = bool(d.get("enabled"))
    d["fast_mode"] = bool(d.get("fast_mode"))
    return d


def update_burst_config(
    enabled: bool,
    threshold: int = 3,
    window_minutes: int = 10,
    cooldown_minutes: int = 5,
    fast_mode: bool = True,
    llm_model: str | None = None,
) -> dict[str, Any]:
    """Update burst auto-escalation rule settings."""
    init_live_tables()
    conn = get_db_connection()
    conn.execute(
        """
        UPDATE burst_config
        SET enabled = ?, threshold = ?, window_minutes = ?, cooldown_minutes = ?, fast_mode = ?, llm_model = ?
        WHERE id = 1
        """,
        (
            1 if enabled else 0,
            max(1, min(int(threshold), 500)),
            max(1, min(int(window_minutes), 1440)),
            max(1, min(int(cooldown_minutes), 1440)),
            1 if fast_mode else 0,
            (llm_model or "").strip() or get_default_llm_model(),
        ),
    )
    conn.commit()
    conn.close()
    return get_burst_config()


def _persist_live_artifacts(items: list[ForensicArtifact]) -> str | None:
    """Persist live telemetry items to SQLite, prune past 500 rows, and evaluate burst escalation."""
    if not items:
        return None
    now_ep = time.time()
    escalate_case_id: str | None = None

    with _BUFFER_LOCK:
        init_live_tables()
        conn = get_db_connection()
        for art in items:
            conn.execute(
                """
                INSERT INTO live_events (timestamp, source_type, host, user, details, ioc_detected, artifact_json, created_epoch)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    art.timestamp,
                    art.source_type,
                    art.host,
                    art.user,
                    art.details,
                    art.ioc_detected,
                    art.model_dump_json(),
                    now_ep,
                ),
            )
        conn.execute(
            "DELETE FROM live_events WHERE id NOT IN (SELECT id FROM live_events ORDER BY id DESC LIMIT ?)",
            (_MAX_LIVE_EVENTS,),
        )
        cfg = dict(conn.execute("SELECT * FROM burst_config WHERE id = 1").fetchone())

        escalate_arts: list[ForensicArtifact] = []
        if cfg["enabled"]:
            cooldown_ok = (now_ep - float(cfg.get("last_escalated_epoch") or 0)) >= (int(cfg["cooldown_minutes"]) * 60)
            if cooldown_ok:
                cutoff = now_ep - (int(cfg["window_minutes"]) * 60)
                alert_rows = conn.execute(
                    """
                    SELECT artifact_json FROM live_events
                    WHERE created_epoch >= ?
                      AND (source_type LIKE 'SIGMA_%' OR source_type LIKE 'YARA_%' OR ioc_detected IS NOT NULL)
                    ORDER BY id DESC LIMIT 100
                    """,
                    (cutoff,),
                ).fetchall()
                if len(alert_rows) >= int(cfg["threshold"]):
                    escalate_arts = [ForensicArtifact(**json.loads(r["artifact_json"])) for r in alert_rows]
                    conn.execute("UPDATE burst_config SET last_escalated_epoch = ? WHERE id = 1", (now_ep,))
        conn.commit()
        conn.close()

    if escalate_arts and _ESCALATION_CALLBACK is not None:
        escalate_case_id = _ESCALATION_CALLBACK(
            str(cfg.get("llm_model") or get_default_llm_model()),
            escalate_arts,
            bool(cfg.get("fast_mode", 1)),
        )
    return escalate_case_id


def normalize_webhook_event(event: dict[str, Any]) -> ForensicArtifact:
    """Convert an external SIEM/EDR/Cloud webhook JSON payload into a canonical ForensicArtifact."""
    ts = str(event.get("timestamp") or event.get("@timestamp") or utc_now_iso())
    source = str(event.get("source_type") or event.get("source") or "WEBHOOK_EVENT").upper()
    if not source.startswith(("WEBHOOK_", "SYSLOG_", "EVTX_", "LINUX_", "CLOUD_", "HOST_", "K8S_", "ZEEK_", "IDP_")):
        source = f"WEBHOOK_{source}"

    host = str(event.get("host") or event.get("hostname") or event.get("agent") or "REMOTE_HOST")
    user = str(event.get("user") or event.get("actor") or event.get("username") or "UNKNOWN")
    details = str(event.get("details") or event.get("message") or event.get("raw") or json_fallback(event))
    ioc = event.get("ioc") or event.get("ioc_detected") or event.get("src_ip") or event.get("dst_ip")

    if not ioc:
        for ip_cand in _IP_RE.findall(details):
            try:
                if not ipaddress.ip_address(ip_cand).is_loopback:
                    ioc = ip_cand
                    break
            except ValueError:
                continue

    return ForensicArtifact(
        timestamp=ts,
        source_type=source,
        host=host,
        user=user,
        details=details[:600],
        ioc_detected=str(ioc) if ioc else None,
    )


def json_fallback(data: dict[str, Any]) -> str:
    return json.dumps(data, ensure_ascii=False)[:400]


def ingest_webhook_events(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Normalize webhook events, evaluate Sigma + in-memory YARA rules, persist to SQLite, and check bursts."""
    artifacts = [normalize_webhook_event(ev) for ev in events]
    sigma_hits = scan_artifacts_with_sigma(artifacts)
    yara_hits: list[ForensicArtifact] = []
    for art in artifacts:
        yara_hits.extend(
            scan_data_with_yara(art.details, host=art.host or "WEBHOOK", user=art.user or "SYSTEM", source_hint=art.source_type)
        )
    combined = artifacts + sigma_hits + yara_hits
    burst_case_id = _persist_live_artifacts(combined)

    return {
        "ingested_events": len(artifacts),
        "sigma_alerts": len(sigma_hits),
        "yara_alerts": len(yara_hits),
        "burst_case_id": burst_case_id,
        "artifacts": [a.model_dump() for a in combined],
    }


def _extract_non_loopback_ip(text: str) -> str | None:
    for ip_cand in _IP_RE.findall(text):
        try:
            ip_obj = ipaddress.ip_address(ip_cand)
            if not ip_obj.is_loopback:
                return ip_cand
        except ValueError:
            continue
    return None


def _parse_cef_or_leef(clean: str, peer_ip: str) -> ForensicArtifact | None:
    """Parse ArcSight CEF or QRadar LEEF structured syslog messages."""
    if clean.startswith("CEF:"):
        parts = clean.split("|", 7)
        if len(parts) < 7:
            return None
        vendor, product, sig_id, name, sev = parts[1], parts[2], parts[4], parts[5], parts[6]
        ext_str = parts[7] if len(parts) > 7 else ""
        kv = {k: v.strip() for k, v in _KV_RE.findall(ext_str)}
        host = kv.get("shost") or kv.get("dhost") or kv.get("dvchost") or peer_ip
        user = kv.get("suser") or kv.get("duser") or "SYSLOG"
        src = kv.get("src") or kv.get("c6a2")
        dst = kv.get("dst")
        sev_high = sev.lower() in ("high", "very-high", "critical") or (sev.isdigit() and int(sev) >= 7)
        ioc = src or dst or (sig_id if sev_high else None)
        details = f"[CEF {vendor}/{product}] {name} (Sig={sig_id}, Sev={sev}) {ext_str}".strip()
        return ForensicArtifact(
            timestamp=utc_now_iso(),
            source_type="SYSLOG_CEF",
            host=host,
            user=user,
            details=details[:500],
            ioc_detected=ioc,
        )

    if clean.startswith("LEEF:"):
        parts = clean.split("|", 5)
        if len(parts) < 5:
            return None
        vendor, product, event_id = parts[1], parts[2], parts[4]
        ext_str = parts[5] if len(parts) > 5 else ""
        norm_ext = ext_str.replace("\t", " ")
        kv = {k: v.strip() for k, v in _KV_RE.findall(norm_ext)}
        host = kv.get("identHostName") or kv.get("devName") or peer_ip
        user = kv.get("usrName") or "SYSLOG"
        ioc = kv.get("src") or kv.get("dst")
        details = f"[LEEF {vendor}/{product}] Event={event_id} {norm_ext}".strip()
        return ForensicArtifact(
            timestamp=utc_now_iso(),
            source_type="SYSLOG_LEEF",
            host=host,
            user=user,
            details=details[:500],
            ioc_detected=ioc,
        )
    return None


def parse_syslog_datagram(raw_msg: str, peer_ip: str = "127.0.0.1") -> ForensicArtifact:
    """Parse RFC 3164/5424, CEF, or LEEF syslog messages into a normalized ForensicArtifact."""
    clean = _PRI_RE.sub("", raw_msg.strip())
    for marker in ("CEF:", "LEEF:"):
        pos = clean.find(marker)
        if pos >= 0:
            structured = _parse_cef_or_leef(clean[pos:], peer_ip=peer_ip)
            if structured is not None:
                return structured

    low = clean.lower()
    ip_match = _extract_non_loopback_ip(clean) or (_IP_RE.search(clean).group(0) if _IP_RE.search(clean) else None)
    suspicious = any(
        k in low for k in ("failed password", "invalid user", "authentication failure", "sudo:", "bash -i", "powershell -enc")
    )
    ioc = ip_match if (ip_match and suspicious) else ("auth_anomaly" if suspicious else None)

    return ForensicArtifact(
        timestamp=utc_now_iso(),
        source_type="SYSLOG_LIVE",
        host=peer_ip,
        user="SYSLOG",
        details=clean[:500],
        ioc_detected=ioc,
    )


def _record_raw_syslog_message(raw_msg: str, peer_ip: str) -> None:
    if not raw_msg.strip():
        return
    art = parse_syslog_datagram(raw_msg, peer_ip=peer_ip)
    hits = scan_artifacts_with_sigma([art])
    yhits = scan_data_with_yara(art.details, host=art.host or peer_ip, user=art.user or "SYSLOG", source_hint=art.source_type)
    _persist_live_artifacts([art, *hits, *yhits])


def get_live_buffer(limit: int = 100) -> list[dict[str, Any]]:
    """Return the most recent webhook and syslog artifacts persisted in SQLite."""
    with _BUFFER_LOCK:
        init_live_tables()
        conn = get_db_connection()
        rows = conn.execute(
            "SELECT artifact_json FROM live_events ORDER BY id DESC LIMIT ?",
            (max(1, min(int(limit), _MAX_LIVE_EVENTS)),),
        ).fetchall()
        conn.close()
    return [json.loads(r["artifact_json"]) for r in rows]


def clear_live_buffer() -> None:
    with _BUFFER_LOCK:
        init_live_tables()
        conn = get_db_connection()
        conn.execute("DELETE FROM live_events")
        conn.commit()
        conn.close()


class SyslogUDPReceiver:
    """Lightweight non-blocking UDP Syslog listener feeding live telemetry into SENTINEL."""

    def __init__(self, host: str = "127.0.0.1", port: int = 5140):
        self.host = host
        self.port = port
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()

    @property
    def bound_port(self) -> int:
        return self._sock.getsockname()[1] if self._sock is not None else self.port

    def is_alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def start(self) -> int:
        self._stop_event.clear()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((self.host, self.port))
        self._sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        return self.bound_port

    def _serve_loop(self) -> None:
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                data, addr = self._sock.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError:
                break
            _record_raw_syslog_message(data.decode("utf-8", errors="ignore"), peer_ip=addr[0])

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None


class SyslogTCPReceiver:
    """Non-blocking TCP Syslog receiver supporting newline-delimited RFC 5424, CEF, and LEEF streams."""

    def __init__(self, host: str = "127.0.0.1", port: int = 5141):
        self.host = host
        self.port = port
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()

    @property
    def bound_port(self) -> int:
        return self._sock.getsockname()[1] if self._sock is not None else self.port

    def is_alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def start(self) -> int:
        self._stop_event.clear()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return self.bound_port

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stop_event.is_set():
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._client_loop, args=(conn, addr[0]), daemon=True).start()

    def _client_loop(self, conn: socket.socket, peer_ip: str) -> None:
        buf = b""
        try:
            conn.settimeout(1.0)
            while not self._stop_event.is_set():
                try:
                    chunk = conn.recv(8192)
                except socket.timeout:
                    continue
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    _record_raw_syslog_message(line.decode("utf-8", errors="ignore"), peer_ip=peer_ip)
            if buf.strip():
                _record_raw_syslog_message(buf.decode("utf-8", errors="ignore"), peer_ip=peer_ip)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None
