from __future__ import annotations

import ipaddress
import re
import socket
import threading
from collections import deque
from typing import Any

from src.parsers.sigma_scanner import scan_artifacts_with_sigma
from src.schema import ForensicArtifact, utc_now_iso

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PRI_RE = re.compile(r"^<\d+>(?:\d+\s+)?")

# In-memory ring buffer storing recent webhook/syslog artifacts for instant dashboard & API visibility
_LIVE_BUFFER: deque[dict[str, Any]] = deque(maxlen=500)
_BUFFER_LOCK = threading.Lock()


def normalize_webhook_event(event: dict[str, Any]) -> ForensicArtifact:
    """Convert an external SIEM/EDR/Cloud webhook JSON payload into a canonical ForensicArtifact."""
    ts = str(event.get("timestamp") or event.get("@timestamp") or utc_now_iso())
    source = str(event.get("source_type") or event.get("source") or "WEBHOOK_EVENT").upper()
    if not source.startswith(("WEBHOOK_", "SYSLOG_", "EVTX_", "LINUX_", "CLOUD_", "HOST_")):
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
    import json
    return json.dumps(data, ensure_ascii=False)[:400]


def ingest_webhook_events(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Normalize webhook events, evaluate Sigma rules, and push into live telemetry ring buffer."""
    artifacts = [normalize_webhook_event(ev) for ev in events]
    sigma_hits = scan_artifacts_with_sigma(artifacts)
    combined = artifacts + sigma_hits

    with _BUFFER_LOCK:
        for art in combined:
            _LIVE_BUFFER.appendleft(art.model_dump())

    return {
        "ingested_events": len(artifacts),
        "sigma_alerts": len(sigma_hits),
        "artifacts": [a.model_dump() for a in combined],
    }


def parse_syslog_datagram(raw_msg: str, peer_ip: str = "127.0.0.1") -> ForensicArtifact:
    """Parse an RFC 3164/5424 syslog UDP datagram into a ForensicArtifact."""
    clean = _PRI_RE.sub("", raw_msg.strip())
    low = clean.lower()
    ip_match = _IP_RE.search(clean)
    suspicious = any(k in low for k in ("failed password", "invalid user", "authentication failure", "sudo:", "bash -i", "powershell -enc"))
    ioc = ip_match.group(0) if ip_match and suspicious else ("auth_anomaly" if suspicious else None)

    return ForensicArtifact(
        timestamp=utc_now_iso(),
        source_type="SYSLOG_LIVE",
        host=peer_ip,
        user="SYSLOG",
        details=clean[:500],
        ioc_detected=ioc,
    )


def get_live_buffer(limit: int = 100) -> list[dict[str, Any]]:
    """Return the most recent webhook and syslog artifacts."""
    with _BUFFER_LOCK:
        return list(_LIVE_BUFFER)[:limit]


def clear_live_buffer() -> None:
    with _BUFFER_LOCK:
        _LIVE_BUFFER.clear()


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
        if self._sock is None:
            return self.port
        return self._sock.getsockname()[1]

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
            msg = data.decode("utf-8", errors="ignore")
            art = parse_syslog_datagram(msg, peer_ip=addr[0])
            hits = scan_artifacts_with_sigma([art])
            with _BUFFER_LOCK:
                for item in [art, *hits]:
                    _LIVE_BUFFER.appendleft(item.model_dump())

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
