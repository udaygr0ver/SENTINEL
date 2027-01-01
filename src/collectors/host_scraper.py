from __future__ import annotations

import ipaddress
import json
import os
import platform
import plistlib
import re
import socket
import subprocess
from typing import Any

from src.parsers.linux_parser import parse_linux_logs
from src.parsers.sigma_scanner import scan_artifacts_with_sigma
from src.schema import ForensicArtifact, utc_now_iso

_SUSPICIOUS_PROC_RE = re.compile(
    r"(?:\s-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{12,}"
    r"|\bnc(?:at)?\s+.*-e\s+"
    r"|/dev/tcp/\S+"
    r"|\bbash\s+-i\b"
    r"|\b(?:curl|wget)\s+.*\|\s*(?:sh|bash)\b"
    r"|\bmimikatz\b"
    r"|\bvssadmin\s+delete\s+shadows\b)",
    re.IGNORECASE,
)


def _is_suspicious_cmdline(cmdline: str) -> bool:
    return bool(_SUSPICIOUS_PROC_RE.search(cmdline or ""))
_HIGH_RISK_PORTS = {"4444", "1337", "31337", "5555", "6667", "9001", "8443"}
_IP_PORT_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:]+\]):(\d+)")
_PERSISTENCE_SUSP_RE = re.compile(
    r"(?:curl\s+|wget\s+|nc(?:at)?\s+-e|/dev/tcp/|/tmp/|/var/tmp/|powershell|-enc\b|encodedcommand|python[23]?\s+-c|bash\s+-i|base64\s+-d)",
    re.IGNORECASE,
)


def _is_non_local_ipv4(ip_str: str) -> bool:
    """Return True for external or RFC 5737 test-net IPv4s, excluding RFC 1918 private, loopback, and link-local ranges."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
        if ip_obj.version != 4:
            return False
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified:
            return False
        octets = ip_obj.packed
        if octets[0] == 10 or (octets[0] == 172 and 16 <= octets[1] <= 31) or (octets[0] == 192 and octets[1] == 168):
            return False
        return True
    except ValueError:
        return False


def parse_persistence_text(
    entries: str,
    hostname: str,
    mitre_id: str = "T1547",
    limit: int = 80,
) -> list[ForensicArtifact]:
    """Normalize collected cron/systemd/LaunchAgents/authorized_keys/Registry Run entries into HOST_PERSISTENCE."""
    now_iso = utc_now_iso()
    artifacts: list[ForensicArtifact] = []
    for raw in entries.splitlines():
        clean = raw.strip()
        if not clean or clean.startswith("#"):
            continue
        body = clean.split(":", 1)[1].strip() if ": " in clean else clean
        ioc = None
        m_ip = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", body)
        m_url = re.search(r"https?://[^\s'\"]+", body)
        if m_ip and _is_non_local_ipv4(m_ip.group(0)):
            ioc = m_ip.group(0)
        elif m_url:
            ioc = m_url.group(0)
        elif _PERSISTENCE_SUSP_RE.search(body):
            ioc = body.split()[0][:120]
        artifacts.append(
            ForensicArtifact(
                timestamp=now_iso,
                source_type="HOST_PERSISTENCE",
                host=hostname,
                user="SYSTEM",
                details=f"Persistence Entry: {clean[:300]} (MITRE: {mitre_id})",
                ioc_detected=ioc,
            )
        )
    flagged = [a for a in artifacts if a.ioc_detected]
    normal = [a for a in artifacts if not a.ioc_detected]
    return (flagged + normal)[:limit]


def collect_persistence(limit: int = 80) -> tuple[list[ForensicArtifact], str | None]:
    """Audit host persistence mechanisms (LaunchAgents/cron/systemd/authorized_keys/Registry Run)."""
    sys_name = platform.system()
    hostname = socket.gethostname()
    lines: list[str] = []
    warnings: list[str] = []
    mitre_id = "T1547"

    if sys_name == "Darwin":
        mitre_id = "T1543.001"
        plist_dirs = [
            "/Library/LaunchDaemons",
            "/Library/LaunchAgents",
            os.path.expanduser("~/Library/LaunchAgents"),
        ]
        for d in plist_dirs:
            if not os.path.isdir(d):
                continue
            try:
                for fn in sorted(os.listdir(d))[:40]:
                    if not fn.endswith(".plist"):
                        continue
                    fp = os.path.join(d, fn)
                    try:
                        with open(fp, "rb") as pf:
                            pl = plistlib.load(pf)
                        prog = pl.get("ProgramArguments") or pl.get("Program") or ""
                        if isinstance(prog, list):
                            prog = " ".join(str(x) for x in prog)
                        lines.append(f"{fp}: Label={pl.get('Label', fn)} Program={str(prog)[:180]} RunAtLoad={pl.get('RunAtLoad', False)}")
                    except Exception:
                        lines.append(f"{fp}: plist present")
            except OSError as exc:
                warnings.append(f"LaunchAgent scan note ({d}): {exc}")
        ak = os.path.expanduser("~/.ssh/authorized_keys")
        if os.path.isfile(ak):
            try:
                with open(ak, "r", encoding="utf-8", errors="ignore") as af:
                    for ln in af:
                        if ln.strip() and not ln.lstrip().startswith("#"):
                            lines.append(f"{ak}: {ln.strip()[:160]}")
            except OSError:
                pass
    elif sys_name == "Windows":
        mitre_id = "T1547.001"
        rc, out, err = _run_cmd(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run,HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run -ErrorAction SilentlyContinue | Out-String; schtasks /query /fo LIST | Select-String 'TaskName:|Task To Run:'",
            ],
            timeout=10,
        )
        if rc == 0 and out.strip():
            lines.extend(out.splitlines())
        elif err.strip():
            warnings.append(f"Windows persistence note: {err.strip()[:140]}")
    else:
        mitre_id = "T1053.003"
        static_paths = ["/etc/crontab", "/etc/ld.so.preload", os.path.expanduser("~/.ssh/authorized_keys")]
        for d in ("/etc/cron.d", "/var/spool/cron/crontabs", "/etc/systemd/system"):
            if os.path.isdir(d):
                try:
                    for fn in sorted(os.listdir(d))[:40]:
                        if d == "/etc/systemd/system" and not fn.endswith(".service"):
                            continue
                        static_paths.append(os.path.join(d, fn))
                except OSError:
                    pass
        for fp in static_paths:
            if not os.path.isfile(fp):
                continue
            try:
                if not os.access(fp, os.R_OK):
                    continue
                with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                    for ln in f:
                        s = ln.strip()
                        if not s or s.startswith("#"):
                            continue
                        if fp.endswith(".service") and not s.startswith(("ExecStart=", "ExecStartPre=")):
                            continue
                        lines.append(f"{fp}: {s[:200]}")
            except OSError:
                pass

    return parse_persistence_text("\n".join(lines), hostname, mitre_id=mitre_id, limit=limit), ("; ".join(warnings) if warnings else None)


def _is_external_ip(ip_str: str) -> bool:
    clean = ip_str.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(clean)
        return not (ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local or ip_obj.is_unspecified)
    except ValueError:
        return False


def _run_cmd(cmd: list[str], timeout: int = 8) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except FileNotFoundError:
        return 127, "", f"Command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out: {' '.join(cmd)}"
    except Exception as exc:
        return 1, "", str(exc)


def parse_posix_ps_output(out: str, hostname: str, limit: int = 100) -> list[ForensicArtifact]:
    """Parse output of POSIX `ps -eo pid,user,command` into prioritized ForensicArtifacts."""
    now_iso = utc_now_iso()
    lines = out.splitlines()[1:]  # skip header
    parsed: list[ForensicArtifact] = []
    for line in lines:
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        pid, user, cmdline = parts
        is_susp = _is_suspicious_cmdline(cmdline)
        parsed.append(
            ForensicArtifact(
                timestamp=now_iso,
                source_type="HOST_PROCESS",
                host=hostname,
                user=user,
                details=f"Process PID {pid}: {cmdline[:300]}",
                ioc_detected=cmdline.split()[0] if is_susp else None,
            )
        )

    flagged = [a for a in parsed if a.ioc_detected]
    normal = [a for a in parsed if not a.ioc_detected]
    return (flagged + normal)[:limit]


def parse_posix_lsof_output(out: str, hostname: str, limit: int = 80) -> list[ForensicArtifact]:
    """Parse output of `lsof -i -n -P` into prioritized HOST_NETSTAT ForensicArtifacts."""
    now_iso = utc_now_iso()
    artifacts: list[ForensicArtifact] = []
    seen = set()
    for line in out.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 9:
            continue
        cmd_name, pid, user, node = cols[0], cols[1], cols[2], cols[7]
        name_field = " ".join(cols[8:])
        if "->" not in name_field and "(LISTEN)" not in name_field:
            continue

        ioc = None
        if "->" in name_field:
            remote_part = name_field.split("->", 1)[1].split()[0]
            m = _IP_PORT_RE.search(remote_part)
            if m:
                rem_ip, rem_port = m.group(1).strip("[]"), m.group(2)
                if rem_port in _HIGH_RISK_PORTS or _is_external_ip(rem_ip):
                    ioc = rem_ip

        dedup_key = (cmd_name, name_field)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        artifacts.append(
            ForensicArtifact(
                timestamp=now_iso,
                source_type="HOST_NETSTAT",
                host=hostname,
                user=user,
                details=f"Live Socket {cmd_name} (PID {pid}) [{node}]: {name_field}",
                ioc_detected=ioc,
            )
        )

    flagged = [a for a in artifacts if a.ioc_detected]
    normal = [a for a in artifacts if not a.ioc_detected]
    return (flagged + normal)[:limit]


def parse_macos_unified_log_json(out: str, hostname: str, limit: int = 60) -> tuple[list[ForensicArtifact], str | None]:
    """Parse macOS `/usr/bin/log show --style json` output into ForensicArtifacts."""
    artifacts: list[ForensicArtifact] = []
    if not out.strip():
        return artifacts, None
    try:
        events = json.loads(out)
        if isinstance(events, list):
            for ev in events[-limit:]:
                raw_ts = str(ev.get("timestamp", ""))
                iso_ts = raw_ts[:19].replace(" ", "T") + "Z" if len(raw_ts) >= 19 else utc_now_iso()
                msg = str(ev.get("eventMessage", "")).strip()
                proc = str(ev.get("processImagePath", "macos")).rsplit("/", 1)[-1]
                low = msg.lower()
                ioc = "auth_failure" if any(k in low for k in ("fail", "denied", "invalid", "incorrect")) else None
                artifacts.append(
                    ForensicArtifact(
                        timestamp=iso_ts,
                        source_type="HOST_MACOS_UNIFIED_LOG",
                        host=hostname,
                        user=str(ev.get("userID", "UNKNOWN")),
                        details=f"macOS [{proc}]: {msg[:260]}",
                        ioc_detected=ioc,
                    )
                )
        return artifacts, None
    except json.JSONDecodeError as exc:
        return [], f"macOS Unified Log JSON parse error: {exc}"


def parse_linux_journal_json(out: str, hostname: str, limit: int = 60) -> list[ForensicArtifact]:
    """Parse Linux `journalctl -o json` lines into ForensicArtifacts."""
    artifacts: list[ForensicArtifact] = []
    for line in out.splitlines()[-limit:]:
        try:
            ev = json.loads(line)
            msg = str(ev.get("MESSAGE", ""))
            if not msg:
                continue
            proc = str(ev.get("SYSLOG_IDENTIFIER", ev.get("_COMM", "systemd")))
            low = msg.lower()
            ioc = "auth_failure" if ("failed password" in low or "authentication failure" in low) else None
            artifacts.append(
                ForensicArtifact(
                    timestamp=utc_now_iso(),
                    source_type="HOST_LINUX_JOURNAL",
                    host=hostname,
                    user="LOCAL",
                    details=f"journald [{proc}]: {msg[:260]}",
                    ioc_detected=ioc,
                )
            )
        except json.JSONDecodeError:
            continue
    return artifacts


def parse_windows_ps_json(out: str, hostname: str, limit: int = 100) -> list[ForensicArtifact]:
    """Parse PowerShell `Get-CimInstance Win32_Process | ConvertTo-Json` into prioritized HOST_PROCESS records."""
    now_iso = utc_now_iso()
    rows = json.loads(out) if out.strip() else []
    if isinstance(rows, dict):
        rows = [rows]
    artifacts: list[ForensicArtifact] = []
    for row in rows:
        cmdline = str(row.get("CommandLine") or row.get("Name") or "")
        is_susp = _is_suspicious_cmdline(cmdline)
        artifacts.append(
            ForensicArtifact(
                timestamp=now_iso,
                source_type="HOST_PROCESS",
                host=hostname,
                user="LOCAL",
                details=f"PID {row.get('ProcessId')}: {cmdline[:300]}",
                ioc_detected=str(row.get("Name") or "suspicious_process") if is_susp else None,
            )
        )
    flagged = [a for a in artifacts if a.ioc_detected]
    normal = [a for a in artifacts if not a.ioc_detected]
    return (flagged + normal)[:limit]


def parse_windows_netstat_output(out: str, hostname: str, limit: int = 80) -> list[ForensicArtifact]:
    """Parse Windows `netstat -ano` output into prioritized HOST_NETSTAT ForensicArtifacts."""
    now_iso = utc_now_iso()
    artifacts: list[ForensicArtifact] = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith(("TCP", "UDP")):
            continue
        cols = line.split()
        if len(cols) < 4:
            continue
        proto, local_addr, remote_addr = cols[0], cols[1], cols[2]
        state = cols[3] if len(cols) >= 4 else "ACTIVE"
        remote_ip = remote_addr.rsplit(":", 1)[0]
        remote_port = remote_addr.rsplit(":", 1)[-1] if ":" in remote_addr else ""
        ioc = remote_ip if (_is_external_ip(remote_ip) or remote_port in _HIGH_RISK_PORTS) and state == "ESTABLISHED" else None
        artifacts.append(
            ForensicArtifact(
                timestamp=now_iso,
                source_type="HOST_NETSTAT",
                host=hostname,
                user="NETWORK",
                details=f"Socket {proto} {local_addr} -> {remote_addr} [{state}]",
                ioc_detected=ioc,
            )
        )
    flagged = [a for a in artifacts if a.ioc_detected]
    normal = [a for a in artifacts if not a.ioc_detected]
    return (flagged + normal)[:limit]


def parse_windows_wevtutil_output(out: str, hostname: str, limit: int = 50) -> list[ForensicArtifact]:
    """Parse Windows `wevtutil qe Security /f:RenderedText` blocks into HOST_WIN_SECURITY records."""
    now_iso = utc_now_iso()
    artifacts: list[ForensicArtifact] = []
    chunks = [c.strip() for c in out.split("Event[") if c.strip()]
    for chunk in chunks[:limit]:
        low = chunk.lower()
        ioc = "auth_failure" if ("audit failure" in low or "4625" in low) else None
        artifacts.append(
            ForensicArtifact(
                timestamp=now_iso,
                source_type="HOST_WIN_SECURITY",
                host=hostname,
                user="LOCAL",
                details=chunk[:300].replace("\n", " | "),
                ioc_detected=ioc,
            )
        )
    return artifacts


def collect_processes(limit: int = 100) -> tuple[list[ForensicArtifact], str | None]:
    """Safely collect running process command lines from the local host."""
    sys_name = platform.system()
    hostname = socket.gethostname()

    if sys_name == "Windows":
        rc, out, err = _run_cmd(
            ["powershell", "-NoProfile", "-Command", "Get-CimInstance Win32_Process | Select-Object ProcessId,Name,CommandLine | ConvertTo-Json"]
        )
        if rc != 0:
            return [], f"Process scrape skipped: {err.strip()}"
        try:
            return parse_windows_ps_json(out, hostname, limit=limit), None
        except Exception as exc:
            return [], f"Windows process parse warning: {exc}"

    # macOS / Linux POSIX `ps`
    rc, out, err = _run_cmd(["ps", "-eo", "pid,user,command"])
    if rc != 0:
        return [], f"Process scrape failed: {err.strip()}"
    return parse_posix_ps_output(out, hostname, limit=limit), None


def collect_network_sockets(limit: int = 80) -> tuple[list[ForensicArtifact], str | None]:
    """Collect active network sockets (ESTABLISHED / LISTEN) from the local host."""
    sys_name = platform.system()
    hostname = socket.gethostname()

    if sys_name == "Windows":
        rc, out, err = _run_cmd(["netstat", "-ano"])
        if rc != 0:
            return [], f"Socket scrape failed: {err.strip()}"
        return parse_windows_netstat_output(out, hostname, limit=limit), None

    # macOS / Linux `lsof -i -n -P`
    rc, out, err = _run_cmd(["lsof", "-i", "-n", "-P"])
    if rc != 0:
        return [], f"Socket scrape note: {err.strip()}"
    return parse_posix_lsof_output(out, hostname, limit=limit), None


def collect_os_auth_logs(minutes: int = 15, limit: int = 60) -> tuple[list[ForensicArtifact], str | None]:
    """Collect recent authentication and security events using native OS telemetry utilities."""
    sys_name = platform.system()
    hostname = socket.gethostname()
    artifacts: list[ForensicArtifact] = []
    warnings: list[str] = []

    if sys_name == "Darwin":
        predicate = (
            'process == "sshd" OR process == "sudo" OR process == "su" OR process == "login" '
            'OR process == "SecurityAgent" OR category == "auth" '
            'OR eventMessage CONTAINS[c] "authentication failure" '
            'OR eventMessage CONTAINS[c] "failed password"'
        )
        rc, out, err = _run_cmd(
            ["/usr/bin/log", "show", "--last", f"{minutes}m", "--style", "json", "--predicate", predicate],
            timeout=10,
        )
        if rc == 0 and out.strip():
            parsed_mac, mac_warn = parse_macos_unified_log_json(out, hostname, limit=limit)
            artifacts.extend(parsed_mac)
            if mac_warn:
                warnings.append(mac_warn)
        elif rc != 0:
            warnings.append(f"macOS Unified Log note: {err.strip() or f'exit code {rc}'}")

    elif sys_name == "Linux":
        candidate_paths = ["/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/audit/audit.log"]
        for path in candidate_paths:
            if not os.path.exists(path):
                continue
            try:
                if os.access(path, os.R_OK):
                    artifacts.extend(parse_linux_logs(path)[-limit:])
                else:
                    warnings.append(f"Insufficient permissions to read {path} (skipped)")
            except PermissionError:
                warnings.append(f"Permission denied reading {path} (skipped)")

        if not artifacts:
            rc, out, _ = _run_cmd(["journalctl", "-n", str(limit), "-o", "json", "--no-pager"], timeout=8)
            if rc == 0 and out.strip():
                artifacts.extend(parse_linux_journal_json(out, hostname, limit=limit))

    elif sys_name == "Windows":
        rc, out, err = _run_cmd(["wevtutil", "qe", "Security", f"/c:{min(limit, 50)}", "/f:RenderedText", "/rd:true"])
        if rc == 0 and out.strip():
            artifacts.extend(parse_windows_wevtutil_output(out, hostname, limit=limit))
        else:
            warnings.append(f"Windows Event Log note: {err.strip()}")

    return artifacts[-limit:], ("; ".join(warnings) if warnings else None)


def collect_live_host_telemetry(
    include_processes: bool = True,
    include_sockets: bool = True,
    include_logs: bool = True,
    include_persistence: bool = False,
    log_minutes: int = 15,
) -> dict[str, Any]:
    """Run live local host scraping and automatically evaluate Sigma rules on collected telemetry."""
    all_artifacts: list[ForensicArtifact] = []
    sources: dict[str, int] = {}
    warnings: list[str] = []

    if include_processes:
        procs, warn = collect_processes()
        all_artifacts.extend(procs)
        sources["processes"] = len(procs)
        if warn:
            warnings.append(warn)

    if include_sockets:
        socks, warn = collect_network_sockets()
        all_artifacts.extend(socks)
        sources["network_sockets"] = len(socks)
        if warn:
            warnings.append(warn)

    if include_logs:
        logs, warn = collect_os_auth_logs(minutes=log_minutes)
        all_artifacts.extend(logs)
        sources["auth_security_logs"] = len(logs)
        if warn:
            warnings.append(warn)

    if include_persistence:
        pers, warn = collect_persistence()
        all_artifacts.extend(pers)
        sources["persistence"] = len(pers)
        if warn:
            warnings.append(warn)

    sigma_hits = scan_artifacts_with_sigma(all_artifacts)
    all_artifacts.extend(sigma_hits)
    sources["sigma_matches"] = len(sigma_hits)

    return {
        "os_platform": platform.system(),
        "hostname": socket.gethostname(),
        "collected_at": utc_now_iso(),
        "artifacts": all_artifacts,
        "sources": sources,
        "warnings": warnings,
    }
