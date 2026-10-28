from __future__ import annotations

import re
from collections import Counter
from datetime import datetime, timezone

from src.schema import ForensicArtifact, unix_to_iso, utc_now_iso

_AUDIT_TS_RE = re.compile(r"msg=audit\((\d+(?:\.\d+)?):\d+\)")
_SYSLOG_LINE_RE = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\[:]+)(?:\[\d+\])?:\s+(.*)$"
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SUSPICIOUS_CMDS = ("curl ", "wget ", "nc ", "ncat ", "/dev/tcp/", "python -c", "bash -i", "base64 -d", "chmod +x")


def _decode_audit_hex(value: str) -> str:
    """Decode auditd hex-encoded proctitle strings when present."""
    clean = value.strip('"')
    if re.fullmatch(r"[0-9a-fA-F]{8,}", clean) and len(clean) % 2 == 0:
        try:
            decoded = bytes.fromhex(clean).replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
            if decoded:
                return decoded
        except ValueError:
            pass
    return clean


def _parse_syslog_timestamp(raw_ts: str) -> str:
    """Convert standard BSD syslog timestamp ('Oct 12 14:22:01') to ISO UTC."""
    try:
        year = datetime.now(timezone.utc).year
        dt = datetime.strptime(f"{year} {raw_ts}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return utc_now_iso()


def _parse_auditd_line(line: str) -> ForensicArtifact | None:
    """Parse a single Linux auditd log record into a ForensicArtifact."""
    if not any(tag in line for tag in ("type=EXECVE", "type=SYSCALL", "type=PROCTITLE", "type=USER_AUTH")):
        return None

    ts_match = _AUDIT_TS_RE.search(line)
    ts = unix_to_iso(float(ts_match.group(1))) if ts_match else utc_now_iso()

    fields = dict(re.findall(r'(\w+)=("[^"]*"|\S+)', line))
    record_type = fields.get("type", "AUDIT")
    uid = fields.get("auid") or fields.get("uid") or "UNKNOWN"
    exe = fields.get("exe", "").strip('"')
    comm = fields.get("comm", "").strip('"')

    if record_type == "EXECVE":
        args = [
            _decode_audit_hex(v)
            for k, v in sorted(fields.items())
            if re.fullmatch(r"a\d+", k)
        ]
        cmd_str = " ".join(args) if args else line.strip()
        suspicious = any(s in cmd_str.lower() for s in _SUSPICIOUS_CMDS)
        ip_match = _IP_RE.search(cmd_str)
        ioc = ip_match.group(0) if ip_match else (cmd_str.split()[0] if suspicious else None)
        return ForensicArtifact(
            timestamp=ts,
            source_type="LINUX_AUDITD_EXECVE",
            host=fields.get("node", "LINUX_HOST"),
            user=f"uid:{uid}",
            details=f"Linux EXECVE: {cmd_str}",
            ioc_detected=ioc,
        )

    if record_type == "PROCTITLE":
        title = _decode_audit_hex(fields.get("proctitle", ""))
        suspicious = any(s in title.lower() for s in _SUSPICIOUS_CMDS)
        ip_match = _IP_RE.search(title)
        return ForensicArtifact(
            timestamp=ts,
            source_type="LINUX_AUDITD_PROCTITLE",
            host=fields.get("node", "LINUX_HOST"),
            user=f"uid:{uid}",
            details=f"Linux Proctitle: {title}",
            ioc_detected=ip_match.group(0) if ip_match else ("suspicious_cmd" if suspicious else None),
        )

    if record_type in ("SYSCALL", "USER_AUTH"):
        acct = fields.get("acct", "").strip('"') or f"uid:{uid}"
        addr = fields.get("addr", "").strip('"')
        ioc = addr if addr and addr != "?" and _IP_RE.fullmatch(addr) else None
        return ForensicArtifact(
            timestamp=ts,
            source_type=f"LINUX_AUDITD_{record_type}",
            host=fields.get("node", "LINUX_HOST"),
            user=acct,
            details=f"Linux {record_type} exe={exe or comm} res={fields.get('res', fields.get('success', 'unknown'))}",
            ioc_detected=ioc,
        )

    return None


def parse_linux_logs(file_path: str) -> list[ForensicArtifact]:
    """Parses Linux auditd (audit.log) and syslog/auth.log files into ForensicArtifacts."""
    artifacts: list[ForensicArtifact] = []
    failed_ssh_ips: Counter[str] = Counter()

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line:
                    continue

                if "type=" in line and "msg=audit(" in line:
                    art = _parse_auditd_line(line)
                    if art:
                        artifacts.append(art)
                    continue

                m = _SYSLOG_LINE_RE.match(line)
                if not m:
                    continue

                raw_ts, host, proc, msg = m.groups()
                ts = _parse_syslog_timestamp(raw_ts)
                proc = proc.strip()

                # 1. SSH Authentication Events
                if "sshd" in proc and ("Failed password" in msg or "Invalid user" in msg):
                    ip_match = _IP_RE.search(msg)
                    src_ip = ip_match.group(0) if ip_match else None
                    user_m = re.search(r"for (?:invalid user )?(\S+)", msg)
                    user = user_m.group(1) if user_m else "UNKNOWN"
                    if src_ip:
                        failed_ssh_ips[src_ip] += 1
                    artifacts.append(
                        ForensicArtifact(
                            timestamp=ts,
                            source_type="LINUX_SYSLOG_AUTH_FAIL",
                            host=host,
                            user=user,
                            details=f"SSH Failed Auth: {msg}",
                            ioc_detected=src_ip,
                        )
                    )
                elif "sshd" in proc and "Accepted " in msg:
                    ip_match = _IP_RE.search(msg)
                    user_m = re.search(r"for (\S+) from", msg)
                    artifacts.append(
                        ForensicArtifact(
                            timestamp=ts,
                            source_type="LINUX_SYSLOG_AUTH_SUCCESS",
                            host=host,
                            user=user_m.group(1) if user_m else "UNKNOWN",
                            details=f"SSH Logon: {msg}",
                            ioc_detected=ip_match.group(0) if ip_match else None,
                        )
                    )
                # 2. Sudo Escalation
                elif "sudo" in proc and "COMMAND=" in msg:
                    user_m = re.match(r"^\s*(\S+)\s*:", msg)
                    cmd_m = re.search(r"COMMAND=(.+)$", msg)
                    cmd = cmd_m.group(1) if cmd_m else msg
                    suspicious = any(s in cmd.lower() for s in _SUSPICIOUS_CMDS) or "/bin/sh" in cmd or "/bin/bash" in cmd
                    ip_match = _IP_RE.search(cmd)
                    artifacts.append(
                        ForensicArtifact(
                            timestamp=ts,
                            source_type="LINUX_SYSLOG_SUDO",
                            host=host,
                            user=user_m.group(1) if user_m else "UNKNOWN",
                            details=f"Sudo Command: {cmd}",
                            ioc_detected=ip_match.group(0) if ip_match else (cmd.split()[0] if suspicious else None),
                        )
                    )
                # 3. User / Persistence creation
                elif any(p in proc for p in ("useradd", "usermod", "CRON")) or any(s in msg.lower() for s in _SUSPICIOUS_CMDS):
                    ip_match = _IP_RE.search(msg)
                    artifacts.append(
                        ForensicArtifact(
                            timestamp=ts,
                            source_type="LINUX_SYSLOG_SYSTEM",
                            host=host,
                            user="root",
                            details=f"{proc}: {msg}",
                            ioc_detected=ip_match.group(0) if ip_match else None,
                        )
                    )

        # Flag brute-force bursts (>= 5 failed SSH attempts)
        for src_ip, count in failed_ssh_ips.items():
            if count >= 5:
                artifacts.append(
                    ForensicArtifact(
                        timestamp=utc_now_iso(),
                        source_type="LINUX_SSH_BRUTEFORCE",
                        host="LINUX_HOST",
                        user="UNKNOWN",
                        details=f"SSH Brute-Force Burst Detected: {count} failed attempts from {src_ip}",
                        ioc_detected=src_ip,
                    )
                )
    except Exception as e:
        print(f"Error parsing Linux logs {file_path}: {e}")

    return artifacts
