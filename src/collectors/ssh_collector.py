from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import os
import re
import shlex
from typing import Any

import paramiko

from src.collectors.host_scraper import (
    _HIGH_RISK_PORTS,
    _IP_PORT_RE,
    _is_external_ip,
    parse_linux_journal_json,
    parse_macos_unified_log_json,
    parse_persistence_text,
    parse_posix_lsof_output,
    parse_posix_ps_output,
)
from src.parsers.linux_parser import parse_linux_log_text
from src.parsers.sigma_scanner import scan_artifacts_with_sigma
from src.schema import ForensicArtifact, utc_now_iso

_HOST_RE = re.compile(r"^[A-Za-z0-9._:\-]+$")
_USER_RE = re.compile(r"^[A-Za-z0-9._\-]+$")


def _load_inline_pkey(private_key_pem: str, passphrase: str | None = None) -> paramiko.PKey:
    buf = io.StringIO(private_key_pem.strip())
    pw = passphrase or None
    for key_cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            buf.seek(0)
            return key_cls.from_private_key(buf, password=pw)
        except Exception:
            continue
    raise ValueError("Unsupported or invalid private key format (expected PEM Ed25519/ECDSA/RSA).")


def parse_ss_output(out: str, hostname: str, limit: int = 80) -> list[ForensicArtifact]:
    """Parse Linux `ss -tupna` or `netstat -tunap` socket table into HOST_NETSTAT ForensicArtifacts."""
    now_iso = utc_now_iso()
    artifacts: list[ForensicArtifact] = []
    for line in out.splitlines():
        clean = line.strip()
        if not clean or clean.startswith(("Netid", "Proto", "Active")):
            continue
        cols = clean.split()
        if len(cols) < 5:
            continue
        proto = cols[0]
        state = cols[1] if cols[0].lower().startswith(("tcp", "udp", "raw")) and cols[1].isalpha() else "ACTIVE"
        # Heuristic extract local -> peer IP:port pairs from row
        matches = _IP_PORT_RE.findall(clean)
        ioc = None
        if len(matches) >= 2:
            rem_ip, rem_port = matches[1][0].strip("[]"), matches[1][1]
            if rem_ip not in ("0.0.0.0", "*", "::") and (rem_port in _HIGH_RISK_PORTS or _is_external_ip(rem_ip)):
                ioc = rem_ip
        artifacts.append(
            ForensicArtifact(
                timestamp=now_iso,
                source_type="HOST_NETSTAT",
                host=hostname,
                user="NETWORK",
                details=f"Remote Socket [{proto} {state}]: {clean[:240]}",
                ioc_detected=ioc,
            )
        )
    flagged = [a for a in artifacts if a.ioc_detected]
    normal = [a for a in artifacts if not a.ioc_detected]
    return (flagged + normal)[:limit]


def _exec_ssh(client: paramiko.SSHClient, cmd: str, timeout: int = 12) -> tuple[int, str, str]:
    _, stdout, stderr = client.exec_command(cmd, timeout=timeout)
    rc = stdout.channel.recv_exit_status()
    out = stdout.read().decode("utf-8", errors="replace")
    err = stderr.read().decode("utf-8", errors="replace")
    return rc, out, err


def _open_verified_ssh_client(
    host: str,
    username: str,
    port: int = 22,
    password: str | None = None,
    key_path: str | None = None,
    private_key_pem: str | None = None,
    key_passphrase: str | None = None,
    expected_host_fingerprint: str | None = None,
    strict_host_key: bool = False,
    timeout: int = 12,
) -> tuple[paramiko.SSHClient, str]:
    """Validate targets, enforce known_hosts & SHA-256 fingerprint pinning, and open an SSH session."""
    clean_host = (host or "").strip()
    clean_user = (username or "").strip()
    if not clean_host or not _HOST_RE.fullmatch(clean_host):
        raise ValueError("Invalid SSH target host or IP address.")
    if not clean_user or not _USER_RE.fullmatch(clean_user):
        raise ValueError("Invalid SSH username.")
    if not (1 <= int(port) <= 65535):
        raise ValueError("SSH port must be between 1 and 65535.")

    client = paramiko.SSHClient()
    if strict_host_key:
        client.load_system_host_keys()
        known_user = os.path.expanduser("~/.ssh/known_hosts")
        if os.path.isfile(known_user):
            client.load_host_keys(known_user)
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
    else:
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    connect_kwargs: dict[str, Any] = {
        "hostname": clean_host,
        "port": int(port),
        "username": clean_user,
        "timeout": timeout,
        "banner_timeout": timeout,
        "auth_timeout": timeout,
    }
    if private_key_pem and private_key_pem.strip():
        connect_kwargs["pkey"] = _load_inline_pkey(private_key_pem, passphrase=key_passphrase)
        connect_kwargs["look_for_keys"] = False
        connect_kwargs["allow_agent"] = False
    elif key_path and key_path.strip():
        resolved_key = os.path.expanduser(key_path.strip())
        if not os.path.isfile(resolved_key):
            raise ValueError(f"SSH key file not found: {resolved_key}")
        connect_kwargs["key_filename"] = resolved_key
        connect_kwargs["look_for_keys"] = False
        connect_kwargs["allow_agent"] = False
        if key_passphrase:
            connect_kwargs["passphrase"] = key_passphrase
    if password:
        connect_kwargs["password"] = password

    client.connect(**connect_kwargs)
    if expected_host_fingerprint and expected_host_fingerprint.strip():
        transport = client.get_transport()
        remote_key = transport.get_remote_server_key() if transport else None
        if remote_key is None:
            client.close()
            raise PermissionError("Unable to verify remote SSH host key fingerprint.")
        raw_digest = hashlib.sha256(remote_key.asbytes()).digest()
        actual_b64 = "SHA256:" + base64.b64encode(raw_digest).decode("ascii").rstrip("=")
        actual_hex = hashlib.sha256(remote_key.asbytes()).hexdigest().lower()
        expected = expected_host_fingerprint.strip()
        expected_hex = expected.lower().replace(":", "")
        if expected != actual_b64 and expected_hex != actual_hex:
            client.close()
            raise PermissionError(
                f"SSH host key fingerprint mismatch! Expected {expected}, got {actual_b64}."
            )
    return client, clean_host


def run_ssh_containment_command(
    host: str,
    username: str,
    command: str,
    port: int = 22,
    password: str | None = None,
    key_path: str | None = None,
    private_key_pem: str | None = None,
    key_passphrase: str | None = None,
    expected_host_fingerprint: str | None = None,
    strict_host_key: bool = False,
    timeout: int = 12,
) -> dict[str, Any]:
    """Execute one pre-validated SOAR firewall command on a remote host with strict host verification."""
    client, clean_host = _open_verified_ssh_client(
        host=host,
        username=username,
        port=port,
        password=password,
        key_path=key_path,
        private_key_pem=private_key_pem,
        key_passphrase=key_passphrase,
        expected_host_fingerprint=expected_host_fingerprint,
        strict_host_key=strict_host_key,
        timeout=timeout,
    )
    try:
        rc, out, err = _exec_ssh(client, command, timeout=timeout)
        return {
            "host": clean_host,
            "exit_code": rc,
            "stdout": out.strip()[:400],
            "stderr": err.strip()[:400],
        }
    finally:
        client.close()


def collect_remote_ssh_telemetry(
    host: str,
    username: str,
    port: int = 22,
    password: str | None = None,
    key_path: str | None = None,
    private_key_pem: str | None = None,
    key_passphrase: str | None = None,
    include_processes: bool = True,
    include_sockets: bool = True,
    include_logs: bool = True,
    include_persistence: bool = False,
    log_minutes: int = 15,
    custom_log_path: str | None = None,
    expected_host_fingerprint: str | None = None,
    strict_host_key: bool = False,
    timeout: int = 12,
) -> dict[str, Any]:
    """Connect to a remote device over SSH (read-only) and normalize process, socket, and auth telemetry."""
    client, clean_host = _open_verified_ssh_client(
        host=host,
        username=username,
        port=port,
        password=password,
        key_path=key_path,
        private_key_pem=private_key_pem,
        key_passphrase=key_passphrase,
        expected_host_fingerprint=expected_host_fingerprint,
        strict_host_key=strict_host_key,
        timeout=timeout,
    )

    all_artifacts: list[ForensicArtifact] = []
    sources: dict[str, int] = {"processes": 0, "network_sockets": 0, "auth_security_logs": 0, "persistence": 0, "sigma_matches": 0}
    warnings: list[str] = []

    try:
        _, ident_out, _ = _exec_ssh(client, "uname -s && hostname")
        ident_lines = [ln.strip() for ln in ident_out.splitlines() if ln.strip()]
        remote_os = ident_lines[0] if len(ident_lines) >= 1 else "Linux"
        remote_hostname = ident_lines[1] if len(ident_lines) >= 2 else clean_host

        if include_processes:
            rc, ps_out, ps_err = _exec_ssh(client, "ps -eo pid,user,command")
            if rc == 0 and ps_out.strip():
                procs = parse_posix_ps_output(ps_out, remote_hostname)
                all_artifacts.extend(procs)
                sources["processes"] = len(procs)
            else:
                warnings.append(f"Remote process scrape failed: {ps_err.strip() or f'exit {rc}'}")

        if include_sockets:
            rc, lsof_out, _ = _exec_ssh(client, "lsof -i -n -P 2>/dev/null")
            if rc == 0 and len(lsof_out.splitlines()) > 1:
                socks = parse_posix_lsof_output(lsof_out, remote_hostname)
            else:
                rc2, ss_out, ss_err = _exec_ssh(client, "ss -tupna 2>/dev/null || netstat -tunap 2>/dev/null")
                if rc2 == 0 and ss_out.strip():
                    socks = parse_ss_output(ss_out, remote_hostname)
                else:
                    socks = []
                    warnings.append(f"Remote socket scrape unavailable: {ss_err.strip() or 'lsof/ss/netstat failed'}")
            all_artifacts.extend(socks)
            sources["network_sockets"] = len(socks)

        if include_logs:
            log_arts: list[ForensicArtifact] = []
            if custom_log_path and custom_log_path.strip():
                qpath = shlex.quote(custom_log_path.strip())
                rc_c, out_c, err_c = _exec_ssh(client, f"tail -n 200 {qpath}")
                if rc_c == 0 and out_c.strip():
                    log_arts.extend(parse_linux_log_text(out_c, default_host=remote_hostname))
                else:
                    warnings.append(f"Custom log path unreadable ({custom_log_path}): {err_c.strip() or f'exit {rc_c}'}")
            elif remote_os == "Darwin":
                pred = (
                    'process == "sshd" OR process == "sudo" OR process == "su" OR process == "login" '
                    'OR eventMessage CONTAINS[c] "authentication failure" OR eventMessage CONTAINS[c] "failed password"'
                )
                cmd = f"/usr/bin/log show --last {int(log_minutes)}m --style json --predicate {shlex.quote(pred)}"
                rc_m, out_m, err_m = _exec_ssh(client, cmd, timeout=15)
                if rc_m == 0 and out_m.strip():
                    parsed_mac, mac_w = parse_macos_unified_log_json(out_m, remote_hostname)
                    log_arts.extend(parsed_mac)
                    if mac_w:
                        warnings.append(mac_w)
                elif rc_m != 0:
                    warnings.append(f"Remote macOS log note: {err_m.strip() or f'exit {rc_m}'}")
            else:
                for p in ("/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/audit/audit.log"):
                    rc_l, out_l, _ = _exec_ssh(client, f"test -r {shlex.quote(p)} && tail -n 120 {shlex.quote(p)}")
                    if rc_l == 0 and out_l.strip():
                        log_arts.extend(parse_linux_log_text(out_l, default_host=remote_hostname))
                if not log_arts:
                    rc_j, out_j, err_j = _exec_ssh(client, "journalctl -n 60 -o json --no-pager 2>/dev/null")
                    if rc_j == 0 and out_j.strip():
                        log_arts.extend(parse_linux_journal_json(out_j, remote_hostname))
                    else:
                        warnings.append(f"Remote auth logs unreadable (may need sudo/adm privileges): {err_j.strip()}")

            log_arts = log_arts[-80:]
            all_artifacts.extend(log_arts)
            sources["auth_security_logs"] = len(log_arts)

        if include_persistence:
            if remote_os == "Darwin":
                p_cmd = (
                    "grep -HE 'Program|Label' /Library/LaunchDaemons/*.plist /Library/LaunchAgents/*.plist "
                    "~/Library/LaunchAgents/*.plist ~/.ssh/authorized_keys 2>/dev/null | head -n 80"
                )
                mitre_tag = "T1543.001"
            else:
                p_cmd = (
                    "grep -HEnv '^#|^$' /etc/crontab /etc/cron.d/* ~/.ssh/authorized_keys /etc/ld.so.preload "
                    "2>/dev/null | head -n 60; "
                    "grep -HE '^ExecStart=' /etc/systemd/system/*.service 2>/dev/null | head -n 40"
                )
                mitre_tag = "T1053.003"
            rc_p, out_p, _ = _exec_ssh(client, p_cmd, timeout=12)
            if rc_p in (0, 1) and out_p.strip():
                pers_arts = parse_persistence_text(out_p, remote_hostname, mitre_id=mitre_tag)
                all_artifacts.extend(pers_arts)
                sources["persistence"] = len(pers_arts)
    finally:
        client.close()

    sigma_hits = scan_artifacts_with_sigma(all_artifacts)
    all_artifacts.extend(sigma_hits)
    sources["sigma_matches"] = len(sigma_hits)

    return {
        "target_host": clean_host,
        "remote_os": remote_os,
        "hostname": remote_hostname,
        "collected_at": utc_now_iso(),
        "artifacts": all_artifacts,
        "sources": sources,
        "warnings": warnings,
    }


def collect_remote_ssh_batch(
    hosts: list[str],
    username: str,
    port: int = 22,
    password: str | None = None,
    key_path: str | None = None,
    private_key_pem: str | None = None,
    key_passphrase: str | None = None,
    include_processes: bool = True,
    include_sockets: bool = True,
    include_logs: bool = True,
    include_persistence: bool = False,
    log_minutes: int = 15,
    custom_log_path: str | None = None,
    expected_host_fingerprint: str | None = None,
    strict_host_key: bool = False,
    timeout: int = 12,
    max_workers: int = 5,
) -> dict[str, Any]:
    """Sweep up to 20 remote hosts in parallel over verified SSH and merge telemetry cleanly."""
    cleaned_hosts: list[str] = []
    seen: set[str] = set()
    for raw_h in hosts:
        h = str(raw_h or "").strip()
        if h and h not in seen:
            seen.add(h)
            cleaned_hosts.append(h)
    if not cleaned_hosts:
        raise ValueError("Provide at least one target hostname or IP.")
    cleaned_hosts = cleaned_hosts[:20]

    def _collect_one(target: str) -> dict[str, Any]:
        return collect_remote_ssh_telemetry(
            host=target,
            username=username,
            port=port,
            password=password,
            key_path=key_path,
            private_key_pem=private_key_pem,
            key_passphrase=key_passphrase,
            include_processes=include_processes,
            include_sockets=include_sockets,
            include_logs=include_logs,
            include_persistence=include_persistence,
            log_minutes=log_minutes,
            custom_log_path=custom_log_path,
            expected_host_fingerprint=expected_host_fingerprint,
            strict_host_key=strict_host_key,
            timeout=timeout,
        )

    merged_artifacts: list[ForensicArtifact] = []
    merged_sources: dict[str, int] = {"processes": 0, "network_sockets": 0, "auth_security_logs": 0, "persistence": 0, "sigma_matches": 0}
    warnings: list[str] = []
    host_results: list[dict[str, Any]] = []

    with ThreadPoolExecutor(max_workers=min(max_workers, len(cleaned_hosts))) as pool:
        futs = {h: pool.submit(_collect_one, h) for h in cleaned_hosts}
        for h, fut in futs.items():
            try:
                res = fut.result()
                non_sigma = [a for a in res["artifacts"] if a.source_type != "SIGMA_MATCH"]
                merged_artifacts.extend(non_sigma)
                for k in ("processes", "network_sockets", "auth_security_logs", "persistence"):
                    merged_sources[k] += int(res["sources"].get(k) or 0)
                warnings.extend(f"[{h}] {w}" for w in res.get("warnings") or [])
                host_results.append({
                    "host": h,
                    "hostname": res["hostname"],
                    "status": "ok",
                    "artifacts_count": len(res["artifacts"]),
                })
            except Exception as exc:
                warnings.append(f"[{h}] failed: {exc}")
                host_results.append({"host": h, "hostname": h, "status": "error", "error": str(exc), "artifacts_count": 0})

    sigma_hits = scan_artifacts_with_sigma(merged_artifacts)
    merged_artifacts.extend(sigma_hits)
    merged_sources["sigma_matches"] = len(sigma_hits)

    ok_count = sum(1 for r in host_results if r["status"] == "ok")
    if ok_count == 0:
        raise RuntimeError(f"All {len(cleaned_hosts)} SSH host(s) failed: {'; '.join(warnings)}")

    return {
        "target_host": f"batch({len(cleaned_hosts)})",
        "remote_os": "Multi-Host SSH",
        "hostname": f"{ok_count}/{len(cleaned_hosts)} hosts",
        "collected_at": utc_now_iso(),
        "artifacts": merged_artifacts,
        "sources": merged_sources,
        "warnings": warnings,
        "host_results": host_results,
    }
