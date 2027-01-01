#!/usr/bin/env python3
"""Zero-dependency SENTINEL Endpoint Push Forwarder (macOS / Linux / Windows)."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import platform
import socket
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _run_cmd(cmd: list[str], timeout: int = 8) -> str:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.stdout if res.returncode == 0 else ""
    except Exception:
        return ""


def collect_host_events(include_processes: bool = True, include_sockets: bool = True, include_logs: bool = False) -> list[dict[str, Any]]:
    """Collect normalized host process, socket, and auth telemetry using stdlib subprocesses only."""
    hostname = socket.gethostname()
    sys_name = platform.system()
    now = _utc_now()
    events: list[dict[str, Any]] = []

    if include_processes:
        if sys_name == "Windows":
            raw = _run_cmd(["powershell", "-NoProfile", "-Command", "Get-CimInstance Win32_Process | Select-Object ProcessId,Name,CommandLine | ConvertTo-Json -Compress"])
            if raw.strip():
                try:
                    rows = json.loads(raw)
                    for r in (rows if isinstance(rows, list) else [rows])[:40]:
                        events.append({
                            "timestamp": now,
                            "source_type": "HOST_PROCESS",
                            "host": hostname,
                            "user": "SYSTEM",
                            "details": f"Process PID={r.get('ProcessId')} Name={r.get('Name')} Cmd={str(r.get('CommandLine') or '')[:220]}",
                        })
                except json.JSONDecodeError:
                    pass
        else:
            out = _run_cmd(["ps", "-eo", "pid,user,command"])
            for ln in out.splitlines()[1:41]:
                clean = ln.strip()
                if clean:
                    parts = clean.split(None, 2)
                    user = parts[1] if len(parts) > 1 else "UNKNOWN"
                    events.append({
                        "timestamp": now,
                        "source_type": "HOST_PROCESS",
                        "host": hostname,
                        "user": user,
                        "details": f"Process: {clean[:260]}",
                    })

    if include_sockets:
        cmd = ["netstat", "-ano"] if sys_name == "Windows" else ["lsof", "-i", "-n", "-P"]
        out = _run_cmd(cmd) or (_run_cmd(["ss", "-tupna"]) if sys_name == "Linux" else "")
        for ln in out.splitlines()[1:41]:
            clean = ln.strip()
            if clean and not clean.startswith("Active"):
                events.append({
                    "timestamp": now,
                    "source_type": "HOST_NETSTAT",
                    "host": hostname,
                    "user": "NETWORK",
                    "details": f"Live Socket: {clean[:240]}",
                })

    if include_logs and sys_name != "Windows":
        if sys_name == "Darwin":
            out = _run_cmd(["/usr/bin/log", "show", "--last", "5m", "--style", "compact"], timeout=12)
            for ln in out.splitlines()[-25:]:
                if any(k in ln.lower() for k in ("sshd", "sudo", "authentication", "failed")):
                    events.append({
                        "timestamp": now,
                        "source_type": "HOST_MACOS_UNIFIED_LOG",
                        "host": hostname,
                        "user": "UNKNOWN",
                        "details": ln.strip()[:300],
                    })
        else:
            for path in ("/var/log/auth.log", "/var/log/secure"):
                out = _run_cmd(["tail", "-n", "25", path])
                if out:
                    for ln in out.splitlines():
                        if ln.strip():
                            events.append({
                                "timestamp": now,
                                "source_type": "LINUX_SYSLOG",
                                "host": hostname,
                                "user": "UNKNOWN",
                                "details": ln.strip()[:300],
                            })
                    break
    return events


def sign_webhook_payload(body: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def push_events(
    target_base: str,
    events: list[dict[str, Any]],
    api_key: str = "",
    auto_investigate: bool = False,
    webhook_secret: str = "",
) -> dict[str, Any]:
    url = f"{target_base.rstrip('/')}/api/v1/ingest/webhook?auto_investigate={'true' if auto_investigate else 'false'}"
    body = json.dumps({"events": events}).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if api_key.strip():
        headers["X-API-Key"] = api_key.strip()
    if webhook_secret.strip():
        headers["X-Sentinel-Signature"] = sign_webhook_payload(body, webhook_secret.strip())
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    # Bypass system HTTP proxies cleanly for internal LAN/sentinel hosts
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser(description="SENTINEL Lightweight Endpoint Telemetry Forwarder")
    parser.add_argument("--target", default="http://sentinel.localhost:8501", help="SENTINEL base URL")
    parser.add_argument("--api-key", default="", help="Optional SENTINEL API key for RBAC servers")
    parser.add_argument("--webhook-secret", default="", help="Optional HMAC-SHA256 webhook shared secret")
    parser.add_argument("--interval", type=int, default=0, help="Poll interval seconds (0 = single push)")
    parser.add_argument("--include-logs", action="store_true", help="Include recent auth/security logs")
    parser.add_argument("--auto-investigate", action="store_true", help="Trigger pipeline on push")
    parser.add_argument("--dry-run", action="store_true", help="Print collected events without uploading")
    args = parser.parse_args()

    while True:
        ev = collect_host_events(include_logs=args.include_logs)
        if args.dry_run:
            print(json.dumps({"count": len(ev), "events": ev[:5]}, indent=2))
        else:
            res = push_events(
                args.target,
                ev,
                api_key=args.api_key,
                auto_investigate=args.auto_investigate,
                webhook_secret=args.webhook_secret,
            )
            print(f"[{_utc_now()}] Pushed {res.get('ingested_events')} events (sigma={res.get('sigma_alerts')})")
        if args.interval <= 0:
            break
        time.sleep(max(5, args.interval))


if __name__ == "__main__":
    main()
