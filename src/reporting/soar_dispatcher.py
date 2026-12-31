from __future__ import annotations

import ipaddress
import json
import re
import socket
from typing import Any
from urllib.parse import urlparse

import requests

from src.collectors.ssh_collector import run_ssh_containment_command
from src.db.allowlist import match_allowlist_text
from src.db.audit_auth import record_audit_event

_DANGEROUS_SHELL_RE = re.compile(r"[;&|`$<>]")
_ALLOWED_CONTAINMENT_PREFIXES = (
    "iptables -A ",
    "iptables -I ",
    "ufw deny ",
    "netsh advfirewall firewall add rule ",
)


def _validate_webhook_url(target_url: str, allow_internal: bool = False) -> str:
    url = (target_url or "").strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise ValueError("Webhook URL must be a valid http:// or https:// endpoint.")
    host = parsed.hostname.strip("[]")
    if not allow_internal:
        try:
            resolved = socket.getaddrinfo(host, None)[0][4][0]
            ip_obj = ipaddress.ip_address(resolved)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified:
                raise ValueError("Internal/loopback webhook destinations require explicit allow_internal=true.")
        except socket.gaierror:
            pass
    return url


def _validate_containment_command(command: str | None) -> str:
    cmd = (command or "").strip()
    if not cmd:
        raise ValueError("Containment command is required.")
    if _DANGEROUS_SHELL_RE.search(cmd) or not cmd.startswith(_ALLOWED_CONTAINMENT_PREFIXES):
        raise ValueError(
            "Only single validated firewall containment commands (iptables -A/-I, ufw deny, netsh advfirewall) are allowed."
        )
    allow_hit = match_allowlist_text(cmd)
    if allow_hit:
        raise ValueError(
            f"Containment target matches organization allowlist ({allow_hit['pattern']} / {allow_hit['kind']})."
        )
    return cmd


def _build_ticket_payload(case: dict[str, Any]) -> dict[str, Any]:
    raw_ticket = str(case.get("jira_ticket") or "").strip()
    if raw_ticket:
        try:
            parsed = json.loads(raw_ticket)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    artifacts = case.get("artifacts") or []
    iocs = sorted({a.get("ioc_detected") for a in artifacts if a.get("ioc_detected")})
    return {
        "source": "SENTINEL-DFIR",
        "case_id": case.get("id", "snapshot"),
        "timestamp": case.get("timestamp", ""),
        "summary": f"SENTINEL Incident Alert ({len(artifacts)} artifacts, {len(iocs)} unique IOCs)",
        "iocs": iocs[:25],
        "report_excerpt": str(case.get("report") or "")[:1200],
    }


def format_soar_webhook_payload(case: dict[str, Any], payload_format: str = "jira") -> dict[str, Any]:
    """Build Jira, Slack Block Kit, Microsoft Teams MessageCard, or TheHive alert payload for webhook delivery."""
    fmt = (payload_format or "jira").strip().lower()
    if fmt in ("jira", "generic"):
        return _build_ticket_payload(case)

    artifacts = case.get("artifacts") or []
    iocs = sorted({str(a.get("ioc_detected")) for a in artifacts if a.get("ioc_detected")})[:15]
    cid = str(case.get("id") or "snapshot")[:8]
    sev = str(case.get("severity") or "MEDIUM")
    score = int(case.get("severity_score") or 0)
    ioc_line = ", ".join(iocs) if iocs else "None"
    summary = str(case.get("endpoint_summary") or case.get("report") or "Autonomous DFIR Alert")[:400]

    if fmt == "slack":
        return {
            "text": f"[SENTINEL {sev}] Case {cid} — {len(artifacts)} artifacts, {len(iocs)} IOCs",
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": f"SENTINEL DFIR Alert: Case {cid} ({sev} / {score})"},
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Artifacts:*\n{len(artifacts)}"},
                        {"type": "mrkdwn", "text": f"*IOCs:*\n`{ioc_line}`"},
                    ],
                },
                {"type": "section", "text": {"type": "mrkdwn", "text": f"*Summary:*\n{summary}"}},
            ],
        }

    if fmt == "teams":
        return {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": "DC2626" if sev in ("CRITICAL", "HIGH") else "0EA5E9",
            "summary": f"SENTINEL DFIR Case {cid} ({sev})",
            "sections": [
                {
                    "activityTitle": f"SENTINEL Incident Alert — Case {cid}",
                    "activitySubtitle": f"Severity: {sev} ({score}/100)",
                    "facts": [
                        {"name": "Artifacts Parsed", "value": str(len(artifacts))},
                        {"name": "Extracted IOCs", "value": ioc_line},
                    ],
                    "text": summary,
                }
            ],
        }

    if fmt == "thehive":
        sev_map = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        return {
            "title": f"SENTINEL DFIR Case {cid} ({sev})",
            "description": str(case.get("report") or summary)[:2000],
            "type": "external",
            "source": "SENTINEL",
            "sourceRef": str(case.get("id") or cid),
            "severity": sev_map.get(sev, 2),
            "tags": ["sentinel-dfir", sev.lower()],
            "artifacts": [{"dataType": "other", "data": ioc, "message": "SENTINEL IOC"} for ioc in iocs],
        }

    raise ValueError("Unsupported payload_format; expected 'jira', 'slack', 'teams', or 'thehive'.")


def dispatch_soar_action(
    case: dict[str, Any],
    action_type: str,
    target_url: str | None = None,
    command: str | None = None,
    payload_format: str = "jira",
    allow_internal: bool = False,
    dry_run: bool = True,
    confirmed: bool = False,
    actor: str = "analyst",
    ssh_host: str | None = None,
    ssh_username: str | None = None,
    ssh_port: int = 22,
    ssh_password: str | None = None,
    ssh_private_key_pem: str | None = None,
    ssh_expected_fingerprint: str | None = None,
    ssh_strict_host_key: bool = False,
) -> dict[str, Any]:
    """Perform analyst-approved SOAR webhook delivery or firewall containment execution with audit logging."""
    atype = (action_type or "").strip().lower()
    cid = str(case.get("id") or "snapshot")

    if not dry_run and not confirmed:
        raise ValueError("Explicit analyst confirmation (confirmed=true) is required before live SOAR dispatch.")

    if atype == "ticket_webhook":
        url = _validate_webhook_url(target_url or "", allow_internal=allow_internal)
        payload = format_soar_webhook_payload(case, payload_format=payload_format)
        if dry_run:
            record_audit_event(actor, "SOAR_DISPATCH_PREVIEW", cid, "DRY_RUN", f"{payload_format} -> {url}")
            return {"status": "dry_run", "action_type": atype, "payload_format": payload_format, "target": url, "payload": payload}

        resp = requests.post(url, json=payload, headers={"Content-Type": "application/json"}, timeout=12)
        ok = 200 <= resp.status_code < 300
        record_audit_event(actor, "SOAR_TICKET_PUSH", cid, "SUCCESS" if ok else f"HTTP_{resp.status_code}", f"{payload_format} POST {url}")
        if not ok:
            raise RuntimeError(f"Webhook endpoint returned HTTP {resp.status_code}: {resp.text[:250]}")
        return {
            "status": "dispatched",
            "action_type": atype,
            "payload_format": payload_format,
            "target": url,
            "http_status": resp.status_code,
            "response_excerpt": resp.text[:250],
        }

    if atype == "containment_preview":
        cmd = _validate_containment_command(command)
        record_audit_event(actor, "SOAR_CONTAINMENT_APPROVAL", cid, "DRY_RUN" if dry_run else "APPROVED", cmd[:200])
        return {
            "status": "dry_run" if dry_run else "approved_audit_logged",
            "action_type": atype,
            "command": cmd,
            "note": "Command validated against SOAR containment allowlist and logged to immutable audit trail.",
        }

    if atype == "remote_ssh_contain":
        cmd = _validate_containment_command(command)
        if dry_run:
            record_audit_event(actor, "SOAR_REMOTE_CONTAIN_PREVIEW", cid, "DRY_RUN", f"{ssh_host}: {cmd[:160]}")
            return {
                "status": "dry_run",
                "action_type": atype,
                "target": ssh_host or "",
                "command": cmd,
                "note": "Dry-run validated command + allowlist; check confirmation to execute over verified SSH.",
            }
        if not ssh_host or not ssh_username:
            raise ValueError("ssh_host and ssh_username are required for live remote_ssh_contain.")
        exec_res = run_ssh_containment_command(
            host=ssh_host,
            username=ssh_username,
            command=cmd,
            port=ssh_port,
            password=ssh_password,
            private_key_pem=ssh_private_key_pem,
            expected_host_fingerprint=ssh_expected_fingerprint,
            strict_host_key=ssh_strict_host_key,
        )
        ok = exec_res["exit_code"] == 0
        record_audit_event(actor, "SOAR_REMOTE_SSH_CONTAIN", exec_res["host"], "SUCCESS" if ok else f"EXIT_{exec_res['exit_code']}", cmd[:180])
        return {
            "status": "executed" if ok else "failed",
            "action_type": atype,
            "target": exec_res["host"],
            "command": cmd,
            "exit_code": exec_res["exit_code"],
            "note": exec_res["stdout"] or exec_res["stderr"] or "Executed remotely over SSH.",
        }

    raise ValueError("Unsupported SOAR action_type; expected 'ticket_webhook', 'containment_preview', or 'remote_ssh_contain'.")
