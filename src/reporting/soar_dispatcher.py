from __future__ import annotations

import ipaddress
import json
import re
import socket
from typing import Any
from urllib.parse import urlparse

import requests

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


def dispatch_soar_action(
    case: dict[str, Any],
    action_type: str,
    target_url: str | None = None,
    command: str | None = None,
    allow_internal: bool = False,
    dry_run: bool = True,
    confirmed: bool = False,
    actor: str = "analyst",
) -> dict[str, Any]:
    """Perform analyst-approved SOAR ticket webhook delivery or containment command dispatch with audit logging."""
    atype = (action_type or "").strip().lower()
    cid = str(case.get("id") or "snapshot")

    if not dry_run and not confirmed:
        raise ValueError("Explicit analyst confirmation (confirmed=true) is required before live SOAR dispatch.")

    if atype == "ticket_webhook":
        url = _validate_webhook_url(target_url or "", allow_internal=allow_internal)
        payload = _build_ticket_payload(case)
        if dry_run:
            record_audit_event(actor, "SOAR_DISPATCH_PREVIEW", cid, "DRY_RUN", f"webhook -> {url}")
            return {"status": "dry_run", "action_type": atype, "target": url, "payload": payload}

        resp = requests.post(url, json=payload, headers={"Content-Type": "application/json"}, timeout=12)
        ok = 200 <= resp.status_code < 300
        record_audit_event(actor, "SOAR_TICKET_PUSH", cid, "SUCCESS" if ok else f"HTTP_{resp.status_code}", f"POST {url}")
        if not ok:
            raise RuntimeError(f"Webhook endpoint returned HTTP {resp.status_code}: {resp.text[:250]}")
        return {
            "status": "dispatched",
            "action_type": atype,
            "target": url,
            "http_status": resp.status_code,
            "response_excerpt": resp.text[:250],
        }

    if atype == "containment_preview":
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
        record_audit_event(actor, "SOAR_CONTAINMENT_APPROVAL", cid, "DRY_RUN" if dry_run else "APPROVED", cmd[:200])
        return {
            "status": "dry_run" if dry_run else "approved_audit_logged",
            "action_type": atype,
            "command": cmd,
            "note": "Command validated against SOAR containment allowlist and logged to immutable audit trail.",
        }

    raise ValueError("Unsupported SOAR action_type; expected 'ticket_webhook' or 'containment_preview'.")
