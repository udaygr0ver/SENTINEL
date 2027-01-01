from __future__ import annotations

import json
import math
from collections import Counter
from typing import Any

from src.schema import ForensicArtifact, unix_to_iso, utc_now_iso

_HIGH_RISK_K8S_VERBS = {"exec", "attach", "portforward", "impersonate"}
_SENSITIVE_K8S_RES = {"secrets", "clusterrolebindings", "rolebindings", "serviceaccounts", "pods", "daemonsets"}
_HIGH_RISK_PORTS = {4444, 1337, 31337, 5555, 6667, 9001, 8443}


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _normalize_k8s_record(rec: dict[str, Any]) -> ForensicArtifact | None:
    if rec.get("kind") != "Event" or ("verb" not in rec and "requestURI" not in rec):
        return None
    verb = str(rec.get("verb") or "unknown")
    uri = str(rec.get("requestURI") or "")
    ts = str(rec.get("requestReceivedTimestamp") or rec.get("stageTimestamp") or utc_now_iso())
    user_obj = rec.get("user") or {}
    username = str(user_obj.get("username") or "system:unknown")
    ips = rec.get("sourceIPs") or []
    src_ip = str(ips[0]) if isinstance(ips, list) and ips else None
    obj_ref = rec.get("objectRef") or {}
    resource = str(obj_ref.get("resource") or "")
    subres = str(obj_ref.get("subresource") or "")
    ns = str(obj_ref.get("namespace") or "default")
    status_code = (rec.get("responseStatus") or {}).get("code", 200)

    is_suspicious = (
        verb.lower() in _HIGH_RISK_K8S_VERBS
        or subres.lower() in _HIGH_RISK_K8S_VERBS
        or resource.lower() in _SENSITIVE_K8S_RES and verb.lower() in ("create", "update", "patch", "delete", "get", "list")
        or "anonymous" in username.lower()
        or (isinstance(status_code, int) and status_code >= 400)
    )
    details = f"K8s {verb.upper()} {uri or resource} (ns={ns}, resource={resource}/{subres or '-'}, status={status_code})"
    return ForensicArtifact(
        timestamp=ts,
        source_type="K8S_AUDIT",
        host="k8s-apiserver",
        user=username,
        details=details,
        ioc_detected=src_ip if (is_suspicious and src_ip) else None,
    )


def _normalize_zeek_record(rec: dict[str, Any]) -> ForensicArtifact | None:
    if "ts" not in rec or ("id.orig_h" not in rec and "id.resp_h" not in rec and "uid" not in rec):
        return None
    ts_val = rec.get("ts")
    ts = unix_to_iso(float(ts_val)) if isinstance(ts_val, (int, float)) else str(ts_val or utc_now_iso())
    src_ip = str(rec.get("id.orig_h") or "0.0.0.0")
    dst_ip = str(rec.get("id.resp_h") or "")
    dst_port = rec.get("id.resp_p")

    if "query" in rec:
        q = str(rec.get("query") or "")
        ent = _shannon_entropy(q)
        is_suspicious = len(q) > 55 or ent > 4.2
        return ForensicArtifact(
            timestamp=ts,
            source_type="ZEEK_DNS",
            host=src_ip,
            user="ZEEK",
            details=f"Zeek DNS query='{q[:120]}' (entropy={ent:.2f}) -> {dst_ip}",
            ioc_detected=q if is_suspicious else None,
        )

    if "uri" in rec or "method" in rec:
        method = str(rec.get("method") or "GET")
        host_hdr = str(rec.get("host") or dst_ip)
        uri = str(rec.get("uri") or "/")
        ua = str(rec.get("user_agent") or "")
        susp = any(k in f"{uri} {ua}".lower() for k in ("powershell", "curl", "wget", "python", "/admin", ".ps1", ".exe"))
        return ForensicArtifact(
            timestamp=ts,
            source_type="ZEEK_HTTP",
            host=src_ip,
            user="ZEEK",
            details=f"Zeek HTTP {method} http://{host_hdr}{uri[:120]} (UA: {ua[:60]})",
            ioc_detected=dst_ip if susp and dst_ip else None,
        )

    orig_bytes = int(rec.get("orig_bytes") or 0)
    resp_bytes = int(rec.get("resp_bytes") or 0)
    proto = str(rec.get("proto") or "tcp")
    port_num = int(dst_port) if isinstance(dst_port, (int, float)) else 0
    is_suspicious = port_num in _HIGH_RISK_PORTS or orig_bytes > 5_000_000
    return ForensicArtifact(
        timestamp=ts,
        source_type="ZEEK_CONN",
        host=src_ip,
        user="ZEEK",
        details=f"Zeek CONN {proto.upper()} {src_ip} -> {dst_ip}:{dst_port} (out={orig_bytes}B, in={resp_bytes}B)",
        ioc_detected=dst_ip if is_suspicious and dst_ip else None,
    )


def _normalize_idp_record(rec: dict[str, Any]) -> ForensicArtifact | None:
    # 1. Okta System Log
    if "eventType" in rec and ("actor" in rec or "client" in rec):
        ev_type = str(rec.get("eventType") or "")
        ts = str(rec.get("published") or utc_now_iso())
        actor = (rec.get("actor") or {}).get("alternateId") or (rec.get("actor") or {}).get("displayName") or "UNKNOWN"
        client = rec.get("client") or {}
        src_ip = client.get("ipAddress")
        outcome = str((rec.get("outcome") or {}).get("result") or "UNKNOWN")
        susp = outcome.upper() in ("FAILURE", "DENY") or any(
            k in ev_type.lower() for k in ("mfa", "factor.deactivate", "privilege", "policy", "api_token", "session.start")
        )
        return ForensicArtifact(
            timestamp=ts,
            source_type="IDP_OKTA",
            host="okta-sso",
            user=str(actor),
            details=f"Okta {ev_type} | Outcome: {outcome} | Display: {str(rec.get('displayMessage') or '')[:120]}",
            ioc_detected=str(src_ip) if (susp and src_ip) else None,
        )

    # 2. Microsoft 365 Unified Audit
    if "Workload" in rec and "Operation" in rec:
        op = str(rec.get("Operation") or "")
        wl = str(rec.get("Workload") or "M365")
        ts = str(rec.get("CreationTime") or utc_now_iso())
        user = str(rec.get("UserId") or "UNKNOWN")
        src_ip = rec.get("ClientIP")
        susp = any(k in op.lower() for k in ("inboxrule", "forwarding", "role", "consent", "mailitemsaccessed", "failed", "password"))
        return ForensicArtifact(
            timestamp=ts,
            source_type="IDP_M365",
            host=f"m365-{wl.lower()}",
            user=user,
            details=f"M365 {wl}::{op} | Result: {rec.get('ResultStatus', 'Unknown')}",
            ioc_detected=str(src_ip) if (susp and src_ip) else None,
        )

    # 3. GitHub Enterprise Audit Log
    if "action" in rec and ("actor" in rec or "org" in rec):
        action = str(rec.get("action") or "")
        ts_raw = rec.get("@timestamp") or rec.get("created_at")
        ts = unix_to_iso(float(ts_raw) / 1000.0) if isinstance(ts_raw, (int, float)) and ts_raw > 1e12 else str(ts_raw or utc_now_iso())
        actor = str(rec.get("actor") or "UNKNOWN")
        src_ip = rec.get("actor_ip")
        susp = any(k in action.lower() for k in ("destroy", "add_member", "public_key", "oauth", "secret", "branch_protection", "hook.create"))
        return ForensicArtifact(
            timestamp=ts,
            source_type="IDP_GITHUB",
            host=f"github-{rec.get('org', 'org')}",
            user=actor,
            details=f"GitHub Audit::{action} | Repo: {rec.get('repo', '-')}",
            ioc_detected=str(src_ip) if (susp and src_ip) else None,
        )
    return None


def _normalize_suricata_record(rec: dict[str, Any]) -> ForensicArtifact | None:
    ev_type = str(rec.get("event_type") or "").lower()
    if ev_type not in ("alert", "dns", "http", "tls", "flow") or ("src_ip" not in rec and "dest_ip" not in rec):
        return None
    ts = str(rec.get("timestamp") or utc_now_iso())
    src_ip = str(rec.get("src_ip") or "0.0.0.0")
    dst_ip = str(rec.get("dest_ip") or "")
    dst_port = rec.get("dest_port") or ""
    proto = str(rec.get("proto") or "TCP")

    if ev_type == "alert":
        alert = rec.get("alert") or {}
        sig = str(alert.get("signature") or "Suricata IDS Alert")
        cat = str(alert.get("category") or "unknown")
        sev = int(alert.get("severity") or 2)
        susp = sev <= 2 or any(k in sig.lower() for k in ("cobalt", "c2", "exploit", "malware", "beacon", "scan", "shell", "exfil", "trojan"))
        return ForensicArtifact(
            timestamp=ts,
            source_type="SURICATA_ALERT",
            host=src_ip,
            user="SURICATA",
            details=f"Suricata Alert [sev={sev}] '{sig}' ({cat}) {src_ip} -> {dst_ip}:{dst_port}/{proto}",
            ioc_detected=dst_ip or src_ip if susp else None,
        )
    if ev_type == "dns":
        dns_obj = rec.get("dns") or {}
        qname = str(dns_obj.get("rrname") or rec.get("rrname") or "")
        ent = _shannon_entropy(qname)
        susp = len(qname) > 55 or ent > 4.2
        return ForensicArtifact(
            timestamp=ts,
            source_type="SURICATA_DNS",
            host=src_ip,
            user="SURICATA",
            details=f"Suricata DNS {src_ip} -> {dst_ip} query='{qname[:120]}' (entropy={ent:.2f})",
            ioc_detected=qname if susp else None,
        )
    if ev_type == "http":
        http_obj = rec.get("http") or {}
        host_hdr = str(http_obj.get("hostname") or dst_ip)
        uri = str(http_obj.get("url") or "/")
        ua = str(http_obj.get("http_user_agent") or "")
        susp = any(k in f"{uri} {ua}".lower() for k in ("powershell", "curl", "wget", ".ps1", ".exe", "/shell", "python"))
        return ForensicArtifact(
            timestamp=ts,
            source_type="SURICATA_HTTP",
            host=src_ip,
            user="SURICATA",
            details=f"Suricata HTTP {http_obj.get('http_method', 'GET')} http://{host_hdr}{uri[:120]} (UA={ua[:50]})",
            ioc_detected=dst_ip if (susp and dst_ip) else None,
        )
    tls_obj = rec.get("tls") or {}
    sni = str(tls_obj.get("sni") or "")
    ja3 = str(((tls_obj.get("ja3") or {}).get("hash")) or "")
    port_num = int(dst_port) if isinstance(dst_port, (int, float)) else 0
    susp = port_num in _HIGH_RISK_PORTS
    return ForensicArtifact(
        timestamp=ts,
        source_type="SURICATA_TLS" if ev_type == "tls" else "SURICATA_FLOW",
        host=src_ip,
        user="SURICATA",
        details=f"Suricata {ev_type.upper()} {src_ip} -> {dst_ip}:{dst_port} sni={sni or '-'} ja3={ja3 or '-'}",
        ioc_detected=dst_ip if (susp and dst_ip) else None,
    )


def _normalize_osquery_record(rec: dict[str, Any]) -> ForensicArtifact | None:
    if not ("name" in rec and ("hostIdentifier" in rec or "calendarTime" in rec) and ("columns" in rec or "snapshot" in rec)):
        return None
    qname = str(rec.get("name") or "osquery")
    host = str(rec.get("hostIdentifier") or (rec.get("decorations") or {}).get("hostname") or "OSQUERY_HOST")
    action = str(rec.get("action") or "snapshot")
    ts_raw = rec.get("unixTime")
    ts = unix_to_iso(float(ts_raw)) if isinstance(ts_raw, (int, float)) else str(rec.get("calendarTime") or utc_now_iso())

    cols = rec.get("columns")
    if isinstance(cols, dict):
        row_items = [cols]
    elif isinstance(rec.get("snapshot"), list):
        row_items = [r for r in rec["snapshot"][:5] if isinstance(r, dict)]
    else:
        row_items = [{}]

    col_summary = "; ".join(f"{k}={v}" for k, v in list(row_items[0].items())[:8] if v not in (None, ""))
    lower_s = col_summary.lower()
    user = str(row_items[0].get("username") or row_items[0].get("uid") or (rec.get("decorations") or {}).get("username") or "osqueryd")
    susp = any(k in lower_s for k in ("/tmp/", "/dev/shm/", "xmrig", "base64", "powershell", "nc -e", "ld_preload", "reverse_shell", "authorized_keys"))
    ioc = str(
        row_items[0].get("remote_address")
        or row_items[0].get("sha256")
        or row_items[0].get("path")
        or ""
    ).strip()
    return ForensicArtifact(
        timestamp=ts,
        source_type="OSQUERY_EVENT",
        host=host,
        user=user,
        details=f"osquery[{qname}] action={action} | {col_summary[:350]}",
        ioc_detected=ioc if (susp and ioc) else (ioc if row_items[0].get("remote_port") in _HIGH_RISK_PORTS and ioc else None),
    )


def parse_enterprise_records(records: list[dict[str, Any]]) -> list[ForensicArtifact]:
    """Normalize Kubernetes, Zeek, Okta/M365/GitHub IdP, Suricata EVE, and osquery records."""
    artifacts: list[ForensicArtifact] = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        art = (
            _normalize_k8s_record(rec)
            or _normalize_zeek_record(rec)
            or _normalize_idp_record(rec)
            or _normalize_suricata_record(rec)
            or _normalize_osquery_record(rec)
        )
        if art:
            artifacts.append(art)
    return artifacts


def parse_enterprise_logs(file_path: str) -> list[ForensicArtifact]:
    """Load JSON arrays, wrapped envelopes, or JSONL log files and parse enterprise telemetry."""
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            raw = f.read().strip()
        if not raw:
            return []
        records: list[dict[str, Any]] = []
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                matched = False
                for key in ("items", "events", "records", "data", "value"):
                    if key in parsed and isinstance(parsed[key], list):
                        records.extend(r for r in parsed[key] if isinstance(r, dict))
                        matched = True
                        break
                if not matched:
                    records.append(parsed)
            elif isinstance(parsed, list):
                records.extend(r for r in parsed if isinstance(r, dict))
        except json.JSONDecodeError:
            for line in raw.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        records.append(obj)
                except json.JSONDecodeError:
                    continue
        return parse_enterprise_records(records)
    except Exception as exc:
        print(f"Error parsing enterprise log {file_path}: {exc}")
        return []
