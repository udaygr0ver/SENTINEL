from __future__ import annotations

import ipaddress
import json
import re
import uuid

from src.schema import utc_now_iso


def _build_stix_pattern(ioc: str) -> tuple[str, str]:
    """Return a (label, STIX 2.1 indicator pattern) tuple for an IOC string."""
    val = ioc.strip()
    try:
        ip_obj = ipaddress.ip_address(val)
        if ip_obj.version == 4:
            return "IPv4", f"[ipv4-addr:value = '{val}']"
        return "IPv6", f"[ipv6-addr:value = '{val}']"
    except ValueError:
        pass

    if val.startswith(("http://", "https://")):
        safe_val = val.replace("'", "\\'")
        return "URL", f"[url:value = '{safe_val}']"

    if re.fullmatch(r"[a-fA-F0-9]{32}", val):
        return "MD5", f"[file:hashes.MD5 = '{val.lower()}']"
    if re.fullmatch(r"[a-fA-F0-9]{40}", val):
        return "SHA-1", f"[file:hashes.'SHA-1' = '{val.lower()}']"
    if re.fullmatch(r"[a-fA-F0-9]{64}", val):
        return "SHA-256", f"[file:hashes.'SHA-256' = '{val.lower()}']"

    safe_val = val.replace("'", "\\'")
    return "Domain/Indicator", f"[domain-name:value = '{safe_val}']"


def generate_stix_bundle(enriched_data, report_text):
    """Generates a STIX 2.1 JSON bundle from the findings."""
    now_iso = utc_now_iso()
    objects = []

    report_id = f"report--{uuid.uuid4()}"
    report_obj = {
        "type": "report",
        "id": report_id,
        "spec_version": "2.1",
        "created": now_iso,
        "modified": now_iso,
        "name": "Autonomous Forensic Agent Investigation Report",
        "description": report_text,
        "published": now_iso,
        "object_refs": [],
    }

    seen_iocs = set()
    for artifact in enriched_data:
        ioc = artifact.ioc_detected
        if not ioc or ioc in seen_iocs:
            continue
        seen_iocs.add(ioc)

        ioc_kind, pattern = _build_stix_pattern(ioc)
        indicator_id = f"indicator--{uuid.uuid4()}"
        indicator = {
            "type": "indicator",
            "id": indicator_id,
            "spec_version": "2.1",
            "created": now_iso,
            "modified": now_iso,
            "name": f"Malicious {ioc_kind}: {ioc}",
            "pattern_type": "stix",
            "pattern": pattern,
            "valid_from": now_iso,
        }
        objects.append(indicator)
        report_obj["object_refs"].append(indicator_id)

    objects.append(report_obj)

    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }

    return json.dumps(bundle, indent=2)
