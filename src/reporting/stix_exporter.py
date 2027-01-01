from __future__ import annotations

import ipaddress
import json
import re
import uuid
from typing import Any

from src.schema import utc_now_iso

_TTP_RE = re.compile(r"T\d{4}(?:\.\d{3})?")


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
    """Generates a STIX 2.1 JSON bundle with indicators, attack-patterns, and indicates relationships."""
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

    observed_ttps: set[str] = set(_TTP_RE.findall(report_text or ""))
    seen_iocs = set()
    indicator_ids: list[str] = []

    for artifact in enriched_data:
        det = str(getattr(artifact, "details", "") or "")
        src = str(getattr(artifact, "source_type", "") or "")
        if "MITRE:" in det or src.startswith(("SIGMA_", "YARA_", "EVTX_", "PCAP_LATERAL")):
            observed_ttps.update(_TTP_RE.findall(det))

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
        indicator_ids.append(indicator_id)
        report_obj["object_refs"].append(indicator_id)

    attack_pattern_ids: list[str] = []
    for ttp in sorted(observed_ttps):
        ap_id = f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_URL, f'mitre:{ttp}')}"
        attack_pattern_ids.append(ap_id)
        objects.append({
            "type": "attack-pattern",
            "id": ap_id,
            "spec_version": "2.1",
            "created": now_iso,
            "modified": now_iso,
            "name": f"MITRE ATT&CK {ttp}",
            "external_references": [{"source_name": "mitre-attack", "external_id": ttp}],
        })
        report_obj["object_refs"].append(ap_id)

    for ind_id in indicator_ids[:15]:
        for ap_id in attack_pattern_ids[:10]:
            rel_id = f"relationship--{uuid.uuid4()}"
            objects.append({
                "type": "relationship",
                "id": rel_id,
                "spec_version": "2.1",
                "created": now_iso,
                "modified": now_iso,
                "relationship_type": "indicates",
                "source_ref": ind_id,
                "target_ref": ap_id,
            })
            report_obj["object_refs"].append(rel_id)

    objects.append(report_obj)

    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }

    return json.dumps(bundle, indent=2)


def build_taxii_discovery(base_url: str = "/taxii2") -> dict[str, Any]:
    """Return OASIS TAXII 2.1 Discovery metadata document."""
    root = base_url.rstrip("/")
    return {
        "title": "SENTINEL Air-Gapped DFIR TAXII 2.1 Server",
        "description": "Local STIX 2.1 threat intelligence feed generated from closed SENTINEL investigations.",
        "default": f"{root}/sentinel/",
        "api_roots": [f"{root}/sentinel/"],
    }


def build_taxii_collections() -> dict[str, Any]:
    """Return OASIS TAXII 2.1 Collections list."""
    return {
        "collections": [
            {
                "id": "indicators",
                "title": "SENTINEL Observed Indicators",
                "description": "Deterministic STIX 2.1 indicators aggregated across completed cases.",
                "can_read": True,
                "can_write": False,
                "media_types": ["application/stix+json;version=2.1"],
            }
        ]
    }


def build_taxii_objects_envelope(cases: list[dict[str, Any]], limit: int = 200) -> dict[str, Any]:
    """Aggregate deduplicated STIX 2.1 indicator objects across cases into a TAXII 2.1 envelope."""
    objects: list[dict[str, Any]] = []
    seen_iocs: set[str] = set()
    for case in cases:
        created = str(case.get("timestamp") or utc_now_iso())
        for art in case.get("artifacts") or []:
            ioc = art.get("ioc_detected")
            if not ioc or ioc in seen_iocs:
                continue
            seen_iocs.add(ioc)
            ioc_kind, pattern = _build_stix_pattern(str(ioc))
            objects.append({
                "type": "indicator",
                "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'sentinel:{ioc}')}",
                "spec_version": "2.1",
                "created": created,
                "modified": created,
                "name": f"SENTINEL {ioc_kind}: {ioc}",
                "pattern_type": "stix",
                "pattern": pattern,
                "valid_from": created,
            })
            if len(objects) >= limit:
                return {"more": True, "objects": objects}
    return {"more": False, "objects": objects}
