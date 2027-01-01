from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import re
import zipfile
from typing import Any

from src.reporting.stix_exporter import generate_stix_bundle
from src.schema import ForensicArtifact, utc_now_iso

_NAV_TTP_RE = re.compile(r"T\d{4}(?:\.\d{3})?")


def _artifacts_csv_bytes(artifacts: list[dict[str, Any]]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["timestamp", "source_type", "host", "user", "ioc_detected", "details"])
    for a in artifacts:
        writer.writerow([
            a.get("timestamp", ""),
            a.get("source_type", ""),
            a.get("host") or "",
            a.get("user") or "",
            a.get("ioc_detected") or "",
            a.get("details", ""),
        ])
    return buf.getvalue().encode("utf-8")


def _printable_html_bytes(case: dict[str, Any]) -> bytes:
    esc = html.escape
    artifacts = case.get("artifacts") or []
    iocs = sorted({str(a.get("ioc_detected")) for a in artifacts if a.get("ioc_detected")})
    verdicts = case.get("ioc_verdicts") or {}
    notes = str(case.get("notes") or "")
    rows = "\n".join(
        f"<tr><td>{esc(str(a.get('timestamp', '')))}</td>"
        f"<td>{esc(str(a.get('source_type', '')))}</td>"
        f"<td>{esc(str(a.get('host') or '—'))}</td>"
        f"<td>{esc(str(a.get('user') or '—'))}</td>"
        f"<td>{esc(str(a.get('ioc_detected') or '—'))}</td>"
        f"<td>{esc(str(a.get('details', '')))}</td></tr>"
        for a in artifacts[:300]
    )
    verdict_html = (
        "<ul>"
        + "".join(f"<li><code>{esc(k)}</code>: <strong>{esc(str(v))}</strong></li>" for k, v in sorted(verdicts.items()))
        + "</ul>"
        if verdicts
        else "<p>No analyst IOC verdicts recorded.</p>"
    )
    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>SENTINEL Chain-of-Custody Report — {esc(str(case.get('id', ''))[:8])}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 32px; color: #0f172a; line-height: 1.5; }}
  h1, h2 {{ border-bottom: 2px solid #cbd5e1; padding-bottom: 4px; }}
  .meta {{ display: flex; gap: 20px; flex-wrap: wrap; background: #f8fafc; border: 1px solid #cbd5e1; padding: 12px 16px; border-radius: 6px; margin-bottom: 18px; }}
  pre {{ white-space: pre-wrap; background: #f8fafc; border: 1px solid #e2e8f0; padding: 12px; border-radius: 6px; font-size: 13px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 10px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }}
  th {{ background: #e2e8f0; }}
  @media print {{
    body {{ margin: 12px; color: #000; }}
    h1, h2 {{ page-break-after: avoid; }}
    tr, .meta, pre {{ page-break-inside: avoid; }}
  }}
</style>
</head>
<body>
  <h1>SENTINEL Forensic Investigation Report</h1>
  <div class="meta">
    <div><strong>Case ID:</strong> {esc(str(case.get('id', '')))}</div>
    <div><strong>Timestamp:</strong> {esc(str(case.get('timestamp', '')))}</div>
    <div><strong>Severity:</strong> {esc(str(case.get('severity', 'LOW')))} ({esc(str(case.get('severity_score', 0)))})</div>
    <div><strong>Model:</strong> {esc(str(case.get('llm_model', '')))}</div>
    <div><strong>Artifacts:</strong> {len(artifacts)}</div>
    <div><strong>Unique IOCs:</strong> {len(iocs)}</div>
  </div>
  <h2>Analyst Investigation Notes</h2>
  <pre>{esc(notes or 'None recorded.')}</pre>
  <h2>IOC Triage Verdicts</h2>
  {verdict_html}
  <h2>Executive Report</h2>
  <pre>{esc(str(case.get('report') or 'N/A'))}</pre>
  <h2>Chronological Attack Narrative</h2>
  <pre>{esc(str(case.get('timeline') or 'N/A'))}</pre>
  <h2>Normalized Forensic Evidence (Top 300)</h2>
  <table><thead><tr><th>UTC Timestamp</th><th>Source</th><th>Host</th><th>User</th><th>IOC</th><th>Details</th></tr></thead><tbody>{rows}</tbody></table>
  {"".join([
      "<h2>Ask SENTINEL Copilot Transcript</h2>",
      "".join(
          f"<div><p><strong>Q:</strong> {esc(str(t.get('question', '')))}</p><pre>{esc(str(t.get('answer', '')))}</pre></div>"
          for t in (case.get("copilot_history") or [])
      ),
  ]) if case.get("copilot_history") else ""}
</body>
</html>"""
    return doc.encode("utf-8")


def generate_sarif_report(case: dict[str, Any]) -> dict[str, Any]:
    """Generate an OASIS SARIF v2.1.0 report from Sigma, YARA, binary, and IOC detections."""
    artifacts = case.get("artifacts") or []
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    case_id = str(case.get("id") or "snapshot")

    for idx, art in enumerate(artifacts):
        src_type = str(art.get("source_type") or "ARTIFACT")
        details = str(art.get("details") or "")
        ioc = art.get("ioc_detected")
        is_alert = src_type.startswith(("SIGMA_", "YARA_", "BINARY_", "SURICATA_ALERT")) or bool(ioc)
        if not is_alert:
            continue

        rule_id = f"SENTINEL.{src_type}"
        level = "error" if src_type.startswith(("SIGMA_", "YARA_")) or "sev=1" in details else "warning" if ioc else "note"
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": src_type,
                "shortDescription": {"text": f"SENTINEL detection category {src_type}"},
                "defaultConfiguration": {"level": level},
            }

        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": details[:500]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(art.get("host") or f"case/{case_id[:8]}")},
                    "region": {"startLine": idx + 1},
                }
            }],
            "properties": {
                "timestamp": art.get("timestamp"),
                "source_type": src_type,
                "host": art.get("host"),
                "user": art.get("user"),
                "ioc_detected": ioc,
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "SENTINEL",
                    "version": "3.0.0",
                    "rules": list(rules_map.values()),
                }
            },
            "automationDetails": {"id": f"sentinel/{case_id}"},
            "results": results,
        }],
    }


def generate_attack_navigator_layer(case: dict[str, Any]) -> dict[str, Any]:
    """Build an official MITRE ATT&CK Navigator v4.5 Enterprise layer JSON for the case."""
    artifacts = case.get("artifacts") or []
    case_id = str(case.get("id") or "snapshot")
    counts: dict[str, int] = {}
    comments: dict[str, list[str]] = {}

    for art in artifacts:
        src = str(art.get("source_type") or "")
        details = str(art.get("details") or "")
        if "MITRE:" in details or src.startswith(("SIGMA_", "YARA_", "EVTX_")):
            for tid in _NAV_TTP_RE.findall(details):
                counts[tid] = counts.get(tid, 0) + 1
                comments.setdefault(tid, [])
                if len(comments[tid]) < 3:
                    comments[tid].append(f"[{src}] {details[:100]}")

    extra_blob = "\n".join(
        str(case.get(k) or "")
        for k in ("report", "timeline", "endpoint_summary", "network_summary", "memory_summary", "email_summary")
    )
    for tid in _NAV_TTP_RE.findall(extra_blob):
        counts.setdefault(tid, 1)

    max_score = max(counts.values()) if counts else 1
    techniques = []
    for tid in sorted(counts):
        sc = counts[tid]
        color = "#dc2626" if sc >= 3 else "#f59e0b" if sc == 2 else "#38bdf8"
        techniques.append({
            "techniqueID": tid,
            "tactic": "",
            "score": sc,
            "color": color,
            "comment": " | ".join(comments.get(tid, [])) or "Observed in SENTINEL analysis narrative.",
            "enabled": True,
            "showSubtechniques": "." in tid,
        })

    return {
        "name": f"SENTINEL Case {case_id[:8]} ({case.get('severity') or 'LOW'})",
        "versions": {"attack": "15", "navigator": "4.5", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Generated by SENTINEL DFIR at {utc_now_iso()} ({len(artifacts)} artifacts, {len(techniques)} TTPs).",
        "sorting": 3,
        "layout": {"layout": "side", "aggregateFunction": "max", "showID": True, "showName": True},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": ["#38bdf8", "#f59e0b", "#dc2626"], "minValue": 1, "maxValue": max(2, max_score)},
        "legendItems": [
            {"label": "Single observation", "color": "#38bdf8"},
            {"label": "Correlated (2+ hits)", "color": "#f59e0b"},
            {"label": "High frequency (3+ hits)", "color": "#dc2626"},
        ],
    }


def build_chain_of_custody_zip(case: dict[str, Any], audit_events: list[dict[str, Any]] | None = None) -> bytes:
    """Package executive reports, raw CSV/JSONL evidence, STIX 2.1, SARIF 2.1.0, ATT&CK Navigator layer, triage notes, and SHA-256 manifest into a ZIP."""
    artifacts_raw = case.get("artifacts") or []
    artifacts_objs = [ForensicArtifact(**a) if isinstance(a, dict) else a for a in artifacts_raw]
    report_text = str(case.get("report") or "")
    stix_json = generate_stix_bundle(artifacts_objs, report_text)
    sarif_json = json.dumps(generate_sarif_report(case), indent=2)
    nav_json = json.dumps(generate_attack_navigator_layer(case), indent=2)

    files: dict[str, bytes] = {
        "report.md": report_text.encode("utf-8"),
        "report.html": _printable_html_bytes(case),
        "artifacts.csv": _artifacts_csv_bytes([a.model_dump() for a in artifacts_objs]),
        "artifacts.jsonl": "\n".join(json.dumps(a.model_dump()) for a in artifacts_objs).encode("utf-8"),
        "stix_bundle.json": stix_json.encode("utf-8"),
        "findings.sarif": sarif_json.encode("utf-8"),
        "attack_navigator_layer.json": nav_json.encode("utf-8"),
        "soc_ticket.json": str(case.get("jira_ticket") or "{}").encode("utf-8"),
        "triage_notes.json": json.dumps(
            {
                "case_id": case.get("id"),
                "timestamp": case.get("timestamp"),
                "severity": case.get("severity"),
                "severity_score": case.get("severity_score"),
                "notes": case.get("notes") or "",
                "ioc_verdicts": case.get("ioc_verdicts") or {},
                "copilot_history": case.get("copilot_history") or [],
                "audit_events": audit_events or [],
            },
            indent=2,
        ).encode("utf-8"),
    }

    manifest_lines = [
        f"{hashlib.sha256(content).hexdigest()}  {name}"
        for name, content in sorted(files.items())
    ]
    files["MANIFEST.sha256"] = ("\n".join(manifest_lines) + "\n").encode("utf-8")

    out_buf = io.BytesIO()
    with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return out_buf.getvalue()
