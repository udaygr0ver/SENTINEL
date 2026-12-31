from __future__ import annotations

import json
import os
import re
import sqlite3
import uuid
from typing import Any

from src.schema import utc_now_iso

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "data", "sentinel.db")

_EXPECTED_COLUMNS = {
    "endpoint_summary": "TEXT",
    "network_summary": "TEXT",
    "memory_summary": "TEXT",
    "email_summary": "TEXT",
    "timeline": "TEXT",
    "report": "TEXT",
    "artifacts_json": "TEXT",
    "threat_intel_json": "TEXT",
    "remediation_plan": "TEXT",
    "threat_hunt_queries": "TEXT",
    "jira_ticket": "TEXT",
    "severity": "TEXT",
    "severity_score": "INTEGER",
    "notes": "TEXT",
    "ioc_verdicts_json": "TEXT",
}

_TTP_RE = re.compile(r"T\d{4}(?:\.\d{3})?")
_CRITICAL_TTPS = {"T1490", "T1562.008", "T1003", "T1098.001", "T1609", "T1071.004", "T1047", "T1055"}


def compute_case_severity(artifacts: list[dict[str, Any]], report_text: str = "") -> tuple[str, int]:
    """Compute deterministic 0-100 severity score and triage tier from detections, IOCs, and ATT&CK TTPs."""
    alerts = sum(1 for a in artifacts if str(a.get("source_type", "")).startswith(("SIGMA_", "YARA_")))
    unique_iocs = {str(a.get("ioc_detected")) for a in artifacts if a.get("ioc_detected")}
    ttps = set()
    for a in artifacts:
        details = str(a.get("details") or "")
        if "MITRE:" in details or str(a.get("source_type", "")).startswith(("SIGMA_", "YARA_")):
            ttps.update(_TTP_RE.findall(details))
    ttps.update(_TTP_RE.findall(report_text or ""))
    high_risk_ttps = ttps & _CRITICAL_TTPS

    score = min(100, min(alerts * 15, 60) + min(len(unique_iocs) * 6, 30) + min(len(high_risk_ttps) * 10, 40))
    if score >= 70:
        return "CRITICAL", score
    if score >= 40:
        return "HIGH", score
    if score >= 15:
        return "MEDIUM", score
    return "LOW", score


def get_db_connection():
    db_url = os.environ.get("SENTINEL_DB_URL", "").strip()
    target_path = DB_PATH
    if db_url.startswith("sqlite:///"):
        target_path = db_url[len("sqlite:///"):] or DB_PATH
    os.makedirs(os.path.dirname(os.path.abspath(target_path)), exist_ok=True)
    conn = sqlite3.connect(target_path, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS cases (
            id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            llm_model TEXT NOT NULL,
            status TEXT NOT NULL,
            endpoint_summary TEXT,
            network_summary TEXT,
            memory_summary TEXT,
            email_summary TEXT,
            timeline TEXT,
            report TEXT,
            artifacts_json TEXT,
            threat_intel_json TEXT,
            remediation_plan TEXT,
            threat_hunt_queries TEXT,
            jira_ticket TEXT,
            severity TEXT,
            severity_score INTEGER,
            notes TEXT,
            ioc_verdicts_json TEXT
        )
    ''')
    cursor.execute("PRAGMA table_info(cases)")
    existing_cols = {row[1] for row in cursor.fetchall()}
    for col_name, col_type in _EXPECTED_COLUMNS.items():
        if col_name not in existing_cols:
            cursor.execute(f"ALTER TABLE cases ADD COLUMN {col_name} {col_type}")
    conn.commit()
    conn.close()


def create_case(llm_model: str) -> str:
    """Creates a new case and returns the UUID."""
    init_db()
    case_id = str(uuid.uuid4())
    timestamp = utc_now_iso()

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO cases (id, timestamp, llm_model, status, severity, severity_score)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', (case_id, timestamp, llm_model, 'IN_PROGRESS', 'LOW', 0))
    conn.commit()
    conn.close()

    return case_id


def update_case(case_id: str, state: dict):
    """Updates a case with the final analysis state and computed severity rating."""
    init_db()
    artifacts = state.get("artifacts", [])
    artifacts_list = [a.model_dump() if hasattr(a, "model_dump") else dict(a) for a in artifacts]
    severity, severity_score = compute_case_severity(artifacts_list, str(state.get("report") or ""))

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        UPDATE cases 
        SET status = ?, 
            endpoint_summary = ?, 
            network_summary = ?, 
            memory_summary = ?,
            email_summary = ?, 
            timeline = ?, 
            report = ?, 
            artifacts_json = ?,
            remediation_plan = ?,
            threat_hunt_queries = ?,
            jira_ticket = ?,
            threat_intel_json = ?,
            severity = ?,
            severity_score = ?
        WHERE id = ?
    ''', (
        'COMPLETED',
        state.get('endpoint_summary', ''),
        state.get('network_summary', ''),
        state.get('memory_summary', ''),
        state.get('email_summary', ''),
        state.get('timeline', ''),
        state.get('report', ''),
        json.dumps(artifacts_list),
        state.get('remediation_plan', ''),
        state.get('threat_hunt_queries', ''),
        state.get('jira_ticket', ''),
        json.dumps(state.get('threat_intel', {})),
        severity,
        severity_score,
        case_id
    ))
    conn.commit()
    conn.close()


def fail_case(case_id: str, error_message: str):
    """Marks a case as FAILED with the error message if pipeline execution aborts."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE cases SET status = ?, report = ? WHERE id = ?",
        ("FAILED", f"Pipeline execution failed: {error_message}", case_id),
    )
    conn.commit()
    conn.close()


def get_all_cases():
    """Retrieves all cases, ordered by newest first with severity metadata."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        'SELECT id, timestamp, status, llm_model, severity, severity_score, artifacts_json, report '
        'FROM cases ORDER BY timestamp DESC'
    )
    cases: list[dict[str, Any]] = []
    for row in cursor.fetchall():
        d = dict(row)
        arts_raw = d.pop("artifacts_json", None)
        rep = d.pop("report", "") or ""
        if not d.get("severity") and arts_raw:
            arts = json.loads(arts_raw)
            sev, score = compute_case_severity(arts, rep)
            d["severity"] = sev
            d["severity_score"] = score
        elif not d.get("severity"):
            d["severity"] = "LOW"
            d["severity_score"] = 0
        cases.append(d)
    conn.close()
    return cases


def get_case(case_id: str):
    """Retrieves a specific case by ID."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM cases WHERE id = ?', (case_id,))
    row = cursor.fetchone()
    conn.close()
    if row:
        case = dict(row)
        case['artifacts'] = json.loads(case['artifacts_json']) if case['artifacts_json'] else []
        case['threat_intel'] = json.loads(case['threat_intel_json']) if case.get('threat_intel_json') else {}
        case['ioc_verdicts'] = json.loads(case['ioc_verdicts_json']) if case.get('ioc_verdicts_json') else {}
        case['notes'] = case.get('notes') or ''
        if not case.get('severity'):
            sev, score = compute_case_severity(case['artifacts'], case.get('report') or '')
            case['severity'] = sev
            case['severity_score'] = score
        return case
    return None


def update_case_triage(
    case_id: str,
    notes: str | None = None,
    ioc_verdicts: dict[str, str] | None = None,
) -> dict[str, Any] | None:
    """Persist analyst investigation notes and per-IOC triage verdicts (CONFIRMED/BENIGN/INVESTIGATING)."""
    init_db()
    existing = get_case(case_id)
    if not existing:
        return None
    new_notes = existing["notes"] if notes is None else str(notes)
    merged_verdicts = dict(existing.get("ioc_verdicts") or {})
    if ioc_verdicts is not None:
        valid_tags = {"CONFIRMED", "BENIGN", "INVESTIGATING", "CLEARED", ""}
        for k, v in ioc_verdicts.items():
            clean_v = str(v or "").strip().upper()
            if clean_v not in valid_tags:
                raise ValueError(f"Unsupported verdict '{v}'; use CONFIRMED, BENIGN, INVESTIGATING, or CLEARED.")
            if not clean_v or clean_v == "CLEARED":
                merged_verdicts.pop(k, None)
            else:
                merged_verdicts[k] = clean_v

    conn = get_db_connection()
    conn.execute(
        "UPDATE cases SET notes = ?, ioc_verdicts_json = ? WHERE id = ?",
        (new_notes, json.dumps(merged_verdicts), case_id),
    )
    conn.commit()
    conn.close()
    return {"case_id": case_id, "notes": new_notes, "ioc_verdicts": merged_verdicts}


def _artifact_diff_key(art: dict[str, Any]) -> str:
    return "|".join([
        str(art.get("source_type") or ""),
        str(art.get("host") or ""),
        str(art.get("user") or ""),
        str(art.get("ioc_detected") or ""),
        str(art.get("details") or "")[:140],
    ])


def diff_cases(base_case: dict[str, Any], target_case: dict[str, Any]) -> dict[str, Any]:
    """Compare two forensic cases/snapshots and highlight added/removed artifacts, IOCs, and ATT&CK TTPs."""
    base_arts = base_case.get("artifacts") or []
    target_arts = target_case.get("artifacts") or []
    base_map = {_artifact_diff_key(a): a for a in base_arts}
    target_map = {_artifact_diff_key(a): a for a in target_arts}

    added_artifacts = [v for k, v in target_map.items() if k not in base_map]
    removed_artifacts = [v for k, v in base_map.items() if k not in target_map]

    base_iocs = {str(a.get("ioc_detected")) for a in base_arts if a.get("ioc_detected")}
    target_iocs = {str(a.get("ioc_detected")) for a in target_arts if a.get("ioc_detected")}
    base_ttps = set(_TTP_RE.findall(json.dumps(base_arts) + (base_case.get("report") or "")))
    target_ttps = set(_TTP_RE.findall(json.dumps(target_arts) + (target_case.get("report") or "")))

    return {
        "base_id": str(base_case.get("id") or ""),
        "target_id": str(target_case.get("id") or ""),
        "base_count": len(base_arts),
        "target_count": len(target_arts),
        "added_artifacts": added_artifacts[:200],
        "removed_artifacts": removed_artifacts[:200],
        "added_iocs": sorted(target_iocs - base_iocs),
        "removed_iocs": sorted(base_iocs - target_iocs),
        "new_ttps": sorted(target_ttps - base_ttps),
    }


def delete_case(case_id: str) -> bool:
    """Deletes a forensic case record from SQLite by ID."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM cases WHERE id = ?", (case_id,))
    deleted = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return deleted


def cleanup_stale_cases() -> int:
    """Marks abandoned IN_PROGRESS cases from prior runs as INTERRUPTED."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE cases SET status = ?, report = COALESCE(report, ?) WHERE status = ?",
        ("INTERRUPTED", "Investigation interrupted before completion (server restarted).", "IN_PROGRESS"),
    )
    updated = cursor.rowcount
    conn.commit()
    conn.close()
    return updated


init_db()
