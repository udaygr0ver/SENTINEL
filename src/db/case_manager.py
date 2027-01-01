from __future__ import annotations

from datetime import datetime, timedelta, timezone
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
    "copilot_history_json": "TEXT",
    "checkpoint_json": "TEXT",
    "ingest_hashes_json": "TEXT",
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
            ioc_verdicts_json TEXT,
            copilot_history_json TEXT,
            checkpoint_json TEXT,
            ingest_hashes_json TEXT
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
    """Marks a case as FAILED with the error message while preserving partial checkpoint artifacts."""
    init_db()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE cases SET status = ?, report = ? WHERE id = ?",
        ("FAILED", f"Pipeline execution failed: {error_message}", case_id),
    )
    conn.commit()
    conn.close()


def record_case_ingest_hashes(case_id: str, hashes: list[dict[str, Any]]) -> None:
    """Persist SHA-256 digests and sizes of raw uploaded/staged captures for Chain of Custody."""
    init_db()
    conn = get_db_connection()
    conn.execute(
        "UPDATE cases SET ingest_hashes_json = ? WHERE id = ?",
        (json.dumps(list(hashes or [])), case_id),
    )
    conn.commit()
    conn.close()


def mark_case_in_progress(case_id: str, llm_model: str | None = None) -> None:
    """Transition an existing failed or interrupted case back to IN_PROGRESS for checkpoint resume."""
    init_db()
    conn = get_db_connection()
    if llm_model and llm_model.strip():
        conn.execute(
            "UPDATE cases SET status = ?, llm_model = ? WHERE id = ?",
            ("IN_PROGRESS", llm_model.strip(), case_id),
        )
    else:
        conn.execute("UPDATE cases SET status = ? WHERE id = ?", ("IN_PROGRESS", case_id))
    conn.commit()
    conn.close()


def save_case_checkpoint(case_id: str, completed_nodes: list[str], state: dict[str, Any]) -> None:
    """Persist intermediate LangGraph node outputs and completed node list into SQLite."""
    init_db()
    artifacts = state.get("artifacts") or []
    artifacts_list = [a.model_dump() if hasattr(a, "model_dump") else dict(a) for a in artifacts]
    severity, severity_score = compute_case_severity(artifacts_list, str(state.get("report") or ""))
    ordered_nodes = list(dict.fromkeys(str(n) for n in completed_nodes if n))
    checkpoint_payload = {
        "completed_nodes": ordered_nodes,
        "last_node": ordered_nodes[-1] if ordered_nodes else None,
        "updated_at": utc_now_iso(),
    }

    conn = get_db_connection()
    conn.execute(
        """
        UPDATE cases
        SET endpoint_summary = ?,
            network_summary = ?,
            memory_summary = ?,
            email_summary = ?,
            timeline = ?,
            report = ?,
            artifacts_json = ?,
            remediation_plan = ?,
            threat_hunt_queries = ?,
            jira_ticket = ?,
            severity = ?,
            severity_score = ?,
            checkpoint_json = ?
        WHERE id = ?
        """,
        (
            state.get("endpoint_summary", ""),
            state.get("network_summary", ""),
            state.get("memory_summary", ""),
            state.get("email_summary", ""),
            state.get("timeline", ""),
            state.get("report", ""),
            json.dumps(artifacts_list),
            state.get("remediation_plan", ""),
            state.get("threat_hunt_queries", ""),
            state.get("jira_ticket", ""),
            severity,
            severity_score,
            json.dumps(checkpoint_payload),
            case_id,
        ),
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
        case['copilot_history'] = json.loads(case['copilot_history_json']) if case.get('copilot_history_json') else []
        case['checkpoint'] = json.loads(case['checkpoint_json']) if case.get('checkpoint_json') else None
        case['ingest_hashes'] = json.loads(case['ingest_hashes_json']) if case.get('ingest_hashes_json') else []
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


def update_case_threat_intel(case_id: str, threat_intel: dict[str, Any]) -> dict[str, Any] | None:
    """Persist refreshed threat intelligence enrichment for an existing case."""
    init_db()
    existing = get_case(case_id)
    if not existing:
        return None
    conn = get_db_connection()
    conn.execute(
        "UPDATE cases SET threat_intel_json = ? WHERE id = ?",
        (json.dumps(threat_intel), case_id),
    )
    conn.commit()
    conn.close()
    return {"case_id": case_id, "threat_intel": threat_intel}


def append_copilot_turn(case_id: str, turn: dict[str, Any]) -> list[dict[str, Any]] | None:
    """Append a grounded Ask SENTINEL Copilot Q&A exchange to persistent SQLite case history."""
    init_db()
    existing = get_case(case_id)
    if not existing:
        return None
    history = list(existing.get("copilot_history") or [])
    history.append(turn)
    history = history[-40:]
    conn = get_db_connection()
    conn.execute(
        "UPDATE cases SET copilot_history_json = ? WHERE id = ?",
        (json.dumps(history), case_id),
    )
    conn.commit()
    conn.close()
    return history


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


def search_iocs_across_cases(query: str, limit: int = 50) -> dict[str, Any]:
    """Search archived SQLite investigations for any matching IOC, host, user, or MITRE TTP."""
    q = (query or "").strip()
    if not q:
        return {"query": "", "total_cases_matched": 0, "total_artifact_hits": 0, "matches": []}

    q_lower = q.lower()
    cap = max(1, min(int(limit), 200))
    init_db()
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT id, timestamp, status, llm_model, severity, severity_score, artifacts_json, report, notes, ioc_verdicts_json "
        "FROM cases ORDER BY timestamp DESC LIMIT 500"
    ).fetchall()
    conn.close()

    matches: list[dict[str, Any]] = []
    total_artifact_hits = 0

    for row in rows:
        d = dict(row)
        arts = json.loads(d.get("artifacts_json") or "[]")
        verdicts = json.loads(d.get("ioc_verdicts_json") or "{}")
        report_txt = str(d.get("report") or "")
        notes_txt = str(d.get("notes") or "")

        matched_arts: list[dict[str, Any]] = []
        matched_iocs: set[str] = set()
        matched_hosts: set[str] = set()
        for a in arts:
            ioc_val = str(a.get("ioc_detected") or "")
            host_val = str(a.get("host") or "")
            user_val = str(a.get("user") or "")
            src_val = str(a.get("source_type") or "")
            det_val = str(a.get("details") or "")
            blob = f"{ioc_val} {host_val} {user_val} {src_val} {det_val}".lower()
            if q_lower in blob:
                matched_arts.append(a)
                if ioc_val:
                    matched_iocs.add(ioc_val)
                if host_val:
                    matched_hosts.add(host_val)

        for k in verdicts:
            if q_lower in str(k).lower():
                matched_iocs.add(str(k))

        text_hit = q_lower in report_txt.lower() or q_lower in notes_txt.lower()
        if not matched_arts and not text_hit and not matched_iocs:
            continue

        total_artifact_hits += len(matched_arts)
        sev = d.get("severity")
        score = d.get("severity_score")
        if not sev:
            sev, score = compute_case_severity(arts, report_txt)

        matches.append({
            "case_id": d["id"],
            "timestamp": d["timestamp"],
            "status": d["status"],
            "llm_model": d["llm_model"],
            "severity": sev,
            "severity_score": score or 0,
            "hit_count": len(matched_arts),
            "matched_iocs": sorted(matched_iocs)[:15],
            "matched_hosts": sorted(matched_hosts)[:10],
            "verdicts": {k: verdicts[k] for k in sorted(matched_iocs) if k in verdicts},
            "sample_artifacts": matched_arts[:5],
            "report_match": text_hit,
        })
        if len(matches) >= cap:
            break

    return {
        "query": q,
        "total_cases_matched": len(matches),
        "total_artifact_hits": total_artifact_hits,
        "matches": matches,
    }


def get_cases_analytics() -> dict[str, Any]:
    """Compute cross-case SOC posture analytics (severity, TTP, IOC, and host distributions)."""
    init_db()
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT id, status, severity, severity_score, artifacts_json, report "
        "FROM cases ORDER BY timestamp DESC LIMIT 500"
    ).fetchall()
    conn.close()

    by_status: dict[str, int] = {}
    by_severity: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    ttp_cases: dict[str, int] = {}
    ioc_cases: dict[str, int] = {}
    host_cases: dict[str, int] = {}
    total_artifacts = 0
    unique_iocs: set[str] = set()

    for row in rows:
        d = dict(row)
        st = str(d.get("status") or "UNKNOWN")
        by_status[st] = by_status.get(st, 0) + 1

        arts = json.loads(d.get("artifacts_json") or "[]")
        total_artifacts += len(arts)
        rep = str(d.get("report") or "")
        sev = str(d.get("severity") or "")
        if not sev:
            sev, _ = compute_case_severity(arts, rep)
        by_severity[sev] = by_severity.get(sev, 0) + 1

        case_ttps: set[str] = set(_TTP_RE.findall(rep))
        case_iocs: set[str] = set()
        case_hosts: set[str] = set()
        for a in arts:
            det = str(a.get("details") or "")
            if "MITRE:" in det or str(a.get("source_type") or "").startswith(("SIGMA_", "YARA_")):
                case_ttps.update(_TTP_RE.findall(det))
            ioc = a.get("ioc_detected")
            if ioc:
                s_ioc = str(ioc)
                case_iocs.add(s_ioc)
                unique_iocs.add(s_ioc)
            host = a.get("host")
            if host and str(host) not in ("UNKNOWN", "LOCAL_HOST", "-"):
                case_hosts.add(str(host))

        for t in case_ttps:
            ttp_cases[t] = ttp_cases.get(t, 0) + 1
        for i in case_iocs:
            ioc_cases[i] = ioc_cases.get(i, 0) + 1
        for h in case_hosts:
            host_cases[h] = host_cases.get(h, 0) + 1

    return {
        "total_cases": len(rows),
        "total_artifacts": total_artifacts,
        "unique_iocs_count": len(unique_iocs),
        "by_status": by_status,
        "by_severity": by_severity,
        "top_ttps": [{"technique": k, "cases": v} for k, v in sorted(ttp_cases.items(), key=lambda kv: (-kv[1], kv[0]))[:10]],
        "top_iocs": [{"ioc": k, "cases": v} for k, v in sorted(ioc_cases.items(), key=lambda kv: (-kv[1], kv[0]))[:10]],
        "top_hosts": [{"host": k, "cases": v} for k, v in sorted(host_cases.items(), key=lambda kv: (-kv[1], kv[0]))[:10]],
    }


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


def apply_case_retention(retention_days: int | None = None, dry_run: bool = False) -> dict[str, Any]:
    """Delete archived cases older than SENTINEL_RETENTION_DAYS (or explicit retention_days) for compliance."""
    init_db()
    if retention_days is None:
        raw = os.environ.get("SENTINEL_RETENTION_DAYS", "0").strip()
        try:
            days = int(raw or "0")
        except ValueError:
            days = 0
    else:
        days = int(retention_days)

    if days <= 0:
        return {"retention_days": 0, "cutoff_iso": None, "dry_run": dry_run, "deleted_count": 0, "candidate_ids": []}

    cutoff_iso = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT id FROM cases WHERE timestamp < ? ORDER BY timestamp ASC",
        (cutoff_iso,),
    ).fetchall()
    candidate_ids = [str(r["id"]) for r in rows]
    deleted = 0
    if not dry_run and candidate_ids:
        cur = conn.execute("DELETE FROM cases WHERE timestamp < ?", (cutoff_iso,))
        deleted = cur.rowcount
        conn.commit()
    conn.close()
    return {
        "retention_days": days,
        "cutoff_iso": cutoff_iso,
        "dry_run": dry_run,
        "deleted_count": deleted,
        "candidate_ids": candidate_ids,
    }


init_db()
