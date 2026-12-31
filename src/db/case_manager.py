import json
import os
import sqlite3
import uuid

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
}

def get_db_connection():
    # Ensure data directory exists
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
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
            jira_ticket TEXT
        )
    ''')
    # Auto-migrate older databases that predate new columns
    cursor.execute("PRAGMA table_info(cases)")
    existing_cols = {row[1] for row in cursor.fetchall()}
    for col_name, col_type in _EXPECTED_COLUMNS.items():
        if col_name not in existing_cols:
            cursor.execute(f"ALTER TABLE cases ADD COLUMN {col_name} {col_type}")
    conn.commit()
    conn.close()

def create_case(llm_model: str) -> str:
    """Creates a new case and returns the UUID."""
    case_id = str(uuid.uuid4())
    timestamp = utc_now_iso()
    
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO cases (id, timestamp, llm_model, status)
        VALUES (?, ?, ?, ?)
    ''', (case_id, timestamp, llm_model, 'IN_PROGRESS'))
    conn.commit()
    conn.close()
    
    return case_id

def update_case(case_id: str, state: dict):
    """Updates a case with the final analysis state."""
    artifacts = state.get("artifacts", [])
    # Serialize artifacts to dicts
    artifacts_list = [a.model_dump() for a in artifacts]
    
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
            threat_intel_json = ?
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
        case_id
    ))
    conn.commit()
    conn.close()


def fail_case(case_id: str, error_message: str):
    """Marks a case as FAILED with the error message if pipeline execution aborts."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE cases SET status = ?, report = ? WHERE id = ?",
        ("FAILED", f"Pipeline execution failed: {error_message}", case_id),
    )
    conn.commit()
    conn.close()


def get_all_cases():
    """Retrieves all cases, ordered by newest first."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT id, timestamp, status, llm_model FROM cases ORDER BY timestamp DESC')
    cases = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return cases

def get_case(case_id: str):
    """Retrieves a specific case by ID."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM cases WHERE id = ?', (case_id,))
    row = cursor.fetchone()
    conn.close()
    if row:
        case = dict(row)
        case['artifacts'] = json.loads(case['artifacts_json']) if case['artifacts_json'] else []
        case['threat_intel'] = json.loads(case['threat_intel_json']) if case.get('threat_intel_json') else {}
        return case
    return None

def delete_case(case_id: str) -> bool:
    """Deletes a forensic case record from SQLite by ID."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM cases WHERE id = ?", (case_id,))
    deleted = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return deleted


def cleanup_stale_cases() -> int:
    """Marks abandoned IN_PROGRESS cases from prior runs as INTERRUPTED."""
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


# Initialize on import
init_db()
