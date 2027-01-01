from __future__ import annotations

import json
import os
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.db.case_manager import get_db_connection
from src.schema import get_default_llm_model, utc_now_iso


def init_jobs_table() -> None:
    conn = get_db_connection()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS jobs (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL,
            status TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            started_at TEXT,
            completed_at TEXT,
            error TEXT
        )
        """
    )
    conn.commit()
    conn.close()


def enqueue_job(case_id: str, payload: dict[str, Any]) -> str:
    init_jobs_table()
    jid = str(uuid.uuid4())
    conn = get_db_connection()
    conn.execute(
        "INSERT INTO jobs (id, case_id, status, payload_json, created_at) VALUES (?, ?, ?, ?, ?)",
        (jid, case_id, "QUEUED", json.dumps(payload), utc_now_iso()),
    )
    conn.commit()
    conn.close()
    return jid


def update_job_status(job_id: str, status: str, error: str | None = None) -> None:
    init_jobs_table()
    now = utc_now_iso()
    conn = get_db_connection()
    if status == "RUNNING":
        conn.execute("UPDATE jobs SET status = ?, started_at = ? WHERE id = ?", (status, now, job_id))
    else:
        conn.execute("UPDATE jobs SET status = ?, completed_at = ?, error = ? WHERE id = ?", (status, now, error, job_id))
    conn.commit()
    conn.close()


def list_jobs(limit: int = 50) -> list[dict[str, Any]]:
    init_jobs_table()
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT id, case_id, status, created_at, started_at, completed_at, error FROM jobs ORDER BY created_at DESC LIMIT ?",
        (max(1, min(int(limit), 200)),),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def claim_next_queued_job() -> dict[str, Any] | None:
    """Atomically claim one QUEUED job from SQLite for standalone worker processes."""
    init_jobs_table()
    conn = get_db_connection()
    cur = conn.cursor()
    cur.execute("BEGIN IMMEDIATE")
    row = cur.execute("SELECT * FROM jobs WHERE status = 'QUEUED' ORDER BY created_at ASC LIMIT 1").fetchone()
    if not row:
        conn.rollback()
        conn.close()
        return None
    cur.execute("UPDATE jobs SET status = 'RUNNING', started_at = ? WHERE id = ?", (utc_now_iso(), row["id"]))
    conn.commit()
    conn.close()
    data = dict(row)
    data["payload"] = json.loads(data.pop("payload_json"))
    return data


class JobDispatcher:
    """Routes analysis jobs either to an embedded worker threadpool or an external worker container queue."""

    def __init__(self, max_workers: int = 4):
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="sentinel-worker")

    def submit(
        self,
        case_id: str,
        payload: dict[str, Any],
        runner: Callable[..., Any],
        *args: Any,
    ) -> str:
        job_id = enqueue_job(case_id, payload)
        if os.environ.get("SENTINEL_WORKER_MODE", "embedded").lower() == "external":
            return job_id

        def _wrapped() -> None:
            update_job_status(job_id, "RUNNING")
            try:
                runner(*args)
                update_job_status(job_id, "COMPLETED")
            except Exception as exc:
                update_job_status(job_id, "FAILED", str(exc))

        self._executor.submit(_wrapped)
        return job_id

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False)


def run_worker_loop(poll_interval: float = 2.0) -> None:
    """Standalone queue consumer loop launched via `python -m src.worker`."""
    from src.api import run_analysis_task
    from src.schema import ForensicArtifact

    print("SENTINEL external worker listening for queued DFIR jobs...")
    init_jobs_table()
    while True:
        job = claim_next_queued_job()
        if not job:
            time.sleep(poll_interval)
            continue
        p = job["payload"]
        try:
            arts = [ForensicArtifact(**a) for a in (p.get("initial_artifacts") or [])]
            run_analysis_task(
                job["case_id"],
                p.get("file_paths") or [],
                p.get("llm_model") or get_default_llm_model(),
                p.get("vt_key") or "",
                p.get("abuse_key") or "",
                arts or None,
                bool(p.get("fast_mode", False)),
                initial_state=p.get("initial_state") or None,
                skip_nodes=p.get("skip_nodes") or None,
            )
            update_job_status(job["id"], "COMPLETED")
        except Exception as exc:
            update_job_status(job["id"], "FAILED", str(exc))


if __name__ == "__main__":
    run_worker_loop()
