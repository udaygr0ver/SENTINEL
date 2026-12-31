from __future__ import annotations

import json
import threading
import time
import uuid
from typing import Any, Callable

from src.collectors.host_scraper import collect_live_host_telemetry
from src.collectors.watch_folder import scan_watch_folder
from src.db.case_manager import get_db_connection
from src.schema import utc_now_iso


def init_schedule_table() -> None:
    conn = get_db_connection()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schedules (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            target_type TEXT NOT NULL,
            interval_minutes INTEGER NOT NULL,
            config_json TEXT NOT NULL,
            auto_investigate INTEGER NOT NULL DEFAULT 1,
            llm_model TEXT NOT NULL DEFAULT 'llama3.1',
            enabled INTEGER NOT NULL DEFAULT 1,
            last_run_at TEXT,
            last_run_epoch REAL DEFAULT 0,
            last_status TEXT,
            last_hits INTEGER DEFAULT 0
        )
        """
    )
    conn.commit()
    conn.close()


def create_schedule(
    name: str,
    target_type: str,
    interval_minutes: int = 15,
    config: dict[str, Any] | None = None,
    auto_investigate: bool = True,
    llm_model: str = "llama3.1",
) -> dict[str, Any]:
    init_schedule_table()
    tt = (target_type or "").strip().lower()
    if tt not in ("watch_folder", "host_scrape"):
        raise ValueError("target_type must be 'watch_folder' or 'host_scrape'.")
    mins = max(1, min(int(interval_minutes), 1440))
    sid = str(uuid.uuid4())
    cfg_json = json.dumps(config or {})
    conn = get_db_connection()
    conn.execute(
        """
        INSERT INTO schedules (id, name, target_type, interval_minutes, config_json, auto_investigate, llm_model, enabled, last_run_at, last_run_epoch, last_status, last_hits)
        VALUES (?, ?, ?, ?, ?, ?, ?, 1, NULL, 0, 'PENDING', 0)
        """,
        (sid, name.strip() or f"Schedule-{sid[:6]}", tt, mins, cfg_json, 1 if auto_investigate else 0, llm_model),
    )
    conn.commit()
    conn.close()
    return get_schedule(sid)  # type: ignore[return-value]


def get_schedule(schedule_id: str) -> dict[str, Any] | None:
    init_schedule_table()
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM schedules WHERE id = ?", (schedule_id,)).fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    d["config"] = json.loads(d.pop("config_json") or "{}")
    d["auto_investigate"] = bool(d["auto_investigate"])
    d["enabled"] = bool(d["enabled"])
    return d


def list_schedules() -> list[dict[str, Any]]:
    init_schedule_table()
    conn = get_db_connection()
    rows = conn.execute("SELECT * FROM schedules ORDER BY rowid DESC").fetchall()
    conn.close()
    out: list[dict[str, Any]] = []
    for row in rows:
        d = dict(row)
        d["config"] = json.loads(d.pop("config_json") or "{}")
        d["auto_investigate"] = bool(d["auto_investigate"])
        d["enabled"] = bool(d["enabled"])
        out.append(d)
    return out


def delete_schedule(schedule_id: str) -> bool:
    init_schedule_table()
    conn = get_db_connection()
    cur = conn.execute("DELETE FROM schedules WHERE id = ?", (schedule_id,))
    deleted = cur.rowcount > 0
    conn.commit()
    conn.close()
    return deleted


def execute_schedule(
    schedule: dict[str, Any],
    auto_case_callback: Callable[[str, list[Any]], str | None] | None = None,
) -> dict[str, Any]:
    """Execute one scheduled collection job and update its SQLite status."""
    sid = schedule["id"]
    tt = schedule["target_type"]
    cfg = schedule.get("config") or {}
    auto_inv = bool(schedule.get("auto_investigate"))
    model = str(schedule.get("llm_model") or "llama3.1")
    now_iso = utc_now_iso()
    now_ep = time.time()
    hits = 0
    case_id = None
    status_str = "OK"

    try:
        if tt == "watch_folder":
            wdir = str(cfg.get("watch_dir") or "watch_drop")
            res = scan_watch_folder(watch_dir=wdir, auto_investigate=auto_inv, llm_model=model)
            hits = int(res.get("sigma_hits") or 0)
            case_id = res.get("case_id")
            status_str = f"Files: {len(res.get('new_files', []))}, Artifacts: {len(res.get('artifacts', []))}, Sigma: {hits}"
        else:
            res = collect_live_host_telemetry(
                include_processes=bool(cfg.get("include_processes", True)),
                include_sockets=bool(cfg.get("include_sockets", True)),
                include_logs=bool(cfg.get("include_logs", True)),
                log_minutes=int(cfg.get("log_minutes", 15)),
            )
            hits = int(res["sources"].get("sigma_matches") or 0)
            arts = res.get("artifacts") or []
            status_str = f"Artifacts: {len(arts)}, Sigma: {hits}"
            if auto_inv and hits > 0 and arts and auto_case_callback:
                case_id = auto_case_callback(model, arts)
    except Exception as exc:
        status_str = f"ERROR: {exc}"

    conn = get_db_connection()
    conn.execute(
        "UPDATE schedules SET last_run_at = ?, last_run_epoch = ?, last_status = ?, last_hits = ? WHERE id = ?",
        (now_iso, now_ep, status_str[:240], hits, sid),
    )
    conn.commit()
    conn.close()
    return {"schedule_id": sid, "last_run_at": now_iso, "last_status": status_str, "sigma_hits": hits, "case_id": case_id}


class ScheduleMonitor:
    """Background daemon polling enabled schedules without blocking API workers."""

    def __init__(self, auto_case_callback: Callable[[str, list[Any]], str | None] | None = None, tick_seconds: float = 10.0):
        self._callback = auto_case_callback
        self._tick = tick_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        init_schedule_table()
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def is_alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def _loop(self) -> None:
        while not self._stop.wait(self._tick):
            now = time.time()
            try:
                for sched in list_schedules():
                    if not sched.get("enabled"):
                        continue
                    due = now - float(sched.get("last_run_epoch") or 0) >= float(sched["interval_minutes"]) * 60.0
                    if due:
                        execute_schedule(sched, auto_case_callback=self._callback)
            except Exception:
                continue

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.5)
            self._thread = None
