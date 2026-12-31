from __future__ import annotations

import json
import os
import uuid
from typing import Any, Mapping

from src.db.case_manager import get_db_connection
from src.schema import utc_now_iso


def init_audit_table() -> None:
    conn = get_db_connection()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_logs (
            id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            status TEXT NOT NULL,
            details TEXT
        )
        """
    )
    conn.commit()
    conn.close()


def record_audit_event(actor: str, action: str, target: str, status: str, details: str = "") -> str:
    init_audit_table()
    eid = str(uuid.uuid4())
    conn = get_db_connection()
    conn.execute(
        "INSERT INTO audit_logs (id, timestamp, actor, action, target, status, details) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (eid, utc_now_iso(), actor or "analyst", action, target, status, (details or "")[:400]),
    )
    conn.commit()
    conn.close()
    return eid


def get_audit_logs(limit: int = 100) -> list[dict[str, Any]]:
    init_audit_table()
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT id, timestamp, actor, action, target, status, details FROM audit_logs ORDER BY timestamp DESC LIMIT ?",
        (max(1, min(int(limit), 500)),),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def _load_token_map() -> dict[str, dict[str, str]]:
    tokens: dict[str, dict[str, str]] = {}
    raw_json = os.environ.get("SENTINEL_AUTH_TOKENS", "").strip()
    if raw_json:
        try:
            parsed = json.loads(raw_json)
            if isinstance(parsed, dict):
                for tok, meta in parsed.items():
                    if isinstance(meta, dict):
                        tokens[str(tok)] = {
                            "user": str(meta.get("user") or "analyst"),
                            "role": str(meta.get("role") or "analyst").lower(),
                        }
        except json.JSONDecodeError:
            pass
    single_key = os.environ.get("SENTINEL_API_KEY", "").strip()
    if single_key:
        tokens[single_key] = {"user": "soc-admin", "role": "admin"}
    return tokens


def is_auth_enabled() -> bool:
    return bool(_load_token_map())


def authenticate_headers(headers: Mapping[str, str]) -> tuple[bool, dict[str, str], str]:
    """Validate optional SENTINEL_API_KEY / SENTINEL_AUTH_TOKENS RBAC credentials."""
    token_map = _load_token_map()
    if not token_map:
        return True, {"user": "local-analyst", "role": "admin"}, ""

    lower_h = {k.lower(): v for k, v in headers.items()}
    token = lower_h.get("x-api-key", "").strip()
    if not token:
        auth = lower_h.get("authorization", "").strip()
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()

    if not token or token not in token_map:
        return False, {"user": "anonymous", "role": "none"}, "Missing or invalid SENTINEL API key / Bearer token."
    return True, token_map[token], ""
