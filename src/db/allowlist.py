from __future__ import annotations

import ipaddress
import uuid
from typing import Any

from src.db.case_manager import get_db_connection
from src.schema import ForensicArtifact, utc_now_iso

_VALID_KINDS = ("ip", "cidr", "domain", "process", "substring")


def init_allowlist_table() -> None:
    """Create the SQLite organization false-positive allowlist table if missing."""
    conn = get_db_connection()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS allowlist_entries (
            id TEXT PRIMARY KEY,
            pattern TEXT NOT NULL,
            kind TEXT NOT NULL,
            note TEXT,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


def _infer_kind(pattern: str, kind: str) -> str:
    cleaned = (kind or "auto").strip().lower()
    if cleaned in _VALID_KINDS:
        return cleaned
    p = pattern.strip()
    if "/" in p:
        try:
            ipaddress.ip_network(p, strict=False)
            return "cidr"
        except ValueError:
            pass
    try:
        ipaddress.ip_address(p)
        return "ip"
    except ValueError:
        pass
    if "." in p and " " not in p and "\\" not in p and "/" not in p:
        return "domain"
    return "substring"


def add_allowlist_entry(pattern: str, kind: str = "auto", note: str = "") -> dict[str, Any]:
    """Validate and persist an allowlist pattern (IP, CIDR, domain, process, or substring)."""
    init_allowlist_table()
    pat = (pattern or "").strip()
    if len(pat) < 2:
        raise ValueError("Allowlist pattern must be at least 2 characters.")
    resolved_kind = _infer_kind(pat, kind)
    if resolved_kind == "cidr":
        pat = str(ipaddress.ip_network(pat, strict=False))
    elif resolved_kind == "ip":
        pat = str(ipaddress.ip_address(pat))

    eid = str(uuid.uuid4())
    now = utc_now_iso()
    conn = get_db_connection()
    conn.execute(
        "INSERT INTO allowlist_entries (id, pattern, kind, note, created_at) VALUES (?, ?, ?, ?, ?)",
        (eid, pat, resolved_kind, (note or "").strip()[:240], now),
    )
    conn.commit()
    conn.close()
    return {"id": eid, "pattern": pat, "kind": resolved_kind, "note": (note or "").strip()[:240], "created_at": now}


def list_allowlist_entries() -> list[dict[str, Any]]:
    """Return all configured allowlist entries newest first."""
    init_allowlist_table()
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT id, pattern, kind, note, created_at FROM allowlist_entries ORDER BY created_at DESC"
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def delete_allowlist_entry(entry_id: str) -> bool:
    """Remove an allowlist entry by ID."""
    init_allowlist_table()
    conn = get_db_connection()
    cur = conn.execute("DELETE FROM allowlist_entries WHERE id = ?", (entry_id,))
    deleted = cur.rowcount > 0
    conn.commit()
    conn.close()
    return deleted


def _value_matches_entry(value: str, entry: dict[str, Any]) -> bool:
    val = (value or "").strip()
    if not val:
        return False
    pat = str(entry.get("pattern") or "").strip()
    kind = str(entry.get("kind") or "substring").lower()
    if kind == "ip":
        return val.lower() == pat.lower()
    if kind == "cidr":
        try:
            return ipaddress.ip_address(val) in ipaddress.ip_network(pat, strict=False)
        except ValueError:
            return False
    if kind == "domain":
        v_low, p_low = val.lower(), pat.lower()
        return v_low == p_low or v_low.endswith(f".{p_low}")
    return pat.lower() in val.lower()


def match_allowlist_text(text: str, entries: list[dict[str, Any]] | None = None) -> dict[str, Any] | None:
    """Check whether any allowlist entry matches an arbitrary command or IOC string."""
    active = entries if entries is not None else list_allowlist_entries()
    if not active or not text:
        return None
    for entry in active:
        if _value_matches_entry(text, entry):
            return entry
        for token in text.replace("=", " ").replace(",", " ").split():
            if _value_matches_entry(token.strip("'\";()[]{}"), entry):
                return entry
    return None


def filter_allowlisted_artifacts(artifacts: list[ForensicArtifact]) -> tuple[list[ForensicArtifact], int]:
    """Suppress false-positive IOC flags and alert rows matching configured organization allowlists."""
    entries = list_allowlist_entries()
    if not entries:
        return list(artifacts), 0

    kept: list[ForensicArtifact] = []
    suppressed = 0
    for art in artifacts:
        ioc_hit = any(_value_matches_entry(art.ioc_detected or "", e) for e in entries) if art.ioc_detected else False
        proc_hit = any(
            str(e.get("kind")) in ("process", "substring") and _value_matches_entry(art.details or "", e)
            for e in entries
        )
        if art.source_type in ("SIGMA_MATCH", "YARA_MATCH") and (ioc_hit or proc_hit or match_allowlist_text(art.details, entries)):
            suppressed += 1
            continue
        if ioc_hit or proc_hit:
            suppressed += 1
            kept.append(art.model_copy(update={"ioc_detected": None}))
        else:
            kept.append(art)
    return kept, suppressed
