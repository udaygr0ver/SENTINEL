from __future__ import annotations

import csv
import io
import json
import os
import re
import time
import uuid
from typing import Any

import requests

from src.db.case_manager import get_db_connection
from src.schema import utc_now_iso

_STIX_PATTERN_VALUE_RE = re.compile(r"=\s*'([^']+)'")


def _cache_ttl_seconds() -> int:
    try:
        return max(0, int(os.environ.get("SENTINEL_INTEL_CACHE_TTL", "86400")))
    except ValueError:
        return 86400


def init_intel_tables() -> None:
    """Create persistent SQLite IOC lookup cache and air-gapped offline threat-feed tables."""
    conn = get_db_connection()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ioc_intel_cache (
            cache_key TEXT PRIMARY KEY,
            response_json TEXT NOT NULL,
            cached_at_epoch REAL NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS offline_iocs (
            id TEXT PRIMARY KEY,
            indicator TEXT NOT NULL,
            feed_name TEXT NOT NULL,
            threat_type TEXT,
            confidence INTEGER DEFAULT 80,
            added_at TEXT NOT NULL,
            UNIQUE(indicator, feed_name)
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_offline_iocs_indicator ON offline_iocs(indicator)")
    conn.commit()
    conn.close()


def is_ip(ioc: str) -> bool:
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ioc))


def is_hash(ioc: str) -> bool:
    return bool(re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", ioc))


def _get_cached_intel(cache_key: str) -> dict[str, Any] | None:
    ttl = _cache_ttl_seconds()
    if ttl <= 0:
        return None
    init_intel_tables()
    conn = get_db_connection()
    row = conn.execute(
        "SELECT response_json, cached_at_epoch FROM ioc_intel_cache WHERE cache_key = ?",
        (cache_key,),
    ).fetchone()
    conn.close()
    if not row:
        return None
    if (time.time() - float(row["cached_at_epoch"])) > ttl:
        return None
    try:
        data = json.loads(row["response_json"])
        if isinstance(data, dict):
            data["cached"] = True
            return data
    except json.JSONDecodeError:
        pass
    return None


def _set_cached_intel(cache_key: str, payload: dict[str, Any]) -> None:
    if _cache_ttl_seconds() <= 0:
        return
    # Avoid poisoning cache on transient network/HTTP errors except deterministic "Not Found".
    err = str(payload.get("error") or "")
    if err and err != "Not Found on VT":
        return
    init_intel_tables()
    clean_payload = {k: v for k, v in payload.items() if k != "cached"}
    conn = get_db_connection()
    conn.execute(
        "INSERT OR REPLACE INTO ioc_intel_cache (cache_key, response_json, cached_at_epoch) VALUES (?, ?, ?)",
        (cache_key, json.dumps(clean_payload), time.time()),
    )
    conn.commit()
    conn.close()


def _extract_feed_records(raw_content: str, fmt: str = "auto") -> list[tuple[str, str, int]]:
    """Parse JSON/STIX, CSV, or plain newline feed text into (indicator, threat_type, confidence) tuples."""
    text = (raw_content or "").strip()
    if not text:
        return []
    resolved = fmt.strip().lower()
    if resolved == "auto":
        if text.startswith(("{", "[")):
            resolved = "json"
        elif "," in text.splitlines()[0]:
            resolved = "csv"
        else:
            resolved = "lines"

    records: list[tuple[str, str, int]] = []
    if resolved == "json":
        parsed = json.loads(text)
        items = parsed.get("objects", []) if isinstance(parsed, dict) and "objects" in parsed else parsed
        if isinstance(parsed, dict) and not isinstance(items, list):
            items = [parsed]
        if not isinstance(items, list):
            raise ValueError("JSON feed must be an array, STIX 2.1 bundle, or object.")
        for item in items:
            if isinstance(item, str) and item.strip():
                records.append((item.strip(), "Offline Feed", 80))
            elif isinstance(item, dict):
                if item.get("type") == "indicator" and item.get("pattern"):
                    m = _STIX_PATTERN_VALUE_RE.search(str(item["pattern"]))
                    if m:
                        records.append((m.group(1).strip(), str(item.get("name") or "STIX Indicator"), 85))
                    continue
                ind = str(item.get("indicator") or item.get("ioc") or item.get("value") or "").strip()
                if ind:
                    tt = str(item.get("threat_type") or item.get("malware") or item.get("label") or "Offline Feed")
                    conf = int(item.get("confidence") or 80)
                    records.append((ind, tt, max(0, min(conf, 100))))
        return records

    if resolved == "csv":
        filtered_lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
        reader = csv.reader(io.StringIO("\n".join(filtered_lines)))
        for idx, row in enumerate(reader):
            if not row:
                continue
            first = row[0].strip()
            if idx == 0 and first.lower() in ("indicator", "ioc", "ip", "domain", "hash"):
                continue
            if first:
                tt = row[1].strip() if len(row) > 1 and row[1].strip() else "CSV Threat Feed"
                try:
                    conf = int(row[2].strip()) if len(row) > 2 and row[2].strip() else 80
                except ValueError:
                    conf = 80
                records.append((first, tt, max(0, min(conf, 100))))
        return records

    for line in text.splitlines():
        clean = line.strip()
        if clean and not clean.startswith("#"):
            records.append((clean.split()[0], "Offline Blocklist", 80))
    return records


def import_offline_feed(feed_name: str, raw_content: str, fmt: str = "auto") -> dict[str, Any]:
    """Import air-gapped threat indicators from JSON/STIX, CSV, or line lists into SQLite."""
    init_intel_tables()
    fname = (feed_name or "").strip()
    if not fname:
        raise ValueError("Feed name is required.")
    records = _extract_feed_records(raw_content, fmt=fmt)
    if not records:
        raise ValueError("No valid indicators found in uploaded feed.")

    now = utc_now_iso()
    conn = get_db_connection()
    imported = 0
    for ind, threat_type, confidence in records:
        conn.execute(
            """
            INSERT OR REPLACE INTO offline_iocs (id, indicator, feed_name, threat_type, confidence, added_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (str(uuid.uuid4()), ind.lower(), fname, threat_type[:120], confidence, now),
        )
        imported += 1
    conn.commit()
    conn.close()
    return {"feed_name": fname, "imported": imported, "added_at": now}


def list_offline_feeds() -> list[dict[str, Any]]:
    """Summarize installed offline air-gapped threat feeds."""
    init_intel_tables()
    conn = get_db_connection()
    rows = conn.execute(
        """
        SELECT feed_name, COUNT(*) AS indicator_count, MAX(added_at) AS last_added
        FROM offline_iocs
        GROUP BY feed_name
        ORDER BY last_added DESC
        """
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def delete_offline_feed(feed_name: str) -> int:
    """Delete all indicators belonging to a named offline threat feed."""
    init_intel_tables()
    conn = get_db_connection()
    cur = conn.execute("DELETE FROM offline_iocs WHERE feed_name = ?", (feed_name,))
    removed = cur.rowcount
    conn.commit()
    conn.close()
    return removed


def lookup_offline_ioc(ioc: str) -> list[dict[str, Any]]:
    """Query locally cached offline threat feeds without network egress."""
    val = (ioc or "").strip().lower()
    if not val:
        return []
    init_intel_tables()
    conn = get_db_connection()
    rows = conn.execute(
        "SELECT indicator, feed_name, threat_type, confidence, added_at FROM offline_iocs WHERE indicator = ?",
        (val,),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def query_virustotal(ioc: str, api_key: str, use_cache: bool = True) -> dict:
    """Queries VirusTotal for IP, Domain, or Hash reputation with SQLite TTL caching."""
    if not api_key:
        return {"error": "No API Key"}

    cache_key = f"vt:{ioc.strip().lower()}"
    if use_cache:
        cached = _get_cached_intel(cache_key)
        if cached is not None:
            return cached

    if is_ip(ioc):
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
    elif is_hash(ioc):
        url = f"https://www.virustotal.com/api/v3/files/{ioc}"
    else:
        url = f"https://www.virustotal.com/api/v3/domains/{ioc}"

    headers = {"x-apikey": api_key}
    try:
        response = requests.get(url, headers=headers, timeout=5)
        if response.status_code == 200:
            data = response.json()
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            out = {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "link": f"https://www.virustotal.com/gui/search/{ioc}",
            }
            if use_cache:
                _set_cached_intel(cache_key, out)
            return out
        if response.status_code == 404:
            out = {"error": "Not Found on VT"}
            if use_cache:
                _set_cached_intel(cache_key, out)
            return out
        return {"error": f"API Error: {response.status_code}"}
    except Exception as e:
        return {"error": str(e)}


def query_abuseipdb(ioc: str, api_key: str, use_cache: bool = True) -> dict:
    """Queries AbuseIPDB (IPs only) with SQLite TTL caching."""
    if not api_key:
        return {"error": "No API Key"}
    if not is_ip(ioc):
        return {"error": "Not an IP"}

    cache_key = f"abuse:{ioc.strip().lower()}"
    if use_cache:
        cached = _get_cached_intel(cache_key)
        if cached is not None:
            return cached

    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Accept": "application/json", "Key": api_key}
    params = {"ipAddress": ioc, "maxAgeInDays": "90"}

    try:
        response = requests.get(url, headers=headers, params=params, timeout=5)
        if response.status_code == 200:
            data = response.json()
            score = data.get("data", {}).get("abuseConfidenceScore", 0)
            out = {
                "confidence_score": score,
                "total_reports": data.get("data", {}).get("totalReports", 0),
                "link": f"https://www.abuseipdb.com/check/{ioc}",
            }
            if use_cache:
                _set_cached_intel(cache_key, out)
            return out
        return {"error": f"API Error: {response.status_code}"}
    except Exception as e:
        return {"error": str(e)}


def enrich_iocs(iocs: list, vt_key: str = "", abuse_key: str = "", use_cache: bool = True) -> dict[str, dict]:
    """Enrich unique IOCs against local offline feeds and opt-in cached VT/AbuseIPDB clients."""
    results: dict[str, dict] = {}
    for ioc in set(iocs):
        if not ioc or ioc in ("UNKNOWN", "SCAN"):
            continue
        offline_hits = lookup_offline_ioc(ioc)
        has_remote_keys = bool(vt_key or (abuse_key and is_ip(ioc)))
        if not offline_hits and not has_remote_keys:
            continue
        results[ioc] = {
            "offline_feeds": offline_hits or None,
            "virustotal": query_virustotal(ioc, vt_key, use_cache=use_cache) if vt_key else None,
            "abuseipdb": query_abuseipdb(ioc, abuse_key, use_cache=use_cache) if abuse_key and is_ip(ioc) else None,
        }
    return results


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="SENTINEL Air-Gapped Threat Feed Manager")
    parser.add_argument("--import-file", help="Path to local JSON/STIX/CSV/lines IOC feed file")
    parser.add_argument("--feed-name", default="Custom-Offline-Feed", help="Logical feed name")
    parser.add_argument("--fmt", default="auto", choices=["auto", "json", "csv", "lines"])
    parser.add_argument("--list", action="store_true", help="List installed offline feeds")
    args = parser.parse_args()

    if args.import_file:
        with open(args.import_file, "r", encoding="utf-8") as fh:
            res = import_offline_feed(args.feed_name, fh.read(), fmt=args.fmt)
        print(json.dumps(res, indent=2))
    elif args.list:
        print(json.dumps(list_offline_feeds(), indent=2))

