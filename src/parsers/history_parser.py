from __future__ import annotations

from datetime import datetime, timezone
import os
import re
import sqlite3
from urllib.parse import urlparse

from src.schema import ForensicArtifact, unix_to_iso, utc_now_iso

_ZSH_EXT_RE = re.compile(r"^:\s*(\d{9,12}):\d+;(.*)$")
_BASH_TS_RE = re.compile(r"^#(\d{9,12})$")
_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_IPV4_RE = re.compile(
    r"(?<![\d.])((?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3})(?![\d.])"
)
_SUSPICIOUS_CMD_RE = re.compile(
    r"(?:\b(?:curl|wget)\s+.*(?:\|\s*(?:sh|bash|python)|-o\s+/tmp)|/dev/tcp/|\bnc(?:at)?\s+.*-e|\bbash\s+-i\b"
    r"|base64\s+-d|chmod\s+\+x\s+/tmp|\bpython[23]?\s+-c\s+|powershell|aws\s+sts|scp\s+)",
    re.IGNORECASE,
)
_RISKY_DL_EXTS = (".exe", ".dll", ".msi", ".ps1", ".bat", ".sh", ".dmg", ".pkg", ".zip", ".7z", ".elf", ".bin")
_SAFE_URL_HOSTS = {"localhost", "127.0.0.1", "github.com", "pypi.org", "npmjs.org", "google.com"}


def _webkit_to_iso(webkit_us: int | float | None) -> str:
    try:
        val = int(webkit_us or 0)
        if val <= 0:
            return utc_now_iso()
        epoch = (val / 1_000_000.0) - 11644473600.0
        if 0 < epoch < 4102444800:
            return unix_to_iso(epoch)
    except Exception:
        pass
    return utc_now_iso()


def _prtime_to_iso(pr_us: int | float | None) -> str:
    try:
        val = int(pr_us or 0)
        if val <= 0:
            return utc_now_iso()
        epoch = val / 1_000_000.0
        if 0 < epoch < 4102444800:
            return unix_to_iso(epoch)
    except Exception:
        pass
    return utc_now_iso()


def _extract_cmd_ioc(cmd: str) -> str | None:
    m_url = _URL_RE.search(cmd)
    if m_url:
        url = m_url.group(0).rstrip(".,;)")
        host = (urlparse(url).hostname or "").lower()
        if host and host not in ("127.0.0.1", "localhost"):
            return url
    for ip in _IPV4_RE.findall(cmd):
        if ip not in ("127.0.0.1", "0.0.0.0"):
            return ip
    if _SUSPICIOUS_CMD_RE.search(cmd):
        return cmd.split()[0]
    return None


def parse_shell_history_text(content: str, hostname: str = "LOCAL_HOST", username: str = "UNKNOWN", max_rows: int = 300) -> list[ForensicArtifact]:
    """Parse zsh/bash shell history text into prioritized HOST_SHELL_HISTORY ForensicArtifacts."""
    artifacts: list[ForensicArtifact] = []
    pending_ts: str | None = None
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m_bash_ts = _BASH_TS_RE.match(line)
        if m_bash_ts:
            try:
                pending_ts = unix_to_iso(int(m_bash_ts.group(1)))
            except Exception:
                pending_ts = utc_now_iso()
            continue

        ts = pending_ts or utc_now_iso()
        pending_ts = None
        cmd = line
        m_zsh = _ZSH_EXT_RE.match(line)
        if m_zsh:
            try:
                ts = unix_to_iso(int(m_zsh.group(1)))
            except Exception:
                ts = utc_now_iso()
            cmd = m_zsh.group(2).strip()

        if not cmd:
            continue
        ioc = _extract_cmd_ioc(cmd)
        mitre = " (MITRE: T1059.004)" if (ioc or _SUSPICIOUS_CMD_RE.search(cmd)) else ""
        artifacts.append(
            ForensicArtifact(
                timestamp=ts,
                source_type="HOST_SHELL_HISTORY",
                host=hostname,
                user=username,
                details=f"Shell Command: {cmd[:320]}{mitre}",
                ioc_detected=ioc,
            )
        )

    flagged = [a for a in artifacts if a.ioc_detected]
    normal = [a for a in artifacts if not a.ioc_detected]
    return (flagged + normal)[:max_rows]


def parse_shell_history(file_path: str, max_rows: int = 300) -> list[ForensicArtifact]:
    """Parse an exported .zsh_history, .bash_history, or .history file into ForensicArtifacts."""
    if not os.path.exists(file_path):
        return []
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        text = f.read()
    host = os.path.basename(file_path)
    return parse_shell_history_text(text, hostname=host, max_rows=max_rows)


def _is_suspicious_url_or_download(url: str, target_path: str = "") -> str | None:
    low_target = target_path.lower()
    low_url = url.lower()
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if any(low_target.endswith(ext) or low_url.split("?")[0].endswith(ext) for ext in _RISKY_DL_EXTS):
        return url or target_path
    if host and _IPV4_RE.fullmatch(host) and host not in ("127.0.0.1", "0.0.0.0"):
        return url
    if any(k in low_url for k in ("/payload", "/dropper", "/beacon", "login-verify", "update-flash")):
        return url
    return None


def parse_browser_history_sqlite(file_path: str, max_rows: int = 300) -> list[ForensicArtifact]:
    """Parse Chromium/Edge History or Firefox places.sqlite read-only into BROWSER_HISTORY/BROWSER_DOWNLOAD artifacts."""
    if not os.path.exists(file_path) or os.path.isdir(file_path):
        return []
    artifacts: list[ForensicArtifact] = []
    conn: sqlite3.Connection | None = None
    try:
        abs_fp = os.path.abspath(file_path)
        conn = sqlite3.connect(f"file:{abs_fp}?mode=ro", uri=True, timeout=5.0)
        conn.row_factory = sqlite3.Row
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }

        if "urls" in tables:
            for row in conn.execute(
                "SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT ?",
                (max_rows,),
            ).fetchall():
                url = str(row["url"] or "")
                title = str(row["title"] or "")
                ioc = _is_suspicious_url_or_download(url)
                artifacts.append(
                    ForensicArtifact(
                        timestamp=_webkit_to_iso(row["last_visit_time"]),
                        source_type="BROWSER_HISTORY",
                        host="BROWSER_SQLITE",
                        user="BROWSER_PROFILE",
                        details=f"Visited URL (count={row['visit_count']}): {url[:220]} | Title: {title[:100]}",
                        ioc_detected=ioc,
                    )
                )

        if "downloads" in tables:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(downloads)").fetchall()}
            dl_sql = "SELECT id, target_path, tab_url, start_time FROM downloads ORDER BY start_time DESC LIMIT ?"
            if "current_path" in cols and "target_path" not in cols:
                dl_sql = "SELECT id, current_path AS target_path, tab_url, start_time FROM downloads ORDER BY start_time DESC LIMIT ?"
            dl_rows = conn.execute(dl_sql, (max_rows,)).fetchall()
            url_map: dict[int, str] = {}
            if "downloads_url_chains" in tables:
                for urow in conn.execute("SELECT id, url FROM downloads_url_chains").fetchall():
                    url_map[int(urow["id"])] = str(urow["url"] or "")
            for row in dl_rows:
                dl_id = int(row["id"])
                target = str(row["target_path"] or "")
                src_url = url_map.get(dl_id) or str(row["tab_url"] or "")
                ioc = _is_suspicious_url_or_download(src_url, target)
                mitre = " (MITRE: T1105)" if ioc else ""
                artifacts.append(
                    ForensicArtifact(
                        timestamp=_webkit_to_iso(row["start_time"]),
                        source_type="BROWSER_DOWNLOAD",
                        host="BROWSER_SQLITE",
                        user="BROWSER_PROFILE",
                        details=f"Browser Download: {target} from {src_url[:200]}{mitre}",
                        ioc_detected=ioc,
                    )
                )

        if "moz_places" in tables:
            for row in conn.execute(
                "SELECT url, title, visit_count, last_visit_date FROM moz_places ORDER BY last_visit_date DESC LIMIT ?",
                (max_rows,),
            ).fetchall():
                url = str(row["url"] or "")
                title = str(row["title"] or "")
                ioc = _is_suspicious_url_or_download(url)
                artifacts.append(
                    ForensicArtifact(
                        timestamp=_prtime_to_iso(row["last_visit_date"]),
                        source_type="BROWSER_HISTORY",
                        host="FIREFOX_SQLITE",
                        user="BROWSER_PROFILE",
                        details=f"Firefox Visit (count={row['visit_count']}): {url[:220]} | Title: {title[:100]}",
                        ioc_detected=ioc,
                    )
                )
    except Exception:
        return []
    finally:
        if conn is not None:
            conn.close()

    flagged = [a for a in artifacts if a.ioc_detected]
    normal = [a for a in artifacts if not a.ioc_detected]
    return (flagged + normal)[:max_rows]
