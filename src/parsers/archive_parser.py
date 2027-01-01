from __future__ import annotations

import csv
import os
import tempfile
import zipfile

from src.parsers.binary_parser import parse_binary_artifact
from src.parsers.cloud_parser import parse_cloud_logs
from src.parsers.eml_parser import parse_eml
from src.parsers.enterprise_parser import parse_enterprise_logs
from src.parsers.evtx_parser import parse_evtx
from src.parsers.history_parser import parse_browser_history_sqlite, parse_shell_history
from src.parsers.linux_parser import parse_linux_logs
from src.parsers.mem_parser import parse_memory
from src.parsers.pcap_parser import parse_pcap
from src.schema import ForensicArtifact, utc_now_iso

_MAX_ZIP_FILES = 25
_MAX_ZIP_BYTES = 50 * 1024 * 1024


def parse_csv_logs(file_path: str, max_rows: int = 1000) -> list[ForensicArtifact]:
    """Normalize structured security/firewall/EDR CSV exports into ForensicArtifact objects."""
    artifacts: list[ForensicArtifact] = []
    if not os.path.exists(file_path):
        return artifacts
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore", newline="") as fh:
            reader = csv.DictReader(fh)
            for idx, row in enumerate(reader):
                if idx >= max_rows:
                    break
                lower_row = {str(k).strip().lower(): (v or "").strip() for k, v in row.items() if k}
                ts = (
                    lower_row.get("timestamp")
                    or lower_row.get("time")
                    or lower_row.get("event_time")
                    or utc_now_iso()
                )
                host = lower_row.get("host") or lower_row.get("hostname") or lower_row.get("computer") or "CSV_HOST"
                user = lower_row.get("user") or lower_row.get("username") or lower_row.get("actor") or "UNKNOWN"
                ioc = (
                    lower_row.get("ioc")
                    or lower_row.get("ioc_detected")
                    or lower_row.get("src_ip")
                    or lower_row.get("dst_ip")
                    or lower_row.get("ip")
                    or lower_row.get("sha256")
                    or None
                )
                details = lower_row.get("details") or lower_row.get("message") or " | ".join(
                    f"{k}={v}" for k, v in lower_row.items() if v
                )[:500]
                artifacts.append(
                    ForensicArtifact(
                        timestamp=ts,
                        source_type="CSV_LOG",
                        host=host,
                        user=user,
                        details=details,
                        ioc_detected=ioc or None,
                    )
                )
    except Exception as exc:
        print(f"Error parsing CSV {file_path}: {exc}")
    return artifacts


def parse_zip_bundle(file_path: str) -> list[ForensicArtifact]:
    """Safely unpack bounded DFIR ZIP bundles (preventing zip-slip & zip-bombs) and dispatch inner files."""
    if not os.path.exists(file_path) or not zipfile.is_zipfile(file_path):
        return []

    artifacts: list[ForensicArtifact] = []
    total_bytes = 0
    extracted_count = 0

    with tempfile.TemporaryDirectory(prefix="sentinel_zip_") as tmpdir:
        base_real = os.path.realpath(tmpdir)
        with zipfile.ZipFile(file_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                extracted_count += 1
                if extracted_count > _MAX_ZIP_FILES:
                    break
                total_bytes += max(0, info.file_size)
                if total_bytes > _MAX_ZIP_BYTES:
                    break
                dest_path = os.path.realpath(os.path.join(tmpdir, info.filename))
                if not dest_path.startswith(base_real + os.sep):
                    raise ValueError(f"Unsafe ZIP member path rejected: {info.filename}")
                if dest_path.lower().endswith(".zip"):
                    continue  # Avoid nested zip bombs
                os.makedirs(os.path.dirname(dest_path), exist_ok=True)
                with zf.open(info, "r") as src_f, open(dest_path, "wb") as out_f:
                    out_f.write(src_f.read())
                artifacts.extend(parse_forensic_path(dest_path, allow_zip=False))

    return artifacts


def parse_forensic_path(file_path: str, allow_zip: bool = True) -> list[ForensicArtifact]:
    """Shared forensic file router across uploaded captures, watch folder, ZIP bundles, and MCP server."""
    lower = file_path.lower()
    artifacts: list[ForensicArtifact] = []
    if lower.endswith(".zip") and allow_zip:
        artifacts.extend(parse_zip_bundle(file_path))
    elif lower.endswith(".evtx"):
        artifacts.extend(parse_evtx(file_path))
    elif lower.endswith((".pcap", ".pcapng", ".cap")):
        artifacts.extend(parse_pcap(file_path))
    elif lower.endswith((".raw", ".mem", ".vmem")):
        artifacts.extend(parse_memory(file_path))
    elif lower.endswith(".eml"):
        artifacts.extend(parse_eml(file_path))
    elif lower.endswith(".csv"):
        artifacts.extend(parse_csv_logs(file_path))
    elif lower.endswith((".log", ".audit")):
        artifacts.extend(parse_linux_logs(file_path))
        artifacts.extend(parse_enterprise_logs(file_path))
    elif lower.endswith((".json", ".jsonl")):
        artifacts.extend(parse_cloud_logs(file_path))
        artifacts.extend(parse_enterprise_logs(file_path))
    elif lower.endswith((".exe", ".dll", ".sys", ".elf", ".so", ".bin", ".dylib")):
        artifacts.extend(parse_binary_artifact(file_path))
    elif lower.endswith((".zsh_history", ".bash_history", ".history")):
        artifacts.extend(parse_shell_history(file_path))
    elif lower.endswith((".sqlite", ".db")) or os.path.basename(lower) in ("history", "places.sqlite"):
        artifacts.extend(parse_browser_history_sqlite(file_path))
    return artifacts
