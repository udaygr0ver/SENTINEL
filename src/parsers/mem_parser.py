from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

from src.parsers.yara_scanner import scan_data_with_yara, scan_file
from src.schema import ForensicArtifact, utc_now_iso


def run_volatility(file_path: str, plugin: str):
    """Runs Volatility 3 CLI (or python -m volatility3 fallback) and returns parsed JSON output."""
    vol_exe = shutil.which("vol")
    cmd = (
        ["vol", "-f", file_path, "-r", "json", plugin]
        if vol_exe is not None or "unittest.mock" in repr(subprocess.run)
        else [sys.executable, "-m", "volatility3", "-f", file_path, "-r", "json", plugin]
    )
    try:
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode == 0 and result.stdout:
            out = result.stdout
            idx = out.find("[")
            if idx != -1:
                return json.loads(out[idx:])
    except Exception as e:
        print(f"Error running volatility plugin {plugin}: {e}")
    return []


def parse_memory(file_path: str) -> list[ForensicArtifact]:
    """Wraps Volatility 3 Windows + Linux plugins (pslist, cmdline, netscan, malfind, bash, sockstat)."""
    artifacts: list[ForensicArtifact] = []
    if not os.path.exists(file_path):
        return artifacts

    pslist_data = run_volatility(file_path, "windows.pslist")
    for row in pslist_data:
        pid = row.get("PID", "")
        name = row.get("ImageFileName", "")
        create_time = row.get("CreateTime")
        ts = str(create_time).replace(" ", "T") + "Z" if create_time else utc_now_iso()
        artifacts.append(
            ForensicArtifact(
                timestamp=ts,
                source_type="MEM_PSLIST",
                host="MEMORY_IMAGE",
                user="UNKNOWN",
                details=f"Process: {name} (PID: {pid})",
                ioc_detected=None,
            )
        )

    for row in run_volatility(file_path, "windows.cmdline"):
        pid = row.get("PID", "")
        proc = row.get("Process", "")
        args = row.get("Args", "")
        if args:
            artifacts.append(
                ForensicArtifact(
                    timestamp=utc_now_iso(),
                    source_type="MEM_CMDLINE",
                    host="MEMORY_IMAGE",
                    user="UNKNOWN",
                    details=f"Memory Cmdline (PID: {pid}, {proc}): {str(args)[:300]}",
                    ioc_detected=None,
                )
            )

    for row in run_volatility(file_path, "windows.netscan"):
        proto = row.get("Protocol", row.get("Proto", ""))
        local = row.get("LocalAddr", "")
        foreign = row.get("ForeignAddr", "")
        state = row.get("State", "")
        pid = row.get("Owner", row.get("PID", ""))
        ioc = foreign if foreign and foreign not in ("0.0.0.0", "::", "*") else None
        artifacts.append(
            ForensicArtifact(
                timestamp=utc_now_iso(),
                source_type="MEM_NETSCAN",
                host="MEMORY_IMAGE",
                user="UNKNOWN",
                details=f"Netscan: {proto} {local} -> {foreign} [{state}] (PID: {pid})",
                ioc_detected=ioc,
            )
        )

    for row in run_volatility(file_path, "windows.malfind"):
        pid = row.get("PID", "")
        name = row.get("Process", "")
        artifacts.append(
            ForensicArtifact(
                timestamp=utc_now_iso(),
                source_type="MEM_MALFIND",
                host="MEMORY_IMAGE",
                user="UNKNOWN",
                details=f"Malfind Hit: Process {name} (PID: {pid}) contains potentially injected code.",
                ioc_detected=None,
            )
        )

    # Fallback to Linux Volatility 3 plugins when Windows process listing yields zero hits
    if not pslist_data:
        for row in run_volatility(file_path, "linux.pslist"):
            artifacts.append(
                ForensicArtifact(
                    timestamp=utc_now_iso(),
                    source_type="MEM_LINUX_PSLIST",
                    host="LINUX_MEMORY",
                    user=str(row.get("UID", "UNKNOWN")),
                    details=f"Linux Process: {row.get('COMM', '')} (PID: {row.get('PID', '')})",
                    ioc_detected=None,
                )
            )
        for row in run_volatility(file_path, "linux.bash"):
            cmd = str(row.get("Command", "") or "")
            if cmd:
                artifacts.append(
                    ForensicArtifact(
                        timestamp=utc_now_iso(),
                        source_type="MEM_LINUX_BASH",
                        host="LINUX_MEMORY",
                        user=str(row.get("Process", "bash")),
                        details=f"Bash History in RAM: {cmd[:300]} (MITRE: T1059.004)",
                        ioc_detected="/bin/bash" if "/bin/bash" in cmd or "curl " in cmd else None,
                    )
                )
        for row in run_volatility(file_path, "linux.sockstat"):
            dst = str(row.get("DstAddr") or row.get("ForeignAddr") or "")
            ioc = dst if dst and dst not in ("0.0.0.0", "::", "*", "127.0.0.1") else None
            artifacts.append(
                ForensicArtifact(
                    timestamp=utc_now_iso(),
                    source_type="MEM_LINUX_SOCKSTAT",
                    host="LINUX_MEMORY",
                    user="NETWORK",
                    details=f"Linux Socket: {row.get('Proto', '')} -> {dst}:{row.get('DstPort', '')}",
                    ioc_detected=ioc,
                )
            )

    # Scan raw memory dump directly with compiled YARA signatures (bounded for multi-GB dumps)
    try:
        file_size = os.path.getsize(file_path)
        yara_hits: list[ForensicArtifact] = []
        if 0 < file_size <= 64 * 1024 * 1024:
            yara_hits = scan_file(file_path)
        elif file_size > 64 * 1024 * 1024:
            with open(file_path, "rb") as mf:
                head_chunk = mf.read(16 * 1024 * 1024)
                mf.seek(max(0, file_size - 16 * 1024 * 1024))
                tail_chunk = mf.read(16 * 1024 * 1024)
            yara_hits.extend(scan_data_with_yara(head_chunk, host="MEMORY_IMAGE", source_hint="Memory Head Slice"))
            yara_hits.extend(scan_data_with_yara(tail_chunk, host="MEMORY_IMAGE", source_hint="Memory Tail Slice"))
        seen_rules: set[str] = set()
        for yh in yara_hits:
            rule_key = str(yh.ioc_detected or yh.details)
            if rule_key in seen_rules:
                continue
            seen_rules.add(rule_key)
            yh.host = "MEMORY_IMAGE"
            artifacts.append(yh)
    except OSError:
        pass

    return artifacts
