from __future__ import annotations

import os
import re

import yara

from src.schema import ForensicArtifact, get_custom_rules_dir, utc_now_iso

RULES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "rules", "yara")


def _collect_yara_filepaths(include_custom: bool = True) -> dict[str, str]:
    filepaths: dict[str, str] = {}
    dirs = [("builtin", RULES_DIR)]
    if include_custom:
        dirs.append(("custom", get_custom_rules_dir("yara")))
    for prefix, d in dirs:
        if not os.path.exists(d):
            continue
        for filename in sorted(os.listdir(d)):
            if filename.endswith((".yar", ".yara")):
                filepaths[f"{prefix}_{filename}"] = os.path.join(d, filename)
    return filepaths


def get_compiled_rules(include_custom: bool = True):
    """Compile built-in and custom YARA rule files from rules/yara and data/custom_rules/yara."""
    filepaths = _collect_yara_filepaths(include_custom=include_custom)
    if not filepaths:
        return None
    try:
        return yara.compile(filepaths=filepaths)
    except Exception as e:
        print(f"Error compiling YARA rules: {e}")
        return None


def validate_yara_source(source: str) -> list[str]:
    """Compile YARA source in memory to verify syntax and return declared rule identifiers."""
    text = (source or "").strip()
    if not text:
        raise ValueError("YARA rule source cannot be empty.")
    try:
        yara.compile(source=text)
    except yara.Error as exc:
        raise ValueError(f"Invalid YARA syntax: {exc}") from exc
    return re.findall(r"^\s*rule\s+([A-Za-z0-9_]+)", text, re.M) or ["custom_rule"]


def _matches_to_artifacts(matches, host: str = "SCAN", user: str = "SYSTEM", context: str = "") -> list[ForensicArtifact]:
    out: list[ForensicArtifact] = []
    suffix = f" [{context}]" if context else ""
    for match in matches:
        meta_desc = match.meta.get("description", "No description")
        mitre = match.meta.get("mitre", "Unknown")
        out.append(
            ForensicArtifact(
                timestamp=utc_now_iso(),
                source_type="YARA_MATCH",
                host=host,
                user=user,
                details=f"YARA Rule '{match.rule}' matched{suffix}: {meta_desc} (MITRE: {mitre})",
                ioc_detected=match.rule,
            )
        )
    return out


def scan_file(file_path: str) -> list[ForensicArtifact]:
    """Scans a file against compiled YARA rules and returns ForensicArtifacts."""
    if not os.path.exists(file_path):
        return []
    rules = get_compiled_rules()
    if not rules:
        return []
    try:
        return _matches_to_artifacts(rules.match(file_path))
    except Exception as e:
        print(f"Error matching YARA rules on {file_path}: {e}")
        return []


def scan_data_with_yara(
    raw_data: bytes | str,
    host: str = "MEM_PAYLOAD",
    user: str = "SYSTEM",
    source_hint: str = "Decoded Payload",
    custom_source: str | None = None,
) -> list[ForensicArtifact]:
    """Scan decoded command strings or live telemetry bytes in memory using compiled YARA rules."""
    payload = raw_data.encode("utf-8", errors="ignore") if isinstance(raw_data, str) else raw_data
    if not payload:
        return []
    try:
        rules = yara.compile(source=custom_source) if custom_source else get_compiled_rules()
        if not rules:
            return []
        matches = rules.match(data=payload)
        return _matches_to_artifacts(matches, host=host or "SCAN", user=user or "SYSTEM", context=source_hint)
    except Exception as e:
        print(f"Error in-memory YARA scan: {e}")
        return []
