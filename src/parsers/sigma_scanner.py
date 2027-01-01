from __future__ import annotations

import os
import re
from typing import Any
import uuid

import yaml

from src.schema import ForensicArtifact, get_custom_rules_dir, utc_now_iso

RULES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "rules", "sigma")


def validate_sigma_yaml(yaml_text: str) -> dict[str, Any]:
    """Validate Sigma YAML structure cleanly before saving or dry-run rule testing."""
    try:
        doc = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML syntax: {exc}") from exc
    if not isinstance(doc, dict) or not doc.get("title"):
        raise ValueError("Sigma rule must be a YAML mapping with a non-empty 'title'.")
    detection = doc.get("detection")
    if not isinstance(detection, dict) or not any(k != "condition" and isinstance(v, (dict, list)) for k, v in detection.items()):
        raise ValueError("Sigma rule must define a 'detection' block with at least one selection.")
    return doc


def load_sigma_rules(rules_dir: str | None = None, include_custom: bool = True) -> list[dict[str, Any]]:
    """Loads all YAML files from built-in Sigma rules directory and writable custom_rules/sigma."""
    dirs = [rules_dir] if rules_dir else [RULES_DIR]
    if rules_dir is None and include_custom:
        custom_dir = get_custom_rules_dir("sigma")
        if custom_dir not in dirs:
            dirs.append(custom_dir)

    rules: list[dict[str, Any]] = []
    for target_dir in dirs:
        if not target_dir or not os.path.exists(target_dir):
            continue
        for filename in sorted(os.listdir(target_dir)):
            if filename.endswith((".yml", ".yaml")):
                try:
                    with open(os.path.join(target_dir, filename), "r", encoding="utf-8") as f:
                        rule = yaml.safe_load(f)
                        if isinstance(rule, dict):
                            rules.append(rule)
                except Exception as e:
                    print(f"Error loading Sigma rule {filename}: {e}")
    return rules


def _match_value(haystack: str, needle: Any, modifier: str) -> bool:
    """Match a single Sigma pattern value against text using a Sigma field modifier."""
    if isinstance(needle, list):
        return any(_match_value(haystack, item, modifier) for item in needle)

    needle_str = str(needle)
    hay_lower = haystack.lower()
    nee_lower = needle_str.lower()

    if modifier == "re":
        return bool(re.search(needle_str, haystack, re.IGNORECASE))
    if modifier == "startswith":
        return hay_lower.startswith(nee_lower) or f" {nee_lower}" in hay_lower
    if modifier == "endswith":
        return hay_lower.endswith(nee_lower) or f"{nee_lower} " in hay_lower
    return nee_lower in hay_lower


def _match_selection_block(artifact: ForensicArtifact, selection: Any) -> bool:
    """Evaluate a single Sigma selection dict (or list of selection dicts) against an artifact."""
    if isinstance(selection, list):
        return any(_match_selection_block(artifact, item) for item in selection)
    if not isinstance(selection, dict) or not selection:
        return False

    extracted_event_id = artifact.source_type.split("_")[-1] if artifact.source_type.startswith("EVTX_") else None
    searchable_text = f"{artifact.source_type} {artifact.host or ''} {artifact.user or ''} {artifact.details} {artifact.ioc_detected or ''}"

    for key, value in selection.items():
        field_parts = key.split("|")
        field_name = field_parts[0]
        modifier = field_parts[1] if len(field_parts) > 1 else "contains"

        if field_name == "EventID":
            if extracted_event_id is None:
                return False
            expected_ids = [str(v) for v in (value if isinstance(value, list) else [value])]
            if extracted_event_id not in expected_ids:
                return False
        else:
            if not _match_value(searchable_text, value, modifier):
                return False

    return True


def _is_source_compatible(artifact: ForensicArtifact, rule: dict[str, Any]) -> bool:
    """Check whether an artifact's domain is compatible with the rule's logsource."""
    if artifact.source_type.startswith((
        "EVTX_", "LINUX_", "CLOUD_", "HOST_", "WEBHOOK_", "SYSLOG_",
        "K8S_", "ZEEK_", "IDP_", "SURICATA_", "OSQUERY_", "BINARY_",
    )):
        return True

    logsource = rule.get("logsource", {}) or {}
    category = str(logsource.get("category", "")).lower()
    product = str(logsource.get("product", "")).lower()

    if category in ("dns", "network", "network_connection", "proxy") or product in ("zeek", "linux", "aws", "azure", "gcp", "macos", "cloud"):
        return artifact.source_type.startswith((
            "PCAP_", "LINUX_", "CLOUD_", "HOST_", "WEBHOOK_", "SYSLOG_",
            "SURICATA_", "OSQUERY_", "BINARY_", "BROWSER_",
        ))
    return False


def evaluate_artifact_against_sigma(
    artifact: ForensicArtifact,
    rules: list[dict[str, Any]],
) -> list[ForensicArtifact]:
    """Evaluates a ForensicArtifact against loaded Sigma rules with modifier and multi-selection support."""
    matches: list[ForensicArtifact] = []
    if artifact.source_type == "SIGMA_MATCH":
        return matches

    for rule in rules:
        try:
            if not _is_source_compatible(artifact, rule):
                continue

            detection = rule.get("detection", {}) or {}
            condition = str(detection.get("condition", "selection")).strip().lower()
            selection_blocks = {
                k: v for k, v in detection.items()
                if k != "condition" and isinstance(v, (dict, list))
            }
            if not selection_blocks:
                continue

            if "1 of" in condition:
                is_match = any(_match_selection_block(artifact, blk) for blk in selection_blocks.values())
            elif "all of" in condition:
                is_match = all(_match_selection_block(artifact, blk) for blk in selection_blocks.values())
            elif condition in selection_blocks:
                is_match = _match_selection_block(artifact, selection_blocks[condition])
            else:
                sel = selection_blocks.get("selection")
                is_match = _match_selection_block(artifact, sel) if sel is not None else False

            if is_match:
                mitre_tags = [
                    t.replace("attack.", "").upper()
                    for t in rule.get("tags", [])
                    if isinstance(t, str) and t.startswith("attack.")
                ]
                mitre_str = ", ".join(mitre_tags) if mitre_tags else "Unknown"

                matches.append(
                    ForensicArtifact(
                        timestamp=artifact.timestamp or utc_now_iso(),
                        source_type="SIGMA_MATCH",
                        host=artifact.host,
                        user=artifact.user,
                        details=f"Sigma Rule Match: '{rule.get('title')}' - {rule.get('description')} (MITRE: {mitre_str})",
                        ioc_detected=rule.get("title"),
                    )
                )
        except Exception as e:
            print(f"Error evaluating Sigma rule {rule.get('title', 'Unknown')}: {e}")

    return matches


def scan_artifacts_with_sigma(
    artifacts: list[ForensicArtifact],
    extra_rules: list[dict[str, Any]] | None = None,
) -> list[ForensicArtifact]:
    """Takes a list of artifacts, loads rules (plus optional extra rules), and returns Sigma match artifacts."""
    rules = load_sigma_rules()
    if extra_rules:
        rules.extend(extra_rules)
    if not rules:
        return []

    new_artifacts: list[ForensicArtifact] = []
    for art in artifacts:
        new_artifacts.extend(evaluate_artifact_against_sigma(art, rules))

    return new_artifacts


def synthesize_sigma_rule_from_finding(
    indicator: str,
    source_type: str = "",
    details: str = "",
    title: str | None = None,
    mitre_id: str | None = None,
) -> dict[str, Any]:
    """Generate a validated Sigma YAML detection rule from a confirmed IOC or forensic finding."""
    clean_ind = (indicator or "").strip()
    if not clean_ind:
        raise ValueError("Indicator value is required to synthesize a Sigma rule.")

    src = (source_type or "").upper()
    if src.startswith(("PCAP_", "ZEEK_", "SURICATA_", "HOST_NETSTAT")):
        logsource = {"product": "zeek" if src.startswith("ZEEK_") else "generic", "category": "dns" if "DNS" in src else "network"}
    elif src.startswith(("LINUX_", "HOST_MACOS_", "HOST_PERSISTENCE", "HOST_SHELL_")):
        logsource = {"product": "linux" if not src.startswith("HOST_MACOS_") else "macos"}
    elif src.startswith("CLOUD_"):
        prod = "aws" if "AWS" in src else "azure" if "AZURE" in src else "gcp" if "GCP" in src else "cloud"
        logsource = {"product": prod}
    else:
        logsource = {"product": "windows", "category": "process_creation"}

    inferred_mitre = (mitre_id or "").strip()
    if not inferred_mitre and details:
        m = re.search(r"T\d{4}(?:\.\d{3})?", details)
        if m:
            inferred_mitre = m.group(0)

    slug = re.sub(r"[^a-z0-9]+", "_", clean_ind.lower()).strip("_")[:36] or "finding"
    rule_title = (title or f"SENTINEL Auto-Rule: {clean_ind[:60]}").strip()
    tags = [f"attack.{inferred_mitre.lower()}"] if inferred_mitre else ["attack.execution"]

    doc: dict[str, Any] = {
        "title": rule_title,
        "id": str(uuid.uuid4()),
        "status": "experimental",
        "author": "SENTINEL Rule Studio",
        "description": f"Synthesized Sigma detection targeting observed indicator '{clean_ind}' ({src or 'ARTIFACT'}).",
        "logsource": logsource,
        "detection": {
            "selection": {"Details|contains": clean_ind},
            "condition": "selection",
        },
        "level": "high",
        "tags": tags,
    }
    yaml_text = yaml.safe_dump(doc, sort_keys=False)
    validated = validate_sigma_yaml(yaml_text)
    return {
        "filename": f"synth_{slug}.yml",
        "rule_type": "sigma",
        "content": yaml_text,
        "rule": validated,
    }
