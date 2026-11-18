from __future__ import annotations

import re
from typing import Iterable

_MITRE_ID_RE = re.compile(r"T\d{4}(?:\.\d{3})?")


def compute_prf(predicted: Iterable[str], ground_truth: Iterable[str]) -> dict[str, float]:
    """Compute Precision, Recall, and F1 between predicted and ground-truth sets."""
    pred_set = {str(p).strip() for p in predicted if p}
    gt_set = {str(g).strip() for g in ground_truth if g}

    if not pred_set and not gt_set:
        return {"precision": 1.0, "recall": 1.0, "f1": 1.0, "tp": 0, "fp": 0, "fn": 0}
    if not pred_set:
        return {"precision": 0.0, "recall": 0.0, "f1": 0.0, "tp": 0, "fp": 0, "fn": len(gt_set)}
    if not gt_set:
        return {"precision": 0.0, "recall": 1.0, "f1": 0.0, "tp": 0, "fp": len(pred_set), "fn": 0}

    tp = len(pred_set & gt_set)
    fp = len(pred_set - gt_set)
    fn = len(gt_set - pred_set)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "tp": tp,
        "fp": fp,
        "fn": fn,
    }


def extract_mitre_ids(artifacts: list, include_parent: bool = True) -> set[str]:
    """Extract MITRE ATT&CK technique IDs (and optionally base technique IDs) from artifacts."""
    found: set[str] = set()
    for art in artifacts:
        text = f"{getattr(art, 'details', '')} {getattr(art, 'ioc_detected', '') or ''}"
        for tid in _MITRE_ID_RE.findall(text):
            found.add(tid.upper())
            if include_parent and "." in tid:
                found.add(tid.split(".")[0].upper())
    return found


def compute_causality_fidelity(artifacts: list, expected_stage_keywords: list[list[str]]) -> float:
    """Measure what fraction of expected chronological attack stages are captured in order."""
    if not expected_stage_keywords:
        return 1.0

    # Sort artifacts lexicographically by ISO-8601 timestamp
    ordered = sorted(artifacts, key=lambda a: str(getattr(a, "timestamp", "")))
    stage_idx = 0
    for art in ordered:
        if stage_idx >= len(expected_stage_keywords):
            break
        blob = f"{getattr(art, 'source_type', '')} {getattr(art, 'details', '')} {getattr(art, 'ioc_detected', '') or ''}".lower()
        if any(kw.lower() in blob for kw in expected_stage_keywords[stage_idx]):
            stage_idx += 1

    return round(stage_idx / len(expected_stage_keywords), 4)
