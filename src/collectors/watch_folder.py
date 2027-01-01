from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
from typing import Any

from src.agent.graph import build_forensic_graph
from src.agent.nodes import parser_node
from src.db.case_manager import create_case, update_case
from src.schema import SUPPORTED_FORENSIC_EXTENSIONS, get_default_llm_model, utc_now_iso

SUPPORTED_EXTENSIONS = SUPPORTED_FORENSIC_EXTENSIONS


def _file_fingerprint(file_path: str) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_state(state_file: str) -> dict[str, str]:
    if not os.path.exists(state_file):
        return {}
    try:
        with open(state_file, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_state(state_file: str, state: dict[str, str]) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(state_file)), exist_ok=True)
    with open(state_file, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)


def scan_watch_folder(
    watch_dir: str = "watch_drop",
    state_file: str | None = None,
    auto_investigate: bool = False,
    llm_model: str | None = None,
) -> dict[str, Any]:
    """Scan watch_dir for new/modified forensic artifacts, parse deterministically, and optionally invoke full AI triage."""
    selected_model = (llm_model or "").strip() or get_default_llm_model()
    os.makedirs(watch_dir, exist_ok=True)
    tracker_path = state_file or os.path.join(watch_dir, ".sentinel_watch_state.json")
    seen_hashes = _load_state(tracker_path)

    new_files: list[str] = []
    for root, _, filenames in os.walk(watch_dir):
        for name in sorted(filenames):
            if name.startswith(".") or not name.lower().endswith(SUPPORTED_EXTENSIONS):
                continue
            fp = os.path.join(root, name)
            digest = _file_fingerprint(fp)
            if seen_hashes.get(fp) != digest:
                new_files.append(fp)
                seen_hashes[fp] = digest

    if not new_files:
        return {
            "watch_dir": os.path.abspath(watch_dir),
            "scanned_at": utc_now_iso(),
            "new_files": [],
            "artifacts": [],
            "sigma_hits": 0,
            "case_id": None,
            "final_state": None,
        }

    # Deterministic ingest first
    parsed = parser_node({"file_paths": new_files, "llm_model": selected_model, "artifacts": []})
    artifacts = parsed["artifacts"]
    sigma_hits = sum(1 for a in artifacts if a.source_type == "SIGMA_MATCH")

    case_id: str | None = None
    final_state: dict[str, Any] | None = None

    if auto_investigate and artifacts:
        case_id = create_case(selected_model)
        graph = build_forensic_graph()
        state_input: dict[str, Any] = {
            "file_paths": [],
            "llm_model": selected_model,
            "artifacts": artifacts,
            "endpoint_summary": "",
            "network_summary": "",
            "memory_summary": "",
            "email_summary": "",
            "timeline": "",
            "report": "",
            "remediation_plan": "",
            "threat_hunt_queries": "",
            "jira_ticket": "",
        }
        final_state = dict(state_input)
        for output in graph.stream(state_input):
            for _, upd in output.items():
                final_state.update(upd)
        final_state["threat_intel"] = {}
        update_case(case_id, final_state)

    _save_state(tracker_path, seen_hashes)
    return {
        "watch_dir": os.path.abspath(watch_dir),
        "scanned_at": utc_now_iso(),
        "new_files": new_files,
        "artifacts": artifacts,
        "sigma_hits": sigma_hits,
        "case_id": case_id,
        "final_state": final_state,
    }


def run_watch_daemon(
    watch_dir: str = "watch_drop",
    interval_seconds: int = 10,
    auto_investigate: bool = True,
    llm_model: str | None = None,
) -> None:
    """Continuously poll watch_dir on a fixed interval until interrupted."""
    selected_model = (llm_model or "").strip() or get_default_llm_model()
    print(f"🛰️ Watching {os.path.abspath(watch_dir)} every {interval_seconds}s (auto_investigate={auto_investigate})")
    try:
        while True:
            res = scan_watch_folder(
                watch_dir=watch_dir,
                auto_investigate=auto_investigate,
                llm_model=selected_model,
            )
            if res["new_files"]:
                print(
                    f"[{res['scanned_at']}] Ingested {len(res['new_files'])} files "
                    f"({len(res['artifacts'])} artifacts, {res['sigma_hits']} Sigma hits, case={res['case_id']})"
                )
            time.sleep(interval_seconds)
    except KeyboardInterrupt:
        print("Watch daemon stopped.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SENTINEL Watch-Folder Auto-Ingest Collector")
    parser.add_argument("--dir", default="watch_drop", help="Directory to watch for forensic files")
    parser.add_argument("--interval", type=int, default=10, help="Polling interval in seconds")
    parser.add_argument("--once", action="store_true", help="Run a single scan and exit")
    parser.add_argument("--auto-investigate", action="store_true", help="Trigger full Ollama LLM pipeline for new files")
    parser.add_argument("--model", default=get_default_llm_model(), help="Ollama model name")
    args = parser.parse_args()

    if args.once:
        out = scan_watch_folder(args.dir, auto_investigate=args.auto_investigate, llm_model=args.model)
        print(json.dumps({
            "watch_dir": out["watch_dir"],
            "new_files": out["new_files"],
            "artifacts_count": len(out["artifacts"]),
            "sigma_hits": out["sigma_hits"],
            "case_id": out["case_id"],
        }, indent=2))
    else:
        run_watch_daemon(args.dir, args.interval, args.auto_investigate, args.model)
