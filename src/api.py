from __future__ import annotations

import os
import shutil
import sys
from typing import Any, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import BackgroundTasks, Body, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from src.agent.graph import build_forensic_graph
from src.collectors.host_scraper import collect_live_host_telemetry
from src.collectors.live_ingest import get_live_buffer, ingest_webhook_events
from src.collectors.watch_folder import scan_watch_folder
from src.db.case_manager import create_case, get_all_cases, get_case, update_case
from src.enrichment.threat_intel import enrich_iocs
from src.eval.adversary_emulation import run_adversary_emulation
from src.eval.benchmark import run_benchmark
from src.schema import ForensicArtifact

app = FastAPI(
    title="SENTINEL API",
    description="Self-Hosted Autonomous Multi-Agent DFIR Backend",
    version="3.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def run_analysis_task(
    case_id: str,
    file_paths: list[str],
    llm_model: str,
    vt_key: str,
    abuse_key: str,
    initial_artifacts: Optional[list[ForensicArtifact]] = None,
):
    """Background task to run the LangGraph pipeline on uploaded files or live-collected artifacts."""
    try:
        graph = build_forensic_graph()
        state_input = {
            "file_paths": file_paths,
            "llm_model": llm_model,
            "artifacts": list(initial_artifacts or []),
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
            for _, state_update in output.items():
                final_state.update(state_update)

        if vt_key or abuse_key:
            iocs = [a.ioc_detected for a in final_state.get("artifacts", []) if a.ioc_detected]
            final_state["threat_intel"] = enrich_iocs(iocs, vt_key, abuse_key)
        else:
            final_state["threat_intel"] = {}

        update_case(case_id, final_state)

    except Exception as e:
        print(f"Error in background task for case {case_id}: {e}")
    finally:
        for fp in file_paths:
            try:
                os.remove(fp)
            except OSError:
                pass


@app.post("/api/v1/analyze")
async def analyze_artifacts(
    background_tasks: BackgroundTasks,
    files: list[UploadFile] = File(...),
    llm_model: str = Form("llama3.1"),
    vt_key: Optional[str] = Form(""),
    abuse_key: Optional[str] = Form(""),
):
    """Uploads forensic artifacts and starts analysis asynchronously."""
    case_id = create_case(llm_model)

    os.makedirs("temp_api_uploads", exist_ok=True)
    file_paths = []

    for file in files:
        safe_name = os.path.basename(file.filename or "artifact.bin")
        fp = os.path.join("temp_api_uploads", f"{case_id}_{safe_name}")
        with open(fp, "wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
        file_paths.append(fp)

    background_tasks.add_task(run_analysis_task, case_id, file_paths, llm_model, vt_key or "", abuse_key or "")
    return {"status": "Analysis Started", "case_id": case_id}


@app.post("/api/v1/ingest/webhook")
async def ingest_webhook(
    background_tasks: BackgroundTasks,
    payload: Any = Body(...),
    auto_investigate: bool = False,
    llm_model: str = "llama3.1",
):
    """Ingest JSON security alerts/logs from SIEMs, EDR webhooks, or log shippers (FluentBit/Vector)."""
    if isinstance(payload, list):
        events = [p for p in payload if isinstance(p, dict)]
    elif isinstance(payload, dict) and isinstance(payload.get("events"), list):
        events = [p for p in payload["events"] if isinstance(p, dict)]
    elif isinstance(payload, dict):
        events = [payload]
    else:
        raise HTTPException(status_code=400, detail="Payload must be a JSON object, array, or {'events': [...]}")

    result = ingest_webhook_events(events)
    case_id = None
    if auto_investigate and result["artifacts"]:
        case_id = create_case(llm_model)
        arts = [ForensicArtifact(**a) for a in result["artifacts"]]
        background_tasks.add_task(run_analysis_task, case_id, [], llm_model, "", "", arts)

    return {**result, "case_id": case_id}


@app.post("/api/v1/live/scrape")
async def scrape_live_host(
    background_tasks: BackgroundTasks,
    include_processes: bool = True,
    include_sockets: bool = True,
    include_logs: bool = True,
    log_minutes: int = 15,
    auto_investigate: bool = False,
    llm_model: str = "llama3.1",
):
    """Scrape live process, network socket, and OS authentication telemetry from the host."""
    res = collect_live_host_telemetry(
        include_processes=include_processes,
        include_sockets=include_sockets,
        include_logs=include_logs,
        log_minutes=log_minutes,
    )
    case_id = None
    if auto_investigate and res["artifacts"]:
        case_id = create_case(llm_model)
        background_tasks.add_task(run_analysis_task, case_id, [], llm_model, "", "", res["artifacts"])

    return {
        "os_platform": res["os_platform"],
        "hostname": res["hostname"],
        "collected_at": res["collected_at"],
        "sources": res["sources"],
        "warnings": res["warnings"],
        "artifacts_count": len(res["artifacts"]),
        "artifacts": [a.model_dump() for a in res["artifacts"]],
        "case_id": case_id,
    }


@app.post("/api/v1/live/watch-scan")
def trigger_watch_scan(watch_dir: str = "watch_drop", auto_investigate: bool = False, llm_model: str = "llama3.1"):
    """Scan the watch directory for newly landed evidence files."""
    res = scan_watch_folder(watch_dir=watch_dir, auto_investigate=auto_investigate, llm_model=llm_model)
    return {
        "watch_dir": res["watch_dir"],
        "scanned_at": res["scanned_at"],
        "new_files": res["new_files"],
        "artifacts_count": len(res["artifacts"]),
        "sigma_hits": res["sigma_hits"],
        "case_id": res["case_id"],
    }


@app.get("/api/v1/live/telemetry")
def live_telemetry_feed(limit: int = 100):
    """Return recent live syslog and webhook events stored in the telemetry buffer."""
    items = get_live_buffer(limit=limit)
    return {"count": len(items), "events": items}


@app.get("/api/v1/cases")
def list_cases():
    """Returns all forensic cases from the database."""
    return get_all_cases()


@app.get("/api/v1/cases/{case_id}")
def get_case_details(case_id: str):
    """Returns the full forensic state for a specific case."""
    case = get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


@app.get("/api/v1/benchmark")
def benchmark_endpoint(use_rag: bool = True):
    """Run quantitative IOC/TTP/Causality benchmark across multi-domain cyber scenarios."""
    return run_benchmark(use_rag=use_rag)


@app.get("/api/v1/emulation")
def emulation_endpoint():
    """Run closed-loop Atomic-style adversary emulation and containment verification."""
    return run_adversary_emulation()


@app.get("/health")
def health_check():
    return {"status": "ok", "version": "3.0.0"}
