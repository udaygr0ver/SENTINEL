from __future__ import annotations

from contextlib import asynccontextmanager
import asyncio
from collections import defaultdict, deque
import glob
import hashlib
import hmac
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
from typing import Any, Optional

import requests
import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import BackgroundTasks, Body, FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from src.agent.copilot import answer_case_question
from src.agent.graph import build_forensic_graph
from src.agent.nodes import parser_node, verify_narrative_grounding
from src.collectors.cloud_collector import (
    collect_aws_cloudtrail,
    collect_azure_activity_logs,
    collect_gcp_audit_logs,
    collect_oci_audit_logs,
)
from src.collectors.cloud_sso import (
    detect_local_cloud_sso,
    poll_cloud_sso,
    resolve_aws_credentials_from_sso_or_local,
    resolve_azure_token_from_sso_or_local,
    resolve_gcp_token_and_project,
    resolve_oci_profile_config,
    start_cloud_sso,
)
from src.collectors.host_scraper import collect_live_host_telemetry
from src.collectors.live_ingest import (
    SyslogTCPReceiver,
    SyslogUDPReceiver,
    clear_live_buffer,
    get_burst_config,
    get_live_buffer,
    ingest_webhook_events,
    init_live_tables,
    set_burst_escalation_callback,
    update_burst_config,
)
from src.collectors.scheduler import (
    ScheduleMonitor,
    create_schedule,
    delete_schedule,
    execute_schedule,
    get_schedule,
    list_schedules,
    update_schedule,
)
from src.collectors.ssh_collector import collect_remote_ssh_batch, collect_remote_ssh_telemetry
from src.collectors.watch_folder import scan_watch_folder
from src.collectors.winrm_collector import collect_remote_winrm_telemetry
from src.db.allowlist import (
    add_allowlist_entry,
    delete_allowlist_entry,
    init_allowlist_table,
    list_allowlist_entries,
)
from src.db.audit_auth import (
    authenticate_headers,
    get_audit_logs,
    init_audit_table,
    is_auth_enabled,
    record_audit_event,
)
from src.db.case_manager import (
    apply_case_retention,
    cleanup_stale_cases,
    append_copilot_turn,
    create_case,
    delete_case,
    diff_cases,
    fail_case,
    get_all_cases,
    get_case,
    get_cases_analytics,
    mark_case_in_progress,
    record_case_ingest_hashes,
    save_case_checkpoint,
    search_iocs_across_cases,
    update_case,
    update_case_threat_intel,
    update_case_triage,
)
from src.enrichment.threat_intel import (
    delete_offline_feed,
    enrich_iocs,
    import_offline_feed,
    init_intel_tables,
    list_offline_feeds,
)
from src.eval.adversary_emulation import run_adversary_emulation
from src.eval.benchmark import run_benchmark
from src.kb.ingest_mitre import get_kb_stats, ingest_stix_bundle
from src.kb.retriever import clear_mitre_cache, get_mitre_mapping
from src.mcp_server import handle_mcp_request
from src.parsers.sigma_scanner import (
    evaluate_artifact_against_sigma,
    scan_artifacts_with_sigma,
    synthesize_sigma_rule_from_finding,
    validate_sigma_yaml,
)
from src.parsers.yara_scanner import scan_data_with_yara, validate_yara_source
from src.reporting.custody_exporter import (
    build_chain_of_custody_zip,
    generate_attack_navigator_layer,
    generate_sarif_report,
)
from src.reporting.graph_analytics import compute_attack_graph_metrics
from src.reporting.soar_dispatcher import _validate_webhook_url, dispatch_soar_action
from src.reporting.stix_exporter import (
    build_taxii_collections,
    build_taxii_discovery,
    build_taxii_objects_envelope,
    generate_stix_bundle,
)
from src.schema import ForensicArtifact, get_custom_rules_dir, get_default_llm_model, utc_now_iso
from src.worker import JobDispatcher, list_jobs

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND_DIST = os.path.join(ROOT_DIR, "frontend", "dist")


_DISPATCHER = JobDispatcher(max_workers=int(os.environ.get("SENTINEL_WORKER_THREADS", "4")))


def _enqueue_analysis(
    case_id: str,
    file_paths: list[str],
    llm_model: str,
    vt_key: str = "",
    abuse_key: str = "",
    initial_artifacts: Optional[list[ForensicArtifact]] = None,
    fast_mode: bool = False,
    initial_state: Optional[dict[str, Any]] = None,
    skip_nodes: Optional[list[str]] = None,
) -> str:
    payload = {
        "file_paths": file_paths,
        "llm_model": llm_model,
        "vt_key": vt_key,
        "abuse_key": abuse_key,
        "initial_artifacts": [a.model_dump() for a in (initial_artifacts or [])],
        "fast_mode": fast_mode,
        "initial_state": initial_state or {},
        "skip_nodes": list(skip_nodes or []),
    }
    return _DISPATCHER.submit(
        case_id,
        payload,
        run_analysis_task,
        case_id,
        file_paths,
        llm_model,
        vt_key,
        abuse_key,
        initial_artifacts,
        fast_mode,
        initial_state,
        skip_nodes,
    )


def _launch_scheduled_case(model: str, arts: list[ForensicArtifact], fast_mode: bool = False) -> str:
    cid = create_case(model)
    _enqueue_analysis(cid, [], model, "", "", arts, fast_mode=fast_mode)
    return cid


_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: dict[str, deque[float]] = defaultdict(deque)


@asynccontextmanager
async def lifespan(application: FastAPI):
    cleanup_stale_cases()
    apply_case_retention()
    init_audit_table()
    init_allowlist_table()
    init_intel_tables()
    init_live_tables()
    set_burst_escalation_callback(_launch_scheduled_case)
    syslog_rx: Optional[SyslogUDPReceiver] = None
    syslog_tcp_rx: Optional[SyslogTCPReceiver] = None
    if os.environ.get("SENTINEL_ENABLE_SYSLOG", "1") == "1":
        syslog_host = os.environ.get("SENTINEL_SYSLOG_HOST", "0.0.0.0")
        syslog_port = int(os.environ.get("SENTINEL_SYSLOG_PORT", "5140"))
        try:
            syslog_rx = SyslogUDPReceiver(host=syslog_host, port=syslog_port)
            syslog_rx.start()
        except OSError as exc:
            print(f"Syslog UDP listener skipped on {syslog_host}:{syslog_port}: {exc}")
            syslog_rx = None
        syslog_tcp_port = int(os.environ.get("SENTINEL_SYSLOG_TCP_PORT", "5141"))
        try:
            syslog_tcp_rx = SyslogTCPReceiver(host=syslog_host, port=syslog_tcp_port)
            syslog_tcp_rx.start()
        except OSError as exc:
            print(f"Syslog TCP listener skipped on {syslog_host}:{syslog_tcp_port}: {exc}")
            syslog_tcp_rx = None
    application.state.syslog_receiver = syslog_rx
    application.state.syslog_tcp_receiver = syslog_tcp_rx

    sched_mon: Optional[ScheduleMonitor] = None
    if os.environ.get("SENTINEL_ENABLE_SCHEDULER", "1") == "1":
        sched_mon = ScheduleMonitor(auto_case_callback=_launch_scheduled_case)
        sched_mon.start()
    application.state.schedule_monitor = sched_mon
    try:
        yield
    finally:
        if sched_mon is not None:
            sched_mon.stop()
        if syslog_tcp_rx is not None:
            syslog_tcp_rx.stop()
        if syslog_rx is not None:
            syslog_rx.stop()


app = FastAPI(
    title="SENTINEL API",
    description="Self-Hosted Autonomous Multi-Agent DFIR Backend",
    version="3.0.0",
    lifespan=lifespan,
)

_RAW_CORS = os.environ.get(
    "SENTINEL_CORS_ORIGINS",
    "http://localhost:8501,http://127.0.0.1:8501,http://sentinel.localhost:8501,http://sentinel:8501,http://localhost:8000,http://sentinel.localhost:8000",
).strip()
_CORS_ORIGINS = ["*"] if _RAW_CORS == "*" else [o.strip() for o in _RAW_CORS.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_CORS_ORIGINS,
    allow_credentials=_RAW_CORS != "*",
    allow_methods=["*"],
    allow_headers=["*"],
)


def _check_rate_limit(client_ip: str, path: str) -> bool:
    try:
        limit = int(os.environ.get("SENTINEL_RATE_LIMIT_PER_MIN", "120"))
    except ValueError:
        limit = 120
    if limit <= 0:
        return True
    now = time.time()
    key = f"{client_ip}:{path}"
    with _RATE_LOCK:
        bucket = _RATE_BUCKETS[key]
        while bucket and (now - bucket[0]) > 60.0:
            bucket.popleft()
        if len(bucket) >= limit:
            return False
        bucket.append(now)
    return True


@app.middleware("http")
async def auth_rbac_middleware(request: Request, call_next):
    path = request.url.path
    if request.method == "OPTIONS" or not (path.startswith("/api/v1") or path.startswith("/taxii2")):
        return await call_next(request)

    if request.method == "POST" and any(
        path.startswith(p) or path.endswith(p)
        for p in ("/api/v1/analyze", "/api/v1/demo", "/api/v1/collect/cloud", "/api/v1/collect/ssh", "/api/v1/collect/winrm", "/ask", "/reanalyze")
    ):
        client_host = request.client.host if request.client else "unknown"
        if not _check_rate_limit(client_host, path):
            return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded; retry in under 60 seconds."})

    ok, principal, err = authenticate_headers(request.headers)
    if not ok:
        return JSONResponse(status_code=401, content={"detail": err})
    role = principal.get("role", "admin")
    if is_auth_enabled():
        if role == "viewer" and request.method in ("POST", "DELETE", "PUT", "PATCH") and not path.endswith("/ask"):
            return JSONResponse(status_code=403, content={"detail": "Read-only viewer role cannot modify or trigger actions."})
        if role != "admin" and (
            (request.method == "DELETE" and ("/cases/" in path or "/allowlist/" in path or "/rules/custom/" in path))
            or path.endswith("/dispatch")
        ):
            return JSONResponse(status_code=403, content={"detail": "Admin role required for destructive actions or SOAR dispatch."})
    request.state.principal = principal
    return await call_next(request)

_PROGRESS_LOCK = threading.Lock()
CASE_PROGRESS: dict[str, dict[str, Any]] = {}

_NODE_META: dict[str, tuple[int, str, str]] = {
    "parser": (12, "Parser & Guardrails", "Extracted normalized artifacts, decoded payloads, and ran YARA/Sigma rules."),
    "endpoint_agent": (28, "Endpoint / Cloud Analyst", "Analyzed EVTX, Linux auditd/syslog, cloud audit trails, and host processes."),
    "network_agent": (38, "Network Analyst", "Analyzed PCAP streams, DNS entropy tunnels, and C2 beacons."),
    "memory_agent": (48, "Memory Analyst", "Analyzed volatile process listings, network scans, and YARA matches."),
    "email_agent": (56, "Email Analyst", "Audited SPF/DKIM headers, embedded URLs, and attachments."),
    "correlation": (68, "Lead SOC Correlation", "Synthesized cross-domain timeline narrative."),
    "reporter": (76, "Reporter", "Compiled Markdown incident report and IOC summary."),
    "remediation_agent": (84, "SOAR Remediation", "Generated firewall rules, EDR isolation payloads, and Sigma rules."),
    "threat_hunter_agent": (92, "Threat Hunter", "Synthesized Splunk SPL, Sentinel KQL, and Elastic EQL hunts."),
    "ticketing_agent": (98, "SOC Ticketing", "Generated schema-validated Jira/ServiceNow ticket payload."),
}


def _set_progress(case_id: str, **updates: Any) -> None:
    with _PROGRESS_LOCK:
        entry = CASE_PROGRESS.setdefault(
            case_id,
            {
                "case_id": case_id,
                "status": "IN_PROGRESS",
                "progress": 5,
                "current_stage": "Initializing Pipeline",
                "completed_nodes": [],
                "logs": [],
                "elapsed_seconds": 0.0,
                "error": None,
            },
        )
        entry.update(updates)


def _append_log(case_id: str, node_name: str, pct: int, label: str, message: str, started_at: float) -> None:
    with _PROGRESS_LOCK:
        entry = CASE_PROGRESS.setdefault(
            case_id,
            {
                "case_id": case_id,
                "status": "IN_PROGRESS",
                "progress": 5,
                "current_stage": label,
                "completed_nodes": [],
                "logs": [],
                "elapsed_seconds": 0.0,
                "error": None,
            },
        )
        if node_name not in entry["completed_nodes"]:
            entry["completed_nodes"].append(node_name)
        entry["progress"] = pct
        entry["current_stage"] = label
        entry["elapsed_seconds"] = round(time.time() - started_at, 2)
        entry["logs"].append({"node": node_name, "label": label, "message": message, "pct": pct})


def _run_fast_deterministic_pipeline(state_input: dict[str, Any]) -> dict[str, Any]:
    """Execute deterministic parsing, decoding, YARA/Sigma matching, and allowlist filtering with 0 LLM calls."""
    parsed = parser_node(state_input)
    artifacts: list[ForensicArtifact] = parsed.get("artifacts", [])
    iocs = list(dict.fromkeys(a.ioc_detected for a in artifacts if a.ioc_detected))
    sigma_hits = [a for a in artifacts if a.source_type == "SIGMA_MATCH"]
    yara_hits = [a for a in artifacts if a.source_type == "YARA_MATCH"]

    sorted_arts = sorted(artifacts, key=lambda a: a.timestamp or "")
    timeline_lines = [
        f"- `{a.timestamp}` **[{a.source_type}]** ({a.host or '—'} / {a.user or '—'}) — {a.details[:180]}"
        + (f" *(IOC: `{a.ioc_detected}`)*" if a.ioc_detected else "")
        for a in sorted_arts[:30]
    ]
    timeline = (
        f"Deterministic Fast Triage (0-LLM): {len(artifacts)} artifact(s), "
        f"{len(sigma_hits)} Sigma hit(s), {len(yara_hits)} YARA hit(s), {len(iocs)} IOC(s).\n\n"
        + "\n".join(timeline_lines)
    )
    report = f"# Deterministic Fast Triage Report\n\n{timeline}\n"
    block_cmds = "\n".join(
        f"iptables -A OUTPUT -d {ioc} -j DROP"
        for ioc in iocs[:10]
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", ioc)
    )
    remediation = (
        f"## Deterministic Firewall Containment\n```bash\n{block_cmds or '# Review extracted IOCs'}\n```\n"
        if iocs
        else "No IOC indicators detected requiring block rules."
    )
    spl_query = " OR ".join(f'"{ioc}"' for ioc in iocs[:10]) or "*"
    hunts = f"## Splunk SPL\n```spl\nindex=* ({spl_query}) | stats count by host, source, sourcetype\n```"
    ticket = json.dumps(
        {
            "fields": {
                "project": {"key": "SOC"},
                "summary": f"FAST TRIAGE: {len(sigma_hits)} Sigma / {len(yara_hits)} YARA / {len(iocs)} IOCs",
                "description": timeline[:1800],
                "issuetype": {"name": "Incident"},
                "priority": {"name": "High" if (sigma_hits or yara_hits) else "Medium"},
            }
        },
        indent=2,
    )
    return {
        **state_input,
        "artifacts": artifacts,
        "endpoint_summary": f"Deterministic triage processed {len(artifacts)} artifact(s); {len(sigma_hits)} Sigma alerts.",
        "network_summary": f"Unique network/indicator IOCs extracted: {', '.join(iocs[:12]) or 'None'}.",
        "memory_summary": f"YARA detections: {len(yara_hits)}.",
        "email_summary": "Email headers, URLs, and attachments evaluated deterministically.",
        "timeline": timeline,
        "report": report,
        "remediation_plan": remediation,
        "threat_hunt_queries": hunts,
        "jira_ticket": ticket,
    }


def run_analysis_task(
    case_id: str,
    file_paths: list[str],
    llm_model: str,
    vt_key: str,
    abuse_key: str,
    initial_artifacts: Optional[list[ForensicArtifact]] = None,
    fast_mode: bool = False,
    initial_state: Optional[dict[str, Any]] = None,
    skip_nodes: Optional[list[str]] = None,
):
    """Background task to run the LangGraph pipeline (or 0-LLM fast triage) on evidence files or telemetry."""
    started_at = time.time()
    skip_set = {str(n) for n in (skip_nodes or []) if n}
    seed = dict(initial_state or {})
    _set_progress(
        case_id,
        status="IN_PROGRESS",
        progress=max(5, len(skip_set) * 9) if skip_set else 5,
        current_stage="Fast Deterministic Triage" if fast_mode else ("Resuming from Checkpoint" if skip_set else "Initializing Multi-Agent Graph"),
        completed_nodes=list(dict.fromkeys(n for n in (skip_nodes or []) if n)),
        logs=[{
            "node": "init",
            "label": "Resumed" if skip_set else "Initialized",
            "message": (
                f"Resumed checkpoint ({len(skip_set)} cached node(s)) using {llm_model}"
                if skip_set
                else f"Queued {len(file_paths)} file(s) ({'Fast 0-LLM Mode' if fast_mode else llm_model})"
            ),
            "pct": max(5, len(skip_set) * 9) if skip_set else 5,
        }],
        error=None,
    )
    try:
        state_input = {
            "file_paths": file_paths,
            "llm_model": llm_model,
            "artifacts": list(initial_artifacts or []),
            "endpoint_summary": str(seed.get("endpoint_summary") or ""),
            "network_summary": str(seed.get("network_summary") or ""),
            "memory_summary": str(seed.get("memory_summary") or ""),
            "email_summary": str(seed.get("email_summary") or ""),
            "timeline": str(seed.get("timeline") or ""),
            "report": str(seed.get("report") or ""),
            "remediation_plan": str(seed.get("remediation_plan") or ""),
            "threat_hunt_queries": str(seed.get("threat_hunt_queries") or ""),
            "jira_ticket": str(seed.get("jira_ticket") or ""),
        }

        if fast_mode:
            final_state = _run_fast_deterministic_pipeline(state_input)
            _append_log(case_id, "parser", 95, "Fast Deterministic Triage", f"Extracted {len(final_state['artifacts'])} artifact(s) without LLM.", started_at)
        else:
            graph = build_forensic_graph(skip_nodes=skip_set)
            final_state = dict(state_input)
            completed_nodes = list(dict.fromkeys(n for n in (skip_nodes or []) if n))
            for output in graph.stream(state_input):
                for node_name, state_update in output.items():
                    if isinstance(state_update, dict):
                        final_state.update(state_update)
                    if node_name not in completed_nodes:
                        completed_nodes.append(node_name)
                    pct, label, msg = _NODE_META.get(node_name, (50, node_name, f"Completed {node_name}"))
                    if node_name in skip_set:
                        msg = f"Skipped from SQLite checkpoint ({label})"
                    _append_log(case_id, node_name, pct, label, msg, started_at)
                    if node_name not in skip_set:
                        save_case_checkpoint(case_id, completed_nodes, final_state)

        iocs = [a.ioc_detected for a in final_state.get("artifacts", []) if a.ioc_detected]
        if vt_key or abuse_key:
            _set_progress(case_id, progress=99, current_stage="Threat Intel Enrichment (Offline + External)")
        final_state["threat_intel"] = enrich_iocs(iocs, vt_key, abuse_key)

        update_case(case_id, final_state)
        _set_progress(
            case_id,
            status="COMPLETED",
            progress=100,
            current_stage="Investigation Complete",
            elapsed_seconds=round(time.time() - started_at, 2),
        )

    except Exception as e:
        print(f"Error in background task for case {case_id}: {e}")
        fail_case(case_id, str(e))
        _set_progress(
            case_id,
            status="FAILED",
            progress=100,
            current_stage="Pipeline Failed",
            elapsed_seconds=round(time.time() - started_at, 2),
            error=str(e),
        )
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
    llm_model: Optional[str] = Form(None),
    vt_key: Optional[str] = Form(""),
    abuse_key: Optional[str] = Form(""),
    fast_mode: bool = Form(False),
):
    """Uploads forensic artifacts and starts analysis asynchronously."""
    selected_model = (llm_model or "").strip() or get_default_llm_model()
    case_id = create_case(selected_model)

    try:
        max_mb = max(1, int(os.environ.get("SENTINEL_MAX_UPLOAD_MB", "100")))
    except ValueError:
        max_mb = 100
    max_bytes = max_mb * 1024 * 1024

    os.makedirs("temp_api_uploads", exist_ok=True)
    file_paths = []
    ingest_hashes: list[dict[str, Any]] = []
    for file in files:
        safe_name = os.path.basename(file.filename or "artifact.bin")
        fp = os.path.join("temp_api_uploads", f"{case_id}_{safe_name}")
        total = 0
        sha = hashlib.sha256()
        with open(fp, "wb") as buffer:
            while True:
                chunk = file.file.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    buffer.close()
                    for prev_fp in [*file_paths, fp]:
                        try:
                            os.remove(prev_fp)
                        except OSError:
                            pass
                    fail_case(case_id, f"Upload exceeds {max_mb} MB limit")
                    raise HTTPException(status_code=413, detail=f"Uploaded file '{safe_name}' exceeds {max_mb} MB limit.")
                sha.update(chunk)
                buffer.write(chunk)
        file_paths.append(fp)
        ingest_hashes.append({
            "filename": safe_name,
            "sha256": sha.hexdigest(),
            "bytes": total,
            "ingested_at": utc_now_iso(),
        })

    if ingest_hashes:
        record_case_ingest_hashes(case_id, ingest_hashes)
    _enqueue_analysis(case_id, file_paths, selected_model, vt_key or "", abuse_key or "", fast_mode=fast_mode)
    record_audit_event("analyst", "ANALYZE_UPLOAD", case_id, "STARTED", f"{len(file_paths)} file(s), fast_mode={fast_mode}")
    return {"status": "Analysis Started", "case_id": case_id, "ingest_hashes": ingest_hashes}


@app.post("/api/v1/demo")
async def run_bundled_demo(
    background_tasks: BackgroundTasks,
    llm_model: Optional[str] = None,
    fast_mode: bool = False,
):
    """Stages bundled multi-domain demo evidence and runs the full investigation pipeline."""
    selected_model = (llm_model or "").strip() or get_default_llm_model()
    demo_dir = os.path.join(ROOT_DIR, "demo_data")
    if not os.path.isdir(demo_dir):
        raise HTTPException(status_code=404, detail="demo_data directory not found")

    source_files = sorted(
        os.path.join(demo_dir, name)
        for name in os.listdir(demo_dir)
        if not name.startswith(".") and os.path.isfile(os.path.join(demo_dir, name))
    )
    if not source_files:
        raise HTTPException(status_code=404, detail="No demo evidence files found")

    case_id = create_case(selected_model)
    os.makedirs("temp_api_uploads", exist_ok=True)
    staged_paths: list[str] = []
    ingest_hashes: list[dict[str, Any]] = []
    for src_fp in source_files:
        base_name = os.path.basename(src_fp)
        dst_fp = os.path.join("temp_api_uploads", f"{case_id}_{base_name}")
        shutil.copy2(src_fp, dst_fp)
        staged_paths.append(dst_fp)
        with open(dst_fp, "rb") as rf:
            data = rf.read()
        ingest_hashes.append({
            "filename": base_name,
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
            "ingested_at": utc_now_iso(),
        })

    if ingest_hashes:
        record_case_ingest_hashes(case_id, ingest_hashes)

    _enqueue_analysis(case_id, staged_paths, selected_model, "", "", fast_mode=fast_mode)
    record_audit_event("analyst", "DEMO_ANALYSIS", case_id, "STARTED", f"Bundled demo attack trace, fast_mode={fast_mode}")
    return {
        "status": "Analysis Started",
        "case_id": case_id,
        "files": [os.path.basename(f) for f in source_files],
    }


def _verify_webhook_signature(raw_body: bytes, sig_header: str) -> None:
    secret = os.environ.get("SENTINEL_WEBHOOK_SECRET", "").strip()
    if not secret:
        return
    provided = (sig_header or "").strip()
    if provided.lower().startswith("sha256="):
        provided = provided[7:]
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    if not provided or not hmac.compare_digest(provided.lower(), expected.lower()):
        raise HTTPException(status_code=401, detail="Invalid or missing X-Sentinel-Signature webhook HMAC.")


@app.post("/api/v1/ingest/webhook")
async def ingest_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    auto_investigate: bool = False,
    llm_model: Optional[str] = None,
):
    """Ingest JSON security alerts/logs from SIEMs, EDR webhooks, or log shippers (FluentBit/Vector)."""
    selected_model = (llm_model or "").strip() or get_default_llm_model()
    raw_body = await request.body()
    _verify_webhook_signature(raw_body, request.headers.get("X-Sentinel-Signature", ""))
    try:
        payload = json.loads(raw_body.decode("utf-8")) if raw_body else None
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}")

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
        case_id = create_case(selected_model)
        arts = [ForensicArtifact(**a) for a in result["artifacts"]]
        _enqueue_analysis(case_id, [], selected_model, "", "", arts)

    return {**result, "case_id": case_id}


@app.post("/api/v1/live/scrape")
async def scrape_live_host(
    background_tasks: BackgroundTasks,
    include_processes: bool = True,
    include_sockets: bool = True,
    include_logs: bool = True,
    include_persistence: bool = False,
    log_minutes: int = 15,
    auto_investigate: bool = False,
    llm_model: Optional[str] = None,
):
    """Scrape live process, network socket, persistence, and OS authentication telemetry from the host."""
    selected_model = (llm_model or "").strip() or get_default_llm_model()
    res = collect_live_host_telemetry(
        include_processes=include_processes,
        include_sockets=include_sockets,
        include_logs=include_logs,
        include_persistence=include_persistence,
        log_minutes=log_minutes,
    )
    case_id = None
    if auto_investigate and res["artifacts"]:
        case_id = create_case(selected_model)
        _enqueue_analysis(case_id, [], selected_model, "", "", res["artifacts"])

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


class SSHCollectRequest(BaseModel):
    host: str
    username: str
    port: int = 22
    password: Optional[str] = None
    key_path: Optional[str] = None
    private_key_pem: Optional[str] = None
    key_passphrase: Optional[str] = None
    include_processes: bool = True
    include_sockets: bool = True
    include_logs: bool = True
    include_persistence: bool = False
    log_minutes: int = 15
    custom_log_path: Optional[str] = None
    expected_host_fingerprint: Optional[str] = None
    strict_host_key: bool = False
    auto_investigate: bool = True
    llm_model: str = Field(default_factory=get_default_llm_model)


class SSHBatchCollectRequest(BaseModel):
    hosts: list[str]
    username: str
    port: int = 22
    password: Optional[str] = None
    key_path: Optional[str] = None
    private_key_pem: Optional[str] = None
    key_passphrase: Optional[str] = None
    include_processes: bool = True
    include_sockets: bool = True
    include_logs: bool = True
    include_persistence: bool = False
    log_minutes: int = 15
    custom_log_path: Optional[str] = None
    expected_host_fingerprint: Optional[str] = None
    strict_host_key: bool = False
    auto_investigate: bool = True
    llm_model: str = Field(default_factory=get_default_llm_model)


class WinRMCollectRequest(BaseModel):
    host: str
    username: str
    password: str
    port: int = 5986
    use_ssl: bool = True
    verify_ssl: bool = False
    include_processes: bool = True
    include_sockets: bool = True
    include_logs: bool = True
    include_persistence: bool = False
    auto_investigate: bool = True
    llm_model: str = Field(default_factory=get_default_llm_model)


class CloudCollectRequest(BaseModel):
    provider: str  # "aws", "azure", "gcp", or "oci"
    lookback_hours: int = 24
    max_events: int = 50
    auto_investigate: bool = True
    llm_model: str = Field(default_factory=get_default_llm_model)
    use_sso: bool = False
    sso_flow_id: Optional[str] = None
    # AWS fields
    aws_access_key_id: Optional[str] = None
    aws_secret_access_key: Optional[str] = None
    aws_session_token: Optional[str] = None
    aws_region: str = "us-east-1"
    aws_profile: Optional[str] = None
    aws_account_id: Optional[str] = None
    aws_role_name: Optional[str] = None
    # Azure fields
    azure_subscription_id: Optional[str] = None
    azure_bearer_token: Optional[str] = None
    azure_tenant_id: Optional[str] = None
    azure_client_id: Optional[str] = None
    azure_client_secret: Optional[str] = None
    # GCP fields
    gcp_project_id: Optional[str] = None
    gcp_bearer_token: Optional[str] = None
    gcp_service_account_json: Optional[str] = None
    # OCI fields
    oci_region: str = "us-ashburn-1"
    oci_compartment_id: Optional[str] = None
    oci_profile: Optional[str] = None
    oci_tenancy_ocid: Optional[str] = None
    oci_user_ocid: Optional[str] = None
    oci_fingerprint: Optional[str] = None
    oci_private_key_pem: Optional[str] = None
    oci_session_token: Optional[str] = None


class CloudSSOStartRequest(BaseModel):
    provider: str
    aws_sso_start_url: Optional[str] = None
    aws_sso_region: str = "us-east-1"
    azure_tenant_id: Optional[str] = None
    gcp_oauth_client_id: Optional[str] = None
    gcp_oauth_client_secret: Optional[str] = None


class CaseAskRequest(BaseModel):
    question: str
    llm_model: Optional[str] = None
    history: Optional[list[dict[str, Any]]] = None
    snapshot_context: Optional[dict[str, Any]] = None


class AllowlistCreateRequest(BaseModel):
    pattern: str
    kind: str = "auto"
    note: str = ""


class OfflineFeedImportRequest(BaseModel):
    feed_name: str
    content: str
    fmt: str = "auto"


class CustomRuleSaveRequest(BaseModel):
    rule_type: str  # "sigma" or "yara"
    filename: str
    content: str


class CustomRuleTestRequest(BaseModel):
    rule_type: str  # "sigma" or "yara"
    content: str
    sample_text: str = ""
    case_id: Optional[str] = None


class SigmaSynthesizeRequest(BaseModel):
    indicator: str
    source_type: str = ""
    details: str = ""
    title: Optional[str] = None
    mitre_id: Optional[str] = None
    save: bool = False


class SoarDispatchRequest(BaseModel):
    action_type: str  # "ticket_webhook", "containment_preview", or "remote_ssh_contain"
    target_url: Optional[str] = None
    command: Optional[str] = None
    payload_format: str = "jira"
    allow_internal: bool = False
    dry_run: bool = True
    confirmed: bool = False
    snapshot_context: Optional[dict[str, Any]] = None
    ssh_host: Optional[str] = None
    ssh_username: Optional[str] = None
    ssh_port: int = 22
    ssh_password: Optional[str] = None
    ssh_private_key_pem: Optional[str] = None
    ssh_expected_fingerprint: Optional[str] = None
    ssh_strict_host_key: bool = False


class BurstConfigRequest(BaseModel):
    enabled: bool
    threshold: int = 3
    window_minutes: int = 10
    cooldown_minutes: int = 5
    fast_mode: bool = True
    llm_model: Optional[str] = Field(default_factory=get_default_llm_model)


class EscalateLiveRequest(BaseModel):
    artifacts: list[dict[str, Any]]
    fast_mode: bool = True
    llm_model: Optional[str] = Field(default_factory=get_default_llm_model)


def _finalize_ssh_collection(
    background_tasks: BackgroundTasks,
    res: dict[str, Any],
    auto_investigate: bool,
    llm_model: Optional[str],
    action_name: str = "SSH_COLLECT",
) -> dict[str, Any]:
    selected_model = (llm_model or "").strip() or get_default_llm_model()
    case_id = None
    if auto_investigate and res["artifacts"]:
        case_id = create_case(selected_model)
        _set_progress(
            case_id,
            status="IN_PROGRESS",
            progress=5,
            current_stage=f"Queued Remote Telemetry ({res['hostname']})",
            completed_nodes=[],
            logs=[],
        )
        _enqueue_analysis(case_id, [], selected_model, "", "", res["artifacts"])
    record_audit_event("analyst", action_name, res.get("hostname", res["target_host"]), "OK", f"{len(res['artifacts'])} artifacts")

    return {
        "target_host": res["target_host"],
        "remote_os": res["remote_os"],
        "hostname": res["hostname"],
        "collected_at": res["collected_at"],
        "sources": res["sources"],
        "warnings": res["warnings"],
        "artifacts_count": len(res["artifacts"]),
        "artifacts": [a.model_dump() for a in res["artifacts"]],
        "case_id": case_id,
        **({"host_results": res["host_results"]} if "host_results" in res else {}),
    }


@app.post("/api/v1/collect/ssh")
async def collect_ssh_endpoint(background_tasks: BackgroundTasks, req: SSHCollectRequest):
    """Establish a read-only SSH connection to another device and collect processes, sockets, and auth logs."""
    try:
        res = collect_remote_ssh_telemetry(
            host=req.host,
            username=req.username,
            port=req.port,
            password=req.password,
            key_path=req.key_path,
            private_key_pem=req.private_key_pem,
            key_passphrase=req.key_passphrase,
            include_processes=req.include_processes,
            include_sockets=req.include_sockets,
            include_logs=req.include_logs,
            include_persistence=req.include_persistence,
            log_minutes=req.log_minutes,
            custom_log_path=req.custom_log_path,
            expected_host_fingerprint=req.expected_host_fingerprint,
            strict_host_key=req.strict_host_key,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"SSH collection failed: {exc}")

    return _finalize_ssh_collection(background_tasks, res, req.auto_investigate, req.llm_model)


@app.post("/api/v1/collect/ssh/batch")
async def collect_ssh_batch_endpoint(background_tasks: BackgroundTasks, req: SSHBatchCollectRequest):
    """Sweep multiple remote Linux/macOS hosts in parallel over verified SSH."""
    try:
        res = collect_remote_ssh_batch(
            hosts=req.hosts,
            username=req.username,
            port=req.port,
            password=req.password,
            key_path=req.key_path,
            private_key_pem=req.private_key_pem,
            key_passphrase=req.key_passphrase,
            include_processes=req.include_processes,
            include_sockets=req.include_sockets,
            include_logs=req.include_logs,
            include_persistence=req.include_persistence,
            log_minutes=req.log_minutes,
            custom_log_path=req.custom_log_path,
            expected_host_fingerprint=req.expected_host_fingerprint,
            strict_host_key=req.strict_host_key,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Batch SSH collection failed: {exc}")

    return _finalize_ssh_collection(background_tasks, res, req.auto_investigate, req.llm_model, action_name="SSH_BATCH_COLLECT")


@app.post("/api/v1/collect/winrm")
async def collect_winrm_endpoint(background_tasks: BackgroundTasks, req: WinRMCollectRequest):
    """Collect remote Windows processes, netstat sockets, and Security event logs over WinRM (WS-Man)."""
    try:
        res = collect_remote_winrm_telemetry(
            host=req.host,
            username=req.username,
            password=req.password,
            port=req.port,
            use_ssl=req.use_ssl,
            verify_ssl=req.verify_ssl,
            include_processes=req.include_processes,
            include_sockets=req.include_sockets,
            include_logs=req.include_logs,
            include_persistence=req.include_persistence,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"WinRM collection failed: {exc}")

    return _finalize_ssh_collection(background_tasks, res, req.auto_investigate, req.llm_model, action_name="WINRM_COLLECT")


@app.post("/api/v1/collect/ssh/upload")
async def collect_ssh_with_uploaded_key(
    background_tasks: BackgroundTasks,
    key_file: UploadFile = File(...),
    host: str = Form(...),
    username: str = Form(...),
    port: int = Form(22),
    key_passphrase: Optional[str] = Form(None),
    include_processes: bool = Form(True),
    include_sockets: bool = Form(True),
    include_logs: bool = Form(True),
    include_persistence: bool = Form(False),
    log_minutes: int = Form(15),
    custom_log_path: Optional[str] = Form(None),
    expected_host_fingerprint: Optional[str] = Form(None),
    strict_host_key: bool = Form(False),
    auto_investigate: bool = Form(True),
    llm_model: Optional[str] = Form(None),
):
    """Store an uploaded SSH private key in a restricted 0600 temp file, collect telemetry, and purge the key."""
    key_bytes = await key_file.read()
    if not key_bytes or not key_bytes.strip():
        raise HTTPException(status_code=400, detail="Uploaded SSH key file is empty.")
    if len(key_bytes) > 256 * 1024:
        raise HTTPException(status_code=400, detail="SSH key file exceeds 256 KB limit.")

    ssh_tmp_dir = os.path.join(ROOT_DIR, "temp_ssh_keys")
    os.makedirs(ssh_tmp_dir, exist_ok=True)
    tmp_key_path: Optional[str] = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=ssh_tmp_dir,
            prefix="sentinel_ssh_",
            suffix=".key",
            delete=False,
        ) as tmp_fd:
            tmp_key_path = tmp_fd.name
            tmp_fd.write(key_bytes)
            tmp_fd.flush()
        os.chmod(tmp_key_path, 0o600)

        res = collect_remote_ssh_telemetry(
            host=host,
            username=username,
            port=port,
            key_path=tmp_key_path,
            key_passphrase=key_passphrase,
            include_processes=include_processes,
            include_sockets=include_sockets,
            include_logs=include_logs,
            include_persistence=include_persistence,
            log_minutes=log_minutes,
            custom_log_path=custom_log_path,
            expected_host_fingerprint=expected_host_fingerprint,
            strict_host_key=strict_host_key,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"SSH collection failed: {exc}")
    finally:
        if tmp_key_path and os.path.exists(tmp_key_path):
            try:
                size = os.path.getsize(tmp_key_path)
                if size > 0:
                    with open(tmp_key_path, "r+b") as wipe_fd:
                        wipe_fd.write(b"\x00" * size)
                        wipe_fd.flush()
            except OSError:
                pass
            try:
                os.remove(tmp_key_path)
            except OSError:
                pass

    return _finalize_ssh_collection(
        background_tasks,
        res,
        auto_investigate,
        (llm_model or "").strip() or get_default_llm_model(),
    )


@app.get("/api/v1/collect/cloud/sso/status")
def cloud_sso_status():
    """Report which local Cloud SSO / CLI sessions are available without exposing raw secrets."""
    return detect_local_cloud_sso()


@app.post("/api/v1/collect/cloud/sso/start")
def start_cloud_sso_endpoint(req: CloudSSOStartRequest):
    """Initiate an OAuth2 / OIDC browser Device Authorization SSO login flow."""
    try:
        return start_cloud_sso(
            provider=req.provider,
            aws_sso_start_url=req.aws_sso_start_url,
            aws_sso_region=req.aws_sso_region,
            azure_tenant_id=req.azure_tenant_id,
            gcp_oauth_client_id=req.gcp_oauth_client_id,
            gcp_oauth_client_secret=req.gcp_oauth_client_secret,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"SSO initialization failed: {exc}")


@app.post("/api/v1/collect/cloud/sso/poll/{flow_id}")
def poll_cloud_sso_endpoint(flow_id: str):
    """Check once whether the browser SSO device login flow has completed."""
    try:
        return poll_cloud_sso(flow_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"SSO polling failed: {exc}")


@app.post("/api/v1/collect/cloud")
async def collect_cloud_endpoint(background_tasks: BackgroundTasks, req: CloudCollectRequest):
    """Connect to AWS, Azure, GCP, or Oracle Cloud audit APIs via SSO session or explicit credentials."""
    provider = (req.provider or "").strip().lower()
    try:
        if provider == "aws":
            ak = (req.aws_access_key_id or "").strip()
            sk = (req.aws_secret_access_key or "").strip()
            tok = req.aws_session_token
            reg = req.aws_region or "us-east-1"
            if req.use_sso or req.sso_flow_id or (not ak and not sk):
                ak, sk, tok, resolved_reg = resolve_aws_credentials_from_sso_or_local(
                    sso_flow_id=req.sso_flow_id,
                    aws_profile=req.aws_profile,
                    aws_account_id=req.aws_account_id,
                    aws_role_name=req.aws_role_name,
                    region_override=req.aws_region or None,
                )
                reg = req.aws_region or resolved_reg
            res = collect_aws_cloudtrail(
                access_key_id=ak,
                secret_access_key=sk,
                region=reg,
                session_token=tok,
                lookback_hours=req.lookback_hours,
                max_events=req.max_events,
            )
        elif provider == "azure":
            sub_id = (req.azure_subscription_id or "").strip()
            bearer = (req.azure_bearer_token or "").strip()
            has_sp = bool((req.azure_tenant_id or "").strip() and (req.azure_client_id or "").strip() and (req.azure_client_secret or "").strip())
            if req.use_sso or req.sso_flow_id or (not bearer and not has_sp):
                bearer, sub_id = resolve_azure_token_from_sso_or_local(
                    sso_flow_id=req.sso_flow_id,
                    subscription_id=sub_id or None,
                )
            res = collect_azure_activity_logs(
                subscription_id=sub_id,
                bearer_token=bearer or None,
                tenant_id=req.azure_tenant_id,
                client_id=req.azure_client_id,
                client_secret=req.azure_client_secret,
                lookback_hours=req.lookback_hours,
                max_events=req.max_events,
            )
        elif provider == "gcp":
            proj = (req.gcp_project_id or "").strip()
            bearer = (req.gcp_bearer_token or "").strip()
            sa_json = (req.gcp_service_account_json or "").strip()
            if req.use_sso or req.sso_flow_id or (not bearer and not sa_json):
                bearer, proj = resolve_gcp_token_and_project(
                    sso_flow_id=req.sso_flow_id,
                    project_id=proj or None,
                )
            res = collect_gcp_audit_logs(
                project_id=proj or None,
                bearer_token=bearer or None,
                service_account_json=sa_json or None,
                lookback_hours=req.lookback_hours,
                max_events=req.max_events,
            )
        elif provider == "oci":
            pem = (req.oci_private_key_pem or "").strip()
            ten = (req.oci_tenancy_ocid or "").strip()
            usr = (req.oci_user_ocid or "").strip()
            fp = (req.oci_fingerprint or "").strip()
            sess_tok = (req.oci_session_token or "").strip()
            reg = req.oci_region or "us-ashburn-1"
            comp = (req.oci_compartment_id or "").strip()
            if req.use_sso or not pem:
                prof = resolve_oci_profile_config(req.oci_profile or "DEFAULT")
                pem = prof["private_key_pem"]
                ten = ten or prof["tenancy"]
                usr = usr or prof["user"]
                fp = fp or prof["fingerprint"]
                sess_tok = sess_tok or prof["session_token"]
                reg = (req.oci_region or "").strip() or prof["region"]
                comp = comp or ten
            res = collect_oci_audit_logs(
                region=reg,
                compartment_id=comp or ten,
                tenancy_ocid=ten or None,
                user_ocid=usr or None,
                fingerprint=fp or None,
                private_key_pem=pem,
                session_token=sess_tok or None,
                lookback_hours=req.lookback_hours,
                max_events=req.max_events,
            )
        else:
            raise ValueError("Unsupported cloud provider; expected 'aws', 'azure', 'gcp', or 'oci'.")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Cloud log collection failed: {exc}")

    case_id = None
    selected_model = (req.llm_model or "").strip() or get_default_llm_model()
    if req.auto_investigate and res["artifacts"]:
        case_id = create_case(selected_model)
        _set_progress(
            case_id,
            status="IN_PROGRESS",
            progress=5,
            current_stage=f"Queued {res['provider']} Logs",
            completed_nodes=[],
            logs=[],
        )
        _enqueue_analysis(case_id, [], selected_model, "", "", res["artifacts"])
    record_audit_event("analyst", "CLOUD_PULL", res["provider"], "OK", f"{len(res['artifacts'])} artifacts")

    return {
        **{k: v for k, v in res.items() if k != "artifacts"},
        "artifacts_count": len(res["artifacts"]),
        "artifacts": [a.model_dump() for a in res["artifacts"]],
        "case_id": case_id,
    }


@app.post("/api/v1/live/watch-scan")
def trigger_watch_scan(watch_dir: str = "watch_drop", auto_investigate: bool = False, llm_model: Optional[str] = None):
    """Scan the watch directory for newly landed evidence files."""
    selected_model = (llm_model or "").strip() or get_default_llm_model()
    res = scan_watch_folder(watch_dir=watch_dir, auto_investigate=auto_investigate, llm_model=selected_model)
    return {
        "watch_dir": res["watch_dir"],
        "scanned_at": res["scanned_at"],
        "new_files": res["new_files"],
        "artifacts_count": len(res["artifacts"]),
        "artifacts": [a.model_dump() for a in res["artifacts"]],
        "sigma_hits": res["sigma_hits"],
        "case_id": res["case_id"],
    }


class ScheduleCreateRequest(BaseModel):
    name: str
    target_type: str = "watch_folder"  # "watch_folder" or "host_scrape"
    interval_minutes: int = 15
    watch_dir: str = "watch_drop"
    auto_investigate: bool = True
    llm_model: Optional[str] = Field(default_factory=get_default_llm_model)
    webhook_url: str = ""
    webhook_format: str = "slack"
    allow_internal: bool = False


class SchedulePatchRequest(BaseModel):
    enabled: Optional[bool] = None
    webhook_url: Optional[str] = None
    webhook_format: Optional[str] = None
    allow_internal: Optional[bool] = None


@app.get("/api/v1/schedules")
def list_schedules_endpoint():
    """List recurring collector polling schedules."""
    return {"schedules": list_schedules()}


@app.post("/api/v1/schedules")
def create_schedule_endpoint(req: ScheduleCreateRequest):
    """Create a recurring Watch-Folder or Host-Scraper schedule."""
    try:
        cfg: dict[str, Any] = (
            {"watch_dir": req.watch_dir}
            if req.target_type == "watch_folder"
            else {"include_processes": True, "include_sockets": True, "include_logs": False}
        )
        if req.webhook_url.strip():
            cfg["webhook_url"] = _validate_webhook_url(req.webhook_url, allow_internal=req.allow_internal)
            cfg["webhook_format"] = req.webhook_format
            cfg["allow_internal"] = req.allow_internal
        return create_schedule(
            name=req.name,
            target_type=req.target_type,
            interval_minutes=req.interval_minutes,
            config=cfg,
            auto_investigate=req.auto_investigate,
            llm_model=(req.llm_model or "").strip() or get_default_llm_model(),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.patch("/api/v1/schedules/{schedule_id}")
def patch_schedule_endpoint(schedule_id: str, req: SchedulePatchRequest):
    """Pause/resume a schedule or update its optional webhook notification settings."""
    try:
        if req.webhook_url is not None and req.webhook_url.strip():
            _validate_webhook_url(req.webhook_url, allow_internal=bool(req.allow_internal))
        updated = update_schedule(
            schedule_id,
            enabled=req.enabled,
            webhook_url=req.webhook_url,
            webhook_format=req.webhook_format,
            allow_internal=req.allow_internal,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not updated:
        raise HTTPException(status_code=404, detail="Schedule not found")
    return updated


@app.delete("/api/v1/schedules/{schedule_id}")
def delete_schedule_endpoint(schedule_id: str):
    """Delete a recurring schedule."""
    if not delete_schedule(schedule_id):
        raise HTTPException(status_code=404, detail="Schedule not found")
    return {"status": "deleted", "schedule_id": schedule_id}


@app.post("/api/v1/schedules/{schedule_id}/run")
def run_schedule_endpoint(schedule_id: str):
    """Trigger a schedule immediately."""
    sched = get_schedule(schedule_id)
    if not sched:
        raise HTTPException(status_code=404, detail="Schedule not found")
    return execute_schedule(sched, auto_case_callback=_launch_scheduled_case)


@app.get("/api/v1/live/telemetry")
def live_telemetry_feed(limit: int = 100):
    """Return recent live syslog and webhook events stored in the telemetry buffer."""
    items = get_live_buffer(limit=limit)
    return {"count": len(items), "events": items}


@app.delete("/api/v1/live/telemetry")
def clear_live_telemetry_feed():
    """Clear the persistent SQLite webhook & syslog event buffer."""
    clear_live_buffer()
    return {"status": "cleared", "count": 0}


@app.get("/api/v1/live/escalation")
def get_live_escalation_rule():
    """Return burst auto-escalation settings for live webhook & syslog telemetry."""
    return get_burst_config()


@app.put("/api/v1/live/escalation")
def update_live_escalation_rule(req: BurstConfigRequest, request: Request):
    """Update burst auto-escalation settings for live webhook & syslog telemetry."""
    cfg = update_burst_config(
        enabled=req.enabled,
        threshold=req.threshold,
        window_minutes=req.window_minutes,
        cooldown_minutes=req.cooldown_minutes,
        fast_mode=req.fast_mode,
        llm_model=req.llm_model,
    )
    principal = getattr(request.state, "principal", {"user": "analyst"})
    record_audit_event(principal.get("user", "analyst"), "BURST_RULE_UPDATE", "live_events", "OK", f"enabled={cfg['enabled']},threshold={cfg['threshold']}")
    return cfg


@app.post("/api/v1/live/escalate")
def escalate_live_events_endpoint(req: EscalateLiveRequest, request: Request):
    """Promote selected live buffer events directly into a full SENTINEL investigation case."""
    if not req.artifacts:
        raise HTTPException(status_code=400, detail="Select at least one live event to investigate.")
    arts = [ForensicArtifact(**a) for a in req.artifacts[:100]]
    cid = _launch_scheduled_case((req.llm_model or "").strip() or get_default_llm_model(), arts, fast_mode=req.fast_mode)
    principal = getattr(request.state, "principal", {"user": "analyst"})
    record_audit_event(principal.get("user", "analyst"), "LIVE_ESCALATE_CASE", cid, "STARTED", f"{len(arts)} events")
    return {"status": "Analysis Started", "case_id": cid, "artifacts_count": len(arts)}


@app.get("/api/v1/cases")
def list_cases():
    """Returns all forensic cases from the database."""
    return get_all_cases()


@app.get("/api/v1/iocs/search")
def search_iocs_endpoint(q: str, limit: int = 50):
    """Search across all archived forensic cases for a matching IOC, host, user, or MITRE TTP."""
    if not (q or "").strip():
        raise HTTPException(status_code=400, detail="Query parameter 'q' is required.")
    return search_iocs_across_cases(q, limit=limit)


@app.get("/api/v1/cases/analytics")
def cases_analytics_endpoint():
    """Return cross-case SOC posture analytics (severity distribution, top TTPs, IOCs, and hosts)."""
    return get_cases_analytics()


@app.get("/api/v1/cases/diff")
def diff_cases_endpoint(base: str, target: str):
    """Compare two forensic cases and return added/removed artifacts, IOCs, and ATT&CK TTPs."""
    c_base = get_case(base)
    c_target = get_case(target)
    if not c_base or not c_target:
        raise HTTPException(status_code=404, detail="Both base and target case IDs must exist.")
    return diff_cases(c_base, c_target)


@app.get("/api/v1/cases/{case_id}")
def get_case_details(case_id: str):
    """Returns the full forensic state and deterministic grounding status for a specific case."""
    case = get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    case["grounding"] = verify_narrative_grounding(case)
    case["graph_metrics"] = compute_attack_graph_metrics(case.get("artifacts") or [])
    return case


@app.delete("/api/v1/cases/{case_id}")
def delete_case_endpoint(case_id: str, request: Request):
    """Deletes an archived case from SQLite."""
    if not delete_case(case_id):
        raise HTTPException(status_code=404, detail="Case not found")
    with _PROGRESS_LOCK:
        CASE_PROGRESS.pop(case_id, None)
    principal = getattr(request.state, "principal", {"user": "analyst"})
    record_audit_event(principal.get("user", "analyst"), "CASE_DELETE", case_id, "DELETED")
    return {"status": "deleted", "case_id": case_id}


@app.post("/api/v1/cases/{case_id}/dispatch")
def dispatch_soar_endpoint(case_id: str, req: SoarDispatchRequest, request: Request):
    """Dispatch human-approved SOC tickets or containment commands with strict validation and audit logging."""
    case = get_case(case_id)
    if not case:
        if req.snapshot_context:
            case = {**req.snapshot_context, "id": case_id}
        else:
            raise HTTPException(status_code=404, detail="Case not found")
    principal = getattr(request.state, "principal", {"user": "analyst"})
    try:
        return dispatch_soar_action(
            case,
            action_type=req.action_type,
            target_url=req.target_url,
            command=req.command,
            payload_format=req.payload_format,
            allow_internal=req.allow_internal,
            dry_run=req.dry_run,
            confirmed=req.confirmed,
            actor=principal.get("user", "analyst"),
            ssh_host=req.ssh_host,
            ssh_username=req.ssh_username,
            ssh_port=req.ssh_port,
            ssh_password=req.ssh_password,
            ssh_private_key_pem=req.ssh_private_key_pem,
            ssh_expected_fingerprint=req.ssh_expected_fingerprint,
            ssh_strict_host_key=req.ssh_strict_host_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"SOAR dispatch failed: {exc}")


@app.get("/api/v1/audit")
def list_audit_logs_endpoint(limit: int = 100):
    """Return immutable analyst audit log entries."""
    return {"events": get_audit_logs(limit=limit)}


@app.get("/api/v1/jobs")
def list_worker_jobs_endpoint(limit: int = 50):
    """Return persisted background worker queue jobs."""
    return {"jobs": list_jobs(limit=limit), "worker_mode": os.environ.get("SENTINEL_WORKER_MODE", "embedded")}


@app.post("/api/v1/cases/cleanup")
def cleanup_cases_endpoint():
    """Marks abandoned IN_PROGRESS cases as INTERRUPTED."""
    updated = cleanup_stale_cases()
    return {"status": "cleaned", "updated": updated}


@app.post("/api/v1/cases/retention")
def apply_retention_endpoint(request: Request, days: Optional[int] = None, dry_run: bool = True):
    """Preview or enforce SENTINEL_RETENTION_DAYS compliance deletion on aged forensic cases."""
    res = apply_case_retention(retention_days=days, dry_run=dry_run)
    if not dry_run and res["deleted_count"] > 0:
        principal = getattr(request.state, "principal", {"user": "analyst"})
        record_audit_event(
            principal.get("user", "analyst"),
            "CASE_RETENTION_PRUNE",
            "cases",
            "PRUNED",
            f"days={res['retention_days']},deleted={res['deleted_count']}",
        )
    return res


class CaseReanalyzeRequest(BaseModel):
    llm_model: Optional[str] = None
    vt_key: Optional[str] = ""
    abuse_key: Optional[str] = ""


class CaseEnrichRequest(BaseModel):
    vt_key: Optional[str] = ""
    abuse_key: Optional[str] = ""


@app.post("/api/v1/cases/{case_id}/reanalyze")
def reanalyze_case_endpoint(case_id: str, request: Request, req: Optional[CaseReanalyzeRequest] = Body(default=None)):
    """Promote an archived or fast-triage case into a full 10-node LangGraph LLM investigation."""
    case = get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    artifacts = [ForensicArtifact(**a) for a in (case.get("artifacts") or [])]
    if not artifacts:
        raise HTTPException(status_code=400, detail="Case contains no stored artifacts to re-analyze.")

    body = req or CaseReanalyzeRequest()
    model = (body.llm_model or case.get("llm_model") or get_default_llm_model()).strip()
    new_case_id = create_case(model)
    _set_progress(
        new_case_id,
        status="IN_PROGRESS",
        progress=5,
        current_stage=f"Re-analyzing Case {case_id[:8]} with {model}",
        completed_nodes=[],
        logs=[],
    )
    _enqueue_analysis(new_case_id, [], model, body.vt_key or "", body.abuse_key or "", artifacts, fast_mode=False)
    principal = getattr(request.state, "principal", {"user": "analyst"})
    record_audit_event(principal.get("user", "analyst"), "CASE_REANALYZE", f"{case_id}->{new_case_id}", "STARTED", model)
    return {"status": "Analysis Started", "case_id": new_case_id, "source_case_id": case_id, "llm_model": model}


@app.post("/api/v1/cases/{case_id}/resume")
def resume_case_endpoint(case_id: str, request: Request, req: Optional[CaseReanalyzeRequest] = Body(default=None)):
    """Resume a FAILED or INTERRUPTED investigation from its last persisted SQLite node checkpoint."""
    case = get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    if case.get("status") not in ("FAILED", "INTERRUPTED"):
        raise HTTPException(
            status_code=400,
            detail=f"Only FAILED or INTERRUPTED cases can be resumed (current status: {case.get('status')}).",
        )
    artifacts = [ForensicArtifact(**a) for a in (case.get("artifacts") or [])]
    checkpoint = case.get("checkpoint") or {}
    skip_nodes = list(dict.fromkeys(str(n) for n in (checkpoint.get("completed_nodes") or []) if n))
    if not skip_nodes and artifacts:
        skip_nodes = ["parser"]
    if not artifacts and not skip_nodes:
        raise HTTPException(status_code=400, detail="Case contains no checkpointed artifacts to resume; use Re-Analyze instead.")

    body = req or CaseReanalyzeRequest()
    model = (body.llm_model or case.get("llm_model") or get_default_llm_model()).strip()
    raw_report = str(case.get("report") or "")
    seed_state = {
        "endpoint_summary": case.get("endpoint_summary") or "",
        "network_summary": case.get("network_summary") or "",
        "memory_summary": case.get("memory_summary") or "",
        "email_summary": case.get("email_summary") or "",
        "timeline": case.get("timeline") or "",
        "report": "" if raw_report.startswith(("Pipeline execution failed:", "Investigation interrupted")) else raw_report,
        "remediation_plan": case.get("remediation_plan") or "",
        "threat_hunt_queries": case.get("threat_hunt_queries") or "",
        "jira_ticket": case.get("jira_ticket") or "",
    }
    mark_case_in_progress(case_id, model)
    _set_progress(
        case_id,
        status="IN_PROGRESS",
        progress=max(10, len(skip_nodes) * 9),
        current_stage=f"Resuming Case {case_id[:8]} from checkpoint ({len(skip_nodes)} nodes cached)",
        completed_nodes=skip_nodes,
        logs=[],
        error=None,
    )
    _enqueue_analysis(
        case_id,
        [],
        model,
        body.vt_key or "",
        body.abuse_key or "",
        artifacts,
        fast_mode=False,
        initial_state=seed_state,
        skip_nodes=skip_nodes,
    )
    principal = getattr(request.state, "principal", {"user": "analyst"})
    record_audit_event(principal.get("user", "analyst"), "CASE_RESUME", case_id, "STARTED", f"skipped={','.join(skip_nodes)}")
    return {"status": "Resumed", "case_id": case_id, "skipped_nodes": skip_nodes, "llm_model": model}


@app.post("/api/v1/cases/{case_id}/enrich")
def enrich_case_endpoint(case_id: str, request: Request, req: Optional[CaseEnrichRequest] = Body(default=None)):
    """Re-enrich IOCs of an archived case against offline threat feeds and optional external intel APIs."""
    case = get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    body = req or CaseEnrichRequest()
    iocs = sorted({str(a.get("ioc_detected")) for a in (case.get("artifacts") or []) if a.get("ioc_detected")})
    refreshed = enrich_iocs(iocs, body.vt_key or "", body.abuse_key or "")
    update_case_threat_intel(case_id, refreshed)
    principal = getattr(request.state, "principal", {"user": "analyst"})
    record_audit_event(principal.get("user", "analyst"), "CASE_ENRICH", case_id, "OK", f"{len(refreshed)} IOCs")
    return {"case_id": case_id, "enriched_count": len(refreshed), "threat_intel": refreshed}


@app.post("/api/v1/cases/{case_id}/ask")
def ask_case_copilot_endpoint(case_id: str, req: CaseAskRequest):
    """Ask SENTINEL Copilot a follow-up question strictly grounded in the case's forensic evidence."""
    persisted = get_case(case_id)
    if not persisted:
        if req.snapshot_context:
            case = {**req.snapshot_context, "id": case_id}
        else:
            raise HTTPException(status_code=404, detail="Case not found")
    else:
        case = persisted
    try:
        ans = answer_case_question(case, question=req.question, llm_model=req.llm_model, history=req.history)
        if persisted:
            append_copilot_turn(case_id, ans)
        return ans
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Copilot inference failed: {exc}")


@app.get("/api/v1/cases/{case_id}/stream")
async def stream_case_progress(case_id: str, request: Request):
    """Stream real-time LangGraph pipeline stage transitions via Server-Sent Events (SSE)."""
    if not get_case(case_id):
        with _PROGRESS_LOCK:
            exists = case_id in CASE_PROGRESS
        if not exists:
            raise HTTPException(status_code=404, detail="Case not found")

    async def _event_gen():
        last_key = ""
        for _ in range(360):
            if await request.is_disconnected():
                break
            snap = get_case_status(case_id)
            key = f"{snap.get('status')}:{snap.get('progress')}:{snap.get('current_stage')}:{len(snap.get('logs') or [])}"
            if key != last_key:
                last_key = key
                yield f"data: {json.dumps(snap)}\n\n"
            if snap.get("status") in ("COMPLETED", "FAILED", "INTERRUPTED"):
                break
            await asyncio.sleep(0.4)

    return StreamingResponse(
        _event_gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/api/v1/cases/{case_id}/status")
def get_case_status(case_id: str):
    """Returns real-time node execution progress for an active or completed investigation."""
    with _PROGRESS_LOCK:
        if case_id in CASE_PROGRESS:
            return dict(CASE_PROGRESS[case_id])

    case = get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    checkpoint = case.get("checkpoint") or {}
    return {
        "case_id": case_id,
        "status": case["status"],
        "progress": 100 if case["status"] in ("COMPLETED", "FAILED") else min(95, len(checkpoint.get("completed_nodes") or []) * 9),
        "current_stage": case["status"],
        "completed_nodes": list(_NODE_META.keys()) if case["status"] == "COMPLETED" else list(checkpoint.get("completed_nodes") or []),
        "logs": [],
        "elapsed_seconds": 0.0,
        "error": case["report"] if case["status"] == "FAILED" else None,
    }


class CaseTriageUpdateRequest(BaseModel):
    notes: Optional[str] = None
    ioc_verdicts: Optional[dict[str, str]] = None


@app.put("/api/v1/cases/{case_id}/triage")
def update_case_triage_endpoint(case_id: str, req: CaseTriageUpdateRequest, request: Request):
    """Persist analyst investigation notes and per-IOC verdicts for an archived case."""
    try:
        updated = update_case_triage(case_id, notes=req.notes, ioc_verdicts=req.ioc_verdicts)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not updated:
        raise HTTPException(status_code=404, detail="Case not found")
    principal = getattr(request.state, "principal", {"user": "analyst"})
    record_audit_event(principal.get("user", "analyst"), "CASE_TRIAGE_UPDATE", case_id, "OK", f"{len(updated['ioc_verdicts'])} verdict(s)")
    return updated


@app.get("/api/v1/cases/{case_id}/export-zip")
def export_case_custody_zip(case_id: str, request: Request, redacted: bool = False):
    """Export a Chain-of-Custody ZIP bundle with reports, CSV/JSONL artifacts, STIX 2.1, MANIFEST.sha256, and optional PII/secret redaction."""
    case = get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    principal = getattr(request.state, "principal", {"user": "analyst"})
    related_audit = [ev for ev in get_audit_logs(limit=200) if ev.get("target") == case_id]
    zip_bytes = build_chain_of_custody_zip(case, audit_events=related_audit, redacted=redacted)
    record_audit_event(
        principal.get("user", "analyst"),
        "CUSTODY_EXPORT_ZIP",
        case_id,
        "OK",
        f"{len(zip_bytes)} bytes, redacted={redacted}",
    )
    suffix = "_redacted" if redacted else ""
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="sentinel_custody_{case_id[:8]}{suffix}.zip"'},
    )


@app.get("/api/v1/cases/{case_id}/stix")
def export_case_stix(case_id: str):
    """Generates and returns an OASIS STIX 2.1 bundle JSON for an archived case."""
    case = get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    artifacts = [ForensicArtifact(**a) for a in case.get("artifacts", [])]
    bundle_json = generate_stix_bundle(artifacts, case.get("report") or "")
    return Response(content=bundle_json, media_type="application/json")


@app.get("/api/v1/cases/{case_id}/sarif")
def export_case_sarif(case_id: str):
    """Generates and returns an OASIS SARIF v2.1.0 report for an archived case."""
    case = get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    sarif_doc = generate_sarif_report(case)
    return Response(
        content=json.dumps(sarif_doc, indent=2),
        media_type="application/sarif+json",
        headers={"Content-Disposition": f'attachment; filename="sentinel_{case_id[:8]}.sarif"'},
    )


@app.get("/api/v1/cases/{case_id}/attack-layer")
def export_case_attack_layer(case_id: str):
    """Generates and returns an official MITRE ATT&CK Navigator v4.5 layer JSON for an archived case."""
    case = get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    layer = generate_attack_navigator_layer(case)
    return Response(
        content=json.dumps(layer, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="sentinel_attack_layer_{case_id[:8]}.json"'},
    )


@app.post("/api/v1/stix")
def generate_ad_hoc_stix(payload: dict[str, Any] = Body(...)):
    """Generates an OASIS STIX 2.1 bundle JSON from in-memory artifacts (e.g. live scrapes)."""
    raw_arts = payload.get("artifacts") or []
    report_text = str(payload.get("report") or "")
    artifacts = [ForensicArtifact(**a) for a in raw_arts]
    bundle_json = generate_stix_bundle(artifacts, report_text)
    return Response(content=bundle_json, media_type="application/json")


def _safe_rule_filename(rule_type: str, filename: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename((filename or "").strip()))
    if not clean or clean.startswith("."):
        raise ValueError("Invalid rule filename.")
    expected_ext = ".yml" if rule_type == "sigma" else ".yar"
    if rule_type == "sigma" and not clean.endswith((".yml", ".yaml")):
        clean += expected_ext
    elif rule_type == "yara" and not clean.endswith((".yar", ".yara")):
        clean += expected_ext
    return clean


@app.get("/api/v1/allowlist")
def list_allowlist_endpoint():
    """Return configured organization false-positive allowlist entries."""
    return {"entries": list_allowlist_entries()}


@app.post("/api/v1/allowlist")
def add_allowlist_endpoint(req: AllowlistCreateRequest, request: Request):
    """Add an IP, CIDR, domain, process, or substring to the allowlist."""
    try:
        entry = add_allowlist_entry(req.pattern, kind=req.kind, note=req.note)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    principal = getattr(request.state, "principal", {"user": "analyst"})
    record_audit_event(principal.get("user", "analyst"), "ALLOWLIST_ADD", entry["pattern"], "OK", entry["kind"])
    return entry


@app.delete("/api/v1/allowlist/{entry_id}")
def delete_allowlist_endpoint(entry_id: str, request: Request):
    """Delete an organization allowlist entry."""
    if not delete_allowlist_entry(entry_id):
        raise HTTPException(status_code=404, detail="Allowlist entry not found")
    principal = getattr(request.state, "principal", {"user": "analyst"})
    record_audit_event(principal.get("user", "analyst"), "ALLOWLIST_DELETE", entry_id, "DELETED")
    return {"status": "deleted", "id": entry_id}


@app.get("/api/v1/intel/feeds")
def list_offline_feeds_endpoint():
    """List installed air-gapped offline threat-intel feeds."""
    return {"feeds": list_offline_feeds()}


@app.post("/api/v1/intel/feeds")
def import_offline_feed_endpoint(req: OfflineFeedImportRequest, request: Request):
    """Import air-gapped indicators from JSON/STIX, CSV, or line lists into SQLite."""
    try:
        res = import_offline_feed(req.feed_name, req.content, fmt=req.fmt)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    principal = getattr(request.state, "principal", {"user": "analyst"})
    record_audit_event(principal.get("user", "analyst"), "INTEL_FEED_IMPORT", res["feed_name"], "OK", f"{res['imported']} IOCs")
    return res


@app.delete("/api/v1/intel/feeds/{feed_name}")
def delete_offline_feed_endpoint(feed_name: str, request: Request):
    """Remove an installed offline threat-intel feed by name."""
    removed = delete_offline_feed(feed_name)
    if removed == 0:
        raise HTTPException(status_code=404, detail="Offline feed not found")
    principal = getattr(request.state, "principal", {"user": "analyst"})
    record_audit_event(principal.get("user", "analyst"), "INTEL_FEED_DELETE", feed_name, "DELETED", f"{removed} rows")
    return {"status": "deleted", "feed_name": feed_name, "removed": removed}


def _list_custom_rule_entries() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for rtype, exts in (("sigma", (".yml", ".yaml")), ("yara", (".yar", ".yara"))):
        d = get_custom_rules_dir(rtype)
        if not os.path.isdir(d):
            continue
        for name in sorted(os.listdir(d)):
            if name.endswith(exts):
                with open(os.path.join(d, name), "r", encoding="utf-8") as fh:
                    out.append({"rule_type": rtype, "filename": name, "content": fh.read()})
    return out


@app.get("/api/v1/rules/custom")
def list_custom_rules_endpoint():
    """List analyst-created Sigma and YARA rules stored under data/custom_rules."""
    return {"rules": _list_custom_rule_entries()}


@app.get("/api/v1/governance/export")
def export_governance_bundle_endpoint(request: Request):
    """Export portable JSON bundle of custom Sigma/YARA rules, allowlist patterns, and burst escalation policy."""
    bundle = {
        "schema": "sentinel-governance-v1",
        "exported_at": utc_now_iso(),
        "custom_rules": _list_custom_rule_entries(),
        "allowlist_entries": list_allowlist_entries(),
        "burst_config": get_burst_config(),
    }
    principal = getattr(request.state, "principal", {"user": "analyst"})
    record_audit_event(principal.get("user", "analyst"), "GOVERNANCE_EXPORT", "bundle", "OK", f"{len(bundle['custom_rules'])} rules")
    return Response(
        content=json.dumps(bundle, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="sentinel_governance_bundle.json"'},
    )


@app.post("/api/v1/governance/import")
def import_governance_bundle_endpoint(request: Request, payload: dict[str, Any] = Body(...)):
    """Validate and import a portable governance bundle (custom Sigma/YARA rules, allowlists, burst rule)."""
    if not isinstance(payload, dict) or payload.get("schema") != "sentinel-governance-v1":
        raise HTTPException(status_code=400, detail="Expected sentinel-governance-v1 bundle schema.")

    rules_imported = 0
    for item in payload.get("custom_rules") or []:
        if not isinstance(item, dict):
            continue
        rtype = str(item.get("rule_type") or "").strip().lower()
        content = str(item.get("content") or "")
        fname_raw = str(item.get("filename") or "")
        if rtype not in ("sigma", "yara"):
            raise HTTPException(status_code=400, detail=f"Unsupported rule_type '{rtype}' in bundle.")
        try:
            fname = _safe_rule_filename(rtype, fname_raw)
            if rtype == "sigma":
                validate_sigma_yaml(content)
            else:
                validate_yara_source(content)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid rule '{fname_raw}': {exc}")
        target_dir = get_custom_rules_dir(rtype)
        os.makedirs(target_dir, exist_ok=True)
        with open(os.path.join(target_dir, fname), "w", encoding="utf-8") as fh:
            fh.write(content)
        rules_imported += 1

    existing_patterns = {(e["pattern"], e["kind"]) for e in list_allowlist_entries()}
    allowlist_imported = 0
    for entry in payload.get("allowlist_entries") or []:
        if not isinstance(entry, dict) or not entry.get("pattern"):
            continue
        pat = str(entry["pattern"]).strip()
        kind = str(entry.get("kind") or "auto").strip().lower()
        if (pat, kind) not in existing_patterns:
            add_allowlist_entry(pat, kind=kind, note=str(entry.get("note") or "Imported bundle"))
            existing_patterns.add((pat, kind))
            allowlist_imported += 1

    burst_in = payload.get("burst_config")
    if isinstance(burst_in, dict):
        update_burst_config(
            enabled=burst_in.get("enabled"),
            threshold=burst_in.get("threshold"),
            window_minutes=burst_in.get("window_minutes"),
            cooldown_minutes=burst_in.get("cooldown_minutes"),
            fast_mode=burst_in.get("fast_mode"),
            llm_model=burst_in.get("llm_model"),
        )

    principal = getattr(request.state, "principal", {"user": "analyst"})
    record_audit_event(
        principal.get("user", "analyst"),
        "GOVERNANCE_IMPORT",
        "bundle",
        "OK",
        f"{rules_imported} rule(s), {allowlist_imported} allowlist",
    )
    return {"status": "imported", "rules_imported": rules_imported, "allowlist_imported": allowlist_imported}


@app.post("/api/v1/rules/custom")
def save_custom_rule_endpoint(req: CustomRuleSaveRequest, request: Request):
    """Validate and store a custom Sigma YAML or YARA rule into writable storage."""
    rtype = (req.rule_type or "").strip().lower()
    if rtype not in ("sigma", "yara"):
        raise HTTPException(status_code=400, detail="rule_type must be 'sigma' or 'yara'.")
    try:
        fname = _safe_rule_filename(rtype, req.filename)
        if rtype == "sigma":
            validate_sigma_yaml(req.content)
        else:
            validate_yara_source(req.content)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    target_dir = get_custom_rules_dir(rtype)
    os.makedirs(target_dir, exist_ok=True)
    target_path = os.path.join(target_dir, fname)
    with open(target_path, "w", encoding="utf-8") as fh:
        fh.write(req.content)

    principal = getattr(request.state, "principal", {"user": "analyst"})
    record_audit_event(principal.get("user", "analyst"), "CUSTOM_RULE_SAVE", f"{rtype}/{fname}", "OK")
    return {"status": "saved", "rule_type": rtype, "filename": fname}


@app.delete("/api/v1/rules/custom/{rule_type}/{filename}")
def delete_custom_rule_endpoint(rule_type: str, filename: str, request: Request):
    """Remove an analyst-created Sigma or YARA rule."""
    rtype = (rule_type or "").strip().lower()
    if rtype not in ("sigma", "yara"):
        raise HTTPException(status_code=400, detail="rule_type must be 'sigma' or 'yara'.")
    fname = os.path.basename(filename)
    target = os.path.join(get_custom_rules_dir(rtype), fname)
    if not os.path.isfile(target):
        raise HTTPException(status_code=404, detail="Custom rule not found")
    os.remove(target)
    principal = getattr(request.state, "principal", {"user": "analyst"})
    record_audit_event(principal.get("user", "analyst"), "CUSTOM_RULE_DELETE", f"{rtype}/{fname}", "DELETED")
    return {"status": "deleted", "rule_type": rtype, "filename": fname}


@app.post("/api/v1/rules/test")
def test_custom_rule_endpoint(req: CustomRuleTestRequest):
    """Dry-run a candidate Sigma YAML or YARA rule against sample telemetry or an archived case."""
    rtype = (req.rule_type or "").strip().lower()
    if rtype not in ("sigma", "yara"):
        raise HTTPException(status_code=400, detail="rule_type must be 'sigma' or 'yara'.")

    arts: list[ForensicArtifact] = []
    if req.case_id:
        case = get_case(req.case_id)
        if not case:
            raise HTTPException(status_code=404, detail="Case not found for rule testing")
        arts.extend(ForensicArtifact(**a) for a in (case.get("artifacts") or []))
    if req.sample_text.strip():
        arts.append(
            ForensicArtifact(
                timestamp="2026-01-01T00:00:00Z",
                source_type="EVTX_4688",
                host="TEST-HOST",
                user="analyst",
                details=req.sample_text,
            )
        )
    if not arts:
        raise HTTPException(status_code=400, detail="Provide sample_text or a valid case_id to test against.")

    try:
        if rtype == "sigma":
            doc = validate_sigma_yaml(req.content)
            hits = []
            for a in arts:
                hits.extend(evaluate_artifact_against_sigma(a, [doc]))
        else:
            validate_yara_source(req.content)
            hits = []
            for a in arts:
                hits.extend(scan_data_with_yara(a.details, host=a.host or "TEST-HOST", custom_source=req.content))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    return {"valid": True, "matches_count": len(hits), "matches": [h.model_dump() for h in hits]}


@app.post("/api/v1/rules/synthesize")
def synthesize_sigma_rule_endpoint(req: SigmaSynthesizeRequest, request: Request):
    """Synthesize a validated Sigma YAML rule directly from an IOC/finding (optionally persisting to Rule Studio)."""
    try:
        synth = synthesize_sigma_rule_from_finding(
            indicator=req.indicator,
            source_type=req.source_type,
            details=req.details,
            title=req.title,
            mitre_id=req.mitre_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    saved = False
    if req.save:
        fname = _safe_rule_filename("sigma", synth["filename"])
        target_dir = get_custom_rules_dir("sigma")
        os.makedirs(target_dir, exist_ok=True)
        with open(os.path.join(target_dir, fname), "w", encoding="utf-8") as fh:
            fh.write(synth["content"])
        saved = True
        principal = getattr(request.state, "principal", {"user": "analyst"})
        record_audit_event(principal.get("user", "analyst"), "CUSTOM_RULE_SYNTHESIZE", f"sigma/{fname}", "SAVED", req.indicator[:80])

    return {
        "filename": synth["filename"],
        "rule_type": "sigma",
        "content": synth["content"],
        "saved": saved,
    }


@app.get("/taxii2/")
def taxii_discovery():
    """OASIS TAXII 2.1 Discovery endpoint."""
    return Response(content=json.dumps(build_taxii_discovery()), media_type="application/taxii+json;version=2.1")


@app.get("/taxii2/sentinel/")
@app.get("/taxii2/sentinel/collections/")
def taxii_collections():
    """OASIS TAXII 2.1 Collections listing."""
    return Response(content=json.dumps(build_taxii_collections()), media_type="application/taxii+json;version=2.1")


@app.get("/taxii2/sentinel/collections/indicators/objects/")
def taxii_collection_objects(limit: int = 200):
    """OASIS TAXII 2.1 STIX indicator feed across archived cases."""
    rows = get_all_cases()
    completed = [c for c in (get_case(r["id"]) for r in rows[:30]) if c and c.get("status") == "COMPLETED"]
    envelope = build_taxii_objects_envelope(completed, limit=max(1, min(limit, 500)))
    return Response(content=json.dumps(envelope), media_type="application/taxii+json;version=2.1")


def _collect_rule_inventory() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    sigma_rules: list[dict[str, Any]] = []
    sigma_dirs = [(os.path.join(ROOT_DIR, "rules", "sigma"), False), (get_custom_rules_dir("sigma"), True)]
    for sdir, is_custom in sigma_dirs:
        for path in sorted(glob.glob(os.path.join(sdir, "*.yml")) + glob.glob(os.path.join(sdir, "*.yaml"))):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    doc = yaml.safe_load(fh) or {}
                sigma_rules.append({
                    "file": os.path.basename(path),
                    "title": doc.get("title", os.path.basename(path)),
                    "level": doc.get("level", "medium"),
                    "product": (doc.get("logsource") or {}).get("product", "generic"),
                    "tags": doc.get("tags", []),
                    "custom": is_custom,
                })
            except Exception:
                pass

    yara_files: list[dict[str, Any]] = []
    yara_dirs = [(os.path.join(ROOT_DIR, "rules", "yara"), False), (get_custom_rules_dir("yara"), True)]
    for ydir, is_custom in yara_dirs:
        for path in sorted(glob.glob(os.path.join(ydir, "*.yar")) + glob.glob(os.path.join(ydir, "*.yara"))):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    content = fh.read()
                names = re.findall(r"^\s*rule\s+([A-Za-z0-9_]+)", content, re.M)
                yara_files.append({"file": os.path.basename(path), "rules": names, "count": len(names), "custom": is_custom})
            except Exception:
                pass
    return sigma_rules, yara_files


def _check_ollama_status(timeout: float = 2.0) -> tuple[str, bool, list[str]]:
    base_url = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
    ollama_online = False
    models: list[str] = []
    try:
        sess = requests.Session()
        if any(h in base_url for h in ("localhost", "127.0.0.1", "0.0.0.0", "::1", "sentinel", "sentinel.local")):
            sess.trust_env = False
        resp = sess.get(f"{base_url}/api/tags", timeout=timeout)
        if resp.status_code == 200:
            ollama_online = True
            models = [m["name"] for m in resp.json().get("models", []) if "name" in m]
    except Exception:
        pass
    return base_url, ollama_online, models


@app.get("/api/v1/kb/status")
def kb_status_endpoint():
    """Return local ChromaDB MITRE ATT&CK STIX 2.1 embedding counts by category."""
    return get_kb_stats()


@app.get("/api/v1/kb/search")
def kb_search_endpoint(q: str, category: str = "", top_k: int = 5):
    """Query local ChromaDB MITRE ATT&CK vector store across techniques, groups, software, and mitigations."""
    if not (q or "").strip():
        raise HTTPException(status_code=400, detail="Query parameter 'q' is required.")
    matches = get_mitre_mapping(
        q.strip(),
        top_k=max(1, min(int(top_k), 15)),
        category=category.strip() or None,
    )
    return {"query": q.strip(), "category": category.strip() or "all", "matches": matches}


@app.post("/api/v1/kb/ingest")
async def kb_ingest_endpoint(request: Request, file: UploadFile = File(...)):
    """Upload and index an air-gapped MITRE ATT&CK STIX 2.1 JSON bundle into local ChromaDB."""
    try:
        max_mb = max(1, int(os.environ.get("SENTINEL_MAX_UPLOAD_MB", "100")))
    except ValueError:
        max_mb = 100
    raw = await file.read(max_mb * 1024 * 1024 + 1)
    if len(raw) > max_mb * 1024 * 1024:
        raise HTTPException(status_code=413, detail=f"STIX bundle exceeds {max_mb} MB limit.")
    try:
        stix_data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid STIX 2.1 JSON: {exc}")
    if not isinstance(stix_data, dict) or not isinstance(stix_data.get("objects"), list):
        raise HTTPException(status_code=400, detail="STIX 2.1 bundle must contain a top-level 'objects' array.")

    indexed = ingest_stix_bundle(stix_data)
    clear_mitre_cache()
    principal = getattr(request.state, "principal", {"user": "analyst"})
    record_audit_event(principal.get("user", "analyst"), "KB_INGEST", file.filename or "stix.json", "OK", f"{indexed} docs")
    return {"status": "indexed", "indexed_count": indexed, "stats": get_kb_stats()}


@app.post("/api/v1/mcp")
def mcp_http_endpoint(payload: dict[str, Any] = Body(...)):
    """Execute JSON-RPC 2.0 MCP requests over HTTP alongside stdio transport."""
    resp = handle_mcp_request(payload)
    if resp is None:
        return Response(status_code=204)
    return resp


@app.get("/api/v1/system/status")
def system_status():
    """Returns local Ollama availability, available models, air-gap status, and loaded detection rules."""
    base_url, ollama_online, models = _check_ollama_status(timeout=2.0)
    sigma_rules, yara_files = _collect_rule_inventory()

    syslog_rx = getattr(app.state, "syslog_receiver", None)
    syslog_tcp_rx = getattr(app.state, "syslog_tcp_receiver", None)
    try:
        num_ctx = max(1024, int(os.environ.get("SENTINEL_OLLAMA_NUM_CTX", "8192").strip() or "8192"))
    except ValueError:
        num_ctx = 8192
    default_model = get_default_llm_model()
    reasoning_env = os.environ.get("SENTINEL_OLLAMA_REASONING", "").strip().lower()
    if reasoning_env in ("1", "true", "yes"):
        reasoning_enabled = True
    elif reasoning_env in ("0", "false", "no"):
        reasoning_enabled = False
    else:
        reasoning_enabled = not default_model.lower().startswith("qwen3")

    return {
        "version": "3.0.0",
        "airgapped": os.environ.get("SENTINEL_AIRGAPPED", "1") == "1",
        "ollama_base_url": base_url,
        "ollama_online": ollama_online,
        "ollama_models": models,
        "default_model": default_model,
        "ollama_keep_alive": os.environ.get("SENTINEL_OLLAMA_KEEP_ALIVE", "2m").strip() or "2m",
        "ollama_num_ctx": num_ctx,
        "ollama_reasoning": reasoning_enabled,
        "sigma_rules": sigma_rules,
        "yara_files": yara_files,
        "yara_total_rules": sum(f["count"] for f in yara_files),
        "syslog_receiver_active": bool(syslog_rx and syslog_rx.is_alive()),
        "syslog_port": int(os.environ.get("SENTINEL_SYSLOG_PORT", "5140")),
        "syslog_tcp_active": bool(syslog_tcp_rx and syslog_tcp_rx.is_alive()),
        "syslog_tcp_port": int(os.environ.get("SENTINEL_SYSLOG_TCP_PORT", "5141")),
        "auth_enabled": is_auth_enabled(),
        "worker_mode": os.environ.get("SENTINEL_WORKER_MODE", "embedded"),
        "allowlist_count": len(list_allowlist_entries()),
        "offline_feed_count": len(list_offline_feeds()),
        "kb_stats": get_kb_stats(),
    }


@app.get("/metrics", include_in_schema=False)
def prometheus_metrics():
    """Expose Prometheus / OpenMetrics runtime gauges and counters."""
    cases = get_all_cases()
    case_buckets: dict[tuple[str, str], int] = defaultdict(int)
    for c in cases:
        case_buckets[(str(c.get("status") or "UNKNOWN"), str(c.get("severity") or "LOW"))] += 1

    jobs = list_jobs(limit=200)
    job_buckets: dict[str, int] = defaultdict(int)
    for j in jobs:
        job_buckets[str(j.get("status") or "UNKNOWN")] += 1

    sigma_rules, yara_files = _collect_rule_inventory()
    _, ollama_online, _ = _check_ollama_status(timeout=0.5)
    syslog_rx = getattr(app.state, "syslog_receiver", None)
    syslog_tcp_rx = getattr(app.state, "syslog_tcp_receiver", None)
    kb_stats = get_kb_stats()

    lines = [
        "# HELP sentinel_cases_total Total forensic cases by status and severity.",
        "# TYPE sentinel_cases_total gauge",
    ]
    for (st, sev), cnt in sorted(case_buckets.items()):
        lines.append(f'sentinel_cases_total{{status="{st}",severity="{sev}"}} {cnt}')
    if not case_buckets:
        lines.append('sentinel_cases_total{status="NONE",severity="LOW"} 0')

    lines.extend([
        "# HELP sentinel_jobs_total Background/worker jobs by status.",
        "# TYPE sentinel_jobs_total gauge",
    ])
    for st, cnt in sorted(job_buckets.items()):
        lines.append(f'sentinel_jobs_total{{status="{st}"}} {cnt}')
    if not job_buckets:
        lines.append('sentinel_jobs_total{status="IDLE"} 0')

    lines.extend([
        "# HELP sentinel_live_events_buffered Current rows in SQLite live_events buffer.",
        "# TYPE sentinel_live_events_buffered gauge",
        f"sentinel_live_events_buffered {len(get_live_buffer(limit=500))}",
        "# HELP sentinel_audit_events_total Total immutable audit log entries (sampled up to 500).",
        "# TYPE sentinel_audit_events_total gauge",
        f"sentinel_audit_events_total {len(get_audit_logs(limit=500))}",
        "# HELP sentinel_sigma_rules_loaded Active built-in and custom Sigma rules.",
        "# TYPE sentinel_sigma_rules_loaded gauge",
        f"sentinel_sigma_rules_loaded {len(sigma_rules)}",
        "# HELP sentinel_yara_rules_loaded Active built-in and custom YARA signatures.",
        "# TYPE sentinel_yara_rules_loaded gauge",
        f"sentinel_yara_rules_loaded {sum(f['count'] for f in yara_files)}",
        "# HELP sentinel_allowlist_entries_total Active organization allowlist patterns.",
        "# TYPE sentinel_allowlist_entries_total gauge",
        f"sentinel_allowlist_entries_total {len(list_allowlist_entries())}",
        "# HELP sentinel_offline_feeds_total Imported offline threat intel feeds.",
        "# TYPE sentinel_offline_feeds_total gauge",
        f"sentinel_offline_feeds_total {len(list_offline_feeds())}",
        "# HELP sentinel_kb_documents_total Indexed MITRE ATT&CK STIX documents in ChromaDB.",
        "# TYPE sentinel_kb_documents_total gauge",
        f"sentinel_kb_documents_total {kb_stats.get('total_documents', 0)}",
        "# HELP sentinel_ollama_up Whether configured local Ollama runtime responded (1=up, 0=down).",
        "# TYPE sentinel_ollama_up gauge",
        f"sentinel_ollama_up {1 if ollama_online else 0}",
        "# HELP sentinel_syslog_receiver_up Whether Syslog listener threads are active.",
        "# TYPE sentinel_syslog_receiver_up gauge",
        f'sentinel_syslog_receiver_up{{transport="udp"}} {1 if (syslog_rx and syslog_rx.is_alive()) else 0}',
        f'sentinel_syslog_receiver_up{{transport="tcp"}} {1 if (syslog_tcp_rx and syslog_tcp_rx.is_alive()) else 0}',
    ])
    return Response(content="\n".join(lines) + "\n", media_type="text/plain; version=0.0.4; charset=utf-8")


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


# Serve compiled React SPA if present (keep API & Swagger /docs priority above)
if os.path.isdir(FRONTEND_DIST):
    assets_dir = os.path.join(FRONTEND_DIST, "assets")
    if os.path.isdir(assets_dir):
        app.mount("/assets", StaticFiles(directory=assets_dir), name="spa-assets")

    @app.get("/", include_in_schema=False)
    def serve_spa_root():
        return FileResponse(os.path.join(FRONTEND_DIST, "index.html"))
