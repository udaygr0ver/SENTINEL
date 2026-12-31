from __future__ import annotations

import glob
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

from fastapi import BackgroundTasks, Body, FastAPI, File, Form, HTTPException, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from src.agent.graph import build_forensic_graph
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
from src.collectors.live_ingest import clear_live_buffer, get_live_buffer, ingest_webhook_events
from src.collectors.ssh_collector import collect_remote_ssh_telemetry
from src.collectors.watch_folder import scan_watch_folder
from src.db.case_manager import create_case, fail_case, get_all_cases, get_case, update_case
from src.enrichment.threat_intel import enrich_iocs
from src.eval.adversary_emulation import run_adversary_emulation
from src.eval.benchmark import run_benchmark
from src.reporting.stix_exporter import generate_stix_bundle
from src.schema import ForensicArtifact

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND_DIST = os.path.join(ROOT_DIR, "frontend", "dist")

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


def run_analysis_task(
    case_id: str,
    file_paths: list[str],
    llm_model: str,
    vt_key: str,
    abuse_key: str,
    initial_artifacts: Optional[list[ForensicArtifact]] = None,
):
    """Background task to run the LangGraph pipeline on uploaded files or live-collected artifacts."""
    started_at = time.time()
    _set_progress(
        case_id,
        status="IN_PROGRESS",
        progress=5,
        current_stage="Initializing Multi-Agent Graph",
        completed_nodes=[],
        logs=[{"node": "init", "label": "Initialized", "message": f"Queued {len(file_paths)} file(s) with {llm_model}", "pct": 5}],
        error=None,
    )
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
            for node_name, state_update in output.items():
                final_state.update(state_update)
                pct, label, msg = _NODE_META.get(node_name, (50, node_name, f"Completed {node_name}"))
                _append_log(case_id, node_name, pct, label, msg, started_at)

        if vt_key or abuse_key:
            _set_progress(case_id, progress=99, current_stage="External Threat Intel Enrichment")
            iocs = [a.ioc_detected for a in final_state.get("artifacts", []) if a.ioc_detected]
            final_state["threat_intel"] = enrich_iocs(iocs, vt_key, abuse_key)
        else:
            final_state["threat_intel"] = {}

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


@app.post("/api/v1/demo")
async def run_bundled_demo(
    background_tasks: BackgroundTasks,
    llm_model: str = "llama3.1",
):
    """Stages bundled multi-domain demo evidence and runs the full investigation pipeline."""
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

    case_id = create_case(llm_model)
    os.makedirs("temp_api_uploads", exist_ok=True)
    staged_paths: list[str] = []
    for src_fp in source_files:
        dst_fp = os.path.join("temp_api_uploads", f"{case_id}_{os.path.basename(src_fp)}")
        shutil.copy2(src_fp, dst_fp)
        staged_paths.append(dst_fp)

    background_tasks.add_task(run_analysis_task, case_id, staged_paths, llm_model, "", "")
    return {
        "status": "Analysis Started",
        "case_id": case_id,
        "files": [os.path.basename(f) for f in source_files],
    }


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
    log_minutes: int = 15
    custom_log_path: Optional[str] = None
    auto_investigate: bool = True
    llm_model: str = "llama3.1"


class CloudCollectRequest(BaseModel):
    provider: str  # "aws", "azure", "gcp", or "oci"
    lookback_hours: int = 24
    max_events: int = 50
    auto_investigate: bool = True
    llm_model: str = "llama3.1"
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


def _finalize_ssh_collection(
    background_tasks: BackgroundTasks,
    res: dict[str, Any],
    auto_investigate: bool,
    llm_model: str,
) -> dict[str, Any]:
    case_id = None
    if auto_investigate and res["artifacts"]:
        case_id = create_case(llm_model)
        _set_progress(
            case_id,
            status="IN_PROGRESS",
            progress=5,
            current_stage=f"Queued Remote SSH Telemetry ({res['hostname']})",
            completed_nodes=[],
            logs=[],
        )
        background_tasks.add_task(run_analysis_task, case_id, [], llm_model, "", "", res["artifacts"])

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
            log_minutes=req.log_minutes,
            custom_log_path=req.custom_log_path,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"SSH collection failed: {exc}")

    return _finalize_ssh_collection(background_tasks, res, req.auto_investigate, req.llm_model)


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
    log_minutes: int = Form(15),
    custom_log_path: Optional[str] = Form(None),
    auto_investigate: bool = Form(True),
    llm_model: str = Form("llama3.1"),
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
            log_minutes=log_minutes,
            custom_log_path=custom_log_path,
        )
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

    return _finalize_ssh_collection(background_tasks, res, auto_investigate, llm_model)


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
    if req.auto_investigate and res["artifacts"]:
        case_id = create_case(req.llm_model)
        _set_progress(
            case_id,
            status="IN_PROGRESS",
            progress=5,
            current_stage=f"Queued {res['provider']} Logs",
            completed_nodes=[],
            logs=[],
        )
        background_tasks.add_task(run_analysis_task, case_id, [], req.llm_model, "", "", res["artifacts"])

    return {
        **{k: v for k, v in res.items() if k != "artifacts"},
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
        "artifacts": [a.model_dump() for a in res["artifacts"]],
        "sigma_hits": res["sigma_hits"],
        "case_id": res["case_id"],
    }


@app.get("/api/v1/live/telemetry")
def live_telemetry_feed(limit: int = 100):
    """Return recent live syslog and webhook events stored in the telemetry buffer."""
    items = get_live_buffer(limit=limit)
    return {"count": len(items), "events": items}


@app.delete("/api/v1/live/telemetry")
def clear_live_telemetry_feed():
    """Clear the live syslog and webhook ring buffer."""
    clear_live_buffer()
    return {"status": "cleared", "count": 0}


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


@app.get("/api/v1/cases/{case_id}/status")
def get_case_status(case_id: str):
    """Returns real-time node execution progress for an active or completed investigation."""
    with _PROGRESS_LOCK:
        if case_id in CASE_PROGRESS:
            return dict(CASE_PROGRESS[case_id])

    case = get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return {
        "case_id": case_id,
        "status": case["status"],
        "progress": 100 if case["status"] in ("COMPLETED", "FAILED") else 0,
        "current_stage": case["status"],
        "completed_nodes": list(_NODE_META.keys()) if case["status"] == "COMPLETED" else [],
        "logs": [],
        "elapsed_seconds": 0.0,
        "error": case["report"] if case["status"] == "FAILED" else None,
    }


@app.get("/api/v1/cases/{case_id}/stix")
def export_case_stix(case_id: str):
    """Generates and returns an OASIS STIX 2.1 bundle JSON for an archived case."""
    case = get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    artifacts = [ForensicArtifact(**a) for a in case.get("artifacts", [])]
    bundle_json = generate_stix_bundle(artifacts, case.get("report") or "")
    return Response(content=bundle_json, media_type="application/json")


@app.post("/api/v1/stix")
def generate_ad_hoc_stix(payload: dict[str, Any] = Body(...)):
    """Generates an OASIS STIX 2.1 bundle JSON from in-memory artifacts (e.g. live scrapes)."""
    raw_arts = payload.get("artifacts") or []
    report_text = str(payload.get("report") or "")
    artifacts = [ForensicArtifact(**a) for a in raw_arts]
    bundle_json = generate_stix_bundle(artifacts, report_text)
    return Response(content=bundle_json, media_type="application/json")


@app.get("/api/v1/system/status")
def system_status():
    """Returns local Ollama availability, available models, air-gap status, and loaded detection rules."""
    base_url = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
    ollama_online = False
    models: list[str] = []
    try:
        sess = requests.Session()
        if any(h in base_url for h in ("localhost", "127.0.0.1", "0.0.0.0", "::1", "sentinel", "sentinel.local")):
            sess.trust_env = False
        resp = sess.get(f"{base_url}/api/tags", timeout=2)
        if resp.status_code == 200:
            ollama_online = True
            models = [m["name"] for m in resp.json().get("models", []) if "name" in m]
    except Exception:
        pass

    sigma_rules: list[dict[str, Any]] = []
    for path in sorted(glob.glob(os.path.join(ROOT_DIR, "rules", "sigma", "*.yml"))):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                doc = yaml.safe_load(fh) or {}
            sigma_rules.append({
                "file": os.path.basename(path),
                "title": doc.get("title", os.path.basename(path)),
                "level": doc.get("level", "medium"),
                "product": (doc.get("logsource") or {}).get("product", "generic"),
                "tags": doc.get("tags", []),
            })
        except Exception:
            pass

    yara_files: list[dict[str, Any]] = []
    for path in sorted(glob.glob(os.path.join(ROOT_DIR, "rules", "yara", "*.yar"))):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                content = fh.read()
            names = re.findall(r"^\s*rule\s+([A-Za-z0-9_]+)", content, re.M)
            yara_files.append({"file": os.path.basename(path), "rules": names, "count": len(names)})
        except Exception:
            pass

    return {
        "version": "3.0.0",
        "airgapped": os.environ.get("SENTINEL_AIRGAPPED", "1") == "1",
        "ollama_base_url": base_url,
        "ollama_online": ollama_online,
        "ollama_models": models,
        "sigma_rules": sigma_rules,
        "yara_files": yara_files,
        "yara_total_rules": sum(f["count"] for f in yara_files),
    }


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
