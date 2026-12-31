from __future__ import annotations

import json
from typing import Any

from src.schema import ForensicArtifact, utc_now_iso

_HIGH_RISK_AWS_EVENTS = {
    "ConsoleLogin",
    "CreateAccessKey",
    "CreateUser",
    "AttachUserPolicy",
    "AttachRolePolicy",
    "AssumeRole",
    "StopLogging",
    "DeleteTrail",
    "AuthorizeSecurityGroupIngress",
    "ListBuckets",
    "GetBucketPolicy",
    "PutBucketPolicy",
    "GetObject",
    "RunInstances",
}

_HIGH_RISK_AZURE_OPS = (
    "authorization/roleAssignments/write",
    "storage/storageAccounts/listKeys",
    "compute/virtualMachines/runCommand",
    "network/networkSecurityGroups/securityRules/write",
    "insights/diagnosticSettings/delete",
)


def _normalize_aws_record(rec: dict[str, Any]) -> ForensicArtifact | None:
    event_name = rec.get("eventName")
    if not event_name:
        return None

    ts = rec.get("eventTime") or utc_now_iso()
    src_ip = rec.get("sourceIPAddress")
    identity = rec.get("userIdentity", {}) or {}
    user = (
        identity.get("userName")
        or identity.get("arn")
        or identity.get("principalId")
        or identity.get("type", "UNKNOWN")
    )
    region = rec.get("awsRegion", "global")
    event_source = rec.get("eventSource", "aws")
    error_code = rec.get("errorCode") or rec.get("errorMessage")
    req_params = rec.get("requestParameters") or {}

    is_suspicious = event_name in _HIGH_RISK_AWS_EVENTS or bool(error_code)
    if event_name == "ConsoleLogin":
        login_res = (rec.get("responseElements") or {}).get("ConsoleLogin", "")
        if login_res == "Failure":
            is_suspicious = True

    details = f"AWS {event_source}::{event_name} (Region: {region})"
    if error_code:
        details += f" [Error: {error_code}]"
    if req_params:
        details += f" Params: {json.dumps(req_params)[:180]}"

    ioc = src_ip if (is_suspicious and src_ip and src_ip != "AWS Internal") else None

    return ForensicArtifact(
        timestamp=ts,
        source_type="CLOUD_AWS_CLOUDTRAIL",
        host=f"aws-{region}",
        user=str(user),
        details=details,
        ioc_detected=ioc,
    )


def _normalize_azure_record(rec: dict[str, Any]) -> ForensicArtifact | None:
    op = rec.get("operationName")
    if isinstance(op, dict):
        op_name = op.get("value") or op.get("localizedValue") or ""
    else:
        op_name = str(op or "")

    if not op_name:
        return None

    ts = rec.get("eventTimestamp") or rec.get("time") or utc_now_iso()
    caller = rec.get("caller") or "UNKNOWN"
    http_req = rec.get("httpRequest") or {}
    src_ip = rec.get("callerIpAddress") or http_req.get("clientIpAddress")
    status_obj = rec.get("status") or {}
    status = status_obj.get("value") if isinstance(status_obj, dict) else str(status_obj)
    resource = rec.get("resourceId", "azure-subscription")

    is_suspicious = any(risk.lower() in op_name.lower() for risk in _HIGH_RISK_AZURE_OPS) or str(status).lower() == "failed"

    return ForensicArtifact(
        timestamp=ts,
        source_type="CLOUD_AZURE_ACTIVITY",
        host="azure-cloud",
        user=str(caller),
        details=f"Azure Operation: {op_name} | Status: {status or 'Unknown'} | Resource: {str(resource)[-100:]}",
        ioc_detected=src_ip if is_suspicious and src_ip else None,
    )


def _load_records(file_path: str) -> list[dict[str, Any]]:
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        raw = f.read().strip()
    if not raw:
        return []

    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            if "Records" in parsed and isinstance(parsed["Records"], list):
                return [r for r in parsed["Records"] if isinstance(r, dict)]
            if "value" in parsed and isinstance(parsed["value"], list):
                return [r for r in parsed["value"] if isinstance(r, dict)]
            return [parsed]
        if isinstance(parsed, list):
            return [r for r in parsed if isinstance(r, dict)]
    except json.JSONDecodeError:
        records: list[dict[str, Any]] = []
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    records.append(obj)
            except json.JSONDecodeError:
                continue
        return records
    return []


def parse_cloud_records(records: list[dict[str, Any]]) -> list[ForensicArtifact]:
    """Normalizes a list of AWS CloudTrail or Azure Activity Log JSON records into ForensicArtifacts."""
    artifacts: list[ForensicArtifact] = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        if "eventName" in rec and ("eventSource" in rec or "userIdentity" in rec):
            art = _normalize_aws_record(rec)
        elif "operationName" in rec or "callerIpAddress" in rec or "resourceId" in rec:
            art = _normalize_azure_record(rec)
        else:
            art = None
        if art:
            artifacts.append(art)
    return artifacts


def parse_cloud_logs(file_path: str) -> list[ForensicArtifact]:
    """Parses AWS CloudTrail and Azure Activity Log JSON/JSONL files into ForensicArtifacts."""
    try:
        records = _load_records(file_path)
        return parse_cloud_records(records)
    except Exception as e:
        print(f"Error parsing Cloud logs {file_path}: {e}")
        return []
