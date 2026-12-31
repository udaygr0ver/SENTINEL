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

_HIGH_RISK_GCP_METHODS = (
    "SetIamPolicy",
    "CreateServiceAccountKey",
    "CreateServiceAccount",
    "DeleteSink",
    "UpdateSink",
    "CreateRole",
    "UpdateRole",
    "firewalls.insert",
    "firewalls.patch",
    "instances.insert",
    "storage.setIamPermissions",
)

_HIGH_RISK_OCI_EVENTS = (
    "CreateApiKey",
    "AddUserToGroup",
    "CreateUser",
    "CreatePolicy",
    "UpdatePolicy",
    "UpdateDynamicGroup",
    "DeleteAuditConfiguration",
    "UpdateSecurityList",
    "CreateAuthToken",
    "DeleteBucket",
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


def _normalize_gcp_record(rec: dict[str, Any]) -> ForensicArtifact | None:
    proto = rec.get("protoPayload") or {}
    method_name = proto.get("methodName") or rec.get("methodName") or ""
    if not method_name and "logName" not in rec:
        return None

    service_name = proto.get("serviceName") or "googleapis.com"
    method_display = method_name or str(rec.get("logName", "")).split("/")[-1]
    ts = rec.get("timestamp") or rec.get("receiveTimestamp") or utc_now_iso()
    auth_info = proto.get("authenticationInfo") or {}
    principal = auth_info.get("principalEmail") or auth_info.get("principalSubject") or "UNKNOWN"
    req_meta = proto.get("requestMetadata") or {}
    caller_ip = req_meta.get("callerIp")
    resource_name = proto.get("resourceName") or (rec.get("resource") or {}).get("type") or "gcp-project"
    status_obj = proto.get("status") or {}
    status_code = status_obj.get("code", 0) if isinstance(status_obj, dict) else 0
    status_msg = status_obj.get("message", "") if isinstance(status_obj, dict) else ""

    is_suspicious = (
        any(risk.lower() in method_display.lower() for risk in _HIGH_RISK_GCP_METHODS)
        or (isinstance(status_code, int) and status_code != 0)
    )
    details = f"GCP {service_name}::{method_display} | Resource: {str(resource_name)[-120:]}"
    if status_code:
        details += f" [Status {status_code}: {status_msg[:80]}]"

    ioc = caller_ip if (is_suspicious and caller_ip and caller_ip != "private") else None
    return ForensicArtifact(
        timestamp=ts,
        source_type="CLOUD_GCP_AUDIT",
        host="gcp-cloud",
        user=str(principal),
        details=details,
        ioc_detected=ioc,
    )


def _normalize_oci_record(rec: dict[str, Any]) -> ForensicArtifact | None:
    data = rec.get("data") if isinstance(rec.get("data"), dict) else {}
    event_name = data.get("eventName") or rec.get("eventType") or ""
    if not event_name:
        return None

    ts = rec.get("eventTime") or rec.get("time") or utc_now_iso()
    identity = data.get("identity") or {}
    principal = (
        identity.get("principalName")
        or identity.get("principalId")
        or identity.get("userName")
        or "UNKNOWN"
    )
    src_ip = identity.get("ipAddress") or data.get("ipAddress")
    compartment = data.get("compartmentName") or data.get("compartmentId") or "oci-tenancy"
    resource_name = data.get("resourceName") or data.get("resourceId") or "oci-resource"
    resp = data.get("response") or {}
    status_str = str(resp.get("status") or "")
    try:
        http_err = int(status_str) >= 400
    except ValueError:
        http_err = False

    is_suspicious = any(risk.lower() in str(event_name).lower() for risk in _HIGH_RISK_OCI_EVENTS) or http_err
    details = (
        f"OCI Audit::{event_name} | Compartment: {str(compartment)[-60:]} | "
        f"Resource: {str(resource_name)[-80:]} | HTTP Status: {status_str or '200'}"
    )
    return ForensicArtifact(
        timestamp=ts,
        source_type="CLOUD_OCI_AUDIT",
        host="oracle-cloud",
        user=str(principal),
        details=details,
        ioc_detected=src_ip if (is_suspicious and src_ip) else None,
    )


def _load_records(file_path: str) -> list[dict[str, Any]]:
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        raw = f.read().strip()
    if not raw:
        return []

    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            for key in ("Records", "value", "entries", "data"):
                if key in parsed and isinstance(parsed[key], list):
                    return [r for r in parsed[key] if isinstance(r, dict)]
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
    """Normalizes AWS CloudTrail, Azure Activity, GCP Audit, and OCI Audit JSON records into ForensicArtifacts."""
    artifacts: list[ForensicArtifact] = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        if "eventName" in rec and ("eventSource" in rec or "userIdentity" in rec):
            art = _normalize_aws_record(rec)
        elif "operationName" in rec or "callerIpAddress" in rec or "resourceId" in rec:
            art = _normalize_azure_record(rec)
        elif "protoPayload" in rec or ("logName" in rec and "cloudaudit" in str(rec.get("logName", "")).lower()):
            art = _normalize_gcp_record(rec)
        elif ("data" in rec and isinstance(rec.get("data"), dict) and ("eventName" in rec["data"] or "compartmentId" in rec["data"])) or "cloudEventsVersion" in rec:
            art = _normalize_oci_record(rec)
        else:
            art = None
        if art:
            artifacts.append(art)
    return artifacts


def parse_cloud_logs(file_path: str) -> list[ForensicArtifact]:
    """Parses AWS, Azure, GCP, and Oracle Cloud Audit Log JSON/JSONL files into ForensicArtifacts."""
    try:
        records = _load_records(file_path)
        return parse_cloud_records(records)
    except Exception as e:
        print(f"Error parsing Cloud logs {file_path}: {e}")
        return []
