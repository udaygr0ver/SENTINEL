from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

import requests

from src.parsers.cloud_parser import parse_cloud_records
from src.parsers.sigma_scanner import scan_artifacts_with_sigma
from src.schema import ForensicArtifact, utc_now_iso

_AWS_REGION_RE = re.compile(r"^[a-z0-9\-]+$")
_AZURE_ID_RE = re.compile(r"^[A-Za-z0-9\-]+$")


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sign_aws_sigv4(
    method: str,
    host: str,
    region: str,
    service: str,
    payload: str,
    access_key: str,
    secret_key: str,
    session_token: str | None = None,
    amz_target: str = "CloudTrail_20131101.LookupEvents",
) -> dict[str, str]:
    """Build AWS Signature Version 4 headers for CloudTrail JSON-RPC calls using stdlib only."""
    now = datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    content_type = "application/x-amz-json-1.1"
    payload_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()

    headers_to_sign: dict[str, str] = {
        "content-type": content_type,
        "host": host,
        "x-amz-date": amz_date,
        "x-amz-target": amz_target,
    }
    if session_token:
        headers_to_sign["x-amz-security-token"] = session_token

    sorted_keys = sorted(headers_to_sign.keys())
    canonical_headers = "".join(f"{k}:{headers_to_sign[k]}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)
    canonical_request = "\n".join([
        method,
        "/",
        "",
        canonical_headers,
        signed_headers,
        payload_hash,
    ])

    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])

    k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    auth_header = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )

    out_headers = {
        "Content-Type": content_type,
        "Host": host,
        "X-Amz-Date": amz_date,
        "X-Amz-Target": amz_target,
        "Authorization": auth_header,
    }
    if session_token:
        out_headers["X-Amz-Security-Token"] = session_token
    return out_headers


def collect_aws_cloudtrail(
    access_key_id: str,
    secret_access_key: str,
    region: str = "us-east-1",
    session_token: str | None = None,
    lookback_hours: int = 24,
    max_events: int = 50,
    timeout: int = 15,
) -> dict[str, Any]:
    """Fetch recent AWS CloudTrail management events via LookupEvents and normalize into ForensicArtifacts."""
    ak = (access_key_id or "").strip()
    sk = (secret_access_key or "").strip()
    reg = (region or "us-east-1").strip()
    tok = (session_token or "").strip() or None
    if not ak or not sk:
        raise ValueError("AWS Access Key ID and Secret Access Key are required.")
    if not _AWS_REGION_RE.fullmatch(reg):
        raise ValueError("Invalid AWS region identifier (e.g., us-east-1, ap-south-1).")

    hours = max(1, min(int(lookback_hours), 168))
    limit = max(1, min(int(max_events), 200))
    end_dt = datetime.now(timezone.utc)
    start_dt = end_dt - timedelta(hours=hours)

    host = f"cloudtrail.{reg}.amazonaws.com"
    endpoint = f"https://{host}/"

    raw_records: list[dict[str, Any]] = []
    next_token: str | None = None

    while len(raw_records) < limit:
        batch_size = min(50, limit - len(raw_records))
        req_body: dict[str, Any] = {
            "StartTime": int(start_dt.timestamp()),
            "EndTime": int(end_dt.timestamp()),
            "MaxResults": batch_size,
        }
        if next_token:
            req_body["NextToken"] = next_token

        payload_str = json.dumps(req_body)
        headers = _sign_aws_sigv4(
            method="POST",
            host=host,
            region=reg,
            service="cloudtrail",
            payload=payload_str,
            access_key=ak,
            secret_key=sk,
            session_token=tok,
        )
        resp = requests.post(endpoint, headers=headers, data=payload_str, timeout=timeout)
        if resp.status_code != 200:
            raise RuntimeError(f"AWS CloudTrail API error ({resp.status_code}): {resp.text[:350]}")

        data = resp.json()
        for ev in data.get("Events", []):
            ct_raw = ev.get("CloudTrailEvent")
            if isinstance(ct_raw, str):
                try:
                    raw_records.append(json.loads(ct_raw))
                except json.JSONDecodeError:
                    continue
            elif isinstance(ev, dict):
                raw_records.append(ev)

        next_token = data.get("NextToken")
        if not next_token:
            break

    artifacts: list[ForensicArtifact] = parse_cloud_records(raw_records)
    sigma_hits = scan_artifacts_with_sigma(artifacts)
    artifacts.extend(sigma_hits)

    return {
        "provider": "AWS CloudTrail",
        "region": reg,
        "collected_at": utc_now_iso(),
        "raw_events_count": len(raw_records),
        "sigma_matches": len(sigma_hits),
        "artifacts": artifacts,
    }


def collect_azure_activity_logs(
    subscription_id: str,
    bearer_token: str | None = None,
    tenant_id: str | None = None,
    client_id: str | None = None,
    client_secret: str | None = None,
    lookback_hours: int = 24,
    max_events: int = 100,
    timeout: int = 15,
) -> dict[str, Any]:
    """Fetch Azure Monitor Activity Logs via REST API using a Bearer token or Service Principal."""
    sub_id = (subscription_id or "").strip()
    if not sub_id or not _AZURE_ID_RE.fullmatch(sub_id):
        raise ValueError("Valid Azure Subscription ID is required.")

    token = (bearer_token or "").strip()
    if not token:
        tid = (tenant_id or "").strip()
        cid = (client_id or "").strip()
        csec = (client_secret or "").strip()
        if not tid or not cid or not csec:
            raise ValueError("Provide either an Azure Bearer Access Token or Service Principal (Tenant ID, Client ID, Client Secret).")
        if not _AZURE_ID_RE.fullmatch(tid) or not _AZURE_ID_RE.fullmatch(cid):
            raise ValueError("Invalid Azure Tenant ID or Client ID format.")

        tok_url = f"https://login.microsoftonline.com/{tid}/oauth2/v2.0/token"
        tok_resp = requests.post(
            tok_url,
            data={
                "grant_type": "client_credentials",
                "client_id": cid,
                "client_secret": csec,
                "scope": "https://management.azure.com/.default",
            },
            timeout=timeout,
        )
        if tok_resp.status_code != 200:
            raise RuntimeError(f"Azure OAuth2 authentication error ({tok_resp.status_code}): {tok_resp.text[:300]}")
        token = tok_resp.json().get("access_token", "")
        if not token:
            raise RuntimeError("Azure OAuth2 response did not include an access_token.")

    hours = max(1, min(int(lookback_hours), 168))
    limit = max(1, min(int(max_events), 250))
    start_iso = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")

    url: str | None = (
        f"https://management.azure.com/subscriptions/{sub_id}/providers/"
        f"Microsoft.Insights/eventtypes/management/values"
    )
    params: dict[str, str] | None = {
        "api-version": "2015-04-01",
        "$filter": f"eventTimestamp ge '{start_iso}'",
    }
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}

    raw_records: list[dict[str, Any]] = []
    while url and len(raw_records) < limit:
        resp = requests.get(url, headers=headers, params=params, timeout=timeout)
        params = None  # nextLink already contains query parameters
        if resp.status_code != 200:
            raise RuntimeError(f"Azure Monitor Activity API error ({resp.status_code}): {resp.text[:350]}")
        payload = resp.json()
        batch = payload.get("value", [])
        if isinstance(batch, list):
            raw_records.extend(r for r in batch if isinstance(r, dict))
        url = payload.get("nextLink")

    raw_records = raw_records[:limit]
    artifacts: list[ForensicArtifact] = parse_cloud_records(raw_records)
    sigma_hits = scan_artifacts_with_sigma(artifacts)
    artifacts.extend(sigma_hits)

    return {
        "provider": "Azure Activity Logs",
        "subscription_id": sub_id,
        "collected_at": utc_now_iso(),
        "raw_events_count": len(raw_records),
        "sigma_matches": len(sigma_hits),
        "artifacts": artifacts,
    }
