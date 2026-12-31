from __future__ import annotations

import base64
import email.utils
import hashlib
import hmac
import json
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from src.parsers.cloud_parser import parse_cloud_records
from src.parsers.sigma_scanner import scan_artifacts_with_sigma
from src.schema import ForensicArtifact, utc_now_iso

_AWS_REGION_RE = re.compile(r"^[a-z0-9\-]+$")
_ID_RE = re.compile(r"^[A-Za-z0-9._\-:]+$")


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _finalize_cloud_artifacts(
    provider: str,
    raw_records: list[dict[str, Any]],
    **meta: Any,
) -> dict[str, Any]:
    artifacts: list[ForensicArtifact] = parse_cloud_records(raw_records)
    sigma_hits = scan_artifacts_with_sigma(artifacts)
    artifacts.extend(sigma_hits)
    return {
        "provider": provider,
        **meta,
        "collected_at": utc_now_iso(),
        "raw_events_count": len(raw_records),
        "sigma_matches": len(sigma_hits),
        "artifacts": artifacts,
    }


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
    canonical_request = "\n".join([method, "/", "", canonical_headers, signed_headers, payload_hash])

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

    return _finalize_cloud_artifacts("AWS CloudTrail", raw_records, region=reg)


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
    """Fetch Azure Monitor Activity Logs via REST API using SSO Bearer token or Service Principal."""
    sub_id = (subscription_id or "").strip()
    if not sub_id or not _ID_RE.fullmatch(sub_id):
        raise ValueError("Valid Azure Subscription ID is required.")

    token = (bearer_token or "").strip()
    if not token:
        tid = (tenant_id or "").strip()
        cid = (client_id or "").strip()
        csec = (client_secret or "").strip()
        if not tid or not cid or not csec:
            raise ValueError("Provide an Azure SSO session, Bearer Token, or Service Principal credentials.")
        if not _ID_RE.fullmatch(tid) or not _ID_RE.fullmatch(cid):
            raise ValueError("Invalid Azure Tenant ID or Client ID format.")

        tok_resp = requests.post(
            f"https://login.microsoftonline.com/{tid}/oauth2/v2.0/token",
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
        params = None
        if resp.status_code != 200:
            raise RuntimeError(f"Azure Monitor Activity API error ({resp.status_code}): {resp.text[:350]}")
        payload = resp.json()
        batch = payload.get("value", [])
        if isinstance(batch, list):
            raw_records.extend(r for r in batch if isinstance(r, dict))
        url = payload.get("nextLink")

    return _finalize_cloud_artifacts("Azure Activity Logs", raw_records[:limit], subscription_id=sub_id)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _exchange_gcp_service_account_token(sa_json: str, timeout: int = 15) -> tuple[str, str]:
    try:
        sa = json.loads(sa_json)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid GCP Service Account JSON: {exc}") from exc

    client_email = sa.get("client_email")
    private_key_pem = sa.get("private_key")
    token_uri = sa.get("token_uri") or "https://oauth2.googleapis.com/token"
    if not client_email or not private_key_pem:
        raise ValueError("GCP Service Account JSON must include 'client_email' and 'private_key'.")

    now = int(time.time())
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode("utf-8"))
    claims = _b64url(
        json.dumps(
            {
                "iss": client_email,
                "scope": "https://www.googleapis.com/auth/logging.read",
                "aud": token_uri,
                "iat": now,
                "exp": now + 3600,
            }
        ).encode("utf-8")
    )
    signing_input = f"{header}.{claims}".encode("ascii")
    pkey = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    sig = pkey.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    assertion = f"{header}.{claims}.{_b64url(sig)}"

    resp = requests.post(
        token_uri,
        data={"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion},
        timeout=timeout,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"GCP Service Account token error ({resp.status_code}): {resp.text[:300]}")
    tok = resp.json().get("access_token", "")
    if not tok:
        raise RuntimeError("GCP token endpoint did not return an access_token.")
    return tok, str(sa.get("project_id") or "")


def collect_gcp_audit_logs(
    project_id: str | None = None,
    bearer_token: str | None = None,
    service_account_json: str | None = None,
    lookback_hours: int = 24,
    max_events: int = 50,
    timeout: int = 15,
) -> dict[str, Any]:
    """Fetch GCP Cloud Audit Logs via Cloud Logging v2 REST API using SSO token or Service Account JSON."""
    tok = (bearer_token or "").strip()
    proj = (project_id or "").strip()

    if not tok and service_account_json and service_account_json.strip():
        tok, sa_proj = _exchange_gcp_service_account_token(service_account_json.strip(), timeout=timeout)
        proj = proj or sa_proj

    if not tok:
        raise ValueError("GCP SSO/Access token or Service Account JSON is required.")
    if not proj or not _ID_RE.fullmatch(proj):
        raise ValueError("Valid GCP Project ID is required.")

    hours = max(1, min(int(lookback_hours), 168))
    limit = max(1, min(int(max_events), 250))
    start_iso = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")

    raw_records: list[dict[str, Any]] = []
    page_token: str | None = None
    headers = {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}

    while len(raw_records) < limit:
        body: dict[str, Any] = {
            "resourceNames": [f"projects/{proj}"],
            "filter": f'logName:"cloudaudit.googleapis.com" AND timestamp>="{start_iso}"',
            "orderBy": "timestamp desc",
            "pageSize": min(100, limit - len(raw_records)),
        }
        if page_token:
            body["pageToken"] = page_token
        resp = requests.post("https://logging.googleapis.com/v2/entries:list", headers=headers, json=body, timeout=timeout)
        if resp.status_code != 200:
            raise RuntimeError(f"GCP Cloud Logging API error ({resp.status_code}): {resp.text[:350]}")
        data = resp.json()
        entries = data.get("entries", [])
        if isinstance(entries, list):
            raw_records.extend(e for e in entries if isinstance(e, dict))
        page_token = data.get("nextPageToken")
        if not page_token:
            break

    return _finalize_cloud_artifacts("GCP Cloud Audit Logs", raw_records[:limit], project_id=proj)


def _sign_oci_get(
    host: str,
    request_target: str,
    private_key_pem: str,
    key_id: str,
) -> dict[str, str]:
    """Build OCI Signature Version 1 headers for GET requests using RSA-SHA256."""
    date_hdr = email.utils.formatdate(usegmt=True)
    signing_str = f"date: {date_hdr}\n(request-target): get {request_target}\nhost: {host}"
    pkey = serialization.load_pem_private_key(private_key_pem.strip().encode("utf-8"), password=None)
    sig = base64.b64encode(pkey.sign(signing_str.encode("utf-8"), padding.PKCS1v15(), hashes.SHA256())).decode("ascii")
    auth_hdr = (
        f'Signature version="1",headers="date (request-target) host",'
        f'keyId="{key_id}",algorithm="rsa-sha256",signature="{sig}"'
    )
    return {
        "Date": date_hdr,
        "Host": host,
        "Authorization": auth_hdr,
        "Accept": "application/json",
    }


def collect_oci_audit_logs(
    region: str = "us-ashburn-1",
    compartment_id: str | None = None,
    tenancy_ocid: str | None = None,
    user_ocid: str | None = None,
    fingerprint: str | None = None,
    private_key_pem: str | None = None,
    session_token: str | None = None,
    lookback_hours: int = 24,
    max_events: int = 50,
    timeout: int = 15,
) -> dict[str, Any]:
    """Fetch Oracle Cloud Infrastructure (OCI) Audit Events using SSO Session Token (`ST$...`) or API Key."""
    reg = (region or "us-ashburn-1").strip()
    if not _AWS_REGION_RE.fullmatch(reg):
        raise ValueError("Invalid OCI region identifier (e.g., us-ashburn-1, ap-mumbai-1).")

    comp_id = (compartment_id or tenancy_ocid or "").strip()
    if not comp_id or not _ID_RE.fullmatch(comp_id):
        raise ValueError("Valid OCI Compartment OCID (or Tenancy OCID) is required.")

    pem = (private_key_pem or "").strip()
    if not pem:
        raise ValueError("OCI RSA private key (via local OCI SSO session profile or key upload) is required.")

    tok = (session_token or "").strip()
    if tok:
        key_id = tok if tok.startswith("ST$") else f"ST${tok}"
    else:
        ten = (tenancy_ocid or "").strip()
        usr = (user_ocid or "").strip()
        fp = (fingerprint or "").strip()
        if not ten or not usr or not fp:
            raise ValueError("OCI API Key auth requires Tenancy OCID, User OCID, Fingerprint, and Private Key (or OCI SSO Session Token).")
        key_id = f"{ten}/{usr}/{fp}"

    hours = max(1, min(int(lookback_hours), 168))
    limit = max(1, min(int(max_events), 250))
    end_dt = datetime.now(timezone.utc)
    start_dt = end_dt - timedelta(hours=hours)

    host = f"audit.{reg}.oraclecloud.com"
    raw_records: list[dict[str, Any]] = []
    next_page: str | None = None

    while len(raw_records) < limit:
        query_parts = [
            f"compartmentId={quote(comp_id, safe='')}",
            f"startTime={quote(start_dt.strftime('%Y-%m-%dT%H:%M:%SZ'), safe='')}",
            f"endTime={quote(end_dt.strftime('%Y-%m-%dT%H:%M:%SZ'), safe='')}",
        ]
        if next_page:
            query_parts.append(f"page={quote(next_page, safe='')}")
        request_target = f"/20190901/auditEvents?{'&'.join(query_parts)}"
        headers = _sign_oci_get(host=host, request_target=request_target, private_key_pem=pem, key_id=key_id)

        resp = requests.get(f"https://{host}{request_target}", headers=headers, timeout=timeout)
        if resp.status_code != 200:
            raise RuntimeError(f"OCI Audit API error ({resp.status_code}): {resp.text[:350]}")
        batch = resp.json()
        if isinstance(batch, list):
            raw_records.extend(r for r in batch if isinstance(r, dict))
        next_page = resp.headers.get("opc-next-page")
        if not next_page:
            break

    return _finalize_cloud_artifacts("Oracle Cloud Audit Logs", raw_records[:limit], region=reg, compartment_id=comp_id)
