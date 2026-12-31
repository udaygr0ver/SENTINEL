from __future__ import annotations

import configparser
import glob
import json
import os
import shutil
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any

import requests

# Official public CLI OAuth2 client ID used for Microsoft Entra ID device-code SSO
_AZURE_PUBLIC_CLIENT_ID = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"

_FLOW_TTL_SECONDS = 1800
_FLOW_LOCK = threading.Lock()
_SSO_FLOWS: dict[str, dict[str, Any]] = {}


def _prune_flows() -> None:
    now = time.time()
    stale = [fid for fid, data in _SSO_FLOWS.items() if now - data.get("created_at", now) > _FLOW_TTL_SECONDS]
    for fid in stale:
        _SSO_FLOWS.pop(fid, None)


def get_sso_flow(flow_id: str) -> dict[str, Any]:
    with _FLOW_LOCK:
        _prune_flows()
        flow = _SSO_FLOWS.get(flow_id)
        if not flow:
            raise ValueError("SSO session expired or not found. Please start SSO sign-in again.")
        return dict(flow)


def _update_sso_flow(flow_id: str, **updates: Any) -> dict[str, Any]:
    with _FLOW_LOCK:
        if flow_id not in _SSO_FLOWS:
            raise ValueError("SSO session expired or not found.")
        _SSO_FLOWS[flow_id].update(updates)
        return dict(_SSO_FLOWS[flow_id])


def _read_aws_profiles() -> tuple[list[dict[str, str]], dict[str, Any] | None]:
    """Read safe metadata from ~/.aws/config and check ~/.aws/sso/cache for valid unexpired SSO tokens."""
    cfg_path = os.path.expanduser("~/.aws/config")
    profiles: list[dict[str, str]] = []
    if os.path.isfile(cfg_path):
        cp = configparser.ConfigParser()
        try:
            cp.read(cfg_path, encoding="utf-8")
            for sec in cp.sections():
                name = sec[8:].strip() if sec.startswith("profile ") else sec.strip()
                item = {
                    "profile": name,
                    "region": cp.get(sec, "region", fallback="us-east-1"),
                    "sso_start_url": cp.get(sec, "sso_start_url", fallback=""),
                    "sso_region": cp.get(sec, "sso_region", fallback=""),
                    "sso_account_id": cp.get(sec, "sso_account_id", fallback=""),
                    "sso_role_name": cp.get(sec, "sso_role_name", fallback=""),
                }
                profiles.append(item)
        except Exception:
            pass

    sso_dir = os.path.expanduser("~/.aws/sso/cache")
    latest_sso: dict[str, Any] | None = None
    now = datetime.now(timezone.utc)
    if os.path.isdir(sso_dir):
        for fp in sorted(glob.glob(os.path.join(sso_dir, "*.json")), key=os.path.getmtime, reverse=True):
            try:
                with open(fp, "r", encoding="utf-8") as f:
                    data = json.load(f)
                tok = data.get("accessToken")
                exp_str = data.get("expiresAt")
                if not tok or not exp_str:
                    continue
                exp_dt = datetime.fromisoformat(exp_str.replace("Z", "+00:00"))
                if exp_dt > now:
                    latest_sso = {
                        "start_url": data.get("startUrl", ""),
                        "sso_region": data.get("region", "us-east-1"),
                        "expires_at": exp_str,
                        "access_token": tok,
                    }
                    break
            except Exception:
                continue
    return profiles, latest_sso


def _read_oci_profiles() -> list[dict[str, str]]:
    """Read profile metadata from ~/.oci/config without exposing raw private keys or session tokens."""
    cfg_path = os.path.expanduser("~/.oci/config")
    profiles: list[dict[str, str]] = []
    if not os.path.isfile(cfg_path):
        return profiles
    cp = configparser.ConfigParser()
    try:
        cp.read(cfg_path, encoding="utf-8")
        for sec in ["DEFAULT"] + [s for s in cp.sections() if s != "DEFAULT"]:
            if not cp.has_section(sec) and sec != "DEFAULT":
                continue
            if not cp.options(sec):
                continue
            sec_token_file = cp.get(sec, "security_token_file", fallback="")
            tenancy = cp.get(sec, "tenancy", fallback="")
            profiles.append(
                {
                    "profile": sec,
                    "region": cp.get(sec, "region", fallback="us-ashburn-1"),
                    "auth_mode": "sso_session" if sec_token_file else "api_key",
                    "tenancy_hint": f"{tenancy[:22]}..." if len(tenancy) > 22 else tenancy,
                }
            )
    except Exception:
        pass
    return profiles


def detect_local_cloud_sso() -> dict[str, Any]:
    """Detect locally configured or active SSO / CLI sessions across AWS, Azure, GCP, and Oracle Cloud."""
    aws_profiles, aws_sso = _read_aws_profiles()
    aws_env = bool(os.environ.get("AWS_ACCESS_KEY_ID") and os.environ.get("AWS_SECRET_ACCESS_KEY"))
    aws_start_url = (aws_sso or {}).get("start_url") or next((p["sso_start_url"] for p in aws_profiles if p.get("sso_start_url")), "")
    aws_sso_region = (aws_sso or {}).get("sso_region") or next((p["sso_region"] for p in aws_profiles if p.get("sso_region")), "us-east-1")

    az_bin = shutil.which("az")
    az_msal = os.path.isfile(os.path.expanduser("~/.azure/msal_token_cache.json"))

    gcloud_bin = shutil.which("gcloud")
    adc_path = os.path.expanduser("~/.config/gcloud/application_default_credentials.json")
    gcp_adc = os.path.isfile(adc_path)
    gcp_project = os.environ.get("GOOGLE_CLOUD_PROJECT") or os.environ.get("GCLOUD_PROJECT") or ""
    if not gcp_project and gcloud_bin:
        try:
            proc = subprocess.run([gcloud_bin, "config", "get-value", "project"], capture_output=True, text=True, timeout=3)
            if proc.returncode == 0:
                val = proc.stdout.strip()
                if val and val != "(unset)":
                    gcp_project = val
        except Exception:
            pass

    oci_profiles = _read_oci_profiles()

    return {
        "aws": {
            "local_sso_active": bool(aws_sso or aws_env),
            "cli_available": bool(shutil.which("aws")),
            "sso_start_url": aws_start_url,
            "sso_region": aws_sso_region or "us-east-1",
            "profiles": [
                {
                    "profile": p["profile"],
                    "region": p["region"],
                    "has_sso": bool(p["sso_start_url"]),
                    "sso_account_id": p["sso_account_id"],
                    "sso_role_name": p["sso_role_name"],
                }
                for p in aws_profiles
            ],
            "supports_browser_sso": True,
        },
        "azure": {
            "local_sso_active": bool(az_bin and az_msal),
            "cli_available": bool(az_bin),
            "supports_browser_sso": True,
        },
        "gcp": {
            "local_sso_active": bool(gcp_adc or gcloud_bin),
            "adc_present": gcp_adc,
            "cli_available": bool(gcloud_bin),
            "default_project_id": gcp_project,
            "supports_browser_sso": True,
        },
        "oci": {
            "local_sso_active": bool(oci_profiles),
            "cli_available": bool(shutil.which("oci")),
            "profiles": oci_profiles,
            "supports_browser_sso": any(p["auth_mode"] == "sso_session" for p in oci_profiles),
        },
    }


def start_cloud_sso(
    provider: str,
    aws_sso_start_url: str | None = None,
    aws_sso_region: str = "us-east-1",
    azure_tenant_id: str | None = None,
    gcp_oauth_client_id: str | None = None,
    gcp_oauth_client_secret: str | None = None,
    timeout: int = 12,
) -> dict[str, Any]:
    """Initiate an OAuth2 / OIDC Device Authorization SSO flow for AWS, Azure, or GCP."""
    prov = (provider or "").strip().lower()
    flow_id = uuid.uuid4().hex

    if prov == "aws":
        start_url = (aws_sso_start_url or "").strip()
        sso_reg = (aws_sso_region or "us-east-1").strip()
        if not start_url:
            profiles, cached = _read_aws_profiles()
            start_url = (cached or {}).get("start_url") or next((p["sso_start_url"] for p in profiles if p.get("sso_start_url")), "")
        if not start_url:
            raise ValueError("Enter your AWS IAM Identity Center SSO Start URL (e.g. https://my-org.awsapps.com/start).")

        oidc_base = f"https://oidc.{sso_reg}.amazonaws.com"
        reg_resp = requests.post(
            f"{oidc_base}/client/register",
            json={"clientName": "sentinel-dfir", "clientType": "public"},
            timeout=timeout,
        )
        if reg_resp.status_code != 200:
            raise RuntimeError(f"AWS SSO client registration failed ({reg_resp.status_code}): {reg_resp.text[:300]}")
        reg = reg_resp.json()

        dev_resp = requests.post(
            f"{oidc_base}/device_authorization",
            json={
                "clientId": reg["clientId"],
                "clientSecret": reg["clientSecret"],
                "startUrl": start_url,
            },
            timeout=timeout,
        )
        if dev_resp.status_code != 200:
            raise RuntimeError(f"AWS SSO device authorization failed ({dev_resp.status_code}): {dev_resp.text[:300]}")
        dev = dev_resp.json()

        with _FLOW_LOCK:
            _prune_flows()
            _SSO_FLOWS[flow_id] = {
                "provider": "aws",
                "status": "pending",
                "created_at": time.time(),
                "sso_region": sso_reg,
                "client_id": reg["clientId"],
                "client_secret": reg["clientSecret"],
                "device_code": dev["deviceCode"],
            }
        return {
            "flow_id": flow_id,
            "provider": "aws",
            "status": "pending",
            "verification_uri": dev.get("verificationUri", ""),
            "verification_uri_complete": dev.get("verificationUriComplete") or dev.get("verificationUri", ""),
            "user_code": dev.get("userCode", ""),
            "expires_in": dev.get("expiresIn", 600),
            "interval": dev.get("interval", 5),
        }

    if prov == "azure":
        tenant = (azure_tenant_id or "organizations").strip() or "organizations"
        tok_base = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0"
        dev_resp = requests.post(
            f"{tok_base}/devicecode",
            data={
                "client_id": _AZURE_PUBLIC_CLIENT_ID,
                "scope": "https://management.azure.com/.default offline_access",
            },
            timeout=timeout,
        )
        if dev_resp.status_code != 200:
            raise RuntimeError(f"Microsoft Entra SSO init failed ({dev_resp.status_code}): {dev_resp.text[:300]}")
        dev = dev_resp.json()

        with _FLOW_LOCK:
            _prune_flows()
            _SSO_FLOWS[flow_id] = {
                "provider": "azure",
                "status": "pending",
                "created_at": time.time(),
                "tenant": tenant,
                "device_code": dev["device_code"],
            }
        return {
            "flow_id": flow_id,
            "provider": "azure",
            "status": "pending",
            "verification_uri": dev.get("verification_uri", "https://microsoft.com/devicelogin"),
            "verification_uri_complete": dev.get("verification_uri_complete") or dev.get("verification_uri", "https://microsoft.com/devicelogin"),
            "user_code": dev.get("user_code", ""),
            "expires_in": dev.get("expires_in", 900),
            "interval": dev.get("interval", 5),
        }

    if prov == "gcp":
        cid = (gcp_oauth_client_id or os.environ.get("SENTINEL_GCP_OAUTH_CLIENT_ID") or "").strip()
        csec = (gcp_oauth_client_secret or os.environ.get("SENTINEL_GCP_OAUTH_CLIENT_SECRET") or "").strip()
        if not cid:
            raise ValueError(
                "Google OAuth Device SSO requires a GCP OAuth Client ID (Desktop/TV app), or sign in with "
                "`gcloud auth application-default login` locally to auto-detect credentials."
            )
        dev_resp = requests.post(
            "https://oauth2.googleapis.com/device/code",
            data={
                "client_id": cid,
                "scope": "https://www.googleapis.com/auth/logging.read https://www.googleapis.com/auth/cloudplatformprojects.readonly",
            },
            timeout=timeout,
        )
        if dev_resp.status_code != 200:
            raise RuntimeError(f"Google OAuth Device SSO failed ({dev_resp.status_code}): {dev_resp.text[:300]}")
        dev = dev_resp.json()

        with _FLOW_LOCK:
            _prune_flows()
            _SSO_FLOWS[flow_id] = {
                "provider": "gcp",
                "status": "pending",
                "created_at": time.time(),
                "client_id": cid,
                "client_secret": csec,
                "device_code": dev["device_code"],
            }
        return {
            "flow_id": flow_id,
            "provider": "gcp",
            "status": "pending",
            "verification_uri": dev.get("verification_url", "https://www.google.com/device"),
            "verification_uri_complete": dev.get("verification_url", "https://www.google.com/device"),
            "user_code": dev.get("user_code", ""),
            "expires_in": dev.get("expires_in", 600),
            "interval": dev.get("interval", 5),
        }

    raise ValueError("Browser device SSO is supported for 'aws', 'azure', and 'gcp'. For Oracle Cloud use 'oci session authenticate' or profile import.")


def _fetch_aws_sso_accounts(access_token: str, sso_region: str, timeout: int = 12) -> list[dict[str, Any]]:
    portal = f"https://portal.sso.{sso_region}.amazonaws.com"
    headers = {"x-amz-sso_bearer_token": access_token}
    acc_resp = requests.get(f"{portal}/assignment/accounts", headers=headers, params={"max_result": 50}, timeout=timeout)
    if acc_resp.status_code != 200:
        raise RuntimeError(f"Failed listing AWS SSO accounts ({acc_resp.status_code}): {acc_resp.text[:250]}")
    accounts: list[dict[str, Any]] = []
    for acct in acc_resp.json().get("accountList", []):
        acct_id = acct.get("accountId", "")
        roles: list[str] = []
        r_resp = requests.get(
            f"{portal}/assignment/roles",
            headers=headers,
            params={"account_id": acct_id, "max_result": 50},
            timeout=timeout,
        )
        if r_resp.status_code == 200:
            roles = [r.get("roleName", "") for r in r_resp.json().get("roleList", []) if r.get("roleName")]
        accounts.append(
            {
                "account_id": acct_id,
                "account_name": acct.get("accountName") or acct_id,
                "roles": roles,
            }
        )
    return accounts


def poll_cloud_sso(flow_id: str, timeout: int = 12) -> dict[str, Any]:
    """Poll once for completion of an interactive OAuth2 / OIDC Device Authorization SSO flow."""
    flow = get_sso_flow(flow_id)
    if flow.get("status") == "authenticated":
        return {
            "flow_id": flow_id,
            "provider": flow["provider"],
            "status": "authenticated",
            "accounts": flow.get("accounts", []),
            "subscriptions": flow.get("subscriptions", []),
            "projects": flow.get("projects", []),
        }

    prov = flow["provider"]

    if prov == "aws":
        sso_reg = flow["sso_region"]
        resp = requests.post(
            f"https://oidc.{sso_reg}.amazonaws.com/token",
            json={
                "clientId": flow["client_id"],
                "clientSecret": flow["client_secret"],
                "grantType": "urn:ietf:params:oauth:grant-type:device_code",
                "deviceCode": flow["device_code"],
            },
            timeout=timeout,
        )
        if resp.status_code != 200:
            err = resp.json().get("error", "") if "json" in resp.headers.get("content-type", "") else ""
            if err in ("authorization_pending", "slow_down"):
                return {"flow_id": flow_id, "provider": "aws", "status": "pending"}
            raise RuntimeError(f"AWS SSO sign-in failed: {resp.text[:250]}")
        tok = resp.json().get("accessToken", "")
        accounts = _fetch_aws_sso_accounts(tok, sso_reg, timeout=timeout)
        _update_sso_flow(flow_id, status="authenticated", access_token=tok, accounts=accounts)
        return {"flow_id": flow_id, "provider": "aws", "status": "authenticated", "accounts": accounts}

    if prov == "azure":
        resp = requests.post(
            f"https://login.microsoftonline.com/{flow['tenant']}/oauth2/v2.0/token",
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "client_id": _AZURE_PUBLIC_CLIENT_ID,
                "device_code": flow["device_code"],
            },
            timeout=timeout,
        )
        data = resp.json() if resp.content else {}
        if resp.status_code != 200:
            if data.get("error") in ("authorization_pending", "slow_down"):
                return {"flow_id": flow_id, "provider": "azure", "status": "pending"}
            raise RuntimeError(f"Microsoft SSO sign-in failed: {data.get('error_description', resp.text[:250])}")

        access_tok = data["access_token"]
        subs: list[dict[str, str]] = []
        s_resp = requests.get(
            "https://management.azure.com/subscriptions",
            headers={"Authorization": f"Bearer {access_tok}"},
            params={"api-version": "2020-01-01"},
            timeout=timeout,
        )
        if s_resp.status_code == 200:
            for item in s_resp.json().get("value", []):
                if item.get("subscriptionId"):
                    subs.append({"subscription_id": item["subscriptionId"], "display_name": item.get("displayName", item["subscriptionId"])})

        _update_sso_flow(flow_id, status="authenticated", access_token=access_tok, subscriptions=subs)
        return {"flow_id": flow_id, "provider": "azure", "status": "authenticated", "subscriptions": subs}

    if prov == "gcp":
        payload = {
            "client_id": flow["client_id"],
            "device_code": flow["device_code"],
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
        }
        if flow.get("client_secret"):
            payload["client_secret"] = flow["client_secret"]
        resp = requests.post("https://oauth2.googleapis.com/token", data=payload, timeout=timeout)
        data = resp.json() if resp.content else {}
        if resp.status_code != 200:
            if data.get("error") in ("authorization_pending", "slow_down"):
                return {"flow_id": flow_id, "provider": "gcp", "status": "pending"}
            raise RuntimeError(f"Google SSO sign-in failed: {data.get('error_description', resp.text[:250])}")

        access_tok = data["access_token"]
        projects: list[dict[str, str]] = []
        p_resp = requests.get(
            "https://cloudresourcemanager.googleapis.com/v1/projects",
            headers={"Authorization": f"Bearer {access_tok}"},
            timeout=timeout,
        )
        if p_resp.status_code == 200:
            for item in p_resp.json().get("projects", []):
                if item.get("projectId"):
                    projects.append({"project_id": item["projectId"], "name": item.get("name", item["projectId"])})
        _update_sso_flow(flow_id, status="authenticated", access_token=access_tok, projects=projects)
        return {"flow_id": flow_id, "provider": "gcp", "status": "authenticated", "projects": projects}

    raise ValueError(f"Unsupported SSO provider: {prov}")


def resolve_aws_credentials_from_sso_or_local(
    sso_flow_id: str | None = None,
    aws_profile: str | None = None,
    aws_account_id: str | None = None,
    aws_role_name: str | None = None,
    region_override: str | None = None,
    timeout: int = 12,
) -> tuple[str, str, str | None, str]:
    """Resolve ephemeral STS credentials from an active browser SSO flow or local ~/.aws SSO cache/profile."""
    if sso_flow_id:
        flow = get_sso_flow(sso_flow_id)
        if flow.get("provider") != "aws" or flow.get("status") != "authenticated":
            raise ValueError("AWS SSO sign-in is not yet completed.")
        sso_tok = flow["access_token"]
        sso_reg = flow["sso_region"]
        accounts = flow.get("accounts") or []
        acct_id = (aws_account_id or "").strip() or (accounts[0]["account_id"] if accounts else "")
        if not acct_id:
            raise ValueError("No AWS accounts found under your SSO login.")
        acct_obj = next((a for a in accounts if a["account_id"] == acct_id), accounts[0] if accounts else None)
        role_name = (aws_role_name or "").strip() or ((acct_obj or {}).get("roles") or [""])[0]
        if not role_name:
            raise ValueError(f"No IAM role selected or available for AWS account {acct_id}.")
        cred_resp = requests.get(
            f"https://portal.sso.{sso_reg}.amazonaws.com/federation/credentials",
            headers={"x-amz-sso_bearer_token": sso_tok},
            params={"account_id": acct_id, "role_name": role_name},
            timeout=timeout,
        )
        if cred_resp.status_code != 200:
            raise RuntimeError(f"AWS SSO role credentials failed ({cred_resp.status_code}): {cred_resp.text[:250]}")
        rc = cred_resp.json()["roleCredentials"]
        return rc["accessKeyId"], rc["secretAccessKey"], rc.get("sessionToken"), (region_override or sso_reg)

    # Local AWS SSO cache / profile / env fallback
    if os.environ.get("AWS_ACCESS_KEY_ID") and os.environ.get("AWS_SECRET_ACCESS_KEY"):
        return (
            os.environ["AWS_ACCESS_KEY_ID"],
            os.environ["AWS_SECRET_ACCESS_KEY"],
            os.environ.get("AWS_SESSION_TOKEN"),
            region_override or os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1",
        )

    profiles, cached_sso = _read_aws_profiles()
    target_profile = (aws_profile or "").strip() or (profiles[0]["profile"] if profiles else "default")
    prof_meta = next((p for p in profiles if p["profile"] == target_profile), None)

    if cached_sso and prof_meta and prof_meta.get("sso_account_id") and prof_meta.get("sso_role_name"):
        sso_reg = prof_meta.get("sso_region") or cached_sso["sso_region"]
        cred_resp = requests.get(
            f"https://portal.sso.{sso_reg}.amazonaws.com/federation/credentials",
            headers={"x-amz-sso_bearer_token": cached_sso["access_token"]},
            params={"account_id": prof_meta["sso_account_id"], "role_name": prof_meta["sso_role_name"]},
            timeout=timeout,
        )
        if cred_resp.status_code == 200:
            rc = cred_resp.json()["roleCredentials"]
            return rc["accessKeyId"], rc["secretAccessKey"], rc.get("sessionToken"), (region_override or prof_meta.get("region") or sso_reg)

    # Check ~/.aws/credentials for named profile
    creds_path = os.path.expanduser("~/.aws/credentials")
    if os.path.isfile(creds_path):
        cp = configparser.ConfigParser()
        cp.read(creds_path, encoding="utf-8")
        if cp.has_section(target_profile):
            ak = cp.get(target_profile, "aws_access_key_id", fallback="")
            sk = cp.get(target_profile, "aws_secret_access_key", fallback="")
            st = cp.get(target_profile, "aws_session_token", fallback="") or None
            if ak and sk:
                return ak, sk, st, (region_override or (prof_meta or {}).get("region") or "us-east-1")

    raise ValueError(
        "No active AWS SSO session found on this machine. Click 'Sign in with AWS SSO' or provide Access Keys."
    )


def resolve_azure_token_from_sso_or_local(
    sso_flow_id: str | None = None,
    subscription_id: str | None = None,
    timeout: int = 12,
) -> tuple[str, str]:
    """Resolve an Azure Bearer token + Subscription ID from browser Device-Code SSO or local `az` CLI session."""
    if sso_flow_id:
        flow = get_sso_flow(sso_flow_id)
        if flow.get("provider") != "azure" or flow.get("status") != "authenticated":
            raise ValueError("Microsoft SSO sign-in is not yet completed.")
        tok = flow["access_token"]
        subs = flow.get("subscriptions") or []
        sub = (subscription_id or "").strip() or (subs[0]["subscription_id"] if subs else "")
        if not sub:
            raise ValueError("No Azure subscriptions found under your SSO account; please enter Subscription ID.")
        return tok, sub

    az_bin = shutil.which("az")
    if not az_bin:
        raise ValueError("Azure CLI (`az`) is not installed. Click 'Sign in with Microsoft SSO' above.")

    tok_proc = subprocess.run(
        [az_bin, "account", "get-access-token", "--resource", "https://management.azure.com", "--query", "accessToken", "-o", "tsv"],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if tok_proc.returncode != 0 or not tok_proc.stdout.strip():
        raise ValueError("No active Azure CLI session. Click 'Sign in with Microsoft SSO' above.")

    sub = (subscription_id or "").strip()
    if not sub:
        sub_proc = subprocess.run([az_bin, "account", "show", "--query", "id", "-o", "tsv"], capture_output=True, text=True, timeout=timeout)
        sub = sub_proc.stdout.strip()
    if not sub:
        raise ValueError("Could not determine default Azure Subscription ID from active `az` session.")
    return tok_proc.stdout.strip(), sub


def resolve_gcp_token_and_project(
    sso_flow_id: str | None = None,
    project_id: str | None = None,
    timeout: int = 12,
) -> tuple[str, str]:
    """Resolve a GCP OAuth2 Bearer token + Project ID from browser SSO, ADC file, or `gcloud` CLI."""
    proj = (project_id or "").strip()
    if sso_flow_id:
        flow = get_sso_flow(sso_flow_id)
        if flow.get("provider") != "gcp" or flow.get("status") != "authenticated":
            raise ValueError("Google SSO sign-in is not yet completed.")
        projects = flow.get("projects") or []
        proj = proj or (projects[0]["project_id"] if projects else "")
        if not proj:
            raise ValueError("No GCP Project ID specified or discovered under SSO.")
        return flow["access_token"], proj

    gcloud_bin = shutil.which("gcloud")
    if gcloud_bin:
        tok_proc = subprocess.run([gcloud_bin, "auth", "print-access-token"], capture_output=True, text=True, timeout=timeout)
        if tok_proc.returncode == 0 and tok_proc.stdout.strip():
            if not proj:
                p_proc = subprocess.run([gcloud_bin, "config", "get-value", "project"], capture_output=True, text=True, timeout=timeout)
                if p_proc.returncode == 0 and p_proc.stdout.strip() and p_proc.stdout.strip() != "(unset)":
                    proj = p_proc.stdout.strip()
            if not proj:
                raise ValueError("Active `gcloud` session found, but please specify a GCP Project ID.")
            return tok_proc.stdout.strip(), proj

    adc_path = os.path.expanduser("~/.config/gcloud/application_default_credentials.json")
    if os.path.isfile(adc_path):
        with open(adc_path, "r", encoding="utf-8") as f:
            adc = json.load(f)
        if adc.get("type") == "authorized_user" and adc.get("refresh_token") and adc.get("client_id"):
            r = requests.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "client_id": adc["client_id"],
                    "client_secret": adc.get("client_secret", ""),
                    "refresh_token": adc["refresh_token"],
                    "grant_type": "refresh_token",
                },
                timeout=timeout,
            )
            if r.status_code == 200 and r.json().get("access_token"):
                proj = proj or adc.get("quota_project_id", "")
                if not proj:
                    raise ValueError("ADC credentials found, please enter a GCP Project ID.")
                return r.json()["access_token"], proj

    raise ValueError(
        "No active GCP SSO/`gcloud` session found. Upload a Service Account JSON key or use OAuth SSO."
    )


def resolve_oci_profile_config(profile_name: str = "DEFAULT") -> dict[str, str]:
    """Load OCI SSO session (`security_token_file`) or API key configuration from ~/.oci/config."""
    cfg_path = os.path.expanduser("~/.oci/config")
    if not os.path.isfile(cfg_path):
        raise ValueError("No ~/.oci/config found. Run `oci session authenticate` for browser SSO or provide OCI key credentials.")

    cp = configparser.ConfigParser()
    cp.read(cfg_path, encoding="utf-8")
    sec = (profile_name or "DEFAULT").strip() or "DEFAULT"
    if sec != "DEFAULT" and not cp.has_section(sec):
        raise ValueError(f"OCI profile '{sec}' not found in ~/.oci/config.")
    if sec == "DEFAULT" and not cp.defaults():
        raise ValueError("OCI DEFAULT profile is empty in ~/.oci/config.")

    key_file = os.path.expanduser(cp.get(sec, "key_file", fallback=""))
    if not key_file or not os.path.isfile(key_file):
        raise ValueError(f"OCI key_file missing or unreadable for profile '{sec}'.")
    with open(key_file, "r", encoding="utf-8") as kf:
        private_key_pem = kf.read()

    sec_tok_file = cp.get(sec, "security_token_file", fallback="")
    session_token = ""
    if sec_tok_file:
        resolved_tok = os.path.expanduser(sec_tok_file)
        if not os.path.isfile(resolved_tok):
            raise ValueError(f"OCI SSO security_token_file not found: {resolved_tok}")
        with open(resolved_tok, "r", encoding="utf-8") as tf:
            session_token = tf.read().strip()

    return {
        "tenancy": cp.get(sec, "tenancy", fallback=""),
        "user": cp.get(sec, "user", fallback=""),
        "fingerprint": cp.get(sec, "fingerprint", fallback=""),
        "region": cp.get(sec, "region", fallback="us-ashburn-1"),
        "private_key_pem": private_key_pem,
        "session_token": session_token,
    }
