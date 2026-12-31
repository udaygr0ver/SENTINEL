import socket
import time
from unittest.mock import patch

from fastapi.testclient import TestClient

from src.api import app
from src.collectors.host_scraper import collect_live_host_telemetry, collect_network_sockets, collect_processes
from src.collectors.live_ingest import (
    SyslogUDPReceiver,
    clear_live_buffer,
    get_live_buffer,
    ingest_webhook_events,
)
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
