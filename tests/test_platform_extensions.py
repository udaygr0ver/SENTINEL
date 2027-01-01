from __future__ import annotations

import io
import json
import os
import struct
import zipfile
from unittest.mock import patch

from fastapi.testclient import TestClient

from src.api import app
from src.db import case_manager
from src.kb import ingest_mitre, retriever
from src.parsers.archive_parser import parse_forensic_path
from src.parsers.enterprise_parser import parse_enterprise_logs
from src.parsers.sigma_scanner import scan_artifacts_with_sigma
from src.schema import ForensicArtifact


def _build_synthetic_pe(payload_strings: bytes, high_entropy_blob: bytes) -> bytes:
    """Build a minimal valid PE32+ executable buffer with 1 high-entropy section and embedded strings."""
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    # Machine=x86_64 (0x8664), Sections=1, TimeDateStamp=1700000000, OptSize=240, Chars=0x0022
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 1700000000, 0, 0, 240, 0x0022)
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)  # PE32+

    raw_offset = 0x80 + 4 + 20 + 240 + 40
    section_data = high_entropy_blob + b"\x00" + payload_strings
    sec_hdr = struct.pack("<8sIIIIIIHHI", b".upx0\x00\x00\x00", len(section_data), 0x1000, len(section_data), raw_offset, 0, 0, 0, 0, 0xE0000020)
    return bytes(dos) + pe_sig + coff + bytes(opt) + sec_hdr + section_data


def test_binary_parser_pe_elf_and_suricata_osquery_parsers(tmp_path):
    # 1. PE32+ high-entropy + suspicious Windows APIs + URL IOC
    pe_bytes = _build_synthetic_pe(
        b"VirtualAllocEx WriteProcessMemory CreateRemoteThread https://198.51.100.88/beacon",
        bytes((i * 73 + 19) % 256 for i in range(4096)),
    )
    pe_path = tmp_path / "dropper.exe"
    pe_path.write_bytes(pe_bytes)
    pe_arts = parse_forensic_path(str(pe_path))
    assert any(a.source_type == "BINARY_PE" for a in pe_arts)
    pe_main = next(a for a in pe_arts if a.source_type == "BINARY_PE")
    assert "x86_64" in pe_main.details
    assert "Signed=False" in pe_main.details
    assert "SuspiciousAPIs=" in pe_main.details
    assert pe_main.ioc_detected is not None

    # 2. ELF64 binary with unix injection markers
    elf_hdr = bytearray(64)
    elf_hdr[0:4] = b"\x7fELF"
    elf_hdr[4] = 2  # 64-bit
    elf_hdr[5] = 1  # little-endian
    struct.pack_into("<HH", elf_hdr, 16, 2, 0x3E)  # EXEC, x86_64
    struct.pack_into("<H", elf_hdr, 60, 0)  # stripped
    elf_path = tmp_path / "implant.elf"
    elf_path.write_bytes(bytes(elf_hdr) + b"\x00ptrace\x00LD_PRELOAD\x00/dev/tcp/203.0.113.55/4444\x00")
    elf_arts = parse_forensic_path(str(elf_path))
    assert any(a.source_type == "BINARY_ELF" and "ELF64/EXEC" in a.details for a in elf_arts)

    # 3. Suricata EVE JSON & osquery logs + Sigma matching
    eve_path = tmp_path / "suricata_osquery.jsonl"
    eve_path.write_text(
        "\n".join([
            json.dumps({
                "timestamp": "2026-08-19T12:00:00Z",
                "event_type": "alert",
                "src_ip": "10.0.1.15",
                "dest_ip": "198.51.100.88",
                "dest_port": 4444,
                "proto": "TCP",
                "alert": {"signature": "ET MALWARE Cobalt Strike Beacon", "category": "A Network Trojan", "severity": 1},
            }),
            json.dumps({
                "name": "suspicious_tmp_proc",
                "hostIdentifier": "WEB-PROD-01",
                "calendarTime": "2026-08-19T12:01:00Z",
                "action": "added",
                "columns": {"path": "/dev/shm/xmrig", "cmdline": "/dev/shm/xmrig --coin xmr", "username": "www-data"},
            }),
        ])
    )
    ent_arts = parse_enterprise_logs(str(eve_path))
    assert {a.source_type for a in ent_arts} == {"SURICATA_ALERT", "OSQUERY_EVENT"}
    sigma_hits = scan_artifacts_with_sigma(pe_arts + ent_arts)
    assert len(sigma_hits) >= 2


def test_ioc_pivot_prometheus_sarif_kb_ingest_and_mcp_http(tmp_path):
    test_db = str(tmp_path / "ext.db")
    chroma_dir = str(tmp_path / "chroma_ext")
    stix_bundle = {
        "type": "bundle",
        "objects": [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--test-1059",
                "name": "PowerShell Execution",
                "description": "Adversaries may abuse PowerShell commands.",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.001"}],
            },
            {
                "type": "intrusion-set",
                "id": "intrusion-set--test-g0016",
                "name": "APT29",
                "description": "Threat group attributed to foreign intelligence.",
                "external_references": [{"source_name": "mitre-attack", "external_id": "G0016"}],
            },
        ],
    }

    with patch.object(case_manager, "DB_PATH", test_db), \
         patch.object(ingest_mitre, "CHROMA_DB_PATH", chroma_dir), \
         patch.object(retriever, "CHROMA_DB_PATH", chroma_dir):
        case_manager.init_db()
        retriever.clear_mitre_cache()

        c1 = case_manager.create_case("llama3.1")
        case_manager.update_case(c1, {
            "artifacts": [
                ForensicArtifact(
                    timestamp="2026-08-19T10:00:00Z",
                    source_type="SURICATA_ALERT",
                    host="WKSTN-1",
                    user="alice",
                    details="Suricata Alert [sev=1] C2 beacon MITRE: T1059.001",
                    ioc_detected="203.0.113.99",
                )
            ],
            "report": "Matched 203.0.113.99 and T1059.001",
        })
        c2 = case_manager.create_case("llama3.1")
        case_manager.update_case(c2, {
            "artifacts": [
                ForensicArtifact(
                    timestamp="2026-08-19T11:00:00Z",
                    source_type="SIGMA_MATCH",
                    host="WKSTN-2",
                    user="bob",
                    details="Matched Cobalt Strike IOC 203.0.113.99",
                    ioc_detected="203.0.113.99",
                )
            ],
            "report": "Lateral pivot from 203.0.113.99",
        })

        client = TestClient(app)

        # 1. Cross-case IOC pivot search
        piv = client.get("/api/v1/iocs/search", params={"q": "203.0.113.99"})
        assert piv.status_code == 200
        pdata = piv.json()
        assert pdata["total_cases_matched"] == 2
        assert pdata["total_artifact_hits"] == 2

        # 2. SARIF 2.1.0 endpoint + Custody ZIP includes findings.sarif
        sarif_resp = client.get(f"/api/v1/cases/{c1}/sarif")
        assert sarif_resp.status_code == 200
        sarif = sarif_resp.json()
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) >= 1

        zip_resp = client.get(f"/api/v1/cases/{c1}/export-zip")
        assert zip_resp.status_code == 200
        with zipfile.ZipFile(io.BytesIO(zip_resp.content), "r") as zf:
            assert "findings.sarif" in zf.namelist()
            assert "findings.sarif" in zf.read("MANIFEST.sha256").decode("utf-8")

        # 3. Air-gapped STIX KB ingest + status
        kb_up = client.post(
            "/api/v1/kb/ingest",
            files={"file": ("stix_bundle.json", io.BytesIO(json.dumps(stix_bundle).encode("utf-8")), "application/json")},
        )
        assert kb_up.status_code == 200
        assert kb_up.json()["indexed_count"] == 2
        kb_st = client.get("/api/v1/kb/status")
        assert kb_st.status_code == 200
        assert kb_st.json()["total_documents"] == 2
        assert kb_st.json()["categories"]["group"] == 1

        # 4. Prometheus /metrics endpoint
        metrics_resp = client.get("/metrics")
        assert metrics_resp.status_code == 200
        assert "sentinel_cases_total" in metrics_resp.text
        assert "sentinel_sigma_rules_loaded" in metrics_resp.text
        assert "sentinel_kb_documents_total 2" in metrics_resp.text

        # 5. Expanded MCP HTTP endpoint (12 tools + category lookup + IOC search + case diff)
        tools_res = client.post("/api/v1/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert tools_res.status_code == 200
        tool_names = {t["name"] for t in tools_res.json()["result"]["tools"]}
        assert {"search_iocs_across_cases", "compare_forensic_cases", "get_live_telemetry", "lookup_mitre_attack"}.issubset(tool_names)

        call_piv = client.post(
            "/api/v1/mcp",
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search_iocs_across_cases", "arguments": {"query": "203.0.113.99"}}},
        )
        assert call_piv.status_code == 200
        piv_out = json.loads(call_piv.json()["result"]["content"][0]["text"])
        assert piv_out["total_cases_matched"] == 2

        call_cmp = client.post(
            "/api/v1/mcp",
            json={"jsonrpc": "2.0", "id": 21, "method": "tools/call", "params": {"name": "compare_forensic_cases", "arguments": {"base_case_id": c1, "target_case_id": c2}}},
        )
        assert call_cmp.status_code == 200
        assert json.loads(call_cmp.json()["result"]["content"][0]["text"])["base_count"] == 1

        call_mitre = client.post(
            "/api/v1/mcp",
            json={"jsonrpc": "2.0", "id": 22, "method": "tools/call", "params": {"name": "lookup_mitre_attack", "arguments": {"query": "espionage", "category": "group"}}},
        )
        assert call_mitre.status_code == 200
        assert "[GROUP] ID: G0016" in call_mitre.json()["result"]["content"][0]["text"]

        res_kb = client.post(
            "/api/v1/mcp",
            json={"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "sentinel://kb/status"}},
        )
        assert res_kb.status_code == 200
        assert json.loads(res_kb.json()["result"]["contents"][0]["text"])["total_documents"] == 2
