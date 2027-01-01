import json
import os
import shutil
from unittest.mock import patch

from langchain_core.messages import AIMessage

from src.api import CASE_PROGRESS, ROOT_DIR, run_analysis_task
from src.db import case_manager


class _MockOllamaChat:
    """Deterministic multi-node LLM double returning clean domain summaries and Jira JSON."""

    def bind_tools(self, tools):
        return self

    def invoke(self, messages):
        sys_txt = str(messages[0].content) if messages else ""
        if "Jira REST API" in sys_txt:
            return AIMessage(
                content=json.dumps(
                    {
                        "fields": {
                            "project": {"key": "SOC"},
                            "summary": "CRITICAL INCIDENT: Multi-Domain Demo Attack",
                            "description": "E2E verified phishing -> EVTX -> PCAP attack chain.",
                            "issuetype": {"name": "Incident"},
                            "priority": {"name": "Highest"},
                            "customfield_1001": "Block C2 IP and isolate host.",
                        }
                    }
                )
            )
        if "SOAR" in sys_txt:
            return AIMessage(content="```bash\niptables -A OUTPUT -d 10.10.10.50 -j DROP\n```")
        if "Hunting" in sys_txt:
            return AIMessage(content="```spl\nindex=* \"evil-c2-server.com\" | stats count by host\n```")
        if "Lead SOC Analyst" in sys_txt:
            return AIMessage(content="1. Phishing delivery\n2. EVTX execution & log clear\n3. PCAP beacon.")
        return AIMessage(content="Specialist domain triage complete with concrete IOCs.")


def test_full_ten_node_dag_e2e_persistence(tmp_path):
    """Run all 10 LangGraph nodes end-to-end across bundled demo_data/ fixtures with mocked LLM."""
    test_db = str(tmp_path / "dag_e2e.db")
    staged_dir = tmp_path / "staged"
    staged_dir.mkdir()

    demo_dir = os.path.join(ROOT_DIR, "demo_data")
    staged_files = []
    for name in sorted(os.listdir(demo_dir)):
        src_fp = os.path.join(demo_dir, name)
        if os.path.isfile(src_fp):
            dst_fp = str(staged_dir / name)
            shutil.copy2(src_fp, dst_fp)
            staged_files.append(dst_fp)

    with patch.object(case_manager, "DB_PATH", test_db), \
         patch("src.agent.nodes.get_llm", return_value=_MockOllamaChat()), \
         patch("src.agent.nodes.get_mitre_mapping", return_value=[{"technique_id": "T1059.001", "name": "PowerShell", "description": "PS", "distance": 0.2}]):
        case_manager.init_db()
        cid = case_manager.create_case("llama3.1")
        CASE_PROGRESS.pop(cid, None)

        run_analysis_task(cid, staged_files, "llama3.1", "", "")

        prog = CASE_PROGRESS.get(cid, {})
        assert prog["status"] == "COMPLETED"
        assert prog["progress"] == 100
        assert set(prog["completed_nodes"]) == {
            "parser",
            "endpoint_agent",
            "network_agent",
            "memory_agent",
            "email_agent",
            "correlation",
            "reporter",
            "remediation_agent",
            "threat_hunter_agent",
            "ticketing_agent",
        }

        saved = case_manager.get_case(cid)
        assert saved is not None
        assert saved["status"] == "COMPLETED"
        assert len(saved["artifacts"]) >= 15
        assert "Specialist domain triage complete" in saved["endpoint_summary"]
        assert "Phishing delivery" in saved["timeline"]
        assert "Multi-Agent Forensic Investigation Report" in saved["report"]
        assert "iptables" in saved["remediation_plan"]
        assert "evil-c2-server.com" in saved["threat_hunt_queries"]
        parsed_ticket = json.loads(saved["jira_ticket"])
        assert parsed_ticket["fields"]["project"]["key"] == "SOC"
        assert saved["severity"] in ("MEDIUM", "HIGH", "CRITICAL")
        assert saved["checkpoint"] is not None
        assert len(saved["checkpoint"]["completed_nodes"]) == 10


def test_graph_checkpoint_persistence_and_resume_endpoint(tmp_path):
    """Fail mid-pipeline at reporter, verify SQLite partial checkpoint, and resume skipping finished nodes."""
    from fastapi.testclient import TestClient
    from src.api import app

    test_db = str(tmp_path / "dag_resume.db")
    staged_dir = tmp_path / "staged_resume"
    staged_dir.mkdir()
    src_eml = os.path.join(ROOT_DIR, "demo_data", "phishing_attack.eml")
    dst_eml = str(staged_dir / "phishing_attack.eml")
    shutil.copy2(src_eml, dst_eml)

    class _FailOnceOnRemediation(_MockOllamaChat):
        def __init__(self):
            self.calls: list[str] = []
            self.should_fail = True

        def invoke(self, messages):
            sys_txt = str(messages[0].content) if messages else ""
            if "SOAR" in sys_txt:
                self.calls.append("remediation_agent")
                if self.should_fail:
                    raise RuntimeError("Simulated mid-DAG Ollama crash")
            elif "Lead SOC Analyst" in sys_txt:
                self.calls.append("correlation")
            elif "Endpoint Forensics" in sys_txt:
                self.calls.append("endpoint_agent")
            return super().invoke(messages)

    failing_llm = _FailOnceOnRemediation()

    with patch.object(case_manager, "DB_PATH", test_db), \
         patch("src.agent.nodes.get_llm", return_value=failing_llm), \
         patch("src.agent.nodes.get_mitre_mapping", return_value=[]):
        case_manager.init_db()
        cid = case_manager.create_case("qwen3.5:9b")
        CASE_PROGRESS.pop(cid, None)

        # Pass 1: crashes at remediation_agent after checkpointing parser + 4 specialists + correlation + reporter
        run_analysis_task(cid, [dst_eml], "qwen3.5:9b", "", "")
        failed_case = case_manager.get_case(cid)
        assert failed_case is not None
        assert failed_case["status"] == "FAILED"
        ckpt = failed_case["checkpoint"]
        assert ckpt is not None
        assert "reporter" in ckpt["completed_nodes"]
        assert "remediation_agent" not in ckpt["completed_nodes"]
        assert failed_case["timeline"]  # partial correlation preserved before crash
        assert len(failed_case["artifacts"]) >= 1

        # Pass 2: Resume via API (should skip correlation & reporter, run remediation -> ticketing)
        failing_llm.should_fail = False
        failing_llm.calls.clear()
        client = TestClient(app)
        with patch("src.api._enqueue_analysis") as mock_enq:
            resp = client.post(f"/api/v1/cases/{cid}/resume", json={})
            assert resp.status_code == 200
            body = resp.json()
            assert body["status"] == "Resumed"
            assert "reporter" in body["skipped_nodes"]
            _, kw = mock_enq.call_args[0], mock_enq.call_args[1]
            assert "reporter" in kw["skip_nodes"]

        run_analysis_task(
            cid,
            [],
            "qwen3.5:9b",
            "",
            "",
            initial_artifacts=[],
            fast_mode=False,
            initial_state=failed_case,
            skip_nodes=ckpt["completed_nodes"],
        )
        resumed = case_manager.get_case(cid)
        assert resumed is not None
        assert resumed["status"] == "COMPLETED"
        assert "correlation" not in failing_llm.calls
        assert "remediation_agent" in failing_llm.calls
        assert len(resumed["checkpoint"]["completed_nodes"]) == 10
