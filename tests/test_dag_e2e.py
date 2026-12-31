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
