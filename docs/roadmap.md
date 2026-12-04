# Platform Comparison & Product Roadmap

SENTINEL bridges the gap between passive rule-based log collectors, cloud-bound AI copilots, and manual forensic toolkits by running a full multi-agent investigation stack completely locally.

---

## Comparison with Existing Platforms

| Capability | Legacy SIEM / SOAR | Cloud AI Copilots | Raw DFIR Suites | **SENTINEL** |
| :--- | :--- | :--- | :--- | :--- |
| **Deployment Model** | On-prem / Cloud Cluster | Cloud SaaS (WAN Egress) | Local Desktop / CLI | **Self-Hosted Docker / Air-Gapped Local** |
| **Data Privacy** | Telemetry retained internally | Prompts & logs sent to external LLM APIs | Fully local | **100% Local (`Ollama` + `ChromaDB` + `SQLite`)** |
| **Native Telemetry** | Log forwarding only | Proprietary EDR/SIEM telemetry | Disk / RAM / PCAP files | **EVTX, Streaming PCAP/NG, Linux Auditd, CloudTrail/Azure, RAM, EML** |
| **Cross-Domain Correlation** | Manual rules & analyst pivoting | Natural-language Q&A | None | **Autonomous LangGraph Fan-Out / Fan-In** |
| **Hallucination Mitigations** | Static rules only | Prompt engineering | N/A | **YARA + Sigma + Deterministic Decoding + RAG** |
| **Threat Hunt Generation** | Manual query writing | Single-vendor (e.g., KQL only) | None | **Splunk SPL, Microsoft KQL & Elastic EQL** |
| **Automated Containment** | Rigid pre-built playbooks | Advisory text suggestions | None | **Netsh, Iptables, EDR APIs, Custom Sigma/YARA** |
| **Automation & Agent API** | Proprietary REST webhooks | Cloud portals | CLI scripts | **FastAPI REST (`/docs`) + JSON-RPC 2.0 MCP Server** |
| **Threat Intel Standards** | Plugin/connector dependent | Platform-specific | Limited CSV/JSON | **OASIS STIX 2.1 Bundles** |

---

## Where Each Paradigm Fits

* **vs. SIEM / SOAR (Splunk, Microsoft Sentinel, Cortex XSOAR):** Traditional SIEMs excel at long-term log retention and static alerting, but still rely heavily on human analysts to investigate cross-domain alerts or maintain brittle playbooks. SENTINEL acts as an autonomous triage layer that consumes exported evidence (or receives uploads via REST API) and returns unified attack timelines, threat hunts, and actionable firewall/Sigma remediations.
* **vs. Cloud Security Copilots (Security Copilot, Charlotte AI):** Cloud copilots provide strong natural-language query translation inside single-vendor cloud suites, but require external telemetry egress and vendor lock-in. SENTINEL works completely offline on open-standard raw forensic captures across heterogeneous OS and cloud sources.
* **vs. Standalone DFIR Suites (Volatility, Wireshark, Autopsy):** Low-level forensic tools extract raw tables of processes, sockets, and packets, leaving correlation and reporting to the responder. SENTINEL wraps raw parsers and adds multi-agent causality reasoning, MITRE ATT&CK mapping, and SOAR output generation on top.

---

## Engineering Roadmap

### Current Release (`v3.0.0`)
* Docker + Compose production stack (`sentinel-api`, `sentinel-ui`, host Ollama bridge)
* Automated live host telemetry scraper (`ps`, `lsof`/`netstat`, Unified Log/Linux auth/Windows Security), SHA-256 watch-folder daemon, and SIEM/Syslog webhook ingestion
* Streaming $O(1)$ PCAP/PCAPNG engine and Linux `auditd`/`syslog` + AWS CloudTrail/Azure parsers
* Tool-calling forensic sub-agents + zero-dependency JSON-RPC 2.0 MCP stdio server (9 tools)
* Automated quantitative benchmark (`src/eval/benchmark.py`) and closed-loop containment verifier (`src/eval/adversary_emulation.py`)

### Planned Enhancements
* **v3.1 — Asynchronous Worker Queue & Kubernetes Helm Chart:** Decouple heavy multi-GB forensic jobs into Celery/Redis background workers with Prometheus metrics and Helm deployment manifests.
* **v3.2 — SIEM Webhook Listeners & Zeek Ingestion:** Add native alert webhooks from Wazuh/Elastic/Splunk forwarders plus Zeek HTTP/DNS/SSL log and Kubernetes Audit parsers.
* **v3.3 — Dynamic Live Sandboxing & Direct SOAR Execution:** Optional integration with isolated Cuckoo/CAPE sandboxes for binary detonation and human-in-the-loop (HITL) approval gates before pushing firewall/EDR isolation commands directly to hosts.
