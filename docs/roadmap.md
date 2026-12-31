# Platform Comparison & Product Roadmap

SENTINEL bridges the gap between passive log forwarders, cloud-bound AI copilots, and standalone manual DFIR toolkits by running acquisition, deterministic detection, multi-agent correlation, and response generation on self-hosted infrastructure.

---

## Comparison with Existing Platforms

| Capability | Legacy SIEM / SOAR | Cloud AI Copilots | Raw DFIR Suites | **SENTINEL** |
| :--- | :--- | :--- | :--- | :--- |
| **Deployment Model** | On-prem / Cloud Cluster | Cloud SaaS (WAN Egress) | Local Desktop / CLI | **Self-Hosted Docker / Air-Gapped Local** |
| **Data Privacy** | Telemetry retained internally | Prompts & logs sent to external LLM APIs | Fully local | **100% Local (`Ollama` + `ChromaDB` + `SQLite`)** |
| **Remote & Multi-Cloud Pull** | Agent shippers & static secrets | Vendor-locked cloud APIs | Manual dump/export first | **Read-Only SSH Key Upload + 4-Cloud SSO (AWS, Azure, GCP, OCI)** |
| **Native File Parsing** | Log forwarding only | Proprietary telemetry | Disk / RAM / PCAP files | **EVTX, Streaming PCAP/NG, Linux Auditd, Cloud JSON, RAM, EML** |
| **Cross-Domain Correlation** | Manual rules & analyst pivoting | Natural-language Q&A | None | **10-Node LangGraph Fan-Out / Fan-In** |
| **Hallucination Mitigations** | Static rules only | Prompt engineering | N/A | **YARA + Sigma + Deterministic Decoding + RAG** |
| **Threat Hunt Generation** | Manual query writing | Single-vendor (e.g., KQL only) | None | **Splunk SPL, Microsoft KQL & Elastic EQL** |
| **Automated Containment** | Rigid pre-built playbooks | Advisory text suggestions | None | **Netsh, Iptables, EDR APIs, Custom Sigma/YARA** |
| **Automation & Agent API** | Proprietary REST webhooks | Cloud portals | CLI scripts | **FastAPI REST (`/docs`) + JSON-RPC 2.0 MCP Server** |
| **Threat Intel Standards** | Plugin/connector dependent | Platform-specific | Limited CSV/JSON | **OASIS STIX 2.1 Bundles** |

---

## Engineering Roadmap

### Current Release (`v3.0.0` — Complete Platform Stack)
* **Containerized React + FastAPI Architecture:** Multi-stage Docker Compose deployment (`sentinel_api`, `sentinel_ui`, optional `sentinel_worker` & `docker-compose.cloud-sso.yml`) with CPU PyTorch, host Ollama bridge, `sentinel.localhost` zero-config DNS, and `install.sh` / `install.ps1`.
* **Cross-Platform Remote & Cloud SSO Suite:** Upload captures, Remote SSH (`0600` temp keys, host-key fingerprint pinning, `RejectPolicy`), Remote Windows WinRM (`WS-Man`), and Multi-Cloud SSO Collector across AWS, Azure, GCP, and Oracle Cloud.
* **Autonomous Live Collectors & Enterprise Parsers:** Always-on Syslog UDP `:5140`, Live OS Scraper, Watch-Folder Poller, Webhook buffer, recurring `ScheduleMonitor`, $O(1)$ PCAP/PCAPNG, EVTX, Volatility 3, and native **Kubernetes Audit, Zeek JSON, Okta, Microsoft 365 & GitHub Audit** parsers (8 Sigma YAML rules + 3 YARA files).
* **Analyst Experience & Security Controls:** 11-tab Investigation Dashboard featuring Interactive **MITRE ATT&CK Matrix**, **Ask SENTINEL Copilot**, Printable HTML Reports, Human-in-the-Loop SOAR Ticket Webhook Dispatch, optional RBAC tokens & immutable Audit Trail, 9-tool MCP stdio server, and 38 automated tests.

### Planned Enhancements
* **v3.1 — Distributed Worker Queue & Kubernetes Helm Chart:** Offload multi-GB memory images and packet captures into background Celery/Redis workers with Prometheus metrics and Helm charts.
* **v3.2 — Native Log Shipper Connectors & Zeek Ingestion:** Add native alert parsers for Wazuh/Elastic/Splunk forwarders plus Zeek HTTP/DNS/SSL logs and Kubernetes Audit logs.
* **v3.3 — Dynamic Sandboxing & Human-in-the-Loop SOAR:** Optional isolated Cuckoo/CAPE detonation hooks and explicit approval workflows before pushing firewall or EDR containment actions.
