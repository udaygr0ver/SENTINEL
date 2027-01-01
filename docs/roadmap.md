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

### Current Release (`v3.0.0` — Complete Hardened Platform Stack)
* **Hardened Containerized React + FastAPI Architecture:** Multi-stage Docker Compose deployment (`sentinel_api`, `sentinel_ui`, optional `sentinel_worker` & `docker-compose.cloud-sso.yml`) hardened with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, host Ollama bridge (`qwen3.5:9b` default with Apple Silicon memory controls & legacy fallback), `sentinel.localhost` zero-config DNS, `gitleaks`/`ruff`/`pip-audit` CI security scans, and `install.sh` / `install.ps1`.
* **Cross-Platform Remote & Cloud SSO Suite:** Upload captures (tracked via ingest-time SHA-256), Remote SSH (`0600` temp keys, host-key fingerprint pinning, `RejectPolicy`), Remote Windows WinRM (`WS-Man`), OS persistence sweeps (`LaunchAgents`, cron/systemd, Windows Run keys), and Multi-Cloud SSO Collector across AWS, Azure, GCP, and Oracle Cloud.
* **Autonomous Live Collectors & Enterprise Parsers:** Always-on Syslog UDP `:5140` & TCP `:5141` (`CEF`/`LEEF`), Live OS Scraper, Watch-Folder Poller, SQLite `live_events` buffer with Burst Auto-Escalation, recurring `ScheduleMonitor`, $O(1)$ PCAP/PCAPNG, EVTX, Volatility 3 + YARA memory scanning, shell/browser history parsers, and native Kubernetes Audit, Zeek JSON, Suricata EVE, osquery, and Okta/M365/GitHub parsers (9 Sigma YAML rules + 3 YARA files).
* **Analyst Experience & Security Controls:** 11-tab Investigation Dashboard featuring Interactive **MITRE ATT&CK Matrix**, **Multi-Hop Attack Graph & Centrality Pivot Hubs**, **Post-LLM Narrative Grounding Audit**, **Checkpointed LangGraph & Case Resume**, **One-Click Sigma Synthesis**, **Sanitized/HMAC-Signed Chain-of-Custody ZIP**, **Ask SENTINEL Copilot**, HitL SOAR Webhook & SSH Dispatch, Token RBAC & Audit Trail, compliance retention pruning, 12-tool MCP stdio/HTTP server, and 60 automated backend tests.

### Planned Enhancements
* **v3.1 — Multi-Replica PostgreSQL/Redis & Kubernetes Helm Chart:** Horizontal multi-node cluster deployment with PostgreSQL state storage, Redis queues, and Helm charts.
* **v3.2 — Stateful / Aggregation Sigma Rules:** Sliding-window `count() by host > N` and event-sequence rules in `sigma_scanner.py`.
* **v3.3 — Two-Person SOAR Approval Queue & Sandbox Detonation:** Multi-analyst approval gating for remote SSH firewall containment and optional isolated CAPE/Cuckoo detonation hooks.
