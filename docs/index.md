# SENTINEL Documentation

**SENTINEL** is a self-hosted, air-gapped **Digital Forensics and Incident Response (DFIR) and Threat Hunting platform** engineered for Security Operations Centers (SOCs) and incident responders. It automates multi-source evidence acquisition, cross-domain attack reconstruction, and response generation without sending sensitive forensic telemetry to cloud AI services.

---

## Why SENTINEL?

Enterprise incident response teams routinely deal with two structural bottlenecks:

1. **Fragmented Telemetry & Alert Fatigue:** During an active intrusion, endpoint EDRs, firewalls, email gateways, and cloud control planes emit dozens of disconnected alerts. Manually reconstructing an attack chain across Windows event logs, packet captures, Linux/macOS shells, and multi-cloud IAM audit trails consumes scarce Tier-2 response time.
2. **Confidentiality & Legal Privilege Risks:** Raw forensic captures contain cleartext secrets, PII, session tokens, and proprietary assets. Sending them to external commercial LLM APIs introduces compliance risk (**GDPR, HIPAA, SOC 2, PCI-DSS**) and can waive attorney-client privilege during breach investigations.

SENTINEL solves both by executing the entire forensic pipeline **on your own hardware**.

---

## Platform Capabilities

### Heterogeneous Forensic Acquisition & Parsing
| Telemetry Domain | Acquisition & Formats | Automated Extractions |
| :--- | :--- | :--- |
| **Windows Endpoints** | `.evtx` (Security + Sysmon) + Live PowerShell/WEVTUTIL | Process creation (`4688`), logons (`4624`/`4625`/`4648`), service/task persistence (`7045`/`4698`), log clearing (`1102`/`104`), account changes (`4720`/`4732`), PowerShell (`4104`), Sysmon (`1`/`3`/`11`/`22`) |
| **Network Traffic** | `.pcap`, `.pcapng`, `.cap` + Live Sockets | Streaming $O(1)$ packet disassembly, HTTP payloads & PE/ELF/script droppers (`PCAP_PAYLOAD_DROP`), DNS tunneling ($H > 4.5$), TLS **SNI / JA3 / JA3S** hashing, **SMB/RDP/WinRM** lateral tags, periodicity/jitter C2 beacon clustering |
| **Linux & macOS Hosts** | `.log`, `.audit` + **Remote SSH Collector** | `auditd` (`EXECVE`, `SYSLOG`, hex `PROCTITLE`), `sshd` brute-force burst detection, `sudo` privilege escalation, macOS Unified Log JSON parsing; SHA-256 host-key pinning & `RejectPolicy` |
| **Remote Windows Hosts** | **Agentless WinRM Collector** (`5985`/`5986`) | WS-Management SOAP collection of processes, TCP sockets (`netstat`), and Security event logs sharing unified Windows JSON/text normalizers |
| **Multi-Cloud Audit & SSO** | AWS CloudTrail, Azure Activity, GCP Audit, OCI Audit (`.json`/`.jsonl` or **Live SSO Pull**) | Cross-cloud IAM persistence (`CreateAccessKey`, `roleAssignments/write`, `SetIamPolicy`, `CreateServiceAccountKey`, `CreateApiKey`), audit tampering (`StopLogging`, `DeleteSink`, `DeleteAuditConfiguration`), via browser Device-Code SSO or local CLI sessions |
| **Kubernetes, Zeek, Suricata, osquery & Binaries** | `.json`/`.jsonl`, `.csv`, `.zip`, `.exe`/`.dll`/`.elf`/`.so` | Kubernetes privileged pods/exec/RBAC audit logs, Zeek DNS/HTTP/Conn, **Suricata EVE JSON** (`alert`/`dns`/`http`/`tls`), **osquery**, Okta/M365/GitHub IdP events, **PE/ELF/Mach-O binary static triage** (section entropy, imports, strings), firewall CSV logs, and zip-slip-safe DFIR `.zip` bundles |
| **Volatility Memory** | `.mem`, `.raw`, `.vmem` | Windows (`pslist`, `cmdline`, `netscan`, `malfind`) & Linux fallback (`linux.pslist`, `linux.bash`, `linux.sockstat`) plugins |
| **Email & Phishing** | `.eml` | SPF/DKIM checks, `From`/`Reply-To` spoofing detection, HTML `<a href>` mismatch detection, URL extraction, **SHA-256 + MD5** attachment hashing |

### Multi-Agent Triage, Interactive Copilot & Closed-Loop Response
* **Deterministic Pre-Screening & Governance:** File and in-memory **YARA** signatures (`rules/yara/` + `data/custom_rules/yara/`), 9+ **Sigma** YAML rules (`rules/sigma/` + `data/custom_rules/sigma/`), Base64/UTF-16LE/Gzip/Hex command decoding, **Organization Allowlist** suppression, and **Air-Gapped Offline Threat Feeds** + cached VT/AbuseIPDB lookups execute cleanly with local persistence.
* **Local MITRE ATT&CK Knowledge Base & Matrix:** Semantic vector retrieval against Enterprise ATT&CK STIX 2.1 multi-entity embeddings stored in local **ChromaDB** (`all-MiniLM-L6-v2`)—covering Techniques, APT Groups, Software/Tools, Mitigations, and `uses`/`mitigates` relationships, searchable and uploadable from **Rules & Stack**—plus an interactive **ATT&CK Matrix** coverage heatmap with sub-technique parent roll-up, inline Mitigation/Group lookup, and **ATT&CK Navigator v4.5** `.json` layer export.
* **Fast 0-LLM Triage, Process Lineage, Analytics & Copilot:** Supports sub-second deterministic 0-LLM triage (upgradeable via **Re-Analyze with Full LLM**) alongside 10-node LangGraph map-reduce batching; per-host **Process Execution & Binary Lineage** inside **Timeline** and **SVG Attack Graph export**; **Cross-Case SOC Posture Analytics** and **Cross-Case IOC & Entity Pivot Search** across archived cases; SQLite-persisted **Ask SENTINEL** Copilot transcripts included in reports; and `Cmd/Ctrl+K` Quick Command Palette.
* **Actionable Response, Chain-of-Custody, Governance, SARIF & Monitoring:** Firewall commands (`netsh`, `iptables`), EDR isolation payloads, custom rules, SPL/KQL/EQL hunts, **Jira JSON / Slack Block Kit / MS Teams Card / TheHive Alert** payloads, **Scheduled Poll Pause/Resume & Webhook Alerts**, **Multi-Host Parallel SSH Sweeps**, **Chain-of-Custody `.zip`** bundles (`MANIFEST.sha256` + `findings.sarif` + `attack_navigator_layer.json`), **STIX 2.1 (`attack-pattern` + `indicates` links)**, standalone **SARIF 2.1.0**, portable **Governance Bundle** export/import, live WAL backup/restore CLI (`scripts/sentinel_backup.py`), on-demand **Re-Enrich Threat Intel**, analyst notes & IOC verdicts, **TAXII 2.1** collections (`/taxii2/`), Prometheus `/metrics` + `--profile monitoring` (Prometheus/Grafana), HMAC-signed webhooks, HTTP MCP (`/api/v1/mcp`), and **Human-in-the-Loop SOAR webhook & verified remote SSH containment dispatch** backed by optional token RBAC and immutable SQLite audit logs.

---

## Documentation Sections

* **[Installation & Docker Deployment](deployment.md):** Cross-device installer (`install.sh` / `install.ps1`), Docker Compose shared image stack, Cloud SSO volume override (`docker-compose.cloud-sso.yml`), Ollama bridge, custom `sentinel` / `sentinel.localhost` hostnames, external worker profile, and environment variables.
* **[User Guide, REST API & MCP](usage.md):** Using the React SOC Command Center (`Investigation Desk`, Remote SSH & WinRM, Cloud SSO connectors, Live Collector & Scheduled Polls, 11-tab case analysis + Ask SENTINEL Copilot, RBAC/Audit), REST API endpoints, and MCP JSON-RPC setup.
* **[System Architecture](architecture.md):** Deep dive into the 10-node LangGraph DAG, streaming parsers, SSH/Cloud SSO collectors, deterministic guardrails, and data security lifecycle.
* **[Benchmarks & Validation](benchmarks.md):** Multi-domain precision/recall/latency benchmarks and closed-loop containment verification.
* **[Platform Comparison & Roadmap](roadmap.md):** Architectural comparison against traditional SIEM/SOAR, Cloud AI Copilots, and standalone DFIR suites.
* **[Developer & Contributing Guide](development.md):** Codebase map, adding custom Sigma/YARA rules, building new forensic parsers, extending LangGraph nodes, and running tests inside Docker or locally.
