# SENTINEL Documentation

**SENTINEL** is a self-hosted, air-gapped **Digital Forensics and Incident Response (DFIR) and Threat Hunting platform** engineered for Security Operations Centers (SOCs) and incident responders. It automates multi-source evidence triage, cross-domain attack reconstruction, and response generation without sending sensitive forensic telemetry to cloud AI services.

---

## Why SENTINEL?

Enterprise incident response teams routinely deal with two structural bottlenecks:

1. **Fragmented Telemetry & Alert Fatigue:** During an active intrusion, endpoint EDRs, firewalls, email gateways, and cloud audit trails emit dozens of disconnected alerts. Manually reconstructing an attack chain across Windows event logs, packet captures, Linux shells, and cloud IAM logs consumes valuable Tier-2 response time.
2. **Confidentiality & Legal Privilege Risks:** Raw forensic captures contain cleartext secrets, PII, session tokens, and proprietary assets. Sending them to external commercial LLM APIs introduces compliance risk (**GDPR, HIPAA, SOC 2, PCI-DSS**) and can waive attorney-client privilege during breach investigations.

SENTINEL solves both by executing the entire forensic pipeline **on your own hardware**.

---

## Platform Capabilities

### Heterogeneous Forensic Ingestion
| Telemetry Domain | Formats Supported | Automated Extractions |
| :--- | :--- | :--- |
| **Windows Endpoints** | `.evtx` | Process creation (`4688`), interactive & network logons (`4624`/`4625`), service installations (`7045`), PowerShell ScriptBlock logs (`4104`) |
| **Network Traffic** | `.pcap`, `.pcapng`, `.cap` | Streaming $O(1)$ packet disassembly, HTTP payloads, Shannon entropy DNS tunneling detection, C2 beacon flow clustering |
| **Linux Hosts** | `.log`, `.audit` | `auditd` (`EXECVE`, `SYSCALL`, hex `PROCTITLE`), `sshd` brute-force burst detection, `sudo` privilege escalation tracking |
| **Cloud Audit Trails** | `.json`, `.jsonl` | AWS CloudTrail (`CreateAccessKey`, `StopLogging`, `AssumeRole`, `ConsoleLogin`) and Azure Activity Logs (`roleAssignments/write`, `listKeys`) |
| **Volatility Memory** | `.mem`, `.raw`, `.vmem` | Running processes (`windows.pslist`), network sockets (`windows.netscan`), code injection hits (`windows.malfind`) |
| **Email & Phishing** | `.eml` | SPF/DKIM authentication header checks, URL extraction, MD5 attachment hashing |

### Multi-Agent Triage & Closed-Loop Response
* **Deterministic Pre-Screening:** YARA signature scanning, multi-domain Sigma YAML rule matching, and automatic Base64/UTF-16LE/Gzip/Hex command deobfuscation run prior to LLM inference.
* **Local MITRE ATT&CK Knowledge Base:** Semantic vector retrieval against Enterprise ATT&CK STIX 2.1 embeddings stored in local **ChromaDB** (`all-MiniLM-L6-v2`).
* **LangGraph Specialist Pipeline:** Isolated sub-agents analyze Endpoint/Cloud, Network, Memory, and Email artifacts with live tool bindings before a Lead Correlation Analyst synthesizes chronological causality.
* **Actionable Outputs:** Firewall blocking commands (`netsh`, `iptables`), EDR isolation payloads, custom Sigma/YARA signatures, Splunk SPL / Microsoft Sentinel KQL / Elastic EQL threat hunts, Jira JSON tickets, and OASIS STIX 2.1 bundles.

---

## Documentation Sections

* **[Installation & Docker Deployment](deployment.md):** Production Docker Compose stack, Ollama host networking, persistent volumes, bare-metal setup, and environment variables.
* **[User Guide, REST API & MCP](usage.md):** Navigating the 9-tab Web Console, SQLite case archive, FastAPI endpoints, CLI tools, and Model Context Protocol (MCP) setup.
* **[System Architecture](architecture.md):** Deep dive into the LangGraph DAG, streaming parsers, deterministic guardrails, and persistent data lifecycle.
* **[Benchmarks & Validation](benchmarks.md):** Multi-domain precision/recall/latency benchmarks and closed-loop containment verification.
* **[Platform Comparison & Roadmap](roadmap.md):** Architectural comparison against traditional SIEM/SOAR, Cloud AI Copilots, and standalone DFIR suites.
* **[Developer & Contributing Guide](development.md):** Adding custom Sigma/YARA rules, building new forensic parsers, extending LangGraph nodes, and running automated tests.
