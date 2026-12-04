# SENTINEL: Privacy-Preserving Autonomous Multi-Agent Digital Forensics and Incident Response with Hybrid Deterministic Guardrails

**Author:** Uday Grover  
**Date:** December 2026  
**Project:** Major Capstone Thesis — SENTINEL v3.0.0

---

## Abstract

Security Operations Centers (SOCs) face two compounding bottlenecks: high false-positive alert fatigue across fragmented telemetry silos and severe legal/compliance barriers preventing the upload of sensitive forensic evidence to cloud-hosted Large Language Models (LLMs). We present **SENTINEL**, an air-gapped, privacy-preserving, autonomous multi-agent Digital Forensics and Incident Response (DFIR) platform. SENTINEL ingests heterogeneous forensic evidence—Windows Event Logs (`.evtx`), streaming network packet captures (`.pcap`/`.pcapng`), Volatility memory dumps (`.raw`/`.mem`), phishing emails (`.eml`), Linux `auditd`/`syslog` logs, and AWS CloudTrail/Azure Activity logs—and normalizes them into a unified `ForensicArtifact` schema. To prevent LLM hallucinations, SENTINEL couples deterministic Sigma YAML and YARA signature engines with local Retrieval-Augmented Generation (RAG) over MITRE ATT&CK Enterprise STIX 2.1 embeddings in ChromaDB, and orchestrates specialized domain analysts (Endpoint/Cloud, Network, Memory, Email) over a **LangGraph** Directed Acyclic Graph (DAG). The platform completes the incident response loop by synthesizing SOAR containment rules, multi-dialect threat hunting queries (Splunk SPL, Sentinel KQL, Elastic EQL), Jira incident payloads, and OASIS STIX 2.1 bundles, while exposing its parsers and case store via a Model Context Protocol (MCP) server. Quantitative evaluation across four multi-domain scenarios demonstrates `1.00` IOC extraction F1, `1.00` causality stage fidelity, an improvement from `0.50` (Sigma-only) to `1.00` ATT&CK TTP recall via hybrid ChromaDB RAG on cross-domain phishing/tunneling intrusions, and `100%` (`5/5`) closed-loop containment verification across simulated Atomic-style techniques in `1.62s` average deterministic/RAG pipeline latency.

---

## 1. Introduction & Motivation

Modern enterprise intrusions span multiple security planes: an initial phishing email (`EML`), endpoint script execution (`EVTX` or Linux `auditd`), command-and-control (C2) communication (`PCAP`), and cloud identity abuse (`CloudTrail`). Existing SOC tooling struggles to unify these telemetry sources:

1. **Fragmented Alert Silos:** Legacy SIEM platforms rely on static correlation rules that emit disconnected alerts, requiring Tier-1/Tier-2 analysts an average of 45 minutes (`2700s`) per incident to reconstruct chronological causality.
2. **Privacy & Legal Privilege Loss in Cloud AI:** Commercial AI security copilots require streaming forensic artifacts over public networks to third-party inference endpoints. Because incident evidence contains unhashed credentials, PII, intellectual property, and cryptographic keys, external egress violates GDPR, HIPAA, and SOC 2 compliance and jeopardizes attorney-client privilege.
3. **Single-Prompt LLM Fragility:** Naive LLM wrappers fed raw logs suffer context window overflow and fabricate IP addresses or causal links.

SENTINEL addresses all three challenges through a **100% local, hybrid deterministic-probabilistic multi-agent architecture**.

---

## 2. Related Work

* **SIEM & SOAR Systems (Splunk ES, Microsoft Sentinel, Cortex XSOAR):** High operational cost and rigid playbook maintenance when attackers alter command-line obfuscation or C2 patterns.
* **Cloud Security Copilots (Microsoft Security Copilot, CrowdStrike Charlotte AI):** Strong natural-language translation within proprietary telemetry ecosystems, but tied to cloud egress and vendor lock-in.
* **Traditional DFIR Toolkits (Volatility 3, Autopsy, Scapy):** Powerful low-level extractors that produce raw tables without automated cross-domain causality deduction or remediation synthesis.

SENTINEL bridges this gap by pairing vendor-agnostic raw artifact parsing with local quantized inference (`Ollama` / `Llama 3.1`) and deterministic Sigma/YARA verification.

---

## 3. System Architecture

### 3.1 Normalized Data Plane & Streaming Parsers
All heterogeneous inputs normalize into `ForensicArtifact(timestamp, source_type, host, user, details, ioc_detected)` with UTC ISO-8601 timestamps:
* **Windows EVTX (`evtx_parser.py`):** Filters high-signal Event IDs (`4624`, `4625`, `4688`, `7045`, `4104`).
* **Streaming Network PCAP (`pcap_parser.py`):** Uses Scapy `PcapReader`/`PcapNgReader` for $O(1)$-memory streaming, Shannon entropy calculation ($H > 4.5$ or length $> 60$) for DNS tunneling detection, HTTP payload inspection, and connection clustering ($\ge 5$ flows) for C2 beacon alerts.
* **Linux Auditd & Syslog (`linux_parser.py`):** Decodes hex-encoded `proctitle`/`EXECVE` records, tracks `sudo` escalations, and aggregates SSH authentication failures ($\ge 5$) into brute-force alerts.
* **Cloud Audit (`cloud_parser.py`):** Normalizes AWS CloudTrail (`CreateAccessKey`, `StopLogging`, `AuthorizeSecurityGroupIngress`) and Azure Activity Logs (`roleAssignments/write`, `storageAccounts/listKeys`).
* **Email (`eml_parser.py`) & Memory (`mem_parser.py`):** Inspects SPF/DKIM failures, phishing URLs, attachment MD5 hashes, and Volatility 3 RAM plugins (`pslist`, `netscan`, `malfind`).

### 3.2 Hybrid Deterministic Guardrails & Local RAG
Before LLM invocation:
1. **Payload Deobfuscation (`tools.py`):** Automatically decodes multi-layer Base64 / UTF-16LE `-EncodedCommand` PowerShell payloads, gzip, and hex strings so analysts see plaintext intent rather than opaque tokens.
2. **Sigma & YARA Engines (`sigma_scanner.py`, `yara_scanner.py`):** Evaluates YAML rules (`|contains`, `|startswith`, `|endswith`, `|re`, `1 of` / `all of` conditions) and compiled `.yar` signatures.
3. **Cached Local MITRE ATT&CK RAG (`retriever.py`):** Queries a persistent ChromaDB HNSW index (`all-MiniLM-L6-v2`) over Enterprise ATT&CK STIX 2.1 patterns.

### 3.3 LangGraph Multi-Agent Orchestration & Tool Calling
`src/agent/graph.py` compiles a fan-out / fan-in DAG:
* **Fan-Out:** `parser` $\rightarrow$ `{endpoint_agent, network_agent, memory_agent, email_agent}`. Endpoint and Network analysts bind interactive forensic tools (`lookup_mitre`, `decode_base64_payload`, `calculate_entropy`, `whois_dns_lookup`).
* **Fan-In & Response:** `correlation` synthesizes all four domain summaries into a chronological incident narrative, followed sequentially by `reporter` (Markdown + STIX 2.1), `remediation_agent` (SOAR `netsh`/`iptables`/EDR/Sigma), `threat_hunter_agent` (SPL/KQL/EQL), and `ticketing_agent` (schema-repaired Jira JSON).

### 3.4 MCP Interoperability & Persistence
* **Model Context Protocol Server (`src/mcp_server.py`):** JSON-RPC 2.0 stdio server exposing 8 forensic tools and 2 resource URIs (`sentinel://cases`, `sentinel://rules/sigma`).
* **SQLite Archive (`case_manager.py`):** Persists normalized artifacts, timelines, and reports in `data/sentinel.db` with automatic schema migration, achieving ~99.9% storage reduction versus raw captures.

---

## 4. Empirical Evaluation

All quantitative evaluations were executed locally on Python 3.9 via `src/eval/benchmark.py` and `src/eval/adversary_emulation.py` without external network calls.

### 4.1 Multi-Domain Detection Benchmark
| Scenario | Category | IOC Prec | IOC Rec | IOC F1 | Sigma TTP Rec | Hybrid RAG TTP Rec | Causality Fidelity | Latency (s) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| BOTS-Style Phishing + DNS Tunnel + C2 + PowerShell | Multi-Domain | 1.00 | 1.00 | 1.00 | 0.50 | **1.00** | 1.00 | 6.3432* |
| Linux SSH Brute-Force & Sudo Interactive Shell | Linux Host | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0.0646 |
| AWS CloudTrail IAM Backdoor & StopLogging | Cloud Security | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0.0282 |
| DARPA-Style WMI Lateral Movement & VSS Deletion | Lateral / Impact | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0.0263 |
| **Aggregate Mean** | **All 4 Scenarios** | **1.00** | **1.00** | **1.00** | **0.88** | **1.00** | **1.00** | **1.6156** |

*\*Scenario 1 latency includes cold-start loading of the `all-MiniLM-L6-v2` SentenceTransformer model and persistent ChromaDB index; subsequent scenarios run in 26–65 ms using the cached `@lru_cache` retriever.*

Key observation: In Scenario 1, static Sigma rules covered Windows encoded PowerShell (`T1059.001`) but lacked an explicit DNS tunneling rule (`T1071.004`), yielding `0.50` TTP recall. Augmenting deterministic matches with local ChromaDB ATT&CK retrieval raised TTP recall to `1.00`.

### 4.2 Closed-Loop Adversary Emulation
Using `src/eval/adversary_emulation.py`, five ATT&CK techniques (`T1059.001`, `T1047`, `T1490`, `T1071.004`, `T1548.003`) were safely simulated, parsed by SENTINEL, converted into verifiable containment Sigma rules and IOC blocklists, and replayed:
* **Techniques Emulated:** 5
* **Verified Contained on Replay:** 5 (`100.0%` containment rate)

---

## 5. Limitations & Future Work

1. **Local LLM Compute Latency:** Full generative correlation via quantized 8B models takes 30–60s on consumer hardware; future work includes speculative decoding and smaller distilled DFIR LoRA adapters.
2. **Static vs. Dynamic Execution:** SENTINEL inspects static telemetry and memory images rather than detonating live binaries in an isolated hypervisor sandbox.
3. **Full-Dataset BOTS Corpus Ingestion:** While our benchmark models BOTS/DARPA/Cloud multi-stage attacks, scaling evaluation to multi-gigabyte raw BOTS v3 archives using parallel `tshark` worker pools remains a natural extension.

---

## 6. Conclusion

SENTINEL demonstrates that enterprise-grade autonomous incident correlation, threat hunting synthesis, and SOAR containment do not require sacrificing data privacy to cloud LLM providers. By combining streaming multi-domain parsers, deterministic Sigma/YARA guardrails, local ChromaDB MITRE ATT&CK RAG, and LangGraph multi-agent orchestration, SENTINEL achieves high precision (`1.00` IOC F1), full causal stage coverage (`1.00`), and `100%` closed-loop rule verification strictly on local infrastructure.
