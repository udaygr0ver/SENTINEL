# Competitive Differentiation & Endterm Roadmap

This document outlines SENTINEL's unique scientific and engineering advantages over pre-existing cybersecurity platforms, followed by the week-by-week development roadmap leading to the final Endterm capstone defense.

---

## 🥊 How SENTINEL Differs from Pre-Existing Solutions

To understand SENTINEL's novelty, we benchmark it against the four prevailing paradigms in enterprise cybersecurity:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                               CYBERSECURITY ARCHITECTURES                              │
├────────────────────────┬────────────────────────┬──────────────────────────────────────┤
│ 1. Legacy SIEM / SOAR  │ 2. Cloud AI Copilots   │ 3. Raw DFIR Tools    │ 4. SENTINEL   │
│ (Splunk, Microsoft     │ (Microsoft Security    │ (Autopsy, FTK,       │ (Autonomous,  │
│ Sentinel, Cortex SOAR) │ Copilot, Charlotte AI) │ Volatility CLI)      │ Local Multi-  │
│                        │                        │                      │ Agent DFIR)   │
└────────────────────────┴────────────────────────┴──────────────────────┴───────────────┘
```

### 1. vs. Traditional SIEM & SOAR (Splunk, Microsoft Sentinel, Cortex XSOAR)
* **The Problem:** Traditional SIEMs are passive, rule-based log aggregation databases. During a multi-stage attack, they generate dozens of disconnected alerts (e.g., an alert from the firewall, an alert from Windows event logs, an alert from the email gateway). Human Tier-1/Tier-2 analysts must spend 45+ minutes manually stitching logs together into an incident story. SOAR playbooks are rigid Python scripts that break as soon as an attacker modifies minor command-line parameters.
* **The SENTINEL Advantage:** SENTINEL is **autonomous and generative**. Instead of creating 10 disconnected alerts, it synthesizes the entire intrusion into a **single, chronological causality narrative** (e.g., *"Attacker lured user via phishing email → established C2 beacon → executed PowerShell → exfiltrated credentials"*), and dynamically authors custom containment rules (firewall, EDR API, Sigma).

### 2. vs. Cloud-Based AI Tools (Microsoft Security Copilot, CrowdStrike Charlotte AI)
* **The Problem:** Cloud Copilots send confidential enterprise telemetry over the WAN to commercial cloud LLMs. Incident response artifacts contain proprietary secrets, unhashed passwords, user PII, and sensitive network architecture. **Sending this data to external APIs violates GDPR, HIPAA, SOC 2, and destroys legal attorney-client privilege during corporate breach litigation.** Furthermore, they lock customers into proprietary ecosystems (Defender/Falcon).
* **The SENTINEL Advantage:** **100% Privacy-Preserving and Air-Gapped.** Zero bytes leave the machine. It runs entirely on local quantized open-weights models (`Llama 3.1` via Ollama) and local vector embeddings (`ChromaDB`). It is vendor-agnostic and ingests raw open forensic standards (`.evtx`, `.pcap`, `.mem`, `.eml`).

### 3. vs. Forensic Suites (Autopsy, FTK Imager, Volatility)
* **The Problem:** These tools are **extractors, not analyzers**. They dump massive tables of raw data (e.g., 500 processes from `pslist`, thousands of raw packets in Wireshark) but cannot deduce *intent*, correlate across domains, or recommend defensive actions.
* **The SENTINEL Advantage:** SENTINEL acts as a **virtual Tier-2/Tier-3 forensic analyst team**. It reasons over raw evidence, calculates entropy to identify DNS tunnels, extracts IOCs, matches MITRE ATT&CK techniques, and auto-generates SIEM queries and Jira tickets.

### 4. vs. Generic LLM Chatbots (ChatGPT / Prompt Wrappers)
* **The Problem:** Dumping raw logs into ChatGPT causes massive token exhaustion and dangerous **hallucinations** (inventing fake IP addresses or hallucinating attack stages).
* **The SENTINEL Advantage:** **Hybrid Deterministic-to-Probabilistic Guardrails.** High-severity artifacts are first grounded against hardened Sigma and YARA rules before reaching the LLMs. The multi-agent fan-out ensures domain models stay focused on their specific telemetry.

---

## 📊 Comprehensive Feature Comparison Matrix

| Dimension / Capability | Legacy SIEM / SOAR | Cloud AI (Security Copilot) | Raw DFIR Suites (FTK, Volatility) | **SENTINEL (Our Solution)** |
| :--- | :--- | :--- | :--- | :--- |
| **Data Privacy & Air-Gap** | ⚠️ Partial (On-prem DB) | ❌ Cloud Only (WAN Egress) | ✅ Local | **✅ 100% Local & Air-Gapped** |
| **Multi-Source Ingestion** | ⚠️ Log text only | ⚠️ Proprietary telemetry | ✅ Raw binaries/RAM/PCAP | **✅ Native EVTX, PCAP, RAM, EML** |
| **Cross-Domain Correlation** | ❌ Manual by Analyst | ⚠️ Cloud Copilot Prompting | ❌ None | **✅ Autonomous LangGraph DAG** |
| **Hallucination Prevention** | N/A (Static Rules) | ⚠️ Probabilistic only | N/A (Raw Data) | **✅ Hybrid Deterministic Guardrails** |
| **Automated Threat Hunting** | ❌ Requires manual query authoring | ⚠️ Natural Language to KQL | ❌ None | **✅ Multi-Dialect (SPL, KQL, EQL)** |
| **Automated SOAR Remediation** | ⚠️ Rigid predefined playbooks | ⚠️ Guided recommendations | ❌ None | **✅ Custom Netsh, Iptables, EDR API** |
| **Threat Intel Interoperability** | ⚠️ Add-on modules | ⚠️ Closed intelligence | ❌ None | **✅ Standard STIX 2.1 JSON Bundles** |
| **Cost & Accessibility** | 💸 \$50k–\$200k/year | 💸 High per-query token cost | 💸 Expensive licenses | **🆓 Open-Source & Self-Hosted** |

---

## 🗺️ Midterm-to-Endterm Execution (Sprints 1–5)

All five sprints planned after the October 14th midterm have been delivered and verified in **SENTINEL v3.0.0**:

```
OCT 14                OCT 28                NOV 11                NOV 26                DEC 04
MIDTERM               SPRINT 1-3            SPRINT 2-3            SPRINT 4              ENDTERM DEFENSE
   │                     │                     │                     │                     │
   ▼                     ▼                     ▼                     ▼                     ▼
[Baseline] ──────► [Streaming PCAP] ──► [Agent Tools &] ────► [Adversary] ────► [Docker, Paper &]
[Working]          [Linux & Cloud ]     [MCP + Eval   ]       [Emulation]        [Final v3.0.0   ]
[System ]          [Telemetry     ]     [Benchmarks   ]       [100% Pass]        [24/24 Tests    ]
```

---

### ✅ Sprint 1: Research Benchmarking & Quantitative Evaluation (`src/eval/`)
* **Implemented:** Reproducible multi-domain benchmark harness (`src/eval/benchmark.py` & `src/eval/metrics.py`) covering BOTS-style phishing + DNS tunneling + PowerShell, Linux SSH brute-force + sudo, AWS CloudTrail tampering, and DARPA-style WMI + VSS deletion.
* **Measured Results:** `1.00` IOC Precision/Recall/F1, `1.00` Hybrid TTP Recall (improving from `0.50` Sigma-only on Scenario 1), `1.00` Causality Fidelity, and `1.62s` average latency vs. the 45-minute human Tier-2 baseline.

---

### ✅ Sprint 2: Autonomous Agent Tool-Use & MCP Protocol (`src/agent/tools.py`, `src/mcp_server.py`)
* **Implemented:** Interactive forensic tools bound via `invoke_with_tools()` (recursive Base64/UTF-16LE/Gzip/Hex decoding, sliding-window Shannon entropy, local RFC1918/domain classification, regex IOC extraction, cached ChromaDB MITRE lookup) plus a JSON-RPC 2.0 stdio **Model Context Protocol (MCP)** server exposing 8 tools and 2 resource URIs.

---

### ✅ Sprint 3: Big-Data Ingestion & Linux / Cloud Telemetry (`src/parsers/`)
* **Implemented:**
  * Memory-bounded streaming `PcapReader` / `PcapNgReader` engine in `pcap_parser.py`.
  * Linux `auditd` and `syslog`/`auth.log` parser (`src/parsers/linux_parser.py`).
  * AWS CloudTrail & Azure Activity Log parser (`src/parsers/cloud_parser.py`) + upgraded Sigma engine and Linux/AWS Sigma rules.

---

### ✅ Sprint 4: Closed-Loop Adversary Emulation (`src/eval/adversary_emulation.py`)
* **Implemented:** Automated safe Atomic-style validation harness covering 5 ATT&CK techniques (`T1059.001`, `T1047`, `T1490`, `T1071.004`, `T1548.003`), synthesizing Sigma rules + IOC blocklists and re-running telemetry to verify **`5/5` (`100%`)** containment.

---

### ✅ Sprint 5: Production Packaging, Academic Paper & Final Defense
* **Implemented:** Hardened containerization (`Dockerfile`, `docker-compose.yml`, `.dockerignore`), **🧪 Benchmark & Emulation** dashboard view, `/api/v1/benchmark` and `/api/v1/emulation` endpoints, and the IEEE/ACM capstone paper ([`paper.md`](paper.md)).
