# System Architecture

SENTINEL is engineered as a modular, hybrid **deterministic-to-agentic DFIR pipeline** powered by **LangGraph**. Instead of sending unparsed log dumps to a single monolithic LLM prompt, SENTINEL isolates telemetry parsing, signature detection, payload deobfuscation, vector knowledge retrieval, domain reasoning, and automated response into discrete, schema-validated stages.

---

## Execution Pipeline (LangGraph DAG)

```mermaid
flowchart TD
    subgraph INGESTION["1. Ingestion, Normalization & Guardrails"]
        RAW["Evidence Files (.evtx, .pcap/.pcapng, .log/.audit, .json, .mem, .eml)"] --> PARSER["Parser Node + Base64 Pre-Decoder"]
        PARSER --> SIGMA["Sigma YAML Rule Engine"]
        PARSER --> YARA["YARA Signature Engine"]
        PARSER --> NORM["ForensicArtifact Normalization"]
    end

    subgraph RAG_KB["2. Local Threat Intel Vector Store"]
        CHROMA[("Cached ChromaDB HNSW Index\n(MITRE ATT&CK STIX 2.1)")]
        NORM -.-> |all-MiniLM-L6-v2 Similarity| CHROMA
    end

    subgraph DOMAIN_AGENTS["3. Domain Specialist Agents (Fan-Out)"]
        NORM --> EP["Endpoint & Cloud Analyst\n(EVTX, Linux, Cloud + Tools)"]
        NORM --> NET["Network Analyst\n(Streaming PCAP, Entropy + Tools)"]
        NORM --> MEM["Memory Analyst\n(Volatility 3 & YARA Hits)"]
        NORM --> EML["Email / Phishing Analyst\n(SPF/DKIM & Lure URLs)"]
    end

    subgraph CORRELATION["4. Correlation & Closed-Loop Response (Fan-In)"]
        EP --> LEAD["Lead SOC Correlation Agent\n(Chronological Causality Fusion)"]
        NET --> LEAD
        MEM --> LEAD
        EML --> LEAD
        LEAD --> REP["Reporter Node\n(Markdown + STIX 2.1)"]
        REP --> SOAR["SOAR Remediation Agent\n(Netsh, Iptables, EDR APIs, Sigma/YARA)"]
        SOAR --> HUNT["SIEM Threat Hunter\n(Splunk SPL, KQL, EQL)"]
        HUNT --> TICKET["Ticketing Engine\n(Schema-Validated Jira JSON)"]
    end

    subgraph STORAGE_UI["5. Persistence & Access Plane"]
        TICKET --> UI["Streamlit SOC Console (:8501)"]
        TICKET --> API["FastAPI REST Backend (:8000)"]
        PARSER -.-> MCP["MCP JSON-RPC 2.0 Server (stdio)"]
        UI --> SQLITE[("SQLite Archive\n(data/sentinel.db)")]
        API --> SQLITE
    end
```

---

## Key Subsystems

### 1. Canonical Telemetry Schema (`src/schema.py`)
All heterogeneous telemetry sources normalize into `ForensicArtifact` Pydantic models with strict ISO-8601 UTC timestamps (`YYYY-MM-DDTHH:MM:SSZ` via `utc_now_iso()` and `unix_to_iso()`):

```python
class ForensicArtifact(BaseModel):
    timestamp: str
    source_type: str             # e.g., EVTX_4688, PCAP_DNS_TUNNEL, LINUX_AUDITD_EXECVE, CLOUD_AWS_CLOUDTRAIL
    host: Optional[str] = None
    user: Optional[str] = None
    details: str
    ioc_detected: Optional[str] = None
```

### 2. Streaming & Domain-Specific Parsers (`src/parsers/`)
* **Windows EVTX (`evtx_parser.py`):** Extracts high-value Security and PowerShell telemetry (`4624`, `4625`, `4688`, `4104`, `7045`).
* **Streaming Network PCAP (`pcap_parser.py`):** Uses Scapy `PcapReader` / `PcapNgReader` for constant-memory streaming over large packet captures, computes Shannon entropy over DNS queries ($H > 4.5$ or length $> 60$) to surface DNS tunneling, extracts HTTP traffic, and flags C2 beacons based on repetitive destination flows.
* **Linux Auditd & Syslog (`linux_parser.py`):** Decodes hex-encoded `PROCTITLE`/`EXECVE` records, tracks `sudo` privilege escalation, and aggregates SSH authentication failures ($\ge 5$) into brute-force alerts.
* **Cloud Audit Logs (`cloud_parser.py`):** Normalizes AWS CloudTrail (`CreateAccessKey`, `StopLogging`, `AssumeRole`, `AuthorizeSecurityGroupIngress`) and Azure Activity Logs (`roleAssignments/write`, `storageAccounts/listKeys`) across JSON and JSONL inputs.
* **Email (`eml_parser.py`) & Memory (`mem_parser.py`):** Parses RFC 5322 headers (`Authentication-Results`), URLs, and attachment MD5 hashes, and wraps Volatility 3 (`windows.pslist`, `windows.netscan`, `windows.malfind`) with `python -m volatility3` fallback.

### 3. Deterministic Guardrails & Payload Deobfuscation
Before invoking LLMs:
* **Automatic Command Decoding:** `parser_node()` detects `-enc` / `-EncodedCommand` PowerShell arguments and decodes UTF-16LE/Base64/Gzip/Hex payloads deterministically via `decode_base64_payload` so analysts see cleartext commands alongside raw artifacts.
* **Sigma & YARA Scanners (`sigma_scanner.py`, `yara_scanner.py`):** Rules in `rules/sigma/` (with support for list matching, `|contains`, `|startswith`, `|endswith`, `|re`, and `1 of` / `all of` conditions) and compiled `.yar` rules in `rules/yara/` evaluate deterministically against parsed artifacts.
* **Severity Prioritization (`_prioritize_artifacts`):** When sub-agents inspect large logs, Sigma/YARA hits, DNS tunnels, C2 beacons, SSH brute-force alerts, and IOC-bearing records are prioritized ahead of benign events to preserve high-signal context within local model token limits.

### 4. Local MITRE ATT&CK RAG (`src/kb/retriever.py`)
`all-MiniLM-L6-v2` sentence embeddings paired with persistent **ChromaDB** (`data/chroma_db`) index Enterprise MITRE ATT&CK STIX 2.1 attack patterns. Both the Chroma client and SentenceTransformer embedder are cached in memory via `@lru_cache` for millisecond follow-up lookups.

### 5. Interactive Agent Tooling & Structured Outputs (`src/agent/tools.py`, `nodes.py`)
* **Tool Binding (`invoke_with_tools`):** Endpoint/Cloud and Network specialists bind `lookup_mitre`, `decode_base64_payload`, `calculate_entropy`, and `whois_dns_lookup` with automatic tool-call execution loops and graceful fallback for local models without native function-calling schemas.
* **Jira JSON Repair (`_normalize_jira_json`):** Validates and repairs LLM-generated ticket payloads so downstream REST/webhook consumers always receive valid JSON.
* **STIX 2.1 Exporter (`src/reporting/stix_exporter.py`):** Maps deduplicated indicators cleanly to STIX `ipv4-addr`, `ipv6-addr`, `url`, `file:hashes` (MD5/SHA-1/SHA-256), and `domain-name` SCO patterns.

### 6. Storage Lifecycle & Zero Raw-Artifact Bloat (`src/db/case_manager.py`)
Uploaded evidence is written to temporary staging (`temp_uploads/` or `temp_api_uploads/`), parsed into lightweight normalized `ForensicArtifact` JSON arrays, and deleted upon completion. SQLite (`data/sentinel.db`) stores the compact artifacts, summaries, timelines, queries, and STIX inputs with automatic column migration (`PRAGMA table_info` + `ALTER TABLE`) across upgrades.
