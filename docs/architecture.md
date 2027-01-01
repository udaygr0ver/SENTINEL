# System Architecture

SENTINEL is engineered as a modular **deterministic-to-agentic DFIR pipeline** powered by **LangGraph**. Rather than dumping raw log files into a single ungrounded LLM prompt, SENTINEL separates acquisition, parsing, signature detection, payload deobfuscation, local vector RAG retrieval, domain specialist reasoning, and response synthesis into discrete, schema-validated stages.

---

## Execution Pipeline (LangGraph DAG)

```mermaid
flowchart TD
    subgraph ACQUISITION["1. Acquisition, Normalization & Guardrails"]
        RAW["Uploads / Remote SSH / Multi-Cloud SSO / Live Collectors"] --> PARSER["Parser Node + Base64/UTF-16LE Pre-Decoder"]
        PARSER --> SIGMA["Sigma YAML Rule Engine (6 Rules)"]
        PARSER --> YARA["YARA Signature Engine (3 Rule Files)"]
        PARSER --> NORM["ForensicArtifact Normalization"]
    end

    subgraph RAG_KB["2. Local Threat Intel Vector Store"]
        CHROMA[("Cached ChromaDB HNSW Index\n(MITRE ATT&CK STIX 2.1)")]
        NORM -.-> |all-MiniLM-L6-v2 Similarity| CHROMA
    end

    subgraph DOMAIN_AGENTS["3. Domain Specialist Agents (Fan-Out)"]
        NORM --> EP["Endpoint & Cloud Analyst\n(EVTX, Linux, Multi-Cloud, SSH, Live Host)"]
        NORM --> NET["Network Analyst\n(Streaming PCAP, DNS Entropy, Sockets)"]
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
        TICKET --> UI["React SPA Proxy (:8501)"]
        TICKET --> API["FastAPI REST Backend (:8000)"]
        PARSER -.-> MCP["MCP JSON-RPC 2.0 Server (stdio)"]
        UI --> API
        API --> SQLITE[("SQLite Archive\n(data/sentinel.db)")]
    end
```

---

## Key Subsystems

### 1. Canonical Telemetry Schema (`src/schema.py`)
All heterogeneous evidence records—whether from uploaded binary logs, live OS scrapes, SSH hosts, or cloud audit APIs—normalize into `ForensicArtifact` Pydantic models with strict ISO-8601 UTC timestamps (`YYYY-MM-DDTHH:MM:SSZ` via `utc_now_iso()` and `unix_to_iso()`):

```python
class ForensicArtifact(BaseModel):
    timestamp: str
    source_type: str             # EVTX_4688, PCAP_DNS_TUNNEL, LINUX_AUDITD_EXECVE, CLOUD_GCP_AUDIT, HOST_PROCESS, ...
    host: Optional[str] = None
    user: Optional[str] = None
    details: str
    ioc_detected: Optional[str] = None
```

### 2. Acquisition Collectors (`src/collectors/`)
* **Remote Acquisition & Containment (`ssh_collector.py`, `winrm_collector.py`):** Single-host or parallel multi-host (`collect_remote_ssh_batch`) Paramiko SSH acquisition and verified HitL firewall containment execution (`run_ssh_containment_command`) with optional host-key fingerprint pinning/`RejectPolicy` and temporary `0600` key auto-purging, plus WinRM WS-Management SOAP collection for Windows targets reusing shared `parse_windows_*` extractors.
* **Enterprise & IDS/EDR Parsers (`enterprise_parser.py`):** Normalizes Kubernetes Audit (`K8S_AUDIT`), Zeek JSON (`ZEEK_CONN`, `ZEEK_DNS`, `ZEEK_HTTP`), Okta / Microsoft 365 / GitHub IdP audit logs (`IDP_OKTA`, `IDP_M365`, `IDP_GITHUB`), **Suricata EVE JSON** (`SURICATA_ALERT`, `SURICATA_DNS`, `SURICATA_HTTP`, `SURICATA_TLS`, `SURICATA_FLOW`), and **osquery** result logs (`OSQUERY_EVENT`).
* **Scheduler, Auth, Audit & Worker Queue (`scheduler.py`, `audit_auth.py`, `worker.py`, `soar_dispatcher.py`, `copilot.py`):** Recurring scheduled polls, optional RBAC token authentication, immutable SQLite `audit_logs`, SSRF-safe HitL SOAR dispatch supporting **Jira REST JSON, Slack Block Kit, MS Teams Card, TheHive Alert**, and allowlist-guarded `remote_ssh_contain`, per-case interactive RAG/artifact Copilot Q&A, and SQLite-backed distributed job queue (`--profile worker`).
* **Multi-Cloud Collector & SSO Engine (`cloud_collector.py`, `cloud_sso.py`):** Connects to AWS CloudTrail (`SigV4`), Azure Activity Logs (Entra OAuth2 / Bearer), GCP Cloud Logging v2 (`RS256` Service Account JWT or Bearer/ADC), and Oracle Cloud Audit (`OCI Signature v1` via API key or `ST$` session token), paired with OAuth2/OIDC Device-Code SSO flows and local CLI session auto-discovery.
* **Live Host Scraper (`host_scraper.py`), Forwarder (`scripts/sentinel_forwarder.py`), Watch-Folder Poller (`watch_folder.py`), & Live Ingest (`live_ingest.py`):** Captures local or endpoint-pushed host process/socket/auth state, SHA-256 deduplicates dropped artifacts in bind-mounted `watch_drop/`, and persists incoming SIEM webhooks plus `SyslogUDPReceiver` (`5140`) / `SyslogTCPReceiver` (`5141`) RFC 3164/5424/**CEF**/**LEEF** events in SQLite `live_events` with configurable **Burst Auto-Escalation** (`burst_config`).

### 3. Domain-Specific Parsers (`src/parsers/`)
* **Windows EVTX & Sysmon (`evtx_parser.py`):** Extracts Security/System/PowerShell events (`4624`, `4625`, `4648`, `4688`, `4698`, `4720`, `4732`, `7045`, `4104`, `1102`/`104`) and Sysmon telemetry (`1`, `3`, `11`, `22`).
* **Streaming Network PCAP (`pcap_parser.py`):** Constant-memory `PcapReader` / `PcapNgReader` disassembly, Shannon entropy DNS tunneling ($H > 4.5$ or length $> 60$), HTTP GET/POST payloads & PE/ELF/PowerShell dropper carving (`PCAP_PAYLOAD_DROP`), TLS **SNI/JA3/JA3S** fingerprints, SMB/RDP/WinRM lateral tags, and jitter-scored C2 beacons.
* **Linux Auditd & Syslog (`linux_parser.py`):** Decodes hex-encoded `PROCTITLE`/`EXECVE` records, tracks `sudo` escalations, and detects SSH brute-force bursts ($\ge 5$ failures).
* **Multi-Cloud Audit Logs (`cloud_parser.py`):** Normalizes AWS CloudTrail (`CLOUD_AWS_CLOUDTRAIL`), Azure Activity Logs (`CLOUD_AZURE_ACTIVITY`), GCP Cloud Audit Logs (`CLOUD_GCP_AUDIT`), and OCI Audit Events (`CLOUD_OCI_AUDIT`) across JSON arrays, wrapped envelopes (`Records`, `value`, `entries`, `data`), and JSONL.
* **Kubernetes, Zeek, Suricata, osquery, IdP, Binaries & Bundles (`enterprise_parser.py`, `binary_parser.py`, `archive_parser.py`):** Parses Kubernetes API Audit, Zeek JSON, Suricata EVE JSON, osquery logs, IdP logs, static **PE/ELF/Mach-O binaries** (section entropy, compile timestamps, Authenticode presence, suspicious APIs, embedded URLs/IPs), security CSVs (`CSV_LOG`), and zip-slip-safe `.zip` evidence bundles.
* **Email (`eml_parser.py`) & Memory (`mem_parser.py`):** RFC 5322 headers (`Authentication-Results`), `From`/`Reply-To` spoofing detection, deceptive `<a href>` checks, SHA-256 + MD5 attachment hashes, and Windows/Linux Volatility 3 plugins (`pslist`, `cmdline`, `netscan`, `malfind`, `linux.pslist`, `linux.bash`, `linux.sockstat`).

### 4. Deterministic Guardrails, Allowlists & Local RAG (`sigma_scanner.py`, `yara_scanner.py`, `allowlist.py`, `threat_intel.py`, `ingest_mitre.py`, `retriever.py`)
Pre-LLM deterministic command decoding (`-enc` Base64/UTF-16LE), built-in + writable custom Sigma YAML & YARA rules (executed on both uploaded files and decoded in-memory telemetry), SQLite organization allowlist suppression (`allowlist.py`), cached VirusTotal/AbuseIPDB + offline threat-feed lookups (`threat_intel.py`), optional 0-LLM Fast Triage (`fast_mode`), and map-reduce batching for large captures (`nodes.py`) back local ChromaDB HNSW search (`all-MiniLM-L6-v2`) across indexed MITRE ATT&CK STIX 2.1 **Techniques, APT Groups, Software/Tools, and Mitigations** (`category` filter + `uses`/`mitigates` context).

### 5. Ephemeral Credential Hygiene & Persistence (`case_manager.py`, `audit_auth.py`, `custody_exporter.py`)
Uploaded forensic captures (`temp_uploads/`, `temp_api_uploads/`) and uploaded SSH keys (`temp_ssh_keys/`) are purged immediately after ingestion. Cloud SSO sessions remain strictly in server RAM with 30-minute TTL eviction. SQLite (`data/sentinel.db`, WAL mode) persists cases (with computed severity, snapshot diffing, analyst notes, and IOC verdicts), artifacts, recurring schedules (`schedules`), worker queue jobs (`jobs`), persistent live telemetry (`live_events`, `burst_config`), organization allowlists (`allowlist_entries`), offline/cached intel (`offline_iocs`, `ioc_intel_cache`), and immutable SOAR/RBAC audit logs (`audit_logs`).
