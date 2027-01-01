# SENTINEL

**Self-Hosted, Air-Gapped Autonomous DFIR & Threat Hunting Platform**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](https://www.python.org/)
[![Docker Ready](https://img.shields.io/badge/Docker-Compose_Ready-2496ED.svg)](#-quick-start-with-docker-recommended)
[![React UI](https://img.shields.io/badge/Frontend-React_%2B_Vite-61DAFB.svg)](#-access-the-platform)
[![LangGraph](https://img.shields.io/badge/Orchestration-LangGraph-6B4FBB.svg)](https://langchain-ai.github.io/langgraph/)
[![Ollama](https://img.shields.io/badge/Inference-Ollama_Local_LLM-FF6F00.svg)](https://ollama.com/)
[![Air-Gapped](https://img.shields.io/badge/Privacy-100%25_Air--Gapped-10B981.svg)](#-security--air-gapped-design)
[![MCP](https://img.shields.io/badge/MCP-JSON--RPC_2.0-0EA5E9.svg)](#-model-context-protocol-mcp-server)

**SENTINEL** is a privacy-first Digital Forensics and Incident Response (DFIR) platform that automates multi-source evidence acquisition, cross-domain attack correlation, and defensive response generation—entirely on your own infrastructure with zero external AI telemetry egress.

Instead of uploading sensitive packet captures, memory dumps, or authentication logs to commercial cloud AI APIs, SENTINEL pairs **deterministic detection engines (Sigma & YARA)** with **local vector retrieval (ChromaDB + MITRE ATT&CK)** and **local LLM reasoning (Ollama)** orchestrated via a **10-node LangGraph DAG**.

---

## ⚡ Core Capabilities

| Domain / Layer | Capabilities |
| :--- | :--- |
| **Investigation Desk Acquisition** | Drag-and-drop capture uploads (with **ingest-time SHA-256** custody hashing), **Remote Device SSH & WinRM Collector** (single-host or parallel **Multi-Host SSH Batch Sweep** via ephemeral `0600` uploaded keys, SHA-256 host-key pinning & `RejectPolicy`, plus agentless Windows WS-Management SOAP `WinRM` and **persistence sweeps**), and **Multi-Cloud SSO Audit Connector** (AWS CloudTrail, Azure Activity Logs, GCP Cloud Audit Logs, and Oracle Cloud Audit Events via browser Device-Code SSO or local CLI sessions). |
| **Live Automated Collection** | Cross-platform **Live Host Scraper** (`ps`/PowerShell, `lsof`/`ss`/`netstat`, OS auth logs, **LaunchAgents/cron/systemd/Registry persistence**), standalone **`scripts/sentinel_forwarder.py`** endpoint agent (with optional HMAC `--webhook-secret`), bind-mounted SHA-256 **Watch-Folder Poller** (`./watch_drop:/app/watch_drop`), HMAC-validated **SIEM Webhook**, auto-started **Syslog UDP (`:5140`) & TCP (`:5141`) Receivers** with **CEF / LEEF** parsing, persistent SQLite `live_events` buffer with **Burst Auto-Escalation**, and **Scheduled Polls** (`ScheduleMonitor`). |
| **Multi-Source & Enterprise Ingestion** | Windows Security & Sysmon EVTX (`.evtx`), streaming PCAP/PCAPNG (TLS SNI/JA3/**JA3S**, DNS tunneling, HTTP payloads & PE/ELF/script droppers, SMB/RDP/WinRM, C2 jitter), Linux `auditd` & `syslog`/`auth.log`, Multi-Cloud Audit (AWS/Azure/GCP/OCI), Kubernetes API Audit, Zeek JSON (`dns`/`http`/`conn`), **Suricata EVE JSON**, **osquery**, IdP logs (Okta, M365, GitHub), Windows & Linux RAM images (`.raw`, `.mem`, `.vmem` with **Volatility 3 + YARA scanning**), **PE / ELF / Mach-O binary static triage** (`.exe`, `.dll`, `.sys`, `.elf`, `.so`, `.bin`, `.dylib`), **zsh/bash Shell History** & **Chrome/Edge/Firefox SQLite Browser History**, Phishing EML (SHA-256, SPF/DKIM, header & HTML link spoofing), CSV logs, and safe ZIP evidence bundles. |
| **Deterministic Guardrails & Intel** | File & in-memory **YARA** scanning (`rules/yara/`), 9 multi-domain **Sigma** YAML rules (`rules/sigma/`) + writable **Custom Rule Studio, Dry-Run Tester & One-Click Sigma Synthesis**, base64/UTF-16LE/Gzip decoding, **Post-LLM Narrative Grounding Verifier** (flagging ungrounded IPs/hashes), **Organization Allowlist**, **Portable Governance Bundle (`.json`)**, **MITRE ATT&CK STIX KB Search & Uploader**, and on-demand/cached VT/AbuseIPDB + **Air-Gapped Offline Threat Feeds**. |
| **Network Anomaly Detection** | $O(1)$-memory streaming packet parsing via `PcapReader`/`PcapNgReader`, Shannon entropy DNS tunneling detection ($H > 4.5$), HTTP payload & PE/ELF/script dropper carving (`PCAP_PAYLOAD_DROP`), **TLS SNI/JA3/JA3S**, and C2 beacon flow clustering. |
| **Multi-Agent Correlation & Copilot** | 0-LLM **Fast Deterministic Triage** mode OR **Checkpointed LangGraph Pipeline** (`checkpoint_json` + **Resume Checkpoint** on failure/interrupt), parallel map-reduce sub-agents, Lead Correlation Analyst, **Multi-Hop Attack Graph & Centrality Pivot Ranking**, **Process Execution Lineage**, ATT&CK Matrix with sub-technique roll-up, KB mitigation/group drilldown & **Navigator v4.5 Layer export**, **Cross-Case SOC Posture Analytics**, case severity/diffing & **`SENTINEL_RETENTION_DAYS` Compliance Retention**, **Cross-Case IOC & TTP Pivot Search**, IOC verdicts & notes, and **SQLite-persisted Ask SENTINEL Copilot**. |
| **Automated Response (SOAR & TAXII)** | Firewall containment (`netsh`, `iptables`), EDR isolation payloads, custom Sigma/YARA rules, SPL/KQL/EQL hunts, **Jira JSON / Slack Block Kit / MS Teams Card / TheHive Alert** payloads, **Scheduled Poll Webhook Alerting & Pause/Resume**, CSV/JSONL/Printable HTML/**STIX 2.1 (`attack-pattern` + `indicates` links)**/**SARIF 2.1.0** exports, **Chain-of-Custody ZIP (`MANIFEST.sha256` + optional HMAC `MANIFEST.sig` + `?redacted=true` sanitized PII/secret export)**, **TAXII 2.1 feed (`/taxii2/`)**, and **Human-in-the-Loop SOAR Webhook & Verified Remote SSH Containment Dispatch**. |
| **Interfaces, RBAC & Scaling** | Hardened (`read_only` + `cap_drop: [ALL]` + `no-new-privileges`) React SOC console (`:8501`) with `Cmd/Ctrl+K` **Quick Command Palette** and live SSE progress streaming, FastAPI REST backend (`:8000/docs`), Prometheus `/metrics` & `--profile monitoring` (**Prometheus `:9090` + Grafana `:3000`**), configurable CORS/upload/rate-limit & HMAC webhook guards, optional Token RBAC & immutable `audit_logs`, worker profile (`--profile worker`), optional Caddy HTTPS proxy (`--profile tls`), `gitleaks`/`ruff`/`pip-audit` CI security checks, and stdio + HTTP (`POST /api/v1/mcp`) MCP server. |

---

## 🐳 Quick Start with Docker (Recommended)

Docker Compose packages the **FastAPI backend (`:8000`)** and **React UI reverse-proxy server (`:8501`)** using a shared multi-stage `sentinel:latest` image (Node 20 Vite build + Python 3.11 runtime with `libpcap`, `tshark`, `procps`, `lsof`, `iproute2`, `yara-python`, `paramiko`, and CPU-only PyTorch).

### 1. Prerequisites
* **Docker Engine / Docker Desktop** with Compose v2 installed and running.
* **Ollama** running on the host machine (or reachable GPU node) with `qwen3.5:9b` (default) or any compatible tool/chat model suited to your hardware (e.g., `llama3.1`, `mistral`, `qwen3.5:4b` on 8–16 GB hosts, or larger models on 32 GB+ GPUs):
  ```bash
  ollama pull qwen3.5:9b          # Default (~7.6 GB; recommended for 16 GB+ hosts)
  # Compatible alternatives (pick one suited to your RAM/disk):
  # ollama pull llama3.1          # Legacy 8B default (~4.9 GB)
  # ollama pull mistral           # Lightweight 7B model
  # ollama pull qwen3.5:4b        # Compact 4B model for 8-12 GB hosts
  ```
  Any model pulled into Ollama can be selected from the UI sidebar or configured globally with `SENTINEL_DEFAULT_MODEL=<model>` (for example, `SENTINEL_DEFAULT_MODEL=llama3.1 docker compose up -d`). If an archived case references a removed model, SENTINEL automatically falls back to your installed Ollama model.
  > **Linux host networking note:** If running Ollama natively on Linux, ensure Ollama listens for bridge traffic (`OLLAMA_HOST=0.0.0.0:11434 ollama serve`) or set `OLLAMA_BASE_URL` to your inference server address.

### 2. Clone & Launch the Stack

**One-command install on a new device** (automatically registers the `sentinel` hostname in the host OS, starts Docker Desktop if on macOS, and launches Docker Compose):

```bash
git clone https://github.com/udaygr0ver/SENTINEL.git
cd SENTINEL
./scripts/install.sh        # Windows (Admin PowerShell): .\scripts\install.ps1
```

Or launch directly with Docker Compose (using zero-config RFC 6761 `http://sentinel.localhost:8501`):

```bash
docker compose up -d --build
```

Verify containers and API health:
```bash
docker compose ps
curl http://sentinel.localhost:8000/health
```

### 3. Access the Platform
* **SOC Web Console (Zero-Config):** [`http://sentinel.localhost:8501`](http://sentinel.localhost:8501) *(or [`http://sentinel:8501`](http://sentinel:8501) when registered via installer)*
* **REST API & Swagger Docs:** [`http://sentinel.localhost:8000/docs`](http://sentinel.localhost:8000/docs)

### 4. Persistent Volumes & Custom Rules
[`docker-compose.yml`](docker-compose.yml) mounts two local directories into both containers:
* `./data:/app/data` — Persists the SQLite case archive (`sentinel.db`) and ChromaDB MITRE ATT&CK vector store (`chroma_db/`).
* `./rules:/app/rules:ro` — Mounts custom `.yar` and `.yml` rules read-only. Restart containers (`docker compose restart`) after adding rules.

### 5. Remote Ollama or Active DNS Enrichment
Override defaults via shell environment variables before starting Compose:
```bash
OLLAMA_BASE_URL=http://10.0.5.20:11434 SENTINEL_AIRGAPPED=0 docker compose up -d
```

To stop the stack cleanly:
```bash
docker compose down
```

---

## 💻 Local Bare-Metal Installation (Optional Development Mode)

For native Apple Silicon Metal execution or frontend/backend development without containers:

### Prerequisites
* **Python 3.11+** and **Node.js 20+**
* **Ollama** running on the host machine (or reachable GPU node) with `qwen3.5:9b` (default) or any compatible model (`llama3.1`, `mistral`, `qwen3.5:4b`, etc.):
  ```bash
  ollama pull qwen3.5:9b          # Or pull llama3.1 / mistral and set SENTINEL_DEFAULT_MODEL
  ```
* Optional: `wireshark`/`tshark` (`brew install wireshark` or `apt install tshark`)

### Setup & Launch
```bash
git clone https://github.com/udaygr0ver/SENTINEL.git
cd SENTINEL

python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install --upgrade pip
pip install -r requirements.txt

# Build React UI bundle
cd frontend && npm ci && npm run build && cd ..

# Start FastAPI backend (:8000) & React SPA UI server (:8501)
uvicorn src.api:app --host 0.0.0.0 --port 8000
uvicorn src.ui_server:ui_app --host 0.0.0.0 --port 8501
```

*Legacy fallback UI (optional): `streamlit run src/app.py`*

To refresh the pre-built MITRE ATT&CK vector index in `data/chroma_db/` from MITRE's STIX 2.1 feed (requires one-time internet access):
```bash
python -m src.kb.ingest_mitre
```

---

## ⚙️ Configuration Reference

| Variable | Default | Description |
| :--- | :--- | :--- |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama inference endpoint URL. Compose sets this to `http://host.docker.internal:11434`. |
| `API_URL` | `http://localhost:8000` | Upstream FastAPI target for `sentinel-ui` (`http://sentinel-api:8000` in Compose). |
| `SENTINEL_AIRGAPPED` | `1` | When `1`, blocks external reverse/forward DNS resolution in agent tools for strict air-gapped operation. |
| `SENTINEL_CHROMA_DIR` | `./data/chroma_db` | Path to the persistent ChromaDB directory storing MITRE ATT&CK embeddings. |
| `SENTINEL_GCP_OAUTH_CLIENT_ID` | unset | Optional Google OAuth Desktop Client ID for browser Device-Code SSO in GCP. |
| `SENTINEL_API_KEY` | unset | Optional single admin API key enforcing `X-API-Key` / Bearer RBAC across protected endpoints. |
| `SENTINEL_WEBHOOK_SECRET` | unset | Optional shared secret enforcing HMAC-SHA256 `X-Sentinel-Signature` on `POST /api/v1/ingest/webhook`. |
| `SENTINEL_AUTH_TOKENS` | unset | Optional JSON map `{token: {"user": ..., "role": "admin"|"analyst"|"viewer"}}` for multi-user RBAC. |
| `SENTINEL_WORKER_MODE` | `embedded` | `embedded` (in-API threads) or `external` (consumed by the optional `sentinel-worker` Docker profile). |
| `SENTINEL_SYSLOG_PORT` / `SENTINEL_SYSLOG_TCP_PORT` | `5140` / `5141` | Auto-started Syslog UDP and TCP CEF/LEEF listener ports. |
| `SENTINEL_CORS_ORIGINS` | local sentinel origins | Comma-separated CORS origin allowlist (`*` disables credentials). |
| `SENTINEL_MAX_UPLOAD_MB` | `100` | Maximum individual forensic capture upload size in MiB. |
| `SENTINEL_RATE_LIMIT_PER_MIN` | `120` | Sliding-window POST rate limit per client IP on compute/inference routes (`0` disables). |
| `SENTINEL_INTEL_CACHE_TTL` | `86400` | SQLite TTL cache duration (seconds) for VirusTotal / AbuseIPDB lookups. |
| `SENTINEL_CUSTOM_RULES_DIR` | `./data/custom_rules` | Writable directory for analyst-authored Sigma YAML & YARA rules. |
| `SENTINEL_DEFAULT_MODEL` | `qwen3.5:9b` | Default Ollama model across API, UI, scheduler, and copilot (legacy case models auto-fallback to installed tags). |
| `SENTINEL_OLLAMA_KEEP_ALIVE` | `2m` | Ollama weight idle retention window before unloading from unified/GPU RAM (`0` unloads immediately). |
| `SENTINEL_OLLAMA_NUM_CTX` | `8192` | Ollama context window token cap per node call to bound KV-cache memory on 16 GB hosts. |
| `SENTINEL_OLLAMA_REASONING` | `0` | Thinking-trace toggle for `qwen3*` models (`0` disables multi-paragraph think traces across DAG nodes; `1` enables). |
| `SENTINEL_CUSTODY_SIGNING_KEY` | unset | Optional HMAC-SHA256 signing key writing verifiable `MANIFEST.sig` into exported Chain-of-Custody ZIP bundles. |
| `SENTINEL_RETENTION_DAYS` | `0` | Automated aged-case pruning window in days at API startup (`0` disables; also exposed via `POST /api/v1/cases/retention`). |

---

## 🔌 REST API & MCP Integrations

### REST API Examples
```bash
# Submit multi-domain forensic evidence asynchronously
curl -X POST "http://sentinel.localhost:8000/api/v1/analyze" \
  -F "files=@demo_data/phishing_attack.eml" \
  -F "files=@demo_data/lateral_movement.pcap" \
  -F "files=@demo_data/security_log.evtx" \
  -F "llm_model=qwen3.5:9b"

# Collect live telemetry from another host over SSH (temporary 0600 uploaded key, auto-purged)
curl -X POST "http://sentinel.localhost:8000/api/v1/collect/ssh/upload" \
  -F "key_file=@~/.ssh/id_ed25519" \
  -F "host=10.0.1.25" -F "username=ubuntu" -F "auto_investigate=true"

# Check detected Cloud SSO sessions and pull AWS/Azure/GCP/OCI logs
curl http://sentinel.localhost:8000/api/v1/collect/cloud/sso/status
curl -X POST "http://sentinel.localhost:8000/api/v1/collect/cloud" \
  -H "Content-Type: application/json" \
  -d '{"provider":"azure","use_sso":true,"auto_investigate":true}'

# Query archived cases, live collector, benchmarks, and health
curl http://sentinel.localhost:8000/api/v1/cases
curl -X POST "http://sentinel.localhost:8000/api/v1/live/scrape?include_logs=false"
curl http://sentinel.localhost:8000/api/v1/benchmark
curl http://sentinel.localhost:8000/api/v1/emulation
```

### Model Context Protocol (MCP) Server
SENTINEL exposes 12 forensic tools (`parse_forensic_file`, `scrape_live_host`, `lookup_mitre_attack`, `decode_obfuscated_payload`, `calculate_shannon_entropy`, `classify_network_indicator`, `extract_iocs_from_text`, `list_forensic_cases`, `get_forensic_case`, `search_iocs_across_cases`, `compare_forensic_cases`, `get_live_telemetry`) and 3 resource URIs (`sentinel://cases`, `sentinel://rules/sigma`, `sentinel://kb/status`) over both stdio JSON-RPC 2.0 and `POST /api/v1/mcp`:

```json
{
  "mcpServers": {
    "sentinel-dfir": {
      "command": "docker",
      "args": ["exec", "-i", "sentinel_api", "python3", "-m", "src.mcp_server"],
      "env": {
        "SENTINEL_AIRGAPPED": "1"
      }
    }
  }
}
```

---

## 🧪 CLI Utilities & Automated Tests

```bash
# Run headless end-to-end demo across bundled fixtures -> demo_output.md
docker exec sentinel_api python3 run_demo.py

# Run multi-domain detection benchmark & closed-loop adversary emulation
docker exec sentinel_api python3 -m src.eval.benchmark
docker exec sentinel_api python3 -m src.eval.adversary_emulation

# Execute full automated test suite (60 backend tests) + frontend tests
docker exec sentinel_api pytest -v
cd frontend && npm ci && npm test && cd ..

# Create safe WAL SQLite + ChromaDB + custom rules backup and verify checksums
python3 scripts/sentinel_backup.py backup --out sentinel_backup.zip
python3 scripts/sentinel_backup.py restore --in sentinel_backup.zip --verify-only
```

---

## 🔒 Security & Air-Gapped Design

Incident response evidence routinely contains **cleartext credentials, customer PII, session tokens, and proprietary source code**. Sending raw logs to external SaaS AI endpoints introduces compliance exposure (GDPR, HIPAA, SOC 2) and risks waiving legal privilege.

SENTINEL enforces local-first boundaries:
* LLM inference runs strictly against `OLLAMA_BASE_URL` on local or private-VPC hardware.
* MITRE ATT&CK embeddings and similarity search execute inside embedded ChromaDB (`all-MiniLM-L6-v2`).
* External Threat Intel API enrichment (VirusTotal / AbuseIPDB) and Cloud API / SSO connections are strictly **opt-in** and never initiated passively.
* Uploaded forensic files are purged from `temp_uploads/` and `temp_api_uploads/` after parsing; uploaded SSH keys are written with `0600` permissions inside `temp_ssh_keys/` and overwritten with zero bytes + deleted immediately in a `finally` block after SSH disconnect; cloud SSO tokens exist only in bounded ephemeral server memory and are never written to SQLite.

---

## 📚 Documentation & Repository Structure

Technical manual sources reside in `docs/` (`mkdocs.yml`) with pre-built static HTML in `site/`.

```
SENTINEL/
├── Dockerfile                    # Multi-stage React UI + Python 3.11 DFIR image (CPU PyTorch + libpcap + procps)
├── docker-compose.yml            # Shared image stack (:8000, :5140/udp, :5141/tcp, :8501), worker & tls profiles
├── docker-compose.cloud-sso.yml  # Optional Compose override mounting host AWS/Azure/GCP/OCI SSO sessions read-only
├── Caddyfile                     # Optional HTTPS internal TLS reverse proxy (`--profile tls` on :8443)
├── requirements.txt              # Slim production Python dependencies (optional legacy Streamlit in requirements-legacy.txt)
├── requirements-legacy.txt       # Optional legacy Streamlit / Plotly / agraph fallback dependencies
├── scripts/
│   ├── install.sh                # Cross-device macOS/Linux installer (`sentinel` host setup + Compose)
│   ├── install.ps1               # Windows PowerShell installer (`sentinel` host setup + Compose)
│   ├── sentinel_backup.py        # Safe WAL SQLite (`Connection.backup()`) + ChromaDB + custom rules backup/restore CLI
│   └── sentinel_forwarder.py     # Zero-dependency stdlib endpoint telemetry forwarder agent
├── frontend/                     # Air-gapped React + Vite + TypeScript SOC Command Center SPA (Cmd/Ctrl+K Palette, ATT&CK Matrix, Rule Studio, Case Diff & Copilot)
├── rules/
│   ├── sigma/                    # 9 built-in Sigma YAML rules (+ writable data/custom_rules/sigma/)
│   └── yara/                     # 3 built-in YARA rule files (+ writable data/custom_rules/yara/)
├── src/
│   ├── agent/                    # 10-node LangGraph DAG, map-reduce specialists & multi-turn Case Copilot
│   ├── collectors/               # Live host scraper, Remote SSH & WinRM, Cloud/SSO, Scheduler, watch folder, SQLite live_events + burst escalation, CEF/LEEF UDP/TCP Syslog
│   ├── db/                       # SQLite case manager (severity/diff/IOC pivot), allowlist manager & immutable RBAC audit trail
│   ├── enrichment/               # Cached VirusTotal/AbuseIPDB clients & air-gapped SQLite offline threat feeds
│   ├── eval/                     # 6-scenario benchmark suite and closed-loop emulation harness
│   ├── kb/                       # MITRE ATT&CK STIX 2.1 multi-entity ingestion (Techniques, Groups, Software, Mitigations) and ChromaDB retriever
│   ├── parsers/                  # EVTX/Sysmon, streaming PCAP (SNI/JA3), Linux, Multi-Cloud, K8s/Zeek/Suricata/osquery/IdP, PE/ELF/Mach-O, EML, RAM, ZIP/CSV, Sigma, YARA
│   ├── reporting/                # Timeline, Canvas graph helpers, STIX/TAXII 2.1, SARIF 2.1.0, Chain-of-Custody ZIP & HitL SOAR (Jira/Slack/Teams/TheHive/SSH) dispatcher
│   ├── api.py                    # FastAPI REST, TAXII 2.1, Prometheus /metrics & HTTP MCP backend (SSE streaming, fast triage, RBAC, rate/size guards, rule studio)
│   ├── ui_server.py              # Production SPA static server + SSE/TAXII/Metrics/API proxy (:8501)
│   ├── worker.py                 # Persistent SQLite job queue consumer (`--profile worker`)
│   ├── app.py                    # Legacy Streamlit fallback UI
│   ├── mcp_server.py             # JSON-RPC 2.0 MCP stdio & HTTP handler (12 tools, 3 resources)
│   └── schema.py                 # Normalized ForensicArtifact model, shared extensions, UTC helpers & custom rule dirs
├── watch_drop/                   # Bind-mounted automated forensic capture drop folder (`./watch_drop:/app/watch_drop`)
└── tests/                        # Automated unit and FastAPI/LangGraph integration test suite (60 backend tests + Node TS tests)
```
