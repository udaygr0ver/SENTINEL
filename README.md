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
| **Investigation Desk Acquisition** | Drag-and-drop capture uploads, **Remote Device SSH & WinRM Collector** (read-only Linux/macOS SSH via ephemeral `0600` uploaded keys, SHA-256 host-key pinning & `RejectPolicy`, plus agentless Windows WS-Management SOAP `WinRM`), and **Multi-Cloud SSO Audit Connector** (AWS CloudTrail, Azure Activity Logs, GCP Cloud Audit Logs, and Oracle Cloud Audit Events via browser Device-Code SSO or local CLI sessions). |
| **Live Automated Collection** | Cross-platform **Live Host Scraper** (processes via `ps`/PowerShell, network sockets via `lsof`/`ss`/`netstat`, macOS Unified Log / Linux auth & `journald` / Windows Security logs), SHA-256 deduplicated **Watch-Folder Poller** (`watch_drop/`), real-time **SIEM/EDR Webhook (`POST /api/v1/ingest/webhook`)**, auto-started **Syslog UDP Receiver (`:5140`)**, and persistent **Scheduled Polls** (`ScheduleMonitor`). |
| **Multi-Source & Enterprise Ingestion** | Windows Event Logs (`.evtx`), streaming Network Captures (`.pcap`, `.pcapng`, `.cap`), Linux `auditd` & `syslog`/`auth.log`, Multi-Cloud Audit (AWS/Azure/GCP/OCI), Kubernetes API Audit, Zeek JSON (`dns`/`http`/`conn`), Identity Provider logs (Okta, Microsoft 365, GitHub), Volatility 3 RAM images (`.raw`, `.mem`, `.vmem`), and Phishing Emails (`.eml`). |
| **Deterministic Guardrails** | Pre-inference YARA scanning (`rules/yara/`), 8 multi-domain Sigma YAML rules (`rules/sigma/`) across Windows, Linux, Multi-Cloud, Kubernetes, and IdP events, plus automatic multi-layer Base64 / UTF-16LE / Gzip / Hex command deobfuscation. |
| **Network Anomaly Detection** | $O(1)$-memory streaming packet parsing via `PcapReader`/`PcapNgReader`, Shannon entropy DNS tunneling detection ($H > 4.5$), HTTP payload extraction, and C2 beacon flow clustering. |
| **Multi-Agent Correlation & Copilot** | Parallel LangGraph sub-agents for Endpoint/Cloud, Network, Memory, and Email triage with tool binding, Lead SOC Correlation Analyst, Interactive **ATT&CK Matrix**, and grounded per-case **Ask SENTINEL** Copilot. |
| **Automated Response (SOAR)** | Generates host containment commands (`netsh`, `iptables`), EDR isolation payloads, custom Sigma/YARA rules, Splunk SPL / Sentinel KQL / Elastic EQL hunts, Jira JSON tickets, OASIS STIX 2.1 bundles, Printable HTML reports, and **Human-in-the-Loop SOAR Action Dispatch** with SSRF validation and immutable audit logging. |
| **Interfaces, RBAC & Scaling** | Air-gapped React + TypeScript SOC console (`:8501`), FastAPI REST backend (`:8000/docs`), optional Token RBAC (`SENTINEL_API_KEY` / `SENTINEL_AUTH_TOKENS`) & immutable `audit_logs`, SQLite job queue with optional external Docker worker (`--profile worker`), and stdio MCP server (`src/mcp_server.py`). |

---

## 🐳 Quick Start with Docker (Recommended)

Docker Compose packages the **FastAPI backend (`:8000`)** and **React UI reverse-proxy server (`:8501`)** using a shared multi-stage `sentinel:latest` image (Node 20 Vite build + Python 3.11 runtime with `libpcap`, `tshark`, `procps`, `lsof`, `iproute2`, `yara-python`, `paramiko`, and CPU-only PyTorch).

### 1. Prerequisites
* **Docker Engine / Docker Desktop** with Compose v2 installed and running.
* **Ollama** running on the host machine (or reachable GPU node) with a pulled model:
  ```bash
  ollama pull llama3.1
  ```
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
* **Ollama** installed and running (`ollama pull llama3.1`)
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
| `SENTINEL_AUTH_TOKENS` | unset | Optional JSON map `{token: {"user": ..., "role": "admin"|"analyst"|"viewer"}}` for multi-user RBAC. |
| `SENTINEL_WORKER_MODE` | `embedded` | `embedded` (in-API threads) or `external` (consumed by the optional `sentinel-worker` Docker profile). |

---

## 🔌 REST API & MCP Integrations

### REST API Examples
```bash
# Submit multi-domain forensic evidence asynchronously
curl -X POST "http://sentinel.localhost:8000/api/v1/analyze" \
  -F "files=@demo_data/phishing_attack.eml" \
  -F "files=@demo_data/lateral_movement.pcap" \
  -F "files=@demo_data/security_log.evtx" \
  -F "llm_model=llama3.1"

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
SENTINEL exposes 9 forensic tools (`parse_forensic_file`, `scrape_live_host`, `lookup_mitre_attack`, `decode_obfuscated_payload`, `calculate_shannon_entropy`, `classify_network_indicator`, `extract_iocs_from_text`, `list_forensic_cases`, `get_forensic_case`) and 2 resource URIs (`sentinel://cases`, `sentinel://rules/sigma`) over stdio JSON-RPC 2.0:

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

# Execute full automated test suite (38 tests)
docker exec sentinel_api pytest -v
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
├── docker-compose.yml            # Shared image deployment for sentinel-api (:8000, :5140/udp), sentinel-ui (:8501), and optional worker profile
├── docker-compose.cloud-sso.yml  # Optional Compose override mounting host AWS/Azure/GCP/OCI SSO sessions read-only
├── requirements.txt              # Python package dependencies
├── scripts/
│   ├── install.sh                # Cross-device macOS/Linux installer (`sentinel` host setup + Compose)
│   └── install.ps1               # Windows PowerShell installer (`sentinel` host setup + Compose)
├── frontend/                     # Air-gapped React + Vite + TypeScript SOC Command Center SPA (including ATT&CK Matrix & Case Copilot)
├── rules/
│   ├── sigma/                    # 8 Sigma YAML rules (Windows, Linux, Multi-Cloud, Kubernetes, IdP)
│   └── yara/                     # 3 YARA rule files (baseline, lateral_movement, ransomware)
├── src/
│   ├── agent/                    # 10-node LangGraph DAG, specialist agents, forensic tool bindings & grounded Case Copilot
│   ├── collectors/               # Live host scraper, Remote SSH & WinRM collectors, Cloud/SSO collectors, Scheduler, watch folder, webhook/syslog
│   ├── db/                       # SQLite case manager, automatic schema migration & immutable RBAC audit trail
│   ├── enrichment/               # Optional VirusTotal and AbuseIPDB API clients
│   ├── eval/                     # Quantitative benchmark suite and closed-loop emulation harness
│   ├── kb/                       # MITRE ATT&CK STIX 2.1 ingestion and cached ChromaDB retriever
│   ├── parsers/                  # EVTX, streaming PCAP/PCAPNG, Linux, Multi-Cloud, K8s/Zeek/IdP, EML, RAM, Sigma, YARA
│   ├── reporting/                # Timeline builder, Canvas graph helpers, STIX 2.1 exporter & HitL SOAR dispatcher
│   ├── api.py                    # FastAPI REST backend service with lifespan Syslog UDP, scheduler & optional RBAC
│   ├── ui_server.py              # Production SPA static server + /api proxy (:8501)
│   ├── worker.py                 # Persistent SQLite job queue consumer (`--profile worker`)
│   ├── app.py                    # Legacy Streamlit fallback UI
│   ├── mcp_server.py             # JSON-RPC 2.0 MCP stdio server
│   └── schema.py                 # Normalized ForensicArtifact model & UTC ISO helpers
└── tests/                        # Automated unit and FastAPI integration test suite (38 tests)
```
