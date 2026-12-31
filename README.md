# 🛡️ SENTINEL

**Self-Hosted, Air-Gapped Autonomous DFIR & Threat Hunting Platform**

[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776AB.svg)](https://www.python.org/)
[![Docker Ready](https://img.shields.io/badge/Docker-Compose_Ready-2496ED.svg)](#-quick-start-with-docker-recommended)
[![LangGraph](https://img.shields.io/badge/Orchestration-LangGraph-6B4FBB.svg)](https://langchain-ai.github.io/langgraph/)
[![Ollama](https://img.shields.io/badge/Inference-Ollama_Local_LLM-FF6F00.svg)](https://ollama.com/)
[![Air-Gapped](https://img.shields.io/badge/Privacy-100%25_Air--Gapped-10B981.svg)](#-security--air-gapped-design)
[![MCP](https://img.shields.io/badge/MCP-JSON--RPC_2.0-0EA5E9.svg)](#-model-context-protocol-mcp-server)

**SENTINEL** is a privacy-first Digital Forensics and Incident Response (DFIR) platform that automates multi-source evidence triage, cross-domain attack correlation, and defensive response generation—entirely on your own infrastructure with zero external telemetry egress.

Instead of uploading sensitive packet captures, memory dumps, or authentication logs to commercial cloud AI APIs, SENTINEL pairs **deterministic detection engines (Sigma & YARA)** with **local vector retrieval (ChromaDB + MITRE ATT&CK)** and **local LLM reasoning (Ollama)** orchestrated via **LangGraph**.

---

## ⚡ Core Capabilities

| Domain / Layer | Capabilities |
| :--- | :--- |
| **Live Automated Collection** | Cross-platform **Live Host Scraper** (running processes, active `lsof`/`netstat` network sockets, macOS Unified Log / Linux auth/journald / Windows Security logs), autonomous **Watch-Folder Poller** (`watch_drop/`), real-time **SIEM/EDR Webhook (`POST /api/v1/ingest/webhook`)**, and **Syslog UDP Receiver**. |
| **Multi-Source Ingestion** | Windows Event Logs (`.evtx`), streaming Network Captures (`.pcap`, `.pcapng`, `.cap`), Linux `auditd` & `syslog`/`auth.log` (`.log`, `.audit`), AWS CloudTrail & Azure Activity Logs (`.json`, `.jsonl`), Volatility 3 RAM images (`.raw`, `.mem`, `.vmem`), and Phishing Emails (`.eml`). |
| **Deterministic Guardrails** | Pre-inference YARA binary scanning, Sigma YAML evaluation (`\|contains`, `\|startswith`, `\|endswith`, `\|re`, `1 of` / `all of`), and automatic multi-layer Base64 / UTF-16LE / Gzip / Hex command deobfuscation. |
| **Network Anomaly Detection** | $O(1)$-memory streaming packet parsing via `PcapReader`/`PcapNgReader`, Shannon entropy DNS tunneling detection ($H > 4.5$), HTTP payload extraction, and C2 beacon flow clustering. |
| **Multi-Agent Correlation** | Parallel LangGraph sub-agents for Endpoint/Cloud, Network, Memory, and Email triage with interactive tool binding, converging on a Lead SOC Correlation Analyst to construct chronological attack causality. |
| **Automated Response (SOAR)** | Generates host containment commands (`netsh`, `iptables`), EDR isolation payloads (CrowdStrike, Microsoft Defender), custom Sigma/YARA rules, Splunk SPL / Sentinel KQL / Elastic EQL threat hunts, Jira incident JSON payloads, and OASIS STIX 2.1 bundles. |
| **Interfaces & Automation** | Interactive 9-tab Streamlit SOC Dashboard, persistent SQLite case archive, asynchronous FastAPI REST service (`/docs`), and a stdio JSON-RPC 2.0 **Model Context Protocol (MCP)** server. |

---

## 🐳 Quick Start with Docker (Recommended)

Docker Compose deploys the isolated **REST API (`:8000`)** and **Web Console (`:8501`)** with all native forensic libraries (`libpcap`, `tshark`, `yara-python`, `python-evtx`, `volatility3`) pre-compiled.

### 1. Prerequisites
* **Docker Engine & Docker Compose v2** installed.
* **Ollama** running on the host machine (or reachable GPU node) with a pulled model:
  ```bash
  ollama pull llama3.1
  ```
  > **Linux host networking note:** If running Ollama natively on Linux, ensure Ollama listens for bridge traffic (`OLLAMA_HOST=0.0.0.0:11434 ollama serve`) or set `OLLAMA_BASE_URL` to your Ollama server address.

### 2. Clone & Launch the Stack

**One-command install on a new device** (automatically registers the `sentinel` hostname in the host OS and launches Docker Compose):

```bash
git clone https://github.com/udaygr0ver/SENTINEL.git
cd SENTINEL
./scripts/install.sh        # Windows (Admin PowerShell): .\scripts\install.ps1
```

Or launch with Docker Compose directly (Docker containers use internal `sentinel` / `sentinel-api` aliases, while the host browser can always use the zero-config RFC 6761 subdomain `http://sentinel.localhost:8501` without editing `/etc/hosts`):

```bash
docker compose up -d --build
```

Verify containers and API health:
```bash
docker compose ps
curl http://sentinel:8000/health   # or http://sentinel.localhost:8000/health
```

### 3. Access the Platform
* **SOC Web Console:** [`http://sentinel:8501`](http://sentinel:8501) *(or zero-config [`http://sentinel.localhost:8501`](http://sentinel.localhost:8501))*
* **REST API & Swagger Docs:** [`http://sentinel:8000/docs`](http://sentinel:8000/docs)

### 4. Persistent Volumes & Custom Rules
The default [`docker-compose.yml`](docker-compose.yml) mounts two local directories into both containers:
* `./data:/app/data` — Persists the SQLite case archive (`sentinel.db`) and ChromaDB MITRE ATT&CK vector store (`chroma_db/`).
* `./rules:/app/rules:ro` — Mounts custom `.yar` and `.yml` rules read-only. Restart containers (`docker compose restart`) after adding rules.

### 5. Remote Ollama or Active DNS Enrichment
Override defaults via shell environment variables before starting Compose:
```bash
OLLAMA_BASE_URL=http://10.0.5.20:11434 SENTINEL_AIRGAPPED=0 docker compose up -d
```

To stop the stack:
```bash
docker compose down
```

---

## 💻 Local Bare-Metal Installation (Python / Apple Silicon)

For native Apple Silicon Metal acceleration or local development without Docker:

### Prerequisites
* **Python 3.9+** (`3.10` / `3.11` recommended)
* **Ollama** installed and running (`ollama pull llama3.1`)
* Optional: `wireshark`/`tshark` (`brew install wireshark` or `apt install tshark`) and system C build headers if compiling `yara-python` from source.

### Installation
```bash
git clone https://github.com/udaygr0ver/SENTINEL.git
cd SENTINEL

python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install --upgrade pip
pip install -r requirements.txt
```

### Launch Services Locally
* **Web Dashboard:**
  ```bash
  streamlit run src/app.py
  ```
* **REST API Server:**
  ```bash
  uvicorn src.api:app --host 0.0.0.0 --port 8000
  ```
* **Re-index MITRE ATT&CK Knowledge Base (requires internet once):**
  A pre-built vector database is included in `data/chroma_db/`. To refresh it from MITRE's official STIX 2.1 feed:
  ```bash
  python -m src.kb.ingest_mitre
  ```

---

## ⚙️ Configuration Reference

| Variable | Default | Description |
| :--- | :--- | :--- |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama inference endpoint URL. Compose sets this to `http://host.docker.internal:11434`. |
| `SENTINEL_AIRGAPPED` | `1` | When `1`, blocks external reverse/forward DNS resolution in agent tools for strict air-gapped operation. |
| `SENTINEL_CHROMA_DIR` | `./data/chroma_db` | Path to the persistent ChromaDB directory storing MITRE ATT&CK embeddings. |

---

## 🔌 REST API & MCP Integrations

### REST API Examples
Submit forensic evidence asynchronously:
```bash
curl -X POST "http://localhost:8000/api/v1/analyze" \
  -F "files=@demo_data/phishing_attack.eml" \
  -F "files=@demo_data/lateral_movement.pcap" \
  -F "files=@demo_data/security_log.evtx" \
  -F "llm_model=llama3.1"
```

Query archived investigations or trigger built-in evaluation checks:
```bash
curl http://localhost:8000/api/v1/cases
curl http://localhost:8000/api/v1/cases/<CASE_UUID>
curl -X POST http://localhost:8000/api/v1/live/scrape
curl -X POST http://localhost:8000/api/v1/ingest/webhook -H "Content-Type: application/json" -d '{"host":"web-01","user":"root","message":"Failed password from 203.0.113.5"}'
curl http://localhost:8000/api/v1/live/telemetry
curl http://localhost:8000/api/v1/benchmark
curl http://localhost:8000/api/v1/emulation
```

### Model Context Protocol (MCP) Server
SENTINEL exposes 9 forensic tools (`parse_forensic_file`, `scrape_live_host`, `lookup_mitre_attack`, `decode_obfuscated_payload`, `calculate_shannon_entropy`, `classify_network_indicator`, `extract_iocs_from_text`, `list_forensic_cases`, `get_forensic_case`) and 2 resource URIs (`sentinel://cases`, `sentinel://rules/sigma`) over stdio JSON-RPC 2.0:

```json
{
  "mcpServers": {
    "sentinel-dfir": {
      "command": "/path/to/SENTINEL/venv/bin/python",
      "args": ["-m", "src.mcp_server"],
      "cwd": "/path/to/SENTINEL",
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
# Run headless end-to-end demo across sample artifacts -> demo_output.md
python run_demo.py

# Run multi-domain detection & latency benchmark
python -m src.eval.benchmark

# Run closed-loop Sigma containment verification across 5 ATT&CK techniques
python -m src.eval.adversary_emulation

# Execute automated test suite
pytest -v
```

---

## 🔒 Security & Air-Gapped Design

Incident response evidence routinely contains **cleartext credentials, customer PII, session tokens, and proprietary source code**. Sending raw logs to external SaaS AI endpoints introduces regulatory exposure (GDPR, HIPAA, SOC 2) and risks waiving legal privilege.

SENTINEL enforces local-first boundaries:
* Inference runs strictly against `OLLAMA_BASE_URL` on local or private-VPC hardware.
* MITRE ATT&CK embeddings and similarity search execute inside embedded ChromaDB (`all-MiniLM-L6-v2`).
* External Threat Intel API enrichment (VirusTotal / AbuseIPDB) is **opt-in only** and never invoked unless API keys are explicitly supplied.
* Uploaded staging files are automatically deleted from `temp_uploads/` and `temp_api_uploads/` after analysis completes, while compact normalized artifacts remain archived in SQLite (`data/sentinel.db`).

---

## 📚 Documentation & Repository Structure

Build and preview the full technical manual locally with MkDocs:
```bash
mkdocs serve
```

```
SENTINEL/
├── Dockerfile                # Production multi-tool DFIR image (Python 3.11 + tshark + libpcap)
├── docker-compose.yml        # API (:8000) + Dashboard (:8501) service orchestration
├── requirements.txt          # Python package dependencies
├── rules/
│   ├── sigma/                # Sigma YAML rules (Windows, Linux, Cloud)
│   └── yara/                 # Compiled YARA signature files
├── src/
│   ├── agent/                # LangGraph DAG, specialized nodes, and forensic tool bindings
│   ├── collectors/           # Live host scraper, watch-folder poller, webhook & syslog ingest
│   ├── db/                   # SQLite case manager with automatic schema migration
│   ├── enrichment/           # Optional VirusTotal and AbuseIPDB API clients
│   ├── eval/                 # Quantitative benchmark suite and closed-loop emulation harness
│   ├── kb/                   # MITRE ATT&CK STIX 2.1 ingestion and cached ChromaDB retriever
│   ├── parsers/              # EVTX, streaming PCAP/PCAPNG, Linux, Cloud, EML, RAM, Sigma, YARA
│   ├── reporting/            # Plotly timeline, Vis.js attack graph, and STIX 2.1 exporter
│   ├── api.py                # FastAPI backend service
│   ├── app.py                # Streamlit SOC web console
│   ├── mcp_server.py         # JSON-RPC 2.0 MCP stdio server
│   └── schema.py             # Normalized ForensicArtifact model & UTC time utilities
├── demo_data/                # Pre-packaged phishing, PCAP, and EVTX test fixtures
├── docs/                     # Full MkDocs documentation source
└── tests/                    # Automated Pytest suite
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) to contribute parsers, rules, or integrations.
