# Installation & Deployment Guide

SENTINEL is engineered primarily for **containerized deployment via Docker Compose** (with an automated cross-device bootstrap script for macOS, Linux, and Windows), while still supporting bare-metal Python/Node execution for local development.

---

## System Requirements

| Component | Minimum | Recommended |
| :--- | :--- | :--- |
| **CPU / GPU** | 4-core CPU | Apple Silicon (M1/M2/M3/M4) or NVIDIA GPU (8GB+ VRAM) |
| **RAM** | 8–16 GB (smaller models like `qwen3.5:4b`, `llama3.1`, or `mistral`) | 16–32 GB+ (`qwen3.5:9b` + Volatility memory analysis, or larger models) |
| **Disk** | 15 GB free | 50 GB+ SSD (for Ollama weights, Docker image, and case archives) |
| **OS** | macOS, Linux, Windows | macOS, Ubuntu 22.04+, or Windows 11 with Docker Desktop |

### Compatible Ollama Models by Hardware

SENTINEL defaults to `qwen3.5:9b`, which is **not mandatory**—any Ollama chat model can be used depending on your machine's RAM, disk budget, and speed preferences:

| Model Tag | Tier / Footprint | Best For |
| :--- | :--- | :--- |
| `qwen3.5:9b` *(default)* | 9B (`~7.6 GB` on disk; 16 GB+ RAM) | Strongest default quality/speed balance; tuned with `keep_alive=2m`, `num_ctx=8192`, `SENTINEL_OLLAMA_REASONING=0`. |
| `llama3.1` *(legacy default)* | 8B (`~4.9 GB` on disk; 16 GB RAM) | Lighter disk/memory footprint and fast single-pass responses without thinking traces. |
| `mistral` | 7B (~16 GB RAM) | Widely supported compact 7B alternative. |
| `qwen3.5:4b` | 4B (~8–12 GB RAM) | Tight disk/memory budgets or heavy multitasking on base laptops. |
| Larger models (e.g., `llama3.1:70b`) | 32 GB–64 GB+ RAM / multi-GPU | Dedicated high-VRAM SOC servers prioritizing maximum reasoning depth. |

To switch the default system-wide without modifying source files, set `SENTINEL_DEFAULT_MODEL=<model_tag>` (and select any pulled model live from the sidebar dropdown). If an archived investigation or schedule references an uninstalled model such as `llama3.1`, SENTINEL automatically falls back to your installed Ollama model.

---

## Option 1: Docker Compose Deployment (Recommended)

Docker Compose builds one shared multi-stage `sentinel:latest` image (Node 20 React UI builder + Python 3.11 runtime with `libpcap-dev`, `tshark`, `procps`, `lsof`, `iproute2`, `yara-python`, `paramiko`, and CPU-only PyTorch) and orchestrates two isolated microservices:

* **Multi-Cloud & Enterprise Override (`docker-compose.cloud-sso.yml`) & Scaling Worker Profile:**
  ```bash
  # Mount host AWS/Azure/GCP/OCI CLI sessions into sentinel_api
  docker compose -f docker-compose.yml -f docker-compose.cloud-sso.yml up -d

  # Start external dedicated worker container for heavy PCAP/Volatility jobs
  docker compose --profile worker up -d

  # Enable HTTPS reverse proxy (`https://sentinel.localhost:8443`) using internal Caddy TLS
  docker compose --profile tls up -d
  ```
* **`sentinel-api`** (`sentinel_api`) — FastAPI ingestion, collectors, Syslog UDP (`:5140/udp`) & TCP (`:5141`) CEF/LEEF listeners, TAXII 2.1 server, scheduler daemon, and LangGraph backend on port `8000`
* **`sentinel-ui`** (`sentinel_ui`) — Production React SPA static server and streaming SSE/API/TAXII reverse proxy on port `8501`

### Step 1: Prepare Ollama on the Host
Containers reach Ollama via `http://host.docker.internal:11434` so inference runs natively on your host GPU / Apple Silicon Metal engine.

Pull the default model (`qwen3.5:9b`) or any compatible model from the hardware table above:

```bash
ollama pull qwen3.5:9b

# Compatible alternatives (choose based on your RAM, VRAM, and disk budget):
# ollama pull llama3.1
# ollama pull mistral
# ollama pull qwen3.5:4b
```

If using an alternative model globally, pass `SENTINEL_DEFAULT_MODEL=<model>` when starting Compose (or pick any installed model directly in the UI sidebar).

> **Linux Docker Engine Note:** Ensure Ollama binds to `0.0.0.0` rather than `127.0.0.1` (e.g., `OLLAMA_HOST=0.0.0.0:11434 ollama serve`), or export `OLLAMA_BASE_URL` pointing to your inference host IP.

### Step 2: Automated Cross-Device Installer

The included installers configure the `sentinel` hostname (`127.0.0.1` / `::1`) in the host OS, flush DNS caches, ensure Docker Desktop is running (on macOS), and run `docker compose up -d --build`:

**macOS / Linux:**
```bash
git clone https://github.com/udaygr0ver/SENTINEL.git
cd SENTINEL
./scripts/install.sh
```

**Windows (Administrator PowerShell):**
```powershell
git clone https://github.com/udaygr0ver/SENTINEL.git
cd SENTINEL
.\scripts\install.ps1
```

Installer flags:
* `--hosts-only` (`-HostsOnly`): Only configure the `sentinel` host mapping without running Docker Compose.
* `--skip-hosts` (`-SkipHosts`): Skip editing `/etc/hosts` and access SENTINEL via the zero-config RFC 6761 hostname `http://sentinel.localhost:8501`.

### Step 3: Manual Docker Compose Launch
```bash
docker compose up -d --build
docker compose ps
```

### Step 4: Access the Platform
* **SOC Web Console:** `http://sentinel.localhost:8501` *(zero-config everywhere)* or `http://sentinel:8501` *(after running `install.sh` / `install.ps1`)*
* **Interactive REST API (Swagger UI):** `http://sentinel.localhost:8000/docs`

### Volumes & Data Persistence
`docker-compose.yml` mounts three host paths into the containers (`./data` and `./watch_drop` across `sentinel-api`, `sentinel-ui`, and `sentinel-worker`; `./rules` read-only across `sentinel-api` and `sentinel-worker`):
* `./data:/app/data` — Persists `sentinel.db` (SQLite case archive, offline threat feeds, allowlists, schedules, immutable audit logs, persistent `live_events` buffer, and `burst_config`) and `chroma_db/` (MITRE ATT&CK embeddings) across container rebuilds.
* `./watch_drop:/app/watch_drop` — Bind-mounted automated forensic capture drop folder watched by the Watch-Folder Poller (`watch_folder.py`). Files placed in `./watch_drop` on the host are visible inside the containers without rebuilding or manually copying them.
* `./rules:/app/rules:ro` — Mounts Sigma YAML and YARA rules read-only. Restart after editing rules:
  ```bash
  docker compose restart sentinel-api sentinel-ui
  ```

### Customizing Runtime Environment
```bash
OLLAMA_BASE_URL=http://10.10.20.15:11434 \
SENTINEL_AIRGAPPED=0 \
docker compose up -d
```

### Stopping & Upgrading
```bash
docker compose down
git pull origin main
docker compose up -d --build
```

---

## Option 2: Bare-Metal Local Setup (Development)

```bash
git clone https://github.com/udaygr0ver/SENTINEL.git
cd SENTINEL

python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

cd frontend && npm ci && npm run build && cd ..

uvicorn src.api:app --host 0.0.0.0 --port 8000
uvicorn src.ui_server:ui_app --host 0.0.0.0 --port 8501
```

*Legacy fallback UI (optional): `pip install -r requirements-legacy.txt && streamlit run src/app.py`*

---

## Configuration & Environment Variables

| Environment Variable | Default | Purpose |
| :--- | :--- | :--- |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | HTTP base URL of the Ollama server. Compose defaults to `http://host.docker.internal:11434`. |
| `API_URL` | `http://localhost:8000` | Upstream FastAPI URL used by `ui_server.py`. Compose sets `http://sentinel-api:8000`. |
| `SENTINEL_AIRGAPPED` | `1` | Strict air-gap toggle (`1` disables live forward/reverse DNS lookups in `whois_dns_lookup`). |
| `SENTINEL_CHROMA_DIR` | `<repo>/data/chroma_db` | Persistent ChromaDB directory for MITRE ATT&CK embeddings. |
| `SENTINEL_GCP_OAUTH_CLIENT_ID` | unset | Optional Google Desktop OAuth Client ID for interactive GCP Device-Code SSO. |
| `SENTINEL_API_KEY` | unset | Single admin API key protecting `/api/v1/*` via `X-API-Key` / `Bearer`. |
| `SENTINEL_WEBHOOK_SECRET` | unset | Optional shared secret enforcing HMAC-SHA256 `X-Sentinel-Signature` on `/api/v1/ingest/webhook`. |
| `SENTINEL_AUTH_TOKENS` | unset | JSON map `{token: {user, role}}` enabling `admin`, `analyst`, and `viewer` RBAC roles. |
| `SENTINEL_WORKER_MODE` | `embedded` | `embedded` runs a 4-thread worker pool; `external` queues jobs in SQLite for `sentinel_worker`. |
| `SENTINEL_SYSLOG_PORT` | `5140` | UDP Syslog ingestion listener port bound at API startup. |
| `SENTINEL_SYSLOG_TCP_PORT` | `5141` | TCP Syslog / CEF / LEEF ingestion listener port bound at API startup. |
| `SENTINEL_CORS_ORIGINS` | local sentinel origins | Comma-separated CORS origin allowlist (`*` disables credentials). |
| `SENTINEL_MAX_UPLOAD_MB` | `100` | Maximum individual uploaded forensic artifact size in MiB (`413` on exceed). |
| `SENTINEL_RATE_LIMIT_PER_MIN` | `120` | Sliding-window POST rate limit per client IP on compute/inference routes (`0` disables). |
| `SENTINEL_INTEL_CACHE_TTL` | `86400` | SQLite cache TTL (seconds) for VirusTotal / AbuseIPDB lookups. |
| `SENTINEL_CUSTOM_RULES_DIR` | `./data/custom_rules` | Writable directory storing analyst-authored Sigma YAML & YARA rules. |
| `SENTINEL_DEFAULT_MODEL` | `qwen3.5:9b` | Default Ollama model across API, UI, scheduler, worker, and copilot (uninstalled case models fall back to installed Ollama tags). |
| `SENTINEL_OLLAMA_KEEP_ALIVE` | `2m` | Duration Ollama retains model weights in RAM after inference before automatic unload (`0` unloads immediately). |
| `SENTINEL_OLLAMA_NUM_CTX` | `8192` | Ollama context window token budget per inference call to bound KV-cache memory on 16 GB machines. |
| `SENTINEL_OLLAMA_REASONING` | `0` | Thinking-trace toggle for `qwen3*` models (`0` disables `<think>` traces across DAG nodes; `1` enables reasoning mode). |
| `SENTINEL_CUSTODY_SIGNING_KEY` | unset | Optional HMAC-SHA256 signing key adding `MANIFEST.sig` to exported Chain-of-Custody ZIP bundles. |
| `SENTINEL_RETENTION_DAYS` | `0` | Compliance auto-pruning window in days at startup (`0` disables; manually triggered via `POST /api/v1/cases/retention`). |

---

## Running Tests & Utilities Inside Docker

```bash
# Execute full automated test suite (60 backend tests) + frontend tests
docker exec sentinel_api pytest -v
cd frontend && npm ci && npm test && cd ..

# Optional Prometheus (:9090) + pre-provisioned Grafana (:3000) monitoring profile
docker compose --profile monitoring up -d

# Run quantitative detection benchmark & adversary emulation
docker exec sentinel_api python3 -m src.eval.benchmark
docker exec sentinel_api python3 -m src.eval.adversary_emulation

# Refresh MITRE ATT&CK STIX 2.1 embeddings (requires one-time internet access)
docker exec sentinel_api python3 -m src.kb.ingest_mitre
```

---

## Troubleshooting

### Containers Cannot Reach Ollama on `11434`
1. Verify Ollama is running on the host: `curl http://localhost:11434/api/tags`.
2. On Linux, bind Ollama to `0.0.0.0` (`Environment="OLLAMA_HOST=0.0.0.0"` in the systemd unit).
3. Verify connectivity from inside the API container: `docker exec sentinel_api curl -s http://host.docker.internal:11434/api/tags`.

### Shell Proxy Interferes with Local Container/Host Traffic
Both `src/api.py`, `src/ui_server.py`, and `src/agent/nodes.py` automatically bypass `HTTP_PROXY`/`HTTPS_PROXY` for `localhost`, `127.0.0.1`, `0.0.0.0`, `::1`, `sentinel`, `sentinel.local`, and `sentinel.localhost`. If running CLI `curl` in a proxied terminal, pass `--noproxy '*'`.
