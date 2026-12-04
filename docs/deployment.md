# Installation & Deployment Guide

SENTINEL supports both **containerized deployment via Docker Compose** (recommended for production SOC workstations and shared team servers) and **bare-metal Python execution** (recommended for native Apple Silicon Metal acceleration and active plugin development).

---

## System Requirements

| Component | Minimum | Recommended |
| :--- | :--- | :--- |
| **CPU / GPU** | 4-core CPU | Apple Silicon (M1/M2/M3/M4) or NVIDIA GPU (8GB+ VRAM) |
| **RAM** | 16 GB | 32 GB (for `llama3.1` + Volatility memory analysis) |
| **Disk** | 15 GB free | 50 GB+ SSD (for Ollama model weights and case archives) |
| **OS** | Linux, macOS, Windows (WSL2) | Linux (Ubuntu 22.04+) or macOS |

---

## Option 1: Docker Compose Deployment (Recommended)

Docker packaging bundles Python 3.11 along with native OS forensic dependencies (`libpcap-dev`, `tshark`, `libssl-dev`, `build-essential`, `yara-python`) and orchestrates two isolated microservices:

* **`sentinel-api`** — FastAPI ingestion and analysis backend on port `8000` (with built-in health checks)
* **`sentinel-ui`** — Streamlit analyst web console on port `8501`

### Step 1: Install & Prepare Ollama on the Host
Docker containers connect to Ollama running on the host (or a remote inference server) so your LLM gains direct host GPU/Metal acceleration without complex container GPU pass-through setup.

Install [Ollama](https://ollama.com/), verify it is running, and pull the default model:
```bash
ollama pull llama3.1
```

#### Linux Host Networking Configuration
On macOS and Windows (Docker Desktop), `host.docker.internal` automatically resolves to the host. On Linux Docker Engine, `docker-compose.yml` sets `extra_hosts: ["host.docker.internal:host-gateway"]`. Make sure Ollama binds to `0.0.0.0` instead of `127.0.0.1` so containers can reach port `11434`:
```bash
OLLAMA_HOST=0.0.0.0:11434 ollama serve
```

### Step 2: Clone and Start the Stack
```bash
git clone https://github.com/udaygr0ver/SENTINEL.git
cd SENTINEL
docker compose up -d --build
```

Verify both services are healthy:
```bash
docker compose ps
curl http://localhost:8000/health
```

Expected response:
```json
{"status": "ok", "version": "3.0.0"}
```

### Step 3: Open the Console
* **SOC Web Console:** `http://localhost:8501`
* **Interactive REST API (Swagger UI):** `http://localhost:8000/docs`

### Volumes & Data Persistence
`docker-compose.yml` mounts two host paths into both containers:
* `./data:/app/data` — Persists `sentinel.db` (SQLite case archive) and `chroma_db/` (MITRE ATT&CK embeddings) across container restarts and image rebuilds.
* `./rules:/app/rules:ro` — Mounts your custom Sigma YAML and YARA signatures read-only. Restart services after modifying rules:
  ```bash
  docker compose restart sentinel-api sentinel-ui
  ```

### Customizing Runtime Environment
Override defaults directly from your shell or a `.env` file alongside `docker-compose.yml`:
```bash
# Point to a remote GPU inference server and allow optional DNS lookups
OLLAMA_BASE_URL=http://10.10.20.15:11434 \
SENTINEL_AIRGAPPED=0 \
docker compose up -d
```

### Stopping & Upgrading
```bash
# Stop containers while preserving ./data
docker compose down

# Pull latest updates and rebuild images
git pull origin main
docker compose up -d --build
```

---

## Option 2: Bare-Metal Python Installation

Ideal for macOS Apple Silicon setups or environments where Docker is not permitted.

### 1. System Dependencies (Optional Tools)
* **Wireshark/TShark** (optional for `pyshark` utilities):
  * macOS: `brew install wireshark`
  * Debian/Ubuntu: `sudo apt-get install -y tshark libpcap-dev libssl-dev`

### 2. Python Virtual Environment Setup
```bash
git clone https://github.com/udaygr0ver/SENTINEL.git
cd SENTINEL

python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install --upgrade pip
pip install -r requirements.txt
```

### 3. Pull Local LLM Model
```bash
ollama pull llama3.1
```

### 4. Start Services
Run the web console:
```bash
streamlit run src/app.py
```

Or run the REST API backend:
```bash
uvicorn src.api:app --host 0.0.0.0 --port 8000
```

---

## Configuration & Environment Variables

| Environment Variable | Default | Purpose |
| :--- | :--- | :--- |
| `OLLAMA_BASE_URL` | `http://localhost:11434` | HTTP base URL of the Ollama server. Compose defaults to `http://host.docker.internal:11434`. |
| `SENTINEL_AIRGAPPED` | `1` | Strict air-gap toggle (`1` disables live forward/reverse DNS lookups in `whois_dns_lookup`). |
| `SENTINEL_CHROMA_DIR` | `<repo>/data/chroma_db` | Custom filesystem location for the persistent ChromaDB MITRE ATT&CK store. |

---

## Refreshing the MITRE ATT&CK Vector Store

SENTINEL ships with a pre-indexed MITRE ATT&CK Enterprise vector store in `data/chroma_db/`. Whenever new ATT&CK techniques are published, re-ingest on an internet-connected staging host and copy `data/chroma_db/` to air-gapped deployments:

```bash
python -m src.kb.ingest_mitre
```

*(Note: When running inside Docker, either exec into the container `docker compose exec sentinel-api python -m src.kb.ingest_mitre` or run locally with `./data` mounted).*

---

## Troubleshooting

### Containers Cannot Reach Ollama (`Connection refused` on port `11434`)
1. Confirm Ollama is running on the host: `curl http://localhost:11434/api/tags`.
2. On Linux, verify Ollama is bound to `0.0.0.0` rather than loopback `127.0.0.1` (e.g., set `Environment="OLLAMA_HOST=0.0.0.0"` in the Ollama systemd unit).
3. If Ollama runs on another host on your LAN/VPC, export `OLLAMA_BASE_URL=http://<GPU_HOST_IP>:11434` before running `docker compose up -d`.

### `yara-python` Build Failure on Bare-Metal Linux/macOS
Ensure C compilation tools and OpenSSL headers are installed before `pip install -r requirements.txt`:
* Ubuntu/Debian: `sudo apt-get install -y build-essential libssl-dev python3-dev`
* macOS: `xcode-select --install`

### Memory Image Analysis (`volatility3`)
If `vol` is not directly on `PATH`, SENTINEL automatically falls back to `python -m volatility3`. Symbol tables (ISF files) for target Windows/Linux kernel builds may need to be placed in Volatility's symbol cache for offline memory dumps.
