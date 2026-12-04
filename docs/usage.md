# User Guide, REST API & MCP Integration

This guide covers daily SOC operations in the SENTINEL Web Console, case archive replay, benchmark & adversary emulation checks, REST API automation, and Model Context Protocol (MCP) integration.

---

## Web Console Workflow (`http://localhost:8501`)

### 1. New Investigation
Navigate to **🆕 New Investigation** in the left sidebar:

1. **Select Inference & RAG Settings:**
   * Choose your Ollama model (`llama3.1`, `mistral`, `llama3.1:70b`).
   * Adjust `RAG Top-K Results` (number of semantically matched MITRE ATT&CK techniques per indicator).
   * *(Optional)* Enter **VirusTotal** or **AbuseIPDB** API keys if external IOC reputation lookups are permitted by your organization's policy.
2. **Upload Evidence Files:** Drag and drop any combination of `.evtx`, `.pcap`, `.pcapng`, `.cap`, `.log`, `.audit`, `.json`, `.jsonl`, `.raw`, `.mem`, `.vmem`, or `.eml` files.
   * For a quick smoke test, upload the sample fixtures from `demo_data/` (`phishing_attack.eml`, `lateral_movement.pcap`, `security_log.evtx`).
3. **Click `🚀 Run Analysis`:** Monitor live execution progress across parsing, specialist analysis, correlation, reporting, SOAR playbooks, threat hunting, and ticketing.

### 2. Inspecting the 9-Tab Investigation Dashboard

| Tab | Contents |
| :--- | :--- |
| **📊 Timeline** | Interactive Plotly chronological scatter chart paired with the Lead Correlation Analyst's attack narrative. |
| **🔗 Attack Graph** | Interactive force-directed Vis.js network graph linking compromised hosts (`Hexagons`), users (`Diamonds`), IOCs (`Stars`), and global detections. |
| **🤖 Agent Summaries** | Dedicated domain findings from Endpoint/Cloud, Network, Memory, and Email analysts. |
| **🎯 IOCs & Evidence** | Extracted indicator badges, MITRE ATT&CK technique tags, and searchable full event log. |
| **🌍 Threat Intel** | Reputation results and confidence scores from VirusTotal & AbuseIPDB (when API keys are provided). |
| **🛡️ SOAR Remediation** | Downloadable Markdown playbook with Windows `netsh` / Linux `iptables` commands, CrowdStrike/Defender isolation payloads, and custom Sigma/YARA rules. |
| **🔍 Threat Hunting** | Ready-to-run detection queries in **Splunk SPL**, **Microsoft Sentinel KQL**, and **Elastic EQL**. |
| **🎫 SOC Ticket** | Schema-validated **Jira / ServiceNow REST API JSON** payload ready for export or webhook ingestion. |
| **📋 Report & STIX** | Full Markdown investigation report and OASIS-compliant **STIX 2.1 JSON bundle** containing deduplicated `indicator` and `report` objects. |

### 3. Case History Replay (`📂 Case History`)
Raw files uploaded via the UI are staged briefly and removed automatically after parsing completes. Extracted `ForensicArtifact` records, domain summaries, timelines, reports, and SOAR outputs are persisted in SQLite (`data/sentinel.db`). Switching to **📂 Case History** restores full graphs, timelines, and exports in milliseconds without re-invoking the LLM.

### 4. Automated Live Collection (`🛰️ Live Collector`)
Eliminate manual file exports with three automated ingestion paths directly in the UI:
* **🖥️ Live Host Scraper:** Scrapes active host processes (`ps`/PowerShell), open network sockets (`lsof`/`netstat`), and recent OS security/authentication logs (macOS Unified Log, Linux `/var/log/auth.log` + `journalctl`, or Windows Security events), evaluates Sigma rules, and optionally launches the full multi-agent AI pipeline.
* **📂 Watch-Folder Poller (`watch_drop/`):** Computes SHA-256 fingerprints to ingest newly arrived forensic artifacts automatically without duplicate processing, or runs continuously via CLI:
  ```bash
  python -m src.collectors.watch_folder --dir watch_drop --interval 10 --auto-investigate
  ```
* **📡 Webhook & Syslog Stream:** Displays live JSON events pushed via `POST /api/v1/ingest/webhook` or received via `SyslogUDPReceiver`.

### 5. Benchmark & Adversary Emulation (`🧪 Benchmark & Emulation`)
Run automated detection health checks directly from the sidebar:
* **Run Quantitative Benchmark:** Evaluates IOC Precision/Recall/F1, Hybrid RAG ATT&CK TTP Recall, Causality Fidelity, and pipeline latency across multi-domain attack scenarios.
* **Run Closed-Loop Adversary Emulation:** Generates synthetic telemetry for 5 ATT&CK techniques, synthesizes containment Sigma rules + blocklists, and validates rule hits upon replay.

---

## REST API Reference (`http://localhost:8000`)

Interactive OpenAPI documentation is available at `http://localhost:8000/docs`.

### Submit Artifacts for Asynchronous Triage
```bash
curl -X POST "http://localhost:8000/api/v1/analyze" \
  -F "files=@demo_data/phishing_attack.eml" \
  -F "files=@demo_data/lateral_movement.pcap" \
  -F "files=@demo_data/security_log.evtx" \
  -F "llm_model=llama3.1"
```

Response:
```json
{
  "status": "Analysis Started",
  "case_id": "3c72cfd8-9228-4fee-86ed-dcba65ccbdca"
}
```

### Retrieve Cases & Run Diagnostics
```bash
# List all cases
curl http://localhost:8000/api/v1/cases

# Fetch complete case JSON (artifacts, summaries, timeline, report, STIX inputs)
curl http://localhost:8000/api/v1/cases/3c72cfd8-9228-4fee-86ed-dcba65ccbdca

# Retrieve recent live webhook & syslog telemetry
curl http://localhost:8000/api/v1/live/telemetry

# Trigger live host telemetry scrape
curl -X POST "http://localhost:8000/api/v1/live/scrape?auto_investigate=false"

# Push SIEM/EDR alert webhook
curl -X POST "http://localhost:8000/api/v1/ingest/webhook" \
  -H "Content-Type: application/json" \
  -d '{"host":"prod-web-01","user":"ops","message":"sudo: ops : COMMAND=/bin/bash -i"}'

# Trigger watch-folder scan
curl -X POST "http://localhost:8000/api/v1/live/watch-scan?watch_dir=watch_drop"

# Run multi-domain detection benchmark
curl "http://localhost:8000/api/v1/benchmark?use_rag=true"

# Run closed-loop Sigma containment verification
curl http://localhost:8000/api/v1/emulation

# Service health check
curl http://localhost:8000/health
```

---

## Model Context Protocol (MCP) Server

SENTINEL implements a zero-dependency JSON-RPC 2.0 MCP server (`src/mcp_server.py`) over standard input/output so external AI assistants and automation runners can query SENTINEL safely.

### Client Configuration Example
```json
{
  "mcpServers": {
    "sentinel-dfir": {
      "command": "/opt/sentinel/venv/bin/python",
      "args": ["-m", "src.mcp_server"],
      "cwd": "/opt/sentinel",
      "env": {
        "SENTINEL_AIRGAPPED": "1"
      }
    }
  }
}
```

### Exposed Tools & Resources
* **Tools:** `parse_forensic_file`, `scrape_live_host`, `lookup_mitre_attack`, `decode_obfuscated_payload`, `calculate_shannon_entropy`, `classify_network_indicator`, `extract_iocs_from_text`, `list_forensic_cases`, `get_forensic_case`
* **Resources:** `sentinel://cases`, `sentinel://rules/sigma`

---

## CLI Utilities

```bash
# Headless end-to-end pipeline test writing to demo_output.md
python run_demo.py

# Quantitative multi-domain benchmark output (JSON)
python -m src.eval.benchmark

# Closed-loop adversary emulation output (JSON)
python -m src.eval.adversary_emulation

# Full test suite
pytest -v
```
