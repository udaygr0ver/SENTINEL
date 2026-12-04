# Developer & Contributing Guide

SENTINEL is built around clean module boundaries so security engineers can drop in new detection rules, write custom log parsers, add MCP tools, or extend LangGraph agents cleanly.

---

## Codebase Map

```
src/
├── agent/
│   ├── graph.py          # LangGraph DAG compiler and routing edges
│   ├── nodes.py          # Parser, domain specialists, correlation, SOAR, hunting, ticketing
│   ├── state.py          # AgentState TypedDict schema
│   └── tools.py          # Decoders, entropy scoring, WHOIS lookup, IOC regex & MITRE tool
├── collectors/
│   ├── host_scraper.py   # Live OS process, socket (lsof/netstat), and auth log scraper
│   ├── live_ingest.py    # Webhook normalizer, ring buffer, and Syslog UDP receiver
│   └── watch_folder.py   # SHA-256 deduplicated drop-folder poller & CLI daemon
├── db/
│   └── case_manager.py   # SQLite persistence layer with automatic schema migration
├── enrichment/
│   └── threat_intel.py   # Optional VirusTotal & AbuseIPDB API clients
├── eval/
│   ├── adversary_emulation.py # Closed-loop Sigma containment verification harness
│   ├── benchmark.py      # Multi-domain precision/recall/latency evaluator
│   └── metrics.py        # PRF & causality scoring utilities
├── kb/
│   ├── ingest_mitre.py   # MITRE ATT&CK STIX 2.1 embedding ingestion script
│   └── retriever.py      # Cached ChromaDB vector similarity search
├── parsers/
│   ├── cloud_parser.py   # AWS CloudTrail & Azure Activity Log parser
│   ├── eml_parser.py     # RFC 5322 email & phishing parser
│   ├── evtx_parser.py    # Windows EVTX XML parser
│   ├── linux_parser.py   # Linux auditd & syslog/auth.log parser
│   ├── mem_parser.py     # Volatility 3 RAM plugin wrapper
│   ├── pcap_parser.py    # Streaming Scapy PCAP/PCAPNG & DNS entropy parser
│   ├── sigma_scanner.py  # YAML Sigma rule evaluator (modifiers & boolean conditions)
│   └── yara_scanner.py   # Compiled YARA signature scanner
├── reporting/
│   ├── graph_viz.py      # Vis.js attack relationship graph builder
│   ├── stix_exporter.py  # OASIS STIX 2.1 bundle exporter
│   └── timeline_viz.py   # Plotly chronological scatter chart builder
├── api.py                # FastAPI REST service
├── app.py                # Streamlit SOC web console
├── mcp_server.py         # JSON-RPC 2.0 MCP stdio server
└── schema.py             # ForensicArtifact model & UTC ISO timestamp helpers
```

---

## Adding Custom Detection Rules

When deploying with Docker Compose, `./rules` is mounted read-only at `/app/rules:ro`. Restart the stack (`docker compose restart`) after adding rules.

### 1. YARA Rules (`rules/yara/`)
Drop `.yar` or `.yara` files into `rules/yara/`:

```yara
rule Suspicious_Powershell_Dropper {
    meta:
        description = "Detects hidden PowerShell download cradles"
        author = "SOC Engineering"
        mitre = "T1059.001"
    strings:
        $c1 = "Net.WebClient" ascii nocase
        $c2 = "DownloadString" ascii nocase
        $c3 = "IEX" ascii nocase
    condition:
        all of them
}
```

### 2. Sigma Rules (`rules/sigma/`)
Drop `.yml` or `.yaml` files into `rules/sigma/`. The scanner supports field modifiers (`|contains`, `|startswith`, `|endswith`, `|re`), lists of patterns, and `1 of` / `all of` conditions across Windows, Linux, Cloud, and DNS telemetry:

```yaml
title: Kubernetes Exec Into Pod Container
id: f7c12d31-8b42-4e21-9c01-1234567890ab
status: experimental
author: SOC Engineering
tags:
    - attack.t1609
logsource:
    product: linux
    category: process_creation
detection:
    selection:
        Details|contains:
            - 'kubectl exec'
            - 'pods/exec'
    condition: selection
level: high
```

---

## Writing a New Forensic Parser

1. Add a parser module under `src/parsers/` returning `list[ForensicArtifact]` and using `utc_now_iso()` from `src.schema`:

```python
# src/parsers/k8s_audit_parser.py
from __future__ import annotations

import json
from src.schema import ForensicArtifact, utc_now_iso


def parse_k8s_audit(file_path: str) -> list[ForensicArtifact]:
    artifacts: list[ForensicArtifact] = []
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            event = json.loads(line)
            if event.get("verb") in ("create", "exec"):
                artifacts.append(
                    ForensicArtifact(
                        timestamp=event.get("requestReceivedTimestamp") or utc_now_iso(),
                        source_type="K8S_AUDIT",
                        host="k8s-apiserver",
                        user=(event.get("user") or {}).get("username", "UNKNOWN"),
                        details=f"Verb={event.get('verb')} URI={event.get('requestURI')}",
                        ioc_detected=(event.get("sourceIPs") or [None])[0],
                    )
                )
    return artifacts
```

2. Register the file extension routing in:
   * `parser_node()` in `src/agent/nodes.py`
   * `_parse_any_file()` in `src/mcp_server.py`
   * `st.file_uploader(type=[...])` in `src/app.py`

3. Add mocked/fixture unit tests in `tests/` so CI passes deterministically without external services.

---

## Adding Tools & Agents

* **Adding an Agent Tool:** Define a `@tool` function in `src/agent/tools.py`, append it to `FORENSIC_TOOLS`, and bind it in `invoke_with_tools(...)` for the relevant analyst node.
* **Adding an MCP Tool:** Register its JSON Schema in `MCP_TOOLS` and route execution inside `_execute_tool()` in `src/mcp_server.py`.
* **Adding a Graph Node:** Update `AgentState` in `src/agent/state.py`, implement the node in `src/agent/nodes.py`, wire its edges in `src/agent/graph.py`, and add state tracking in `src/app.py` and `src/api.py`.

---

## Running Tests & Documentation Locally

```bash
# Run full unit & integration test suite
pytest -v

# Run parser coverage report
PYTHONPATH=. pytest --cov=src.parsers tests/

# Validate documentation links & build static MkDocs site
mkdocs build --strict

# Live-reload local docs preview
mkdocs serve
```
