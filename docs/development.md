# Developer & Contributing Guide

SENTINEL is built around clean module boundaries so engineers can add detection rules, log/cloud collectors, forensic parsers, MCP tools, or LangGraph nodes cleanly.

---

## Codebase Map

```
frontend/src/
├── App.tsx                       # Main 5-view SOC Command Center shell & Investigation Desk tabs
├── api.ts                        # Relative /api/v1 REST client (multipart SSH upload, Cloud SSO, cases)
├── types.ts                      # TypeScript schemas matching FastAPI responses
└── components/
    ├── AttackGraphView.tsx       # Interactive HTML5 canvas relationship graph
    ├── BenchmarkEmulationView.tsx# Benchmark & closed-loop emulation UI
    ├── InvestigationResults.tsx  # 9-tab investigation dashboard + STIX export
    ├── LiveCollectorView.tsx     # Live host scraper, watch-folder & webhook UI
    ├── RemoteAcquisitionPanel.tsx# Remote SSH Collector & 4-Cloud SSO Connector forms
    └── TimelineChartView.tsx     # Chronological artifact swimlane

src/
├── agent/
│   ├── graph.py                  # LangGraph DAG compiler and routing edges
│   ├── nodes.py                  # Parser, domain specialists, correlation, SOAR, hunting, ticketing
│   ├── state.py                  # AgentState TypedDict schema
│   └── tools.py                  # Decoders, entropy scoring, WHOIS lookup, IOC regex & MITRE tool
├── collectors/
│   ├── cloud_collector.py        # AWS SigV4, Azure Monitor, GCP Logging v2, and OCI Sig v1 collectors
│   ├── cloud_sso.py              # Local SSO session discovery & AWS/Azure/GCP Device-Code SSO flows
│   ├── host_scraper.py           # Cross-platform process, socket (lsof/netstat), and auth log scraper
│   ├── live_ingest.py            # Webhook normalizer, ring buffer, and Syslog UDP receiver
│   ├── ssh_collector.py          # Read-only Paramiko SSH telemetry acquisition & ss/netstat parsing
│   └── watch_folder.py           # SHA-256 deduplicated drop-folder poller & CLI daemon
├── db/
│   └── case_manager.py           # SQLite persistence layer with automatic schema migration
├── enrichment/
│   └── threat_intel.py           # Optional VirusTotal & AbuseIPDB API clients
├── eval/
│   ├── adversary_emulation.py    # Closed-loop Sigma containment verification harness
│   ├── benchmark.py              # Multi-domain precision/recall/latency evaluator
│   └── metrics.py                # PRF & causality scoring utilities
├── kb/
│   ├── ingest_mitre.py           # MITRE ATT&CK STIX 2.1 embedding ingestion script
│   └── retriever.py              # Cached ChromaDB vector similarity search
├── parsers/
│   ├── cloud_parser.py           # AWS CloudTrail, Azure Activity, GCP Audit & OCI Audit normalizer
│   ├── eml_parser.py             # RFC 5322 email & phishing parser
│   ├── evtx_parser.py            # Windows EVTX XML parser
│   ├── linux_parser.py           # Linux auditd & syslog/auth.log parser (`parse_linux_log_text`)
│   ├── mem_parser.py             # Volatility 3 RAM plugin wrapper
│   ├── pcap_parser.py            # Streaming Scapy PCAP/PCAPNG & DNS entropy parser
│   ├── sigma_scanner.py          # YAML Sigma rule evaluator (6 rules under rules/sigma/)
│   └── yara_scanner.py           # Compiled YARA signature scanner (3 files under rules/yara/)
├── reporting/
│   ├── graph_viz.py              # Relationship graph builder
│   ├── stix_exporter.py          # OASIS STIX 2.1 bundle exporter
│   └── timeline_viz.py           # Timeline helpers
├── api.py                        # FastAPI REST backend service
├── ui_server.py                  # React dist static server & /api reverse proxy (:8501)
├── app.py                        # Legacy Streamlit fallback UI
├── mcp_server.py                 # JSON-RPC 2.0 MCP stdio server
└── schema.py                     # ForensicArtifact model & UTC ISO timestamp helpers
```

---

## Adding Custom Detection Rules

In Docker Compose, `./rules` is mounted read-only at `/app/rules:ro`. Restart containers (`docker compose restart`) after editing rules.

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
Drop `.yml` or `.yaml` files into `rules/sigma/`. The scanner supports field modifiers (`|contains`, `|startswith`, `|endswith`, `|re`), lists of patterns, and `1 of` / `all of` conditions across Windows, Linux, Multi-Cloud, Host, and DNS telemetry.

---

## Writing a New Forensic Parser

1. Add a parser module under `src/parsers/` returning `list[ForensicArtifact]` using `utc_now_iso()` from `src.schema`.
2. Register the file extension routing in:
   * `parser_node()` in `src/agent/nodes.py`
   * `_parse_any_file()` in `src/mcp_server.py`
   * Accepted extensions list in `frontend/src/App.tsx`
3. Add deterministic mocked/fixture unit tests in `tests/`.

---

## Running Tests & Building UI

```bash
# Run full test suite inside Docker
docker exec sentinel_api pytest -v

# Run parser coverage inside Docker
docker exec sentinel_api pytest --cov=src.parsers tests/

# Rebuild & verify production React bundle locally
cd frontend && npx tsc --noEmit && npm run build

# Validate and rebuild MkDocs documentation site
docker run --rm -v "$(pwd):/docs" python:3.11-slim \
  sh -c "pip install -q mkdocs-material && cd /docs && mkdocs build --strict"
```
