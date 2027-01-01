# Developer & Contributing Guide

SENTINEL is built around clean module boundaries so engineers can add detection rules, log/cloud collectors, forensic parsers, MCP tools, or LangGraph nodes cleanly.

---

## Codebase Map

```
frontend/src/
├── App.tsx                       # Main 5-view SOC Command Center, Cmd/Ctrl+K Command Palette, RBAC auth input & Case History management
├── api.ts                        # Relative /api/v1 REST client (SSH/WinRM, Cloud SSO, Copilot, SOAR, live escalation, schedules, audit, jobs)
├── types.ts                      # TypeScript schemas matching FastAPI responses
└── components/
    ├── AttackGraphView.tsx       # Interactive HTML5 canvas relationship graph with semantic edge filters & SVG export
    ├── AttckMatrixView.tsx       # Responsive MITRE ATT&CK Enterprise coverage matrix, KB drilldown & Navigator export
    ├── BenchmarkEmulationView.tsx# Benchmark & closed-loop emulation UI
    ├── InvestigationResults.tsx  # 11-tab investigation dashboard, Copilot, HitL SOAR/SSH dispatch & Printable HTML/STIX/SARIF export
    ├── LiveCollectorView.tsx     # Live host scraper + forwarder command, watch-folder, SQLite buffer, Burst Auto-Escalation & Scheduled Polls UI
    ├── RemoteAcquisitionPanel.tsx# Remote SSH/WinRM Collector (Single & Batch) & 4-Cloud SSO Connector forms
    └── TimelineChartView.tsx     # Chronological artifact swimlane

scripts/                          # Installers, sentinel_forwarder.py (HMAC webhook agent), sentinel_backup.py (WAL backup CLI)
monitoring/                       # Prometheus scrape config & pre-provisioned Grafana SOC dashboard (`--profile monitoring`)

src/
├── agent/
│   ├── copilot.py                # Grounded per-case Ask SENTINEL Copilot Q&A over ranked evidence
│   ├── graph.py                  # LangGraph DAG compiler and routing edges
│   ├── nodes.py                  # Parser, domain specialists, correlation, SOAR, hunting, ticketing
│   ├── state.py                  # AgentState TypedDict schema
│   └── tools.py                  # Decoders, entropy scoring, WHOIS lookup, IOC regex & MITRE tool
├── collectors/
│   ├── cloud_collector.py        # AWS SigV4, Azure Monitor, GCP Logging v2, and OCI Sig v1 collectors
│   ├── cloud_sso.py              # Local SSO session discovery & AWS/Azure/GCP Device-Code SSO flows
│   ├── host_scraper.py           # Cross-platform process, socket, auth log scraper & shared Windows parsers
│   ├── live_ingest.py            # Webhook normalizer, CEF/LEEF parser, SQLite live_events + burst escalation, Syslog UDP (`:5140`) & TCP (`:5141`)
│   ├── scheduler.py              # Persistent SQLite ScheduleMonitor, pause/resume & webhook alert notifications
│   ├── ssh_collector.py          # Single & parallel batch Paramiko SSH acquisition, verified containment, SHA-256 pinning & RejectPolicy
│   ├── watch_folder.py           # SHA-256 deduplicated drop-folder poller & CLI daemon
│   └── winrm_collector.py        # Agentless Windows WinRM WS-Management SOAP telemetry collector
├── db/
│   ├── allowlist.py              # SQLite organization false-positive allowlist matching & alert filtering
│   ├── audit_auth.py             # Immutable SQLite audit_logs & optional SENTINEL_API_KEY/AUTH_TOKENS RBAC
│   └── case_manager.py           # SQLite persistence layer with severity scoring, snapshot diffing, IOC pivot search, analytics & cleanup
├── enrichment/
│   └── threat_intel.py           # SQLite TTL-cached VT/AbuseIPDB clients & air-gapped offline threat feeds
├── eval/
│   ├── adversary_emulation.py    # Closed-loop Sigma containment verification harness
│   ├── benchmark.py              # 6-scenario multi-domain precision/recall/latency evaluator
│   └── metrics.py                # PRF & causality scoring utilities
├── kb/
│   ├── ingest_mitre.py           # MITRE ATT&CK STIX 2.1 multi-entity ingestion (Techniques, Groups, Software, Mitigations)
│   └── retriever.py              # Cached ChromaDB vector similarity search with category filtering
├── parsers/
│   ├── archive_parser.py         # Safe ZIP bundle unpacker, CSV parser & shared file-type dispatcher
│   ├── binary_parser.py          # Static PE/ELF/Mach-O binary triage (hashes, section entropy, imports, C2 strings)
│   ├── cloud_parser.py           # AWS CloudTrail, Azure Activity, GCP Audit & OCI Audit normalizer
│   ├── eml_parser.py             # RFC 5322 email, spoofing, deceptive HTML links & SHA-256/MD5 parser
│   ├── enterprise_parser.py      # Kubernetes Audit, Zeek JSON, Suricata EVE, osquery & Okta/M365/GitHub IdP normalizers
│   ├── evtx_parser.py            # Windows Security, PowerShell & Sysmon EVTX XML parser
│   ├── history_parser.py         # Read-only Chrome/Edge/Firefox SQLite browser history & zsh/bash shell history parsers
│   ├── linux_parser.py           # Linux auditd & syslog/auth.log parser (`parse_linux_log_text`)
│   ├── mem_parser.py             # Volatility 3 Windows & Linux RAM plugin wrapper + bounded YARA dump scanner
│   ├── pcap_parser.py            # Streaming Scapy PCAP/PCAPNG, TLS SNI/JA3/JA3S, HTTP dropper carving, lateral port & C2 jitter parser
│   ├── sigma_scanner.py          # YAML Sigma evaluator (built-in + writable data/custom_rules/sigma/) + one-click Sigma rule synthesizer
│   └── yara_scanner.py           # File & in-memory YARA scanner (built-in + writable data/custom_rules/yara/)
├── reporting/
│   ├── custody_exporter.py       # Chain-of-Custody ZIP & SARIF exporter (redacted PII/secret sanitization, ingest SHA-256 table, MANIFEST.sha256 & HMAC MANIFEST.sig)
│   ├── graph_analytics.py        # Entity graph Brandes betweenness centrality & multi-hop lateral movement path detector
│   ├── graph_viz.py              # Relationship graph builder (legacy Streamlit)
│   ├── soar_dispatcher.py        # HitL SOAR webhook (Jira/Slack/Teams/TheHive) & allowlist-guarded remote SSH containment dispatcher
│   ├── stix_exporter.py          # OASIS STIX 2.1 bundle (`indicator`/`attack-pattern`/`relationship`) & TAXII 2.1 feed exporter
│   └── timeline_viz.py           # Timeline helpers
├── api.py                        # FastAPI REST/SSE/TAXII/Prometheus/HTTP-MCP backend (RBAC, rate/upload limits, rule studio)
├── ui_server.py                  # Production SPA static server & SSE/TAXII/Metrics/API reverse proxy (:8501)
├── worker.py                     # Persistent SQLite job queue consumer (`--profile worker`)
├── app.py                        # Legacy Streamlit fallback UI
├── mcp_server.py                 # JSON-RPC 2.0 MCP stdio & HTTP handler (12 tools, 3 resources)
└── schema.py                     # ForensicArtifact model, SUPPORTED_FORENSIC_EXTENSIONS, UTC helpers & custom rule dirs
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
   * `SUPPORTED_FORENSIC_EXTENSIONS` in `src/schema.py` and `parse_forensic_path()` in `src/parsers/archive_parser.py` (shared by `nodes.py`, ZIP unpacking, `watch_folder.py`, and `mcp_server.py`)
   * Accepted extensions list in `frontend/src/App.tsx`
3. Add deterministic mocked/fixture unit tests in `tests/`.

---

## Running Tests & Building UI

```bash
# Run full backend test suite inside Docker
docker exec sentinel_api pytest -v

# Run parser coverage inside Docker
docker exec sentinel_api pytest --cov=src.parsers tests/

# Rebuild, typecheck & run Node unit tests for React UI
cd frontend && npm test && npm run build

# Validate and rebuild MkDocs documentation site
docker run --rm -v "$(pwd):/docs" python:3.11-slim \
  sh -c "pip install -q mkdocs-material && cd /docs && mkdocs build --strict"
```
