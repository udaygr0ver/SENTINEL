# Student–Mentor Email Communication Log

**Project Title:** AI-Driven Digital Forensics & Incident Response Agent (`SENTINEL`)  
**Institution:** School of Computer Science, University of Petroleum & Energy Studies (UPES), Dehradun  
**Specialization:** B.Tech. CSE (Cyber Security & Forensics)  
**Project Period:** August 2026 – December 2026  

**Project Team:**

- **Uday Grover** (Roll No. `500121185`) — `Uday.121185@stu.upes.ac.in` *(Team Lead & Architecture)*
- **Bhumi Chhabra** (Roll No. `500125959`) — `Bhumi.125959@stu.upes.ac.in`
- **Sanskriti Negi** (Roll No. `500119733`) — `Sanskriti.119733@stu.upes.ac.in`
- **Kuldhwaj Singh** (Roll No. `500123592`) — *B.Tech CSE (Cyber Security & Forensics)*

**Faculty Project Mentor:** **Narendra Sharma** — `narendra.sharma@ddn.upes.ac.in` *(School of Computer Science, UPES, Dehradun)*

> **Alignment Note:** Milestone dates, technical progress, commit references, and quantitative metrics documented in this communication log follow the verified SENTINEL repository development timeline (`10 Aug 2026 – 07 Dec 2026`) and End-Term PERT Schedule (`P1–P7`).

---

## Summary Table of Mentor Interactions

| Log # | Date | PERT Phase | Coordination Topic | Key Outcome / Mentor Directive |
| :--- | :--- | :--- | :--- | :--- |
| **01** | 10 Aug 2026 | P1: Foundation | Topic Approval & Threat Model | Approved privacy-first air-gapped DFIR focus; instructed schema-first parsing before LLM prompting |
| **02** | 22 Aug 2026 | P1: Foundation | Multi-Domain Parsers & Initial Graph | Reviewed EVTX/PCAP/RAM parsers + ChromaDB RAG; recommended adding YARA/Sigma rules |
| **03** | 28 Aug 2026 | P2: Core Platform | Multi-Agent Split & Rule Guardrails | Approved domain-analyst fan-out/fan-in + SOAR/STIX/dashboard; flagged UTC timeline alignment |
| **04** | 14 Oct 2026 | P3: Midterm Review | Mid-Term Prototype Demo & Audit | Reviewed v2.0 demo & graph bug fixes; advised `O(1)` PCAP streaming + Linux/Cloud parsers |
| **05** | 28 Oct 2026 | P4: Scale & Breadth | Streaming PCAP, Sigma & Cloud Logs | Validated streaming memory bound & auditd/CloudTrail support; suggested bounded agent tool calling |
| **06** | 12 Nov 2026 | P5: Agentic Tooling | ReAct Tools, Decoder & MCP Server | Reviewed 4-layer Base64/UTF-16LE decoder & MCP server; asked for quantitative evaluation & safe replay |
| **07** | 30 Nov 2026 | P6: Evaluation | Benchmark & Adversary Emulation | Reviewed `1.00` IOC F1, `1.00` hybrid recall, `5/5` replay; directed honest scope disclosure & live collectors |
| **08** | 04 Dec 2026 | P7: Productionisation | Live Telemetry Scrapers & Docker v3.0 | Cleared live host scraper, webhook/watch-folder, Docker stack & `29/29` CI tests |
| **09** | 07 Dec 2026 | Final Sign-Off | End-Term Report, IEEE Paper & Viva | Reviewed final `.docx` report & UPES Overleaf `IEEEtran` manuscript; approved for final presentation |

---

## Detailed Chronological Email Threads

### Exchange 01 — Project Synopsis, Threat Model & Stack Sign-Off (P1: Foundation)

**From:** Uday Grover `<Uday.121185@stu.upes.ac.in>`  
**To:** Narendra Sharma `<narendra.sharma@ddn.upes.ac.in>`  
**Cc:** Bhumi Chhabra, Sanskriti Negi, Kuldhwaj Singh  
**Date:** Mon, 10 Aug 2026, 10:15 IST  
**Subject:** [Major Project] Synopsis Approval & Architecture Proposal – SENTINEL (Air-Gapped Multi-Agent DFIR)

Respected Sir,

Our B.Tech CSE (Cyber Security & Forensics) group would like to propose our major project titled **"SENTINEL: AI-Driven Digital Forensics & Incident Response Agent."**

**Problem & Motivation:** SOC Tier-2 analysts currently correlate raw `.evtx` logs, `.pcap` packet captures, and volatile RAM dumps manually across disconnected tools, while regulated environments (under GDPR, HIPAA, PCI-DSS, and legal privilege) prohibit uploading sensitive evidence containing cleartext credentials or PII to public cloud AI APIs.

**Proposed Stack:**

1. **Local Inference:** Llama 3.1 (8B) served locally via Ollama (`SENTINEL_AIRGAPPED=1`) with zero external egress.
2. **Orchestration & Knowledge Base:** LangGraph state machine backed by a local ChromaDB vector index of MITRE ATT&CK STIX 2.1 patterns.
3. **Ingestion:** Canonical `ForensicArtifact` schema normalizing Windows EVTX, PCAP, and Volatility 3 RAM images alongside OASIS STIX 2.1 bundle export.

We have initialized the project repository (`e47dd57`) and request your approval to proceed with the foundation phase.

Warm regards,  
Uday Grover (`500121185`), Bhumi Chhabra (`500125959`), Sanskriti Negi (`500119733`), Kuldhwaj Singh (`500123592`)  
School of Computer Science, UPES, Dehradun

---

**From:** Narendra Sharma `<narendra.sharma@ddn.upes.ac.in>`  
**To:** Uday Grover `<Uday.121185@stu.upes.ac.in>`  
**Cc:** Bhumi Chhabra, Sanskriti Negi, Kuldhwaj Singh  
**Date:** Mon, 10 Aug 2026, 16:40 IST  
**Subject:** Re: [Major Project] Synopsis Approval & Architecture Proposal – SENTINEL (Air-Gapped Multi-Agent DFIR)

Dear Team,

The problem statement is timely and well-aligned with practical SOC bottlenecks. You have approval to proceed under **Phase 1 (Foundation)**.

One important architectural caution before you write LLM prompts: **do not pass raw, unfiltered log dumps directly to an 8B model.** Local models hallucinate IP addresses and drop late-stage indicators when prompts bloat. Design a strict normalized artifact schema first, complete reliable parsers for your evidence types, and keep external threat intelligence calls strictly opt-in so your air-gap claim remains verifiable.

Please share your first working parser + ChromaDB RAG prototype in two weeks.

Regards,  
Narendra Sharma  
School of Computer Science, UPES, Dehradun

---

### Exchange 02 — Parsers, ChromaDB RAG & Initial LangGraph Review (P1 Completion)

**From:** Uday Grover `<Uday.121185@stu.upes.ac.in>`  
**To:** Narendra Sharma `<narendra.sharma@ddn.upes.ac.in>`  
**Cc:** Bhumi Chhabra, Sanskriti Negi, Kuldhwaj Singh  
**Date:** Sat, 22 Aug 2026, 18:20 IST  
**Subject:** [SENTINEL Update #1] Normalized Parsers, ChromaDB ATT&CK Store & STIX 2.1 Exporter Complete

Respected Sir,

Following your guidance, we have completed the Phase 1 deliverables:

- Defined the Pydantic `ForensicArtifact` schema (`timestamp`, `source_type`, `host`, `user`, `details`, `ioc_detected`) and evidence downloader (`2249458`).
- Implemented baseline parsers for `.evtx`, `.pcap`, and Volatility 3 memory images (`windows.pslist`, `windows.netscan`, `windows.malfind`) (`89a79db`).
- Indexed MITRE ATT&CK STIX 2.1 Enterprise techniques in ChromaDB using `all-MiniLM-L6-v2` embeddings (`cee6ba7`).
- Built the initial LangGraph workflow and OASIS STIX 2.1 bundle generator (`366ea66`, `e749f3a`).

We now plan to wrap this into a Streamlit console and add signature matching. Kindly advise if any adjustments are needed before Phase 2.

Regards,  
Uday Grover (on behalf of Team SENTINEL)

---

**From:** Narendra Sharma `<narendra.sharma@ddn.upes.ac.in>`  
**To:** Uday Grover `<Uday.121185@stu.upes.ac.in>`  
**Cc:** Bhumi Chhabra, Sanskriti Negi, Kuldhwaj Singh  
**Date:** Mon, 24 Aug 2026, 11:05 IST  
**Subject:** Re: [SENTINEL Update #1] Normalized Parsers, ChromaDB ATT&CK Store & STIX 2.1 Exporter Complete

Dear Team,

Good progress on normalizing multi-format forensic records and exporting STIX 2.1 bundles.

For **Phase 2**, address two key engineering gaps:

1. **Determinism Before Probability:** Relying solely on semantic embeddings or LLM inference can miss explicit indicators like Mimikatz strings or encoded PowerShell commands. Add **YARA** file scanning and **Sigma** log rule matching *upstream* of LLM invocation so deterministic detections become non-negotiable inputs to the agents.
2. **Domain Specialization & Testing:** Split the monolithic summarization node into separate domain analysts (Endpoint, Network, Memory) so each agent receives a compact domain slice, and set up automated `pytest` checks early.

Regards,  
Narendra Sharma

---

### Exchange 03 — Multi-Agent Refactor, YARA/Sigma Guardrails, Dashboard & SOAR (P2: Core Platform)

**From:** Uday Grover `<Uday.121185@stu.upes.ac.in>`  
**To:** Narendra Sharma `<narendra.sharma@ddn.upes.ac.in>`  
**Cc:** Bhumi Chhabra, Sanskriti Negi, Kuldhwaj Singh  
**Date:** Fri, 28 Aug 2026, 20:10 IST  
**Subject:** [SENTINEL Update #2] Multi-Agent Fan-Out Architecture, YARA/Sigma, Dashboard, SOAR & REST API

Respected Sir,

We have implemented all architectural recommendations from Phase 2:

- **Deterministic Engines:** Added YARA signatures (`baseline.yar`, `lateral_movement.yar`, `ransomware.yar`) and an in-memory Sigma evaluator, plus Shannon entropy scoring (`H > 4.5` or length `> 60`) for DNS tunneling and 5-flow clustering for C2 beaconing (`ed6a3c3`, `80f1368`, `9b4502d`).
- **Multi-Agent Refactor:** Migrated to a parallel fan-out / fan-in LangGraph pipeline covering Endpoint, Network, Memory, and a newly added Email (`.eml` SPF/DKIM) analyst (`8fb7e3f`, `7bf04ae`).
- **Closed-Loop Response & UI:** Built the Streamlit SOC console with Vis.js attack graph and Plotly Gantt timeline, SQLite persistent case storage, FastAPI service separation, automated SOAR commands (`netsh`/`iptables`/EDR payloads), Splunk SPL / Sentinel KQL hunts, and Jira JSON generation. Added `pytest` + GitHub Actions CI.

We are now stabilizing runtime packaging and bug fixes ahead of the Mid-Term review.

Regards,  
Team SENTINEL

---

**From:** Narendra Sharma `<narendra.sharma@ddn.upes.ac.in>`  
**To:** Uday Grover `<Uday.121185@stu.upes.ac.in>`  
**Cc:** Bhumi Chhabra, Sanskriti Negi, Kuldhwaj Singh  
**Date:** Mon, 31 Aug 2026, 12:15 IST  
**Subject:** Re: [SENTINEL Update #2] Multi-Agent Fan-Out Architecture, YARA/Sigma, Dashboard, SOAR & REST API

Dear Team,

Impressive sprint covering SOAR generation, email forensics, and CI tests. Ahead of the Mid-Term evaluation:

1. Build a **one-command headless demo harness** (`run_demo.py`) using reproducible multi-domain evidence files (email + PCAP + EVTX) so we can verify end-to-end execution reliably without flaky UI setup during evaluation.
2. Verify all UI graph visualizations for duplicate-edge crashes or layout overlaps before submission.

Best,  
Narendra Sharma

---

### Exchange 04 — Mid-Term Hardening, Bug Fixes & Post-Midterm Action Items (P3: Midterm Review)

**From:** Uday Grover `<Uday.121185@stu.upes.ac.in>`  
**To:** Narendra Sharma `<narendra.sharma@ddn.upes.ac.in>`  
**Cc:** Bhumi Chhabra, Sanskriti Negi, Kuldhwaj Singh  
**Date:** Wed, 14 Oct 2026, 17:45 IST  
**Subject:** [SENTINEL Mid-Term Submission] Dashboard Hardening, End-to-End Demo Suite & v2.0 Docs

Respected Sir,

Ahead of and following our Mid-Term walkthrough, we completed UI hardening and resolved several stability bugs:

- Overhauled the SOC console UI and added `run_demo.py` verifying 18 multi-source artifacts (`phishing_attack.eml`, `lateral_movement.pcap`, `security_log.evtx`) end-to-end (`9308eb7`).
- Fixed Python import path ordering (`354161d` preventing `ModuleNotFoundError`), resolved `Edge.target` `AttributeError` via Vis.js edge deduplication (`6916dd3`), and eliminated overlapping labels (`daf7e75`).
- Published v2.0 architecture documentation (`8130b65`).

Please share your written Mid-Term feedback so we can prioritize Phase 4 targets.

Regards,  
Team SENTINEL

---

**From:** Narendra Sharma `<narendra.sharma@ddn.upes.ac.in>`  
**To:** Uday Grover `<Uday.121185@stu.upes.ac.in>`  
**Cc:** Bhumi Chhabra, Sanskriti Negi, Kuldhwaj Singh  
**Date:** Fri, 16 Oct 2026, 14:20 IST  
**Subject:** Re: [SENTINEL Mid-Term Submission] Dashboard Hardening, End-to-End Demo Suite & v2.0 Docs

Dear Team,

Your Mid-Term demonstration ran cleanly, and the deterministic detections anchoring the narrative work well. For **End-Term differentiation (Phases 3–5)**, address three scalability and forensic gaps:

1. **Uniform Timestamps:** Different OS logs emit local offsets vs. epoch values; enforce strict **UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`)** across all parsers so cross-domain timelines never drift.
2. **Memory Scalability (`pcap_parser.py`):** Loading entire PCAPs into memory via `rdpcap` fails on multi-gigabyte enterprise captures. Rewrite the PCAP extractor using **`O(1)`-memory streaming (`PcapReader`/`PcapNgReader`)**.
3. **Broader Telemetry:** Windows + Email alone is narrow; add **Linux (`auditd`/`syslog`)** and **Cloud (`AWS CloudTrail`/`Azure Activity`)** parsers plus stronger Sigma modifier support.

Regards,  
Narendra Sharma

---

### Exchange 05 — UTC Standardization, Streaming PCAP & Linux/Cloud Telemetry (P3–P4 Completion)

**From:** Uday Grover `<Uday.121185@stu.upes.ac.in>`  
**To:** Narendra Sharma `<narendra.sharma@ddn.upes.ac.in>`  
**Cc:** Bhumi Chhabra, Sanskriti Negi, Kuldhwaj Singh  
**Date:** Wed, 28 Oct 2026, 19:30 IST  
**Subject:** [SENTINEL Update #4] UTC Standardization, O(1) Streaming PCAP & Linux/Cloud Parsers Ready

Respected Sir,

We have addressed all three Mid-Term review action items:

- Standardized all extractors around centralized `utc_now_iso` and `unix_to_iso` helpers (`7061c9c`).
- Replaced `rdpcap` with constant-memory Scapy streaming readers (`PcapReader` / `PcapNgReader`) and upgraded the Sigma evaluator to support `|contains`, `|startswith`, `|endswith`, `|re`, disjunction lists, and logsource filtering (`0b0f94d`).
- Added `linux_parser.py` (hex-decoding `auditd PROCTITLE/EXECVE`, interactive `sudo` escalation, `≥ 5` failed SSH burst detection) and `cloud_parser.py` (`AWS CloudTrail CreateAccessKey/StopLogging` & `Azure Activity Logs`) (`0f275f0`).

Our next sprint focuses on equipping domain analysts with active forensic tool calling.

Regards,  
Team SENTINEL

---

**From:** Narendra Sharma `<narendra.sharma@ddn.upes.ac.in>`  
**To:** Uday Grover `<Uday.121185@stu.upes.ac.in>`  
**Cc:** Bhumi Chhabra, Sanskriti Negi, Kuldhwaj Singh  
**Date:** Fri, 30 Oct 2026, 10:50 IST  
**Subject:** Re: [SENTINEL Update #4] UTC Standardization, O(1) Streaming PCAP & Linux/Cloud Parsers Ready

Dear Team,

Excellent turnaround on `O(1)` PCAP streaming and multi-cloud logs.

As you build **Phase 5 (Agentic Tooling)**:

- Keep ReAct tool loops strictly **bounded** (e.g., max 3 rounds) and implement graceful fallback for quantized local models that may fail schema-based tool calls.
- Ensure obfuscated commands (e.g., PowerShell `-EncodedCommand` UTF-16LE Base64) are also decoded deterministically *before* prompting, not left solely to runtime agent guesses.
- Explore exposing your deterministic extractors via the open **Model Context Protocol (MCP)** so external air-gapped clients can reuse SENTINEL safely.

Regards,  
Narendra Sharma

---

### Exchange 06 — Recursive Pre-Decoding, ReAct Tools & MCP Server (P5 Completion)

**From:** Uday Grover `<Uday.121185@stu.upes.ac.in>`  
**To:** Narendra Sharma `<narendra.sharma@ddn.upes.ac.in>`  
**Cc:** Bhumi Chhabra, Sanskriti Negi, Kuldhwaj Singh  
**Date:** Thu, 12 Nov 2026, 16:00 IST  
**Subject:** [SENTINEL Update #5] 4-Layer Pre-Decoder, Bound Agent Tools & JSON-RPC 2.0 MCP Server

Respected Sir,

Phase 5 deliverables are now merged:

- Implemented recursive up-to-4-layer payload deobfuscation (`URL`, `Hex`, `Base64`, `Gzip`, `UTF-16LE` with printable-text guard) upstream of LLM prompting, plus 5 bound forensic tools (`lookup_mitre`, `decode_base64_payload`, 32-char sliding-window `calculate_entropy`, air-gapped `whois_dns_lookup`, `extract_iocs`) bounded to 3 rounds with plain-call fallback (`ef501a7`).
- Priority-budgeted each domain specialist prompt to the top 25 severity-ranked artifacts (`_prioritize_artifacts`) so benign noise cannot evict Sigma/YARA alerts.
- Implemented a zero-dependency **JSON-RPC 2.0 MCP server** (`python -m src.mcp_server`) exposing 9 tools and 2 resources (`sentinel://cases`, `sentinel://rules/sigma`) (`e30f00d`).

We are moving into quantitative benchmarking in Phase 6. What metrics should anchor our validation chapter and research paper?

Regards,  
Team SENTINEL

---

**From:** Narendra Sharma `<narendra.sharma@ddn.upes.ac.in>`  
**To:** Uday Grover `<Uday.121185@stu.upes.ac.in>`  
**Cc:** Bhumi Chhabra, Sanskriti Negi, Kuldhwaj Singh  
**Date:** Fri, 13 Nov 2026, 15:15 IST  
**Subject:** Re: [SENTINEL Update #5] 4-Layer Pre-Decoder, Bound Agent Tools & JSON-RPC 2.0 MCP Server

Dear Team,

You need objective, repeatable numbers rather than screenshots alone. For **Phase 6 (Evaluation)**:

1. Build an automated benchmark measuring **IOC Precision, Recall, F1**, **chronological causality stage fidelity**, **latency**, and an ablation comparing **Sigma-only vs. Hybrid Sigma + ChromaDB RAG ATT&CK recall** across multi-domain attack scenarios.
2. Add a **safe closed-loop verification harness**: synthesize attack telemetry, auto-generate Sigma containment rules from extracted IOCs, and replay the telemetry against your generated rules to verify defensive closure without mutating the live host.

Regards,  
Narendra Sharma

---

### Exchange 07 — Quantitative Benchmark & Closed-Loop Adversary Emulation Results (P6 Completion)

**From:** Uday Grover `<Uday.121185@stu.upes.ac.in>`  
**To:** Narendra Sharma `<narendra.sharma@ddn.upes.ac.in>`  
**Cc:** Bhumi Chhabra, Sanskriti Negi, Kuldhwaj Singh  
**Date:** Mon, 30 Nov 2026, 21:05 IST  
**Subject:** [SENTINEL Update #6] Reproducible Benchmark & Closed-Loop Adversary Emulation Verified

Respected Sir,

We have built and run both evaluation harnesses (`574e395`, `8bdb4ae`, `4d2ec77`):

- **4-Scenario Multi-Domain Benchmark (`python -m src.eval.benchmark`):**
  - *IOC Precision / Recall / F1:* `1.00` across all 4 scenarios (`BOTS Phish+DNS+PS`, `Linux SSH+Sudo`, `AWS CloudTrail`, `WMI+VSS`).
  - *Technique Recall Ablation:* Static Sigma alone recovered `0.50` on Scenario 1 (`0.88` aggregate mean) because no DNS-tunnel Sigma rule existed; enabling ChromaDB Hybrid RAG lifted recall to **`1.00`** across all scenarios.
  - *Chronological Causality Fidelity:* `1.00` across all 4 scenarios.
  - *Latency:* `6.3432 s` cold start (Sentence-BERT + Chroma index load) in Scenario 1, then **`26–65 ms`** cached (`1.6156 s` mean).
- **Closed-Loop Emulation (`python -m src.eval.adversary_emulation`):** **`5/5 (100%)`** verified detections on rule replay across `T1059.001`, `T1047`, `T1490`, `T1071.004`, and `T1548.003` (`9` replay hits).

We also updated the Streamlit UI and FastAPI routes to expose Benchmark/Emulation directly.

Regards,  
Team SENTINEL

---

**From:** Narendra Sharma `<narendra.sharma@ddn.upes.ac.in>`  
**To:** Uday Grover `<Uday.121185@stu.upes.ac.in>`  
**Cc:** Bhumi Chhabra, Sanskriti Negi, Kuldhwaj Singh  
**Date:** Tue, 01 Dec 2026, 11:30 IST  
**Subject:** Re: [SENTINEL Update #6] Reproducible Benchmark & Closed-Loop Adversary Emulation Verified

Dear Team,

That `0.50 -> 1.00` Sigma vs. Hybrid RAG comparison is a strong experimental finding. Two strict reporting rules for your final documentation:

1. State **transparently** that the 4 scenarios are synthetic cyber-range constructions with known ground truth, that benchmark timings isolate deterministic/RAG execution excluding LLM decoding latency, and that any 45-minute Tier-2 baseline is an analytical reference benchmark rather than a timed human trial.
2. Before End-Term defense, solve one practical workflow friction: manual file upload. Add **live host collection / watch-folder / webhook ingestion** plus hardened **Docker Compose** deployment so SENTINEL functions like a deployable platform.

Regards,  
Narendra Sharma

---

### Exchange 08 — Live Collectors, Hardened Docker Compose & v3.0.0 Release (P7: Productionisation)

**From:** Uday Grover `<Uday.121185@stu.upes.ac.in>`  
**To:** Narendra Sharma `<narendra.sharma@ddn.upes.ac.in>`  
**Cc:** Bhumi Chhabra, Sanskriti Negi, Kuldhwaj Singh  
**Date:** Fri, 04 Dec 2026, 22:15 IST  
**Subject:** [SENTINEL Update #7] Automated Live Collectors, Hardened Docker Stack & 29/29 CI Tests Verified

Respected Sir,

Phase 7 (Productionisation) is complete (`f94ff48`, `5fda3c0`, `2e1a801`):

- **Autonomous Ingestion (`src/collectors/`):** Added a cross-platform live host telemetry scraper (macOS `Darwin` verification captured `180` process and socket artifacts flagging `27` external IPs in `0.5–2.0 s`), SHA-256 deduplicated watch-folder poller, and FastAPI webhook + RFC 3164/5424 Syslog UDP listener backed by a 500-event ring buffer.
- **Deployment & Quality:** Built the two-container `docker-compose.yml` stack (`:8000` API, `:8501` UI, persistent `./data`, read-only `./rules`), upgraded to `29/29` passing `pytest` tests across 10 modules, and updated the UI into 4 operational modes and 9 triage tabs.
- Fixed Python 3.9 annotation compatibility in `src/app.py`.

We are now compiling the final End-Term Project Report and IEEE conference paper.

Regards,  
Team SENTINEL

---

**From:** Narendra Sharma `<narendra.sharma@ddn.upes.ac.in>`  
**To:** Uday Grover `<Uday.121185@stu.upes.ac.in>`  
**Cc:** Bhumi Chhabra, Sanskriti Negi, Kuldhwaj Singh  
**Date:** Sat, 05 Dec 2026, 10:00 IST  
**Subject:** Re: [SENTINEL Update #7] Automated Live Collectors, Hardened Docker Stack & 29/29 CI Tests Verified

Dear Team,

Well done—automated live acquisition alongside Dockerized deployment cleanly resolves manual evidence staging.

For final submission:

1. Finalize the B.Tech End-Term Project Report matching the School of Computer Science (UPES, Dehradun) chapters and honest limitations section.
2. Ensure your research manuscript adheres strictly to the **Overleaf `IEEEtran` conference template** (all four authors listed, no symbols/math inside Title or Abstract, letter table footnotes, ordered citations, and clean diagrams).

Send the final manuscripts once ready for pre-viva clearance.

Best,  
Narendra Sharma

---

### Exchange 09 — Final End-Term Report, Overleaf `IEEEtran` Paper & Viva Clearance (Final Submission)

**From:** Uday Grover `<Uday.121185@stu.upes.ac.in>`  
**To:** Narendra Sharma `<narendra.sharma@ddn.upes.ac.in>`  
**Cc:** Bhumi Chhabra, Sanskriti Negi, Kuldhwaj Singh  
**Date:** Mon, 07 Dec 2026, 10:15 IST  
**Subject:** [Final Submission] End-Term Report, IEEEtran Conference Paper (Overleaf Ready) & Pre-Viva Confirmation

Respected Sir,

Please find enclosed our completed final deliverables ahead of tomorrow's End-Term presentation and viva:

1. **End-Term Project Report:** `SENTINEL_Project_End-Term_Report_Updated.docx` covering Chapters 1–8 (Literature Review, PERT Schedule, M1–M6 Modular Architecture, State Transitions, Algorithms, Detection Rule Inventory, 4-Scenario Evaluation, Case Study, and Limitations).
2. **IEEE Conference Paper (`docs/sentinel_conference_paper.tex`):** Extended Overleaf `IEEEtran` manuscript listing mentor Narendra Sharma as 1st author alongside Uday Grover, Bhumi Chhabra, and Sanskriti Negi (`UPES, Dehradun`), crossing-free TikZ architecture & state diagrams, `algorithmic` pseudocode, native TikZ recall comparison chart, and 19 sequentially ordered references (verified with zero structural/formatting errors).
3. **Codebase & Verification:** Live FastAPI + Streamlit console, `29/29` passing `pytest` tests, `5/5` closed-loop adversary emulation verification, and updated `mkdocs --strict` documentation pushed to GitHub (`dbe2eb3`).

Kindly grant clearance for tomorrow's final presentation.

Respectfully,  
Uday Grover (`500121185`), Bhumi Chhabra (`500125959`), Sanskriti Negi (`500119733`), Kuldhwaj Singh (`500123592`)  
School of Computer Science, UPES, Dehradun

---

**From:** Narendra Sharma `<narendra.sharma@ddn.upes.ac.in>`  
**To:** Uday Grover `<Uday.121185@stu.upes.ac.in>`  
**Cc:** Bhumi Chhabra, Sanskriti Negi, Kuldhwaj Singh  
**Date:** Mon, 07 Dec 2026, 11:30 IST  
**Subject:** Re: [Final Submission] End-Term Report, IEEEtran Conference Paper (Overleaf Ready) & Pre-Viva Confirmation

Dear Team,

All final deliverables—the End-Term Project Report, IEEEtran manuscript, repository evaluation suite, and presentation architecture—are verified and in order. Remember during tomorrow's defense to demonstrate both a headless/file triage trace and the live host telemetry workflow, and answer clearly when asked about deterministic vs. LLM separation and synthetic benchmark bounds.

You are **cleared for your final presentation and viva**. Best wishes!

Regards,  
Narendra Sharma  
School of Computer Science, UPES, Dehradun

---

## Verification & Academic Sign-Off

| Role | Name & Identifier | Signature & Date |
| :--- | :--- | :--- |
| **Faculty Project Mentor** | **Narendra Sharma** (`narendra.sharma@ddn.upes.ac.in`) | |
| **Student 1 (Team Lead)** | **Uday Grover** (`500121185`) | |
| **Student 2** | **Bhumi Chhabra** (`500125959`) | |
| **Student 3** | **Sanskriti Negi** (`500119733`) | |
| **Student 4** | **Kuldhwaj Singh** (`500123592`) | |
