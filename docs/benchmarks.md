# Benchmarks & Detection Validation

SENTINEL ships with a reproducible, local evaluation framework (`src/eval/`) to verify parser accuracy, MITRE ATT&CK mapping coverage, timeline reconstruction ordering, and automated containment rule synthesis across releases.

---

## Multi-Domain Detection Benchmark (`src/eval/benchmark.py`)

The benchmark suite constructs four synthetic multi-source incident scenarios and scores extraction and detection pipelines against known ground-truth IOCs, ATT&CK techniques, chronological stages, and latency.

### Measured Results (`python -m src.eval.benchmark`)

| Scenario | Domain | IOC Precision | IOC Recall | IOC F1 | Sigma-Only TTP Recall | Hybrid (Sigma + RAG) TTP Recall | Causality Fidelity | Latency (s) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Phishing + DNS Tunnel + C2 Beacon + Encoded PowerShell | Multi-Domain | 1.00 | 1.00 | 1.00 | 0.50 | **1.00** | 1.00 | 6.3432* |
| SSH Brute-Force & Sudo Interactive Shell Escalation | Linux Host | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0.0646 |
| AWS CloudTrail IAM Backdoor (`CreateAccessKey`) & `StopLogging` | Cloud IAM | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0.0282 |
| WMI Lateral Movement (`wmic /node:`) & Shadow Copy Deletion | Windows Impact | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0.0263 |
| **Aggregate Average** | **All Scenarios** | **1.00** | **1.00** | **1.00** | **0.88** | **1.00** | **1.00** | **1.6156** |

*\*Scenario 1 latency reflects one-time cold-start loading of the local `all-MiniLM-L6-v2` embedding model and ChromaDB persistent index. Cached lookups in Scenarios 2–4 complete in **26–65 ms**.*

### Key Takeaways
* **Deterministic + Vector Hybridization:** In the cross-domain intrusion scenario, Sigma YAML rules detected encoded PowerShell execution (`T1059.001`) while missing DNS tunneling (`T1071.004`) due to the absence of a DNS tunnel Sigma signature (`0.50` Sigma-only recall). Pairing Sigma matches with local ChromaDB ATT&CK retrieval raised TTP recall to **`1.00`**.
* **Automated vs. Manual Baseline:** Deterministic parsing, payload decoding, Sigma/YARA matching, and ChromaDB enrichment complete in an average of `1.62s` compared to a reference 45-minute (`2700s`) manual Tier-2 log stitching baseline.

---

## Closed-Loop Containment Verification (`src/eval/adversary_emulation.py`)

The adversary emulation harness validates that SENTINEL's generated Sigma rules actually detect and block replayed attack telemetry without altering host state:

1. **Simulate Telemetry:** Safely generates isolated evidence fixtures representing 5 ATT&CK techniques:
   * `T1059.001` — PowerShell `-EncodedCommand` execution
   * `T1047` — WMI remote process creation
   * `T1490` — Volume Shadow Copy deletion (`vssadmin`)
   * `T1071.004` — High-entropy DNS tunneling PCAP capture
   * `T1548.003` — Linux `sudo` interactive shell escalation
2. **Synthesize Defenses:** Extracts IOCs and emits an executable Sigma YAML detection rule (`synthesize_containment_rule`).
3. **Replay & Verify:** Re-ingests the simulated attack telemetry against the newly generated Sigma rule via `scan_artifacts_with_sigma`.

**Verified Result (`python -m src.eval.adversary_emulation`):** **`5/5` (`100.0%`) techniques contained and detected on replay.**

---

## Running Checks Manually

From the CLI:
```bash
# Deterministic + RAG benchmark
python -m src.eval.benchmark

# Closed-loop Sigma verification
python -m src.eval.adversary_emulation
```

Or via REST API / Web Console:
* **React Web Console:** **Sidebar → `Benchmark & Emulation`**
* **Docker CLI:**
  ```bash
  docker exec sentinel_api python3 -m src.eval.benchmark
  docker exec sentinel_api python3 -m src.eval.adversary_emulation
  ```
* **REST API:** `GET /api/v1/benchmark` and `GET /api/v1/emulation`
