# Benchmarks & Detection Validation

SENTINEL ships with a reproducible, local evaluation framework (`src/eval/`) to verify parser accuracy, MITRE ATT&CK mapping coverage, timeline reconstruction ordering, and automated containment rule synthesis across releases.

---

## Multi-Domain Detection Benchmark (`src/eval/benchmark.py`)

The benchmark suite constructs six synthetic multi-source incident scenarios (spanning Endpoint/Network/Email, Linux, AWS CloudTrail, WMI/VSS Ransomware, Kubernetes + Okta + Zeek, and Multi-Cloud Azure/GCP) and scores extraction and detection pipelines against known ground-truth IOCs, ATT&CK techniques, chronological stages, and latency.

### Measured Results (`python -m src.eval.benchmark` inside `sentinel_api`)

| Scenario | Domain | IOC Precision | IOC Recall | IOC F1 | Sigma-Only TTP Recall | Hybrid (Sigma + RAG) TTP Recall | Causality Fidelity | Latency (s) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Phishing + DNS Tunnel + C2 Beacon + Encoded PowerShell | Multi-Domain Intrusion | 1.00 | 1.00 | 1.00 | 0.50 | **1.00** | 1.00 | 26.4617* |
| SSH Brute-Force & Sudo Interactive Shell Escalation | Linux Host Intrusion | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0.1231 |
| AWS CloudTrail IAM Backdoor (`CreateAccessKey`) & `StopLogging` | Cloud Security | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0.0530 |
| WMI Lateral Movement (`wmic /node:`) & Shadow Copy Deletion | Lateral Movement & Impact | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0.0753 |
| Kubernetes Secrets + Okta MFA Tampering + Zeek C2 | Container, Network & IdP | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0.0947 |
| Multi-Cloud Azure RBAC & GCP Logging Evasion | Multi-Cloud Security | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0.1101 |
| **Aggregate Average** | **All 6 Scenarios** | **1.00** | **1.00** | **1.00** | **0.92** | **1.00** | **1.00** | **4.4863** |

*\*Scenario 1 latency reflects one-time cold-start loading of the local `all-MiniLM-L6-v2` embedding model and ChromaDB persistent index. Warm Scenarios 2–6 execute in **53–123 ms**.*

### Key Takeaways
* **Deterministic + Vector Hybridization:** In Scenario 1, Sigma YAML rules detected encoded PowerShell execution (`T1059.001`) while missing DNS tunneling (`T1071.004`) due to the absence of a DNS tunnel Sigma signature (`0.50` Sigma-only recall). Pairing Sigma matches with local ChromaDB ATT&CK retrieval raised TTP recall to **`1.00`** across all 6 scenarios.
* **Automated vs. Manual Baseline:** Deterministic parsing, payload decoding, Sigma/in-memory YARA matching, and ChromaDB enrichment complete in an average of `4.49s` (or `~91 ms` warm) compared to a reference 45-minute (`2700s`) manual Tier-2 log stitching baseline.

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
