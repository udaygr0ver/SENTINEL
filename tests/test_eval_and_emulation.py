from src.eval.adversary_emulation import run_adversary_emulation
from src.eval.benchmark import run_benchmark
from src.eval.metrics import compute_causality_fidelity, compute_prf
from src.reporting.stix_exporter import generate_stix_bundle
from src.schema import ForensicArtifact


def test_metrics_prf_and_causality():
    res = compute_prf(["1.2.3.4", "evil.com"], ["1.2.3.4", "evil.com", "bad.org"])
    assert res["precision"] == 1.0
    assert round(res["recall"], 2) == 0.67

    arts = [
        ForensicArtifact(timestamp="2026-10-12T01:00:00Z", source_type="EML_HEADER", details="phish"),
        ForensicArtifact(timestamp="2026-10-12T02:00:00Z", source_type="EVTX_4688", details="powershell"),
        ForensicArtifact(timestamp="2026-10-12T03:00:00Z", source_type="PCAP_C2_BEACON", details="beacon"),
    ]
    assert compute_causality_fidelity(arts, [["eml_header"], ["powershell"], ["beacon"]]) == 1.0


def test_benchmark_suite_deterministic():
    report = run_benchmark(use_rag=False)
    assert report["scenarios_evaluated"] == 4
    assert report["avg_ioc_f1"] == 1.0
    assert report["avg_causality_fidelity"] == 1.0


def test_adversary_emulation_closed_loop():
    summary = run_adversary_emulation()
    assert summary["techniques_emulated"] == 5
    assert summary["verified_contained"] == 5
    assert summary["containment_rate"] == 1.0


def test_stix_exporter_patterns():
    import json

    arts = [
        ForensicArtifact(timestamp="2026-10-12T00:00:00Z", source_type="PCAP_HTTP", details="x", ioc_detected="10.10.10.50"),
        ForensicArtifact(timestamp="2026-10-12T00:01:00Z", source_type="EML_URL", details="x", ioc_detected="https://evil.com/a"),
        ForensicArtifact(
            timestamp="2026-10-12T00:02:00Z",
            source_type="EML_ATTACHMENT",
            details="x",
            ioc_detected="d41d8cd98f00b204e9800998ecf8427e",
        ),
    ]
    bundle = json.loads(generate_stix_bundle(arts, "Test report"))
    patterns = [obj["pattern"] for obj in bundle["objects"] if obj["type"] == "indicator"]
    assert "[ipv4-addr:value = '10.10.10.50']" in patterns
    assert "[url:value = 'https://evil.com/a']" in patterns
    assert "[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']" in patterns
