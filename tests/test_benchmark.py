from benchmarks.run_benchmark import run_benchmark


def test_benchmark_separates_risky_trace_and_is_repeatable(tmp_path):
    result = run_benchmark(output_dir=tmp_path)

    assert result["healthy_finding_count"] == 0
    assert result["risky_finding_count"] >= 3
    assert result["risky_anomaly_score"] > result["healthy_anomaly_score"]
    assert result["deterministic_repeat"] is True
    assert result["risky_manifest_verified"] is True
