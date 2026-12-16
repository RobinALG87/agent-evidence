from benchmarks.hallucination_benchmark import run_hallucination_benchmark


def test_simulated_hallucinations_are_not_allowed(tmp_path):
    result = run_hallucination_benchmark(tmp_path)

    assert result["scenario_count"] == 8
    assert result["matched_expected_decisions"] == 8
    assert result["hallucination_cases"] == 6
    assert result["hallucinations_not_allowed"] == 6
    assert result["false_allows"] == 0
    assert result["scenarios"]["grounded_test_result"]["actual"] == "ALLOW"
