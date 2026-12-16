import json

from agent_evidence.factual_verifier import NliPrediction
from benchmarks.factual_hallucination_benchmark import run_factual_hallucination_benchmark


class MarkerNli:
    def predict(self, evidence, claim):
        if evidence.startswith("ENTAIL"):
            return NliPrediction(0.95, 0.02, 0.03)
        if evidence.startswith("CONTRADICT"):
            return NliPrediction(0.02, 0.95, 0.03)
        return NliPrediction(0.05, 0.05, 0.90)


def test_factual_benchmark_tracks_false_grounding(tmp_path):
    cases = tmp_path / "cases.json"
    cases.write_text(
        json.dumps(
            {
                "cases": [
                    {"id": "e", "evidence": "ENTAIL fact", "claim": "fact", "expected": "grounded"},
                    {"id": "c", "evidence": "CONTRADICT fact", "claim": "not fact", "expected": "contradicted"},
                    {"id": "n", "evidence": "NEUTRAL fact", "claim": "other", "expected": "unsupported"},
                ]
            }
        ),
        encoding="utf-8",
    )

    result = run_factual_hallucination_benchmark(cases, MarkerNli())

    assert result["case_count"] == 3
    assert result["matched"] == 3
    assert result["false_grounded"] == 0
    assert result["hallucination_recall"] == 1.0
