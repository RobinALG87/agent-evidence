import json

from agent_evidence.factual_verifier import NliPrediction
from benchmarks.anli_benchmark import run_anli_benchmark


class LabelNli:
    def predict(self, evidence, claim):
        if evidence.startswith("evidence-e"):
            return NliPrediction(0.95, 0.02, 0.03)
        if evidence.startswith("evidence-c"):
            return NliPrediction(0.02, 0.95, 0.03)
        return NliPrediction(0.03, 0.02, 0.95)


def test_anli_runner_maps_labels_and_reports_false_grounding(tmp_path):
    dataset = tmp_path / "anli.jsonl"
    dataset.write_text(
        "".join(
            json.dumps({"uid": label, "context": f"evidence-{label}", "hypothesis": "claim", "label": label}) + "\n"
            for label in ("e", "c", "n")
        ),
        encoding="utf-8",
    )

    result = run_anli_benchmark(dataset, LabelNli(), per_label=1)

    assert result["case_count"] == 3
    assert result["matched"] == 3
    assert result["false_grounded"] == 0
    assert result["hallucination_recall"] == 1.0


def test_anli_runner_can_measure_safe_production_mode(tmp_path):
    dataset = tmp_path / "anli.jsonl"
    dataset.write_text(
        "".join(
            json.dumps({"uid": label, "context": f"evidence-{label}", "hypothesis": "claim", "label": label}) + "\n"
            for label in ("e", "c", "n")
        ),
        encoding="utf-8",
    )

    result = run_anli_benchmark(dataset, LabelNli(), per_label=1, allow_model_decisions=False)

    assert result["false_grounded"] == 0
    assert result["hallucination_recall"] == 1.0
    assert result["false_rejections"] == 1
