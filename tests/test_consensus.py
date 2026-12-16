from agent_evidence.consensus import apply_secondary_labels


def _result(label):
    return {
        "claims": [
            {
                "id": "c1",
                "status": "unsupported",
                "reason_code": "SECOND_VERIFIER_REQUIRED",
                "evidence": [{"id": "e1", "label": label, "confidence": 0.95, "method": "nli"}],
            }
        ],
        "summary": {"grounded": 0, "unsupported": 1, "contradicted": 0},
    }


def test_matching_entailment_consensus_grounds_claim():
    result = apply_secondary_labels(_result("candidate_entailed"), {"c1": "entailed"})

    assert result["claims"][0]["status"] == "grounded"
    assert result["claims"][0]["reason_code"] == "CONSENSUS_ENTAILMENT"


def test_matching_contradiction_consensus_requires_review():
    result = apply_secondary_labels(_result("candidate_contradicted"), {"c1": "contradicted"})

    assert result["claims"][0]["status"] == "unsupported"
    assert result["claims"][0]["reason_code"] == "CONSENSUS_CONTRADICTION_REVIEW"


def test_disagreement_remains_unsupported():
    result = apply_secondary_labels(_result("candidate_entailed"), {"c1": "unknown"})

    assert result["claims"][0]["status"] == "unsupported"
    assert result["claims"][0]["reason_code"] == "CONSENSUS_NOT_REACHED"
