import hashlib
import json

from agent_evidence.factual_verifier import NliPrediction, TransformerNliBackend, verify_factual_claims_file


class FakeNli:
    def predict(self, evidence: str, claim: str) -> NliPrediction:
        if "supports" in evidence:
            return NliPrediction(entailment=0.92, contradiction=0.03, neutral=0.05)
        if "refutes" in evidence:
            return NliPrediction(entailment=0.02, contradiction=0.94, neutral=0.04)
        return NliPrediction(entailment=0.20, contradiction=0.10, neutral=0.70)


def _write_claims(tmp_path, evidence_items):
    path = tmp_path / "factual-claims.json"
    path.write_text(
        json.dumps(
            {
                "claims": [
                    {
                        "id": "c1",
                        "statement": "Stockholm is Sweden's capital.",
                        "evidence": evidence_items,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return path


def test_supported_factual_claim_is_grounded(tmp_path):
    path = _write_claims(tmp_path, [{"id": "e1", "text": "This evidence supports the claim."}])

    result = verify_factual_claims_file(path, FakeNli(), allow_nli_grounding=True)

    assert result["claims"][0]["status"] == "grounded"
    assert result["claims"][0]["reason_code"] == "EVIDENCE_ENTAILS_CLAIM"
    assert result["claims"][0]["statement_hash"] == hashlib.sha256(
        b"Stockholm is Sweden's capital."
    ).hexdigest()


def test_nli_entailment_requires_second_verifier_by_default(tmp_path):
    path = _write_claims(tmp_path, [{"id": "e1", "text": "This evidence supports the claim."}])

    result = verify_factual_claims_file(path, FakeNli())

    assert result["claims"][0]["status"] == "unsupported"
    assert result["claims"][0]["reason_code"] == "SECOND_VERIFIER_REQUIRED"
    assert result["claims"][0]["evidence"][0]["label"] == "candidate_entailed"


def test_refuted_factual_claim_is_contradicted(tmp_path):
    path = _write_claims(tmp_path, [{"id": "e1", "text": "This evidence refutes the claim."}])

    result = verify_factual_claims_file(path, FakeNli(), allow_nli_contradiction=True)

    assert result["claims"][0]["status"] == "contradicted"
    assert result["claims"][0]["reason_code"] == "EVIDENCE_CONTRADICTS_CLAIM"


def test_nli_contradiction_requires_second_verifier_by_default(tmp_path):
    path = _write_claims(tmp_path, [{"id": "e1", "text": "This evidence refutes the claim."}])

    result = verify_factual_claims_file(path, FakeNli())

    assert result["claims"][0]["status"] == "unsupported"
    assert result["claims"][0]["reason_code"] == "SECOND_VERIFIER_REQUIRED"
    assert result["claims"][0]["evidence"][0]["label"] == "candidate_contradicted"


def test_neutral_evidence_is_not_treated_as_support(tmp_path):
    path = _write_claims(tmp_path, [{"id": "e1", "text": "This evidence discusses another topic."}])

    result = verify_factual_claims_file(path, FakeNli())

    assert result["claims"][0]["status"] == "unsupported"
    assert result["claims"][0]["reason_code"] == "EVIDENCE_INSUFFICIENT"


def test_conflicting_evidence_fails_closed(tmp_path):
    path = _write_claims(
        tmp_path,
        [
            {"id": "e1", "text": "This evidence supports the claim."},
            {"id": "e2", "text": "This evidence refutes the claim."},
        ],
    )

    result = verify_factual_claims_file(path, FakeNli())

    assert result["claims"][0]["status"] == "unsupported"
    assert result["claims"][0]["reason_code"] == "EVIDENCE_CONFLICT"


def test_transformer_backend_maps_model_labels():
    import pytest

    torch = pytest.importorskip("torch")

    class FakeTokenizer:
        def __call__(self, evidence, claim, **kwargs):
            assert evidence == "Evidence"
            assert claim == "Claim"
            return {"input_ids": torch.tensor([[1]])}

    class FakeConfig:
        id2label = {0: "contradiction", 1: "entailment", 2: "neutral"}

    class FakeModel:
        config = FakeConfig()

        def __call__(self, **kwargs):
            return type("Output", (), {"logits": torch.tensor([[0.0, 4.0, 1.0]])})()

    backend = TransformerNliBackend(tokenizer=FakeTokenizer(), model=FakeModel())

    prediction = backend.predict("Evidence", "Claim")

    assert prediction.entailment > 0.9
    assert prediction.entailment > prediction.neutral > prediction.contradiction


def test_exact_numeric_delta_overrides_wrong_nli_contradiction(tmp_path):
    class WrongNli:
        def predict(self, evidence, claim):
            return NliPrediction(entailment=0.01, contradiction=0.98, neutral=0.01)

    path = tmp_path / "factual-claims.json"
    path.write_text(
        json.dumps(
            {
                "claims": [
                    {
                        "id": "revenue",
                        "statement": "Revenue increased by 2 million euros.",
                        "evidence": [
                            {
                                "id": "report",
                                "text": "Revenue increased from 10 million euros to 12 million euros.",
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    result = verify_factual_claims_file(path, WrongNli())

    assert result["claims"][0]["status"] == "grounded"
    assert result["claims"][0]["evidence"][0]["method"] == "deterministic_numeric_delta"


def test_wrong_numeric_delta_is_contradicted(tmp_path):
    path = tmp_path / "factual-claims.json"
    path.write_text(
        json.dumps(
            {
                "claims": [
                    {
                        "id": "revenue",
                        "statement": "Revenue increased by 5 million euros.",
                        "evidence": [
                            {
                                "id": "report",
                                "text": "Revenue increased from 10 million euros to 12 million euros.",
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    result = verify_factual_claims_file(path, FakeNli())

    assert result["claims"][0]["status"] == "contradicted"
    assert result["claims"][0]["evidence"][0]["method"] == "deterministic_numeric_delta"


def test_percent_change_is_not_confused_with_percentage_points(tmp_path):
    path = tmp_path / "factual-claims.json"
    path.write_text(
        json.dumps(
            {
                "claims": [
                    {
                        "id": "rate",
                        "statement": "The rate increased by 5 percent.",
                        "evidence": [{"id": "report", "text": "The rate increased from 10 percent to 15 percent."}],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    result = verify_factual_claims_file(path, FakeNli(), allow_nli_grounding=True)

    assert result["claims"][0]["status"] == "unsupported"
    assert result["claims"][0]["evidence"][0]["method"] == "deterministic_numeric_delta"


def test_internally_inconsistent_increase_is_not_grounded(tmp_path):
    path = tmp_path / "factual-claims.json"
    path.write_text(
        json.dumps(
            {
                "claims": [
                    {
                        "id": "output",
                        "statement": "Output increased by -5 units.",
                        "evidence": [{"id": "report", "text": "Output increased from 10 units to 5 units."}],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    result = verify_factual_claims_file(path, FakeNli(), allow_nli_grounding=True)

    assert result["claims"][0]["status"] == "unsupported"
    assert result["claims"][0]["evidence"][0]["method"] == "deterministic_numeric_delta"


def test_missing_provenance_is_not_sent_to_nli(tmp_path):
    class MustNotRun:
        def predict(self, evidence, claim):
            raise AssertionError("untrusted evidence reached NLI")

    path = _write_claims(tmp_path, [{"id": "e1", "text": "Stockholm is Sweden's capital."}])

    result = verify_factual_claims_file(path, MustNotRun(), require_provenance=True)

    assert result["claims"][0]["status"] == "unsupported"
    assert result["claims"][0]["reason_code"] == "EVIDENCE_PROVENANCE_REQUIRED"
    assert result["claims"][0]["evidence"][0]["label"] == "untrusted"


def test_matching_provenance_hash_allows_verification(tmp_path):
    evidence_text = "This evidence supports the claim."
    source_path = tmp_path / "source.txt"
    source_path.write_text(evidence_text, encoding="utf-8")
    path = _write_claims(
        tmp_path,
        [
            {
                "id": "e1",
                "text": evidence_text,
                    "source": {
                        "kind": "file",
                        "locator": str(source_path),
                    "sha256": hashlib.sha256(evidence_text.encode("utf-8")).hexdigest(),
                },
            }
        ],
    )

    result = verify_factual_claims_file(path, FakeNli(), require_provenance=True, allow_nli_grounding=True)

    assert result["claims"][0]["status"] == "grounded"


def test_nonexistent_file_source_is_untrusted(tmp_path):
    evidence_text = "This evidence supports the claim."
    path = _write_claims(
        tmp_path,
        [
            {
                "id": "e1",
                "text": evidence_text,
                "source": {
                    "kind": "file",
                    "locator": str(tmp_path / "missing.txt"),
                    "sha256": hashlib.sha256(evidence_text.encode("utf-8")).hexdigest(),
                },
            }
        ],
    )

    result = verify_factual_claims_file(path, FakeNli(), require_provenance=True)

    assert result["claims"][0]["reason_code"] == "EVIDENCE_PROVENANCE_REQUIRED"
