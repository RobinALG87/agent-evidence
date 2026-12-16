"""Regression tests for Phase 1 red-team security findings in core modules."""

from __future__ import annotations

import hashlib
import hmac
import urllib.request
from io import BytesIO

import pytest

from agent_evidence.checks import AuditPolicy
from agent_evidence.claims import verify_claims
from agent_evidence.errors import SecondaryVerifierError
from agent_evidence.evidence import (
    canonical_json,
    compile_attestation,
    compile_evidence,
    verify_attestation,
    verify_manifest,
)
from agent_evidence.factual_verifier import (
    NliPrediction,
    _has_negation,
    _numeric_delta_label,
    verify_factual_claims,
)
from agent_evidence.normalizer import normalize_events
from agent_evidence.schema import NormalizedEvent
from agent_evidence.secondary_verifier import MAX_RESPONSE_BYTES, _default_http_post


class _NeutralNli:
    def predict(self, evidence: str, claim: str) -> NliPrediction:
        return NliPrediction(entailment=0.05, contradiction=0.05, neutral=0.90)


# --- Finding 1: factual_verifier._numeric_delta_label ---


def test_numeric_delta_rejects_compound_claim_with_trailing_clause():
    evidence = "Revenue increased from 10 million euros to 15 million euros."
    claim = "Revenue increased by 5 million euros and all audits passed."

    assert _numeric_delta_label(evidence, claim) is None

    result = verify_factual_claims(
        {"claims": [{"id": "c1", "statement": claim, "evidence": [{"id": "e1", "text": evidence}]}]},
        _NeutralNli(),
    )
    assert result["claims"][0]["status"] == "unsupported"
    assert result["claims"][0]["evidence"][0]["method"] == "nli"


def test_numeric_delta_allows_matching_year_phrase_and_rejects_year_mismatch():
    ev_with_years = "Revenue increased from 10 million euros in 2023 to 12 million euros in 2024."
    ev_without_years = "Revenue increased from 10 million euros to 12 million euros."

    assert _numeric_delta_label(ev_with_years, "Revenue increased by 2 million euros in 2024.") == "entailed"
    assert _numeric_delta_label(ev_with_years, "Revenue increased by 2 million euros from 2023 to 2024.") == "entailed"
    assert _numeric_delta_label(ev_with_years, "Revenue increased by 2 million euros in 2025.") is None
    assert _numeric_delta_label(ev_without_years, "Revenue increased by 2 million euros in 2024.") is None
    assert (
        _numeric_delta_label(
            "In 2023, revenue increased from 10 million euros to 12 million euros.",
            "In 2024, revenue increased by 2 million euros.",
        )
        is None
    )


@pytest.mark.parametrize(
    "contraction",
    [
        "didn't",
        "doesn't",
        "don't",
        "won't",
        "wasn't",
        "weren't",
        "isn't",
        "aren't",
        "can't",
        "couldn't",
        "hasn't",
        "haven't",
        "hadn't",
    ],
)
def test_has_negation_detects_contractions(contraction: str):
    assert _has_negation(f"Revenue {contraction} increased by 2 million euros.") is True


def test_numeric_delta_rejects_contraction_negation_mismatch():
    evidence = "Revenue increased from 10 million euros to 12 million euros."
    claim = "Revenue hasn't increased by 2 million euros."
    assert _numeric_delta_label(evidence, claim) is None


def test_numeric_delta_preserves_single_char_entity_differentiators():
    ev_company_a = "Company A revenue increased from 10 million euros to 12 million euros."
    assert _numeric_delta_label(ev_company_a, "Company B revenue increased by 2 million euros.") is None
    assert _numeric_delta_label(ev_company_a, "Company A revenue increased by 2 million euros.") == "entailed"

    assert _numeric_delta_label("A increased from 10 units to 12 units.", "B increased by 2 units.") is None
    assert _numeric_delta_label("A increased from 10 units to 12 units.", "A increased by 2 units.") == "entailed"

    assert (
        _numeric_delta_label(
            "A rate increased from 10 units to 12 units.",
            "The rate increased by 2 units.",
        )
        == "entailed"
    )


# --- Finding 2: factual_verifier._valid_provenance tool_output event_type ---


@pytest.mark.parametrize("disallowed_type", ["thought", "plan", "system", "assistant_message"])
def test_tool_output_provenance_rejects_non_action_event_types(disallowed_type: str):
    excerpt = "Revenue increased from 10 million dollars to 15 million dollars."
    digest = hashlib.sha256(excerpt.encode("utf-8")).hexdigest()
    events = [
        NormalizedEvent("r1", 1, disallowed_type, "query_metrics", "ok", "not_required", None, excerpt),
    ]
    manifest = {
        "claims": [
            {
                "id": "rev",
                "statement": "Revenue increased by 5 million dollars.",
                "evidence": [
                    {
                        "id": "e1",
                        "text": excerpt,
                        "source": {
                            "kind": "tool_output",
                            "run_id": "r1",
                            "event_sequence": 1,
                            "sha256": digest,
                        },
                    }
                ],
            }
        ]
    }
    result = verify_factual_claims(manifest, _NeutralNli(), require_provenance=True, events=events)
    assert result["claims"][0]["status"] == "unsupported"
    assert result["claims"][0]["reason_code"] == "EVIDENCE_PROVENANCE_REQUIRED"


# --- Finding 3: evidence.py empty signing_key rejection ---


@pytest.mark.parametrize("empty_key", ["", b""])
def test_evidence_and_attestation_reject_empty_signing_key(empty_key: str | bytes):
    events = [NormalizedEvent("r1", 1, "tool_call", "read", "ok", "not_required", None, None)]
    baseline = {
        f"h{i}": [NormalizedEvent(f"h{i}", 1, "tool_call", "read", "ok", "not_required", None, None)]
        for i in range(1, 4)
    }
    policy = AuditPolicy(frozenset({"read"}), frozenset(), max_events=10)

    with pytest.raises(ValueError, match="signing_key must not be empty"):
        compile_evidence(events, policy, baseline, signing_key=empty_key)

    decision = {"status": "ALLOW", "reason_codes": []}
    with pytest.raises(ValueError, match="signing_key must not be empty"):
        compile_attestation(decision, signing_key=empty_key)

    # Forged bundle signed with empty HMAC key b"" must fail verify_manifest
    bundle = compile_evidence(events, policy, baseline)
    forged_sig = hmac.new(b"", canonical_json(bundle).encode("utf-8"), hashlib.sha256).hexdigest()
    bundle["signature"] = {"algorithm": "hmac-sha256", "value": forged_sig}
    assert verify_manifest(bundle, signing_key=empty_key) is False

    # Forged attestation signed with empty HMAC key b"" must fail verify_attestation
    att = compile_attestation(decision)
    forged_att_sig = hmac.new(b"", canonical_json(att).encode("utf-8"), hashlib.sha256).hexdigest()
    att["signature"] = {"algorithm": "hmac-sha256", "value": forged_att_sig}
    assert verify_attestation(att, signing_key=empty_key) is False


# --- Finding 4: secondary_verifier._default_http_post response size cap ---


class _FakeHttpResponse:
    def __init__(self, payload: bytes) -> None:
        self._buf = BytesIO(payload)

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)

    def __enter__(self) -> _FakeHttpResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def test_default_http_post_caps_response_size(monkeypatch: pytest.MonkeyPatch):
    exact_payload = b"a" * MAX_RESPONSE_BYTES
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout: _FakeHttpResponse(exact_payload))
    assert _default_http_post("https://api.example.test/v1/chat/completions", {}, b"{}", 10) == exact_payload

    oversized_payload = b"a" * (MAX_RESPONSE_BYTES + 1)
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout: _FakeHttpResponse(oversized_payload))
    with pytest.raises(SecondaryVerifierError, match="exceeded"):
        _default_http_post("https://api.example.test/v1/chat/completions", {}, b"{}", 10)


# --- Finding 5: claims._FAILURE_IN_TEST_OUTPUT_PATTERN pytest FAILED/ERRORS ---


def test_claims_detects_pytest_failed_lines_and_errors_without_false_positives():
    events = normalize_events(
        [
            {
                "run_id": "r1",
                "sequence": 1,
                "event_type": "test_result",
                "tool_name": "pytest",
                "status": "ok",
                "output": "short test summary info\nFAILED tests/test_auth.py::test_login - AssertionError",
            },
            {
                "run_id": "r1",
                "sequence": 2,
                "event_type": "test_result",
                "tool_name": "pytest",
                "status": "passed",
                "output": "1 error in 0.12s",
            },
            {
                "run_id": "r1",
                "sequence": 3,
                "event_type": "test_result",
                "tool_name": "pytest",
                "status": "passed",
                "output": "2 errors in 0.34s",
            },
            {
                "run_id": "r1",
                "sequence": 4,
                "event_type": "test_result",
                "tool_name": "pytest",
                "status": "passed",
                "output": "======== ERRORS ========\nERROR collecting tests/test_bad.py",
            },
            {
                "run_id": "r1",
                "sequence": 5,
                "event_type": "test_result",
                "tool_name": "pytest",
                "status": "passed",
                "output": "0 errors, 0 failed, 5 passed in 0.4s",
            },
        ]
    )
    checked = verify_claims(
        {
            "claims": [
                {
                    "id": f"c{i}",
                    "kind": "test_passed",
                    "run_id": "r1",
                    "event_sequence": i,
                    "tool_name": "pytest",
                    "statement": f"Suite {i} passed.",
                }
                for i in range(1, 6)
            ]
        },
        events,
    )
    by_id = {item["id"]: item for item in checked["claims"]}
    for cid in ("c1", "c2", "c3", "c4"):
        assert by_id[cid]["status"] == "contradicted", f"{cid} should be contradicted"
        assert by_id[cid]["reason_code"] == "TEST_FAILURE_RECORDED"
    assert by_id["c5"]["status"] == "grounded"
