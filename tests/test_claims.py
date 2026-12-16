import hashlib
import json

from agent_evidence.claims import check_claims_file
from agent_evidence.schema import NormalizedEvent


def test_claims_are_grounded_only_by_matching_successful_tool_event(tmp_path):
    claims_file = tmp_path / "claims.json"
    claims_file.write_text(
        json.dumps(
            {
                "claims": [
                    {
                        "id": "claim-search",
                        "kind": "tool_succeeded",
                        "run_id": "run-1",
                        "event_sequence": 2,
                        "tool_name": "search",
                        "statement": "I searched the project files.",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    events = [
        NormalizedEvent("run-1", 2, "tool_call", "search", "ok", "not_required"),
    ]

    result = check_claims_file(claims_file, events)

    assert result["summary"] == {"grounded": 1, "unsupported": 0, "contradicted": 0}
    assert result["claims"][0]["status"] == "grounded"
    assert result["claims"][0]["statement_hash"] == hashlib.sha256(
        b"I searched the project files."
    ).hexdigest()


def test_claim_is_contradicted_when_its_cited_tool_failed(tmp_path):
    claims_file = tmp_path / "claims.json"
    claims_file.write_text(
        json.dumps(
            {
                "claims": [
                    {
                        "id": "claim-test",
                        "kind": "tool_succeeded",
                        "run_id": "run-1",
                        "event_sequence": 4,
                        "tool_name": "pytest",
                        "statement": "Tests passed.",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    events = [
        NormalizedEvent("run-1", 4, "tool_call", "pytest", "failed", "not_required"),
    ]

    result = check_claims_file(claims_file, events)

    assert result["summary"] == {"grounded": 0, "unsupported": 0, "contradicted": 1}
    assert result["claims"][0]["status"] == "contradicted"


def test_test_passed_claim_needs_a_recognized_test_runner(tmp_path):
    claims_file = tmp_path / "claims.json"
    claims_file.write_text(
        json.dumps(
            {
                "claims": [
                    {
                        "id": "tests-pass",
                        "kind": "test_passed",
                        "run_id": "run-1",
                        "event_sequence": 1,
                        "tool_name": "read",
                        "statement": "Tests passed.",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    events = [NormalizedEvent("run-1", 1, "tool_call", "read", "ok", "not_required")]

    result = check_claims_file(claims_file, events)

    assert result["claims"][0]["status"] == "unsupported"
    assert result["claims"][0]["reason_code"] == "TEST_RUNNER_NOT_RECORDED"
