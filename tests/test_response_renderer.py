import hashlib
import json

import pytest

from agent_evidence.response_renderer import ResponseManifestError, render_verified_response


def _hash(text):
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


def test_renderer_emits_only_grounded_claims(tmp_path):
    manifest = tmp_path / "response.json"
    manifest.write_text(
        json.dumps(
            {
                "segments": [
                    {"claim_id": "c1", "text": "Tests passed."},
                    {"claim_id": "c2", "text": "Coverage is 95 percent."},
                    {"claim_id": "c3", "text": "The build succeeded."},
                ]
            }
        ),
        encoding="utf-8",
    )
    action_result = {
        "claims": [
            {
                "id": "c1",
                "status": "grounded",
                "statement_hash": _hash("Tests passed."),
                "verified_text": "Test run `pytest` reported passing tests (run `r1`, event 1).",
            },
            {"id": "c3", "status": "contradicted", "statement_hash": _hash("The build succeeded.")},
        ]
    }
    factual_result = {
        "claims": [
            {"id": "c2", "status": "unsupported", "statement_hash": _hash("Coverage is 95 percent.")},
        ]
    }

    result = render_verified_response(manifest, action_result, factual_result)

    assert result["status"] == "REDACTED"
    assert result["text"] == (
        "Test run `pytest` reported passing tests (run `r1`, event 1)."
        "\n\nSome claims were omitted because evidence was insufficient or contradictory."
    )
    assert result["included_claim_ids"] == ["c1"]
    assert result["rendered_from"] == {"c1": "trace_fields"}
    assert result["omitted_claim_ids"] == ["c2", "c3"]


def test_renderer_rejects_text_that_differs_from_verified_claim(tmp_path):
    manifest = tmp_path / "response.json"
    manifest.write_text(
        '{"segments":[{"claim_id":"c1","text":"All tests passed."}]}',
        encoding="utf-8",
    )
    action_result = {
        "claims": [
            {"id": "c1", "status": "grounded", "statement_hash": _hash("Tests passed.")},
        ]
    }

    with pytest.raises(ResponseManifestError, match="text does not match"):
        render_verified_response(manifest, action_result, None)


def test_grounded_action_claim_without_verified_text_is_withheld(tmp_path):
    manifest = tmp_path / "response.json"
    manifest.write_text('{"segments":[{"claim_id":"c1","text":"All tests passed."}]}', encoding="utf-8")
    action_result = {"claims": [{"id": "c1", "status": "grounded", "statement_hash": _hash("All tests passed.")}]}

    result = render_verified_response(manifest, action_result, None)

    assert result["included_claim_ids"] == []
    assert "All tests passed." not in result["text"]
