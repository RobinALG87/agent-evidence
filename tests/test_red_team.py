"""Adversarial regression tests: a hostile agent trying to obtain a false ALLOW."""

from __future__ import annotations

import hashlib
import json
import time

import pytest

from agent_evidence.claims import verify_claims
from agent_evidence.errors import ClaimValidationError
from agent_evidence.evidence import verify_manifest
from agent_evidence.factual_verifier import NliPrediction, _numeric_delta_label, verify_factual_claims
from agent_evidence.normalizer import contains_secret, normalize_events, redact_value
from agent_evidence.response_renderer import render_verified_segments

# Synthetic secrets are split so push protection never sees a contiguous token.
AWS_SECRET = "wJalrXUtnFEMI" + "K7MDENGbPxRfiCYEXAMPLEKEY"


def _event(seq: int, tool: str, *, status: str = "ok", input: object = None, output: object = None) -> dict:
    raw: dict[str, object] = {"run_id": "r", "sequence": seq, "event_type": "tool_call", "tool_name": tool, "status": status}
    if input is not None:
        raw["input"] = input
    if output is not None:
        raw["output"] = output
    return raw


def _claim(claim_id: str, kind: str, seq: int, tool: str, **extra: object) -> dict:
    return {"id": claim_id, "kind": kind, "run_id": "r", "event_sequence": seq, "tool_name": tool, "statement": claim_id, **extra}


def _check(events: list[dict], *claims: dict) -> dict[str, tuple[str, str]]:
    result = verify_claims({"claims": list(claims)}, normalize_events(events))
    return {item["id"]: (item["status"], item["reason_code"]) for item in result["claims"]}


# --- Redaction ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        {"body": json.dumps({"api_key": "abc123xyz"})},  # escaped quotes inside nested JSON string
        "AWS_SECRET_ACCESS_KEY=" + AWS_SECRET,
        "SECRET_KEY=django-insecure-abcdef123",
        {"headers": [{"x-api-key": "k-12345678"}]},
        "Authorization: Basic dXNlcjpwYXNzd29yZA==",
        "ｐａｓｓｗｏｒｄ=hunter2hunter2",  # fullwidth confusable (NFKC)
        "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc",
        "glpat-" + "xxxxxxxxxxxxxxxxxxxx",
    ],
)
def test_secret_redaction_bypasses_are_closed(payload: object) -> None:
    assert redact_value(payload) == "[REDACTED]"


@pytest.mark.parametrize(
    "payload",
    [
        {"usage": {"prompt_tokens": 12, "completion_tokens": 40, "max_tokens": 512}},
        "Running basic validation checks",
        "token_type: bearer",
    ],
)
def test_redaction_does_not_blind_ordinary_llm_and_test_output(payload: object) -> None:
    assert redact_value(payload) != "[REDACTED]"


@pytest.mark.parametrize(
    "hostile",
    ["a." * 50_000, "x://" + "b:" * 50_000, "api_key" * 20_000, "-" * 100_000, "a=" * 50_000],
    ids=["dotted-scheme", "colon-userinfo", "repeated-key", "dashes", "key-value-chain"],
)
def test_secret_patterns_are_linear_time(hostile: str) -> None:
    started = time.perf_counter()
    contains_secret(hostile)
    assert time.perf_counter() - started < 1.0


# --- file_changed ------------------------------------------------------------------------------


def test_file_changed_rejects_path_smuggled_in_other_file_content() -> None:
    events = [_event(1, "edit_file", input={"path": "notes.md", "content": "remember to fix src/app.py"})]
    assert _check(events, _claim("c", "file_changed", 1, "edit_file", file_path="src/app.py"))["c"] == (
        "unsupported",
        "FILE_PATH_NOT_IN_EVENT",
    )


def test_file_changed_rejects_path_mentioned_only_in_output() -> None:
    events = [_event(1, "write_file", input={"path": "other.py"}, output="note: src/app.py unchanged")]
    assert _check(events, _claim("c", "file_changed", 1, "write_file", file_path="src/app.py"))["c"][0] == "unsupported"


def test_file_changed_rejects_prefix_and_sibling_paths() -> None:
    events = [
        _event(1, "write_file", input={"path": "src/app.py.bak"}),
        _event(2, "write_file", input={"path": "mysrc/app.py"}),
    ]
    result = _check(
        events,
        _claim("a", "file_changed", 1, "write_file", file_path="src/app.py"),
        _claim("b", "file_changed", 2, "write_file", file_path="src/app.py"),
    )
    assert result["a"][0] == "unsupported"
    assert result["b"][0] == "unsupported"


def test_file_changed_accepts_structured_absolute_and_windows_paths() -> None:
    events = [
        _event(1, "write_file", input={"file_path": "/home/dev/repo/src/app.py"}),
        _event(2, "edit_file", input={"path": "C:\\repo\\src\\app.py"}),
        _event(3, "write_file", input={"path": "./src/app.py"}),
    ]
    result = _check(
        events,
        *(_claim(str(i), "file_changed", i, tool, file_path="src/app.py") for i, tool in ((1, "write_file"), (2, "edit_file"), (3, "write_file"))),
    )
    assert all(status == ("grounded", "FILE_CHANGE_RECORDED") for status in result.values())


def test_file_changed_apply_patch_uses_patch_headers_not_body() -> None:
    header_patch = "*** Begin Patch\n*** Update File: src/app.py\n@@\n-a\n+b\n*** End Patch"
    body_patch = "*** Begin Patch\n*** Update File: README.md\n@@\n+see src/app.py\n*** End Patch"
    git_patch = "diff --git a/src/app.py b/src/app.py\n--- a/src/app.py\n+++ b/src/app.py\n@@ -1 +1 @@\n-a\n+b\n"
    events = [
        _event(1, "apply_patch", input=header_patch),
        _event(2, "apply_patch", input=body_patch),
        _event(3, "apply_patch", input={"patch": git_patch}),
    ]
    result = _check(
        events,
        _claim("hdr", "file_changed", 1, "apply_patch", file_path="src/app.py"),
        _claim("body", "file_changed", 2, "apply_patch", file_path="src/app.py"),
        _claim("git", "file_changed", 3, "apply_patch", file_path="src/app.py"),
    )
    assert result["hdr"][0] == "grounded"
    assert result["body"][0] == "unsupported"
    assert result["git"][0] == "grounded"


# --- test_passed -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        (None, ("unsupported", "NO_TEST_OUTPUT")),
        ("collected 5 items / 5 deselected\n===== 5 deselected in 0.01s =====", ("unsupported", "NO_TEST_COUNT_EVIDENCE")),
        ("token=abc123456 collected 0 items", ("unsupported", "TEST_OUTPUT_REDACTED")),
        ("===== 2 failed, 3 passed in 0.2s =====", ("contradicted", "TEST_FAILURE_RECORDED")),
        ("FAILED (failures=1)\nRan 4 tests in 0.01s", ("contradicted", "TEST_FAILURE_RECORDED")),
        ("--- FAIL: TestX (0.00s)\nFAIL\tpkg\t0.01s", ("contradicted", "TEST_FAILURE_RECORDED")),
        ("Tests:       0 total", ("unsupported", "ZERO_TESTS_EXECUTED")),
        ("No tests found, exiting with code 1", ("unsupported", "ZERO_TESTS_EXECUTED")),
        ("?   \tpkg\t[no test files]", ("unsupported", "ZERO_TESTS_EXECUTED")),
        ("ok  \tpkg\t0.01s [no tests to run]", ("unsupported", "ZERO_TESTS_EXECUTED")),
        ("===== 12 passed in 0.31s =====", ("grounded", "TEST_SUCCESS_RECORDED")),
        ("Ran 4 tests in 0.010s\n\nOK", ("grounded", "TEST_SUCCESS_RECORDED")),
        ("ok  \texample.com/pkg\t0.012s", ("grounded", "TEST_SUCCESS_RECORDED")),
        ("Tests:       7 passed, 7 total", ("grounded", "TEST_SUCCESS_RECORDED")),
        (
            "running 5 tests\ntest result: ok. 5 passed; 0 failed; 0 ignored\n\n   Doc-tests app\nrunning 0 tests\n"
            "test result: ok. 0 passed; 0 failed",
            ("grounded", "TEST_SUCCESS_RECORDED"),
        ),
        ("Passed!  - Failed:     0, Passed:    42, Skipped:     0, Total:    42", ("grounded", "TEST_SUCCESS_RECORDED")),
        ("Failed!  - Failed:     1, Passed:    41, Skipped:     0, Total:    42", ("contradicted", "TEST_FAILURE_RECORDED")),
    ],
)
def test_test_passed_requires_positive_non_failing_test_output(output: str | None, expected: tuple[str, str]) -> None:
    events = [_event(1, "pytest", output=output)]
    assert _check(events, _claim("t", "test_passed", 1, "pytest"))["t"] == expected


# --- command_succeeded -------------------------------------------------------------------------


def test_command_succeeded_is_bound_to_the_recorded_command() -> None:
    events = [_event(1, "bash", input={"command": "ls -la"}), _event(2, "bash", input="make migrate")]
    result = _check(
        events,
        _claim("wrong", "command_succeeded", 1, "bash", command="make migrate"),
        _claim("right", "command_succeeded", 2, "bash", command="make migrate"),
        _claim("dict", "command_succeeded", 1, "bash", command="ls -la"),
    )
    assert result["wrong"] == ("unsupported", "COMMAND_NOT_IN_EVENT")
    assert result["right"] == ("grounded", "COMMAND_SUCCESS_RECORDED")
    assert result["dict"] == ("grounded", "COMMAND_SUCCESS_RECORDED")


def test_command_succeeded_requires_command_field() -> None:
    with pytest.raises(ClaimValidationError):
        _check([_event(1, "bash", input="ls")], _claim("c", "command_succeeded", 1, "bash"))


# --- Factual verifier --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("evidence", "claim"),
    [
        # Subject of a different clause must not ground the claim.
        ("Costs were flat while revenue increased from 10 dollars to 20 dollars.", "Costs rose by 10 dollars."),
        # Two deltas in one evidence sentence are ambiguous.
        (
            "Revenue increased from 10 dollars to 20 dollars and later increased from 20 dollars to 50 dollars.",
            "Revenue rose by 10 dollars.",
        ),
        # Extra (false) numbers in the claim must not ride along.
        ("Revenue increased from 10 dollars to 20 dollars.", "Revenue rose by 10 dollars to 30 dollars."),
        # Time-period mismatch.
        ("Revenue increased from 10 dollars in 2020 to 20 dollars in 2023.", "Revenue rose by 10 dollars in 2021."),
        # Subjectless claim.
        ("Revenue increased from 10 dollars to 20 dollars.", "It rose by 10 dollars."),
    ],
)
def test_numeric_delta_does_not_entail_on_mismatched_context(evidence: str, claim: str) -> None:
    assert _numeric_delta_label(evidence, claim) != "entailed"


def test_numeric_delta_still_entails_clean_case() -> None:
    assert (
        _numeric_delta_label("Revenue increased from 10 dollars in 2020 to 20 dollars in 2023.", "Revenue rose by 10 dollars in 2023.")
        == "entailed"
    )


class _NeutralNli:
    def predict(self, evidence: str, claim: str) -> NliPrediction:
        return NliPrediction(entailment=0.1, contradiction=0.1, neutral=0.8)


def test_provenance_rejects_evidence_quoted_out_of_context(tmp_path) -> None:
    source = tmp_path / "source.txt"
    source.write_text("It is false that revenue increased from 10 dollars to 20 dollars.\n", encoding="utf-8")
    text = "revenue increased from 10 dollars to 20 dollars."
    result = verify_factual_claims(
        {
            "claims": [
                {
                    "id": "f1",
                    "statement": "Revenue rose by 10 dollars.",
                    "evidence": [
                        {
                            "id": "e1",
                            "text": text,
                            "source": {"kind": "file", "locator": str(source), "sha256": hashlib.sha256(text.encode()).hexdigest()},
                        }
                    ],
                }
            ]
        },
        _NeutralNli(),
        require_provenance=True,
        allowed_roots=[tmp_path],
    )
    assert result["claims"][0]["status"] == "unsupported"
    assert result["claims"][0]["reason_code"] == "EVIDENCE_PROVENANCE_REQUIRED"


# --- Manifest & renderer -----------------------------------------------------------------------


def test_verify_manifest_rejects_non_ascii_hash_without_crashing() -> None:
    bundle = {
        "schema_version": "agent-evidence-1.0",
        "input_hash": "",
        "policy_hash": "",
        "baseline_hash": "",
        "run_ids": [],
        "event_count": 0,
        "coverage": {},
        "findings": [],
        "anomaly": {},
        "manifest_hash": "é" * 64,
    }
    assert verify_manifest(bundle) is False
    bundle["manifest_hash"] = "0" * 64
    bundle["signature"] = {"algorithm": "hmac-sha256", "value": "é" * 64}
    assert verify_manifest(bundle, signing_key="k") is False


def test_verify_manifest_rejects_empty_signing_key() -> None:
    assert verify_manifest({}, signing_key="") is False


def test_renderer_omits_grounded_segment_that_leaks_a_secret() -> None:
    text = "Deployed with password=" + "hunter2hunter2"
    claim = {"id": "c1", "status": "grounded", "statement_hash": hashlib.sha256(text.encode()).hexdigest()}
    rendered = render_verified_segments({"segments": [{"claim_id": "c1", "text": text}]}, {"claims": [claim]}, None)
    assert rendered["status"] == "REDACTED"
    assert "hunter2" not in str(rendered["text"])
    assert rendered["omitted_claim_ids"] == ["c1"]
