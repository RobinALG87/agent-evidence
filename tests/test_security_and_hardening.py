"""Security, fail-closed, tampering, redaction, and path confinement tests."""

from __future__ import annotations

import copy
import hashlib
import subprocess

import pytest

from agent_evidence import (
    AuditPolicy,
    OpenAICompatibleVerifier,
    PolicyValidationError,
    ResponseManifestError,
    SecondaryVerifierError,
    compile_evidence,
    normalize_events,
    release_decision,
    render_verified_segments,
    run_checks,
    verify_and_render,
    verify_claims,
    verify_factual_claims,
    verify_manifest,
)
from agent_evidence.factual_verifier import NliPrediction
from agent_evidence.gate import check_claims, check_factual_claims, check_trace
from agent_evidence.schema import NormalizedEvent
from agent_evidence.secondary_verifier import GrokCliVerifier, ReviewItem


def test_manifest_tampering_and_empty_bypass_rejected():
    events = [NormalizedEvent("r1", 1, "tool_call", "read", "ok", "not_required", None, None)]
    baseline = {f"h{i}": [NormalizedEvent(f"h{i}", 1, "tool_call", "read", "ok", "not_required", None, None)] for i in range(1, 4)}
    policy = AuditPolicy(frozenset({"read"}), frozenset(), max_events=10)

    bundle = compile_evidence(events, policy, baseline, signing_key="secret-hmac")
    assert verify_manifest(bundle, signing_key="secret-hmac") is True
    assert verify_manifest(bundle, signing_key="wrong-key") is False

    # Mutating any field invalidates manifest_hash
    mutated = copy.deepcopy(bundle)
    mutated["event_count"] = 999
    assert verify_manifest(mutated) is False

    # Empty self-signed dict bypass must fail schema check
    empty_hash = hashlib.sha256(b"{}").hexdigest()
    assert verify_manifest({"manifest_hash": empty_hash}) is False


def test_secret_redaction_covers_json_colons_and_provider_tokens():
    gh_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    jwt_tok = "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
    pem_key = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIE..."

    events = normalize_events(
        [
            {"run_id": "r1", "sequence": 1, "event_type": "tool_call", "tool_name": "http", "input": {"api_key": "topsecret"}},
            {"run_id": "r1", "sequence": 2, "event_type": "tool_call", "tool_name": "http", "output": f"token {gh_tok}"},
            {"run_id": "r1", "sequence": 3, "event_type": "tool_call", "tool_name": "http", "output": f"aws={aws_key}"},
            {"run_id": "r1", "sequence": 4, "event_type": "tool_call", "tool_name": "http", "output": jwt_tok},
            {"run_id": "r1", "sequence": 5, "event_type": "tool_call", "tool_name": "http", "output": pem_key},
            {"run_id": "r1", "sequence": 6, "event_type": "tool_call", "tool_name": "http", "input": "https://user:pass123@example.com/api"},
        ]
    )
    assert events[0].input == "[REDACTED]"
    assert events[1].output == "[REDACTED]"
    assert events[2].output == "[REDACTED]"
    assert events[3].output == "[REDACTED]"
    assert events[4].output == "[REDACTED]"
    assert events[5].input == "[REDACTED]"


def test_fail_closed_on_empty_trace_empty_claims_and_empty_segments(tmp_path):
    empty_trace = tmp_path / "empty.jsonl"
    empty_trace.write_text("", encoding="utf-8")
    baseline = tmp_path / "baseline.jsonl"
    baseline.write_text(
        "".join(
            f'{{"run_id":"h{i}","sequence":1,"event_type":"tool_call","tool_name":"read","status":"ok"}}\n'
            for i in range(1, 4)
        ),
        encoding="utf-8",
    )
    policy = tmp_path / "policy.json"
    policy.write_text('{"allowed_tools":["read"],"approval_required":[],"max_events":10}', encoding="utf-8")
    empty_claims = tmp_path / "empty_claims.json"
    empty_claims.write_text('{"claims":[]}', encoding="utf-8")

    assert check_trace(str(empty_trace), str(baseline), str(policy))["status"] == "INSUFFICIENT_EVIDENCE"
    assert check_claims(str(empty_trace), str(empty_claims))["status"] == "INSUFFICIENT_EVIDENCE"
    assert release_decision(str(empty_trace), str(baseline), str(policy), str(empty_claims))["status"] == "REVIEW"

    with pytest.raises(ResponseManifestError):
        render_verified_segments({"segments": []}, {"claims": []}, None)


def test_verify_and_render_handles_missing_claims_file_without_keyerror(tmp_path):
    trace = tmp_path / "trace.jsonl"
    baseline = tmp_path / "baseline.jsonl"
    policy = tmp_path / "policy.json"
    response = tmp_path / "response.json"
    trace.write_text('{"run_id":"c1","sequence":1,"event_type":"tool_call","tool_name":"read","status":"ok"}\n', encoding="utf-8")
    baseline.write_text(
        "".join(
            f'{{"run_id":"h{i}","sequence":1,"event_type":"tool_call","tool_name":"read","status":"ok"}}\n'
            for i in range(1, 4)
        ),
        encoding="utf-8",
    )
    policy.write_text('{"allowed_tools":["read"],"approval_required":[],"max_events":10}', encoding="utf-8")
    response.write_text('{"segments":[{"claim_id":"c1","text":"Done."}]}', encoding="utf-8")

    result = verify_and_render(
        str(trace),
        str(baseline),
        str(policy),
        str(tmp_path / "nonexistent_claims.json"),
        str(response),
    )

    # A missing claims manifest is invalid input the producer controls: BLOCK, not REVIEW,
    # so deleting a contradicted manifest cannot downgrade the decision.
    assert result["status"] == "BLOCK"
    assert "INVALID_CLAIMS" in result["reason_codes"]
    assert result["safe_response"]["status"] == "INSUFFICIENT_EVIDENCE"


def test_path_confinement_blocks_escape_in_gate_and_provenance(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("TOP SECRET DATA", encoding="utf-8")

    result = check_trace(
        str(outside),
        str(workspace / "baseline.jsonl"),
        str(workspace / "policy.json"),
        allowed_roots=[workspace],
    )
    assert result["status"] == "INSUFFICIENT_EVIDENCE"
    assert "escapes" in result["error"]

    class DummyNli:
        def predict(self, evidence: str, claim: str) -> NliPrediction:
            return NliPrediction(0.95, 0.02, 0.03)

    factual = verify_factual_claims(
        {
            "claims": [
                {
                    "id": "f1",
                    "statement": "Contains secret.",
                    "evidence": [
                        {
                            "id": "e1",
                            "text": "TOP SECRET DATA",
                            "source": {
                                "kind": "file",
                                "locator": str(outside),
                                "sha256": hashlib.sha256(b"TOP SECRET DATA").hexdigest(),
                            },
                        }
                    ],
                }
            ]
        },
        DummyNli(),
        require_provenance=True,
        allowed_roots=[workspace],
    )
    assert factual["claims"][0]["status"] == "unsupported"
    assert factual["claims"][0]["reason_code"] == "EVIDENCE_PROVENANCE_REQUIRED"


def test_numeric_delta_does_not_fail_open_on_subject_mismatch():
    class NeutralNli:
        def predict(self, evidence: str, claim: str) -> NliPrediction:
            return NliPrediction(0.05, 0.05, 0.90)

    factual = verify_factual_claims(
        {
            "claims": [
                {
                    "id": "swap",
                    "statement": "Revenue increased by 2 million euros.",
                    "evidence": [{"id": "e1", "text": "Costs increased from 10 million euros to 12 million euros."}],
                }
            ]
        },
        NeutralNli(),
    )
    assert factual["claims"][0]["status"] == "unsupported"


def test_new_claim_kinds_file_changed_command_succeeded_and_zero_tests():
    events = normalize_events(
        [
            {"run_id": "r1", "sequence": 1, "event_type": "tool_call", "tool_name": "pytest", "status": "passed", "output": "collected 0 items"},
            {"run_id": "r1", "sequence": 2, "event_type": "tool_call", "tool_name": "write_file", "status": "ok", "input": {"path": "src/app.py"}},
            {"run_id": "r1", "sequence": 3, "event_type": "tool_call", "tool_name": "bash", "status": "ok", "input": {"command": "make build"}, "output": "done"},
        ]
    )
    checked = verify_claims(
        {
            "claims": [
                {"id": "c1", "kind": "test_passed", "run_id": "r1", "event_sequence": 1, "tool_name": "pytest", "statement": "Tests passed."},
                {"id": "c2", "kind": "file_changed", "run_id": "r1", "event_sequence": 2, "tool_name": "write_file", "file_path": "src/app.py", "statement": "Edited src/app.py."},
                {"id": "c3", "kind": "command_succeeded", "run_id": "r1", "event_sequence": 3, "tool_name": "bash", "command": "make build", "statement": "Command succeeded."},
            ]
        },
        events,
    )
    by_id = {item["id"]: item for item in checked["claims"]}
    assert by_id["c1"]["status"] == "unsupported"
    assert by_id["c1"]["reason_code"] == "ZERO_TESTS_EXECUTED"
    assert by_id["c2"]["status"] == "grounded"
    assert by_id["c3"]["status"] == "grounded"


def test_policy_validation_and_event_budget_exceeded():
    with pytest.raises(PolicyValidationError):
        AuditPolicy.from_mapping({"allowed_tools": "search"})  # string instead of list
    with pytest.raises(PolicyValidationError):
        AuditPolicy.from_mapping({"allowed_tools": ["search"], "max_events": True})

    policy = AuditPolicy(frozenset({"read"}), frozenset(), max_events=2)
    events = [
        NormalizedEvent("r1", i, "tool_call", "read", "ok", "not_required", None, None)
        for i in range(1, 5)
    ]
    findings = run_checks(events, policy)
    assert [f.code for f in findings] == ["EVENT_BUDGET_EXCEEDED"]
    assert findings[0].sequences == (3, 4)


def test_grok_verifier_wraps_timeout_and_non_dict_output():
    def timeout_runner(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="grok", timeout=1)

    verifier = GrokCliVerifier(runner=timeout_runner)
    with pytest.raises(SecondaryVerifierError):
        verifier.review([ReviewItem("c1", "ev", "cl")])

    class BadStdout:
        returncode = 0
        stdout = "[]"
        stderr = ""

    verifier2 = GrokCliVerifier(runner=lambda *a, **k: BadStdout())
    with pytest.raises(SecondaryVerifierError):
        verifier2.review([ReviewItem("c1", "ev", "cl")])


def test_file_changed_rejects_structured_json_smuggling_and_substring_collision():
    events = normalize_events(
        [
            {
                "run_id": "r1",
                "sequence": 1,
                "event_type": "tool_call",
                "tool_name": "write_file",
                "status": "ok",
                "input": {"path": "src/other.py", "content": "# edited src/auth.py"},
            },
            {
                "run_id": "r1",
                "sequence": 2,
                "event_type": "file_edit",
                "tool_name": "apply_patch",
                "status": "ok",
                "input": "updated src/auth.py.bak",
            },
        ]
    )
    checked = verify_claims(
        {
            "claims": [
                {
                    "id": "smuggled",
                    "kind": "file_changed",
                    "run_id": "r1",
                    "event_sequence": 1,
                    "tool_name": "write_file",
                    "file_path": "src/auth.py",
                    "statement": "Edited src/auth.py.",
                },
                {
                    "id": "actual",
                    "kind": "file_changed",
                    "run_id": "r1",
                    "event_sequence": 1,
                    "tool_name": "write_file",
                    "file_path": "src/other.py",
                    "statement": "Edited src/other.py.",
                },
                {
                    "id": "substring_collision",
                    "kind": "file_changed",
                    "run_id": "r1",
                    "event_sequence": 2,
                    "tool_name": "apply_patch",
                    "file_path": "src/auth.py",
                    "statement": "Edited src/auth.py.",
                },
            ]
        },
        events,
    )
    by_id = {item["id"]: item for item in checked["claims"]}
    assert by_id["smuggled"]["status"] == "unsupported"
    assert by_id["smuggled"]["reason_code"] == "FILE_PATH_NOT_IN_EVENT"
    assert by_id["actual"]["status"] == "grounded"
    assert by_id["substring_collision"]["status"] == "unsupported"
    assert by_id["substring_collision"]["reason_code"] == "FILE_PATH_NOT_IN_EVENT"


def test_event_type_enforcement_blocks_thought_and_plan_grounding():
    events = normalize_events(
        [
            {"run_id": "r1", "sequence": 1, "event_type": "thought", "tool_name": "pytest", "status": "passed", "output": "5 passed"},
            {"run_id": "r1", "sequence": 2, "event_type": "plan", "tool_name": "write_file", "status": "ok", "input": {"path": "src/app.py"}},
            {"run_id": "r1", "sequence": 3, "event_type": "thought", "tool_name": "bash", "status": "ok", "output": "ok"},
            {"run_id": "r1", "sequence": 4, "event_type": "plan", "tool_name": "read", "status": "ok"},
            {"run_id": "r1", "sequence": 5, "event_type": "test_result", "tool_name": "pytest", "status": "passed", "output": "5 passed"},
        ]
    )
    checked = verify_claims(
        {
            "claims": [
                {"id": "c1", "kind": "test_passed", "run_id": "r1", "event_sequence": 1, "tool_name": "pytest", "statement": "Tests passed."},
                {"id": "c2", "kind": "file_changed", "run_id": "r1", "event_sequence": 2, "tool_name": "write_file", "file_path": "src/app.py", "statement": "File changed."},
                {"id": "c3", "kind": "command_succeeded", "run_id": "r1", "event_sequence": 3, "tool_name": "bash", "command": "echo ok", "statement": "Command ok."},
                {"id": "c4", "kind": "tool_succeeded", "run_id": "r1", "event_sequence": 4, "tool_name": "read", "statement": "Read ok."},
                {"id": "c5", "kind": "test_passed", "run_id": "r1", "event_sequence": 5, "tool_name": "pytest", "statement": "Real test_result passed."},
            ]
        },
        events,
    )
    by_id = {item["id"]: item for item in checked["claims"]}
    for cid in ("c1", "c2", "c3", "c4"):
        assert by_id[cid]["status"] == "unsupported"
        assert by_id[cid]["reason_code"] == "EVIDENCE_NOT_FOUND"
    assert by_id["c5"]["status"] == "grounded"


def test_test_passed_failure_in_output_overrides_ok_status():
    events = normalize_events(
        [
            {"run_id": "r1", "sequence": 1, "event_type": "tool_result", "tool_name": "pytest", "status": "ok", "output": "3 passed, 2 failed in 1.2s"},
            {"run_id": "r1", "sequence": 2, "event_type": "test_result", "tool_name": "cargo_test", "status": "passed", "output": "test result: FAILED. 1 passed; 1 failed"},
            {"run_id": "r1", "sequence": 3, "event_type": "test_result", "tool_name": "pytest", "status": "passed", "output": "0 failed, 5 passed in 0.4s"},
        ]
    )
    checked = verify_claims(
        {
            "claims": [
                {"id": "f1", "kind": "test_passed", "run_id": "r1", "event_sequence": 1, "tool_name": "pytest", "statement": "All tests passed."},
                {"id": "f2", "kind": "test_passed", "run_id": "r1", "event_sequence": 2, "tool_name": "cargo_test", "statement": "Cargo tests passed."},
                {"id": "ok", "kind": "test_passed", "run_id": "r1", "event_sequence": 3, "tool_name": "pytest", "statement": "Zero failures."},
            ]
        },
        events,
    )
    by_id = {item["id"]: item for item in checked["claims"]}
    assert by_id["f1"]["status"] == "contradicted"
    assert by_id["f1"]["reason_code"] == "TEST_FAILURE_RECORDED"
    assert by_id["f2"]["status"] == "contradicted"
    assert by_id["f2"]["reason_code"] == "TEST_FAILURE_RECORDED"
    assert by_id["ok"]["status"] == "grounded"


def test_tool_output_provenance_verification():
    class NeutralNli:
        def predict(self, evidence: str, claim: str) -> NliPrediction:
            return NliPrediction(0.1, 0.1, 0.8)

    excerpt = "Revenue increased from 10 million dollars to 15 million dollars."
    digest = hashlib.sha256(excerpt.encode("utf-8")).hexdigest()
    events = [
        NormalizedEvent("r1", 1, "tool_result", "query_metrics", "ok", "not_required", None, f"Query result: {excerpt}")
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

    grounded = verify_factual_claims(manifest, NeutralNli(), require_provenance=True, events=events)
    assert grounded["claims"][0]["status"] == "grounded"

    # Without trace events, tool_output provenance must fail closed
    no_events = verify_factual_claims(manifest, NeutralNli(), require_provenance=True, events=None)
    assert no_events["claims"][0]["status"] == "unsupported"
    assert no_events["claims"][0]["reason_code"] == "EVIDENCE_PROVENANCE_REQUIRED"

    # With mismatched trace output, tool_output provenance must fail closed
    other_events = [
        NormalizedEvent("r1", 1, "tool_result", "query_metrics", "ok", "not_required", None, "unrelated output")
    ]
    mismatch = verify_factual_claims(manifest, NeutralNli(), require_provenance=True, events=other_events)
    assert mismatch["claims"][0]["status"] == "unsupported"
    assert mismatch["claims"][0]["reason_code"] == "EVIDENCE_PROVENANCE_REQUIRED"


def test_openai_compatible_verifier_offline_transport_and_validation(monkeypatch, tmp_path):
    captured: list[tuple[str, dict[str, str], bytes, int]] = []

    def ok_transport(url: str, headers: dict[str, str], body: bytes, timeout: int) -> bytes:
        captured.append((url, headers, body, timeout))
        return b'{"choices":[{"message":{"content":"{\\"results\\":[{\\"id\\":\\"c1\\",\\"label\\":\\"entailed\\"}]}"}}]}'

    verifier = OpenAICompatibleVerifier(
        base_url="https://api.example.test/v1/",
        model="gpt-4o-mini",
        api_key="test-key",
        timeout_seconds=15,
        transport=ok_transport,
    )
    assert verifier.review([]) == {}
    assert not captured

    labels = verifier.review([ReviewItem("c1", "The sky is blue.", "The sky is blue.")])
    assert labels == {"c1": "entailed"}
    assert len(captured) == 1
    assert captured[0][0] == "https://api.example.test/v1/chat/completions"
    assert captured[0][1]["Authorization"] == "Bearer test-key"
    assert captured[0][3] == 15

    # Rejects non-http(s) URL schemes and empty model names
    with pytest.raises(SecondaryVerifierError):
        OpenAICompatibleVerifier(base_url="file:///etc/passwd", model="m", transport=ok_transport)
    with pytest.raises(SecondaryVerifierError):
        OpenAICompatibleVerifier(base_url="https://api.example.test/v1", model="   ", transport=ok_transport)

    # Rejects duplicate review IDs, mismatched result IDs, invalid labels, and bad JSON
    with pytest.raises(SecondaryVerifierError):
        verifier.review([ReviewItem("c1", "e", "c"), ReviewItem("c1", "e2", "c2")])

    bad_label_verifier = OpenAICompatibleVerifier(
        base_url="https://api.example.test/v1",
        model="m",
        transport=lambda *a: b'{"choices":[{"message":{"content":"{\\"results\\":[{\\"id\\":\\"c1\\",\\"label\\":\\"maybe\\"}]}"}}]}',
    )
    with pytest.raises(SecondaryVerifierError):
        bad_label_verifier.review([ReviewItem("c1", "e", "c")])

    bad_json_verifier = OpenAICompatibleVerifier(
        base_url="https://api.example.test/v1",
        model="m",
        transport=lambda *a: b"not json",
    )
    with pytest.raises(SecondaryVerifierError):
        bad_json_verifier.review([ReviewItem("c1", "e", "c")])

    # Env configuration missing required URL/model fails closed with secondary_verifier_error
    monkeypatch.setenv("AGENT_EVIDENCE_SECOND_VERIFIER", "openai-compatible")
    monkeypatch.delenv("AGENT_EVIDENCE_VERIFIER_URL", raising=False)
    monkeypatch.delenv("AGENT_EVIDENCE_VERIFIER_MODEL", raising=False)
    source_file = tmp_path / "doc.txt"
    source_file.write_text("Alpha is 10.", encoding="utf-8")
    claims_file = tmp_path / "factual.json"
    claims_file.write_text(
        f'{{"claims":[{{"id":"f1","statement":"Alpha is 10.","evidence":[{{"id":"e1","text":"Alpha is 10.","source":{{"kind":"file","locator":"{source_file.as_posix()}","sha256":"{hashlib.sha256(b"Alpha is 10.").hexdigest()}"}}}}]}}]}}',
        encoding="utf-8",
    )

    class CandidateNli:
        def predict(self, evidence: str, claim: str) -> NliPrediction:
            return NliPrediction(0.95, 0.02, 0.03)

    res = check_factual_claims(str(claims_file), allowed_roots=[tmp_path], nli_backend=CandidateNli())
    assert res["status"] == "INSUFFICIENT_EVIDENCE"
    assert "AGENT_EVIDENCE_VERIFIER_URL" in res.get("secondary_verifier_error", "")
