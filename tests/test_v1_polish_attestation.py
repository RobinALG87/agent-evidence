"""Tests for RFC 8785 JCS, attestation expiry/repo binding, mandatory signatures, and anomaly escalation."""

from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from agent_evidence import (
    commit_inputs,
    compile_attestation,
    release_decision,
    verify_and_render,
    verify_attestation,
    verify_release_attestation,
)
from agent_evidence.cli import EXIT_FAIL, EXIT_OK, main
from agent_evidence.evidence import canonical_json
from agent_evidence.gate import check_trace


def _write_gate_fixtures(tmp_path: Path, *, policy_extra: dict[str, object] | None = None):
    trace = tmp_path / "trace.jsonl"
    baseline = tmp_path / "baseline.jsonl"
    policy = tmp_path / "policy.json"
    claims = tmp_path / "claims.json"
    response = tmp_path / "response.json"
    trace.write_text(
        '{"run_id":"candidate","sequence":1,"event_type":"tool_call","tool_name":"pytest","status":"passed","output":"3 passed"}\n',
        encoding="utf-8",
    )
    baseline.write_text(
        "".join(
            f'{{"run_id":"h{i}","sequence":1,"event_type":"tool_call","tool_name":"pytest","status":"passed"}}\n'
            for i in range(1, 4)
        ),
        encoding="utf-8",
    )
    policy_obj: dict[str, object] = {"allowed_tools": ["pytest"], "approval_required": [], "max_events": 10}
    if policy_extra:
        policy_obj.update(policy_extra)
    policy.write_text(json.dumps(policy_obj), encoding="utf-8")
    claims.write_text(
        '{"claims":[{"id":"t1","kind":"test_passed","run_id":"candidate","event_sequence":1,"tool_name":"pytest","statement":"Tests passed."}]}',
        encoding="utf-8",
    )
    response.write_text(
        '{"segments":[{"claim_id":"t1","text":"Tests passed."}]}',
        encoding="utf-8",
    )
    return trace, baseline, policy, claims, response


# --- 1. RFC 8785 JCS canonical JSON ---


def test_canonical_json_normalizes_negative_zero_recursively():
    assert canonical_json(-0.0) == "0"
    assert canonical_json({"a": -0.0, "b": [-0.0, {"c": (-0.0, 1.5)}]}) == '{"a":0,"b":[0,{"c":[0,1.5]}]}'
    assert canonical_json({"neg": -0.0}) == canonical_json({"neg": 0})


@pytest.mark.parametrize("bad_value", [float("nan"), float("inf"), float("-inf")])
def test_canonical_json_rejects_nan_and_infinity(bad_value):
    with pytest.raises(ValueError):
        canonical_json(bad_value)
    with pytest.raises(ValueError):
        canonical_json({"nested": [1, bad_value]})


def test_canonical_json_sorts_keys_by_utf16be_code_units():
    # U+1F600 encodes in UTF-16BE as D83D DE00, which sorts BEFORE BMP U+E000 (E000).
    # Standard Python str/code-point sorting places U+E000 before U+1F600.
    bmp_pua = "\ue000"
    supplementary = "\U0001f600"
    payload = {bmp_pua: 1, supplementary: 2, "nested": {bmp_pua: "b", supplementary: "a"}}
    rendered = canonical_json(payload)
    assert rendered.index(supplementary) < rendered.index(bmp_pua)
    assert rendered == f'{{"nested":{{"{supplementary}":"a","{bmp_pua}":"b"}},"{supplementary}":2,"{bmp_pua}":1}}'


# --- 2. Optional expiry & repo binding ---


def test_compile_attestation_omits_optional_fields_when_unset(tmp_path):
    trace, baseline, policy, claims, _ = _write_gate_fixtures(tmp_path)
    pinned = commit_inputs({"trace": trace, "baseline": baseline, "policy": policy})
    decision = release_decision(str(trace), str(baseline), str(policy), str(claims), commitment=pinned)
    att = decision["attestation"]
    for field in ("issued_at", "expires_at", "repo", "commit_sha"):
        assert field not in att


def test_attestation_expiry_and_repo_binding_roundtrip(tmp_path):
    trace, baseline, policy, claims, response = _write_gate_fixtures(tmp_path)
    pinned = commit_inputs({"trace": trace, "baseline": baseline, "policy": policy, "response_manifest": response})
    commit_file = tmp_path / "commit.json"
    commit_file.write_text(json.dumps(pinned.to_dict()), encoding="utf-8")

    gate_out = tmp_path / "gate.json"
    rc = main(
        [
            "gate",
            "--input",
            str(trace),
            "--baseline",
            str(baseline),
            "--policy",
            str(policy),
            "--claims",
            str(claims),
            "--commitment",
            str(commit_file),
            "--signing-key",
            "test-secret-key",
            "--ttl-seconds",
            "300",
            "--repo",
            "org/agent-evidence",
            "--commit-sha",
            "0123456789abcdef",
            "--output",
            str(gate_out),
        ]
    )
    assert rc == EXIT_OK
    gate_data = json.loads(gate_out.read_text(encoding="utf-8"))
    att = gate_data["attestation"]
    assert att["repo"] == "org/agent-evidence"
    assert att["commit_sha"] == "0123456789abcdef"
    assert isinstance(att["issued_at"], str) and att["issued_at"].endswith("Z")
    assert isinstance(att["expires_at"], str) and att["expires_at"].endswith("Z")

    # Tampering with repo or commit_sha breaks attestation hash
    mutated = copy.deepcopy(att)
    mutated["repo"] = "evil/repo"
    assert verify_attestation(mutated, signing_key="test-secret-key") is False

    # Valid before expiry
    verified = verify_release_attestation(str(gate_out), signing_key="test-secret-key")
    assert verified["status"] == "PASS"
    assert verified["attestation_valid"] is True
    assert verified["release_allowed"] is True

    # Expired when verified past expires_at
    future = datetime.now(timezone.utc) + timedelta(seconds=600)
    assert verify_attestation(att, signing_key="test-secret-key", now=future) is False
    expired_res = verify_release_attestation(str(gate_out), signing_key="test-secret-key", now=future)
    assert expired_res["status"] == "FAIL"
    assert expired_res["attestation_valid"] is False
    assert expired_res["release_allowed"] is False
    assert "ATTESTATION_EXPIRED" in expired_res["problems"]

    # CLI render also binds ttl-seconds, repo, and commit-sha
    render_out = tmp_path / "render.json"
    rc_render = main(
        [
            "render",
            "--input",
            str(trace),
            "--baseline",
            str(baseline),
            "--policy",
            str(policy),
            "--claims",
            str(claims),
            "--response-manifest",
            str(response),
            "--commitment",
            str(commit_file),
            "--signing-key",
            "test-secret-key",
            "--ttl-seconds",
            "120",
            "--repo",
            "org/agent-evidence",
            "--commit-sha",
            "fedcba9876543210",
            "--output",
            str(render_out),
        ]
    )
    assert rc_render == EXIT_OK
    render_data = json.loads(render_out.read_text(encoding="utf-8"))
    assert render_data["attestation"]["repo"] == "org/agent-evidence"
    assert render_data["attestation"]["commit_sha"] == "fedcba9876543210"
    assert render_data["attestation"]["expires_at"] == render_data["decision"]["attestation"]["expires_at"]
    assert verify_release_attestation(str(render_out), signing_key="test-secret-key")["release_allowed"] is True


def test_malformed_expires_at_fails_with_attestation_expired(tmp_path):
    trace, baseline, policy, claims, _ = _write_gate_fixtures(tmp_path)
    pinned = commit_inputs({"trace": trace, "baseline": baseline, "policy": policy})
    decision = release_decision(str(trace), str(baseline), str(policy), str(claims), commitment=pinned)
    att = compile_attestation(
        decision,
        inputs=decision["inputs"],
        committed_inputs=decision["commitment"]["committed"],
        issued_at="2026-01-01T00:00:00Z",
        expires_at="2026-01-01T00:05:00Z",
    )
    # Manually corrupt expires_at and re-hash? Even simpler: verify malformed expires_at in file
    bad_att = copy.deepcopy(att)
    bad_att["expires_at"] = "not-a-timestamp"
    att_file = tmp_path / "bad_exp.json"
    att_file.write_text(json.dumps(bad_att), encoding="utf-8")
    res = verify_release_attestation(str(att_file))
    assert res["status"] == "FAIL"
    assert res["release_allowed"] is False
    assert "ATTESTATION_EXPIRED" in res["problems"]


# --- 3. Mandatory signature flag ---


def test_require_signature_rejects_unsigned_and_unchecked(tmp_path):
    trace, baseline, policy, claims, _ = _write_gate_fixtures(tmp_path)
    pinned = commit_inputs({"trace": trace, "baseline": baseline, "policy": policy})

    # Unsigned attestation
    unsigned_decision = release_decision(str(trace), str(baseline), str(policy), str(claims), commitment=pinned)
    unsigned_path = tmp_path / "unsigned.json"
    unsigned_path.write_text(json.dumps(unsigned_decision), encoding="utf-8")

    res_unsigned = verify_release_attestation(str(unsigned_path), require_signature=True)
    assert res_unsigned["status"] == "FAIL"
    assert res_unsigned["attestation_valid"] is False
    assert res_unsigned["release_allowed"] is False
    assert res_unsigned["signature"] == "absent"
    assert "SIGNATURE_REQUIRED" in res_unsigned["problems"]

    # CLI verify-attestation --require-signature exits 1
    cli_out = tmp_path / "cli_verify.json"
    rc = main(["verify-attestation", "--attestation", str(unsigned_path), "--require-signature", "--output", str(cli_out)])
    assert rc == EXIT_FAIL
    cli_res = json.loads(cli_out.read_text(encoding="utf-8"))
    assert cli_res["status"] == "FAIL"
    assert "SIGNATURE_REQUIRED" in cli_res["problems"]

    # Signed attestation verified without a key (signature == "not_checked")
    signed_decision = release_decision(
        str(trace), str(baseline), str(policy), str(claims), commitment=pinned, signing_key="secret-123"
    )
    signed_path = tmp_path / "signed.json"
    signed_path.write_text(json.dumps(signed_decision), encoding="utf-8")

    res_unchecked = verify_release_attestation(str(signed_path), require_signature=True)
    assert res_unchecked["status"] == "FAIL"
    assert res_unchecked["attestation_valid"] is False
    assert res_unchecked["release_allowed"] is False
    assert res_unchecked["signature"] == "not_checked"
    assert "SIGNATURE_REQUIRED" in res_unchecked["problems"]

    # Signed attestation verified with matching key passes
    res_verified = verify_release_attestation(str(signed_path), signing_key="secret-123", require_signature=True)
    assert res_verified["status"] == "PASS"
    assert res_verified["attestation_valid"] is True
    assert res_verified["release_allowed"] is True
    assert res_verified["signature"] == "verified"


# --- 4. Anomaly threshold escalation ---


def test_anomaly_threshold_escalates_check_trace_and_release_decision_to_review(tmp_path):
    trace, baseline, policy, claims, _ = _write_gate_fixtures(tmp_path, policy_extra={"anomaly_review_threshold": 0.1})
    # Give the candidate trace many more events than the 1-event baseline runs so anomaly score > 0.1
    trace.write_text(
        "".join(
            f'{{"run_id":"candidate","sequence":{i},"event_type":"tool_call","tool_name":"pytest","status":"passed","output":"3 passed"}}\n'
            for i in range(1, 7)
        ),
        encoding="utf-8",
    )

    trace_res = check_trace(str(trace), str(baseline), str(policy))
    assert trace_res["evidence"]["anomaly"]["enabled"] is True
    assert trace_res["evidence"]["anomaly"]["score"] > 0.1
    assert trace_res["status"] == "INSUFFICIENT_EVIDENCE"
    assert trace_res["anomaly_exceeded"] is True

    pinned = commit_inputs({"trace": trace, "baseline": baseline, "policy": policy})
    decision = release_decision(str(trace), str(baseline), str(policy), str(claims), commitment=pinned)
    assert decision["status"] == "REVIEW"
    assert "ANOMALY_THRESHOLD_EXCEEDED" in decision["reason_codes"]

    # High threshold does NOT escalate
    policy.write_text(
        json.dumps({"allowed_tools": ["pytest"], "approval_required": [], "max_events": 10, "anomaly_review_threshold": 100.0}),
        encoding="utf-8",
    )
    pinned_high = commit_inputs({"trace": trace, "baseline": baseline, "policy": policy})
    decision_ok = release_decision(str(trace), str(baseline), str(policy), str(claims), commitment=pinned_high)
    assert decision_ok["status"] == "ALLOW"
    assert "ANOMALY_THRESHOLD_EXCEEDED" not in decision_ok["reason_codes"]


def test_verify_and_render_with_ttl_repo_commit_sha(tmp_path):
    trace, baseline, policy, claims, response = _write_gate_fixtures(tmp_path)
    pinned = commit_inputs({"trace": trace, "baseline": baseline, "policy": policy, "response_manifest": response})
    rendered = verify_and_render(
        str(trace),
        str(baseline),
        str(policy),
        str(claims),
        str(response),
        commitment=pinned,
        ttl_seconds=60,
        repo="org/demo",
        commit_sha="abc1234",
    )
    assert rendered["status"] == "ALLOW"
    assert rendered["attestation"]["repo"] == "org/demo"
    assert rendered["attestation"]["commit_sha"] == "abc1234"
    assert "expires_at" in rendered["attestation"]
