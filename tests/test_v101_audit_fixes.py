"""Regression tests for v1.0.1 audit fixes."""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import math
import re
import sys
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import agent_evidence.gate as gate_module
import agent_evidence.mcp_server as mcp_server
import agent_evidence.signing as signing_module
from agent_evidence import (
    __version__,
    commit_inputs,
    compile_attestation,
    release_decision,
    verify_and_render,
    verify_attestation,
    verify_evidence_manifest,
    verify_release_attestation,
)
from agent_evidence.adapters import parse_claude_code_jsonl, parse_otel_json
from agent_evidence.cli import EXIT_FAIL, EXIT_OK, main
from agent_evidence.commitment import load_commitment
from agent_evidence.errors import (
    ClaimValidationError,
    FactualClaimValidationError,
    PolicyValidationError,
    ResponseManifestError,
    TraceValidationError,
)
from agent_evidence.evidence import canonical_json, is_attestation_expired
from agent_evidence.factual_verifier import DEFAULT_NLI_REVISION, TransformerNliBackend, verify_factual_claims_file
from agent_evidence.intoto import DSSE_PAYLOAD_TYPE, dsse_pae, verify_dsse_envelope
from agent_evidence.normalizer import parse_jsonl
from agent_evidence.response_renderer import render_verified_response
from agent_evidence.service import load_policy
from agent_evidence.validation import loads_strict_json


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


def _rehash_and_sign(att: dict[str, object], signing_key: str | None = None) -> dict[str, object]:
    body = {k: v for k, v in att.items() if k not in {"attestation_hash", "signature"}}
    body["attestation_hash"] = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
    if signing_key is not None:
        sig = hmac.new(signing_key.encode("utf-8"), canonical_json(body).encode("utf-8"), hashlib.sha256).hexdigest()
        body["signature"] = {"algorithm": "hmac-sha256", "value": sig}
    return body


# --- Version & install hint regressions ---


def test_version_and_install_hints_use_agent_evidence_core():
    assert __version__ == "1.0.1"
    assert "agent-evidence-core[sign]" in signing_module._INSTALL_HINT
    with pytest.raises(ImportError, match=r"agent-evidence-core\[mcp\]"):
        original = mcp_server.FastMCP
        mcp_server.FastMCP = None
        try:
            mcp_server._require_mcp()
        finally:
            mcp_server.FastMCP = original

    repo_root = Path(__file__).resolve().parent.parent
    pattern = re.compile(r'pip install\s+"?agent-evidence\[')
    for rel in ("src/agent_evidence/mcp_server.py", "src/agent_evidence/signing.py", "SECURITY.md"):
        text = (repo_root / rel).read_text(encoding="utf-8")
        assert pattern.search(text) is None, f"stale package hint found in {rel}"


# --- M6: Duplicate JSON key rejection ---


def test_loads_strict_json_rejects_duplicate_keys_at_any_depth():
    with pytest.raises(ValueError, match="duplicate JSON key"):
        loads_strict_json('{"status":"BLOCK","status":"ALLOW"}')
    with pytest.raises(ValueError, match="duplicate JSON key"):
        loads_strict_json('{"outer":{"a":1,"a":2}}')


def test_duplicate_json_keys_fail_closed_across_verifiers(tmp_path: Path):
    # verify_release_attestation
    att_file = tmp_path / "dup_att.json"
    att_file.write_text('{"status":"BLOCK","status":"ALLOW"}', encoding="utf-8")
    res_att = verify_release_attestation(str(att_file))
    assert res_att["attestation_valid"] is False
    assert res_att["status"] == "INSUFFICIENT_EVIDENCE"
    assert "duplicate JSON key" in str(res_att["error"])

    # verify_evidence_manifest
    bundle_file = tmp_path / "dup_bundle.json"
    bundle_file.write_text('{"schema_version":"agent-evidence-1.0","schema_version":"evil"}', encoding="utf-8")
    res_bundle = verify_evidence_manifest(str(bundle_file))
    assert res_bundle["manifest_valid"] is False
    assert res_bundle["status"] == "INSUFFICIENT_EVIDENCE"
    assert "duplicate JSON key" in str(res_bundle["error"])

    # verify_dsse_envelope (even with a valid MAC over the duplicate-key payload!)
    payload_bytes = b'{"status":"BLOCK","status":"ALLOW"}'
    pae = dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes)
    sig = base64.b64encode(hmac.new(b"secret", pae, hashlib.sha256).digest()).decode("ascii")
    env = {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [{"sig": sig}],
    }
    assert verify_dsse_envelope(env, signing_key="secret") == (False, None)

    # policy / commitment / factual claims / renderer / normalizer / adapters
    dup_policy = tmp_path / "dup_policy.json"
    dup_policy.write_text('{"allowed_tools":["pytest"],"allowed_tools":["bash"]}', encoding="utf-8")
    with pytest.raises(PolicyValidationError):
        load_policy(dup_policy)

    dup_commit = tmp_path / "dup_commit.json"
    dup_commit.write_text('{"trace":"' + "a" * 64 + '","trace":"' + "b" * 64 + '"}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON key"):
        load_commitment(dup_commit)

    dup_factual = tmp_path / "dup_factual.json"
    dup_factual.write_text('{"claims":[],"claims":[]}', encoding="utf-8")
    with pytest.raises(FactualClaimValidationError):
        verify_factual_claims_file(dup_factual, backend=object())  # type: ignore[arg-type]

    dup_resp = tmp_path / "dup_resp.json"
    dup_resp.write_text('{"segments":[],"segments":[]}', encoding="utf-8")
    with pytest.raises(ResponseManifestError):
        render_verified_response(dup_resp, None, None)

    with pytest.raises(TraceValidationError):
        parse_jsonl('{"run_id":"r","sequence":1,"event_type":"tool_call","status":"failed","status":"passed"}')
    with pytest.raises(TraceValidationError):
        parse_claude_code_jsonl('{"type":"assistant","type":"user"}')
    with pytest.raises(TraceValidationError):
        parse_otel_json('{"resourceSpans":[],"resourceSpans":[]}')
    with pytest.raises(TraceValidationError):
        parse_otel_json('{"name":"a"}\n{"name":"b","name":"c"}')

    # release_decision blocks on duplicate keys in claims/policy/trace
    trace, baseline, policy, claims, _ = _write_gate_fixtures(tmp_path)
    claims.write_text('{"claims":[],"claims":[]}', encoding="utf-8")
    pinned = commit_inputs({"trace": trace, "baseline": baseline, "policy": policy})
    dec = release_decision(str(trace), str(baseline), str(policy), str(claims), commitment=pinned)
    assert dec["status"] == "BLOCK"
    assert "INVALID_CLAIMS" in dec["reason_codes"]

    # check_claims_file rejects duplicate keys
    with pytest.raises(ClaimValidationError):
        from agent_evidence.claims import check_claims_file

        check_claims_file(claims, [])


# --- M1: Normalize & optionally verify repo and commit_sha ---


def test_repo_normalization_and_commit_sha_validation(tmp_path: Path):
    trace, baseline, policy, claims, _ = _write_gate_fixtures(tmp_path)
    pinned = commit_inputs({"trace": trace, "baseline": baseline, "policy": policy})
    dec = release_decision(
        str(trace),
        str(baseline),
        str(policy),
        str(claims),
        commitment=pinned,
        signing_key="k1",
        repo="  https://GitHub.com/Org/Agent-Evidence.git/  ",
        commit_sha="0123456789abcdef",
    )
    att = dec["attestation"]
    assert att["repo"] == "https://github.com/org/agent-evidence"
    assert att["commit_sha"] == "0123456789abcdef"

    # Matches equivalent normalized expected_repo and exact expected_commit_sha
    assert (
        verify_attestation(
            att,
            signing_key="k1",
            expected_repo="https://GITHUB.COM/org/agent-evidence.git",
            expected_commit_sha="0123456789abcdef",
        )
        is True
    )
    # Rejects repo or commit mismatch
    assert verify_attestation(att, signing_key="k1", expected_repo="https://github.com/org/other") is False
    assert verify_attestation(att, signing_key="k1", expected_commit_sha="fedcba9876543210") is False
    assert verify_attestation(att, signing_key="k1", expected_commit_sha="not-a-sha") is False

    # Missing repo / commit_sha fails closed when expected is supplied
    no_meta = compile_attestation(dec, inputs=dec["inputs"], committed_inputs=dec["commitment"]["committed"])
    assert verify_attestation(no_meta, expected_repo="org/repo") is False
    assert verify_attestation(no_meta, expected_commit_sha="0123456789abcdef") is False

    # verify_release_attestation + CLI report REPO_MISMATCH / COMMIT_MISMATCH
    gate_path = tmp_path / "gate.json"
    gate_path.write_text(json.dumps(dec), encoding="utf-8")

    bad_repo = verify_release_attestation(
        str(gate_path), signing_key="k1", expected_repo="https://github.com/org/other"
    )
    assert bad_repo["status"] == "FAIL"
    assert bad_repo["release_allowed"] is False
    assert "REPO_MISMATCH" in bad_repo["reason_codes"]

    bad_sha = verify_release_attestation(str(gate_path), signing_key="k1", expected_commit_sha="abcdef0123456789")
    assert bad_sha["status"] == "FAIL"
    assert bad_sha["release_allowed"] is False
    assert "COMMIT_MISMATCH" in bad_sha["reason_codes"]

    verify_out = tmp_path / "verify_out.json"
    assert (
        main(
            [
                "verify-attestation",
                "--attestation",
                str(gate_path),
                "--signing-key",
                "k1",
                "--expected-repo",
                "https://github.com/org/agent-evidence.git",
                "--expected-commit-sha",
                "0123456789abcdef",
                "--output",
                str(verify_out),
            ]
        )
        == EXIT_OK
    )
    assert (
        main(
            [
                "verify-attestation",
                "--attestation",
                str(gate_path),
                "--signing-key",
                "k1",
                "--expected-repo",
                "https://github.com/org/wrong",
                "--expected-commit-sha",
                "0123456789abcdef",
                "--output",
                str(verify_out),
            ]
        )
        == EXIT_FAIL
    )
    out_data = json.loads(verify_out.read_text(encoding="utf-8"))
    assert "REPO_MISMATCH" in out_data["reason_codes"]


# --- M2: Hard-bound _cap_mcp_response wire size ---


def test_cap_mcp_response_strictly_bounds_ascii_wire_bytes():
    # Emoji expands 3x under ensure_ascii=True compared to UTF-8.
    payload = {
        "status": "BLOCK",
        "reason_codes": ["REASON_" + str(i) for i in range(40)],
        "error": "🚀" * 300,
        "huge_blob": "é" * 2000,
    }
    for limit in (128, 256, 512):
        capped = mcp_server._cap_mcp_response(payload, max_bytes=limit)
        wire = json.dumps(capped, ensure_ascii=True, separators=(",", ":"), default=str).encode("ascii")
        assert capped["truncated"] is True
        assert len(wire) <= limit

    # Even with tiny limit, returns minimal fallback {"truncated": True}
    tiny = mcp_server._cap_mcp_response(payload, max_bytes=32)
    assert tiny == {"truncated": True}
    assert len(json.dumps(tiny, ensure_ascii=True, separators=(",", ":"))) <= 32


# --- M3: RFC 8785 (JCS) number formatting ---


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (1.0, "1"),
        (0.0, "0"),
        (-0.0, "0"),
        (4.50, "4.5"),
        (1e20, "100000000000000000000"),
        (1e21, "1e+21"),
        (1.5e21, "1.5e+21"),
        (1e-6, "0.000001"),
        (1e-7, "1e-7"),
        (1.23e-7, "1.23e-7"),
        (2e-3, "0.002"),
        (1e30, "1e+30"),
        (1e-27, "1e-27"),
        (333333333.33333329, "333333333.3333333"),
        (-1.0, "-1"),
        (9007199254740992.0, "9007199254740992"),
    ],
)
def test_canonical_json_rfc8785_numbers(value: float, expected: str):
    assert canonical_json(value) == expected


def test_canonical_json_int_and_equivalent_float_match():
    assert canonical_json({"anomaly_review_threshold": 4}) == canonical_json({"anomaly_review_threshold": 4.0})
    assert canonical_json({"big_int": 10**30}) == '{"big_int":1000000000000000000000000000000}'
    assert canonical_json({"flag": True, "zero": False, "none": None}) == '{"flag":true,"none":null,"zero":false}'


# --- M4: Preserve SIGNATURE_INVALID / SIGNATURE_MISSING ---


def test_verify_release_attestation_preserves_signature_failure_codes(tmp_path: Path):
    trace, baseline, policy, claims, _ = _write_gate_fixtures(tmp_path)
    pinned = commit_inputs({"trace": trace, "baseline": baseline, "policy": policy})
    signed_dec = release_decision(
        str(trace),
        str(baseline),
        str(policy),
        str(claims),
        commitment=pinned,
        signing_key="real-key",
        ttl_seconds=60,
    )
    future = datetime.now(timezone.utc) + timedelta(seconds=300)

    signed_path = tmp_path / "signed.json"
    signed_path.write_text(json.dumps(signed_dec), encoding="utf-8")
    res_invalid = verify_release_attestation(
        str(signed_path),
        signing_key="wrong-key",
        now=future,
        require_signature=True,
    )
    assert res_invalid["status"] == "FAIL"
    assert res_invalid["signature"] == "invalid"
    for code in ("SIGNATURE_INVALID", "ATTESTATION_EXPIRED", "SIGNATURE_REQUIRED"):
        assert code in res_invalid["reason_codes"]

    unsigned_dec = copy.deepcopy(signed_dec)
    unsigned_dec["attestation"].pop("signature", None)
    unsigned_path = tmp_path / "unsigned.json"
    unsigned_path.write_text(json.dumps(unsigned_dec), encoding="utf-8")
    res_missing = verify_release_attestation(
        str(unsigned_path),
        signing_key="real-key",
        now=future,
        require_signature=True,
    )
    assert res_missing["status"] == "FAIL"
    assert res_missing["signature"] == "absent"
    for code in ("SIGNATURE_MISSING", "ATTESTATION_EXPIRED", "SIGNATURE_REQUIRED"):
        assert code in res_missing["reason_codes"]


# --- M5: Cross-check outer vs inner attestation metadata ---


@pytest.mark.parametrize(
    "field,new_val",
    [
        ("repo", "org/other"),
        ("commit_sha", "fedcba9876543210"),
        ("expires_at", "2099-01-01T00:00:00Z"),
        ("issued_at", "2020-01-01T00:00:00Z"),
    ],
)
def test_render_output_rejects_outer_inner_metadata_mismatch(tmp_path: Path, field: str, new_val: str):
    trace, baseline, policy, claims, response = _write_gate_fixtures(tmp_path)
    pinned = commit_inputs({"trace": trace, "baseline": baseline, "policy": policy, "response_manifest": response})
    rendered = verify_and_render(
        str(trace),
        str(baseline),
        str(policy),
        str(claims),
        str(response),
        commitment=pinned,
        ttl_seconds=600,
        repo="org/demo",
        commit_sha="0123456789abcdef",
    )
    tampered = copy.deepcopy(rendered)
    tampered["attestation"][field] = new_val
    tampered["attestation"] = _rehash_and_sign(tampered["attestation"])

    out_path = tmp_path / f"tampered_{field}.json"
    out_path.write_text(json.dumps(tampered), encoding="utf-8")
    res = verify_release_attestation(str(out_path))
    assert res["status"] == "FAIL"
    assert res["attestation_valid"] is False
    assert res["release_allowed"] is False
    assert "BOUND_CONTENT_MISMATCH" in res["reason_codes"]
    assert any(f"render {field} differs from the embedded decision" in p for p in res["problems"])


# --- L1: Timestamp & optional-field validation ---


def test_timestamp_and_optional_field_validation(tmp_path: Path):
    trace, baseline, policy, claims, _ = _write_gate_fixtures(tmp_path)
    pinned = commit_inputs({"trace": trace, "baseline": baseline, "policy": policy})
    dec = release_decision(str(trace), str(baseline), str(policy), str(claims), commitment=pinned)
    base_kwargs = {"inputs": dec["inputs"], "committed_inputs": dec["commitment"]["committed"]}

    # compile_attestation rejects inverted timestamps, bad issued_at, empty repo, invalid commit_sha
    with pytest.raises(ValueError, match="issued_at must not be after expires_at"):
        compile_attestation(dec, **base_kwargs, issued_at="2026-01-02T00:00:00Z", expires_at="2026-01-01T00:00:00Z")
    for bad_repo in ("", "   ", ".git", "/", "org/repo\n", 123):
        with pytest.raises(ValueError):
            compile_attestation(dec, **base_kwargs, repo=bad_repo)  # type: ignore[arg-type]
    for bad_sha in ("not-a-sha", "abc123", "ABCDEF1", "a" * 65, 123):
        with pytest.raises(ValueError):
            compile_attestation(dec, **base_kwargs, commit_sha=bad_sha)  # type: ignore[arg-type]

    # _valid_attestation_structure / verify_attestation also rejects even when re-hashed
    valid_att = compile_attestation(
        dec, **base_kwargs, issued_at="2026-01-01T00:00:00Z", expires_at="2026-01-01T01:00:00Z"
    )
    assert verify_attestation(valid_att, now=datetime(2026, 1, 1, 0, 59, 59, tzinfo=timezone.utc)) is True
    # Boundary: now == expires_at is expired!
    assert is_attestation_expired(valid_att, now=datetime(2026, 1, 1, 1, 0, 0, tzinfo=timezone.utc)) is True
    assert verify_attestation(valid_att, now=datetime(2026, 1, 1, 1, 0, 0, tzinfo=timezone.utc)) is False

    for patch in (
        {"issued_at": "2026-01-02T00:00:00Z"},
        {"issued_at": "bad-timestamp"},
        {"repo": ""},
        {"repo": 42},
        {"commit_sha": "not-a-sha"},
        {"commit_sha": 42},
    ):
        forged = _rehash_and_sign({**valid_att, **patch})
        assert verify_attestation(forged, check_expiry=False) is False


# --- L2: NLI SHA pin hardening ---


def test_nli_backend_rejects_bad_revision_and_refuses_pickle_fallback(monkeypatch):
    for bad_rev in ("main", "fa280487", DEFAULT_NLI_REVISION.upper(), "z" * 40, 123):
        with pytest.raises(ValueError, match="40-character lowercase hex"):
            TransformerNliBackend(revision=bad_rev)  # type: ignore[arg-type]

    class FakeAutoTokenizer:
        @classmethod
        def from_pretrained(cls, model_name: str, *, revision: str | None = None, trust_remote_code: bool = True):
            assert trust_remote_code is False
            return object()

    class FailingAutoModel:
        @classmethod
        def from_pretrained(
            cls,
            model_name: str,
            *,
            revision: str | None = None,
            trust_remote_code: bool = True,
            use_safetensors: bool = False,
        ):
            assert trust_remote_code is False
            assert use_safetensors is True
            raise OSError("model.safetensors not found")

    fake_transformers = types.ModuleType("transformers")
    fake_transformers.AutoTokenizer = FakeAutoTokenizer  # type: ignore[attr-defined]
    fake_transformers.AutoModelForSequenceClassification = FailingAutoModel  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "transformers", fake_transformers)

    with pytest.raises(RuntimeError, match="safetensors"):
        TransformerNliBackend()


# --- L3: Anomaly threshold single-read & validation ---


def test_policy_anomaly_threshold_reads_once_and_rejects_nonfinite(tmp_path: Path, monkeypatch):
    policy = tmp_path / "policy.json"
    policy.write_text(
        '{"allowed_tools":["pytest"],"approval_required":[],"anomaly_review_threshold":0.5}', encoding="utf-8"
    )

    read_count = 0
    real_safe_read_text = gate_module.safe_read_text

    def counting_read(*args, **kwargs):
        nonlocal read_count
        read_count += 1
        return real_safe_read_text(*args, **kwargs)

    monkeypatch.setattr(gate_module, "safe_read_text", counting_read)
    assert gate_module._policy_anomaly_threshold(policy, [tmp_path]) == 0.5
    assert read_count == 1

    # Non-finite anomaly score fails closed as anomaly_exceeded
    evidence = {
        "findings": [],
        "coverage": {"deterministic_checks": "complete", "anomaly": "complete"},
        "anomaly": {"enabled": True, "score": math.nan},
    }
    res = gate_module._build_trace_result(evidence, policy, [tmp_path])
    assert res["status"] == "INSUFFICIENT_EVIDENCE"
    assert res["anomaly_exceeded"] is True

    # Score exactly equal to threshold does NOT trigger strict '>' exceeded check
    evidence_eq = {
        "findings": [],
        "coverage": {"deterministic_checks": "complete", "anomaly": "complete"},
        "anomaly": {"enabled": True, "score": 0.5},
    }
    res_eq = gate_module._build_trace_result(evidence_eq, policy, [tmp_path])
    assert res_eq["status"] == "PASS"
    assert "anomaly_exceeded" not in res_eq
