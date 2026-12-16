"""Tests for release attestation compilation, verification, HMAC signing, CLI, and MCP."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json

from agent_evidence import (
    ATTESTATION_SCHEMA_VERSION,
    commit_inputs,
    compile_attestation,
    release_decision,
    verify_and_render,
    verify_attestation,
    verify_release_attestation,
)
from agent_evidence.cli import EXIT_FAIL, EXIT_OK, EXIT_REVIEW, main
from agent_evidence.mcp_server import verify_release_attestation_mcp


def _subset(result, **expected):
    return {key: result.get(key) for key in expected} == expected

def _write_gate_fixtures(tmp_path):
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
    policy.write_text('{"allowed_tools":["pytest"],"approval_required":[],"max_events":10}', encoding="utf-8")
    claims.write_text(
        '{"claims":[{"id":"t1","kind":"test_passed","run_id":"candidate","event_sequence":1,"tool_name":"pytest","statement":"Tests passed."}]}',
        encoding="utf-8",
    )
    response.write_text(
        '{"segments":[{"claim_id":"t1","text":"Tests passed."}]}',
        encoding="utf-8",
    )
    return trace, baseline, policy, claims, response


def test_compile_and_verify_attestation_integrity_and_tampering(tmp_path):
    trace, baseline, policy, claims, response = _write_gate_fixtures(tmp_path)

    pinned = commit_inputs({"trace": trace, "baseline": baseline, "policy": policy})
    decision = release_decision(str(trace), str(baseline), str(policy), str(claims), commitment=pinned)
    att = decision["attestation"]
    assert att["schema_version"] == ATTESTATION_SCHEMA_VERSION
    assert att["status"] == "ALLOW"
    assert att["committed_inputs"] == ["baseline", "policy", "trace"]
    assert att["trace_manifest_hash"] == decision["trace"]["evidence"]["manifest_hash"]
    assert att["claims_hash"] is not None
    assert att["factual_claims_hash"] is None
    assert att["safe_response_hash"] is None
    assert verify_attestation(att) is True

    # Tampering with status, reason_codes, or any hash must fail verification
    for field, bad_value in [
        ("status", "BLOCK"),
        ("reason_codes", ["TAMPERED"]),
        ("trace_manifest_hash", "0" * 64),
        ("claims_hash", "f" * 64),
        ("safe_response_hash", "a" * 64),
        ("attestation_hash", "b" * 64),
    ]:
        mutated = copy.deepcopy(att)
        mutated[field] = bad_value
        assert verify_attestation(mutated) is False

    # Self-signed empty dict or missing required fields must fail schema check
    empty_hash = hashlib.sha256(b"{}").hexdigest()
    assert verify_attestation({"attestation_hash": empty_hash}) is False
    assert verify_attestation("not-a-mapping") is False  # type: ignore[arg-type]

    # verify_and_render binds safe_response_hash
    rendered = verify_and_render(str(trace), str(baseline), str(policy), str(claims), str(response), commitment=pinned)
    render_att = rendered["attestation"]
    assert render_att["safe_response_hash"] is not None
    assert verify_attestation(render_att) is True


def test_attestation_hmac_signing_and_verification(tmp_path):
    trace, baseline, policy, claims, _ = _write_gate_fixtures(tmp_path)
    decision = release_decision(
        str(trace),
        str(baseline),
        str(policy),
        str(claims),
        signing_key="release-signing-key",
    )
    att = decision["attestation"]
    assert att["signature"]["algorithm"] == "hmac-sha256"
    assert verify_attestation(att, signing_key="release-signing-key") is True
    assert verify_attestation(att, signing_key="wrong-key") is False

    # Stripping signature must fail when signing_key is required
    unsigned = {k: v for k, v in att.items() if k != "signature"}
    assert verify_attestation(unsigned) is True
    assert verify_attestation(unsigned, signing_key="release-signing-key") is False

    # Direct compile_attestation with bytes signing_key
    direct = compile_attestation(decision, signing_key=b"bytes-secret")
    assert verify_attestation(direct, signing_key=b"bytes-secret") is True
    assert verify_attestation(direct, signing_key=b"other-secret") is False


def test_verify_release_attestation_bare_and_wrapped_and_confinement(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    trace, baseline, policy, claims, _ = _write_gate_fixtures(workspace)
    decision = release_decision(
        str(trace),
        str(baseline),
        str(policy),
        str(claims),
        signing_key="k1",
    )

    wrapped_path = workspace / "gate_output.json"
    wrapped_path.write_text(json.dumps(decision), encoding="utf-8")
    bare_path = workspace / "attestation.json"
    bare_path.write_text(json.dumps(decision["attestation"]), encoding="utf-8")

    wrapped = verify_release_attestation(str(wrapped_path), allowed_roots=[workspace], signing_key="k1")
    assert _subset(wrapped, status="PASS", attestation_valid=True, scope="gate_output", signature="verified")
    bare = verify_release_attestation(str(bare_path), allowed_roots=[workspace], signing_key="k1")
    assert _subset(bare, status="PASS", attestation_valid=True, scope="attestation", signature="verified")
    assert "note" in bare  # a standalone attestation proves only itself
    wrong = verify_release_attestation(str(bare_path), allowed_roots=[workspace], signing_key="wrong")
    assert _subset(wrong, status="FAIL", attestation_valid=False, signature="invalid", release_allowed=False)

    # Path confinement escape
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps(decision["attestation"]), encoding="utf-8")
    escaped = verify_release_attestation(str(outside), allowed_roots=[workspace])
    assert escaped["status"] == "INSUFFICIENT_EVIDENCE"
    assert escaped["attestation_valid"] is False
    assert "escapes" in str(escaped["error"])


def test_cli_verify_attestation_and_mcp_tool(tmp_path):
    trace, baseline, policy, claims, response = _write_gate_fixtures(tmp_path)
    render_out = tmp_path / "render.json"
    verify_out = tmp_path / "verify_att.json"

    assert (
        main(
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
                "--signing-key",
                "cli-key",
                "--allow-uncommitted",
                "--root",
                str(tmp_path),
                "--output",
                str(render_out),
            ]
        )
        == EXIT_OK
    )

    # CLI verify-attestation succeeds with matching key
    assert (
        main(
            [
                "verify-attestation",
                "--attestation",
                str(render_out),
                "--signing-key",
                "cli-key",
                "--input-file",
                f"trace={trace}",
                "--input-file",
                f"baseline={baseline}",
                "--input-file",
                f"policy={policy}",
                "--root",
                str(tmp_path),
                "--output",
                str(verify_out),
            ]
        )
        == EXIT_OK
    )
    assert _subset(
        json.loads(verify_out.read_text(encoding="utf-8")),
        attestation_valid=True,
        status="PASS",
        scope="render_output",
    )

    # Wrong signing key -> EXIT_FAIL
    assert (
        main(
            [
                "verify-attestation",
                "--attestation",
                str(render_out),
                "--signing-key",
                "bad-key",
                "--output",
                str(verify_out),
            ]
        )
        == EXIT_FAIL
    )

    # Missing file -> EXIT_REVIEW
    assert (
        main(
            [
                "verify-attestation",
                "--attestation",
                str(tmp_path / "missing.json"),
                "--output",
                str(verify_out),
            ]
        )
        == EXIT_REVIEW
    )

    # MCP verify_release_attestation_mcp on valid and tampered files
    # The MCP tool never receives the signing key (the agent must not hold it), so a signed
    # attestation can only be integrity-checked there: REVIEW, never an authentic PASS.
    mcp_ok = asyncio.run(verify_release_attestation_mcp(str(render_out)))
    assert _subset(
        mcp_ok,
        status="REVIEW",
        attestation_valid=False,
        hash_valid=True,
        signature="not_checked",
        reason_codes=["SIGNATURE_NOT_VERIFIED"],
    )

    tampered = json.loads(render_out.read_text(encoding="utf-8"))
    tampered["attestation"]["status"] = "BLOCK"
    tampered_path = tmp_path / "tampered.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")

    mcp_bad = asyncio.run(verify_release_attestation_mcp(str(tampered_path)))
    assert _subset(mcp_bad, status="FAIL", attestation_valid=False)
