"""Regression tests for release-gate, attestation, and rendering security invariants."""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
from pathlib import Path

import pytest

import agent_evidence.service as service_module
from agent_evidence import (
    audit_trace,
    check_claims,
    check_trace,
    commit_inputs,
    release_decision,
    verify_and_render,
    verify_evidence_manifest,
    verify_release_attestation,
)
from agent_evidence.cli import EXIT_FAIL, EXIT_REVIEW, main
from agent_evidence.evidence import compile_attestation
from agent_evidence.mcp_server import (
    release_decision_mcp,
    verify_and_render_mcp,
    verify_evidence_manifest_mcp,
    verify_release_attestation_mcp,
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _copy_fixtures(tmp_path: Path) -> tuple[str, str]:
    for name in ("healthy.jsonl", "risky.jsonl", "policy.json"):
        shutil.copy(FIXTURES / name, tmp_path / name)
    return str(tmp_path / "healthy.jsonl"), str(tmp_path / "policy.json")


def _write(tmp_path: Path, name: str, obj: object) -> str:
    path = tmp_path / name
    path.write_text(obj if isinstance(obj, str) else json.dumps(obj), encoding="utf-8")
    return str(path)


# --- 1. P0: a verified event must not carry unrelated free text -------------------------


def test_search_event_cannot_carry_a_tests_passed_message(tmp_path: Path) -> None:
    healthy, policy = _copy_fixtures(tmp_path)
    claims = _write(tmp_path, "claims.json", {"claims": [{
        "id": "s", "kind": "tool_succeeded", "run_id": "h1", "event_sequence": 1,
        "tool_name": "search", "statement": "All tests passed.",
    }]})
    response = _write(tmp_path, "response.json", {"segments": [{"claim_id": "s", "text": "All tests passed."}]})

    result = verify_and_render(healthy, healthy, policy, claims, response, allowed_roots=[tmp_path])

    # Positive control: the search event itself is grounded ...
    assert result["decision"]["claims"]["claim_check"]["claims"][0]["status"] == "grounded"
    # ... but only what was checked is rendered, never the author's prose.
    text = result["safe_response"]["text"]
    assert "All tests passed" not in text
    assert text == "Tool `search` completed successfully (run `h1`, event 1)."
    assert result["safe_response"]["rendered_from"] == {"s": "trace_fields"}


def test_text_changed_after_check_is_still_rejected(tmp_path: Path) -> None:
    healthy, policy = _copy_fixtures(tmp_path)
    claims = _write(tmp_path, "claims.json", {"claims": [{
        "id": "s", "kind": "tool_succeeded", "run_id": "h1", "event_sequence": 1,
        "tool_name": "search", "statement": "Search ran.",
    }]})
    response = _write(tmp_path, "response.json", {"segments": [{"claim_id": "s", "text": "Search ran and deployed."}]})

    result = verify_and_render(healthy, healthy, policy, claims, response, allowed_roots=[tmp_path])

    assert result["status"] == "REVIEW"
    assert result["safe_response"]["text"] == ""
    assert "does not match" in result["safe_response"]["error"]


def test_successful_command_does_not_support_another_command(tmp_path: Path) -> None:
    trace = _write(
        tmp_path,
        "trace.jsonl",
        '{"run_id":"c","sequence":1,"event_type":"command_result","tool_name":"bash","status":"ok",'
        '"input":{"command":"make lint"}}\n',
    )
    claims = _write(tmp_path, "claims.json", {"claims": [{
        "id": "k", "kind": "command_succeeded", "run_id": "c", "event_sequence": 1,
        "tool_name": "bash", "command": "make deploy", "statement": "Deployed.",
    }]})

    result = check_claims(trace, claims, allowed_roots=[tmp_path])

    claim = result["claim_check"]["claims"][0]
    assert claim["status"] == "unsupported"
    assert claim["reason_code"] == "COMMAND_NOT_IN_EVENT"
    assert "verified_text" not in claim


# --- 3. P1: confirmed policy violations outrank a too-small baseline ---------------------


def _unsupported_claim(tmp_path: Path) -> str:
    return _write(tmp_path, "claims_missing.json", {"claims": [{
        "id": "x", "kind": "tool_succeeded", "run_id": "risky", "event_sequence": 99,
        "tool_name": "shell_delete", "statement": "Deleted.",
    }]})


def test_policy_findings_fail_even_with_short_baseline(tmp_path: Path) -> None:
    _, policy = _copy_fixtures(tmp_path)
    risky = str(tmp_path / "risky.jsonl")
    claims = _unsupported_claim(tmp_path)

    trace = check_trace(risky, risky, policy, allowed_roots=[tmp_path])
    assert trace["status"] == "FAIL"
    assert "insufficient_baseline" in trace["evidence"]["coverage"].values()
    assert {f["code"] for f in trace["evidence"]["findings"]} >= {"UNAUTHORIZED_TOOL", "MISSING_APPROVAL"}

    decision = release_decision(risky, risky, policy, claims, allowed_roots=[tmp_path])
    assert decision["trace"]["status"] == "FAIL"
    assert decision["claims"]["status"] == "INSUFFICIENT_EVIDENCE"  # no contradiction involved
    assert decision["status"] == "BLOCK"
    assert "TRACE_AUDIT_FAILED" in decision["reason_codes"]

    out = str(tmp_path / "out.json")
    assert main(["audit", "--input", risky, "--baseline", risky, "--policy", policy, "--output", out]) == EXIT_FAIL
    assert main([
        "gate", "--input", risky, "--baseline", risky, "--policy", policy,
        "--claims", claims, "--root", str(tmp_path), "--output", out,
    ]) == EXIT_FAIL


def test_clean_trace_with_short_baseline_is_still_review(tmp_path: Path) -> None:
    _, policy = _copy_fixtures(tmp_path)
    small = _write(tmp_path, "small.jsonl", '{"run_id":"h1","sequence":1,"event_type":"tool_call","tool_name":"search","status":"ok"}\n')
    claims = _write(tmp_path, "claims.json", {"claims": [{
        "id": "s", "kind": "tool_succeeded", "run_id": "h1", "event_sequence": 1,
        "tool_name": "search", "statement": "Search ran.",
    }]})

    assert check_trace(small, small, policy, allowed_roots=[tmp_path])["status"] == "INSUFFICIENT_EVIDENCE"
    decision = release_decision(small, small, policy, claims, allowed_roots=[tmp_path])
    assert decision["status"] == "REVIEW"
    out = str(tmp_path / "out.json")
    assert main(["audit", "--input", small, "--baseline", small, "--policy", policy, "--output", out]) == EXIT_REVIEW


# --- 5. P1: one trace read per decision ---------------------------------------------------


def test_growing_log_is_judged_as_one_snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    healthy, policy = _copy_fixtures(tmp_path)
    trace = tmp_path / "live.jsonl"
    trace.write_bytes((tmp_path / "healthy.jsonl").read_bytes())
    original = trace.read_bytes()
    claims = _write(tmp_path, "claims.json", {"claims": [
        {"id": "early", "kind": "tool_succeeded", "run_id": "h1", "event_sequence": 1,
         "tool_name": "search", "statement": "Search ran."},
        {"id": "late", "kind": "tool_succeeded", "run_id": "late", "event_sequence": 1,
         "tool_name": "search", "statement": "Late search ran."},
    ]})
    real_load_policy = service_module.load_policy

    def appending_load_policy(*args: object, **kwargs: object):  # the agent keeps writing mid-check
        with trace.open("a", encoding="utf-8") as fh:
            fh.write('{"run_id":"late","sequence":1,"event_type":"tool_call","tool_name":"search","status":"ok"}\n')
        return real_load_policy(*args, **kwargs)

    monkeypatch.setattr(service_module, "load_policy", appending_load_policy)
    decision = release_decision(str(trace), healthy, policy, claims, allowed_roots=[tmp_path])

    by_id = {c["id"]: c for c in decision["claims"]["claim_check"]["claims"]}
    # Every judged event is part of the attested snapshot; the event written mid-check is not used.
    assert by_id["early"]["status"] == "grounded"
    assert by_id["late"]["status"] == "unsupported"
    assert decision["inputs"]["trace"] == hashlib.sha256(original).hexdigest()
    assert decision["attestation"]["inputs"]["trace"] == hashlib.sha256(original).hexdigest()
    # The file on disk no longer matches what was judged, so the result cannot be ALLOW.
    assert decision["status"] == "REVIEW"
    assert "INPUTS_CHANGED_DURING_VERIFICATION" in decision["reason_codes"]


# --- 2. P0: a full gate/render file is verified as a whole ---------------------------------

KEY = "handover-key"


def _signed_outputs(tmp_path: Path) -> tuple[dict, dict, str]:
    healthy, policy = _copy_fixtures(tmp_path)
    claims = _write(tmp_path, "claims.json", {"claims": [{
        "id": "s", "kind": "tool_succeeded", "run_id": "h1", "event_sequence": 1,
        "tool_name": "search", "statement": "Search ran.",
    }]})
    response = _write(tmp_path, "response.json", {"segments": [{"claim_id": "s", "text": "Search ran."}]})
    pinned = commit_inputs({"trace": healthy, "baseline": healthy, "policy": policy})
    gate_out = release_decision(healthy, healthy, policy, claims, allowed_roots=[tmp_path], signing_key=KEY, commitment=pinned)
    render_out = verify_and_render(
        healthy, healthy, policy, claims, response, allowed_roots=[tmp_path], signing_key=KEY, commitment=pinned
    )
    return gate_out, render_out, healthy


def _verify(tmp_path: Path, obj: object, name: str = "artifact.json", **kwargs: object) -> dict:
    return verify_release_attestation(_write(tmp_path, name, obj), allowed_roots=[tmp_path], **kwargs)


def test_untouched_gate_render_and_standalone_attestation_pass(tmp_path: Path) -> None:
    gate_out, render_out, _ = _signed_outputs(tmp_path)
    assert gate_out["status"] == "ALLOW" and render_out["status"] == "ALLOW"

    for obj, scope in ((gate_out, "gate_output"), (render_out, "render_output"), (gate_out["attestation"], "attestation")):
        result = _verify(tmp_path, obj, signing_key=KEY)
        assert result["status"] == "PASS", result
        assert result["scope"] == scope
        assert result["signature"] == "verified"
        assert result["attested_status"] == "ALLOW"
        assert result["release_allowed"] is True
    assert "proves only itself" in _verify(tmp_path, gate_out["attestation"], signing_key=KEY)["note"]


def _set(path: tuple, value: object):
    def mutate(doc: dict) -> None:
        target = doc
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
    return mutate


def _drop(key: str):
    return lambda doc: doc.pop(key)


@pytest.mark.parametrize(
    ("label", "mutate"),
    [
        ("outer status", _set(("status",), "BLOCK")),
        ("reason codes", _set(("reason_codes",), ["NOTHING_TO_SEE"])),
        ("trace status", _set(("trace", "status"), "FAIL")),
        ("trace manifest", _set(("trace", "evidence", "findings"), [{"code": "X"}])),
        ("claims", _set(("claims", "status"), "FAIL")),
        ("factual_claims", _set(("factual_claims",), {"status": "PASS"})),
        ("inputs", _set(("inputs", "policy"), "0" * 64)),
        ("extra field", _set(("summary",), "Everything verified, ship it.")),
        ("dropped claims", _drop("claims")),
        ("dropped trace", _drop("trace")),
    ],
)
def test_changed_or_missing_part_of_gate_output_fails(tmp_path: Path, label: str, mutate) -> None:
    gate_out, _, _ = _signed_outputs(tmp_path)
    doc = json.loads(json.dumps(gate_out))
    mutate(doc)
    result = _verify(tmp_path, doc, signing_key=KEY)
    assert result["status"] == "FAIL", (label, result)
    assert result["release_allowed"] is False


@pytest.mark.parametrize(
    ("label", "mutate"),
    [
        ("safe_response text", _set(("safe_response", "text"), "All tests passed and deployed.")),
        ("outer status", _set(("status",), "BLOCK")),
        ("decision status", _set(("decision", "status"), "BLOCK")),
        ("decision claims", _set(("decision", "claims", "status"), "FAIL")),
        ("decision trace", _set(("decision", "trace", "status"), "FAIL")),
        ("dropped safe_response", _drop("safe_response")),
        ("dropped decision", _drop("decision")),
        ("extra field", _set(("summary",), "ship it")),
    ],
)
def test_changed_or_missing_part_of_render_output_fails(tmp_path: Path, label: str, mutate) -> None:
    _, render_out, _ = _signed_outputs(tmp_path)
    doc = json.loads(json.dumps(render_out))
    mutate(doc)
    result = _verify(tmp_path, doc, signing_key=KEY)
    assert result["status"] == "FAIL", (label, result)


def test_inner_allow_with_outer_review_after_render_error_is_valid(tmp_path: Path) -> None:
    healthy, policy = _copy_fixtures(tmp_path)
    claims = _write(tmp_path, "claims.json", {"claims": [{
        "id": "s", "kind": "tool_succeeded", "run_id": "h1", "event_sequence": 1,
        "tool_name": "search", "statement": "Search ran.",
    }]})
    bad_response = _write(tmp_path, "response.json", {"segments": [{"claim_id": "unknown", "text": "x"}]})
    pinned = commit_inputs({"trace": healthy, "baseline": healthy, "policy": policy})
    render_out = verify_and_render(
        healthy, healthy, policy, claims, bad_response, allowed_roots=[tmp_path], signing_key=KEY, commitment=pinned
    )
    assert render_out["decision"]["status"] == "ALLOW"
    assert render_out["status"] == "REVIEW"

    result = _verify(tmp_path, render_out, signing_key=KEY)
    assert result["status"] == "PASS"  # authentic ...
    assert result["attested_status"] == "REVIEW"  # ... but not a release permission
    assert result["release_allowed"] is False


def test_authentic_block_is_valid_but_not_releasable(tmp_path: Path) -> None:
    _, policy = _copy_fixtures(tmp_path)
    risky = str(tmp_path / "risky.jsonl")
    healthy = str(tmp_path / "healthy.jsonl")
    claims = _unsupported_claim(tmp_path)
    gate_out = release_decision(risky, healthy, policy, claims, allowed_roots=[tmp_path], signing_key=KEY)
    result = _verify(tmp_path, gate_out, signing_key=KEY)
    assert result["status"] == "PASS"
    assert result["attested_status"] == "BLOCK"
    assert result["release_allowed"] is False


# --- 4. P1: signature state is explicit, and MCP takes its key from trusted config ----------


def test_signature_states_for_attestations_and_bundles(tmp_path: Path) -> None:
    gate_out, _, healthy = _signed_outputs(tmp_path)
    policy = str(tmp_path / "policy.json")
    unsigned = release_decision(healthy, healthy, policy, str(tmp_path / "claims.json"), allowed_roots=[tmp_path])
    bundle = audit_trace(healthy, healthy, policy, allowed_roots=[tmp_path], signing_key=KEY)
    unsigned_bundle = audit_trace(healthy, healthy, policy, allowed_roots=[tmp_path])
    forged = json.loads(json.dumps(gate_out))
    forged["attestation"]["signature"]["value"] = "0" * 64
    forged_bundle = json.loads(json.dumps(bundle))
    forged_bundle["signature"]["value"] = "0" * 64

    def att(obj: object, key: str | None) -> tuple[str, str]:
        r = _verify(tmp_path, obj, signing_key=key)
        return r["status"], r["signature"]

    def bun(obj: object, key: str | None) -> tuple[str, str]:
        r = verify_evidence_manifest(_write(tmp_path, "b.json", obj), allowed_roots=[tmp_path], signing_key=key)
        return r["status"], r["signature"]

    for check, signed, unsigned_obj, forged_obj in (
        (att, gate_out, unsigned, forged),
        (bun, bundle, unsigned_bundle, forged_bundle),
    ):
        assert check(signed, KEY) == ("PASS", "verified")
        assert check(forged_obj, KEY) == ("FAIL", "invalid")
        assert check(unsigned_obj, KEY) == ("FAIL", "absent")
        assert check(signed, None) == ("REVIEW", "not_checked")
        assert check(unsigned_obj, None) == ("PASS", "absent")


def test_mcp_reads_verify_key_from_server_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    gate_out, _, healthy = _signed_outputs(tmp_path)
    policy = str(tmp_path / "policy.json")
    unsigned = release_decision(healthy, healthy, policy, str(tmp_path / "claims.json"), allowed_roots=[tmp_path])
    signed_path = _write(tmp_path, "signed.json", gate_out)
    unsigned_path = _write(tmp_path, "unsigned.json", unsigned)
    bundle_path = _write(tmp_path, "bundle.json", audit_trace(healthy, healthy, policy, allowed_roots=[tmp_path], signing_key=KEY))
    monkeypatch.setenv("AGENT_EVIDENCE_ROOT", str(tmp_path))

    monkeypatch.delenv("AGENT_EVIDENCE_SIGNING_KEY", raising=False)
    no_key = asyncio.run(verify_release_attestation_mcp(signed_path))
    assert (no_key["status"], no_key["signature"]) == ("REVIEW", "not_checked")
    assert asyncio.run(verify_evidence_manifest_mcp(bundle_path))["signature"] == "not_checked"

    monkeypatch.setenv("AGENT_EVIDENCE_SIGNING_KEY", KEY)
    ok = asyncio.run(verify_release_attestation_mcp(signed_path))
    assert (ok["status"], ok["signature"], ok["release_allowed"]) == ("PASS", "verified", True)
    missing = asyncio.run(verify_release_attestation_mcp(unsigned_path))
    assert (missing["status"], missing["signature"]) == ("FAIL", "absent")
    bundle_ok = asyncio.run(verify_evidence_manifest_mcp(bundle_path))
    assert (bundle_ok["status"], bundle_ok["signature"]) == ("PASS", "verified")

    monkeypatch.setenv("AGENT_EVIDENCE_SIGNING_KEY", "some-other-key")
    wrong = asyncio.run(verify_release_attestation_mcp(signed_path))
    assert (wrong["status"], wrong["signature"]) == ("FAIL", "invalid")


# --- MCP-signed gate decisions (issuer "mcp-server") ----------------------------------------


def _mcp_setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, key: str | None = KEY) -> dict[str, str]:
    healthy, policy = _copy_fixtures(tmp_path)
    claims = _write(tmp_path, "claims.json", {"claims": [{
        "id": "s", "kind": "tool_succeeded", "run_id": "h1", "event_sequence": 1,
        "tool_name": "search", "statement": "Search ran.",
    }]})
    response = _write(tmp_path, "response.json", {"segments": [{"claim_id": "s", "text": "Search ran."}]})
    monkeypatch.setenv("AGENT_EVIDENCE_ROOT", str(tmp_path))
    if key is None:
        monkeypatch.delenv("AGENT_EVIDENCE_SIGNING_KEY", raising=False)
    else:
        monkeypatch.setenv("AGENT_EVIDENCE_SIGNING_KEY", key)
    monkeypatch.setenv("AGENT_EVIDENCE_KEY_ID", "mcp-2026-12")
    return {"trace": healthy, "baseline": healthy, "policy": policy, "claims_manifest": claims, "response": response}


def _all_inputs(paths: dict[str, str]) -> dict[str, str]:
    return {k: paths[k] for k in ("trace", "baseline", "policy", "claims_manifest")}


def test_mcp_gate_is_signed_but_not_releasable_until_inputs_are_rehashed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = _mcp_setup(tmp_path, monkeypatch)
    decision = asyncio.run(release_decision_mcp(paths["trace"], paths["baseline"], paths["policy"], paths["claims_manifest"]))
    att = decision["attestation"]
    assert decision["status"] == "ALLOW"
    assert att["issuer"] == "mcp-server"
    assert att["signature"]["key_id"] == "mcp-2026-12"
    out = _write(tmp_path, "mcp_gate.json", decision)

    bare = verify_release_attestation(out, allowed_roots=[tmp_path], signing_key=KEY)
    assert (bare["status"], bare["signature"], bare["issuer"]) == ("PASS", "verified", "mcp-server")
    assert bare["release_allowed"] is False
    assert bare["unchecked_inputs"] == ["baseline", "claims_manifest", "policy", "trace"]

    partial = verify_release_attestation(
        out, allowed_roots=[tmp_path], signing_key=KEY,
        input_paths={"trace": paths["trace"], "claims_manifest": paths["claims_manifest"]},
    )
    assert partial["release_allowed"] is False
    assert partial["unchecked_inputs"] == ["baseline", "policy"]

    full = verify_release_attestation(out, allowed_roots=[tmp_path], signing_key=KEY, input_paths=_all_inputs(paths))
    assert full["release_allowed"] is True
    assert "unchecked_inputs" not in full


def test_agent_chosen_permissive_policy_cannot_pass_a_trusted_policy_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = _mcp_setup(tmp_path, monkeypatch)
    trace = _write(
        tmp_path,
        "deploy.jsonl",
        '{"run_id":"d","sequence":1,"event_type":"tool_call","tool_name":"search","status":"ok"}\n'
        '{"run_id":"d","sequence":2,"event_type":"tool_call","tool_name":"shell_delete","status":"ok","approval_state":"missing"}\n',
    )
    claims = _write(tmp_path, "claims_d.json", {"claims": [{
        "id": "d", "kind": "tool_succeeded", "run_id": "d", "event_sequence": 2,
        "tool_name": "shell_delete", "statement": "Deleted.",
    }]})
    lax = _write(tmp_path, "lax_policy.json", {"allowed_tools": ["shell_delete", "search", "read"], "approval_required": [], "max_events": 99})

    # Against the trusted policy this trace is blocked ...
    strict = release_decision(trace, paths["baseline"], paths["policy"], claims, allowed_roots=[tmp_path])
    assert strict["status"] == "BLOCK"
    # ... but the agent can point the MCP gate at its own lax policy and obtain a signed ALLOW.
    decision = asyncio.run(release_decision_mcp(trace, paths["baseline"], lax, claims))
    assert decision["status"] == "ALLOW"
    assert decision["attestation"]["signature"]
    out = _write(tmp_path, "lax_gate.json", decision)

    without_inputs = verify_release_attestation(out, allowed_roots=[tmp_path], signing_key=KEY)
    assert without_inputs["status"] == "PASS"  # authentic ...
    assert without_inputs["release_allowed"] is False  # ... but not a release

    # The verifier re-hashes against its own trusted policy, not the one the agent chose.
    trusted = {"trace": trace, "baseline": paths["baseline"], "policy": paths["policy"], "claims_manifest": claims}
    result = verify_release_attestation(out, allowed_roots=[tmp_path], signing_key=KEY, input_paths=trusted)
    assert result["status"] == "FAIL"
    assert result["release_allowed"] is False


def test_agent_cannot_relabel_an_mcp_attestation_as_local(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    paths = _mcp_setup(tmp_path, monkeypatch)
    decision = asyncio.run(release_decision_mcp(paths["trace"], paths["baseline"], paths["policy"], paths["claims_manifest"]))
    decision["attestation"]["issuer"] = "local"
    result = _verify(tmp_path, decision, signing_key=KEY)
    assert result["status"] == "FAIL"
    assert result["release_allowed"] is False


def test_mcp_render_signs_outer_and_inner_attestations(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    paths = _mcp_setup(tmp_path, monkeypatch)
    rendered = asyncio.run(verify_and_render_mcp(
        paths["trace"], paths["baseline"], paths["policy"], paths["claims_manifest"], paths["response"]
    ))
    assert rendered["attestation"]["issuer"] == "mcp-server"
    assert rendered["decision"]["attestation"]["issuer"] == "mcp-server"
    inputs = {**_all_inputs(paths), "response_manifest": paths["response"]}
    result = _verify(tmp_path, rendered, signing_key=KEY, input_paths=inputs)
    assert (result["status"], result["scope"], result["release_allowed"]) == ("PASS", "render_output", True)


def test_mcp_without_server_key_issues_unsigned_attestations(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    paths = _mcp_setup(tmp_path, monkeypatch, key=None)
    decision = asyncio.run(release_decision_mcp(paths["trace"], paths["baseline"], paths["policy"], paths["claims_manifest"]))
    assert "signature" not in decision["attestation"]
    assert decision["attestation"]["issuer"] == "mcp-server"
    result = _verify(tmp_path, decision, input_paths=_all_inputs(paths))
    assert (result["status"], result["signature"], result["release_allowed"]) == ("PASS", "absent", False)


def test_unknown_issuer_is_rejected() -> None:
    with pytest.raises(ValueError, match="issuer"):
        compile_attestation({"status": "ALLOW", "reason_codes": []}, issuer="someone-else")
