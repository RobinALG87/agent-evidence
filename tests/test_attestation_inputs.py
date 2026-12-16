"""Attestation binding to exact input bytes, tool identity, key ids and input stability."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

import agent_evidence.gate as gate_module
from agent_evidence import (
    ATTESTATION_INPUT_KEYS,
    __version__,
    audit_trace,
    commit_inputs,
    compile_attestation,
    release_decision,
    verify_and_render,
    verify_attestation,
    verify_evidence_manifest,
    verify_release_attestation,
)
from agent_evidence.cli import EXIT_FAIL, main


def _fixtures(tmp_path):
    files = {
        "trace": ("trace.jsonl", '{"run_id":"c","sequence":1,"event_type":"tool_call","tool_name":"pytest","status":"passed","output":"3 passed"}\n'),
        "baseline": (
            "baseline.jsonl",
            "".join(f'{{"run_id":"h{i}","sequence":1,"event_type":"tool_call","tool_name":"pytest","status":"passed"}}\n' for i in range(1, 4)),
        ),
        "policy": ("policy.json", '{"allowed_tools":["pytest"],"approval_required":[],"max_events":10}'),
        "claims_manifest": (
            "claims.json",
            '{"claims":[{"id":"t1","kind":"test_passed","run_id":"c","event_sequence":1,"tool_name":"pytest","statement":"Tests passed."}]}',
        ),
        "response_manifest": ("response.json", '{"segments":[{"claim_id":"t1","text":"Tests passed."}]}'),
    }
    paths = {}
    for key, (name, content) in files.items():
        path = tmp_path / name
        path.write_bytes(content.encode("utf-8"))
        paths[key] = path
    return paths


def _sha(path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_attestation_binds_exact_input_bytes_and_tool_identity(tmp_path):
    p = _fixtures(tmp_path)
    pinned = commit_inputs({key: p[key] for key in ("trace", "baseline", "policy", "response_manifest")})
    rendered = verify_and_render(
        str(p["trace"]), str(p["baseline"]), str(p["policy"]), str(p["claims_manifest"]), str(p["response_manifest"]),
        commitment=pinned,
    )
    att = rendered["attestation"]
    assert rendered["status"] == "ALLOW"
    assert att["committed_inputs"] == ["baseline", "policy", "response_manifest", "trace"]
    assert rendered["decision"]["attestation"]["committed_inputs"] == ["baseline", "policy", "trace"]
    assert att["tool"] == {"name": "agent-evidence", "version": __version__}
    assert set(att["inputs"]) == set(ATTESTATION_INPUT_KEYS)
    for key in ("trace", "baseline", "policy", "claims_manifest", "response_manifest"):
        assert att["inputs"][key] == _sha(p[key])
    assert att["inputs"]["factual_claims_manifest"] is None
    assert verify_attestation(att) is True

    for mutate in (
        lambda a: a["inputs"].__setitem__("trace", "0" * 64),
        lambda a: a["inputs"].__setitem__("extra", None),
        lambda a: a["inputs"].pop("policy"),
        lambda a: a["tool"].__setitem__("version", "9.9.9"),
        lambda a: a.pop("tool"),
        lambda a: a["inputs"].__setitem__("trace", "é" * 64),
    ):
        mutated = copy.deepcopy(att)
        mutate(mutated)
        assert verify_attestation(mutated) is False


def test_verify_attestation_against_expected_inputs(tmp_path):
    p = _fixtures(tmp_path)
    att = release_decision(str(p["trace"]), str(p["baseline"]), str(p["policy"]), str(p["claims_manifest"]))["attestation"]
    assert verify_attestation(att, expected_inputs={"trace": _sha(p["trace"])}) is True
    assert verify_attestation(att, expected_inputs={"trace": "0" * 64}) is False
    assert verify_attestation(att, expected_inputs={"unknown_key": _sha(p["trace"])}) is False
    # Expecting a file the attestation never covered must fail, not pass vacuously.
    assert verify_attestation(att, expected_inputs={"response_manifest": _sha(p["response_manifest"])}) is False


def test_verify_release_attestation_rehashes_supplied_files(tmp_path):
    p = _fixtures(tmp_path)
    out = tmp_path / "gate.json"
    out.write_text(
        json.dumps(release_decision(str(p["trace"]), str(p["baseline"]), str(p["policy"]), str(p["claims_manifest"]))),
        encoding="utf-8",
    )
    ok = verify_release_attestation(str(out), input_paths={"trace": str(p["trace"]), "policy": str(p["policy"])})
    assert ok["attestation_valid"] is True

    p["trace"].write_text(p["trace"].read_text(encoding="utf-8").replace("3 passed", "9 passed"), encoding="utf-8")
    tampered = verify_release_attestation(str(out), input_paths={"trace": str(p["trace"])})
    assert tampered["attestation_valid"] is False
    assert tampered["status"] == "FAIL"

    # Unsigned: authentic as far as a hash can tell, but that cannot authorise a release (exit 2).
    args = ["verify-attestation", "--attestation", str(out), "--input-file", f"policy={p['policy']}", "--output", "-"]
    assert main(args) == 2
    args = ["verify-attestation", "--attestation", str(out), "--input-file", f"trace={p['trace']}", "--output", "-"]
    assert main(args) == EXIT_FAIL


def test_key_id_is_carried_as_unauthenticated_hint(tmp_path):
    p = _fixtures(tmp_path)
    decision = release_decision(
        str(p["trace"]), str(p["baseline"]), str(p["policy"]), str(p["claims_manifest"]), signing_key="k1-secret", key_id="ci-2026-12"
    )
    att = decision["attestation"]
    assert att["signature"]["key_id"] == "ci-2026-12"
    assert verify_attestation(att, signing_key="k1-secret") is True
    assert verify_attestation(att, signing_key="other") is False
    bad = copy.deepcopy(att)
    bad["signature"]["key_id"] = ""
    assert verify_attestation(bad, signing_key="k1-secret") is False
    with pytest.raises(ValueError):
        compile_attestation({"status": "ALLOW", "reason_codes": []}, signing_key="k", key_id="")


def test_inputs_changed_during_verification_never_allow(tmp_path, monkeypatch):
    p = _fixtures(tmp_path)
    original = gate_module._check_claims_events

    def mutating_check_claims(*args, **kwargs):
        result = original(*args, **kwargs)
        # Simulate an agent rewriting the trace after it was verified but before attestation.
        with p["trace"].open("a", encoding="utf-8") as handle:
            handle.write('{"run_id":"c","sequence":2,"event_type":"tool_call","tool_name":"pytest","status":"passed"}\n')
        return result

    monkeypatch.setattr(gate_module, "_check_claims_events", mutating_check_claims)
    decision = release_decision(str(p["trace"]), str(p["baseline"]), str(p["policy"]), str(p["claims_manifest"]))
    assert decision["status"] == "REVIEW"
    assert "INPUTS_CHANGED_DURING_VERIFICATION" in decision["reason_codes"]
    assert decision["attestation"]["status"] == "REVIEW"


def test_signed_artifacts_verified_without_key_are_review_not_pass(tmp_path: Path) -> None:
    f = _fixtures(tmp_path)
    trace, baseline, policy, claims = f["trace"], f["baseline"], f["policy"], f["claims_manifest"]
    signed = release_decision(
        str(trace), str(baseline), str(policy), str(claims), allowed_roots=[tmp_path], signing_key="k1-secret"
    )
    out = tmp_path / "gate.json"
    out.write_text(json.dumps(signed), encoding="utf-8")

    no_key = verify_release_attestation(str(out), allowed_roots=[tmp_path])
    assert no_key["status"] == "REVIEW"
    assert no_key["attestation_valid"] is False
    assert no_key["reason_codes"] == ["SIGNATURE_NOT_VERIFIED"]
    assert main(["verify-attestation", "--attestation", str(out), "--root", str(tmp_path), "--output", "-"]) == 2

    with_key = verify_release_attestation(str(out), allowed_roots=[tmp_path], signing_key="k1-secret")
    assert with_key["status"] == "PASS"

    # A tampered signed attestation is still FAIL without a key, never REVIEW.
    tampered = json.loads(out.read_text(encoding="utf-8"))
    tampered["attestation"]["status"] = "ALLOW" if tampered["attestation"]["status"] != "ALLOW" else "BLOCK"
    out.write_text(json.dumps(tampered), encoding="utf-8")
    assert verify_release_attestation(str(out), allowed_roots=[tmp_path])["status"] == "FAIL"

    # Stripping the signature cannot pass once the verifier supplies the key.
    stripped = json.loads(json.dumps(signed))
    del stripped["attestation"]["signature"]
    out.write_text(json.dumps(stripped), encoding="utf-8")
    assert verify_release_attestation(str(out), allowed_roots=[tmp_path], signing_key="k1-secret")["status"] == "FAIL"

    # Unsigned attestations verified without a key keep their integrity-only PASS.
    unsigned = release_decision(str(trace), str(baseline), str(policy), str(claims), allowed_roots=[tmp_path])
    out.write_text(json.dumps(unsigned), encoding="utf-8")
    assert verify_release_attestation(str(out), allowed_roots=[tmp_path])["status"] == "PASS"


def test_signed_bundle_verified_without_key_is_review(tmp_path: Path) -> None:
    f = _fixtures(tmp_path)
    trace, baseline, policy = f["trace"], f["baseline"], f["policy"]
    bundle = audit_trace(str(trace), str(baseline), str(policy), allowed_roots=[tmp_path], signing_key="k1-secret")
    out = tmp_path / "bundle.json"
    out.write_text(json.dumps(bundle), encoding="utf-8")
    result = verify_evidence_manifest(str(out), allowed_roots=[tmp_path])
    assert result["status"] == "REVIEW"
    assert result["reason_codes"] == ["SIGNATURE_NOT_VERIFIED"]
    assert verify_evidence_manifest(str(out), allowed_roots=[tmp_path], signing_key="k1-secret")["status"] == "PASS"
