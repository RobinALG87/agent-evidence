"""P0-1: the caller pins the input bytes; the agent's own files alone never produce ALLOW."""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import shutil
from pathlib import Path

import pytest

from agent_evidence import (
    COMMITMENT_SCHEMA_VERSION,
    InputCommitment,
    canonical_json,
    commit_inputs,
    release_decision,
    verify_and_render,
    verify_attestation,
    verify_release_attestation,
)
from agent_evidence.cli import EXIT_FAIL, EXIT_OK, EXIT_REVIEW, main
from agent_evidence.mcp_server import release_decision_mcp

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
KEY = "commitment-test-key"


@pytest.fixture()
def files(tmp_path: Path) -> dict[str, str]:
    for name in ("healthy.jsonl", "risky.jsonl", "policy.json", "claims_contradicted.json"):
        shutil.copy(FIXTURES / name, tmp_path / name)
    claims = tmp_path / "claims.json"
    claims.write_text(json.dumps({"claims": [{"id": "s", "kind": "tool_succeeded", "run_id": "h1", "event_sequence": 1,
                                              "tool_name": "search", "statement": "Search ran."}]}), encoding="utf-8")
    response = tmp_path / "response.json"
    response.write_text(json.dumps({"segments": [{"claim_id": "s", "text": "Search ran."}]}), encoding="utf-8")
    return {
        "trace": str(tmp_path / "healthy.jsonl"), "baseline": str(tmp_path / "healthy.jsonl"),
        "policy": str(tmp_path / "policy.json"), "claims": str(claims), "response": str(response),
        "risky": str(tmp_path / "risky.jsonl"), "contradicted": str(tmp_path / "claims_contradicted.json"),
        "root": str(tmp_path),
    }


def _pin(f: dict[str, str]) -> InputCommitment:
    return commit_inputs({"trace": f["trace"], "baseline": f["baseline"], "policy": f["policy"]})


def _gate(f: dict[str, str], **kwargs: object) -> dict:
    return release_decision(f["trace"], f["baseline"], f["policy"], f["claims"], allowed_roots=[f["root"]], **kwargs)


# --- gate semantics -----------------------------------------------------------------------


def test_committed_inputs_allow(files: dict[str, str]) -> None:
    decision = _gate(files, commitment=_pin(files))
    assert (decision["status"], decision["reason_codes"]) == ("ALLOW", [])
    assert decision["commitment"] == {"committed": ["baseline", "policy", "trace"], "mismatched": [], "missing": []}
    assert decision["attestation"]["committed_inputs"] == ["baseline", "policy", "trace"]


def test_without_commitment_the_best_outcome_is_review(files: dict[str, str]) -> None:
    decision = _gate(files)
    assert (decision["status"], decision["reason_codes"]) == ("REVIEW", ["INPUTS_NOT_COMMITTED"])
    assert decision["commitment"]["missing"] == ["trace", "baseline", "policy"]
    assert decision["attestation"]["committed_inputs"] == []


def test_partial_commitment_is_still_review(files: dict[str, str]) -> None:
    only_trace = commit_inputs({"trace": files["trace"]})
    decision = _gate(files, commitment=only_trace)
    assert decision["status"] == "REVIEW"
    assert decision["commitment"]["missing"] == ["baseline", "policy"]


def test_uncommitted_block_stays_block_and_reports_the_gap(files: dict[str, str]) -> None:
    decision = release_decision(files["risky"], files["baseline"], files["policy"], files["contradicted"],
                                allowed_roots=[files["root"]])
    assert decision["status"] == "BLOCK"
    assert decision["reason_codes"][-1] == "INPUTS_NOT_COMMITTED"


@pytest.mark.parametrize("swapped", ["trace", "policy", "baseline"])
def test_agent_swapping_a_committed_file_is_blocked(files: dict[str, str], swapped: str) -> None:
    pinned = _pin(files)
    target = Path(files[swapped])
    if swapped == "policy":
        # The classic attack: loosen the policy after the harness pinned it.
        target.write_text(json.dumps({"allowed_tools": ["read", "search", "shell_delete"], "approval_required": [],
                                      "max_events": 99}), encoding="utf-8")
    else:
        target.write_text(target.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    decision = _gate(files, commitment=pinned)
    assert decision["status"] == "BLOCK"
    assert "INPUT_COMMITMENT_MISMATCH" in decision["reason_codes"]
    assert swapped in decision["commitment"]["mismatched"]
    assert swapped not in decision["attestation"]["committed_inputs"]


def test_commitment_for_an_input_that_was_not_supplied_is_a_mismatch(files: dict[str, str]) -> None:
    pinned = commit_inputs({"trace": files["trace"], "baseline": files["baseline"], "policy": files["policy"],
                            "factual_claims_manifest": files["claims"]})
    decision = _gate(files, commitment=pinned)
    assert decision["status"] == "BLOCK"
    assert decision["commitment"]["mismatched"] == ["factual_claims_manifest"]


def test_allow_uncommitted_restores_allow_but_records_nothing_committed(files: dict[str, str]) -> None:
    decision = _gate(files, require_commitment=False)
    assert decision["status"] == "ALLOW"
    assert decision["attestation"]["committed_inputs"] == []


def test_render_checks_a_pinned_response_manifest(files: dict[str, str]) -> None:
    pinned = commit_inputs({"trace": files["trace"], "baseline": files["baseline"], "policy": files["policy"],
                            "response_manifest": files["response"]})
    args = (files["trace"], files["baseline"], files["policy"], files["claims"], files["response"])
    ok = verify_and_render(*args, allowed_roots=[files["root"]], commitment=pinned)
    assert ok["status"] == "ALLOW"
    assert ok["attestation"]["committed_inputs"] == ["baseline", "policy", "response_manifest", "trace"]
    # The decision alone ignores the response pin: it never judged that file.
    assert ok["decision"]["commitment"]["mismatched"] == []

    Path(files["response"]).write_text(json.dumps({"segments": [{"claim_id": "s", "text": "All tests pass."}]}),
                                       encoding="utf-8")
    swapped = verify_and_render(*args, allowed_roots=[files["root"]], commitment=pinned)
    assert swapped["status"] == "BLOCK"
    assert "INPUT_COMMITMENT_MISMATCH" in swapped["reason_codes"]


# --- attestation and verification --------------------------------------------------------


def _verify(f: dict[str, str], obj: object, **kwargs: object) -> dict:
    path = Path(f["root"]) / "artifact.json"
    path.write_text(json.dumps(obj), encoding="utf-8")
    return verify_release_attestation(str(path), allowed_roots=[f["root"]], signing_key=KEY, **kwargs)


def test_committed_signed_allow_is_releasable_without_rehash(files: dict[str, str]) -> None:
    result = _verify(files, _gate(files, commitment=_pin(files), signing_key=KEY))
    assert (result["status"], result["release_allowed"]) == ("PASS", True)
    assert result["committed_inputs"] == ["baseline", "policy", "trace"]
    assert "unchecked_inputs" not in result


def test_uncommitted_signed_allow_needs_rehash_to_release(files: dict[str, str]) -> None:
    gate_out = _gate(files, require_commitment=False, signing_key=KEY)
    result = _verify(files, gate_out)
    assert (result["status"], result["release_allowed"]) == ("PASS", False)
    assert result["unchecked_inputs"] == ["baseline", "policy", "trace"]
    assert "input commitment" in str(result["note"])

    rehashed = _verify(files, gate_out, input_paths={k: files[k] for k in ("trace", "baseline", "policy")})
    assert rehashed["release_allowed"] is True


def test_editing_committed_inputs_in_a_signed_output_fails(files: dict[str, str]) -> None:
    gate_out = _gate(files, require_commitment=False, signing_key=KEY)
    forged = copy.deepcopy(gate_out)
    forged["commitment"]["committed"] = ["baseline", "policy", "trace"]
    forged["attestation"]["committed_inputs"] = ["baseline", "policy", "trace"]
    result = _verify(files, forged)
    assert result["status"] == "FAIL"
    assert result["release_allowed"] is False


def test_committed_inputs_must_be_bound_and_sorted() -> None:
    base = {
        "schema_version": "agent-evidence-attestation-1.0", "tool": {"name": "agent-evidence", "version": "1.0.0"},
        "issuer": "local", "status": "REVIEW", "reason_codes": [],
        "inputs": dict.fromkeys(("trace", "baseline", "policy", "claims_manifest", "factual_claims_manifest",
                                 "response_manifest")),
        "trace_manifest_hash": None, "trace_hash": None, "claims_hash": None,
        "factual_claims_hash": None, "safe_response_hash": None,
    }

    def sealed(committed: object) -> dict:
        att = {**base, "committed_inputs": committed}
        att["attestation_hash"] = hashlib.sha256(canonical_json(att).encode()).hexdigest()
        return att

    assert verify_attestation(sealed([])) is True
    assert verify_attestation(sealed(["trace"])) is False  # claims a commitment for an unbound input
    assert verify_attestation(sealed("trace")) is False
    missing = dict(sealed([]))
    del missing["committed_inputs"]
    assert verify_attestation(missing) is False


# --- the commitment object ---------------------------------------------------------------


def test_commitment_validation_and_formats() -> None:
    digest = "a" * 64
    assert InputCommitment({"trace": digest.upper()}).inputs == {"trace": digest}
    plain = InputCommitment.from_mapping({"trace": digest})
    wrapped = InputCommitment.from_mapping({"schema_version": COMMITMENT_SCHEMA_VERSION, "inputs": {"trace": digest}})
    assert plain == wrapped
    assert wrapped.to_dict() == {"schema_version": COMMITMENT_SCHEMA_VERSION, "inputs": {"trace": digest}}
    for bad in ({"tracefile": digest}, {"trace": "abc"}, {}, {"schema_version": "x", "inputs": {"trace": digest}}):
        with pytest.raises(ValueError):
            InputCommitment.from_mapping(bad)
    with pytest.raises(ValueError, match="conflicting"):
        InputCommitment({"trace": digest}).merged(InputCommitment({"trace": "b" * 64}))


# --- CLI and MCP ---------------------------------------------------------------------------


def test_cli_commit_expect_and_errors(files: dict[str, str], tmp_path: Path) -> None:
    out = str(tmp_path / "gate.json")
    commitment = str(tmp_path / "commitment.json")
    base = ["gate", "--input", files["trace"], "--baseline", files["baseline"], "--policy", files["policy"],
            "--claims", files["claims"], "--root", files["root"], "--output", out]
    assert main(["commit", "--input", files["trace"], "--baseline", files["baseline"], "--policy", files["policy"],
                 "--root", files["root"], "--output", commitment]) == EXIT_OK
    pins = json.loads(Path(commitment).read_text(encoding="utf-8"))["inputs"]
    assert pins["trace"] == hashlib.sha256(Path(files["trace"]).read_bytes()).hexdigest()

    assert main(base) == EXIT_REVIEW
    assert main([*base, "--commitment", commitment]) == EXIT_OK
    expects = [arg for name in ("trace", "baseline", "policy") for arg in ("--expect", f"{name}={pins[name]}")]
    assert main([*base, *expects]) == EXIT_OK
    assert main([*base, "--expect", f"trace={'0' * 64}", "--expect", f"baseline={pins['baseline']}",
                 "--expect", f"policy={pins['policy']}"]) == EXIT_FAIL
    # Errors in the trusted caller's own commitment are usage errors, not decisions.
    assert main([*base, "--commitment", commitment, "--expect", f"trace={'0' * 64}"]) == EXIT_REVIEW
    Path(commitment).write_text('{"trace": "nothex"}', encoding="utf-8")
    assert main([*base, "--commitment", commitment]) == EXIT_REVIEW
    with pytest.raises(SystemExit):
        main([*base, "--expect", "tracefile=abc"])


def test_mcp_decisions_never_carry_committed_inputs(files: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENT_EVIDENCE_ROOT", files["root"])
    monkeypatch.setenv("AGENT_EVIDENCE_SIGNING_KEY", KEY)
    result = asyncio.run(release_decision_mcp(files["trace"], files["baseline"], files["policy"], files["claims"]))
    assert result["status"] == "ALLOW"  # self-check signal for the agent ...
    assert result["attestation"]["committed_inputs"] == []
    verified = _verify(files, result)
    assert verified["release_allowed"] is False  # ... never a release on its own
