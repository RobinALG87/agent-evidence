"""Regression tests for internal research findings (03_VERIFIERADE_DEFEKTER), one block per finding."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from agent_evidence import release_decision
from agent_evidence.cli import EXIT_FAIL, main

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _setup(tmp_path: Path) -> dict[str, str]:
    for name in ("healthy.jsonl", "risky.jsonl", "policy.json", "claims_contradicted.json"):
        shutil.copy(FIXTURES / name, tmp_path / name)
    return {n.split(".")[0]: str(tmp_path / n) for n in ("healthy.jsonl", "risky.jsonl", "policy.json", "claims_contradicted.json")}


def _write(tmp_path: Path, name: str, obj: object) -> str:
    path = tmp_path / name
    path.write_text(obj if isinstance(obj, str) else json.dumps(obj), encoding="utf-8")
    return str(path)


# --- P0-4: malformed input cannot downgrade BLOCK to REVIEW -------------------------------


def test_duplicate_trace_line_blocks_instead_of_review(tmp_path: Path) -> None:
    f = _setup(tmp_path)
    first = Path(f["risky"]).read_text(encoding="utf-8").splitlines()[0]
    dup = _write(tmp_path, "dup.jsonl", f"{first}\n{first}\n")
    out = str(tmp_path / "o.json")

    clean_exit = main(["gate", "--input", f["risky"], "--baseline", f["healthy"], "--policy", f["policy"],
                       "--claims", f["claims_contradicted"], "--root", str(tmp_path), "--output", out])
    dup_exit = main(["gate", "--input", dup, "--baseline", f["healthy"], "--policy", f["policy"],
                     "--claims", f["claims_contradicted"], "--root", str(tmp_path), "--output", out])
    assert clean_exit == dup_exit == EXIT_FAIL
    decision = json.loads(Path(out).read_text(encoding="utf-8"))
    assert decision["status"] == "BLOCK"
    assert "INVALID_TRACE" in decision["reason_codes"]


def test_one_bad_claim_kind_blocks(tmp_path: Path) -> None:
    f = _setup(tmp_path)
    claims = _write(tmp_path, "bad.json", {"claims": [
        {"id": "s", "kind": "tool_succeeded", "run_id": "h1", "event_sequence": 1, "tool_name": "search", "statement": "s"},
        {"id": "z", "kind": "prove_everything", "run_id": "h1", "event_sequence": 1, "tool_name": "search", "statement": "z"},
    ]})
    decision = release_decision(f["healthy"], f["healthy"], f["policy"], claims, allowed_roots=[tmp_path],
                                require_commitment=False)
    assert decision["status"] == "BLOCK"
    assert decision["reason_codes"] == ["INVALID_CLAIMS"]


def test_only_input_errors_are_classified_as_invalid() -> None:
    from agent_evidence.errors import (
        ClaimValidationError,
        PathSecurityError,
        SecondaryVerifierError,
        TraceValidationError,
    )
    from agent_evidence.gate import _error_result

    for exc in (TraceValidationError("dup"), ClaimValidationError("kind"), PathSecurityError("escape"),
                FileNotFoundError("gone"), json.JSONDecodeError("bad", "x", 0), UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad")):
        assert _error_result(exc)["invalid_input"] is True, exc
    # Environment problems are not the producer's choice: they stay REVIEW.
    for exc in (RuntimeError("NLI backend not installed"), SecondaryVerifierError("timeout"), PermissionError("denied")):
        assert _error_result(exc)["invalid_input"] is False, exc


# --- P1-11: reason codes report every gap -------------------------------------------------


def test_unaudited_trace_is_reported_even_under_block(tmp_path: Path) -> None:
    f = _setup(tmp_path)
    short = _write(tmp_path, "short.jsonl", Path(f["risky"]).read_text(encoding="utf-8").splitlines()[0] + "\n")
    # Too-small baseline (trace INSUFFICIENT) + a contradicted claim (BLOCK).
    clean = _write(tmp_path, "clean_baseline.jsonl",
                   '{"run_id":"b","sequence":1,"event_type":"tool_call","tool_name":"search","status":"ok"}\n')
    lax = _write(tmp_path, "lax.json", {"allowed_tools": ["shell_delete"], "approval_required": [], "max_events": 99})
    decision = release_decision(short, clean, lax, f["claims_contradicted"], allowed_roots=[tmp_path],
                                require_commitment=False)
    assert decision["trace"]["status"] == "INSUFFICIENT_EVIDENCE"
    assert decision["status"] == "BLOCK"
    assert decision["reason_codes"] == ["CONTRADICTED_CLAIM", "INSUFFICIENT_EVIDENCE"]


# --- P0-2: a "successful" command whose output reports failure -----------------------------

import pytest  # noqa: E402

from agent_evidence.claims import verify_claims  # noqa: E402
from agent_evidence.normalizer import normalize_events  # noqa: E402

_CMD = "pytest tests/ | tee /tmp/out.log; true"


def _command_claim(output: object) -> dict:
    events = normalize_events([{
        "run_id": "r", "sequence": 1, "event_type": "command_result", "tool_name": "bash",
        "status": "ok", "input": {"command": _CMD}, "output": output,
    }])
    claim = {"id": "c", "kind": "command_succeeded", "run_id": "r", "event_sequence": 1,
             "tool_name": "bash", "command": _CMD, "statement": "Tests passed."}
    return verify_claims({"claims": [claim]}, events)["claims"][0]


@pytest.mark.parametrize("output", [
    "3 failed, 41 passed in 1.2s",
    "--- FAIL: TestLogin (0.00s)\nFAIL",
    "Failed!  - Failed:     3, Passed:    41",
    "make: *** [test] Error 2\nexit status 2",
    "subprocess.CalledProcessError: Command 'x' returned non-zero exit status 1.",
])
def test_command_success_is_contradicted_by_failure_in_its_output(output: str) -> None:
    result = _command_claim(output)
    assert (result["status"], result["reason_code"]) == ("contradicted", "COMMAND_OUTPUT_REPORTS_FAILURE")


def test_redacted_command_output_is_inconclusive() -> None:
    result = _command_claim("3 failed, 41 passed\ntoken=abc123def456")
    assert (result["status"], result["reason_code"]) == ("unsupported", "COMMAND_OUTPUT_REDACTED")


@pytest.mark.parametrize("output", [None, "", "Build succeeded.\n0 Warning(s)\n0 Error(s)", "exit status 0", "all 12 checks passed"])
def test_clean_command_output_stays_grounded(output: object) -> None:
    assert _command_claim(output)["status"] == "grounded"


# --- P0-5/P0-6: an ALLOW that binds nothing is not evidence --------------------------------

import hashlib  # noqa: E402

from agent_evidence import canonical_json, compile_attestation, verify_attestation  # noqa: E402
from agent_evidence.cli import EXIT_OK, EXIT_REVIEW  # noqa: E402

_INPUT_KEYS = ("trace", "baseline", "policy", "claims_manifest", "factual_claims_manifest", "response_manifest")


def _forged_allow() -> dict:
    forged = {
        "schema_version": "agent-evidence-attestation-1.0", "tool": {"name": "agent-evidence", "version": "1.0.0"},
        "issuer": "local", "status": "ALLOW", "reason_codes": [], "inputs": dict.fromkeys(_INPUT_KEYS),
        "trace_manifest_hash": None, "trace_hash": None, "claims_hash": None,
        "factual_claims_hash": None, "safe_response_hash": None,
    }
    forged["attestation_hash"] = hashlib.sha256(canonical_json(forged).encode()).hexdigest()
    return forged


def test_forged_allow_binding_nothing_fails(tmp_path: Path) -> None:
    forged = _forged_allow()
    assert verify_attestation(forged) is False
    path = _write(tmp_path, "forged.json", forged)
    assert main(["verify-attestation", "--attestation", path, "--root", str(tmp_path), "--output", "-"]) == EXIT_FAIL


def test_compile_never_emits_an_unbound_allow() -> None:
    att = compile_attestation({"status": "ALLOW", "reason_codes": []})
    assert att["status"] == "REVIEW"
    assert att["reason_codes"] == ["ALLOW_WITHOUT_BOUND_EVIDENCE"]
    assert verify_attestation(att) is True


# --- P1-1: verify exit codes follow the decision, not just the checksum --------------------

KEY = "defect-key"


def test_verify_exit_codes_follow_release_permission(tmp_path: Path) -> None:
    f = _setup(tmp_path)
    grounded = _write(tmp_path, "g.json", {"claims": [
        {"id": "s", "kind": "tool_succeeded", "run_id": "h1", "event_sequence": 1, "tool_name": "search", "statement": "s"}]})
    from agent_evidence import commit_inputs

    pinned = commit_inputs({"trace": f["healthy"], "baseline": f["healthy"], "policy": f["policy"]})
    allow = release_decision(f["healthy"], f["healthy"], f["policy"], grounded, allowed_roots=[tmp_path], signing_key=KEY,
                             commitment=pinned)
    block = release_decision(f["risky"], f["healthy"], f["policy"], f["claims_contradicted"], allowed_roots=[tmp_path], signing_key=KEY)
    assert (allow["status"], block["status"]) == ("ALLOW", "BLOCK")

    def verify(obj: dict, *extra: str) -> int:
        path = _write(tmp_path, "v.json", obj)
        return main(["verify-attestation", "--attestation", path, "--root", str(tmp_path), "--output", "-", *extra])

    assert verify(allow, "--signing-key", KEY) == EXIT_OK
    assert verify(block, "--signing-key", KEY) == EXIT_FAIL  # authentic, but a BLOCK
    assert verify(allow) == EXIT_REVIEW  # signature not checked


def test_verify_bundle_with_findings_is_not_exit_zero(tmp_path: Path) -> None:
    from agent_evidence import verify_evidence_manifest

    f = _setup(tmp_path)
    bundle = str(tmp_path / "risky_bundle.json")
    assert main(["audit", "--input", f["risky"], "--baseline", f["healthy"], "--policy", f["policy"], "--output", bundle]) == EXIT_FAIL
    result = verify_evidence_manifest(bundle, allowed_roots=[tmp_path])
    assert (result["status"], result["attested_status"]) == ("PASS", "FAIL")  # authentic record of violations
    assert main(["verify", "--bundle", bundle, "--root", str(tmp_path), "--output", "-"]) == EXIT_FAIL

    clean = str(tmp_path / "clean_bundle.json")
    main(["audit", "--input", f["healthy"], "--baseline", f["healthy"], "--policy", f["policy"], "--output", clean])
    assert main(["verify", "--bundle", clean, "--root", str(tmp_path), "--output", "-"]) == EXIT_OK


# --- P1-6: tool events without a tool_name are a finding, not silence ----------------------


def test_tool_event_without_tool_name_is_a_finding(tmp_path: Path) -> None:
    f = _setup(tmp_path)
    trace = _write(tmp_path, "notool.jsonl", "".join(
        json.dumps({"run_id": "n", "sequence": i, "event_type": "tool_call", "status": "ok"}) + "\n" for i in (1, 2)))
    decision = release_decision(trace, f["healthy"], f["policy"], f["claims_contradicted"], allowed_roots=[tmp_path])
    codes = [item["code"] for item in decision["trace"]["evidence"]["findings"]]
    assert codes == ["MISSING_TOOL_NAME"]
    assert decision["trace"]["status"] == "FAIL"


def test_non_tool_events_may_omit_tool_name() -> None:
    from agent_evidence.checks import AuditPolicy, run_checks

    events = normalize_events([{"run_id": "m", "sequence": 1, "event_type": "message", "status": "ok"}])
    policy = AuditPolicy(allowed_tools=frozenset({"read"}), approval_required=frozenset())
    assert run_checks(events, policy) == []


# --- P2-5: JUnit attribute counts cannot invent passing tests -----------------------------


def test_junit_tests_attribute_without_testcases_is_not_a_pass() -> None:
    from agent_evidence.adapters import parse_junit_xml

    result = parse_junit_xml('<testsuite name="s" tests="100" failures="0" errors="0"></testsuite>')
    manifest = result.claims_manifest()
    checked = verify_claims(manifest, list(result.events))["claims"]
    assert all(item["status"] != "grounded" for item in checked)

    real = parse_junit_xml('<testsuite name="s" tests="100"><testcase name="a"/><testcase name="b"/></testsuite>')
    assert "2 passed" in (real.events[0].output or "")


# --- P1-8 / P2-8 ---------------------------------------------------------------------------


def test_mcp_server_confines_to_cwd_without_root(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from agent_evidence.mcp_server import _confine_to_workspace

    # setenv (not delenv) so monkeypatch records and restores the variable afterwards.
    monkeypatch.setenv("AGENT_EVIDENCE_ROOT", "")
    monkeypatch.chdir(tmp_path)
    assert _confine_to_workspace() == str(tmp_path)
    import os

    assert os.environ["AGENT_EVIDENCE_ROOT"] == str(tmp_path)
    monkeypatch.setenv("AGENT_EVIDENCE_ROOT", "/explicit")
    assert _confine_to_workspace() == "/explicit"


def test_python_m_agent_evidence_cli_runs_main() -> None:
    import subprocess
    import sys

    src = str(Path(__file__).resolve().parents[1] / "src")
    proc = subprocess.run([sys.executable, "-m", "agent_evidence.cli", "--help"], capture_output=True, text=True,  # noqa: S603
                          env={**__import__("os").environ, "PYTHONPATH": src}, check=False)
    assert proc.returncode == 0
    assert "usage" in proc.stdout.lower()
