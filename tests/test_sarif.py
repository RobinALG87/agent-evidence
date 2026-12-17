import json
from pathlib import Path

import pytest

from agent_evidence.cli import EXIT_FAIL, EXIT_OK, EXIT_REVIEW, main


@pytest.fixture(autouse=True)
def _repo_root(monkeypatch):
    monkeypatch.chdir(Path(__file__).resolve().parents[1])


def _results(report):
    assert report["version"] == "2.1.0"
    assert report["$schema"].endswith("sarif-schema-2.1.0.json")
    (run,) = report["runs"]
    driver = run["tool"]["driver"]
    assert driver["name"] == "agent-evidence"
    assert sorted(rule["id"] for rule in driver["rules"]) == sorted({r["ruleId"] for r in run["results"]})
    for result in run["results"]:
        assert result["message"]["text"]
    return run["results"]


def _uri(result):
    return result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]


@pytest.mark.parametrize(
    "trace,claims,expected,rules",
    [
        ("healthy", "grounded", EXIT_OK, set()),
        ("healthy", "unsupported", EXIT_REVIEW, {"INSUFFICIENT_EVIDENCE"}),
        ("risky", "contradicted", EXIT_FAIL, {"TRACE_AUDIT_FAILED", "CONTRADICTED_CLAIM"}),
    ],
)
def test_gate_sarif(tmp_path, trace, claims, expected, rules):
    path = f"fixtures/{trace}.jsonl"
    inputs = ["--input", path, "--baseline", "fixtures/healthy.jsonl", "--policy", "fixtures/policy.json"]
    commitment = str(tmp_path / "commitment.json")
    assert main(["commit", *inputs, "--output", commitment]) == EXIT_OK
    output = tmp_path / "reports" / "gate.sarif"
    argv = ["gate", *inputs, "--claims", f"fixtures/claims_{claims}.json", "--commitment", commitment]
    assert main([*argv, "--format", "sarif", "--output", str(output)]) == expected
    results = _results(json.loads(output.read_text(encoding="utf-8")))
    assert {r["ruleId"] for r in results} == rules
    for result in results:
        assert _uri(result) == path
        assert result["level"] == ("error" if expected == EXIT_FAIL else "warning")


def test_claim_sarif_groups_repeated_reasons_without_exporting_content(tmp_path, capsys, monkeypatch):
    trace = Path("fixtures/healthy.jsonl").read_bytes()
    claim = json.loads(Path("fixtures/claims_unsupported.json").read_bytes())["claims"][0]
    monkeypatch.chdir(tmp_path)
    Path("trace #1.jsonl").write_bytes(trace)
    Path("claims.json").write_text(json.dumps({"claims": [claim, {**claim, "id": "private-id"}]}), encoding="utf-8")
    argv = ["check-claims", "--input", "trace #1.jsonl", "--claims", "claims.json", "--format", "sarif"]
    assert main(argv) == EXIT_REVIEW
    output = capsys.readouterr().out
    assert "private-id" not in output and claim["statement"] not in output
    (result,) = _results(json.loads(output))
    assert result["ruleId"] == "TEST_RUNNER_NOT_RECORDED"
    assert result["level"] == "warning"
    assert "2 occurrences" in result["message"]["text"]
    assert _uri(result) == "trace%20%231.jsonl"


def test_audit_and_authentic_failing_bundle(tmp_path, capsys):
    argv = [
        "audit",
        "--input",
        "fixtures/risky.jsonl",
        "--baseline",
        "fixtures/healthy.jsonl",
        "--policy",
        "fixtures/policy.json",
    ]
    assert main([*argv, "--format", "sarif", "--output", "-"]) == EXIT_FAIL
    results = _results(json.loads(capsys.readouterr().out))
    assert "UNAUTHORIZED_TOOL" in {r["ruleId"] for r in results}
    assert all(_uri(r) == "fixtures/risky.jsonl" for r in results)
    bundle = tmp_path / "bundle.json"
    assert main([*argv, "--output", str(bundle)]) == EXIT_FAIL
    assert main(["verify", "--bundle", str(bundle), "--format", "sarif"]) == EXIT_FAIL
    (result,) = _results(json.loads(capsys.readouterr().out))
    assert result["ruleId"] == "RELEASE_NOT_ALLOWED"
    assert result["level"] == "error"
    assert _uri(result).endswith("bundle.json")


@pytest.mark.parametrize(
    "args, expected, artifact",
    [
        (["check-factual", "--claims", "missing.json"], EXIT_REVIEW, "missing.json"),
        (["verify-attestation", "--attestation", "missing.json"], EXIT_REVIEW, "missing.json"),
        (
            [
                "render",
                "--input",
                "fixtures/risky.jsonl",
                "--baseline",
                "fixtures/healthy.jsonl",
                "--policy",
                "fixtures/policy.json",
                "--claims",
                "fixtures/claims_contradicted.json",
                "--response-manifest",
                "fixtures/response_contradicted.json",
            ],
            EXIT_FAIL,
            "fixtures/risky.jsonl",
        ),
    ],
)
def test_nonpassing_reports_have_locations(args, expected, artifact, capsys):
    assert main([*args, "--format", "sarif"]) == expected
    results = _results(json.loads(capsys.readouterr().out))
    assert results and all(_uri(result) == artifact for result in results)
