"""Regressions fixed in v1.0.2: v1.0.0 artifacts, hostile JSON, repeated log records, Stop hook."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from agent_evidence import __version__
from agent_evidence.adapters.claude_code import parse_claude_code_jsonl
from agent_evidence.checks import AuditPolicy, run_checks
from agent_evidence.cli import main
from agent_evidence.gate import release_decision, verify_evidence_manifest, verify_release_attestation
from agent_evidence.validation import MAX_JSON_DEPTH, loads_strict_json

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
DATA = Path(__file__).resolve().parent / "data"
# Written by the released v1.0.0 code, signed with this key.
LEGACY_KEY = "legacy-fixture-key"


def _nested(depth: int) -> str:
    return "[" * depth + "]" * depth


# --- v1.0.0 artifacts ---


def test_v100_gate_output_and_bundle_still_verify():
    gate = verify_release_attestation(str(DATA / "v1_0_0_gate.json"), signing_key=LEGACY_KEY)
    assert (gate["status"], gate["signature"], gate["attested_status"]) == ("PASS", "verified", "ALLOW")
    bundle = verify_evidence_manifest(str(DATA / "v1_0_0_bundle.json"), signing_key=LEGACY_KEY)
    assert (bundle["status"], bundle["signature"]) == ("PASS", "verified")


def test_v100_artifacts_with_wrong_key_or_changed_content_fail(tmp_path: Path):
    source = DATA / "v1_0_0_gate.json"
    assert verify_release_attestation(str(source), signing_key="other-key")["status"] == "FAIL"
    output = json.loads(source.read_text(encoding="utf-8"))
    output["trace"]["evidence"]["anomaly"]["score"] = 1.5
    changed = tmp_path / "gate.json"
    changed.write_text(json.dumps(output), encoding="utf-8")
    result = verify_release_attestation(str(changed), signing_key=LEGACY_KEY)
    assert (result["status"], result["reason_codes"]) == ("FAIL", ["BOUND_CONTENT_MISMATCH"])

    bundle = json.loads((DATA / "v1_0_0_bundle.json").read_text(encoding="utf-8"))
    bundle["event_count"] += 1
    changed.write_text(json.dumps(bundle), encoding="utf-8")
    assert verify_evidence_manifest(str(changed), signing_key=LEGACY_KEY)["status"] == "FAIL"


# --- Hostile JSON ---


def test_loads_strict_json_depth_limit_is_exact_and_ignores_brackets_in_strings():
    assert loads_strict_json(_nested(MAX_JSON_DEPTH))
    for depth in (MAX_JSON_DEPTH + 1, 200_000):
        with pytest.raises(ValueError, match="nested deeper"):
            loads_strict_json(_nested(depth))
    assert loads_strict_json(json.dumps("[" * 1000)) == "[" * 1000


def test_loads_strict_json_lone_surrogates():
    for text in (r'"\ud800"', r'{"\uDC00": 1}', r'[{"a": "x\ud83d"}]'):
        with pytest.raises(ValueError, match="surrogate"):
            loads_strict_json(text)
    assert loads_strict_json(r'"\ud83d\ude00"') == "\U0001f600"
    assert loads_strict_json(r'{"a": "x\ud83d"}', replace_surrogates=True) == {"a": "x\ufffd"}


@pytest.mark.parametrize("kind", ["deep", "surrogate"])
@pytest.mark.parametrize("target", ["trace", "claims", "policy"])
def test_gate_blocks_and_reports_hostile_json(tmp_path: Path, kind: str, target: str):
    paths = {
        "trace": FIXTURES / "healthy.jsonl",
        "policy": FIXTURES / "policy.json",
        "claims": FIXTURES / "claims_grounded.json",
    }
    bad = tmp_path / "bad.json"
    if kind == "deep":
        bad.write_text('{"x":' + _nested(50_000) + "}", encoding="utf-8")
    elif target == "trace":
        bad.write_text(r'{"run_id":"\ud800","sequence":1,"event_type":"tool_call","tool_name":"read"}', encoding="utf-8")
    elif target == "claims":
        claims = json.loads(paths["claims"].read_text(encoding="utf-8"))
        claims["claims"][0]["run_id"] = "\ud800"
        bad.write_text(json.dumps(claims), encoding="utf-8")
    else:
        bad.write_text(r'{"allowed_tools":["\ud800"]}', encoding="utf-8")
    paths[target] = bad
    result = release_decision(
        str(paths["trace"]), str(FIXTURES / "healthy.jsonl"), str(paths["policy"]), str(paths["claims"]),
        require_commitment=False,
    )
    assert result["status"] == "BLOCK"
    assert ("INVALID_CLAIMS" if target == "claims" else "INVALID_TRACE") in result["reason_codes"]
    assert result["attestation"]["status"] == "BLOCK"


def test_verify_attestation_cli_reports_deeply_nested_file(tmp_path: Path, capsys):
    bad = tmp_path / "deep.json"
    bad.write_text(_nested(50_000), encoding="utf-8")
    assert main(["verify-attestation", "--attestation", str(bad)]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "INSUFFICIENT_EVIDENCE"


# --- Claude Code transcripts ---


def _use(call_id: str, name: str, tool_input: dict[str, Any]) -> dict[str, Any]:
    block = {"type": "tool_use", "id": call_id, "name": name, "input": tool_input}
    return {"sessionId": "s", "type": "assistant", "message": {"content": [block]}}


def _result(call_id: str, output: str, is_error: bool = False) -> dict[str, Any]:
    block = {"type": "tool_result", "tool_use_id": call_id, "is_error": is_error, "content": output}
    return {"sessionId": "s", "type": "user", "message": {"content": [block]}}


def _jsonl(records: list[dict[str, Any]]) -> str:
    return "\n".join(json.dumps(record) for record in records) + "\n"


def test_repeated_transcript_records_give_one_named_event_per_call():
    turn = [_use("a", "Bash", {"command": "ls"}), _result("a", "x"), _use("b", "Read", {}), _result("b", "y")]
    once = parse_claude_code_jsonl(_jsonl(turn))
    repeated = parse_claude_code_jsonl(_jsonl(turn + turn + [turn[1]]))
    assert repeated.events == once.events
    assert repeated.claims == once.claims
    policy = AuditPolicy(allowed_tools=frozenset({"bash", "Read"}), approval_required=frozenset())
    assert run_checks(repeated.events, policy) == []


def test_repeated_result_never_hides_an_error():
    use = _use("a", "Bash", {"command": "ls"})
    ok, error = _result("a", "fine"), _result("a", "boom", is_error=True)
    for results in ([ok, error], [error, ok]):
        (event,) = parse_claude_code_jsonl(_jsonl([use, *results])).events
        assert (event.status, event.output) == ("error", "boom")


def test_truncated_emoji_in_transcript_is_replaced_not_fatal():
    (event,) = parse_claude_code_jsonl(_jsonl([_use("a", "Bash", {"command": "ls"}), _result("a", "cut \ud83d")])).events
    assert event.output == "cut \ufffd"


# --- Stop hook ---


@pytest.fixture
def hook() -> Any:
    spec = importlib.util.spec_from_file_location("stop_hook_v102", ROOT / "integrations/claude-code/stop-hook.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PASSING = [_use("a", "Bash", {"command": "pytest -q"}), _result("a", "5 passed in 0.1s")]


@pytest.mark.parametrize("custom_config_dir", [True, False])
def test_hook_reads_transcripts_where_claude_code_stores_them(hook, tmp_path, monkeypatch, custom_config_dir):
    project, home = tmp_path / "project", tmp_path / "home"
    project.mkdir()
    config = tmp_path / "config" if custom_config_dir else home / ".claude"
    env = {"CLAUDE_CONFIG_DIR": str(config)} if custom_config_dir else {}
    monkeypatch.setattr(hook.Path, "home", lambda: home)
    transcript = config / "projects" / "p" / "s.jsonl"
    transcript.parent.mkdir(parents=True)
    transcript.write_text(_jsonl(PASSING), encoding="utf-8")
    payload = {"transcript_path": str(transcript), "cwd": str(project)}
    assert hook.evaluate_stop_hook(payload, env=env) == (0, "")
    code, message = hook.evaluate_stop_hook(payload, env={**env, "AGENT_EVIDENCE_ALLOW_TRANSCRIPT_OUTSIDE_CWD": "0"})
    assert code == 2 and "escapes" in message


def test_hook_reads_transcripts_over_the_gate_size_limit(hook, tmp_path):
    transcript = tmp_path / "s.jsonl"
    filler = json.dumps({"type": "user", "message": {"content": "x" * (1024 * 1024)}}) + "\n"
    transcript.write_text(filler * 11 + _jsonl(PASSING), encoding="utf-8")
    assert hook.evaluate_stop_hook({"transcript_path": str(transcript), "cwd": str(tmp_path)}, env={}) == (0, "")


def test_hook_names_the_failed_command(hook, tmp_path):
    transcript = tmp_path / "s.jsonl"
    records = [_use("a", "Bash", {"command": "make build"}), _result("a", "Exit code 2", is_error=True)]
    transcript.write_text(_jsonl(records), encoding="utf-8")
    code, message = hook.evaluate_stop_hook({"transcript_path": str(transcript), "cwd": str(tmp_path)}, env={})
    assert code == 2
    assert "COMMAND_FAILURE_RECORDED" in message and "make build" in message
    assert "is required" not in message


def test_hook_blocks_on_failed_command_without_recorded_command(hook, tmp_path):
    transcript = tmp_path / "s.jsonl"
    transcript.write_text(_jsonl([_use("a", "Bash", {}), _result("a", "boom", is_error=True)]), encoding="utf-8")
    code, message = hook.evaluate_stop_hook({"transcript_path": str(transcript), "cwd": str(tmp_path)}, env={})
    assert code == 2 and "TOOL_FAILURE_RECORDED" in message


# --- Release metadata ---


def test_version_is_the_same_everywhere():
    assert f'version = "{__version__}"' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
    assert {server["version"], *(package["version"] for package in server["packages"])} == {__version__}
    assert f"agent-evidence-core[mcp]=={__version__}" in (ROOT / "server.json").read_text(encoding="utf-8")
    plugin = ROOT / "integrations/codex/agent-evidence/.codex-plugin/plugin.json"
    assert json.loads(plugin.read_text(encoding="utf-8"))["version"] == __version__
    assert f"agent-evidence v{__version__}" in (ROOT / "spaces/hf_static/index.html").read_text(encoding="utf-8")
