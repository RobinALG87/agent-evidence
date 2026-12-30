"""Tests for the Claude Code Stop hook (`integrations/claude-code/stop-hook.py`)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
HOOK_PATH = REPO_ROOT / "integrations" / "claude-code" / "stop-hook.py"
SETTINGS_EXAMPLE_PATH = REPO_ROOT / "integrations" / "claude-code" / "settings.example.json"


def _load_hook_module() -> Any:
    spec = importlib.util.spec_from_file_location("agent_evidence_stop_hook", HOOK_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write_transcript(path: Path, records: list[dict[str, Any]]) -> Path:
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    return path


def _tool_turn(
    tool_id: str,
    name: str,
    tool_input: dict[str, Any],
    output: str,
    *,
    is_error: bool = False,
) -> list[dict[str, Any]]:
    return [
        {
            "sessionId": "sess-1",
            "type": "assistant",
            "message": {
                "role": "assistant",
                "content": [{"type": "tool_use", "id": tool_id, "name": name, "input": tool_input}],
            },
        },
        {
            "sessionId": "sess-1",
            "type": "user",
            "message": {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": tool_id,
                        "is_error": is_error,
                        "content": output,
                    }
                ],
            },
        },
    ]


def test_stop_hook_active_loop_guard_exits_zero_immediately(tmp_path):
    hook = _load_hook_module()
    code, msg = hook.evaluate_stop_hook(
        {"stop_hook_active": True, "transcript_path": str(tmp_path / "nonexistent.jsonl"), "cwd": str(tmp_path)},
        env={},
    )
    assert code == 0
    assert msg == ""


def test_grounded_passing_transcript_exits_zero(tmp_path):
    hook = _load_hook_module()
    transcript = _write_transcript(
        tmp_path / "transcript.jsonl",
        _tool_turn("t1", "Edit", {"file_path": "src/app.py"}, "Updated src/app.py")
        + _tool_turn("t2", "pytest", {"cmd": "pytest"}, "5 passed in 0.42s"),
    )
    code, msg = hook.evaluate_stop_hook(
        {"stop_hook_active": False, "transcript_path": str(transcript), "cwd": str(tmp_path)},
        env={},
    )
    assert code == 0
    assert msg == ""


def test_contradicted_test_exits_two_with_reason(tmp_path):
    hook = _load_hook_module()
    # Disguised failure in output (is_error=False, but output reports failures)
    transcript = _write_transcript(
        tmp_path / "transcript_disguised.jsonl",
        _tool_turn("t1", "pytest", {}, "1 passed, 2 failed in 0.8s", is_error=False),
    )
    code, msg = hook.evaluate_stop_hook(
        {"stop_hook_active": False, "transcript_path": str(transcript), "cwd": str(tmp_path)},
        env={},
    )
    assert code == 2
    assert "TEST_FAILURE_RECORDED" in msg

    # Explicit is_error=True unresolved failure
    transcript_err = _write_transcript(
        tmp_path / "transcript_err.jsonl",
        _tool_turn("t1", "pytest", {}, "AssertionError", is_error=True),
    )
    code2, msg2 = hook.evaluate_stop_hook(
        {"stop_hook_active": False, "transcript_path": str(transcript_err), "cwd": str(tmp_path)},
        env={},
    )
    assert code2 == 2
    assert "TEST_FAILURE_RECORDED" in msg2


def test_resolved_failure_then_pass_exits_zero(tmp_path):
    hook = _load_hook_module()
    transcript = _write_transcript(
        tmp_path / "transcript_retry.jsonl",
        _tool_turn("t1", "pytest", {}, "1 failed", is_error=True)
        + _tool_turn("t2", "Edit", {"file_path": "src/app.py"}, "Fixed bug")
        + _tool_turn("t3", "pytest", {}, "5 passed in 0.2s", is_error=False),
    )
    code, msg = hook.evaluate_stop_hook(
        {"stop_hook_active": False, "transcript_path": str(transcript), "cwd": str(tmp_path)},
        env={},
    )
    assert code == 0
    assert msg == ""


def test_zero_tests_trap_exits_two(tmp_path):
    hook = _load_hook_module()
    transcript = _write_transcript(
        tmp_path / "transcript_zero.jsonl",
        _tool_turn("t1", "pytest", {}, "collected 0 items", is_error=False),
    )
    code, msg = hook.evaluate_stop_hook(
        {"stop_hook_active": False, "transcript_path": str(transcript), "cwd": str(tmp_path)},
        env={},
    )
    assert code == 2
    assert "ZERO_TESTS_EXECUTED" in msg


def test_pure_qa_turn_without_tool_claims_exits_zero(tmp_path):
    hook = _load_hook_module()
    transcript = _write_transcript(
        tmp_path / "transcript_qa.jsonl",
        [
            {"sessionId": "sess-qa", "type": "user", "message": {"role": "user", "content": "What is HMAC?"}},
            {
                "sessionId": "sess-qa",
                "type": "assistant",
                "message": {"role": "assistant", "content": [{"type": "text", "text": "HMAC is a keyed hash."}]},
            },
        ],
    )
    code, msg = hook.evaluate_stop_hook(
        {"stop_hook_active": False, "transcript_path": str(transcript), "cwd": str(tmp_path)},
        env={},
    )
    assert code == 0
    assert msg == ""


def test_transcript_path_confinement_blocks_escape_outside_cwd(tmp_path):
    hook = _load_hook_module()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = _write_transcript(
        tmp_path / "outside.jsonl",
        _tool_turn("t1", "pytest", {}, "3 passed"),
    )
    code, msg = hook.evaluate_stop_hook(
        {"stop_hook_active": False, "transcript_path": str(outside), "cwd": str(workspace)},
        env={},
    )
    assert code == 2
    assert "escapes" in msg

    # Explicitly allowing AGENT_EVIDENCE_ROOT permits reading from that root
    code_ok, msg_ok = hook.evaluate_stop_hook(
        {"stop_hook_active": False, "transcript_path": str(outside), "cwd": str(workspace)},
        env={"AGENT_EVIDENCE_ROOT": str(tmp_path)},
    )
    assert code_ok == 0
    assert msg_ok == ""


def test_malformed_stdin_fails_closed_via_subprocess():
    completed = subprocess.run(
        [sys.executable, str(HOOK_PATH)],
        input="{not valid json",
        text=True,
        capture_output=True,
        check=False,
    )
    assert completed.returncode == 2
    assert "invalid JSON" in completed.stderr

    empty = subprocess.run(
        [sys.executable, str(HOOK_PATH)],
        input="",
        text=True,
        capture_output=True,
        check=False,
    )
    assert empty.returncode == 2
    assert "empty hook stdin" in empty.stderr


def test_stop_hook_falls_back_past_unrelated_agent_evidence_package(tmp_path):
    foreign_pkg = tmp_path / "agent_evidence"
    foreign_pkg.mkdir()
    (foreign_pkg / "__init__.py").write_text("__version__ = '0.0.0'\n", encoding="utf-8")
    env = {"PYTHONPATH": str(tmp_path)}
    completed = subprocess.run(
        [sys.executable, str(HOOK_PATH)],
        input="{not valid json",
        text=True,
        capture_output=True,
        check=False,
        env={**__import__("os").environ, **env},
    )
    assert completed.returncode == 2
    assert "invalid JSON" in completed.stderr


def test_settings_example_is_valid_json():
    parsed = json.loads(SETTINGS_EXAMPLE_PATH.read_text(encoding="utf-8"))
    assert "hooks" in parsed
    assert "Stop" in parsed["hooks"]
    assert isinstance(parsed["hooks"]["Stop"], list)
