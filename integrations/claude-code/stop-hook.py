#!/usr/bin/env python3
"""Claude Code Stop hook backed by agent-evidence deterministic claim verification.

Runs outside model control when Claude Code attempts to finish a turn:
- Reads hook JSON from stdin (`transcript_path`, `stop_hook_active`, `cwd`).
- Exits 0 immediately if `stop_hook_active` is truthy (loop guard).
- Confines `transcript_path` to where Claude Code stores transcripts (`~/.claude/projects`, or
  `$CLAUDE_CONFIG_DIR/projects`), `cwd` and `AGENT_EVIDENCE_ROOT`. Set
  `AGENT_EVIDENCE_ALLOW_TRANSCRIPT_OUTSIDE_CWD=0` to leave out the Claude Code directory.
- Imports the session transcript with `load_claude_code_jsonl` and verifies
  completion claims with `verify_claims`.
- Exits 2 with an actionable reason on stderr when any completion claim is
  contradicted or unsupported (e.g., failed test/command/file edit or 0 tests).
- Exits 0 cleanly when all completion claims are grounded or when the turn has
  no completion claims (e.g., pure Q&A).
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

try:
    from agent_evidence.adapters._types import extract_first_file_path
    from agent_evidence.adapters.claude_code import load_claude_code_jsonl
    from agent_evidence.claims import (
        DEFAULT_COMMAND_TOOLS,
        DEFAULT_FILE_TOOLS,
        DEFAULT_TEST_RUNNERS,
        recorded_commands,
        verify_claims,
    )
    from agent_evidence.errors import AgentEvidenceError
    from agent_evidence.schema import NormalizedEvent
    from agent_evidence.validation import FAILURE_STATUSES, loads_strict_json
except ImportError:  # pragma: no cover - fallback for direct repo checkout execution
    _SRC_DIR = Path(__file__).resolve().parents[2] / "src"
    if _SRC_DIR.is_dir():
        # Evict any partial or unrelated `agent_evidence` package (e.g. a different PyPI project
        # or older editable install) before loading from this repository checkout.
        for _mod_name in [
            name for name in sys.modules if name == "agent_evidence" or name.startswith("agent_evidence.")
        ]:
            del sys.modules[_mod_name]
        # Put this checkout's src/ first even if already present later in sys.path (e.g. behind PYTHONPATH).
        _src_str = str(_SRC_DIR)
        sys.path[:] = [_src_str, *(entry for entry in sys.path if entry != _src_str)]
    from agent_evidence.adapters._types import extract_first_file_path
    from agent_evidence.adapters.claude_code import load_claude_code_jsonl
    from agent_evidence.claims import (
        DEFAULT_COMMAND_TOOLS,
        DEFAULT_FILE_TOOLS,
        DEFAULT_TEST_RUNNERS,
        recorded_commands,
        verify_claims,
    )
    from agent_evidence.errors import AgentEvidenceError
    from agent_evidence.schema import NormalizedEvent
    from agent_evidence.validation import FAILURE_STATUSES, loads_strict_json

EXIT_ALLOW = 0
EXIT_BLOCK = 2
# Long sessions outgrow the 10 MiB default for gate inputs; the transcript is read once, locally.
MAX_TRANSCRIPT_BYTES = 200 * 1024 * 1024


def _allowed_roots(cwd: Any, env: Mapping[str, str]) -> list[Path]:
    roots: list[Path] = []
    env_root = env.get("AGENT_EVIDENCE_ROOT", "").strip()
    if env_root:
        roots.append(Path(env_root))
    if isinstance(cwd, str) and cwd.strip():
        roots.append(Path(cwd.strip()))
    if env.get("AGENT_EVIDENCE_ALLOW_TRANSCRIPT_OUTSIDE_CWD", "").strip() != "0":
        config_dir = env.get("CLAUDE_CONFIG_DIR", "").strip()
        roots.append((Path(config_dir) if config_dir else Path.home() / ".claude") / "projects")
    if not roots:
        roots.append(Path.cwd())
    return roots


def _unresolved_failure_claims(events: Sequence[NormalizedEvent]) -> list[dict[str, Any]]:
    """Build verification claims for tools whose latest recorded execution failed."""
    latest_by_tool: dict[str, NormalizedEvent] = {}
    for event in events:
        if event.tool_name:
            latest_by_tool[event.tool_name] = event

    claims: list[dict[str, Any]] = []
    for index, event in enumerate(latest_by_tool.values(), 1):
        status = event.status.lower()
        if status not in FAILURE_STATUSES or not event.tool_name:
            continue
        tool_name = event.tool_name
        claim_id = f"unresolved-failure-{index}"
        if tool_name in DEFAULT_TEST_RUNNERS:
            claims.append(
                {
                    "id": claim_id,
                    "kind": "test_passed",
                    "run_id": event.run_id,
                    "tool_name": tool_name,
                    "event_sequence": event.sequence,
                    "statement": f"Latest test run '{tool_name}' failed at sequence {event.sequence}",
                }
            )
        elif tool_name in DEFAULT_FILE_TOOLS:
            file_path = extract_first_file_path(event.input)
            if file_path:
                claims.append(
                    {
                        "id": claim_id,
                        "kind": "file_changed",
                        "run_id": event.run_id,
                        "tool_name": tool_name,
                        "event_sequence": event.sequence,
                        "file_path": file_path,
                        "statement": f"Latest file edit '{file_path}' failed at sequence {event.sequence}",
                    }
                )
            else:
                claims.append(
                    {
                        "id": claim_id,
                        "kind": "tool_succeeded",
                        "run_id": event.run_id,
                        "tool_name": tool_name,
                        "event_sequence": event.sequence,
                        "statement": f"Latest file tool '{tool_name}' failed at sequence {event.sequence}",
                    }
                )
        elif tool_name in DEFAULT_COMMAND_TOOLS and len(commands := recorded_commands(event)) == 1:
            claims.append(
                {
                    "id": claim_id,
                    "kind": "command_succeeded",
                    "run_id": event.run_id,
                    "tool_name": tool_name,
                    "event_sequence": event.sequence,
                    "command": next(iter(commands)),
                    "statement": f"Latest command '{tool_name}' failed at sequence {event.sequence}",
                }
            )
        else:
            claims.append(
                {
                    "id": claim_id,
                    "kind": "tool_succeeded",
                    "run_id": event.run_id,
                    "tool_name": tool_name,
                    "event_sequence": event.sequence,
                    "statement": f"Latest tool '{tool_name}' failed at sequence {event.sequence}",
                }
            )
    return claims


def _select_claims_for_verification(
    suggested_claims: Sequence[dict[str, Any]],
    events: Sequence[NormalizedEvent],
) -> list[dict[str, Any]]:
    """Keep the latest test claim per runner, all other suggested claims, and unresolved latest failures."""
    latest_test_claim: dict[tuple[str, str], dict[str, Any]] = {}
    other_claims: list[dict[str, Any]] = []
    for claim in suggested_claims:
        if claim.get("kind") == "test_passed":
            key = (str(claim.get("run_id", "")), str(claim.get("tool_name", "")))
            prev = latest_test_claim.get(key)
            if prev is None or int(claim.get("event_sequence", 0)) >= int(prev.get("event_sequence", 0)):
                latest_test_claim[key] = claim
        else:
            other_claims.append(claim)

    claims = other_claims + list(latest_test_claim.values())
    claims.extend(_unresolved_failure_claims(events))
    return claims


def _target(claim: Mapping[str, Any] | None) -> str:
    """The command, file or tool a claim is about (secrets already redacted), on one short line."""
    if claim is None:
        return ""
    text = str(claim.get("command") or claim.get("file_path") or claim.get("tool_name") or "")
    text = "".join(ch for ch in " ".join(text.split()) if ch.isprintable())
    return f" [{text[:77] + '...' if len(text) > 80 else text}]" if text else ""


def evaluate_stop_hook(
    payload: Any,
    *,
    env: Mapping[str, str] | None = None,
) -> tuple[int, str]:
    """Evaluate a parsed Claude Code Stop hook payload and return (exit_code, stderr_message)."""
    active_env = os.environ if env is None else env
    if not isinstance(payload, Mapping):
        return EXIT_BLOCK, "agent-evidence stop-hook blocked: hook stdin must be a JSON object."

    if payload.get("stop_hook_active"):
        return EXIT_ALLOW, ""

    transcript_path = payload.get("transcript_path")
    if not isinstance(transcript_path, str) or not transcript_path.strip():
        return EXIT_BLOCK, "agent-evidence stop-hook blocked: missing transcript_path in hook input."

    roots = _allowed_roots(payload.get("cwd"), active_env)
    try:
        imported = load_claude_code_jsonl(
            transcript_path.strip(),
            suggest_claims=True,
            allowed_roots=roots,
            max_bytes=MAX_TRANSCRIPT_BYTES,
        )
    except (FileNotFoundError, AgentEvidenceError, ValueError, OSError, UnicodeError) as exc:
        return EXIT_BLOCK, f"agent-evidence stop-hook blocked: failed to load transcript ({exc})."

    claims = _select_claims_for_verification(imported.claims, imported.events)
    if not claims:
        return EXIT_ALLOW, ""

    try:
        checked = verify_claims({"claims": claims}, imported.events)
    except (AgentEvidenceError, ValueError) as exc:
        return EXIT_BLOCK, f"agent-evidence stop-hook blocked: claim verification failed ({exc})."
    results = checked.get("claims")
    if not isinstance(results, list):
        return EXIT_BLOCK, "agent-evidence stop-hook blocked: claim verification returned invalid results."

    problems = [
        item
        for item in results
        if isinstance(item, Mapping) and item.get("status") in {"contradicted", "unsupported"}
    ]
    if not problems:
        return EXIT_ALLOW, ""

    claims_by_id = {claim["id"]: claim for claim in claims}
    details = "; ".join(
        f"{item.get('kind')}#{item.get('event_sequence')}={item.get('status')}({item.get('reason_code')})"
        + _target(claims_by_id.get(item.get("id")))
        for item in problems[:5]
    )
    suffix = f" (+{len(problems) - 5} more)" if len(problems) > 5 else ""
    return (
        EXIT_BLOCK,
        f"agent-evidence stop-hook blocked: unverified or failed completion claims: {details}{suffix}. "
        "Fix and re-run the affected checks before finishing.",
    )


def main() -> int:
    raw_stdin = sys.stdin.read()
    if not raw_stdin.strip():
        print("agent-evidence stop-hook blocked: empty hook stdin.", file=sys.stderr)
        return EXIT_BLOCK
    try:
        payload = loads_strict_json(raw_stdin, replace_surrogates=True)
    except ValueError as exc:
        print(f"agent-evidence stop-hook blocked: invalid JSON on stdin ({exc}).", file=sys.stderr)
        return EXIT_BLOCK

    code, message = evaluate_stop_hook(payload)
    if message:
        print(message, file=sys.stderr)
    return code


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
