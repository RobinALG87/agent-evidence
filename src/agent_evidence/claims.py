"""Deterministic verification of structured agent action claims against trace events."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .errors import ClaimValidationError
from .schema import NormalizedEvent
from .validation import (
    DEFAULT_MAX_FILE_BYTES,
    FAILURE_STATUSES,
    SUCCESS_STATUSES,
    loads_strict_json,
    required_text,
    safe_read_text,
)

DEFAULT_TEST_RUNNERS: frozenset[str] = frozenset(
    {"pytest", "npm_test", "cargo_test", "go_test", "dotnet_test", "unittest", "vitest", "jest"}
)
DEFAULT_FILE_TOOLS: frozenset[str] = frozenset(
    {"write_file", "edit_file", "patch_file", "apply_patch", "replace_file", "create_file", "delete_file"}
)
DEFAULT_COMMAND_TOOLS: frozenset[str] = frozenset(
    {"run_command", "bash", "shell", "exec", "terminal", "sh", "powershell"}
)
SUPPORTED_CLAIM_KINDS: frozenset[str] = frozenset(
    {"tool_succeeded", "test_passed", "file_changed", "command_succeeded"}
)
# Only events that record an executed action can ground a claim; "thought", "plan" and similar
# narration events are agent-authored text and never count as evidence.
ALLOWED_ACTION_EVENT_TYPES: frozenset[str] = frozenset(
    {"tool_call", "tool_result", "command_result", "test_result", "file_edit"}
)

REDACTED_MARKER = "[REDACTED]"

# Output assessment for test_passed. Precedence: failure > zero tests > positive pass count.
# Patterns cover pytest, unittest, jest, vitest, mocha, cargo test, go test and dotnet test.
# The upper-case markers (FAILED / FAIL / Failed!) are deliberately case-sensitive so prose such
# as "failed to find cache, rebuilding" does not contradict an otherwise clean run.
_TEST_FAILURE_PATTERN = re.compile(
    r"\b[1-9]\d*\s+(?:failed|failing|errors?)\b"  # pytest/jest/vitest/mocha "2 failed", "1 error"
    r"|\bFAILED\b"  # unittest "FAILED (failures=1)", cargo "test result: FAILED"
    r"|\b(?:failures|errors)=[1-9]"  # unittest detail
    r"|^(?:---\s+)?FAIL\b"  # go test "--- FAIL: TestX" / "FAIL\tpkg"
    r"|\bFailed:\s*[1-9]"  # dotnet "Failed:     1"
    r"|\bFailed!"  # dotnet summary banner
    r"|\bFAILURES\b|^=+\s*ERRORS\s*=+|^ERROR\s+(?:collecting\s+)?\S",  # pytest failure/collection-error sections
    re.MULTILINE,
)
# Markers stating the *whole* run executed nothing: a later "N passed" in the same output can
# only be echoed or forged, so these win even over positive evidence.
_STRONG_ZERO_PATTERN = re.compile(
    r"\bno\s+tests\s+ran\b"
    r"|\bcollected\s+0\s+items\b"
    r"|\bran\s+0\s+tests\b"
    r"|\btests:\s+0\s+total\b"
    r"|\bno\s+tests?\s+(?:files\s+)?found\b"
    r"|\bno\s+test\s+is\s+available\b"
    r"|\btest\s+suites:\s+0\s+total\b"
    r"|\ball\s+tests\s+skipped\b",
    re.IGNORECASE,
)
# Markers that can legitimately appear next to real results in multi-package runs
# (go "[no test files]" for some packages, cargo doc-tests "0 passed;").
_WEAK_ZERO_PATTERN = re.compile(
    r"\bno\s+test\s+files\b|\bno\s+tests\s+to\s+run\b|(?<![\d.])0\s+passed\b(?!;)",
    re.IGNORECASE,
)
_POSITIVE_TESTS_PATTERN = re.compile(
    r"(?<![\d.])[1-9]\d*\s+(?:passed|passing)\b"  # pytest/jest/vitest/mocha/cargo
    r"|\bRan\s+[1-9]\d*\s+tests?\b[\s\S]{0,200}?^OK\b"  # unittest
    r"|^ok\s+\S+\s+(?:\d+(?:\.\d+)?s|\(cached\))(?![^\n]*\[no tests to run\])"  # go test package line
    r"|\bPassed:\s*[1-9]",  # dotnet
    re.MULTILINE,
)

# A command recorded as successful whose own output reports a failure (e.g. "pytest ...; true"
# or "... || true" swallowing the exit code) is contradicted, not grounded.
_COMMAND_FAILURE_PATTERN = re.compile(
    r"\b(?:exit|return)\s+(?:status|code)\s*[:=]?\s*[1-9]\d*\b"  # "exit status 1", "Exit code: 2"
    r"|\breturned\s+non-zero\s+exit\s+status\b"  # Python subprocess
    r"|\bcommand\s+failed\b",
    re.IGNORECASE,
)


def _assess_command_output(output: str | None) -> tuple[str, str] | None:
    """Contradict or withhold a successful command based on its recorded output, else None."""
    if output is None or not output.strip():
        return None
    if output == REDACTED_MARKER:
        # The redaction may have removed exactly the failure that would contradict the claim.
        return "unsupported", "COMMAND_OUTPUT_REDACTED"
    if _TEST_FAILURE_PATTERN.search(output) or _COMMAND_FAILURE_PATTERN.search(output):
        return "contradicted", "COMMAND_OUTPUT_REPORTS_FAILURE"
    return None


_PATH_KEYS = frozenset(
    {"path", "file_path", "filepath", "file", "filename", "target_file", "target_path", "target", "dest", "destination"}
)
_PATH_LIST_KEYS = frozenset({"paths", "files", "file_paths"})
_PATCH_KEYS = frozenset({"patch", "diff", "input"})
_COMMAND_KEYS = frozenset({"command", "cmd", "script"})
_PATCH_HEADER_PATTERN = re.compile(
    r"^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(?P<a>.+?)\s*$"
    r"|^\*\*\*\s+Move\s+to:\s*(?P<m>.+?)\s*$"
    # Unified diff headers only count as a "---"/"+++" pair directly followed by a hunk header;
    # hunk body lines always start with " ", "+", "-" or "\\", so "@@" at column 0 cannot be forged.
    r"|^---\s+(?:a/)?(?P<u1>[^\t\n]+?)[ \t]*(?:\t[^\n]*)?\n\+\+\+\s+(?:b/)?(?P<u>[^\t\n]+?)[ \t]*(?:\t[^\n]*)?\n@@"
    r"|^diff\s+--git\s+a/(?P<g1>\S+)\s+b/(?P<g2>\S+)\s*$",
    re.MULTILINE,
)


def _assess_test_output(output: str | None) -> tuple[str, str]:
    if output is None or not output.strip():
        return "unsupported", "NO_TEST_OUTPUT"
    if output == REDACTED_MARKER:
        return "unsupported", "TEST_OUTPUT_REDACTED"
    if _TEST_FAILURE_PATTERN.search(output):
        return "contradicted", "TEST_FAILURE_RECORDED"
    positive = _POSITIVE_TESTS_PATTERN.search(output) is not None
    if _STRONG_ZERO_PATTERN.search(output) or (not positive and _WEAK_ZERO_PATTERN.search(output)):
        return "unsupported", "ZERO_TESTS_EXECUTED"
    if positive:
        return "grounded", "TEST_SUCCESS_RECORDED"
    return "unsupported", "NO_TEST_COUNT_EVIDENCE"


def _normalize_path(value: str) -> str:
    text = value.strip().strip("\"'").replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    parts: list[str] = []
    for part in text.split("/"):
        if part in ("", "."):
            if not parts and text.startswith("/"):
                parts.append("")
            continue
        if part == "..":
            if parts and parts[-1] not in ("", ".."):
                parts.pop()
            else:
                parts.append(part)
            continue
        parts.append(part)
    return "/".join(parts)


def _path_matches(candidate: str, target: str) -> bool:
    """Exact match, or the recorded (absolute) path ends with the claimed path at a component boundary."""
    normalized_candidate = _normalize_path(candidate)
    normalized_target = _normalize_path(target)
    if not normalized_target or ".." in normalized_target.split("/"):
        return False
    if normalized_candidate == normalized_target:
        return True
    return normalized_candidate.endswith("/" + normalized_target)


def _patch_paths(text: str) -> set[str]:
    paths: set[str] = set()
    for match in _PATCH_HEADER_PATTERN.finditer(text):
        for group in ("a", "m", "u1", "u", "g1", "g2"):
            value = match.group(group)
            if value and value != "/dev/null":
                paths.add(value)
    return paths


_MAX_PATH_SEARCH_DEPTH = 8


def _paths_in_structure(obj: Any, depth: int = 0) -> set[str]:
    """Collect values of path / path-list / patch keys, recursing into nested tool inputs."""
    paths: set[str] = set()
    if depth > _MAX_PATH_SEARCH_DEPTH:
        return paths
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            lowered = str(key).lower()
            if lowered in _PATH_KEYS and isinstance(value, str):
                paths.add(value)
            elif lowered in (_PATH_KEYS | _PATH_LIST_KEYS) and isinstance(value, list):
                paths.update(item for item in value if isinstance(item, str))
            elif lowered in _PATCH_KEYS and isinstance(value, str):
                paths.update(_patch_paths(value))
            elif isinstance(value, (Mapping, list)):
                paths.update(_paths_in_structure(value, depth + 1))
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (Mapping, list)):
                paths.update(_paths_in_structure(item, depth + 1))
    return paths


def _structured_paths(event: NormalizedEvent) -> set[str]:
    """Paths the file tool actually targeted: structured input keys or patch headers, never free text."""
    if not event.input:
        return set()
    try:
        parsed = loads_strict_json(event.input)
    except json.JSONDecodeError:
        parsed = event.input
    except ValueError:
        return set()
    if isinstance(parsed, str):
        return _patch_paths(parsed)
    return _paths_in_structure(parsed)


def _path_recorded_in_event(event: NormalizedEvent, target_path: str) -> bool:
    return any(_path_matches(candidate, target_path) for candidate in _structured_paths(event))


def _normalize_command(value: str) -> str:
    return " ".join(value.split())


def recorded_commands(event: NormalizedEvent) -> set[str]:
    """Whitespace-normalized commands an event recorded in its raw input or command/cmd/script keys."""
    if not event.input:
        return set()
    try:
        parsed = loads_strict_json(event.input)
    except json.JSONDecodeError:
        return {_normalize_command(event.input)}
    except ValueError:
        return set()
    if isinstance(parsed, str):
        return {_normalize_command(parsed)}
    commands: set[str] = set()
    if isinstance(parsed, Mapping):
        for key, value in parsed.items():
            if str(key).lower() not in _COMMAND_KEYS:
                continue
            if isinstance(value, str):
                commands.add(_normalize_command(value))
            elif isinstance(value, list) and all(isinstance(item, str) for item in value):
                commands.add(_normalize_command(" ".join(value)))
    return commands


_DISPLAY_LIMIT = 120


def _display(value: str) -> str:
    """Quote a trace-derived value for display: one line, printable, no backticks, bounded."""
    clean = "".join(ch for ch in " ".join(value.split()) if ch.isprintable()).replace("`", "'")
    if len(clean) > _DISPLAY_LIMIT:
        clean = clean[: _DISPLAY_LIMIT - 1] + "\u2026"
    return f"`{clean}`"


def verified_text(
    kind: str,
    tool_name: str,
    run_id: str,
    sequence: int,
    *,
    file_path: str | None = None,
    command: str | None = None,
) -> str:
    """Display text for a grounded action claim, built only from checked fields.

    The claim's free-text ``statement`` is never shown as verified: a recorded search call
    must not be able to carry a message such as "all tests passed".
    """
    where = f"(run {_display(run_id)}, event {sequence})"
    if kind == "test_passed":
        return f"Test run {_display(tool_name)} reported passing tests {where}."
    if kind == "file_changed" and file_path is not None:
        return f"{_display(tool_name)} changed {_display(file_path)} {where}."
    if kind == "command_succeeded" and command is not None:
        return f"Command {_display(command)} succeeded {where}."
    return f"Tool {_display(tool_name)} completed successfully {where}."


def verify_claims(
    raw: Any,
    events: Sequence[NormalizedEvent],
    *,
    test_runners: frozenset[str] = DEFAULT_TEST_RUNNERS,
    file_tools: frozenset[str] = DEFAULT_FILE_TOOLS,
    command_tools: frozenset[str] = DEFAULT_COMMAND_TOOLS,
    allowed_event_types: frozenset[str] = ALLOWED_ACTION_EVENT_TYPES,
) -> dict[str, object]:
    """Verify structured action claims in memory against normalized trace events."""
    if not isinstance(raw, Mapping) or not isinstance(raw.get("claims"), list):
        raise ClaimValidationError("claims manifest must contain a claims list")

    indexed_events = {(event.run_id, event.sequence): event for event in events}
    results: list[dict[str, str | int]] = []
    seen_ids: set[str] = set()

    for item in raw["claims"]:
        if not isinstance(item, Mapping):
            raise ClaimValidationError("every claim must be an object")
        claim_id = required_text(item, "id", "claim", ClaimValidationError)
        if claim_id in seen_ids:
            raise ClaimValidationError(f"duplicate claim id: {claim_id}")
        seen_ids.add(claim_id)
        kind = required_text(item, "kind", f"claim {claim_id}", ClaimValidationError)
        if kind not in SUPPORTED_CLAIM_KINDS:
            raise ClaimValidationError(f"claim {claim_id}: unsupported kind {kind}")
        run_id = required_text(item, "run_id", f"claim {claim_id}", ClaimValidationError)
        tool_name = required_text(item, "tool_name", f"claim {claim_id}", ClaimValidationError)
        statement = required_text(item, "statement", f"claim {claim_id}", ClaimValidationError)
        sequence = item.get("event_sequence")
        if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
            raise ClaimValidationError(f"claim {claim_id}: event_sequence must be a positive integer")

        target_path: str | None = None
        claimed_command: str | None = None
        event = indexed_events.get((run_id, sequence))
        if event is not None and event.event_type.lower() not in allowed_event_types:
            event = None  # narration events (thought/plan/...) are never evidence
        status_lower = event.status.lower() if event is not None else ""

        if kind == "test_passed":
            if tool_name not in test_runners:
                status, reason_code = "unsupported", "TEST_RUNNER_NOT_RECORDED"
            elif event is None or event.tool_name != tool_name:
                status, reason_code = "unsupported", "EVIDENCE_NOT_FOUND"
            elif status_lower in FAILURE_STATUSES:
                status, reason_code = "contradicted", "TEST_FAILURE_RECORDED"
            elif status_lower in SUCCESS_STATUSES:
                status, reason_code = _assess_test_output(event.output)
            else:
                status, reason_code = "unsupported", "TOOL_STATUS_INCONCLUSIVE"
        elif kind == "file_changed":
            target_path = required_text(item, "file_path", f"claim {claim_id}", ClaimValidationError)
            if tool_name not in file_tools:
                status, reason_code = "unsupported", "FILE_TOOL_NOT_RECORDED"
            elif event is None or event.tool_name != tool_name:
                status, reason_code = "unsupported", "EVIDENCE_NOT_FOUND"
            elif not _path_recorded_in_event(event, target_path):
                status, reason_code = "unsupported", "FILE_PATH_NOT_IN_EVENT"
            elif status_lower in FAILURE_STATUSES:
                status, reason_code = "contradicted", "FILE_CHANGE_FAILED"
            elif status_lower in SUCCESS_STATUSES:
                status, reason_code = "grounded", "FILE_CHANGE_RECORDED"
            else:
                status, reason_code = "unsupported", "TOOL_STATUS_INCONCLUSIVE"
        elif kind == "command_succeeded":
            claimed_command = _normalize_command(
                required_text(item, "command", f"claim {claim_id}", ClaimValidationError)
            )
            if tool_name not in command_tools:
                status, reason_code = "unsupported", "COMMAND_TOOL_NOT_RECORDED"
            elif event is None or event.tool_name != tool_name:
                status, reason_code = "unsupported", "EVIDENCE_NOT_FOUND"
            elif claimed_command not in recorded_commands(event):
                status, reason_code = "unsupported", "COMMAND_NOT_IN_EVENT"
            elif status_lower in FAILURE_STATUSES:
                status, reason_code = "contradicted", "COMMAND_FAILURE_RECORDED"
            elif status_lower in SUCCESS_STATUSES:
                status, reason_code = _assess_command_output(event.output) or ("grounded", "COMMAND_SUCCESS_RECORDED")
            else:
                status, reason_code = "unsupported", "TOOL_STATUS_INCONCLUSIVE"
        else:  # tool_succeeded
            if event is None or event.tool_name != tool_name:
                status, reason_code = "unsupported", "EVIDENCE_NOT_FOUND"
            elif status_lower in SUCCESS_STATUSES:
                status, reason_code = "grounded", "TOOL_SUCCESS_RECORDED"
            elif status_lower in FAILURE_STATUSES:
                status, reason_code = "contradicted", "TOOL_FAILURE_RECORDED"
            else:
                status, reason_code = "unsupported", "TOOL_STATUS_INCONCLUSIVE"

        result: dict[str, str | int] = {
            "id": claim_id,
            "kind": kind,
            "status": status,
            "reason_code": reason_code,
            "run_id": run_id,
            "event_sequence": sequence,
            "statement_hash": hashlib.sha256(statement.encode("utf-8")).hexdigest(),
        }
        if status == "grounded":
            result["verified_text"] = verified_text(
                kind, tool_name, run_id, sequence, file_path=target_path, command=claimed_command
            )
        results.append(result)

    summary = {
        status: sum(item["status"] == status for item in results)
        for status in ("grounded", "unsupported", "contradicted")
    }
    return {"claims": results, "summary": summary}


def check_claims_file(
    path: str | Path,
    events: Sequence[NormalizedEvent],
    *,
    allowed_roots: Sequence[str | Path] | None = None,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
    test_runners: frozenset[str] = DEFAULT_TEST_RUNNERS,
    file_tools: frozenset[str] = DEFAULT_FILE_TOOLS,
    command_tools: frozenset[str] = DEFAULT_COMMAND_TOOLS,
) -> dict[str, object]:
    """Load a claim manifest from disk and verify it against normalized trace events."""
    content = safe_read_text(path, allowed_roots=allowed_roots, max_bytes=max_bytes)
    try:
        raw = loads_strict_json(content)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ClaimValidationError("claims manifest contains invalid JSON") from exc
    return verify_claims(
        raw,
        events,
        test_runners=test_runners,
        file_tools=file_tools,
        command_tools=command_tools,
    )
