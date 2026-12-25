"""Shared types and helpers for real-world trace adapters."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import PurePosixPath
from typing import Any

from ..claims import DEFAULT_COMMAND_TOOLS, DEFAULT_FILE_TOOLS, DEFAULT_TEST_RUNNERS, recorded_commands
from ..normalizer import contains_secret
from ..schema import NormalizedEvent
from ..validation import loads_strict_json

_FILE_PATH_KEYS: tuple[str, ...] = (
    "file_path",
    "path",
    "filepath",
    "target_path",
    "target_file",
    "filename",
    "file",
)


@dataclass(frozen=True, slots=True)
class ImportResult:
    """Normalized trace events and optional auto-suggested action claims."""

    events: list[NormalizedEvent]
    claims: list[dict[str, Any]]

    def claims_manifest(self) -> dict[str, list[dict[str, Any]]]:
        """Return a claims manifest dict compatible with verify_claims()."""
        return {"claims": list(self.claims)}

    def to_event_dicts(self) -> list[dict[str, Any]]:
        """Serialize normalized events to JSON-compatible dicts."""
        return [asdict(event) for event in self.events]

    def to_jsonl(self) -> str:
        """Render normalized events as canonical JSONL."""
        if not self.events:
            return ""
        return (
            "\n".join(
                json.dumps(asdict(event), sort_keys=True, ensure_ascii=False)
                for event in self.events
            )
            + "\n"
        )


def _normalize_path(raw_path: str) -> str:
    cleaned = raw_path.replace("\\", "/").strip()
    if not cleaned:
        return ""
    return str(PurePosixPath(cleaned))


def extract_first_file_path(raw_input: str | None) -> str | None:
    """Extract a normalized file path from a JSON-encoded event input, if present."""
    if not raw_input or raw_input == "[REDACTED]":
        return None
    stripped = raw_input.strip()
    if not stripped.startswith("{"):
        return None
    try:
        parsed = loads_strict_json(stripped)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(parsed, Mapping):
        return None
    for key in _FILE_PATH_KEYS:
        value = parsed.get(key)
        if isinstance(value, str) and value.strip():
            normalized = _normalize_path(value)
            if normalized and not contains_secret(normalized):
                return normalized
    return None


def suggest_claim_for_event(event: NormalizedEvent, *, claim_id: str) -> dict[str, Any] | None:
    """Build a deterministic action claim for a succeeded tool event, if applicable."""
    if event.status.lower() not in {"ok", "success", "passed", "complete", "completed"}:
        return None
    if not event.tool_name:
        return None

    tool_name = event.tool_name
    if tool_name in DEFAULT_TEST_RUNNERS:
        return {
            "id": claim_id,
            "kind": "test_passed",
            "run_id": event.run_id,
            "tool_name": tool_name,
            "event_sequence": event.sequence,
            "statement": f"Test runner '{tool_name}' passed at sequence {event.sequence}",
        }
    if tool_name in DEFAULT_FILE_TOOLS:
        file_path = extract_first_file_path(event.input)
        if file_path:
            return {
                "id": claim_id,
                "kind": "file_changed",
                "run_id": event.run_id,
                "tool_name": tool_name,
                "event_sequence": event.sequence,
                "file_path": file_path,
                "statement": f"File '{file_path}' modified via '{tool_name}' at sequence {event.sequence}",
            }
    commands = recorded_commands(event) if tool_name in DEFAULT_COMMAND_TOOLS else set()
    if len(commands) == 1:
        # command_succeeded must name the exact command; without exactly one recorded command
        # the event can only support the weaker tool_succeeded claim below.
        command = next(iter(commands))
        if not contains_secret(command):
            return {
                "id": claim_id,
                "kind": "command_succeeded",
                "run_id": event.run_id,
                "tool_name": tool_name,
                "event_sequence": event.sequence,
                "command": command,
                "statement": f"Command via '{tool_name}' succeeded at sequence {event.sequence}",
            }
    return {
        "id": claim_id,
        "kind": "tool_succeeded",
        "run_id": event.run_id,
        "tool_name": tool_name,
        "event_sequence": event.sequence,
        "statement": f"Tool '{tool_name}' succeeded at sequence {event.sequence}",
    }
