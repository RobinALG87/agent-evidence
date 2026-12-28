"""Adapter for Claude Code JSONL session transcripts."""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from ..claims import DEFAULT_COMMAND_TOOLS, DEFAULT_FILE_TOOLS, DEFAULT_TEST_RUNNERS
from ..errors import TraceValidationError
from ..normalizer import normalize_events
from ..validation import DEFAULT_MAX_FILE_BYTES, loads_strict_json, safe_read_text
from ._types import ImportResult, suggest_claim_for_event

_CLAUDE_TOOL_ALIASES: dict[str, str] = {
    "bash": "bash",
    "edit": "edit_file",
    "multiedit": "edit_file",
    "notebookedit": "edit_file",
    "write": "write_file",
    "str_replace_editor": "edit_file",
    "str_replace_based_edit_tool": "edit_file",
}

_PERMISSION_TO_APPROVAL: dict[str, str] = {
    "allow": "approved",
    "allowed": "approved",
    "approved": "approved",
    "granted": "approved",
    "deny": "denied",
    "denied": "denied",
    "rejected": "denied",
    "missing": "missing",
}


def _canonical_tool_name(raw_name: Any) -> str | None:
    if not isinstance(raw_name, str):
        return None
    stripped = raw_name.strip()
    if not stripped:
        return None
    return _CLAUDE_TOOL_ALIASES.get(stripped.lower(), stripped)


def _event_type_for_tool(tool_name: str | None, *, has_result: bool) -> str:
    if not has_result:
        return "tool_call"
    if tool_name in DEFAULT_FILE_TOOLS:
        return "file_edit"
    if tool_name in DEFAULT_TEST_RUNNERS:
        return "test_result"
    if tool_name in DEFAULT_COMMAND_TOOLS:
        return "command_result"
    return "tool_result"


def _extract_result_content(content: Any) -> Any:
    if content is None:
        return None
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, Mapping):
                text = item.get("text")
                if isinstance(text, str):
                    parts.append(text)
                else:
                    parts.append(json.dumps(item, sort_keys=True, ensure_ascii=False))
            else:
                parts.append(str(item))
        return "\n".join(parts)
    return content


def _extract_approval_state(record: Mapping[str, Any], block: Mapping[str, Any]) -> str:
    for container in (block, record):
        for key in ("approval_state", "permissionDecision", "permission_decision"):
            value = container.get(key)
            if isinstance(value, str) and value.strip():
                mapped = _PERMISSION_TO_APPROVAL.get(value.strip().lower())
                if mapped is not None:
                    return mapped
                return value.strip()
    return "unknown"


def _extract_blocks(record: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    block_type = record.get("type")
    if block_type in {"tool_use", "tool_result"}:
        return [record]

    message = record.get("message")
    content: Any = None
    if isinstance(message, Mapping):
        content = message.get("content")
    if content is None:
        content = record.get("content")

    if isinstance(content, list):
        return [item for item in content if isinstance(item, Mapping)]
    if isinstance(content, Mapping) and content.get("type") in {"tool_use", "tool_result"}:
        return [content]
    return []


def _extract_run_id(record: Mapping[str, Any], default_run_id: str) -> str:
    for key in ("sessionId", "session_id", "run_id"):
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return default_run_id


def parse_claude_code_jsonl(
    content: str,
    *,
    run_id: str | None = None,
    suggest_claims: bool = True,
) -> ImportResult:
    """Parse Claude Code JSONL session transcript text into normalized events and optional claims.

    Compacted and resumed sessions write earlier records again. A repeated ``tool_use`` or
    ``tool_result`` id is the same call, so it yields one event, not a second or an unnamed one.
    """
    default_run_id = run_id.strip() if isinstance(run_id, str) and run_id.strip() else "claude-code-session"
    override_run_id = run_id.strip() if isinstance(run_id, str) and run_id.strip() else None

    entries: list[dict[str, Any]] = []
    entry_by_id: dict[str, dict[str, Any]] = {}

    for line_number, line in enumerate(content.splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = loads_strict_json(line, replace_surrogates=True)
        except (json.JSONDecodeError, ValueError) as exc:
            raise TraceValidationError(f"line {line_number}: invalid JSON") from exc
        if not isinstance(record, Mapping):
            raise TraceValidationError(f"line {line_number}: record must be a JSON object")

        record_run_id = override_run_id or _extract_run_id(record, default_run_id)
        for block in _extract_blocks(record):
            block_type = block.get("type")
            if block_type == "tool_use":
                tool_name = _canonical_tool_name(block.get("name"))
                tool_use_id = block.get("id")
                call_id = tool_use_id.strip() if isinstance(tool_use_id, str) else ""
                if call_id and call_id in entry_by_id:
                    continue
                entry: dict[str, Any] = {
                    "run_id": record_run_id,
                    "tool_name": tool_name,
                    "input": block.get("input"),
                    "output": None,
                    "status": "unknown",
                    "has_result": False,
                    "approval_state": _extract_approval_state(record, block),
                }
                entries.append(entry)
                if call_id:
                    entry_by_id[call_id] = entry
            elif block_type == "tool_result":
                tool_use_id = block.get("tool_use_id")
                is_error = bool(block.get("is_error", False))
                result_output = _extract_result_content(block.get("content"))
                status = "error" if is_error else "ok"
                approval = _extract_approval_state(record, block)

                matched: dict[str, Any] | None = None
                if isinstance(tool_use_id, str) and tool_use_id.strip():
                    matched = entry_by_id.get(tool_use_id.strip())

                if matched is not None and matched["has_result"]:
                    # Repeated result: keep the first, but never let a copy hide an error.
                    if is_error and matched["status"] != "error":
                        matched["output"] = result_output
                        matched["status"] = status
                elif matched is not None:
                    matched["output"] = result_output
                    matched["status"] = status
                    matched["has_result"] = True
                    if matched["approval_state"] == "unknown" and approval != "unknown":
                        matched["approval_state"] = approval
                else:
                    entries.append(
                        {
                            "run_id": record_run_id,
                            "tool_name": _canonical_tool_name(block.get("name")),
                            "input": None,
                            "output": result_output,
                            "status": status,
                            "has_result": True,
                            "approval_state": approval,
                        }
                    )

    sequences: defaultdict[str, int] = defaultdict(int)
    raw_events: list[dict[str, Any]] = []
    for entry in entries:
        entry_run_id = str(entry["run_id"])
        sequences[entry_run_id] += 1
        raw_events.append(
            {
                "run_id": entry_run_id,
                "sequence": sequences[entry_run_id],
                "event_type": _event_type_for_tool(entry["tool_name"], has_result=bool(entry["has_result"])),
                "tool_name": entry["tool_name"],
                "status": entry["status"],
                "approval_state": entry["approval_state"],
                "input": entry["input"],
                "output": entry["output"],
            }
        )

    events = normalize_events(raw_events)
    claims: list[dict[str, Any]] = []
    if suggest_claims:
        for index, event in enumerate(events, 1):
            claim = suggest_claim_for_event(event, claim_id=f"claude-{index}")
            if claim is not None:
                claims.append(claim)

    return ImportResult(events=events, claims=claims)


def load_claude_code_jsonl(
    path: str | Path,
    *,
    run_id: str | None = None,
    suggest_claims: bool = True,
    allowed_roots: Sequence[str | Path] | None = None,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> ImportResult:
    """Load and parse a Claude Code JSONL transcript file safely."""
    content = safe_read_text(path, allowed_roots=allowed_roots, max_bytes=max_bytes)
    return parse_claude_code_jsonl(content, run_id=run_id, suggest_claims=suggest_claims)
