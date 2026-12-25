"""Deterministic JSONL trace normalization and secret redaction."""

from __future__ import annotations

import json
import re
import unicodedata
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .errors import TraceValidationError
from .schema import NormalizedEvent
from .validation import DEFAULT_MAX_FILE_BYTES, loads_strict_json, required_text, safe_read_text

# Every quantifier below is bounded or anchored on a literal so matching stays linear in the
# input size; traces can be up to DEFAULT_MAX_FILE_BYTES and are attacker-influenced.
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    # HTTP bearer tokens
    re.compile(r"\bbearer\s+[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE),
    # URL credentials: scheme://user:pass@host (scheme and userinfo lengths bounded)
    re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,31}://[^/\s:@]{1,256}:[^/\s:@]{1,256}@"),
    # Common provider key prefixes (OpenAI/Anthropic, GitHub, GitLab, Stripe, npm, Hugging Face)
    re.compile(r"\b(?:sk-[A-Za-z0-9_-]{6,}|gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,})"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{10,}"),
    re.compile(r"\bnpm_[A-Za-z0-9]{30,}"),
    re.compile(r"\bhf_[A-Za-z0-9]{30,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{8,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bxai-[A-Za-z0-9_-]{8,}\b"),
    # JWT tokens (header.payload.signature)
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    # PEM private keys
    re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----"),
)

# key = value / "key": "value" / key: value, including JSON-escaped quotes (\"key\": \"value\").
# The key is anchored with a lookbehind so a long run of key characters is scanned only once.
_KEY_VALUE_PATTERN = re.compile(
    r"""(?<![A-Za-z0-9_.-])([A-Za-z_][A-Za-z0-9_.-]{0,63})\\?["']?[ \t]{0,8}[=:][ \t]{0,8}\\?["']?([^\s"'\\,}\]]{1,})"""
)
_SENSITIVE_KEY = re.compile(
    r"api[_.-]?key|passw(?:or)?d|pwd|secret|token|credential|private[_.-]?key|access[_.-]?key|authorization|auth[_.-]?key|session[_.-]?id|cookie"
)
# Key names that contain a sensitive word but describe counts or metadata, not credentials.
_NON_SECRET_KEY = re.compile(
    r"tokens$|token[_.-]?(?:count|usage|limit|length|type|budget|estimate)s?$|(?:^|[_.-])(?:num|max|min|total)[_.-]?tokens?$"
)
_AUTH_SCHEME_VALUES = frozenset({"basic", "bearer", "digest", "negotiate", "token"})


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    return _SENSITIVE_KEY.search(lowered) is not None and _NON_SECRET_KEY.search(lowered) is None


def contains_secret(text: str) -> bool:
    """Return True if text matches any known secret/credential pattern.

    Detection runs on the NFKC-normalized text so full-width and compatibility characters
    (e.g. ``ｐａｓｓｗｏｒｄ=``) cannot be used to dodge the ASCII patterns.
    """
    normalized = unicodedata.normalize("NFKC", text)
    if any(pattern.search(normalized) is not None for pattern in _SECRET_PATTERNS):
        return True
    for match in _KEY_VALUE_PATTERN.finditer(normalized):
        if _is_sensitive_key(match.group(1)):
            value = match.group(2)
            # "Authorization: Basic <b64>" — the scheme word alone is not the secret, but the
            # header is still sensitive; anything else non-empty is treated as a credential.
            if value.lower() not in _AUTH_SCHEME_VALUES or match.group(1).lower() == "authorization":
                return True
    return False


def redact_value(value: Any) -> str | None:
    """Serialize and redact sensitive payloads deterministically."""
    if value is None:
        return None
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, ensure_ascii=False)
    return "[REDACTED]" if contains_secret(text) else text


def _redact_label(value: str) -> str:
    return "[REDACTED]" if contains_secret(value) else value


def _optional_label(raw: Mapping[str, Any], key: str, default: str) -> str:
    value = raw.get(key)
    if value is None:
        return default
    text = str(value).strip()
    if not text:
        return default
    return _redact_label(text)


def _normalize(raw: Any, line_number: int) -> NormalizedEvent:
    if not isinstance(raw, Mapping):
        raise TraceValidationError(f"line {line_number}: event must be a JSON object")
    run_id = _redact_label(required_text(raw, "run_id", f"line {line_number}", TraceValidationError))
    event_type = _redact_label(required_text(raw, "event_type", f"line {line_number}", TraceValidationError))
    sequence = raw.get("sequence")
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
        raise TraceValidationError(f"line {line_number}: sequence must be a positive integer")
    tool_name = raw.get("tool_name")
    if tool_name is not None:
        if not isinstance(tool_name, str):
            raise TraceValidationError(f"line {line_number}: tool_name must be a string")
        stripped = tool_name.strip()
        tool_name = _redact_label(stripped) if stripped else None

    return NormalizedEvent(
        run_id=run_id,
        sequence=sequence,
        event_type=event_type,
        tool_name=tool_name,
        status=_optional_label(raw, "status", "unknown"),
        approval_state=_optional_label(raw, "approval_state", "unknown"),
        input=redact_value(raw.get("input")),
        output=redact_value(raw.get("output")),
    )


def normalize_events(raw_events: Iterable[Any]) -> list[NormalizedEvent]:
    """Normalize an in-memory iterable of raw event dicts deterministically."""
    events: list[NormalizedEvent] = []
    seen: set[tuple[str, int]] = set()
    for index, raw in enumerate(raw_events, 1):
        event = _normalize(raw, index)
        identity = (event.run_id, event.sequence)
        if identity in seen:
            raise TraceValidationError(
                f"line {index}: duplicate sequence {event.sequence} in run {event.run_id}"
            )
        seen.add(identity)
        events.append(event)
    return sorted(events, key=lambda item: (item.run_id, item.sequence))


def load_jsonl(
    path: str | Path,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> list[NormalizedEvent]:
    """Load, validate, redact, and deterministically sort a JSONL trace file."""
    return parse_jsonl(safe_read_text(path, allowed_roots=allowed_roots, max_bytes=max_bytes))


def parse_jsonl(content: str) -> list[NormalizedEvent]:
    """Validate, redact, and deterministically sort JSONL trace text already read into memory."""
    events: list[NormalizedEvent] = []
    seen: set[tuple[str, int]] = set()
    for line_number, line in enumerate(content.splitlines(), 1):
        if not line.strip():
            continue
        try:
            raw = loads_strict_json(line)
        except (json.JSONDecodeError, ValueError) as exc:
            raise TraceValidationError(f"line {line_number}: invalid JSON") from exc
        event = _normalize(raw, line_number)
        identity = (event.run_id, event.sequence)
        if identity in seen:
            raise TraceValidationError(
                f"line {line_number}: duplicate sequence {event.sequence} in run {event.run_id}"
            )
        seen.add(identity)
        events.append(event)
    return sorted(events, key=lambda item: (item.run_id, item.sequence))


def group_runs(events: Iterable[NormalizedEvent]) -> dict[str, list[NormalizedEvent]]:
    """Group normalized events by run_id in deterministic sequence order."""
    grouped: defaultdict[str, list[NormalizedEvent]] = defaultdict(list)
    for event in sorted(events, key=lambda item: (item.run_id, item.sequence)):
        grouped[event.run_id].append(event)
    return dict(grouped)
