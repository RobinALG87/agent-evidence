"""Zero-dependency real-world trace adapters (Claude Code, JUnit XML, OpenTelemetry GenAI)."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from ..errors import TraceValidationError
from ..validation import DEFAULT_MAX_FILE_BYTES
from ._types import ImportResult
from .claude_code import load_claude_code_jsonl, parse_claude_code_jsonl
from .junit import load_junit_xml, parse_junit_xml
from .otel import load_otel_json, parse_otel_json

SUPPORTED_ADAPTER_FORMATS: frozenset[str] = frozenset({"claude-code", "junit", "otel"})

_FORMAT_ALIASES: dict[str, str] = {
    "claude-code": "claude-code",
    "claude_code": "claude-code",
    "claude": "claude-code",
    "junit": "junit",
    "junit-xml": "junit",
    "junit_xml": "junit",
    "otel": "otel",
    "opentelemetry": "otel",
    "otlp": "otel",
}


def import_trace(
    path: str | Path,
    fmt: str,
    *,
    run_id: str | None = None,
    tool_name: str = "pytest",
    suggest_claims: bool = True,
    allowed_roots: Sequence[str | Path] | None = None,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> ImportResult:
    """Import a real-world trace file into canonical NormalizedEvents and optional claims."""
    canonical = _FORMAT_ALIASES.get(fmt.strip().lower())
    if canonical == "claude-code":
        return load_claude_code_jsonl(
            path,
            run_id=run_id,
            suggest_claims=suggest_claims,
            allowed_roots=allowed_roots,
            max_bytes=max_bytes,
        )
    if canonical == "junit":
        return load_junit_xml(
            path,
            run_id=run_id,
            tool_name=tool_name,
            suggest_claims=suggest_claims,
            allowed_roots=allowed_roots,
            max_bytes=max_bytes,
        )
    if canonical == "otel":
        return load_otel_json(
            path,
            run_id=run_id,
            suggest_claims=suggest_claims,
            allowed_roots=allowed_roots,
            max_bytes=max_bytes,
        )
    supported = ", ".join(sorted(SUPPORTED_ADAPTER_FORMATS))
    raise TraceValidationError(f"unsupported adapter format '{fmt}'; expected one of: {supported}")


__all__ = [
    "SUPPORTED_ADAPTER_FORMATS",
    "ImportResult",
    "import_trace",
    "load_claude_code_jsonl",
    "load_junit_xml",
    "load_otel_json",
    "parse_claude_code_jsonl",
    "parse_junit_xml",
    "parse_otel_json",
]
