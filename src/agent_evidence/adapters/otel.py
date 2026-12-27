"""Adapter for OpenTelemetry GenAI JSON span exports."""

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


def _unwrap_otlp_value(raw: Any) -> Any:
    if not isinstance(raw, Mapping):
        return raw
    if "stringValue" in raw:
        return raw["stringValue"]
    if "boolValue" in raw:
        return bool(raw["boolValue"])
    if "intValue" in raw:
        try:
            return int(raw["intValue"])
        except (TypeError, ValueError):
            return raw["intValue"]
    if "doubleValue" in raw:
        try:
            return float(raw["doubleValue"])
        except (TypeError, ValueError):
            return raw["doubleValue"]
    if "arrayValue" in raw and isinstance(raw["arrayValue"], Mapping):
        values = raw["arrayValue"].get("values")
        if isinstance(values, list):
            return [_unwrap_otlp_value(item) for item in values]
    if "kvlistValue" in raw and isinstance(raw["kvlistValue"], Mapping):
        values = raw["kvlistValue"].get("values")
        if isinstance(values, list):
            return _parse_attributes(values)
    return dict(raw)


def _parse_attributes(raw_attrs: Any) -> dict[str, Any]:
    if raw_attrs is None:
        return {}
    if isinstance(raw_attrs, Mapping):
        return {str(key): value for key, value in raw_attrs.items()}
    if isinstance(raw_attrs, list):
        parsed: dict[str, Any] = {}
        for item in raw_attrs:
            if not isinstance(item, Mapping):
                continue
            key = item.get("key")
            if isinstance(key, str) and key.strip():
                parsed[key.strip()] = _unwrap_otlp_value(item.get("value"))
        return parsed
    raise TraceValidationError("OTel span attributes must be an object or OTLP attribute list")


def _extract_spans(payload: Any) -> list[Mapping[str, Any]]:
    if isinstance(payload, list):
        spans: list[Mapping[str, Any]] = []
        for index, item in enumerate(payload, 1):
            if not isinstance(item, Mapping):
                raise TraceValidationError(f"span {index}: must be a JSON object")
            spans.append(item)
        return spans

    if not isinstance(payload, Mapping):
        raise TraceValidationError("OTel JSON must be an object or a list of span objects")

    if "resourceSpans" in payload:
        resource_spans = payload["resourceSpans"]
        if not isinstance(resource_spans, list):
            raise TraceValidationError("OTLP resourceSpans must be a list")
        collected: list[Mapping[str, Any]] = []
        for rs in resource_spans:
            if not isinstance(rs, Mapping):
                raise TraceValidationError("OTLP resourceSpans entry must be an object")
            scope_spans = rs.get("scopeSpans") or rs.get("instrumentationLibrarySpans") or []
            if not isinstance(scope_spans, list):
                raise TraceValidationError("OTLP scopeSpans must be a list")
            for ss in scope_spans:
                if not isinstance(ss, Mapping):
                    raise TraceValidationError("OTLP scopeSpans entry must be an object")
                span_list = ss.get("spans") or []
                if not isinstance(span_list, list):
                    raise TraceValidationError("OTLP spans must be a list")
                for span in span_list:
                    if not isinstance(span, Mapping):
                        raise TraceValidationError("OTLP span must be an object")
                    collected.append(span)
        return collected

    if "spans" in payload:
        span_list = payload["spans"]
        if not isinstance(span_list, list):
            raise TraceValidationError("OTel 'spans' field must be a list")
        return _extract_spans(span_list)

    # Single span object
    return [payload]


def _extract_trace_id(span: Mapping[str, Any], attrs: Mapping[str, Any], default_run_id: str) -> str:
    for key in ("trace_id", "traceId"):
        value = span.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    context = span.get("context")
    if isinstance(context, Mapping):
        for key in ("trace_id", "traceId"):
            value = context.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    conv_id = attrs.get("gen_ai.conversation.id")
    if isinstance(conv_id, str) and conv_id.strip():
        return conv_id.strip()
    return default_run_id


def _extract_status(span: Mapping[str, Any], attrs: Mapping[str, Any]) -> tuple[str, str | None]:
    raw_status = span.get("status")
    message: str | None = None
    code: Any = None

    if isinstance(raw_status, Mapping):
        code = raw_status.get("code")
        if code is None:
            code = raw_status.get("status_code")
        raw_msg = raw_status.get("message") or raw_status.get("description")
        if isinstance(raw_msg, str) and raw_msg.strip():
            message = raw_msg.strip()
    elif isinstance(raw_status, (str, int)):
        code = raw_status

    if isinstance(code, int) and not isinstance(code, bool):
        if code == 1:
            return "ok", message
        if code == 2:
            return "error", message
    elif isinstance(code, str):
        normalized = code.strip().upper()
        if normalized in {"OK", "STATUS_CODE_OK", "SUCCESS", "PASSED"}:
            return "ok", message
        if normalized in {"ERROR", "STATUS_CODE_ERROR", "FAILED", "FAILURE"}:
            return "error", message

    if attrs.get("error.type"):
        return "error", message or str(attrs["error.type"])
    return "unknown", message


def _extract_tool_name(span: Mapping[str, Any], attrs: Mapping[str, Any]) -> str | None:
    for key in ("gen_ai.tool.name", "tool.name"):
        value = attrs.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    if attrs.get("gen_ai.operation.name") == "execute_tool":
        name = span.get("name")
        if isinstance(name, str) and name.strip():
            return name.strip()
    return None


def _event_type_for_span(tool_name: str | None, attrs: Mapping[str, Any]) -> str:
    if tool_name is not None:
        if tool_name in DEFAULT_FILE_TOOLS:
            return "file_edit"
        if tool_name in DEFAULT_TEST_RUNNERS:
            return "test_result"
        if tool_name in DEFAULT_COMMAND_TOOLS:
            return "command_result"
        return "tool_result"
    op_name = attrs.get("gen_ai.operation.name")
    if isinstance(op_name, str) and op_name.strip():
        return op_name.strip()
    return "span"


# Official GenAI semconv keys first, then common exporter variants.
_INPUT_KEYS: tuple[str, ...] = ("gen_ai.tool.call.arguments", "gen_ai.input.messages", "gen_ai.tool.input", "tool.input")
_OUTPUT_KEYS: tuple[str, ...] = ("gen_ai.tool.call.result", "gen_ai.output.messages", "gen_ai.tool.output", "tool.output")


def _first_present(attrs: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in attrs:
            return attrs[key]
    return None


def parse_otel_json(
    content: str,
    *,
    run_id: str | None = None,
    suggest_claims: bool = True,
) -> ImportResult:
    """Parse OpenTelemetry GenAI JSON (OTLP or flat span list/JSONL) into normalized events."""
    stripped = content.strip()
    if not stripped:
        return ImportResult(events=[], claims=[])

    payload: Any
    try:
        payload = loads_strict_json(stripped, replace_surrogates=True)
    except json.JSONDecodeError as exc:
        # Fallback: newline-delimited JSON spans
        lines = [line for line in stripped.splitlines() if line.strip()]
        if len(lines) <= 1:
            raise TraceValidationError("invalid OpenTelemetry JSON") from exc
        parsed_lines: list[Any] = []
        for line_number, line in enumerate(lines, 1):
            try:
                parsed_lines.append(loads_strict_json(line, replace_surrogates=True))
            except (json.JSONDecodeError, ValueError) as line_exc:
                raise TraceValidationError(
                    f"line {line_number}: invalid OpenTelemetry JSON"
                ) from line_exc
        payload = parsed_lines
    except ValueError as exc:
        raise TraceValidationError(f"invalid OpenTelemetry JSON: {exc}") from exc

    spans = _extract_spans(payload)
    default_run_id = run_id.strip() if isinstance(run_id, str) and run_id.strip() else "otel-trace"
    override_run_id = run_id.strip() if isinstance(run_id, str) and run_id.strip() else None

    sequences: defaultdict[str, int] = defaultdict(int)
    raw_events: list[dict[str, Any]] = []

    for span in spans:
        attrs = _parse_attributes(span.get("attributes"))
        span_run_id = override_run_id or _extract_trace_id(span, attrs, default_run_id)
        sequences[span_run_id] += 1

        tool_name = _extract_tool_name(span, attrs)
        status, status_message = _extract_status(span, attrs)
        event_type = _event_type_for_span(tool_name, attrs)

        approval_raw = attrs.get("agent_evidence.approval_state") or attrs.get("approval_state")
        approval_state = str(approval_raw).strip() if isinstance(approval_raw, str) and approval_raw.strip() else "unknown"

        event_input: Any = _first_present(attrs, _INPUT_KEYS)
        event_output: Any = _first_present(attrs, _OUTPUT_KEYS)
        if event_output is None and status == "error" and status_message is not None:
            event_output = status_message

        raw_events.append(
            {
                "run_id": span_run_id,
                "sequence": sequences[span_run_id],
                "event_type": event_type,
                "tool_name": tool_name,
                "status": status,
                "approval_state": approval_state,
                "input": event_input,
                "output": event_output,
            }
        )

    events = normalize_events(raw_events)
    claims: list[dict[str, Any]] = []
    if suggest_claims:
        for index, event in enumerate(events, 1):
            claim = suggest_claim_for_event(event, claim_id=f"otel-{index}")
            if claim is not None:
                claims.append(claim)

    return ImportResult(events=events, claims=claims)


def load_otel_json(
    path: str | Path,
    *,
    run_id: str | None = None,
    suggest_claims: bool = True,
    allowed_roots: Sequence[str | Path] | None = None,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> ImportResult:
    """Load and parse an OpenTelemetry GenAI JSON file safely."""
    content = safe_read_text(path, allowed_roots=allowed_roots, max_bytes=max_bytes)
    return parse_otel_json(content, run_id=run_id, suggest_claims=suggest_claims)
