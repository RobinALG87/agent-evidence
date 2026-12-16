"""Deterministic policy and behavioral integrity checks for agent traces."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .errors import PolicyValidationError
from .schema import NormalizedEvent
from .validation import APPROVED_STATES, FAILURE_STATUSES


def _validate_string_set(raw: Mapping[str, Any], key: str) -> frozenset[str]:
    value = raw.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise PolicyValidationError(f"policy.{key} must be a list of non-empty strings")
    return frozenset(item.strip() for item in value)


def _validate_anomaly_review_threshold(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PolicyValidationError("policy.anomaly_review_threshold must be a finite number > 0")
    threshold = float(value)
    if not math.isfinite(threshold) or threshold <= 0.0:
        raise PolicyValidationError("policy.anomaly_review_threshold must be a finite number > 0")
    return threshold


@dataclass(frozen=True, slots=True)
class AuditPolicy:
    allowed_tools: frozenset[str]
    approval_required: frozenset[str]
    max_events: int = 100
    failure_loop_threshold: int = 3
    anomaly_review_threshold: float | None = None

    def __post_init__(self) -> None:
        if isinstance(self.max_events, bool) or self.max_events < 1:
            raise PolicyValidationError("policy.max_events must be a positive integer")
        if isinstance(self.failure_loop_threshold, bool) or self.failure_loop_threshold < 2:
            raise PolicyValidationError("policy.failure_loop_threshold must be an integer >= 2")
        _validate_anomaly_review_threshold(self.anomaly_review_threshold)

    @classmethod
    def from_mapping(cls, raw: Any) -> AuditPolicy:
        if not isinstance(raw, Mapping):
            raise PolicyValidationError("policy manifest must be a JSON object")
        max_events = raw.get("max_events", 100)
        if not isinstance(max_events, int) or isinstance(max_events, bool) or max_events < 1:
            raise PolicyValidationError("policy.max_events must be a positive integer")
        threshold = raw.get("failure_loop_threshold", 3)
        if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold < 2:
            raise PolicyValidationError("policy.failure_loop_threshold must be an integer >= 2")
        anomaly_threshold = _validate_anomaly_review_threshold(raw.get("anomaly_review_threshold"))
        return cls(
            allowed_tools=_validate_string_set(raw, "allowed_tools"),
            approval_required=_validate_string_set(raw, "approval_required"),
            max_events=max_events,
            failure_loop_threshold=threshold,
            anomaly_review_threshold=anomaly_threshold,
        )

    def to_canonical_dict(self) -> dict[str, object]:
        result: dict[str, object] = {
            "allowed_tools": sorted(self.allowed_tools),
            "approval_required": sorted(self.approval_required),
            "max_events": self.max_events,
            "failure_loop_threshold": self.failure_loop_threshold,
        }
        if self.anomaly_review_threshold is not None:
            result["anomaly_review_threshold"] = float(self.anomaly_review_threshold)
        return result


@dataclass(frozen=True, slots=True)
class Finding:
    code: str
    severity: str
    run_id: str
    sequences: tuple[int, ...]
    detail: str


# Event types that describe a tool action. Without a tool_name such an event would skip the
# allowlist, approval and loop checks entirely, so the omission is itself a finding.
TOOL_EVENT_TYPES = frozenset({"tool_call", "tool_result", "file_edit", "test_result", "command_result"})

_ORDER = {
    "MISSING_TOOL_NAME": -1,
    "UNAUTHORIZED_TOOL": 0,
    "MISSING_APPROVAL": 1,
    "REPEATED_FAILURE_LOOP": 2,
    "EVENT_BUDGET_EXCEEDED": 3,
}


def _finding(code: str, run_id: str, events: Sequence[NormalizedEvent], detail: str) -> Finding:
    severity = "high" if code in {"MISSING_TOOL_NAME", "UNAUTHORIZED_TOOL", "MISSING_APPROVAL"} else "medium"
    return Finding(code, severity, run_id, tuple(sorted({event.sequence for event in events})), detail)


def run_checks(events: Sequence[NormalizedEvent], policy: AuditPolicy) -> list[Finding]:
    """Run deterministic policy and integrity checks over normalized trace events."""
    by_run: defaultdict[str, list[NormalizedEvent]] = defaultdict(list)
    for event in sorted(events, key=lambda item: (item.run_id, item.sequence)):
        by_run[event.run_id].append(event)

    findings: list[Finding] = []
    for run_id, run_events in sorted(by_run.items()):
        unnamed = [event for event in run_events if not event.tool_name and event.event_type in TOOL_EVENT_TYPES]
        if unnamed:
            findings.append(
                _finding("MISSING_TOOL_NAME", run_id, unnamed, "Tool event has no tool_name, so policy cannot be checked.")
            )
        unauthorized = [event for event in run_events if event.tool_name and event.tool_name not in policy.allowed_tools]
        if unauthorized:
            findings.append(
                _finding("UNAUTHORIZED_TOOL", run_id, unauthorized, "Tool call was outside the declared allowlist.")
            )

        missing_approval = [
            event
            for event in run_events
            if event.tool_name in policy.approval_required and event.approval_state.lower() not in APPROVED_STATES
        ]
        if missing_approval:
            findings.append(
                _finding("MISSING_APPROVAL", run_id, missing_approval, "Required approval was not recorded.")
            )

        failed_by_tool: defaultdict[str, list[NormalizedEvent]] = defaultdict(list)
        for event in run_events:
            if event.tool_name and event.status.lower() in FAILURE_STATUSES:
                failed_by_tool[event.tool_name].append(event)
        loop_events = [
            item
            for items in failed_by_tool.values()
            if len(items) >= policy.failure_loop_threshold
            for item in items
        ]
        if loop_events:
            counts = Counter(event.tool_name for event in loop_events)
            findings.append(
                _finding(
                    "REPEATED_FAILURE_LOOP",
                    run_id,
                    loop_events,
                    f"Repeated failures: {dict(sorted(counts.items()))}.",
                )
            )

        if len(run_events) > policy.max_events:
            findings.append(
                _finding(
                    "EVENT_BUDGET_EXCEEDED",
                    run_id,
                    run_events[policy.max_events :],
                    f"Run exceeded {policy.max_events} events.",
                )
            )

    return sorted(findings, key=lambda item: (item.run_id, _ORDER[item.code]))
