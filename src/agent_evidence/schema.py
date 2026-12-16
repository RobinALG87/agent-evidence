"""Canonical normalized trace event schema."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class NormalizedEvent:
    run_id: str
    sequence: int
    event_type: str
    tool_name: str | None
    status: str
    approval_state: str
    input: str | None = None
    output: str | None = None
