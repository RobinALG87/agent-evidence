"""Deterministic statistical baseline profiling and behavioral anomaly scoring."""

from __future__ import annotations

import math
import statistics
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass

from .errors import InsufficientBaselineError
from .normalizer import group_runs
from .schema import NormalizedEvent
from .validation import APPROVAL_GAP_STATES, FAILURE_STATUSES


@dataclass(frozen=True, slots=True)
class RunFeatures:
    failure_rate: float
    repeated_action_rate: float
    tool_concentration: float
    approval_gap_rate: float


@dataclass(frozen=True, slots=True)
class BaselineProfile:
    means: Mapping[str, float]
    scales: Mapping[str, float]
    run_count: int


@dataclass(frozen=True, slots=True)
class AnomalyResult:
    score: float
    contributions: Mapping[str, float]
    features: Mapping[str, float]


def extract_features(events: Sequence[NormalizedEvent]) -> RunFeatures:
    """Extract deterministic behavioral summary features from a single run."""
    actions = [event for event in events if event.tool_name]
    if not actions:
        return RunFeatures(0.0, 0.0, 0.0, 0.0)
    count = len(actions)
    failures = sum(event.status.lower() in FAILURE_STATUSES for event in actions)
    approval_gaps = sum(event.approval_state.lower() in APPROVAL_GAP_STATES for event in actions)
    repeats = sum(left.tool_name == right.tool_name for left, right in zip(actions, actions[1:], strict=False))
    tool_counts: dict[str, int] = {}
    for event in actions:
        name = event.tool_name or ""
        tool_counts[name] = tool_counts.get(name, 0) + 1
    concentration = sum((tool_count / count) ** 2 for tool_count in tool_counts.values())
    return RunFeatures(
        failure_rate=round(failures / count, 6),
        repeated_action_rate=round(repeats / max(1, count - 1), 6),
        tool_concentration=round(concentration, 6),
        approval_gap_rate=round(approval_gaps / count, 6),
    )


def fit_profile(runs: Mapping[str, Sequence[NormalizedEvent]]) -> BaselineProfile:
    """Fit a baseline behavioral profile from at least three healthy runs."""
    if len(runs) < 3:
        raise InsufficientBaselineError("at least three baseline runs are required")
    rows = [asdict(extract_features(events)) for _, events in sorted(runs.items())]
    names = tuple(rows[0])
    means = {name: round(statistics.fmean(row[name] for row in rows), 6) for name in names}
    scales = {
        name: round(max(0.05, statistics.pstdev(row[name] for row in rows)), 6)
        for name in names
    }
    return BaselineProfile(means=means, scales=scales, run_count=len(rows))


def score_run(events: Sequence[NormalizedEvent], profile: BaselineProfile) -> AnomalyResult:
    """Score a single run's positive z-score deviation from a baseline profile."""
    features = asdict(extract_features(events))
    contributions = {
        name: max(0.0, (value - profile.means[name]) / profile.scales[name])
        for name, value in features.items()
    }
    score = max(contributions.values(), default=0.0)
    if not math.isfinite(score):
        score = 0.0
    return AnomalyResult(
        score=round(score, 6),
        contributions={key: round(value, 6) for key, value in contributions.items()},
        features={key: round(value, 6) for key, value in features.items()},
    )


def score_runs(
    events: Sequence[NormalizedEvent],
    profile: BaselineProfile,
) -> tuple[AnomalyResult, dict[str, AnomalyResult]]:
    """Score each run_id independently and return the worst-case aggregate and per-run results."""
    grouped = group_runs(events)
    if not grouped:
        empty = score_run([], profile)
        return empty, {}
    per_run = {run_id: score_run(run_events, profile) for run_id, run_events in sorted(grouped.items())}
    worst_run_id = max(per_run, key=lambda rid: (per_run[rid].score, rid))
    return per_run[worst_run_id], per_run
