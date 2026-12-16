import pytest

from agent_evidence.anomaly import InsufficientBaselineError, fit_profile, score_run, score_runs
from agent_evidence.schema import NormalizedEvent


def _event(run_id: str, seq: int, tool: str, status: str = "ok", approval: str = "not_required") -> NormalizedEvent:
    return NormalizedEvent(run_id, seq, "tool_call", tool, status, approval, None, None)


def test_fit_profile_requires_at_least_three_baseline_runs():
    with pytest.raises(InsufficientBaselineError):
        fit_profile({"h1": [_event("h1", 1, "search")], "h2": [_event("h2", 1, "search")]})


def test_score_run_separates_risky_failure_loop_from_healthy_run():
    baseline = {
        f"h{i}": [_event(f"h{i}", 1, "read"), _event(f"h{i}", 2, "search")]
        for i in range(1, 4)
    }
    profile = fit_profile(baseline)
    healthy = score_run([_event("cand-ok", 1, "read"), _event("cand-ok", 2, "search")], profile)
    risky = score_run(
        [
            _event("cand-bad", 1, "shell", "failed", "missing"),
            _event("cand-bad", 2, "shell", "failed", "missing"),
            _event("cand-bad", 3, "shell", "failed", "missing"),
        ],
        profile,
    )

    assert risky.score > healthy.score
    assert risky.features["failure_rate"] == 1.0


def test_score_runs_isolates_multiple_runs_independently():
    baseline = {
        f"h{i}": [_event(f"h{i}", 1, "read"), _event(f"h{i}", 2, "search")]
        for i in range(1, 4)
    }
    profile = fit_profile(baseline)
    mixed = [
        _event("r1", 1, "read"),
        _event("r1", 2, "search"),
        _event("r2", 1, "shell", "failed", "missing"),
        _event("r2", 2, "shell", "failed", "missing"),
    ]
    worst, per_run = score_runs(mixed, profile)

    assert set(per_run.keys()) == {"r1", "r2"}
    assert worst == per_run["r2"]
    assert per_run["r2"].score > per_run["r1"].score
