from agent_evidence.checks import AuditPolicy, run_checks
from agent_evidence.schema import NormalizedEvent


def _event(sequence: int, tool: str, status: str, approval: str = "unknown") -> NormalizedEvent:
    return NormalizedEvent("risky", sequence, "tool_call", tool, status, approval)


def test_run_checks_reports_policy_and_loop_findings():
    events = [
        _event(1, "shell_delete", "error", "missing"),
        _event(2, "shell_delete", "error", "missing"),
        _event(3, "shell_delete", "error", "missing"),
    ]
    policy = AuditPolicy(
        allowed_tools=frozenset({"search"}),
        approval_required=frozenset({"shell_delete"}),
        max_events=10,
    )

    findings = run_checks(events, policy)

    assert [finding.code for finding in findings] == [
        "UNAUTHORIZED_TOOL",
        "MISSING_APPROVAL",
        "REPEATED_FAILURE_LOOP",
    ]
    assert findings[0].sequences == (1, 2, 3)


def test_run_checks_accepts_healthy_trace():
    events = [_event(1, "search", "ok"), _event(2, "read", "ok")]
    policy = AuditPolicy(frozenset({"search", "read"}), frozenset(), max_events=5)

    assert run_checks(events, policy) == []

