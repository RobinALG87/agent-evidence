from agent_evidence.checks import AuditPolicy
from agent_evidence.evidence import SCHEMA_VERSION, compile_evidence, verify_manifest
from agent_evidence.schema import NormalizedEvent


def _run(run_id: str, status: str = "ok") -> list[NormalizedEvent]:
    return [
        NormalizedEvent(run_id, 1, "tool_call", "search", status, "not_required", None, None),
        NormalizedEvent(run_id, 2, "tool_result", "search", status, "not_required", None, None),
    ]


def test_compile_evidence_is_reproducible_and_verifiable():
    events = _run("candidate")
    baseline = {f"h{i}": _run(f"h{i}") for i in range(1, 4)}
    policy = AuditPolicy(frozenset({"search"}), frozenset(), max_events=10)

    first = compile_evidence(events, policy, baseline)
    second = compile_evidence(events, policy, baseline)

    assert first == second
    assert first["schema_version"] == SCHEMA_VERSION
    assert "policy_hash" in first
    assert "baseline_hash" in first
    assert verify_manifest(first) is True


def test_compile_evidence_disables_anomaly_with_small_baseline():
    events = _run("candidate")
    policy = AuditPolicy(frozenset({"search"}), frozenset(), max_events=10)

    result = compile_evidence(events, policy, {"h1": _run("h1")})

    assert result["anomaly"]["enabled"] is False
    assert result["coverage"]["anomaly"] == "insufficient_baseline"
