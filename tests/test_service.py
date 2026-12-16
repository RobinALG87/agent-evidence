from agent_evidence.evidence import verify_manifest
from agent_evidence.service import audit_trace


def test_audit_trace_returns_verified_bundle(tmp_path):
    trace = tmp_path / "trace.jsonl"
    baseline = tmp_path / "baseline.jsonl"
    policy = tmp_path / "policy.json"
    trace.write_text(
        '{"run_id":"candidate","sequence":1,"event_type":"tool_call","tool_name":"search","status":"ok"}\n',
        encoding="utf-8",
    )
    baseline.write_text(
        "".join(
            f'{{"run_id":"h{i}","sequence":1,"event_type":"tool_call","tool_name":"search","status":"ok"}}\n'
            for i in range(1, 4)
        ),
        encoding="utf-8",
    )
    policy.write_text(
        '{"allowed_tools":["search"],"approval_required":[],"max_events":10}',
        encoding="utf-8",
    )

    bundle = audit_trace(trace, baseline, policy)

    assert verify_manifest(bundle)
    assert bundle["event_count"] == 1
