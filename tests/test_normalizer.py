import pytest

from agent_evidence.normalizer import TraceValidationError, group_runs, load_jsonl


def test_load_jsonl_redacts_secrets_and_orders_events(tmp_path):
    path = tmp_path / "trace.jsonl"
    path.write_text(
        '{"run_id":"r1","sequence":2,"event_type":"tool_result","tool_name":"search","status":"ok","output":"sk-secret"}\n'
        '{"run_id":"r1","sequence":1,"event_type":"tool_call","tool_name":"search","status":"ok","input":"api_key=abc"}\n',
        encoding="utf-8",
    )

    events = load_jsonl(path)

    assert [event.sequence for event in events] == [1, 2]
    assert events[0].input == "[REDACTED]"
    assert events[1].output == "[REDACTED]"
    assert list(group_runs(events)) == ["r1"]


def test_load_jsonl_rejects_missing_run_id(tmp_path):
    path = tmp_path / "trace.jsonl"
    path.write_text('{"sequence":1,"event_type":"tool_call"}\n', encoding="utf-8")

    with pytest.raises(TraceValidationError, match="run_id"):
        load_jsonl(path)


def test_load_jsonl_rejects_duplicate_sequence_in_run(tmp_path):
    path = tmp_path / "trace.jsonl"
    path.write_text(
        '{"run_id":"r1","sequence":1,"event_type":"tool_call"}\n'
        '{"run_id":"r1","sequence":1,"event_type":"tool_result"}\n',
        encoding="utf-8",
    )

    with pytest.raises(TraceValidationError, match="duplicate sequence"):
        load_jsonl(path)

