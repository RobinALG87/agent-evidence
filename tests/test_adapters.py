"""Tests for zero-dependency real-world trace adapters (Claude Code, JUnit XML, OTel GenAI)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_evidence.adapters import (
    SUPPORTED_ADAPTER_FORMATS,
    ImportResult,
    import_trace,
    load_claude_code_jsonl,
    load_junit_xml,
    load_otel_json,
    parse_claude_code_jsonl,
    parse_junit_xml,
    parse_otel_json,
)
from agent_evidence.adapters.junit import MAX_XML_DEPTH, MAX_XML_ELEMENTS
from agent_evidence.claims import verify_claims
from agent_evidence.errors import PathSecurityError, TraceValidationError
from agent_evidence.normalizer import load_jsonl


def _jsonl(records: list[dict[str, object]]) -> str:
    return "\n".join(json.dumps(record) for record in records) + "\n"


# ---------------------------------------------------------------------------
# Claude Code JSONL adapter
# ---------------------------------------------------------------------------


class TestClaudeCodeAdapter:
    def test_happy_path_and_claim_verification(self) -> None:
        transcript = _jsonl(
            [
                {
                    "sessionId": "sess-001",
                    "type": "assistant",
                    "message": {
                        "role": "assistant",
                        "content": [
                            {"type": "text", "text": "Editing app.py and running tests."},
                            {
                                "type": "tool_use",
                                "id": "toolu_1",
                                "name": "Edit",
                                "input": {"file_path": "src/app.py", "old_string": "a", "new_string": "b"},
                            },
                            {
                                "type": "tool_use",
                                "id": "toolu_2",
                                "name": "Bash",
                                "input": {"command": "pytest -q"},
                            },
                        ],
                    },
                },
                {
                    "sessionId": "sess-001",
                    "type": "user",
                    "permissionDecision": "allow",
                    "message": {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": "toolu_1",
                                "content": "File updated successfully.",
                                "is_error": False,
                            },
                            {
                                "type": "tool_result",
                                "tool_use_id": "toolu_2",
                                "content": [{"type": "text", "text": "12 passed in 0.4s"}],
                                "is_error": False,
                            },
                        ],
                    },
                },
            ]
        )

        result = parse_claude_code_jsonl(transcript)
        assert isinstance(result, ImportResult)
        assert len(result.events) == 2

        e1, e2 = result.events
        assert e1.run_id == "sess-001"
        assert e1.sequence == 1
        assert e1.event_type == "file_edit"
        assert e1.tool_name == "edit_file"
        assert e1.status == "ok"
        assert e1.approval_state == "approved"

        assert e2.run_id == "sess-001"
        assert e2.sequence == 2
        assert e2.event_type == "command_result"
        assert e2.tool_name == "bash"
        assert e2.status == "ok"
        assert e2.output == "12 passed in 0.4s"

        # Auto-suggested claims should all verify as grounded
        assert len(result.claims) == 2
        assert result.claims[0]["kind"] == "file_changed"
        assert result.claims[0]["file_path"] == "src/app.py"
        assert result.claims[1]["kind"] == "command_succeeded"

        verified = verify_claims(result.claims_manifest(), result.events)
        assert verified["summary"] == {"grounded": 2, "unsupported": 0, "contradicted": 0}

    def test_failure_path_and_unmatched_tool_use(self) -> None:
        transcript = _jsonl(
            [
                {
                    "sessionId": "sess-fail",
                    "type": "assistant",
                    "message": {
                        "role": "assistant",
                        "content": [
                            {"type": "tool_use", "id": "t1", "name": "Bash", "input": {"command": "false"}},
                            {"type": "tool_use", "id": "t2", "name": "Read", "input": {"file_path": "a.py"}},
                        ],
                    },
                },
                {
                    "sessionId": "sess-fail",
                    "type": "user",
                    "message": {
                        "role": "user",
                        "content": [
                            {"type": "tool_result", "tool_use_id": "t1", "content": "exit code 1", "is_error": True},
                        ],
                    },
                },
            ]
        )

        result = parse_claude_code_jsonl(transcript)
        assert len(result.events) == 2
        assert result.events[0].status == "error"
        assert result.events[0].event_type == "command_result"
        assert result.events[1].status == "unknown"
        assert result.events[1].event_type == "tool_call"
        assert result.events[1].tool_name == "Read"
        # Neither error nor unknown should produce suggested claims
        assert result.claims == []

    def test_suggest_claims_disabled(self) -> None:
        transcript = _jsonl(
            [
                {"type": "tool_use", "id": "t1", "name": "Read", "input": {"file_path": "README.md"}},
                {"type": "tool_result", "tool_use_id": "t1", "content": "hello", "is_error": False},
            ]
        )
        result = parse_claude_code_jsonl(transcript, run_id="custom-run", suggest_claims=False)
        assert len(result.events) == 1
        assert result.events[0].run_id == "custom-run"
        assert result.claims == []

    def test_secret_redaction_via_normalize_events(self) -> None:
        secret = "sk-proj-" + "supersecretkey123456"
        transcript = _jsonl(
            [
                {
                    "sessionId": "sess-sec",
                    "type": "tool_use",
                    "id": "t1",
                    "name": "Bash",
                    "input": {"command": f"curl -H 'Authorization: Bearer {secret}' https://example.com"},
                },
                {
                    "sessionId": "sess-sec",
                    "type": "tool_result",
                    "tool_use_id": "t1",
                    "content": f"token={secret}",
                    "is_error": False,
                },
            ]
        )
        result = parse_claude_code_jsonl(transcript)
        assert len(result.events) == 1
        assert result.events[0].input == "[REDACTED]"
        assert result.events[0].output == "[REDACTED]"
        assert secret not in result.to_jsonl()
        assert secret not in json.dumps(result.claims_manifest())

    def test_malformed_input_raises(self) -> None:
        with pytest.raises(TraceValidationError, match="invalid JSON"):
            parse_claude_code_jsonl("{not-json\n")
        with pytest.raises(TraceValidationError, match="JSON object"):
            parse_claude_code_jsonl("[1, 2, 3]\n")

    def test_roundtrip_to_jsonl(self, tmp_path: Path) -> None:
        transcript_path = tmp_path / "session.jsonl"
        transcript_path.write_text(
            _jsonl(
                [
                    {"sessionId": "rt-1", "type": "tool_use", "id": "u1", "name": "Write", "input": {"file_path": "x.txt"}},
                    {"sessionId": "rt-1", "type": "tool_result", "tool_use_id": "u1", "content": "written"},
                ]
            ),
            encoding="utf-8",
        )
        result = load_claude_code_jsonl(transcript_path, allowed_roots=[tmp_path])
        out_path = tmp_path / "normalized.jsonl"
        out_path.write_text(result.to_jsonl(), encoding="utf-8")
        reloaded = load_jsonl(out_path, allowed_roots=[tmp_path])
        assert reloaded == result.events


# ---------------------------------------------------------------------------
# JUnit XML adapter
# ---------------------------------------------------------------------------


class TestJUnitAdapter:
    def test_happy_path_single_and_multi_suite(self) -> None:
        xml = """<?xml version="1.0" encoding="utf-8"?>
        <testsuites name="ci-run-42">
          <testsuite name="unit" tests="2" failures="0" errors="0" skipped="0">
            <testcase classname="test_math" name="test_add" time="0.01"/>
            <testcase classname="test_math" name="test_sub" time="0.01"/>
          </testsuite>
          <testsuite name="integration" tests="1" failures="0" errors="0" skipped="0">
            <testcase classname="test_api" name="test_health" time="0.05"/>
          </testsuite>
        </testsuites>
        """
        result = parse_junit_xml(xml)
        assert len(result.events) == 2
        assert result.events[0].run_id == "ci-run-42"
        assert result.events[0].event_type == "test_result"
        assert result.events[0].tool_name == "pytest"
        assert result.events[0].status == "passed"
        assert "2 passed, 0 failed" in (result.events[0].output or "")

        assert len(result.claims) == 2
        assert all(c["kind"] == "test_passed" for c in result.claims)
        verified = verify_claims(result.claims_manifest(), result.events)
        assert verified["summary"] == {"grounded": 2, "unsupported": 0, "contradicted": 0}

    def test_failure_and_error_paths_contradict_claims(self) -> None:
        xml = """
        <testsuite name="broken" tests="3" failures="1" errors="1" skipped="0">
          <testcase name="test_ok"/>
          <testcase name="test_fail"><failure message="assert 1 == 2">AssertionError</failure></testcase>
          <testcase name="test_err"><error message="ZeroDivisionError">Traceback</error></testcase>
        </testsuite>
        """
        result = parse_junit_xml(xml, run_id="run-fail")
        assert len(result.events) == 1
        assert result.events[0].status == "failed"
        assert "2 failed" in (result.events[0].output or "")

        verified = verify_claims(result.claims_manifest(), result.events)
        assert verified["summary"] == {"grounded": 0, "unsupported": 0, "contradicted": 1}
        claims_out = verified["claims"]
        assert isinstance(claims_out, list)
        assert claims_out[0]["reason_code"] == "TEST_FAILURE_RECORDED"

    def test_zero_test_suites_produce_zero_tests_executed(self) -> None:
        empty_suite = '<testsuite name="empty" tests="0" failures="0" errors="0"/>'
        result = parse_junit_xml(empty_suite, run_id="run-zero")
        assert len(result.events) == 1
        assert "ran 0 tests" in (result.events[0].output or "")
        verified = verify_claims(result.claims_manifest(), result.events)
        assert verified["summary"] == {"grounded": 0, "unsupported": 1, "contradicted": 0}
        claims_out = verified["claims"]
        assert isinstance(claims_out, list)
        assert claims_out[0]["reason_code"] == "ZERO_TESTS_EXECUTED"

        # Empty <testsuites/> with zero <testsuite> elements
        empty_root = "<testsuites/>"
        result_root = parse_junit_xml(empty_root)
        verified_root = verify_claims(result_root.claims_manifest(), result_root.events)
        assert verified_root["summary"] == {"grounded": 0, "unsupported": 1, "contradicted": 0}

        # All-skipped suite also counts as zero executed tests
        all_skipped = """
        <testsuite name="skipped" tests="2" failures="0" errors="0" skipped="2">
          <testcase name="t1"><skipped message="wip"/></testcase>
          <testcase name="t2"><skipped message="wip"/></testcase>
        </testsuite>
        """
        result_skip = parse_junit_xml(all_skipped)
        verified_skip = verify_claims(result_skip.claims_manifest(), result_skip.events)
        assert verified_skip["summary"] == {"grounded": 0, "unsupported": 1, "contradicted": 0}

    def test_malformed_and_xxe_xml_rejected(self) -> None:
        with pytest.raises(TraceValidationError, match="empty"):
            parse_junit_xml("   ")
        with pytest.raises(TraceValidationError, match="invalid JUnit XML"):
            parse_junit_xml("<testsuite><unclosed></testsuite>")
        with pytest.raises(TraceValidationError, match="unexpected JUnit XML root"):
            parse_junit_xml("<report><item/></report>")
        with pytest.raises(TraceValidationError, match="DTD/ENTITY"):
            parse_junit_xml(
                '<?xml version="1.0"?>'
                '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
                '<testsuite name="&xxe;" tests="1"/>'
            )
        with pytest.raises(TraceValidationError, match="non-negative integer"):
            parse_junit_xml('<testsuite name="bad" tests="-1"/>')

    def test_xml_depth_and_element_count_limits_enforced(self) -> None:
        # Nesting depth exceeding MAX_XML_DEPTH must fail cleanly with TraceValidationError
        deep_open = "<testsuite>" + "<a>" * MAX_XML_DEPTH
        deep_close = "</a>" * MAX_XML_DEPTH + "</testsuite>"
        with pytest.raises(TraceValidationError, match="nesting depth"):
            parse_junit_xml(deep_open + deep_close)

        # Exactly MAX_XML_DEPTH nested elements is allowed
        ok_depth = MAX_XML_DEPTH - 1
        ok_xml = "<testsuite name='ok'>" + "<a>" * ok_depth + "</a>" * ok_depth + "</testsuite>"
        parsed = parse_junit_xml(ok_xml)
        assert len(parsed.events) == 1

        # Element count exceeding MAX_XML_ELEMENTS must fail cleanly with TraceValidationError
        too_many = "<testsuite name='huge'>" + "<testcase name='t'/>" * MAX_XML_ELEMENTS + "</testsuite>"
        with pytest.raises(TraceValidationError, match="element count"):
            parse_junit_xml(too_many)

    def test_secret_redaction_in_failure_output(self, tmp_path: Path) -> None:
        secret = "ghp_" + "1234567890abcdef1234567890abcdef"
        xml = f"""
        <testsuite name="sec-suite" tests="1" failures="1">
          <testcase name="test_auth">
            <failure message="leaked token {secret}"/>
          </testcase>
        </testsuite>
        """
        path = tmp_path / "junit.xml"
        path.write_text(xml, encoding="utf-8")
        result = load_junit_xml(path, allowed_roots=[tmp_path])
        assert result.events[0].output == "[REDACTED]"
        assert secret not in result.to_jsonl()


# ---------------------------------------------------------------------------
# OpenTelemetry GenAI JSON adapter
# ---------------------------------------------------------------------------


class TestOtelAdapter:
    def test_happy_path_otlp_resource_spans(self) -> None:
        otlp = {
            "resourceSpans": [
                {
                    "scopeSpans": [
                        {
                            "spans": [
                                {
                                    "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
                                    "spanId": "00f067aa0ba902b7",
                                    "name": "execute_tool pytest",
                                    "status": {"code": "STATUS_CODE_OK"},
                                    "attributes": [
                                        {"key": "gen_ai.tool.name", "value": {"stringValue": "pytest"}},
                                        {"key": "gen_ai.tool.call.arguments", "value": {"stringValue": "-q"}},
                                        {"key": "gen_ai.tool.call.result", "value": {"stringValue": "5 passed"}},
                                        {"key": "agent_evidence.approval_state", "value": {"stringValue": "approved"}},
                                    ],
                                },
                                {
                                    "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
                                    "spanId": "11f067aa0ba902b8",
                                    "name": "execute_tool write_file",
                                    "status": {"code": 1},
                                    "attributes": [
                                        {"key": "gen_ai.tool.name", "value": {"stringValue": "write_file"}},
                                        {
                                            "key": "gen_ai.tool.call.arguments",
                                            "value": {"stringValue": json.dumps({"path": "out.txt"})},
                                        },
                                        {"key": "gen_ai.tool.call.result", "value": {"stringValue": "ok"}},
                                    ],
                                },
                            ]
                        }
                    ]
                }
            ]
        }
        result = parse_otel_json(json.dumps(otlp))
        assert len(result.events) == 2
        e1, e2 = result.events
        assert e1.run_id == "4bf92f3577b34da6a3ce929d0e0e4736"
        assert e1.event_type == "test_result"
        assert e1.tool_name == "pytest"
        assert e1.status == "ok"
        assert e1.approval_state == "approved"

        assert e2.event_type == "file_edit"
        assert e2.tool_name == "write_file"
        assert e2.status == "ok"

        verified = verify_claims(result.claims_manifest(), result.events)
        assert verified["summary"] == {"grounded": 2, "unsupported": 0, "contradicted": 0}

    def test_failure_and_unset_status_flat_spans(self) -> None:
        spans = [
            {
                "name": "execute_tool bash",
                "context": {"trace_id": "trace-abc"},
                "status": {"status_code": "ERROR", "description": "command timed out"},
                "attributes": {
                    "gen_ai.tool.name": "bash",
                    "gen_ai.tool.call.arguments": {"command": "sleep 999"},
                },
            },
            {
                "name": "chat",
                "trace_id": "trace-abc",
                "status": {"status_code": "UNSET"},
                "attributes": {
                    "gen_ai.operation.name": "chat",
                },
            },
        ]
        result = parse_otel_json(json.dumps(spans))
        assert len(result.events) == 2
        assert result.events[0].status == "error"
        assert result.events[0].output == "command timed out"
        assert result.events[0].event_type == "command_result"
        assert result.events[1].status == "unknown"
        assert result.events[1].event_type == "chat"
        assert result.events[1].tool_name is None
        assert result.claims == []

    def test_secret_redaction_and_jsonl_spans(self, tmp_path: Path) -> None:
        secret = "AKIA" + "IOSFODNN7EXAMPLE"
        line1 = json.dumps(
            {
                "trace_id": "t-sec",
                "status": {"code": "OK"},
                "attributes": {
                    "gen_ai.tool.name": "bash",
                    "gen_ai.tool.call.arguments": f"AWS_ACCESS_KEY_ID={secret}",
                    "gen_ai.tool.call.result": "done",
                },
            }
        )
        line2 = json.dumps(
            {
                "trace_id": "t-sec",
                "status": {"code": "OK"},
                "attributes": {
                    "gen_ai.tool.name": "Read",
                    "gen_ai.tool.call.result": f"password={secret}",
                },
            }
        )
        path = tmp_path / "spans.jsonl"
        path.write_text(f"{line1}\n{line2}\n", encoding="utf-8")
        result = load_otel_json(path, allowed_roots=[tmp_path])
        assert len(result.events) == 2
        assert result.events[0].input == "[REDACTED]"
        assert result.events[1].output == "[REDACTED]"
        assert secret not in result.to_jsonl()

    def test_malformed_otel_raises(self) -> None:
        with pytest.raises(TraceValidationError, match="invalid OpenTelemetry JSON"):
            parse_otel_json("{bad json")
        with pytest.raises(TraceValidationError, match="JSON object"):
            parse_otel_json('["not-an-object"]')
        with pytest.raises(TraceValidationError, match="resourceSpans must be a list"):
            parse_otel_json('{"resourceSpans": "nope"}')


# ---------------------------------------------------------------------------
# Unified import_trace dispatcher
# ---------------------------------------------------------------------------


class TestImportTraceDispatcher:
    def test_dispatches_all_formats_and_enforces_roots(self, tmp_path: Path) -> None:
        assert set(SUPPORTED_ADAPTER_FORMATS) == {"claude-code", "junit", "otel"}

        junit_file = tmp_path / "report.xml"
        junit_file.write_text('<testsuite name="s1" tests="1"><testcase name="t1"/></testsuite>', encoding="utf-8")
        res_junit = import_trace(junit_file, "junit", allowed_roots=[tmp_path])
        assert len(res_junit.events) == 1

        otel_file = tmp_path / "otel.json"
        otel_file.write_text(
            json.dumps({"trace_id": "tr1", "status": "OK", "attributes": {"gen_ai.tool.name": "pytest"}}),
            encoding="utf-8",
        )
        res_otel = import_trace(otel_file, "otel", allowed_roots=[tmp_path])
        assert len(res_otel.events) == 1

        claude_file = tmp_path / "claude.jsonl"
        claude_file.write_text(
            _jsonl(
                [
                    {"type": "tool_use", "id": "1", "name": "Bash", "input": {"command": "echo hi"}},
                    {"type": "tool_result", "tool_use_id": "1", "content": "hi"},
                ]
            ),
            encoding="utf-8",
        )
        res_claude = import_trace(claude_file, "claude-code", allowed_roots=[tmp_path])
        assert len(res_claude.events) == 1

        with pytest.raises(TraceValidationError, match="unsupported adapter format"):
            import_trace(junit_file, "unknown-format", allowed_roots=[tmp_path])

        other_dir = tmp_path / "confined"
        other_dir.mkdir()
        with pytest.raises(PathSecurityError):
            import_trace(junit_file, "junit", allowed_roots=[other_dir])
