import json

from agent_evidence.cli import EXIT_FAIL, EXIT_OK, EXIT_REVIEW, main


def _write_basic_fixtures(tmp_path):
    trace = tmp_path / "trace.jsonl"
    baseline = tmp_path / "baseline.jsonl"
    policy = tmp_path / "policy.json"
    claims = tmp_path / "claims.json"
    response = tmp_path / "response.json"
    trace.write_text(
        '{"run_id":"candidate","sequence":1,"event_type":"tool_call","tool_name":"pytest","status":"passed","output":"3 passed"}\n',
        encoding="utf-8",
    )
    baseline.write_text(
        "".join(
            f'{{"run_id":"h{i}","sequence":1,"event_type":"tool_call","tool_name":"pytest","status":"passed"}}\n'
            for i in range(1, 4)
        ),
        encoding="utf-8",
    )
    policy.write_text('{"allowed_tools":["pytest"],"approval_required":[],"max_events":10}', encoding="utf-8")
    claims.write_text(
        '{"claims":[{"id":"t1","kind":"test_passed","run_id":"candidate","event_sequence":1,"tool_name":"pytest","statement":"Tests passed."}]}',
        encoding="utf-8",
    )
    response.write_text(
        '{"segments":[{"claim_id":"t1","text":"Tests passed."}]}',
        encoding="utf-8",
    )
    return trace, baseline, policy, claims, response


def test_cli_audit_and_verify_roundtrip(tmp_path):
    trace, baseline, policy, _, _ = _write_basic_fixtures(tmp_path)
    output = tmp_path / "evidence.json"

    exit_code = main(
        [
            "audit",
            "--input",
            str(trace),
            "--baseline",
            str(baseline),
            "--policy",
            str(policy),
            "--signing-key",
            "test-hmac-key",
            "--output",
            str(output),
        ]
    )
    assert exit_code == EXIT_OK
    bundle = json.loads(output.read_text(encoding="utf-8"))
    assert bundle["manifest_hash"]
    assert bundle["signature"]["algorithm"] == "hmac-sha256"

    verify_out = tmp_path / "verify.json"
    assert main(["verify", "--bundle", str(output), "--signing-key", "test-hmac-key", "--output", str(verify_out)]) == EXIT_OK
    assert main(["verify", "--bundle", str(output), "--signing-key", "wrong-key", "--output", str(verify_out)]) == EXIT_FAIL


def test_cli_gate_and_render_exit_codes(tmp_path):
    trace, baseline, policy, claims, response = _write_basic_fixtures(tmp_path)
    gate_out = tmp_path / "gate.json"
    render_out = tmp_path / "render.json"

    assert (
        main(
            [
                "gate",
                "--input",
                str(trace),
                "--baseline",
                str(baseline),
                "--policy",
                str(policy),
                "--claims",
                str(claims),
                "--root",
                str(tmp_path),
                "--output",
                str(gate_out),
            ]
        )
        == EXIT_REVIEW
    )
    assert json.loads(gate_out.read_text(encoding="utf-8"))["reason_codes"] == ["INPUTS_NOT_COMMITTED"]

    commitment = tmp_path / "commitment.json"
    assert main(["commit", "--input", str(trace), "--baseline", str(baseline), "--policy", str(policy),
                 "--root", str(tmp_path), "--output", str(commitment)]) == EXIT_OK
    gate_args = ["gate", "--input", str(trace), "--baseline", str(baseline), "--policy", str(policy),
                 "--claims", str(claims), "--root", str(tmp_path), "--output", str(gate_out)]
    assert main([*gate_args, "--commitment", str(commitment)]) == EXIT_OK
    assert json.loads(gate_out.read_text(encoding="utf-8"))["status"] == "ALLOW"
    assert main([*gate_args, "--allow-uncommitted"]) == EXIT_OK
    pins = json.loads(commitment.read_text(encoding="utf-8"))["inputs"]
    assert (
        main(
            [
                "render",
                "--input",
                str(trace),
                "--baseline",
                str(baseline),
                "--policy",
                str(policy),
                "--claims",
                str(claims),
                "--response-manifest",
                str(response),
                "--expect",
                f"trace={pins['trace']}",
                "--expect",
                f"baseline={pins['baseline']}",
                "--expect",
                f"policy={pins['policy']}",
                "--root",
                str(tmp_path),
                "--output",
                str(render_out),
            ]
        )
        == EXIT_OK
    )


def test_cli_returns_review_exit_code_on_missing_file(tmp_path):
    exit_code = main(
        [
            "audit",
            "--input",
            str(tmp_path / "missing.jsonl"),
            "--baseline",
            str(tmp_path / "missing.jsonl"),
            "--policy",
            str(tmp_path / "missing.json"),
            "--output",
            "-",
        ]
    )
    assert exit_code == EXIT_REVIEW


def test_cli_import_junit_claude_code_and_otel(tmp_path):
    # 1. JUnit XML import + suggested claims -> check-claims PASS
    junit_xml = tmp_path / "junit.xml"
    junit_xml.write_text(
        '<?xml version="1.0" encoding="utf-8"?>'
        '<testsuite name="pytest" tests="2" failures="0" errors="0">'
        '<testcase classname="tests.test_app" name="test_ok"/>'
        '<testcase classname="tests.test_app" name="test_ok_2"/>'
        "</testsuite>",
        encoding="utf-8",
    )
    junit_trace = tmp_path / "junit_trace.jsonl"
    junit_claims = tmp_path / "junit_claims.json"
    assert (
        main(
            [
                "import",
                "--format",
                "junit",
                "--input",
                str(junit_xml),
                "--output",
                str(junit_trace),
                "--claims-output",
                str(junit_claims),
                "--run-id",
                "ci-run-1",
                "--root",
                str(tmp_path),
            ]
        )
        == EXIT_OK
    )
    assert main(["check-claims", "--input", str(junit_trace), "--claims", str(junit_claims), "--output", "-"]) == EXIT_OK

    # 2. Claude Code JSONL import + suggested claims -> check-claims PASS
    cc_log = tmp_path / "claude.jsonl"
    cc_log.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "sessionId": "sess-1",
                        "type": "assistant",
                        "message": {
                            "role": "assistant",
                            "content": [
                                {
                                    "type": "tool_use",
                                    "id": "tu-1",
                                    "name": "Edit",
                                    "input": {"file_path": "src/app.py"},
                                }
                            ],
                        },
                    }
                ),
                json.dumps(
                    {
                        "sessionId": "sess-1",
                        "type": "user",
                        "message": {
                            "role": "user",
                            "content": [
                                {
                                    "type": "tool_result",
                                    "tool_use_id": "tu-1",
                                    "is_error": False,
                                    "content": "Updated src/app.py",
                                }
                            ],
                        },
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    cc_trace = tmp_path / "cc_trace.jsonl"
    cc_claims = tmp_path / "cc_claims.json"
    assert (
        main(
            [
                "import",
                "--format",
                "claude-code",
                "--input",
                str(cc_log),
                "--output",
                str(cc_trace),
                "--claims-output",
                str(cc_claims),
            ]
        )
        == EXIT_OK
    )
    assert main(["check-claims", "--input", str(cc_trace), "--claims", str(cc_claims), "--output", "-"]) == EXIT_OK

    # 3. OpenTelemetry JSON import + suggested claims -> check-claims PASS
    otel_json = tmp_path / "otel.json"
    otel_json.write_text(
        json.dumps(
            {
                "resourceSpans": [
                    {
                        "scopeSpans": [
                            {
                                "spans": [
                                    {
                                        "traceId": "trace-abc",
                                        "spanId": "span-1",
                                        "name": "execute_tool pytest",
                                        "startTimeUnixNano": "1000",
                                        "status": {"code": "STATUS_CODE_OK"},
                                        "attributes": [
                                            {"key": "gen_ai.tool.name", "value": {"stringValue": "pytest"}},
                                            {"key": "gen_ai.tool.output", "value": {"stringValue": "4 passed"}},
                                        ],
                                    }
                                ]
                            }
                        ]
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    otel_trace = tmp_path / "otel_trace.jsonl"
    otel_claims = tmp_path / "otel_claims.json"
    assert (
        main(
            [
                "import",
                "--format",
                "otel",
                "--input",
                str(otel_json),
                "--output",
                str(otel_trace),
                "--claims-output",
                str(otel_claims),
            ]
        )
        == EXIT_OK
    )
    assert main(["check-claims", "--input", str(otel_trace), "--claims", str(otel_claims), "--output", "-"]) == EXIT_OK
