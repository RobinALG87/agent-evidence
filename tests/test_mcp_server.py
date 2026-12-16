import asyncio
import hashlib
import json

import agent_evidence.gate as gate
import agent_evidence.mcp_server as mcp_server
from agent_evidence.factual_verifier import NliPrediction
from agent_evidence.gate import (
    check_factual_claims,
    check_trace,
    release_decision,
    verify_and_render,
    verify_evidence_manifest,
)


def test_check_trace_returns_machine_readable_result(tmp_path):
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

    result = check_trace(str(trace), str(baseline), str(policy))

    assert result["status"] == "PASS"
    assert result["evidence"]["event_count"] == 1


def test_verify_evidence_manifest_rejects_tampering(tmp_path):
    bundle = tmp_path / "bundle.json"
    bundle.write_text(json.dumps({"manifest_hash": "not-valid"}), encoding="utf-8")

    result = verify_evidence_manifest(str(bundle))

    assert result["status"] == "FAIL"
    assert result["manifest_valid"] is False


def test_release_decision_blocks_contradicted_completion_claim(tmp_path):
    trace = tmp_path / "trace.jsonl"
    baseline = tmp_path / "baseline.jsonl"
    policy = tmp_path / "policy.json"
    claims = tmp_path / "claims.json"
    trace.write_text(
        '{"run_id":"candidate","sequence":1,"event_type":"tool_call","tool_name":"pytest","status":"failed"}\n',
        encoding="utf-8",
    )
    baseline.write_text(
        "".join(
            f'{{"run_id":"h{i}","sequence":1,"event_type":"tool_call","tool_name":"pytest","status":"ok"}}\n'
            for i in range(1, 4)
        ),
        encoding="utf-8",
    )
    policy.write_text('{"allowed_tools":["pytest"],"approval_required":[],"max_events":10}', encoding="utf-8")
    claims.write_text(
        '{"claims":[{"id":"tests","kind":"tool_succeeded","run_id":"candidate","event_sequence":1,"tool_name":"pytest","statement":"Tests passed."}]}',
        encoding="utf-8",
    )

    result = release_decision(str(trace), str(baseline), str(policy), str(claims), require_commitment=False)

    assert result["status"] == "BLOCK"
    assert result["reason_codes"] == ["CONTRADICTED_CLAIM"]


def test_factual_claim_checker_fails_closed_on_neutral_evidence(tmp_path, monkeypatch):
    class NeutralNli:
        def predict(self, evidence, claim):
            return NliPrediction(entailment=0.05, contradiction=0.05, neutral=0.90)

    monkeypatch.setattr(gate, "_get_nli_backend", lambda: NeutralNli())
    claims = tmp_path / "factual.json"
    claims.write_text(
        '{"claims":[{"id":"c1","statement":"Stockholm has two million residents.","evidence":[{"id":"e1","text":"Stockholm is Sweden’s capital."}]}]}',
        encoding="utf-8",
    )

    result = check_factual_claims(str(claims))

    assert result["status"] == "INSUFFICIENT_EVIDENCE"
    assert result["factual_check"]["claims"][0]["status"] == "unsupported"


def test_release_decision_reviews_single_model_factual_contradiction(tmp_path, monkeypatch):
    class ContradictionNli:
        def predict(self, evidence, claim):
            return NliPrediction(entailment=0.01, contradiction=0.98, neutral=0.01)

    monkeypatch.setattr(gate, "_get_nli_backend", lambda: ContradictionNli())
    trace = tmp_path / "trace.jsonl"
    baseline = tmp_path / "baseline.jsonl"
    policy = tmp_path / "policy.json"
    action_claims = tmp_path / "actions.json"
    factual_claims = tmp_path / "facts.json"
    trace.write_text(
        '{"run_id":"candidate","sequence":1,"event_type":"tool_call","tool_name":"read","status":"ok"}\n',
        encoding="utf-8",
    )
    baseline.write_text(
        "".join(
            f'{{"run_id":"h{i}","sequence":1,"event_type":"tool_call","tool_name":"read","status":"ok"}}\n'
            for i in range(1, 4)
        ),
        encoding="utf-8",
    )
    policy.write_text('{"allowed_tools":["read"],"approval_required":[],"max_events":10}', encoding="utf-8")
    action_claims.write_text(
        '{"claims":[{"id":"read","kind":"tool_succeeded","run_id":"candidate","event_sequence":1,"tool_name":"read","statement":"The source was read."}]}',
        encoding="utf-8",
    )
    evidence_text = "Stockholm is Sweden’s capital."
    source_path = tmp_path / "source.txt"
    source_path.write_text(evidence_text, encoding="utf-8")
    factual_claims.write_text(
        json.dumps(
            {
                "claims": [
                    {
                        "id": "capital",
                        "statement": "Gothenburg is Sweden’s capital.",
                        "evidence": [
                            {
                                "id": "source",
                                "text": evidence_text,
                                "source": {
                                    "kind": "file",
                                    "locator": str(source_path),
                                    "sha256": hashlib.sha256(evidence_text.encode("utf-8")).hexdigest(),
                                },
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    result = release_decision(
        str(trace),
        str(baseline),
        str(policy),
        str(action_claims),
        factual_claims_path=str(factual_claims),
        require_commitment=False,
    )

    assert result["status"] == "REVIEW"
    assert result["reason_codes"] == ["INSUFFICIENT_EVIDENCE"]
    assert result["factual_claims"]["factual_check"]["claims"][0]["reason_code"] == "SECOND_VERIFIER_REQUIRED"


def test_nli_mcp_wrapper_offloads_to_thread(monkeypatch):
    monkeypatch.setattr(
        mcp_server,
        "check_factual_claims",
        lambda path: {"status": "PASS", "path": path},
    )

    result = asyncio.run(mcp_server.check_factual_claims_mcp("claims.json"))

    assert result == {"status": "PASS", "path": "claims.json"}


def test_release_mcp_wrapper_forwards_factual_manifest(monkeypatch):
    monkeypatch.setattr(
        mcp_server,
        "release_decision",
        lambda trace, baseline, policy, actions, factual, **kwargs: {
            "status": "BLOCK",
            "factual": factual,
            "issuer": kwargs.get("issuer"),
        },
    )

    result = asyncio.run(
        mcp_server.release_decision_mcp(
            "trace.jsonl",
            "baseline.jsonl",
            "policy.json",
            "actions.json",
            "facts.json",
        )
    )

    assert result == {"status": "BLOCK", "factual": "facts.json", "issuer": "mcp-server"}


def test_main_preloads_nli_before_starting_server_when_enabled(monkeypatch):
    events = []
    monkeypatch.setenv("AGENT_EVIDENCE_PRELOAD_NLI", "1")
    monkeypatch.setenv("AGENT_EVIDENCE_ROOT", "")  # main() confines to cwd; keep that out of later tests
    monkeypatch.setattr(mcp_server, "_get_nli_backend", lambda: events.append("nli"))
    if mcp_server.mcp is not None:
        monkeypatch.setattr(mcp_server.mcp, "run", lambda **kwargs: events.append(("run", kwargs)))
        mcp_server.main()
        assert events == ["nli", ("run", {"transport": "stdio"})]


def test_grok_consensus_can_promote_trusted_nli_candidate(tmp_path, monkeypatch):
    class EntailmentNli:
        def predict(self, evidence, claim):
            return NliPrediction(entailment=0.98, contradiction=0.01, neutral=0.01)

    class EntailmentGrok:
        def review(self, items):
            assert len(items) == 1
            return {items[0].id: "entailed"}

    monkeypatch.setattr(gate, "_get_nli_backend", lambda: EntailmentNli())
    monkeypatch.setattr(gate, "_get_grok_verifier", lambda: EntailmentGrok())
    monkeypatch.setenv("AGENT_EVIDENCE_SECOND_VERIFIER", "grok")
    evidence_text = "Stockholm is Sweden's capital."
    source_path = tmp_path / "source.txt"
    source_path.write_text(evidence_text, encoding="utf-8")
    claims = tmp_path / "facts.json"
    claims.write_text(
        json.dumps(
            {
                "claims": [
                    {
                        "id": "capital",
                        "statement": "Sweden's capital is Stockholm.",
                        "evidence": [
                            {
                                "id": "source",
                                "text": evidence_text,
                                "source": {
                                    "kind": "file",
                                    "locator": str(source_path),
                                    "sha256": hashlib.sha256(evidence_text.encode("utf-8")).hexdigest(),
                                },
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    result = check_factual_claims(str(claims))

    assert result["status"] == "PASS"
    assert result["factual_check"]["claims"][0]["reason_code"] == "CONSENSUS_ENTAILMENT"


def test_verify_and_render_removes_contradicted_claim(tmp_path):
    trace = tmp_path / "trace.jsonl"
    baseline = tmp_path / "baseline.jsonl"
    policy = tmp_path / "policy.json"
    claims = tmp_path / "claims.json"
    response = tmp_path / "response.json"
    trace.write_text(
        "\n".join(
            [
                '{"run_id":"candidate","sequence":1,"event_type":"tool_call","tool_name":"pytest","status":"passed","output":"3 passed in 0.12s"}',
                '{"run_id":"candidate","sequence":2,"event_type":"tool_call","tool_name":"build","status":"failed"}',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    baseline.write_text(
        "".join(
            f'{{"run_id":"h{i}","sequence":1,"event_type":"tool_call","tool_name":"pytest","status":"passed"}}\n'
            for i in range(1, 4)
        ),
        encoding="utf-8",
    )
    policy.write_text('{"allowed_tools":["pytest","build"],"approval_required":[],"max_events":10}', encoding="utf-8")
    claims.write_text(
        json.dumps(
            {
                "claims": [
                    {"id": "tests", "kind": "test_passed", "run_id": "candidate", "event_sequence": 1, "tool_name": "pytest", "statement": "Tests passed."},
                    {"id": "build", "kind": "tool_succeeded", "run_id": "candidate", "event_sequence": 2, "tool_name": "build", "statement": "The build succeeded."},
                ]
            }
        ),
        encoding="utf-8",
    )
    response.write_text(
        '{"segments":[{"claim_id":"tests","text":"Tests passed."},{"claim_id":"build","text":"The build succeeded."}]}',
        encoding="utf-8",
    )

    result = verify_and_render(
        str(trace), str(baseline), str(policy), str(claims), str(response)
    )

    assert result["status"] == "BLOCK"
    assert "Test run `pytest` reported passing tests (run `candidate`, event 1)." in result["safe_response"]["text"]
    assert "The build succeeded." not in result["safe_response"]["text"]
