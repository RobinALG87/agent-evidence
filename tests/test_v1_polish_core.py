"""Tests for v1 production hardening: pinned NLI revision, anomaly threshold, MCP response cap."""

from __future__ import annotations

import asyncio
import math
import re
import sys
import types

import pytest

import agent_evidence.mcp_server as mcp_server
from agent_evidence.checks import AuditPolicy
from agent_evidence.errors import PolicyValidationError
from agent_evidence.factual_verifier import DEFAULT_NLI_REVISION, TransformerNliBackend


def test_default_nli_revision_is_pinned_sha_and_passed_to_from_pretrained(monkeypatch):
    assert re.fullmatch(r"[0-9a-f]{40}", DEFAULT_NLI_REVISION)

    calls: list[tuple[str, str, str | None, dict[str, object]]] = []

    class FakeAutoTokenizer:
        @classmethod
        def from_pretrained(cls, model_name: str, *, revision: str | None = None, **kwargs: object):
            calls.append(("tokenizer", model_name, revision, dict(kwargs)))
            return object()

    class FakeAutoModel:
        @classmethod
        def from_pretrained(cls, model_name: str, *, revision: str | None = None, **kwargs: object):
            calls.append(("model", model_name, revision, dict(kwargs)))
            return type("FakeModel", (), {"eval": lambda self: None})()

    fake_transformers = types.ModuleType("transformers")
    fake_transformers.AutoTokenizer = FakeAutoTokenizer  # type: ignore[attr-defined]
    fake_transformers.AutoModelForSequenceClassification = FakeAutoModel  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "transformers", fake_transformers)

    TransformerNliBackend()

    assert calls == [
        ("tokenizer", "cross-encoder/nli-deberta-v3-small", DEFAULT_NLI_REVISION, {"trust_remote_code": False}),
        (
            "model",
            "cross-encoder/nli-deberta-v3-small",
            DEFAULT_NLI_REVISION,
            {"trust_remote_code": False, "use_safetensors": True},
        ),
    ]


def test_audit_policy_anomaly_review_threshold_valid_and_backward_compat():
    default_policy = AuditPolicy.from_mapping({"allowed_tools": ["search"], "approval_required": []})
    assert default_policy.anomaly_review_threshold is None
    assert "anomaly_review_threshold" not in default_policy.to_canonical_dict()
    assert default_policy.to_canonical_dict() == {
        "allowed_tools": ["search"],
        "approval_required": [],
        "max_events": 100,
        "failure_loop_threshold": 3,
    }

    int_policy = AuditPolicy.from_mapping(
        {"allowed_tools": ["search"], "approval_required": [], "anomaly_review_threshold": 4}
    )
    assert int_policy.anomaly_review_threshold == 4.0
    assert isinstance(int_policy.anomaly_review_threshold, float)
    assert int_policy.to_canonical_dict()["anomaly_review_threshold"] == 4.0

    direct_policy = AuditPolicy(
        allowed_tools=frozenset({"search"}),
        approval_required=frozenset(),
        anomaly_review_threshold=2.75,
    )
    assert direct_policy.to_canonical_dict()["anomaly_review_threshold"] == 2.75


@pytest.mark.parametrize(
    "bad_value",
    [0, 0.0, -1, -0.5, math.nan, math.inf, -math.inf, True, False, "3.0"],
)
def test_audit_policy_anomaly_review_threshold_rejects_invalid(bad_value):
    with pytest.raises(PolicyValidationError):
        AuditPolicy.from_mapping(
            {
                "allowed_tools": ["search"],
                "approval_required": [],
                "anomaly_review_threshold": bad_value,
            }
        )

    with pytest.raises(PolicyValidationError):
        AuditPolicy(
            allowed_tools=frozenset({"search"}),
            approval_required=frozenset(),
            anomaly_review_threshold=bad_value,  # type: ignore[arg-type]
        )


def test_cap_mcp_response_leaves_small_payload_untouched():
    payload = {
        "status": "ALLOW",
        "reason_codes": [],
        "evidence": {"event_count": 2},
    }

    capped = mcp_server._cap_mcp_response(payload)

    assert capped is payload
    assert "truncated" not in capped


def test_cap_mcp_response_truncates_oversized_payload_and_preserves_summary_keys():
    payload = {
        "status": "BLOCK",
        "reason_codes": ["UNAUTHORIZED_TOOL"],
        "attested_status": "BLOCK",
        "release_allowed": False,
        "manifest_valid": True,
        "attestation_valid": True,
        "signature": "verified",
        "issuer": "mcp-server",
        "error": "none",
        "huge_blob": "x" * 10_000,
    }

    capped = mcp_server._cap_mcp_response(payload, max_bytes=512)

    assert capped["truncated"] is True
    assert capped["original_bytes"] > 10_000
    assert "huge_blob" not in capped
    for key in (
        "status",
        "reason_codes",
        "attested_status",
        "release_allowed",
        "manifest_valid",
        "attestation_valid",
        "signature",
        "issuer",
        "error",
    ):
        assert capped[key] == payload[key]


def test_cap_mcp_response_env_override_enforces_minimum_floor(monkeypatch):
    monkeypatch.setenv("AGENT_EVIDENCE_MAX_MCP_RESPONSE_BYTES", "128")

    # 2000 bytes is above 128, but below the 4096-byte minimum floor -> untouched
    medium_payload = {"status": "PASS", "data": "a" * 2000}
    assert mcp_server._cap_mcp_response(medium_payload) is medium_payload

    # 6000 bytes exceeds the 4096-byte floor -> truncated
    large_payload = {"status": "PASS", "data": "a" * 6000}
    capped = mcp_server._cap_mcp_response(large_payload)
    assert capped["truncated"] is True
    assert capped["status"] == "PASS"
    assert capped["original_bytes"] > 6000


def test_mcp_wrapper_applies_response_cap(monkeypatch):
    monkeypatch.setenv("AGENT_EVIDENCE_MAX_MCP_RESPONSE_BYTES", "4096")
    monkeypatch.setattr(
        mcp_server,
        "check_trace",
        lambda *_args, **_kwargs: {"status": "PASS", "reason_codes": [], "evidence": {"blob": "y" * 8000}},
    )

    result = asyncio.run(mcp_server.check_trace_mcp("t.jsonl", "b.jsonl", "p.json"))

    assert result["truncated"] is True
    assert result["status"] == "PASS"
    assert result["reason_codes"] == []
    assert "evidence" not in result
