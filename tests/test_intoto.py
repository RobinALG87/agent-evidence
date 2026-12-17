"""Tests for in-toto v1 Statement and DSSE envelope exporter & verifier."""

from __future__ import annotations

import base64
import copy
import hmac
import json

import pytest

from agent_evidence.intoto import (
    AGENT_EVIDENCE_PREDICATE_TYPE,
    DSSE_PAYLOAD_TYPE,
    INTOTO_STATEMENT_TYPE,
    dsse_pae,
    sign_dsse_envelope,
    to_intoto_statement,
    verify_dsse_envelope,
)


def _sample_attestation() -> dict[str, object]:
    return {
        "schema_version": "agent-evidence-attestation-1.0",
        "tool": {"name": "agent-evidence", "version": "1.0.0"},
        "inputs": {
            "trace": "a" * 64,
            "policy": "b" * 64,
            "baseline": None,
        },
        "status": "ALLOW",
        "reason_codes": [],
        "trace_manifest_hash": "c" * 64,
        "claims_hash": "d" * 64,
        "factual_claims_hash": None,
        "safe_response_hash": None,
        "attestation_hash": "e" * 64,
    }


class TestDssePae:
    def test_official_dsse_spec_vector(self) -> None:
        # Official secure-systems-lab/dsse v1 PAE test vector
        pae = dsse_pae("http://example.com/HelloWorld", b"hello world")
        assert pae == b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"

    def test_empty_payload_and_utf8_type_length(self) -> None:
        pae = dsse_pae(DSSE_PAYLOAD_TYPE, b"")
        expected = f"DSSEv1 {len(DSSE_PAYLOAD_TYPE)} {DSSE_PAYLOAD_TYPE} 0 ".encode("ascii")
        assert pae == expected

        # Multi-byte UTF-8 payload_type uses byte length, not char count
        utf8_type = "application/vnd.test-é+json"
        pae_utf8 = dsse_pae(utf8_type, b"abc")
        type_bytes = utf8_type.encode("utf-8")
        assert pae_utf8 == b"DSSEv1 " + str(len(type_bytes)).encode("ascii") + b" " + type_bytes + b" 3 abc"

    def test_invalid_pae_inputs(self) -> None:
        with pytest.raises(ValueError, match="payload_type"):
            dsse_pae("", b"abc")
        with pytest.raises(TypeError, match="payload must be bytes"):
            dsse_pae(DSSE_PAYLOAD_TYPE, "not-bytes")  # type: ignore[arg-type]


class TestIntotoStatement:
    def test_wraps_attestation_with_primary_and_input_subjects(self) -> None:
        att = _sample_attestation()
        stmt = to_intoto_statement(att, subject_name="release-1.0")
        assert stmt["_type"] == INTOTO_STATEMENT_TYPE
        assert stmt["predicateType"] == AGENT_EVIDENCE_PREDICATE_TYPE
        assert stmt["predicate"] == att

        subjects = stmt["subject"]
        assert isinstance(subjects, list)
        assert subjects == [
            {"name": "release-1.0", "digest": {"sha256": "e" * 64}},
            {"name": "release-1.0:policy", "digest": {"sha256": "b" * 64}},
            {"name": "release-1.0:trace", "digest": {"sha256": "a" * 64}},
        ]

    def test_wraps_bundle_using_manifest_hash_and_fallback_digest(self) -> None:
        bundle = {"schema_version": "agent-evidence-1.0", "manifest_hash": "f" * 64}
        stmt = to_intoto_statement(bundle)
        subjects = stmt["subject"]
        assert isinstance(subjects, list)
        assert subjects == [{"name": "agent-run", "digest": {"sha256": "f" * 64}}]

        # Fallback to sha256 of canonical predicate when neither hash field is present
        raw = {"status": "ALLOW", "note": "café"}
        stmt_raw = to_intoto_statement(raw, subject_name="custom")
        raw_subjects = stmt_raw["subject"]
        assert isinstance(raw_subjects, list)
        assert len(raw_subjects[0]["digest"]["sha256"]) == 64

    def test_invalid_statement_inputs(self) -> None:
        with pytest.raises(ValueError, match="subject_name"):
            to_intoto_statement({}, subject_name="   ")
        with pytest.raises(TypeError, match="mapping"):
            to_intoto_statement(["not-a-dict"])  # type: ignore[arg-type]


class TestDsseSignAndVerify:
    def test_roundtrip_sign_and_verify_with_str_and_bytes_key(self) -> None:
        stmt = to_intoto_statement(_sample_attestation(), subject_name="ci-build")
        env = sign_dsse_envelope(stmt, signing_key="super-secret-key", key_id="ci-hmac-1")
        assert env["payloadType"] == DSSE_PAYLOAD_TYPE
        assert isinstance(env["payload"], str)
        sigs = env["signatures"]
        assert isinstance(sigs, list) and len(sigs) == 1
        assert sigs[0]["keyid"] == "ci-hmac-1"

        ok, decoded = verify_dsse_envelope(env, signing_key="super-secret-key")
        assert ok is True
        assert decoded == stmt

        # Bytes key produces identical verification result
        ok_bytes, decoded_bytes = verify_dsse_envelope(env, signing_key=b"super-secret-key")
        assert ok_bytes is True
        assert decoded_bytes == stmt

    def test_tampering_rejected(self) -> None:
        stmt = to_intoto_statement(_sample_attestation())
        env = sign_dsse_envelope(stmt, signing_key="secret-123")

        # 1. Tamper with payload
        tampered_stmt = copy.deepcopy(stmt)
        predicate = tampered_stmt["predicate"]
        assert isinstance(predicate, dict)
        predicate["status"] = "BLOCK"
        tampered_env = dict(env)
        tampered_env["payload"] = base64.b64encode(json.dumps(tampered_stmt).encode("utf-8")).decode("ascii")
        assert verify_dsse_envelope(tampered_env, signing_key="secret-123") == (False, None)

        # 2. Tamper with payloadType
        bad_type_env = dict(env)
        bad_type_env["payloadType"] = "application/json"
        assert verify_dsse_envelope(bad_type_env, signing_key="secret-123") == (False, None)

        # 3. Tamper with signature
        bad_sig_env = copy.deepcopy(env)
        sigs = bad_sig_env["signatures"]
        assert isinstance(sigs, list)
        sigs[0]["sig"] = base64.b64encode(b"\x00" * 32).decode("ascii")
        assert verify_dsse_envelope(bad_sig_env, signing_key="secret-123") == (False, None)

    def test_wrong_and_empty_keys(self) -> None:
        stmt = to_intoto_statement(_sample_attestation())
        with pytest.raises(ValueError, match="signing_key must not be empty"):
            sign_dsse_envelope(stmt, signing_key="")
        with pytest.raises(ValueError, match="signing_key must not be empty"):
            sign_dsse_envelope(stmt, signing_key=b"")

        env = sign_dsse_envelope(stmt, signing_key="right-key")
        assert verify_dsse_envelope(env, signing_key="wrong-key") == (False, None)
        assert verify_dsse_envelope(env, signing_key="") == (False, None)
        assert verify_dsse_envelope(env, signing_key=b"") == (False, None)

    def test_malformed_base64_and_non_ascii_safety(self) -> None:
        stmt = to_intoto_statement({"note": "héllo 🚀"})
        env = sign_dsse_envelope(stmt, signing_key="clé-secrète")
        ok, decoded = verify_dsse_envelope(env, signing_key="clé-secrète")
        assert ok is True
        assert decoded == stmt

        # Malformed base64 payload
        bad_payload = dict(env)
        bad_payload["payload"] = "!!!not-base64!!!"
        assert verify_dsse_envelope(bad_payload, signing_key="clé-secrète") == (False, None)

        # Non-ASCII payload or signature must return (False, None), never crash
        non_ascii_payload = dict(env)
        non_ascii_payload["payload"] = "éééé"
        assert verify_dsse_envelope(non_ascii_payload, signing_key="clé-secrète") == (False, None)

        non_ascii_sig = copy.deepcopy(env)
        sigs = non_ascii_sig["signatures"]
        assert isinstance(sigs, list)
        sigs[0]["sig"] = "éééé"
        assert verify_dsse_envelope(non_ascii_sig, signing_key="clé-secrète") == (False, None)

        # Missing signatures list
        no_sigs = dict(env)
        no_sigs["signatures"] = []
        assert verify_dsse_envelope(no_sigs, signing_key="clé-secrète") == (False, None)


class TestDsseEnvelopeValidation:
    @pytest.fixture()
    def env(self) -> dict[str, object]:
        return sign_dsse_envelope(to_intoto_statement(_sample_attestation()), signing_key="test-key")

    def test_invalid_base64_character_in_signed_payload(self, env: dict[str, object]) -> None:
        # A permissive decoder would discard the character and recover the signed bytes.
        env["payload"] = f"!{env['payload']}"
        assert verify_dsse_envelope(env, signing_key="test-key") == (False, None)

    def test_wrong_payload_type_even_with_matching_mac(self, env: dict[str, object]) -> None:
        payload = env["payload"]
        assert isinstance(payload, str)
        env["payloadType"] = "application/json"
        pae = dsse_pae("application/json", base64.b64decode(payload))
        mac = hmac.digest(b"test-key", pae, "sha256")
        env["signatures"] = [{"sig": base64.b64encode(mac).decode("ascii")}]
        assert verify_dsse_envelope(env, signing_key=b"test-key") == (False, None)

    @pytest.mark.parametrize("keep_valid", [False, True])
    def test_truncated_signature_with_valid_base64(self, env: dict[str, object], keep_valid: bool) -> None:
        sigs = env["signatures"]
        assert isinstance(sigs, list)
        mac = base64.b64decode(sigs[0]["sig"])
        if keep_valid:
            sigs.append(sigs[0].copy())
        sigs[-1]["sig"] = base64.b64encode(mac[:-1]).decode("ascii")
        assert verify_dsse_envelope(env, signing_key="test-key") == (False, None)

    @pytest.mark.parametrize("location", ["envelope", "signature", "trailing-signature"])
    def test_unknown_fields_rejected(self, env: dict[str, object], location: str) -> None:
        sigs = env["signatures"]
        assert isinstance(sigs, list)
        if location == "envelope":
            env["extra"] = True
        elif location == "signature":
            sigs[0]["extra"] = True
        else:
            sigs.append({**sigs[0], "extra": True})
        assert verify_dsse_envelope(env, signing_key="test-key") == (False, None)

    @pytest.mark.parametrize("entry", [None, {}, {"sig": "!"}])
    def test_malformed_entry_after_valid_signature(self, env: dict[str, object], entry: object) -> None:
        sigs = env["signatures"]
        assert isinstance(sigs, list)
        sigs.append(entry)
        assert verify_dsse_envelope(env, signing_key="test-key") == (False, None)

    @pytest.mark.parametrize("key_id", [1, "a" * 129])
    def test_invalid_key_id(self, env: dict[str, object], key_id: object) -> None:
        sigs = env["signatures"]
        assert isinstance(sigs, list)
        sigs[0]["keyid"] = key_id
        assert verify_dsse_envelope(env, signing_key="test-key") == (False, None)

    def test_multiple_signatures_with_optional_keyid(self) -> None:
        stmt = to_intoto_statement(_sample_attestation())
        env = sign_dsse_envelope(stmt, signing_key="test-key")
        sigs = env["signatures"]
        assert isinstance(sigs, list)
        del sigs[0]["keyid"]
        sigs.insert(0, {"keyid": "other", "sig": base64.b64encode(bytes(32)).decode("ascii")})
        assert verify_dsse_envelope(env, signing_key="test-key") == (True, stmt)
