"""Spec-compliant in-toto v1 Statement and DSSE envelope exporter & verifier (stdlib-only)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from collections.abc import Mapping

from .evidence import canonical_json
from .signing import Ed25519PrivateKey, Ed25519PublicKey, SigningKey, VerifyKey, hmac_key_bytes, validate_signing_key
from .validation import loads_strict_json

INTOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
AGENT_EVIDENCE_PREDICATE_TYPE = "https://agent-evidence.dev/attestation/v1"
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"

_HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MAX_KEY_ID_LENGTH = 128


def _normalize_signing_key(signing_key: str | bytes) -> bytes:
    if isinstance(signing_key, bytearray):
        signing_key = bytes(signing_key)
    if not isinstance(signing_key, (str, bytes)):
        raise TypeError("signing_key must be str, bytes or an Ed25519 key")
    return hmac_key_bytes(signing_key)


def _dsse_sign(pae: bytes, signing_key: SigningKey) -> bytes:
    validate_signing_key(signing_key)
    if isinstance(signing_key, Ed25519PrivateKey):
        return signing_key.sign(pae)
    return hmac.new(_normalize_signing_key(signing_key), pae, hashlib.sha256).digest()


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Compute exact DSSE v1 Pre-Authentication Encoding (PAE) bytes.

    Format: "DSSEv1 " + LEN(type) + " " + type + " " + LEN(payload) + " " + payload
    where LEN is the decimal byte length.
    """
    if not isinstance(payload_type, str) or not payload_type:
        raise ValueError("payload_type must be a non-empty string")
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("payload must be bytes")
    type_bytes = payload_type.encode("utf-8")
    payload_bytes = bytes(payload)
    return (
        b"DSSEv1 "
        + str(len(type_bytes)).encode("ascii")
        + b" "
        + type_bytes
        + b" "
        + str(len(payload_bytes)).encode("ascii")
        + b" "
        + payload_bytes
    )


def _is_valid_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and bool(_HEX_SHA256.fullmatch(value))


def to_intoto_statement(
    attestation_or_bundle: Mapping[str, object],
    *,
    subject_name: str = "agent-run",
) -> dict[str, object]:
    """Wrap an agent-evidence ReleaseAttestation or EvidenceBundle in an in-toto v1 Statement."""
    if not isinstance(attestation_or_bundle, Mapping):
        raise TypeError("attestation_or_bundle must be a mapping")
    if not isinstance(subject_name, str) or not subject_name.strip():
        raise ValueError("subject_name must be a non-empty string")
    cleaned_subject = subject_name.strip()

    canonical_predicate_text = canonical_json(dict(attestation_or_bundle))
    predicate: dict[str, object] = json.loads(canonical_predicate_text)

    primary_digest = predicate.get("attestation_hash")
    if not _is_valid_sha256_hex(primary_digest):
        primary_digest = predicate.get("manifest_hash")
    if not _is_valid_sha256_hex(primary_digest):
        primary_digest = hashlib.sha256(canonical_predicate_text.encode("utf-8")).hexdigest()

    subjects: list[dict[str, object]] = [
        {
            "name": cleaned_subject,
            "digest": {"sha256": primary_digest},
        }
    ]

    inputs = predicate.get("inputs")
    if isinstance(inputs, Mapping):
        for key in sorted(inputs.keys()):
            digest = inputs[key]
            if isinstance(key, str) and key.strip() and _is_valid_sha256_hex(digest):
                subjects.append(
                    {
                        "name": f"{cleaned_subject}:{key.strip()}",
                        "digest": {"sha256": digest},
                    }
                )

    return {
        "_type": INTOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": AGENT_EVIDENCE_PREDICATE_TYPE,
        "predicate": predicate,
    }


def sign_dsse_envelope(
    statement: Mapping[str, object],
    *,
    signing_key: SigningKey,
    key_id: str = "",
) -> dict[str, object]:
    """Sign an in-toto Statement into a DSSE envelope over PAE.

    An ``Ed25519PrivateKey`` gives a standard Ed25519 DSSE signature any in-toto verifier can
    check with the public key; a str/bytes key gives HMAC-SHA256 (shared-secret only).
    """
    if not isinstance(statement, Mapping):
        raise TypeError("statement must be a mapping")
    if not isinstance(key_id, str):
        raise TypeError("key_id must be a string")
    if len(key_id) > _MAX_KEY_ID_LENGTH:
        raise ValueError(f"key_id exceeds maximum length ({_MAX_KEY_ID_LENGTH})")

    validate_signing_key(signing_key)
    payload_bytes = canonical_json(dict(statement)).encode("utf-8")
    payload_b64 = base64.b64encode(payload_bytes).decode("ascii")

    pae = dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes)
    sig_b64 = base64.b64encode(_dsse_sign(pae, signing_key)).decode("ascii")

    return {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": payload_b64,
        "signatures": [
            {
                "keyid": key_id,
                "sig": sig_b64,
            }
        ],
    }


def verify_dsse_envelope(
    envelope: Mapping[str, object],
    *,
    signing_key: VerifyKey,
) -> tuple[bool, dict[str, object] | None]:
    """Verify a DSSE envelope signature and return (valid, decoded_statement).

    The key type decides the algorithm: an Ed25519 key checks Ed25519 signatures, a str/bytes
    key checks HMAC-SHA256. Reject unknown envelope or signature fields and malformed
    entries with (False, None), even if another signature matches.
    """
    if not isinstance(envelope, Mapping) or envelope.keys() != {"payloadType", "payload", "signatures"}:
        return False, None

    public: Ed25519PublicKey | None = None
    key_bytes = b""
    if isinstance(signing_key, (Ed25519PrivateKey, Ed25519PublicKey)):
        public = signing_key.public_key() if isinstance(signing_key, Ed25519PrivateKey) else signing_key
    else:
        try:
            key_bytes = _normalize_signing_key(signing_key)
        except (TypeError, ValueError):
            return False, None

    payload_type = envelope.get("payloadType")
    if not isinstance(payload_type, str) or payload_type != DSSE_PAYLOAD_TYPE:
        return False, None

    payload_b64 = envelope.get("payload")
    if not isinstance(payload_b64, str) or not payload_b64 or not payload_b64.isascii():
        return False, None

    try:
        payload_bytes = base64.b64decode(payload_b64.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        return False, None

    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        return False, None

    pae = dsse_pae(payload_type, payload_bytes)
    expected_mac = b"" if public is not None else hmac.new(key_bytes, pae, hashlib.sha256).digest()
    matched = False
    for entry in signatures:
        if not isinstance(entry, Mapping) or not entry.keys() <= {"sig", "keyid"}:
            return False, None
        key_id = entry.get("keyid", "")
        if not isinstance(key_id, str) or len(key_id) > _MAX_KEY_ID_LENGTH:
            return False, None
        sig_b64 = entry.get("sig")
        if not isinstance(sig_b64, str) or not sig_b64 or not sig_b64.isascii():
            return False, None
        try:
            sig_bytes = base64.b64decode(sig_b64.encode("ascii"), validate=True)
        except (binascii.Error, ValueError):
            return False, None
        # Allow mixed HMAC-SHA256 and Ed25519 signatures, but not truncated entries.
        if len(sig_bytes) not in (hashlib.sha256().digest_size, 64):
            return False, None
        if matched:
            continue
        if public is not None:
            matched = len(sig_bytes) == 64 and public.verify(pae, sig_bytes)
        else:
            matched = hmac.compare_digest(sig_bytes, expected_mac)

    if not matched:
        return False, None

    try:
        decoded = loads_strict_json(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return False, None

    if not isinstance(decoded, dict):
        return False, None

    return True, decoded
