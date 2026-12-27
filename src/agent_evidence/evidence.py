"""Tamper-evident evidence bundle compilation and verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict
from datetime import datetime, timezone

from ._version import __version__
from .anomaly import fit_profile, score_runs
from .checks import AuditPolicy, run_checks
from .errors import InsufficientBaselineError
from .schema import NormalizedEvent
from .signing import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
    SigningKey,
    VerifyKey,
    algorithm_for,
    hmac_key_bytes,
    sign_bytes,
    validate_signing_key,
    verify_bytes,
)

SCHEMA_VERSION = "agent-evidence-1.0"
ATTESTATION_SCHEMA_VERSION = "agent-evidence-attestation-1.0"

_REQUIRED_BUNDLE_FIELDS: frozenset[str] = frozenset(
    {
        "schema_version",
        "input_hash",
        "policy_hash",
        "baseline_hash",
        "run_ids",
        "event_count",
        "coverage",
        "findings",
        "anomaly",
        "manifest_hash",
    }
)
TOOL_NAME = "agent-evidence"
# Inputs whose exact file bytes an attestation binds (SHA-256 hex, or None when not supplied).
ATTESTATION_INPUT_KEYS: tuple[str, ...] = (
    "trace",
    "baseline",
    "policy",
    "claims_manifest",
    "factual_claims_manifest",
    "response_manifest",
)
_MAX_KEY_ID_LENGTH = 128
# Who computed and signed the decision. "local" = a caller that chose its own inputs (CLI, CI,
# Python API); "mcp-server" = the MCP server on behalf of the calling agent, which chose the
# input paths, so verifiers must re-hash every bound input before trusting an ALLOW.
ATTESTATION_ISSUERS: tuple[str, ...] = ("local", "mcp-server")
_REQUIRED_ATTESTATION_FIELDS: frozenset[str] = frozenset(
    {
        "schema_version",
        "tool",
        "inputs",
        "committed_inputs",
        "issuer",
        "status",
        "reason_codes",
        "trace_manifest_hash",
        "trace_hash",
        "claims_hash",
        "factual_claims_hash",
        "safe_response_hash",
        "attestation_hash",
    }
)
_VALID_DECISION_STATUSES: frozenset[str] = frozenset({"ALLOW", "REVIEW", "BLOCK"})


def _jcs_format_float(value: float) -> str:
    """Format a finite IEEE-754 float per RFC 8785 (JCS) / ECMAScript Number::toString(10)."""
    if math.isnan(value) or math.isinf(value):
        raise ValueError("canonical JSON does not allow NaN or Infinity")
    if value == 0.0:
        return "0"
    sign = "-" if value < 0 else ""
    magnitude = abs(float(value))
    mantissa, _, exp_str = repr(magnitude).lower().partition("e")
    exp = int(exp_str) if exp_str else 0
    int_part, _, frac_part = mantissa.partition(".")
    digits = (int_part + frac_part).lstrip("0")
    significant = digits.rstrip("0")
    trailing = len(digits) - len(significant)
    k = len(significant)
    n = exp - len(frac_part) + trailing + k

    if k <= n <= 21:
        return sign + significant + ("0" * (n - k))
    if 0 < n <= 21:
        return f"{sign}{significant[:n]}.{significant[n:]}"
    if -6 < n <= 0:
        return f"{sign}0.{'0' * (-n)}{significant}"
    exp_val = n - 1
    exp_sign = "+" if exp_val >= 0 else "-"
    if k == 1:
        return f"{sign}{significant}e{exp_sign}{abs(exp_val)}"
    return f"{sign}{significant[0]}.{significant[1:]}e{exp_sign}{abs(exp_val)}"


def _jcs_dumps(value: object) -> str:
    """Recursively serialize a JSON-compatible value per RFC 8785 (JCS)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return json.dumps(value)
    if isinstance(value, float):
        return _jcs_format_float(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, Mapping):
        for key in value:
            if not isinstance(key, str):
                raise TypeError("canonical JSON object keys must be strings")
        items = sorted(value.items(), key=lambda pair: pair[0].encode("utf-16-be"))
        inner = ",".join(f"{json.dumps(key, ensure_ascii=False)}:{_jcs_dumps(item)}" for key, item in items)
        return "{" + inner + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_dumps(item) for item in value) + "]"
    return json.dumps(value, ensure_ascii=False, allow_nan=False)


def canonical_json(value: object) -> str:
    """Serialize a value into RFC 8785 (JCS) canonical JSON (ECMAScript numbers, UTF-16BE sorted keys)."""
    return _jcs_dumps(value)


def _legacy_normalize(value: object) -> object:
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError("canonical JSON does not allow NaN or Infinity")
        return 0 if value == 0.0 and math.copysign(1.0, value) < 0 else value
    if isinstance(value, Mapping):
        if not all(isinstance(key, str) for key in value):
            raise TypeError("canonical JSON object keys must be strings")
        ordered = sorted(value.items(), key=lambda pair: pair[0].encode("utf-16-be"))
        return {key: _legacy_normalize(item) for key, item in ordered}
    if isinstance(value, (list, tuple)):
        return [_legacy_normalize(item) for item in value]
    return value


def _legacy_canonical_json(value: object) -> str:
    """Canonical JSON as written by v1.0.0, which kept Python float formatting (``0.0``, ``1e-07``).

    Verification only: v1.0.1 changed the number format without a new schema version, so artifacts
    issued by v1.0.0 can only be checked against this form. New artifacts never use it.
    """
    return json.dumps(_legacy_normalize(value), separators=(",", ":"), ensure_ascii=False, allow_nan=False)


# Forms accepted when verifying schema 1.0 artifacts, current one first. Both are
# deterministic encodings of the same parsed content, so accepting either proves the same thing.
_VERIFY_CANONICALIZERS: tuple[Callable[[object], str], ...] = (canonical_json, _legacy_canonical_json)


def _matching_canonicalizer(value: object, digest: object) -> Callable[[object], str] | None:
    """The canonical form whose SHA-256 over ``value`` is ``digest``, or None."""
    if not isinstance(digest, str) or not _HEX_DIGEST.fullmatch(digest):
        return None
    for canonicalize in _VERIFY_CANONICALIZERS:
        try:
            actual = hashlib.sha256(canonicalize(value).encode("utf-8")).hexdigest()
        except (TypeError, ValueError, RecursionError):
            return None
        if hmac.compare_digest(actual, digest):
            return canonicalize
    return None


def section_matches(value: object, digest: object) -> bool:
    """True when ``digest`` is the bound hash of a result section (None binds only None)."""
    if value is None or digest is None:
        return value is None and digest is None
    return _matching_canonicalizer(value, digest) is not None


def _hash(value: object) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def section_hash(value: object) -> str | None:
    """SHA-256 of a result section's canonical JSON, as bound into attestations (None stays None)."""
    return None if value is None else _hash(value)


# Hashes and HMACs are compared with hmac.compare_digest, which raises TypeError on non-ASCII
# str input; validating the hex shape first keeps crafted manifests a clean False, not a crash.
_HEX_DIGEST = re.compile(r"[0-9a-f]{64}")
_COMMIT_SHA = re.compile(r"[0-9a-f]{7,64}")


def _sign_value(value: object, signing_key: SigningKey) -> dict[str, object]:
    """Signature block over the canonical JSON of ``value`` (algorithm fixed by the key type)."""
    return {
        "algorithm": algorithm_for(signing_key),
        "value": sign_bytes(canonical_json(value).encode("utf-8"), signing_key),
    }


def _valid_verify_key(key: object) -> bool:
    if isinstance(key, (Ed25519PublicKey, Ed25519PrivateKey)):
        return True
    if isinstance(key, (str, bytes)):
        try:
            hmac_key_bytes(key)
        except ValueError:
            return False
        return True
    return False


def _signature_matches(
    unsigned: Mapping[str, object], sig: object, key: VerifyKey, canonicalize: Callable[[object], str]
) -> bool:
    if not isinstance(sig, Mapping):
        return False
    try:
        message = canonicalize(unsigned).encode("utf-8")
    except (TypeError, ValueError):
        return False
    return verify_bytes(message, sig.get("algorithm"), sig.get("value"), key)


def compile_evidence(
    events: Sequence[NormalizedEvent],
    policy: AuditPolicy,
    baseline_runs: Mapping[str, Sequence[NormalizedEvent]],
    *,
    signing_key: SigningKey | None = None,
) -> dict[str, object]:
    """Compile a deterministic, tamper-evident evidence bundle from normalized events.

    ``signing_key`` is an HMAC secret (str/bytes) or an ``Ed25519PrivateKey``.
    """
    if signing_key is not None:
        validate_signing_key(signing_key)
    sorted_events = sorted(events, key=lambda item: (item.run_id, item.sequence))
    normalized_events = [asdict(event) for event in sorted_events]
    normalized_baseline = {
        run_id: [asdict(event) for event in sorted(run_events, key=lambda item: (item.run_id, item.sequence))]
        for run_id, run_events in sorted(baseline_runs.items())
    }
    findings = [asdict(finding) for finding in run_checks(sorted_events, policy)]
    coverage: dict[str, str] = {"deterministic_checks": "complete", "anomaly": "complete"}
    if not sorted_events:
        coverage["deterministic_checks"] = "empty_trace"

    try:
        profile = fit_profile(baseline_runs)
        aggregate, per_run = score_runs(sorted_events, profile)
        anomaly: dict[str, object] = {
            "enabled": True,
            "profile_run_count": profile.run_count,
            "score": aggregate.score,
            "contributions": dict(aggregate.contributions),
            "features": dict(aggregate.features),
            "per_run": {
                run_id: {
                    "score": result.score,
                    "contributions": dict(result.contributions),
                    "features": dict(result.features),
                }
                for run_id, result in sorted(per_run.items())
            },
        }
    except InsufficientBaselineError:
        coverage["anomaly"] = "insufficient_baseline"
        anomaly = {"enabled": False, "score": None, "contributions": {}, "features": {}, "per_run": {}}

    bundle: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "input_hash": _hash(normalized_events),
        "policy_hash": _hash(policy.to_canonical_dict()),
        "baseline_hash": _hash(normalized_baseline),
        "run_ids": sorted({event.run_id for event in sorted_events}),
        "event_count": len(sorted_events),
        "coverage": coverage,
        "findings": findings,
        "anomaly": anomaly,
    }
    bundle["manifest_hash"] = _hash(bundle)
    if signing_key is not None:
        unsigned = {key: value for key, value in bundle.items() if key != "signature"}
        bundle["signature"] = _sign_value(unsigned, signing_key)
    return bundle


def verify_manifest(
    bundle: Mapping[str, object],
    *,
    signing_key: VerifyKey | None = None,
) -> bool:
    """Verify structural completeness, manifest_hash integrity, and optional signature.

    ``signing_key`` is the HMAC secret or the signer's ``Ed25519PublicKey``; its type decides
    which algorithm the signature must use. Without it this only detects accidental corruption:
    anyone can recompute an unkeyed SHA-256. Pass the key whenever the bundle crossed a trust
    boundary.
    """
    if signing_key is not None and not _valid_verify_key(signing_key):
        return False
    if not isinstance(bundle, Mapping):
        return False
    if not _REQUIRED_BUNDLE_FIELDS.issubset(bundle.keys()):
        return False
    if bundle.get("schema_version") != SCHEMA_VERSION:
        return False
    supplied_hash = bundle.get("manifest_hash")
    if not isinstance(supplied_hash, str) or not _HEX_DIGEST.fullmatch(supplied_hash):
        return False
    if not isinstance(bundle.get("findings"), list) or not isinstance(bundle.get("coverage"), Mapping):
        return False
    event_count = bundle.get("event_count")
    if not isinstance(event_count, int) or isinstance(event_count, bool) or event_count < 0:
        return False

    without_integrity = {
        key: value
        for key, value in bundle.items()
        if key not in {"manifest_hash", "signature"}
    }
    canonicalize = _matching_canonicalizer(without_integrity, supplied_hash)
    if canonicalize is None:
        return False

    if signing_key is not None:
        sig = bundle.get("signature")
        if not isinstance(sig, Mapping) or not set(sig).issubset({"algorithm", "value"}):
            return False
        unsigned = {key: value for key, value in bundle.items() if key != "signature"}
        if not _signature_matches(unsigned, sig, signing_key, canonicalize):
            return False

    return True


def _signature_block(unsigned: Mapping[str, object], signing_key: SigningKey, key_id: str | None) -> dict[str, object]:
    block = _sign_value(unsigned, signing_key)
    signature: dict[str, object] = {"algorithm": block["algorithm"]}
    if key_id is not None:
        # Like DSSE "keyid": an unauthenticated lookup hint. A wrong key_id only selects a key
        # that then fails the signature check; it can never make a forged envelope verify.
        signature["key_id"] = key_id
    signature["value"] = block["value"]
    return signature


def _validate_key_id(key_id: object) -> str:
    if not isinstance(key_id, str) or not key_id.strip() or len(key_id) > _MAX_KEY_ID_LENGTH:
        raise ValueError(f"key_id must be a non-empty string of at most {_MAX_KEY_ID_LENGTH} characters")
    return key_id


def _parse_iso_utc(value: object) -> datetime | None:
    """Parse a timezone-aware ISO-8601 timestamp string into UTC, or return None."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def is_attestation_expired(
    attestation: Mapping[str, object],
    *,
    now: datetime | None = None,
) -> bool:
    """Return True if ``expires_at`` is present and either malformed or at/before ``now``."""
    if "expires_at" not in attestation:
        return False
    expires_at = _parse_iso_utc(attestation.get("expires_at"))
    if expires_at is None:
        return True
    current = now if now is not None else datetime.now(timezone.utc)
    current = current.replace(tzinfo=timezone.utc) if current.tzinfo is None else current.astimezone(timezone.utc)
    return current >= expires_at


def _normalize_repo(value: object) -> str:
    if not isinstance(value, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("repo must be a non-empty string")
    text = value.strip()
    if not text:
        raise ValueError("repo must be a non-empty string")
    text = text.rstrip("/")
    if text.lower().endswith(".git"):
        text = text[:-4].rstrip("/")
    if not text:
        raise ValueError("repo must be a non-empty string")
    return text.lower()


def _validate_commit_sha(value: object) -> str:
    if not isinstance(value, str) or not _COMMIT_SHA.fullmatch(value):
        raise ValueError("commit_sha must be a lowercase hex string (7-64 chars)")
    return value


def _repo_matches(attestation: Mapping[str, object], expected_repo: str) -> bool:
    try:
        expected = _normalize_repo(expected_repo)
        recorded = _normalize_repo(attestation.get("repo"))
    except ValueError:
        return False
    return hmac.compare_digest(recorded, expected)


def _commit_matches(attestation: Mapping[str, object], expected_commit_sha: str) -> bool:
    if not isinstance(expected_commit_sha, str) or not _COMMIT_SHA.fullmatch(expected_commit_sha):
        return False
    recorded = attestation.get("commit_sha")
    if not isinstance(recorded, str) or not _COMMIT_SHA.fullmatch(recorded):
        return False
    return hmac.compare_digest(recorded, expected_commit_sha)


def compile_attestation(
    decision: Mapping[str, object],
    safe_response: Mapping[str, object] | None = None,
    *,
    inputs: Mapping[str, str | None] | None = None,
    signing_key: SigningKey | None = None,
    key_id: str | None = None,
    issuer: str = "local",
    committed_inputs: Sequence[str] = (),
    issued_at: str | None = None,
    expires_at: str | None = None,
    repo: str | None = None,
    commit_sha: str | None = None,
) -> dict[str, object]:
    """Compile a tamper-evident release attestation.

    The envelope binds the decision (status, reason codes, per-check result hashes, rendered
    response hash) to the SHA-256 of the exact input file bytes it was computed from
    (``inputs``, keyed by ``ATTESTATION_INPUT_KEYS``; ``None`` for inputs not supplied) and to
    the producing tool version, so an offline verifier holding the same files can re-check
    them with nothing more than ``sha256sum``.

    ``committed_inputs`` names the inputs whose bytes the caller pinned in advance (an input
    commitment) and the gate found unchanged; each must also be bound in ``inputs``.
    """
    if issuer not in ATTESTATION_ISSUERS:
        raise ValueError(f"unknown attestation issuer: {issuer}")
    if signing_key is not None:
        validate_signing_key(signing_key)
    if key_id is not None:
        _validate_key_id(key_id)
        if signing_key is None:
            raise ValueError("key_id requires signing_key")
    parsed_issued: datetime | None = None
    if issued_at is not None:
        parsed_issued = _parse_iso_utc(issued_at)
        if parsed_issued is None:
            raise ValueError("issued_at must be a timezone-aware ISO-8601 UTC timestamp")
    parsed_expires: datetime | None = None
    if expires_at is not None:
        parsed_expires = _parse_iso_utc(expires_at)
        if parsed_expires is None:
            raise ValueError("expires_at must be a timezone-aware ISO-8601 UTC timestamp")
    if parsed_issued is not None and parsed_expires is not None and parsed_issued > parsed_expires:
        raise ValueError("issued_at must not be after expires_at")
    normalized_repo = _normalize_repo(repo) if repo is not None else None
    validated_commit_sha = _validate_commit_sha(commit_sha) if commit_sha is not None else None
    input_digests: dict[str, str | None] = {key: None for key in ATTESTATION_INPUT_KEYS}
    for key, digest in (inputs or {}).items():
        if key not in input_digests:
            raise ValueError(f"unknown attestation input: {key}")
        if digest is not None and not _HEX_DIGEST.fullmatch(digest):
            raise ValueError(f"attestation input {key} must be a lowercase SHA-256 hex digest")
        input_digests[key] = digest
    committed = sorted(set(committed_inputs))
    for key in committed:
        if key not in input_digests or input_digests[key] is None:
            raise ValueError(f"committed input {key} is not bound in the attestation inputs")

    status = str(decision.get("status", "REVIEW"))
    if status not in _VALID_DECISION_STATUSES:
        status = "REVIEW"
    raw_reasons = decision.get("reason_codes")
    reason_codes = [str(item) for item in raw_reasons] if isinstance(raw_reasons, list) else []

    trace_section = decision.get("trace")
    trace_manifest_hash: str | None = None
    if isinstance(trace_section, Mapping):
        ev = trace_section.get("evidence")
        if isinstance(ev, Mapping) and isinstance(ev.get("manifest_hash"), str):
            trace_manifest_hash = ev["manifest_hash"]

    claims_section = decision.get("claims")
    factual_section = decision.get("factual_claims")

    envelope: dict[str, object] = {
        "schema_version": ATTESTATION_SCHEMA_VERSION,
        "tool": {"name": TOOL_NAME, "version": __version__},
        "issuer": issuer,
        "status": status,
        "reason_codes": reason_codes,
        "inputs": input_digests,
        "committed_inputs": committed,
        "trace_manifest_hash": trace_manifest_hash,
        "trace_hash": section_hash(trace_section),
        "claims_hash": _hash(claims_section) if claims_section is not None else None,
        "factual_claims_hash": _hash(factual_section) if factual_section is not None else None,
        "safe_response_hash": _hash(safe_response) if safe_response is not None else None,
    }
    if issued_at is not None:
        envelope["issued_at"] = issued_at
    if expires_at is not None:
        envelope["expires_at"] = expires_at
    if normalized_repo is not None:
        envelope["repo"] = normalized_repo
    if validated_commit_sha is not None:
        envelope["commit_sha"] = validated_commit_sha
    if status == "ALLOW" and not _binds_evidence(envelope):
        # An ALLOW that binds no trace or claims would look like proof while proving nothing.
        envelope["status"] = "REVIEW"
        envelope["reason_codes"] = [*reason_codes, UNBOUND_ALLOW_REASON]
    envelope["attestation_hash"] = _hash(envelope)
    if signing_key is not None:
        envelope["signature"] = _signature_block(envelope, signing_key, key_id)
    return envelope


UNBOUND_ALLOW_REASON = "ALLOW_WITHOUT_BOUND_EVIDENCE"


def _binds_evidence(attestation: Mapping[str, object]) -> bool:
    """True when the attestation pins the trace bytes, the audit and the claims it judged."""
    inputs = attestation.get("inputs")
    return (
        isinstance(inputs, Mapping)
        and inputs.get("trace") is not None
        and inputs.get("claims_manifest") is not None
        and attestation.get("trace_hash") is not None
        and attestation.get("trace_manifest_hash") is not None
        and attestation.get("claims_hash") is not None
    )


def _is_optional_digest(value: object) -> bool:
    return value is None or (isinstance(value, str) and _HEX_DIGEST.fullmatch(value) is not None)


def _valid_attestation_structure(attestation: Mapping[str, object]) -> bool:
    if not _REQUIRED_ATTESTATION_FIELDS.issubset(attestation.keys()):
        return False
    if attestation.get("schema_version") != ATTESTATION_SCHEMA_VERSION:
        return False
    if attestation.get("status") not in _VALID_DECISION_STATUSES:
        return False
    if attestation.get("issuer") not in ATTESTATION_ISSUERS:
        return False
    if not isinstance(attestation.get("reason_codes"), list):
        return False
    tool = attestation.get("tool")
    if (
        not isinstance(tool, Mapping)
        or set(tool) != {"name", "version"}
        or tool.get("name") != TOOL_NAME
        or not isinstance(tool.get("version"), str)
        or not tool.get("version")
    ):
        return False
    inputs = attestation.get("inputs")
    if not isinstance(inputs, Mapping) or set(inputs) != set(ATTESTATION_INPUT_KEYS):
        return False
    committed = attestation.get("committed_inputs")
    if (
        not isinstance(committed, list)
        or committed != sorted(set(committed))
        or any(not isinstance(key, str) or key not in inputs or inputs[key] is None for key in committed)
    ):
        return False
    if attestation.get("status") == "ALLOW" and not _binds_evidence(attestation):
        return False
    parsed_issued: datetime | None = None
    if "issued_at" in attestation:
        parsed_issued = _parse_iso_utc(attestation.get("issued_at"))
        if parsed_issued is None:
            return False
    parsed_expires: datetime | None = None
    if "expires_at" in attestation:
        parsed_expires = _parse_iso_utc(attestation.get("expires_at"))
        if parsed_expires is None:
            return False
    if parsed_issued is not None and parsed_expires is not None and parsed_issued > parsed_expires:
        return False
    if "repo" in attestation:
        try:
            _normalize_repo(attestation.get("repo"))
        except ValueError:
            return False
    if "commit_sha" in attestation:
        raw_sha = attestation.get("commit_sha")
        if not isinstance(raw_sha, str) or not _COMMIT_SHA.fullmatch(raw_sha):
            return False
    hash_fields = ("trace_manifest_hash", "trace_hash", "claims_hash", "factual_claims_hash", "safe_response_hash")
    return all(_is_optional_digest(inputs[key]) for key in ATTESTATION_INPUT_KEYS) and all(
        _is_optional_digest(attestation.get(field)) for field in hash_fields
    )


def verify_attestation(
    attestation: Mapping[str, object],
    *,
    signing_key: VerifyKey | None = None,
    expected_inputs: Mapping[str, str] | None = None,
    expected_repo: str | None = None,
    expected_commit_sha: str | None = None,
    now: datetime | None = None,
    check_expiry: bool = True,
) -> bool:
    """Verify structure, attestation_hash integrity, optional signature and input digests.

    ``signing_key`` is the HMAC secret or the signer's ``Ed25519PublicKey``; its type, not the
    attestation, decides the signature algorithm.

    ``expected_inputs`` maps input names to SHA-256 digests the verifier computed itself; each
    must match the attested digest exactly (an input the attestation did not cover fails).
    Without ``signing_key`` only accidental corruption is detected.
    """
    if not isinstance(attestation, Mapping) or not _valid_attestation_structure(attestation):
        return False
    supplied_hash = attestation.get("attestation_hash")
    if not isinstance(supplied_hash, str) or not _HEX_DIGEST.fullmatch(supplied_hash):
        return False

    without_integrity = {
        key: value
        for key, value in attestation.items()
        if key not in {"attestation_hash", "signature"}
    }
    canonicalize = _matching_canonicalizer(without_integrity, supplied_hash)
    if canonicalize is None:
        return False

    if signing_key is not None:
        if not _valid_verify_key(signing_key):
            return False
        sig = attestation.get("signature")
        if not isinstance(sig, Mapping) or not set(sig).issubset({"algorithm", "key_id", "value"}):
            return False
        if "key_id" in sig:
            try:
                _validate_key_id(sig["key_id"])
            except ValueError:
                return False
        unsigned = {key: value for key, value in attestation.items() if key != "signature"}
        if not _signature_matches(unsigned, sig, signing_key, canonicalize):
            return False

    if expected_inputs is not None:
        attested = attestation["inputs"]
        if not isinstance(attested, Mapping):
            return False
        for key, digest in expected_inputs.items():
            if key not in attested or not isinstance(digest, str) or not _HEX_DIGEST.fullmatch(digest):
                return False
            recorded = attested[key]
            if not isinstance(recorded, str) or not hmac.compare_digest(recorded, digest):
                return False

    if expected_repo is not None and not _repo_matches(attestation, expected_repo):
        return False
    if expected_commit_sha is not None and not _commit_matches(attestation, expected_commit_sha):
        return False

    return not (check_expiry and is_attestation_expired(attestation, now=now))
