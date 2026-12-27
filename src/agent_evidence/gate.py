"""Zero-dependency fail-closed release gate orchestration."""

from __future__ import annotations

import hashlib
import json
import math
import os
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from .checks import AuditPolicy
from .claims import check_claims_file
from .commitment import (
    INPUT_COMMITMENT_MISMATCH_REASON,
    INPUTS_NOT_COMMITTED_REASON,
    REQUIRED_COMMITTED_INPUTS,
    InputCommitment,
    check_commitment,
    coerce_commitment,
)
from .consensus import apply_secondary_labels
from .errors import (
    AgentEvidenceError,
    FactualClaimValidationError,
    PathSecurityError,
    PolicyValidationError,
    ResponseManifestError,
    SecondaryVerifierError,
)
from .evidence import (
    _commit_matches,
    _repo_matches,
    compile_attestation,
    is_attestation_expired,
    section_matches,
    verify_attestation,
    verify_manifest,
)
from .factual_verifier import NliBackend, TransformerNliBackend, verify_factual_claims
from .normalizer import load_jsonl, parse_jsonl
from .response_renderer import render_verified_response
from .schema import NormalizedEvent
from .secondary_verifier import GrokCliVerifier, OpenAICompatibleVerifier, ReviewItem, SecondaryVerifier
from .service import audit_events, audit_trace
from .signing import SigningKey, VerifyKey
from .validation import (
    DEFAULT_MAX_FILE_BYTES,
    loads_strict_json,
    resolve_safe_path,
    safe_read_bytes,
    safe_read_text,
)


def _effective_roots(allowed_roots: Sequence[str | Path] | None) -> list[Path] | None:
    if allowed_roots is not None:
        return [Path(root) for root in allowed_roots]
    env_root = os.environ.get("AGENT_EVIDENCE_ROOT", "").strip()
    if env_root:
        return [Path(env_root)]
    return None


INPUTS_CHANGED_REASON = "INPUTS_CHANGED_DURING_VERIFICATION"
SIGNATURE_NOT_VERIFIED_REASON = "SIGNATURE_NOT_VERIFIED"
ANOMALY_THRESHOLD_EXCEEDED_REASON = "ANOMALY_THRESHOLD_EXCEEDED"
ATTESTATION_EXPIRED_REASON = "ATTESTATION_EXPIRED"
SIGNATURE_REQUIRED_REASON = "SIGNATURE_REQUIRED"
REPO_MISMATCH_REASON = "REPO_MISMATCH"
COMMIT_MISMATCH_REASON = "COMMIT_MISMATCH"


def _expiry_window(ttl_seconds: int | None) -> tuple[str | None, str | None]:
    if ttl_seconds is None:
        return None, None
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be a positive integer")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    expires = now + timedelta(seconds=ttl_seconds)
    return (
        now.isoformat().replace("+00:00", "Z"),
        expires.isoformat().replace("+00:00", "Z"),
    )


def _policy_anomaly_threshold(policy_path: str | Path, roots: Sequence[str | Path] | None) -> float | None:
    content = safe_read_text(policy_path, allowed_roots=roots, max_bytes=DEFAULT_MAX_FILE_BYTES)
    try:
        raw = loads_strict_json(content)
    except (json.JSONDecodeError, ValueError) as exc:
        raise PolicyValidationError("policy file contains invalid JSON") from exc
    policy = AuditPolicy.from_mapping(raw)
    threshold = policy.anomaly_review_threshold
    if isinstance(threshold, (int, float)) and not isinstance(threshold, bool):
        value = float(threshold)
        if math.isfinite(value) and value > 0.0:
            return value
    return None


def _build_trace_result(
    evidence: dict[str, object],
    policy_path: str | Path,
    roots: Sequence[str | Path] | None,
) -> dict[str, Any]:
    status = _trace_status(evidence)
    anomaly_exceeded = False
    threshold = _policy_anomaly_threshold(policy_path, roots)
    if threshold is not None and status == "PASS":
        anomaly = evidence.get("anomaly")
        if isinstance(anomaly, Mapping) and anomaly.get("enabled") is True:
            score = anomaly.get("score")
            if isinstance(score, (int, float)) and not isinstance(score, bool):
                score_val = float(score)
                # Strictly greater than (>) matches ANOMALY_THRESHOLD_EXCEEDED semantics.
                if not math.isfinite(score_val) or score_val > threshold:
                    status = "INSUFFICIENT_EVIDENCE"
                    anomaly_exceeded = True
    result: dict[str, Any] = {"status": status, "evidence": evidence}
    if anomaly_exceeded:
        result["anomaly_exceeded"] = True
    return result


def _file_digest(path: str | Path, roots: Sequence[str | Path] | None) -> str | None:
    """SHA-256 of a confined input file's exact bytes, or None if it cannot be read safely."""
    try:
        resolved = resolve_safe_path(path, allowed_roots=roots)
        if not resolved.is_file() or resolved.stat().st_size > DEFAULT_MAX_FILE_BYTES:
            return None
        return hashlib.sha256(resolved.read_bytes()).hexdigest()
    except (OSError, PathSecurityError):
        return None


def _input_digests(
    paths: Mapping[str, str | Path | None],
    roots: Sequence[str | Path] | None,
) -> dict[str, str | None]:
    return {key: (_file_digest(path, roots) if path else None) for key, path in paths.items()}


def _apply_commitment(
    status: str, reason_codes: list[str], check: Mapping[str, list[str]], require_commitment: bool
) -> str:
    """Pinned inputs that differ force BLOCK; unpinned required inputs cap the decision at REVIEW."""
    if check["mismatched"]:
        if INPUT_COMMITMENT_MISMATCH_REASON not in reason_codes:
            reason_codes.append(INPUT_COMMITMENT_MISMATCH_REASON)
        return "BLOCK"
    if require_commitment and check["missing"]:
        if INPUTS_NOT_COMMITTED_REASON not in reason_codes:
            reason_codes.append(INPUTS_NOT_COMMITTED_REASON)
        return "REVIEW" if status == "ALLOW" else status
    return status


def _downgrade_for_changed_inputs(status: str, reason_codes: list[str]) -> str:
    """Inputs that changed while being verified can never yield ALLOW."""
    if INPUTS_CHANGED_REASON not in reason_codes:
        reason_codes.append(INPUTS_CHANGED_REASON)
    return "BLOCK" if status == "BLOCK" else "REVIEW"


@lru_cache(maxsize=1)
def _get_nli_backend() -> TransformerNliBackend:
    return TransformerNliBackend()


@lru_cache(maxsize=1)
def _get_grok_verifier() -> GrokCliVerifier:
    return GrokCliVerifier()


def _trace_status(evidence: Mapping[str, object]) -> str:
    """Policy findings are hard evidence and outrank a missing or too-small baseline."""
    if evidence.get("findings"):
        return "FAIL"
    coverage = evidence.get("coverage", {})
    if isinstance(coverage, Mapping) and (
        "insufficient_baseline" in coverage.values() or "empty_trace" in coverage.values()
    ):
        return "INSUFFICIENT_EVIDENCE"
    return "PASS"


# Errors that mean an input is malformed, missing or out of bounds. An attacker controls these,
# so they must not downgrade a decision to REVIEW: the gate turns them into BLOCK. Environment
# failures (RuntimeError, e.g. a missing NLI backend, or PermissionError) stay REVIEW.
_INVALID_INPUT_ERRORS: tuple[type[BaseException], ...] = (ValueError, UnicodeError, FileNotFoundError)


def _error_result(exc: BaseException) -> dict[str, Any]:
    return {
        "status": "INSUFFICIENT_EVIDENCE",
        "error": str(exc),
        "invalid_input": isinstance(exc, _INVALID_INPUT_ERRORS),
    }


def _load_trace_once(
    input_path: str | Path, roots: Sequence[str | Path] | None
) -> tuple[list[NormalizedEvent] | None, str | None, BaseException | None]:
    """Read the trace exactly once: (events, sha256 of the bytes judged, error)."""
    try:
        data = safe_read_bytes(input_path, allowed_roots=roots, max_bytes=DEFAULT_MAX_FILE_BYTES)
    except (FileNotFoundError, PathSecurityError, OSError) as exc:
        return None, None, exc
    digest = hashlib.sha256(data).hexdigest()
    try:
        return parse_jsonl(data.decode("utf-8")), digest, None
    except (AgentEvidenceError, ValueError, UnicodeError) as exc:
        return None, digest, exc


def _check_trace_events(
    events: Sequence[NormalizedEvent],
    baseline_path: str,
    policy_path: str,
    roots: Sequence[str | Path] | None,
    signing_key: SigningKey | None,
) -> dict[str, Any]:
    try:
        evidence = audit_events(events, baseline_path, policy_path, allowed_roots=roots, signing_key=signing_key)
        return _build_trace_result(evidence, policy_path, roots)
    except (FileNotFoundError, AgentEvidenceError, ValueError, OSError, UnicodeError, json.JSONDecodeError) as exc:
        return _error_result(exc)


def _claims_status(result: Mapping[str, Any]) -> dict[str, Any]:
    summary = result["summary"]
    claims = result["claims"]
    if not isinstance(summary, dict) or not isinstance(claims, list) or not claims:
        return {"status": "INSUFFICIENT_EVIDENCE", "claim_check": result}
    if summary["contradicted"]:
        status = "FAIL"
    elif summary["unsupported"]:
        status = "INSUFFICIENT_EVIDENCE"
    else:
        status = "PASS"
    return {"status": status, "claim_check": result}


def _check_claims_events(
    events: Sequence[NormalizedEvent], claims_path: str, roots: Sequence[str | Path] | None
) -> dict[str, Any]:
    try:
        result = check_claims_file(claims_path, events, allowed_roots=roots)
    except (FileNotFoundError, AgentEvidenceError, ValueError, OSError, UnicodeError, json.JSONDecodeError) as exc:
        return _error_result(exc)
    return _claims_status(result)


def check_trace(
    input_path: str,
    baseline_path: str,
    policy_path: str,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
    signing_key: SigningKey | None = None,
) -> dict[str, Any]:
    """Validate an agent trace against policy and a healthy baseline."""
    roots = _effective_roots(allowed_roots)
    try:
        evidence = audit_trace(
            input_path,
            baseline_path,
            policy_path,
            allowed_roots=roots,
            signing_key=signing_key,
        )
        return _build_trace_result(evidence, policy_path, roots)
    except (FileNotFoundError, AgentEvidenceError, ValueError, OSError, UnicodeError, json.JSONDecodeError) as exc:
        return _error_result(exc)


def _signature_state(
    artifact: Mapping[str, object],
    hash_ok: bool,
    signing_key: VerifyKey | None,
    keyed_check: Any,
) -> str:
    """One of verified / invalid / absent / not_checked for a hash-checked artifact."""
    has_signature = "signature" in artifact
    if not hash_ok or signing_key is None:
        return "not_checked" if has_signature else "absent"
    if not has_signature:
        return "absent"
    return "verified" if keyed_check() else "invalid"


def _signature_verdict(state: str, signing_key: VerifyKey | None) -> tuple[str, list[str]]:
    """Map a signature state to (status, reason codes) for an artifact whose hash is intact."""
    if state == "invalid":
        return "FAIL", ["SIGNATURE_INVALID"]
    if state == "absent" and signing_key is not None:
        return "FAIL", ["SIGNATURE_MISSING"]
    if state == "not_checked":
        # The hash is intact but the signature was never checked: never an authentic PASS.
        return "REVIEW", [SIGNATURE_NOT_VERIFIED_REASON]
    return "PASS", []


def verify_evidence_manifest(
    bundle_path: str,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
    signing_key: VerifyKey | None = None,
) -> dict[str, object]:
    """Verify an evidence bundle's schema and manifest hash, and report its signature state.

    ``signature`` is ``verified``, ``invalid``, ``absent`` or ``not_checked``. With a key, a
    missing or invalid signature fails; without one, a signed bundle is ``REVIEW``.
    """
    roots = _effective_roots(allowed_roots)
    try:
        content = safe_read_text(bundle_path, allowed_roots=roots, max_bytes=DEFAULT_MAX_FILE_BYTES)
        raw = loads_strict_json(content)
    except (FileNotFoundError, PathSecurityError, OSError, UnicodeError, ValueError) as exc:
        return {"status": "INSUFFICIENT_EVIDENCE", "manifest_valid": False, "error": str(exc)}
    if not isinstance(raw, Mapping):
        return {"status": "FAIL", "manifest_valid": False, "signature": "absent"}
    try:
        hash_ok = verify_manifest(raw)
        state = _signature_state(raw, hash_ok, signing_key, lambda: verify_manifest(raw, signing_key=signing_key))
    except ValueError as exc:
        return {"status": "INSUFFICIENT_EVIDENCE", "manifest_valid": False, "error": str(exc)}
    if not hash_ok:
        return {"status": "FAIL", "manifest_valid": False, "signature": state, "reason_codes": ["MANIFEST_HASH_MISMATCH"]}
    status, reasons = _signature_verdict(state, signing_key)
    result: dict[str, object] = {
        "status": status,
        "manifest_valid": status == "PASS",
        "signature": state,
        # What the bundle itself records: an authentic bundle can still document violations.
        "attested_status": _trace_status(raw),
    }
    if status != "PASS":
        result["hash_valid"] = True
        result["reason_codes"] = reasons
    return result


_GATE_OUTPUT_KEYS = frozenset(
    {"status", "reason_codes", "trace", "claims", "factual_claims", "inputs", "commitment", "attestation"}
)
_RENDER_OUTPUT_KEYS = frozenset({"status", "reason_codes", "decision", "safe_response", "attestation"})
_STATUS_RANK = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}


def _check_attestation(
    attestation: Mapping[str, object],
    signing_key: VerifyKey | None,
    expected_inputs: Mapping[str, str] | None,
) -> tuple[bool, str]:
    hash_ok = verify_attestation(attestation, expected_inputs=expected_inputs, check_expiry=False)
    state = _signature_state(
        attestation,
        hash_ok,
        signing_key,
        lambda: verify_attestation(
            attestation,
            signing_key=signing_key,
            expected_inputs=expected_inputs,
            check_expiry=False,
        ),
    )
    return hash_ok, state


def _bound_section_problems(output: Mapping[str, Any], attestation: Mapping[str, object]) -> list[str]:
    """Problems with the decision sections (trace/claims/factual/inputs) a gate output carries."""
    problems: list[str] = []
    trace = output.get("trace")
    if not section_matches(trace, attestation.get("trace_hash")):
        problems.append("trace section does not match attestation")
    evidence = trace.get("evidence") if isinstance(trace, Mapping) else None
    manifest_hash = evidence.get("manifest_hash") if isinstance(evidence, Mapping) else None
    if manifest_hash != attestation.get("trace_manifest_hash"):
        problems.append("trace manifest_hash does not match attestation")
    if isinstance(evidence, Mapping) and not verify_manifest(evidence):
        problems.append("trace evidence bundle fails its own manifest_hash")
    if not section_matches(output.get("claims"), attestation.get("claims_hash")):
        problems.append("claims section does not match attestation")
    if not section_matches(output.get("factual_claims"), attestation.get("factual_claims_hash")):
        problems.append("factual_claims section does not match attestation")
    inputs = output.get("inputs")
    attested_inputs = attestation.get("inputs")
    if not isinstance(inputs, Mapping) or not isinstance(attested_inputs, Mapping) or any(
        key not in attested_inputs or attested_inputs[key] != value for key, value in inputs.items()
    ):
        problems.append("inputs do not match attestation")
    return problems


def _gate_output_problems(
    output: Mapping[str, Any],
    attestation: Mapping[str, object],
) -> list[str]:
    problems: list[str] = []
    if set(output) != _GATE_OUTPUT_KEYS:
        problems.append("gate output has unexpected or missing top-level fields")
    if output.get("status") != attestation.get("status"):
        problems.append("status does not match attestation")
    if output.get("reason_codes") != attestation.get("reason_codes"):
        problems.append("reason_codes do not match attestation")
    if attestation.get("safe_response_hash") is not None:
        problems.append("gate attestation unexpectedly binds a rendered response")
    commitment = output.get("commitment")
    if not isinstance(commitment, Mapping) or commitment.get("committed") != attestation.get("committed_inputs"):
        problems.append("commitment does not match attestation committed_inputs")
    return problems + _bound_section_problems(output, attestation)


def _render_output_problems(
    output: Mapping[str, Any],
    attestation: Mapping[str, object],
    signing_key: VerifyKey | None,
) -> tuple[list[str], str]:
    """Problems in a full render output, plus the signature state of the inner decision."""
    problems: list[str] = []
    if set(output) != _RENDER_OUTPUT_KEYS:
        problems.append("render output has unexpected or missing top-level fields")
    if output.get("status") != attestation.get("status"):
        problems.append("status does not match attestation")
    if output.get("reason_codes") != attestation.get("reason_codes"):
        problems.append("reason_codes do not match attestation")
    if not section_matches(output.get("safe_response"), attestation.get("safe_response_hash")):
        problems.append("safe_response does not match attestation")
    decision = output.get("decision")
    inner = decision.get("attestation") if isinstance(decision, Mapping) else None
    if not isinstance(decision, Mapping) or not isinstance(inner, Mapping):
        return problems + ["embedded decision or its attestation is missing"], "absent"
    inner_hash_ok, inner_state = _check_attestation(inner, signing_key, None)
    if not inner_hash_ok:
        problems.append("embedded decision attestation fails its hash")
    problems.extend(f"embedded decision: {item}" for item in _gate_output_problems(decision, inner))
    # The outer attestation binds the same decision sections as the inner one.
    problems.extend(f"render: {item}" for item in _bound_section_problems(decision, attestation))
    inner_committed = inner.get("committed_inputs")
    outer_committed = attestation.get("committed_inputs")
    if not isinstance(inner_committed, list) or not isinstance(outer_committed, list) or (
        [key for key in outer_committed if key != "response_manifest"] != inner_committed
    ):
        problems.append("render committed_inputs differ from the embedded decision")
    outer_status, inner_status = output.get("status"), decision.get("status")
    if _STATUS_RANK.get(str(outer_status), -1) < _STATUS_RANK.get(str(inner_status), 3):
        problems.append("render status is more permissive than the embedded decision")
    inner_reasons = decision.get("reason_codes")
    outer_reasons = output.get("reason_codes")
    if not isinstance(inner_reasons, list) or not isinstance(outer_reasons, list) or (
        outer_reasons[: len(inner_reasons)] != inner_reasons
    ):
        problems.append("render reason_codes drop reasons from the embedded decision")
    for field in ("repo", "commit_sha", "issued_at", "expires_at"):
        if (field in attestation) != (field in inner) or attestation.get(field) != inner.get(field):
            problems.append(f"render {field} differs from the embedded decision")
    return problems, inner_state


def verify_release_attestation(
    attestation_path: str,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
    signing_key: VerifyKey | None = None,
    input_paths: Mapping[str, str | Path] | None = None,
    expected_repo: str | None = None,
    expected_commit_sha: str | None = None,
    now: datetime | None = None,
    require_signature: bool = False,
) -> dict[str, object]:
    """Verify a saved attestation, gate output or render output and report what was proven.

    For a full gate/render output every bound part is checked against the attestation: status,
    reason codes, trace section and evidence manifest, claims, factual claims, inputs and (for
    render) the safe response and embedded decision; extra or missing parts fail. A standalone
    attestation proves only itself unless ``input_paths`` re-hash the original files.

    ``status`` says whether the file is authentic (PASS / FAIL / REVIEW); ``attested_status``
    is the release decision it carries, and ``release_allowed`` is true only for a PASS with a
    verified signature and an attested ALLOW.
    """
    roots = _effective_roots(allowed_roots)
    expected_inputs: dict[str, str] | None = None
    if input_paths is not None:
        expected_inputs = {}
        for name, path in input_paths.items():
            digest = _file_digest(path, roots)
            if digest is None:
                return {"status": "INSUFFICIENT_EVIDENCE", "attestation_valid": False, "error": f"cannot read input {name}"}
            expected_inputs[name] = digest
    try:
        content = safe_read_text(attestation_path, allowed_roots=roots, max_bytes=DEFAULT_MAX_FILE_BYTES)
        raw = loads_strict_json(content)
    except (FileNotFoundError, PathSecurityError, OSError, UnicodeError, ValueError) as exc:
        return {"status": "INSUFFICIENT_EVIDENCE", "attestation_valid": False, "error": str(exc)}

    if isinstance(raw, Mapping) and "attestation" in raw:
        scope = "render_output" if "safe_response" in raw or "decision" in raw else "gate_output"
        attestation = raw.get("attestation")
    else:
        scope, attestation = "attestation", raw
    if not isinstance(attestation, Mapping):
        return {"status": "FAIL", "attestation_valid": False, "scope": scope, "signature": "absent",
                "problems": ["attestation is not an object"]}

    hash_ok, state = _check_attestation(attestation, signing_key, expected_inputs)
    problems: list[str] = [] if hash_ok else ["attestation fails schema, hash or input check"]
    bound_mismatch = False
    if hash_ok and isinstance(raw, Mapping) and scope == "gate_output":
        gate_problems = _gate_output_problems(raw, attestation)
        if gate_problems:
            bound_mismatch = True
            problems.extend(gate_problems)
    elif hash_ok and isinstance(raw, Mapping) and scope == "render_output":
        render_problems, inner_state = _render_output_problems(raw, attestation, signing_key)
        if render_problems:
            bound_mismatch = True
            problems.extend(render_problems)
        if inner_state == "invalid" or (inner_state == "absent" and state != "absent"):
            bound_mismatch = True
            problems.append(f"embedded decision signature is {inner_state}")
    inner_att: Mapping[str, object] | None = None
    if scope == "render_output" and isinstance(raw, Mapping):
        decision_obj = raw.get("decision")
        candidate = decision_obj.get("attestation") if isinstance(decision_obj, Mapping) else None
        if isinstance(candidate, Mapping):
            inner_att = candidate
    expired = is_attestation_expired(attestation, now=now)
    if not expired and inner_att is not None and is_attestation_expired(inner_att, now=now):
        expired = True
    if expired:
        problems.append(ATTESTATION_EXPIRED_REASON)
    repo_mismatch = expected_repo is not None and (
        not _repo_matches(attestation, expected_repo)
        or (inner_att is not None and not _repo_matches(inner_att, expected_repo))
    )
    if repo_mismatch:
        problems.append(REPO_MISMATCH_REASON)
    commit_mismatch = expected_commit_sha is not None and (
        not _commit_matches(attestation, expected_commit_sha)
        or (inner_att is not None and not _commit_matches(inner_att, expected_commit_sha))
    )
    if commit_mismatch:
        problems.append(COMMIT_MISMATCH_REASON)
    sig_missing_required = require_signature and state != "verified"
    if sig_missing_required:
        problems.append(SIGNATURE_REQUIRED_REASON)

    attested_status = attestation.get("status") if hash_ok else None
    issuer = attestation.get("issuer") if hash_ok else None
    unchecked_inputs: list[str] = []
    note = ""
    committed = attestation.get("committed_inputs") if hash_ok else None
    committed_set = set(committed) if isinstance(committed, list) else set()
    if issuer == "local" and attested_status == "ALLOW":
        # ALLOW is evidence only if the caller pinned the trace, baseline and policy before the
        # agent could change them (committed_inputs) or the verifier re-hashes them now.
        unchecked_inputs = sorted(
            k for k in REQUIRED_COMMITTED_INPUTS if k not in committed_set and k not in (expected_inputs or {})
        )
        note = (
            "the gate ran without an input commitment for these inputs: re-hash them "
            "(--input-file) from trusted files before treating ALLOW as a release"
        )
    if issuer == "mcp-server":
        # The calling agent chose every input path, so a server signature proves only that the
        # decision was computed correctly from those bytes. Release needs each bound input
        # re-hashed here from files the verifier trusts.
        attested_inputs = attestation.get("inputs")
        bound = [k for k, v in attested_inputs.items() if v is not None] if isinstance(attested_inputs, Mapping) else []
        unchecked_inputs = sorted(k for k in bound if not expected_inputs or k not in expected_inputs)
        note = (
            "issued by the MCP server for inputs the agent chose: re-hash every bound input "
            "(--input-file) from trusted files before treating ALLOW as a release"
        )
    sig_status, sig_reasons = _signature_verdict(state, signing_key)
    if problems:
        reasons: list[str] = []
        if not hash_ok:
            reasons.append("ATTESTATION_INVALID")
        elif bound_mismatch:
            reasons.append("BOUND_CONTENT_MISMATCH")
        for sig_reason in sig_reasons:
            if sig_reason in {"SIGNATURE_INVALID", "SIGNATURE_MISSING"} and sig_reason not in reasons:
                reasons.append(sig_reason)
        if repo_mismatch and REPO_MISMATCH_REASON not in reasons:
            reasons.append(REPO_MISMATCH_REASON)
        if commit_mismatch and COMMIT_MISMATCH_REASON not in reasons:
            reasons.append(COMMIT_MISMATCH_REASON)
        if expired and ATTESTATION_EXPIRED_REASON not in reasons:
            reasons.append(ATTESTATION_EXPIRED_REASON)
        if sig_missing_required and SIGNATURE_REQUIRED_REASON not in reasons:
            reasons.append(SIGNATURE_REQUIRED_REASON)
        status = "FAIL"
    else:
        status, reasons = sig_status, sig_reasons
    result: dict[str, object] = {
        "status": status,
        "attestation_valid": status == "PASS",
        "scope": scope,
        "signature": state,
        "attested_status": attested_status,
        "release_allowed": (
            status == "PASS" and state == "verified" and attested_status == "ALLOW" and not unchecked_inputs
        ),
        "issuer": issuer,
        "committed_inputs": sorted(committed_set),
        "inputs_checked": sorted(expected_inputs) if expected_inputs else [],
    }
    if unchecked_inputs:
        result["unchecked_inputs"] = unchecked_inputs
        result.setdefault("note", note)
    if reasons:
        result["reason_codes"] = reasons
    if problems:
        result["problems"] = problems
    if status == "REVIEW":
        result["hash_valid"] = True
    if scope == "attestation" and not expected_inputs:
        result.setdefault(
            "note", "standalone attestation: proves only itself; pass input files to bind the original inputs"
        )
    return result


def check_claims(
    input_path: str,
    claims_path: str,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
) -> dict[str, Any]:
    """Ground atomic completion claims in traced tool, test, file, and command events."""
    roots = _effective_roots(allowed_roots)
    try:
        events = load_jsonl(input_path, allowed_roots=roots)
        result = check_claims_file(claims_path, events, allowed_roots=roots)
    except (FileNotFoundError, AgentEvidenceError, ValueError, OSError, UnicodeError, json.JSONDecodeError) as exc:
        return _error_result(exc)
    return _claims_status(result)


def _candidate_review_items(
    raw: Mapping[str, Any],
    result: Mapping[str, object],
) -> list[ReviewItem]:
    raw_by_id = {
        str(item.get("id")): item
        for item in raw.get("claims", [])
        if isinstance(item, Mapping)
    }
    items: list[ReviewItem] = []
    checked_claims = result.get("claims")
    if not isinstance(checked_claims, list):
        return items
    for checked in checked_claims:
        if not isinstance(checked, Mapping) or checked.get("reason_code") != "SECOND_VERIFIER_REQUIRED":
            continue
        claim_id = str(checked.get("id"))
        raw_claim = raw_by_id.get(claim_id, {})
        evidence_list = checked.get("evidence")
        candidate_evidence_ids = {
            str(item.get("id"))
            for item in (evidence_list if isinstance(evidence_list, list) else [])
            if isinstance(item, Mapping) and str(item.get("label", "")).startswith("candidate_")
        }
        raw_evidence = raw_claim.get("evidence")
        evidence_texts = [
            str(item.get("text"))
            for item in (raw_evidence if isinstance(raw_evidence, list) else [])
            if isinstance(item, Mapping) and str(item.get("id")) in candidate_evidence_ids
        ]
        if evidence_texts:
            items.append(
                ReviewItem(
                    claim_id,
                    "\n\n---\n\n".join(evidence_texts),
                    str(raw_claim.get("statement", "")),
                )
            )
    return items


def _env_secondary_verifier() -> SecondaryVerifier | None:
    mode = os.environ.get("AGENT_EVIDENCE_SECOND_VERIFIER", "").strip().lower()
    if mode == "grok":
        return _get_grok_verifier()
    if mode == "openai-compatible":
        base_url = os.environ.get("AGENT_EVIDENCE_VERIFIER_URL", "").strip()
        model = os.environ.get("AGENT_EVIDENCE_VERIFIER_MODEL", "").strip()
        api_key = os.environ.get("AGENT_EVIDENCE_VERIFIER_API_KEY", "").strip() or None
        if not base_url or not model:
            raise SecondaryVerifierError(
                "AGENT_EVIDENCE_VERIFIER_URL and AGENT_EVIDENCE_VERIFIER_MODEL are required for openai-compatible"
            )
        return OpenAICompatibleVerifier(base_url=base_url, model=model, api_key=api_key)
    return None


def check_factual_claims(
    claims_path: str,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
    nli_backend: NliBackend | None = None,
    secondary_verifier: SecondaryVerifier | None = None,
    events: Sequence[NormalizedEvent] | None = None,
) -> dict[str, Any]:
    """Verify factual claims against provenance-checked evidence using deterministic rules and local NLI."""
    roots = _effective_roots(allowed_roots)
    try:
        content = safe_read_text(claims_path, allowed_roots=roots, max_bytes=DEFAULT_MAX_FILE_BYTES)
        raw = loads_strict_json(content)
        if not isinstance(raw, Mapping):
            raise FactualClaimValidationError("factual claim manifest must be a JSON object")
        backend = nli_backend if nli_backend is not None else _get_nli_backend()
        result = verify_factual_claims(
            raw,
            backend,
            require_provenance=True,
            allowed_roots=roots,
            events=events,
        )
    except (
        FileNotFoundError,
        AgentEvidenceError,
        ValueError,
        RuntimeError,
        OSError,
        UnicodeError,
        json.JSONDecodeError,
    ) as exc:
        return _error_result(exc)

    secondary_error: str | None = None
    active_verifier = secondary_verifier
    if active_verifier is None:
        try:
            active_verifier = _env_secondary_verifier()
        except SecondaryVerifierError as exc:
            secondary_error = str(exc)

    if active_verifier is not None:
        try:
            review_items = _candidate_review_items(raw, result)
            result = apply_secondary_labels(result, active_verifier.review(review_items))
        except SecondaryVerifierError as exc:
            secondary_error = str(exc)

    summary = result["summary"]
    claims = result["claims"]
    if not isinstance(summary, dict) or not isinstance(claims, list) or not claims:
        status = "INSUFFICIENT_EVIDENCE"
    elif summary["contradicted"]:
        status = "FAIL"
    elif summary["unsupported"]:
        status = "INSUFFICIENT_EVIDENCE"
    else:
        status = "PASS"
    response: dict[str, Any] = {"status": status, "factual_check": result}
    if secondary_error:
        response["secondary_verifier_error"] = secondary_error
    return response


def release_decision(
    input_path: str,
    baseline_path: str,
    policy_path: str,
    claims_path: str,
    factual_claims_path: str | None = None,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
    signing_key: SigningKey | None = None,
    nli_backend: NliBackend | None = None,
    secondary_verifier: SecondaryVerifier | None = None,
    key_id: str | None = None,
    issuer: str = "local",
    commitment: InputCommitment | Mapping[str, Any] | None = None,
    require_commitment: bool = True,
    ttl_seconds: int | None = None,
    repo: str | None = None,
    commit_sha: str | None = None,
) -> dict[str, Any]:
    """Fail closed when trace policy or completion-claim evidence is insufficient or contradicted.

    ``commitment`` pins the expected SHA-256 of input files, fixed by the caller before the agent
    could change them (see ``commit_inputs``). A pinned input whose bytes differ is BLOCK. Unless
    ``require_commitment`` is False, a decision whose trace, baseline and policy were not all
    pinned is at most REVIEW (``INPUTS_NOT_COMMITTED``): otherwise ALLOW would only mean that
    the agent's own files agree with each other.

    The trace is read exactly once: the policy audit, action claims and factual provenance all
    judge the same parsed events, and the attested trace digest is of those very bytes. Every
    other input is hashed before and after verification, and any input file that differs
    afterwards forces REVIEW (or keeps BLOCK).
    """
    input_paths: dict[str, str | Path | None] = {
        "trace": input_path,
        "baseline": baseline_path,
        "policy": policy_path,
        "claims_manifest": claims_path,
        "factual_claims_manifest": factual_claims_path,
    }
    pinned = coerce_commitment(commitment)
    roots = _effective_roots(allowed_roots)
    digests_before = _input_digests({k: v for k, v in input_paths.items() if k != "trace"}, roots)
    trace_events, trace_digest, trace_error = _load_trace_once(input_path, roots)
    digests_before = {"trace": trace_digest, **digests_before}
    if trace_events is None:
        trace_result: dict[str, Any] = _error_result(trace_error or ValueError("trace could not be loaded"))
        claims_result: dict[str, Any] = {
            "status": "INSUFFICIENT_EVIDENCE",
            "error": "not evaluated: the trace could not be loaded",
        }
    else:
        trace_result = _check_trace_events(trace_events, baseline_path, policy_path, roots, signing_key)
        claims_result = _check_claims_events(trace_events, claims_path, roots)
    factual_result = (
        check_factual_claims(
            factual_claims_path,
            allowed_roots=allowed_roots,
            nli_backend=nli_backend,
            secondary_verifier=secondary_verifier,
            events=trace_events,
        )
        if factual_claims_path
        else None
    )
    reason_codes: list[str] = []
    components = (
        (trace_result, "INVALID_TRACE", "TRACE_AUDIT_FAILED"),
        (claims_result, "INVALID_CLAIMS", "CONTRADICTED_CLAIM"),
        (factual_result, "INVALID_FACTUAL_CLAIMS", "CONTRADICTED_FACTUAL_CLAIM"),
    )
    for result, invalid_code, fail_code in components:
        if result is None:
            continue
        if result.get("invalid_input"):
            # Malformed, missing or out-of-root input is chosen by the producer: never a
            # downgrade to REVIEW, always BLOCK.
            reason_codes.append(invalid_code)
        elif result["status"] == "FAIL":
            reason_codes.append(fail_code)
    blocked = bool(reason_codes)
    # Report every gap, even under BLOCK, so an unaudited trace is never silently hidden.
    if trace_result.get("anomaly_exceeded"):
        reason_codes.append(ANOMALY_THRESHOLD_EXCEEDED_REASON)
    if any(
        result is not None
        and result["status"] == "INSUFFICIENT_EVIDENCE"
        and not result.get("invalid_input")
        and not result.get("anomaly_exceeded")
        for result, _, _ in components
    ):
        reason_codes.append("INSUFFICIENT_EVIDENCE")
    if blocked:
        status = "BLOCK"
    elif reason_codes:
        status = "REVIEW"
    else:
        status = "ALLOW"
    decision: dict[str, Any] = {
        "status": status,
        "reason_codes": reason_codes,
        "trace": trace_result,
        "claims": claims_result,
        "factual_claims": factual_result,
        "inputs": digests_before,
    }
    commitment_check = check_commitment(pinned, digests_before)
    decision["commitment"] = commitment_check
    decision["status"] = _apply_commitment(status, reason_codes, commitment_check, require_commitment)
    if _input_digests(input_paths, roots) != digests_before:
        decision["status"] = _downgrade_for_changed_inputs(decision["status"], reason_codes)
    issued_at, expires_at = _expiry_window(ttl_seconds)
    decision["attestation"] = compile_attestation(
        decision,
        inputs=digests_before,
        signing_key=signing_key,
        key_id=key_id,
        issuer=issuer,
        committed_inputs=commitment_check["committed"],
        issued_at=issued_at,
        expires_at=expires_at,
        repo=repo,
        commit_sha=commit_sha,
    )
    return decision


def verify_and_render(
    input_path: str,
    baseline_path: str,
    policy_path: str,
    claims_path: str,
    response_manifest_path: str,
    factual_claims_path: str | None = None,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
    signing_key: SigningKey | None = None,
    nli_backend: NliBackend | None = None,
    secondary_verifier: SecondaryVerifier | None = None,
    key_id: str | None = None,
    issuer: str = "local",
    commitment: InputCommitment | Mapping[str, Any] | None = None,
    require_commitment: bool = True,
    ttl_seconds: int | None = None,
    repo: str | None = None,
    commit_sha: str | None = None,
) -> dict[str, Any]:
    """Run the complete release gate and emit only hash-bound verified claim text.

    ``commitment`` and ``require_commitment`` work as in ``release_decision``; a pinned
    ``response_manifest`` is checked here as well.
    """
    pinned = coerce_commitment(commitment)
    decision = release_decision(
        input_path,
        baseline_path,
        policy_path,
        claims_path,
        factual_claims_path,
        allowed_roots=allowed_roots,
        signing_key=signing_key,
        nli_backend=nli_backend,
        secondary_verifier=secondary_verifier,
        key_id=key_id,
        issuer=issuer,
        commitment=pinned,
        require_commitment=require_commitment,
        ttl_seconds=ttl_seconds,
        repo=repo,
        commit_sha=commit_sha,
    )
    roots = _effective_roots(allowed_roots)
    attested_inputs: dict[str, str | None] = {
        **decision["inputs"],
        "response_manifest": _file_digest(response_manifest_path, roots),
    }
    render_commitment = check_commitment(pinned, attested_inputs)

    def finish(status: str, safe_response: dict[str, object]) -> dict[str, Any]:
        reason_codes = list(decision["reason_codes"])
        status = _apply_commitment(status, reason_codes, render_commitment, require_commitment)
        recheck_paths: dict[str, str | Path | None] = {
            "trace": input_path,
            "baseline": baseline_path,
            "policy": policy_path,
            "claims_manifest": claims_path,
            "factual_claims_manifest": factual_claims_path,
            "response_manifest": response_manifest_path,
        }
        if _input_digests(recheck_paths, roots) != attested_inputs:
            status = _downgrade_for_changed_inputs(status, reason_codes)
        inner_att = decision.get("attestation")
        issued_at = inner_att.get("issued_at") if isinstance(inner_att, Mapping) else None
        expires_at = inner_att.get("expires_at") if isinstance(inner_att, Mapping) else None
        attestation = compile_attestation(
            {**decision, "status": status, "reason_codes": reason_codes},
            safe_response,
            inputs=attested_inputs,
            signing_key=signing_key,
            key_id=key_id,
            issuer=issuer,
            committed_inputs=render_commitment["committed"],
            issued_at=issued_at if isinstance(issued_at, str) else None,
            expires_at=expires_at if isinstance(expires_at, str) else None,
            repo=repo,
            commit_sha=commit_sha,
        )
        return {
            "status": status,
            "reason_codes": reason_codes,
            "decision": decision,
            "safe_response": safe_response,
            "attestation": attestation,
        }

    action_result = decision["claims"].get("claim_check") if isinstance(decision.get("claims"), dict) else None
    factual_result = (
        decision["factual_claims"].get("factual_check")
        if isinstance(decision.get("factual_claims"), dict)
        else None
    )

    if action_result is None and factual_result is None:
        safe_response: dict[str, object] = {
            "status": "INSUFFICIENT_EVIDENCE",
            "text": "",
            "included_claim_ids": [],
            "omitted_claim_ids": [],
            "error": "no verified claim results available to render",
        }
        status = decision["status"] if decision["status"] == "BLOCK" else "REVIEW"
        return finish(status, safe_response)

    try:
        safe_response = render_verified_response(
            response_manifest_path,
            action_result,
            factual_result,
            allowed_roots=roots,
        )
    except (FileNotFoundError, ResponseManifestError, PathSecurityError, OSError, UnicodeError) as exc:
        safe_response = {
            "status": "INSUFFICIENT_EVIDENCE",
            "text": "",
            "included_claim_ids": [],
            "omitted_claim_ids": [],
            "error": str(exc),
        }
        status = decision["status"] if decision["status"] == "BLOCK" else "REVIEW"
        return finish(status, safe_response)

    status = decision["status"]
    if status == "ALLOW" and safe_response["status"] != "PASS":
        status = "REVIEW"
    return finish(status, safe_response)
