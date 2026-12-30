"""Optional stdio MCP server exposing the agent-evidence release gate."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from typing import Any

from .gate import (
    _get_grok_verifier,
    _get_nli_backend,
    check_claims,
    check_factual_claims,
    check_trace,
    release_decision,
    verify_and_render,
    verify_evidence_manifest,
    verify_release_attestation,
)
from .signing import Ed25519PrivateKey, SigningKey, VerifyKey, load_private_key, load_public_key

try:
    from mcp.server.fastmcp import FastMCP
except ImportError:  # pragma: no cover - optional dependency
    FastMCP = None  # type: ignore[assignment,misc]


def _require_mcp() -> Any:
    if FastMCP is None:
        raise ImportError(
            "MCP server support requires the optional 'mcp' extra. "
            "Install with: pip install \"agent-evidence-core[mcp]\""
        )
    return FastMCP


DEFAULT_MAX_MCP_RESPONSE_BYTES = 512 * 1024
MAX_MCP_RESPONSE_BYTES_ENV = "AGENT_EVIDENCE_MAX_MCP_RESPONSE_BYTES"
_MIN_MCP_RESPONSE_BYTES = 4096
_PRESERVED_TRUNCATION_KEYS = (
    "status",
    "reason_codes",
    "attested_status",
    "release_allowed",
    "manifest_valid",
    "attestation_valid",
    "signature",
    "issuer",
    "error",
)


def _configured_max_mcp_response_bytes() -> int:
    raw = os.environ.get(MAX_MCP_RESPONSE_BYTES_ENV, "").strip()
    if not raw:
        return DEFAULT_MAX_MCP_RESPONSE_BYTES
    try:
        parsed = int(raw)
    except ValueError:
        return DEFAULT_MAX_MCP_RESPONSE_BYTES
    return max(_MIN_MCP_RESPONSE_BYTES, parsed)


def _wire_size(payload: object) -> int:
    """Exact ASCII-escaped JSON wire byte size without materializing the full string."""
    encoder = json.JSONEncoder(ensure_ascii=True, separators=(",", ":"), default=str)
    return sum(len(chunk) for chunk in encoder.iterencode(payload))


def _fit_string_value(base: dict[str, Any], key: str, value: str, limit: int) -> str | None:
    """Return the longest prefix of ``value`` (+ '...') that keeps ``base[key]`` within ``limit`` bytes."""
    suffix = "..."
    candidate = dict(base)
    candidate[key] = suffix
    if _wire_size(candidate) > limit:
        return None
    lo, hi = 0, len(value)
    best = suffix
    while lo <= hi:
        mid = (lo + hi) // 2
        trial = value[:mid] + suffix
        candidate[key] = trial
        if _wire_size(candidate) <= limit:
            best = trial
            lo = mid + 1
        else:
            hi = mid - 1
    return best


def _fit_list_value(base: dict[str, Any], key: str, items: list[Any], limit: int) -> list[Any] | None:
    """Return the longest leading slice of ``items`` that keeps ``base[key]`` within ``limit`` bytes."""
    kept: list[Any] = []
    candidate = dict(base)
    candidate[key] = kept
    if _wire_size(candidate) > limit:
        return None
    for item in items:
        trial = [*kept, item]
        candidate[key] = trial
        if _wire_size(candidate) <= limit:
            kept = trial
        else:
            break
    return kept if kept or not items else None


def _cap_mcp_response(payload: dict[str, Any], *, max_bytes: int | None = None) -> dict[str, Any]:
    """Bound MCP JSON responses to prevent oversized payloads from flooding clients."""
    limit = _configured_max_mcp_response_bytes() if max_bytes is None else max_bytes
    size = _wire_size(payload)
    if size <= limit:
        return payload
    bounded: dict[str, Any] = {"truncated": True, "original_bytes": size}
    if _wire_size(bounded) > limit:
        return {"truncated": True}
    for key in _PRESERVED_TRUNCATION_KEYS:
        if key not in payload:
            continue
        value = payload[key]
        candidate = {**bounded, key: value}
        if _wire_size(candidate) <= limit:
            bounded[key] = value
        elif isinstance(value, str):
            fitted = _fit_string_value(bounded, key, value, limit)
            if fitted is not None:
                bounded[key] = fitted
        elif isinstance(value, list):
            fitted_list = _fit_list_value(bounded, key, value, limit)
            if fitted_list is not None:
                bounded[key] = fitted_list
    if _wire_size(bounded) > limit:
        return {"truncated": True}
    return bounded


async def check_trace_mcp(input_path: str, baseline_path: str, policy_path: str) -> dict[str, Any]:
    """Validate an agent trace against policy and a healthy baseline."""
    return _cap_mcp_response(await asyncio.to_thread(check_trace, input_path, baseline_path, policy_path))


SIGNING_KEY_ENV = "AGENT_EVIDENCE_SIGNING_KEY"
SIGNING_KEY_FILE_ENV = "AGENT_EVIDENCE_SIGNING_KEY_FILE"
VERIFY_KEY_FILE_ENV = "AGENT_EVIDENCE_VERIFY_KEY_FILE"
KEY_ID_ENV = "AGENT_EVIDENCE_KEY_ID"
MCP_ISSUER = "mcp-server"


def _configured_hmac_key() -> str | None:
    key = os.environ.get(SIGNING_KEY_ENV, "")
    if key and (os.environ.get(SIGNING_KEY_FILE_ENV) or os.environ.get(VERIFY_KEY_FILE_ENV)):
        raise ValueError(
            f"configure either {SIGNING_KEY_ENV} (HMAC) or Ed25519 key files, not both"
        )
    return key or None


def _trusted_signing_key() -> SigningKey | None:
    """Signing key from the server's own environment; never accepted as a tool argument.

    The key must stay out of the model's reach, so it is configured where the MCP server is
    launched (a CI secret or the client's server env), not passed by the calling agent:
    AGENT_EVIDENCE_SIGNING_KEY (HMAC secret) or AGENT_EVIDENCE_SIGNING_KEY_FILE (Ed25519
    private key PEM, needs the [sign] extra).
    """
    hmac_key = _configured_hmac_key()
    if hmac_key:
        return hmac_key
    key_file = os.environ.get(SIGNING_KEY_FILE_ENV, "").strip()
    return load_private_key(key_file) if key_file else None


def _trusted_verify_key() -> VerifyKey | None:
    """Key for the verify tools: AGENT_EVIDENCE_VERIFY_KEY_FILE (Ed25519 public key PEM), the
    public half of AGENT_EVIDENCE_SIGNING_KEY_FILE, or the HMAC secret.

    With Ed25519 a server that only verifies needs no secret at all.
    """
    hmac_key = _configured_hmac_key()
    if hmac_key:
        return hmac_key
    verify_file = os.environ.get(VERIFY_KEY_FILE_ENV, "").strip()
    if verify_file:
        return load_public_key(verify_file)
    signer = _trusted_signing_key()
    return signer.public_key() if isinstance(signer, Ed25519PrivateKey) else None


def _trusted_key_id() -> str | None:
    """Optional key id for signatures, only when a signing key is configured."""
    key_id = os.environ.get(KEY_ID_ENV, "").strip()
    return key_id if key_id and _trusted_signing_key() is not None else None


async def verify_evidence_manifest_mcp(bundle_path: str) -> dict[str, object]:
    """Verify an evidence bundle and report its signature state.

    ``signature`` is verified / invalid / absent / not_checked. Signatures are checked only
    when the server was started with AGENT_EVIDENCE_SIGNING_KEY, AGENT_EVIDENCE_SIGNING_KEY_FILE,
    or AGENT_EVIDENCE_VERIFY_KEY_FILE; then a missing or invalid signature fails. Without it a
    signed bundle is REVIEW and a hash alone proves no author.
    """
    return _cap_mcp_response(
        await asyncio.to_thread(verify_evidence_manifest, bundle_path, signing_key=_trusted_verify_key())
    )


async def verify_release_attestation_mcp(
    attestation_path: str,
    input_paths: dict[str, str] | None = None,
) -> dict[str, object]:
    """Verify a saved attestation, gate output or render output and report what was proven.

    Returns status (authenticity), scope, signature (verified / invalid / absent / not_checked),
    attested_status and release_allowed. Signatures are checked only when the server was started
    with AGENT_EVIDENCE_SIGNING_KEY, AGENT_EVIDENCE_SIGNING_KEY_FILE, or
    AGENT_EVIDENCE_VERIFY_KEY_FILE; then a missing or invalid signature fails. Optionally
    re-hash local input files (keys: trace, baseline, policy, claims_manifest,
    factual_claims_manifest, response_manifest) against the digests bound in the attestation.
    """
    return _cap_mcp_response(
        await asyncio.to_thread(
            verify_release_attestation,
            attestation_path,
            signing_key=_trusted_verify_key(),
            input_paths=input_paths,
        )
    )


async def check_claims_mcp(input_path: str, claims_path: str) -> dict[str, Any]:
    """Ground atomic completion claims in traced tool, test, file, and command events."""
    return _cap_mcp_response(await asyncio.to_thread(check_claims, input_path, claims_path))


async def check_factual_claims_mcp(claims_path: str) -> dict[str, Any]:
    """Verify factual claims against provenance-checked evidence using deterministic rules and local NLI."""
    return _cap_mcp_response(await asyncio.to_thread(check_factual_claims, claims_path))


async def release_decision_mcp(
    input_path: str,
    baseline_path: str,
    policy_path: str,
    claims_path: str,
    factual_claims_path: str | None = None,
) -> dict[str, Any]:
    """Run the unified fail-closed release decision gate (ALLOW / REVIEW / BLOCK).

    When the server was started with AGENT_EVIDENCE_SIGNING_KEY or AGENT_EVIDENCE_SIGNING_KEY_FILE,
    the attestation is signed and marked issuer "mcp-server": a verifier must re-hash every bound
    input from trusted files before such an ALLOW counts as a release (release_allowed stays false
    until it does).
    """
    return _cap_mcp_response(
        await asyncio.to_thread(
            release_decision,
            input_path,
            baseline_path,
            policy_path,
            claims_path,
            factual_claims_path,
            signing_key=_trusted_signing_key(),
            key_id=_trusted_key_id(),
            issuer=MCP_ISSUER,
            # The agent chooses every path here, so a commitment it supplied would prove nothing.
            # The attestation records no committed inputs and stays non-releasable until a
            # verifier re-hashes them from trusted files.
            require_commitment=False,
        )
    )


async def verify_and_render_mcp(
    input_path: str,
    baseline_path: str,
    policy_path: str,
    claims_path: str,
    response_manifest_path: str,
    factual_claims_path: str | None = None,
) -> dict[str, Any]:
    """Run the complete release gate and emit only hash-bound verified claim text.

    Signed with the server's AGENT_EVIDENCE_SIGNING_KEY or AGENT_EVIDENCE_SIGNING_KEY_FILE when
    configured (issuer "mcp-server"); see release_decision for what such a signature does and does
    not prove.
    """
    return _cap_mcp_response(
        await asyncio.to_thread(
            verify_and_render,
            input_path,
            baseline_path,
            policy_path,
            claims_path,
            response_manifest_path,
            factual_claims_path,
            signing_key=_trusted_signing_key(),
            key_id=_trusted_key_id(),
            issuer=MCP_ISSUER,
            require_commitment=False,
        )
    )


def create_server() -> Any:
    """Create and configure the FastMCP server instance."""
    fast_mcp = _require_mcp()
    server = fast_mcp("agent-evidence")
    server.tool(name="check_trace")(check_trace_mcp)
    server.tool(name="verify_evidence_manifest")(verify_evidence_manifest_mcp)
    server.tool(name="verify_release_attestation")(verify_release_attestation_mcp)
    server.tool(name="check_claims")(check_claims_mcp)
    server.tool(name="check_factual_claims")(check_factual_claims_mcp)
    server.tool(name="release_decision")(release_decision_mcp)
    server.tool(name="verify_and_render")(verify_and_render_mcp)
    return server


mcp: Any = create_server() if FastMCP is not None else None


def _confine_to_workspace() -> str:
    """Never run unconfined: without AGENT_EVIDENCE_ROOT, tools may only read below the cwd.

    An unconfined server lets a tool call read any file the process can (for example a
    yes/no substring oracle through check_factual_claims), so a missing root is not "allow all".
    """
    root = os.environ.get("AGENT_EVIDENCE_ROOT", "").strip()
    if not root:
        root = os.getcwd()
        os.environ["AGENT_EVIDENCE_ROOT"] = root
        print(f"agent-evidence: AGENT_EVIDENCE_ROOT not set; confining tools to {root}", file=sys.stderr)
    return root


def main() -> None:
    _confine_to_workspace()
    server = mcp if mcp is not None else create_server()
    if os.environ.get("AGENT_EVIDENCE_PRELOAD_NLI") == "1":
        try:
            _get_nli_backend()
        except RuntimeError as exc:
            print(f"agent-evidence: skipping NLI preload ({exc})", file=sys.stderr)
    server.run(transport="stdio")


__all__ = [
    "_get_grok_verifier",
    "_get_nli_backend",
    "check_claims",
    "check_claims_mcp",
    "check_factual_claims",
    "check_factual_claims_mcp",
    "check_trace",
    "check_trace_mcp",
    "create_server",
    "main",
    "mcp",
    "release_decision",
    "release_decision_mcp",
    "verify_and_render",
    "verify_and_render_mcp",
    "verify_evidence_manifest",
    "verify_evidence_manifest_mcp",
    "verify_release_attestation",
    "verify_release_attestation_mcp",
]


if __name__ == "__main__":
    main()
