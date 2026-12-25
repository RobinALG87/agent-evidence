"""Evidence-gated response renderer that emits only hash-bound grounded claim segments.

Action-claim segments are rendered from the verified trace fields (``verified_text``), never
from the author's prose; factual-claim segments are rendered as written because the statement
itself was checked against evidence. ``rendered_from`` records which applied per claim id.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .errors import ResponseManifestError
from .normalizer import contains_secret
from .validation import DEFAULT_MAX_FILE_BYTES, loads_strict_json, safe_read_text


def _statement_hash(text: str) -> str:
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


def render_verified_segments(
    raw: Any,
    action_result: Mapping[str, object] | None,
    factual_result: Mapping[str, object] | None,
) -> dict[str, object]:
    """Render verified response segments in memory; fail closed on empty or ungrounded manifests."""
    if not isinstance(raw, Mapping) or not isinstance(raw.get("segments"), list):
        raise ResponseManifestError("response manifest must contain a segments list")
    if not raw["segments"]:
        raise ResponseManifestError("response manifest must contain at least one segment")

    verified_by_id: dict[str, Mapping[str, object]] = {}
    action_ids: set[str] = set()
    for result in (action_result, factual_result):
        if result is None:
            continue
        claims = result.get("claims")
        if not isinstance(claims, list):
            raise ResponseManifestError("claim result must contain a claims list")
        for claim in claims:
            if not isinstance(claim, Mapping):
                raise ResponseManifestError("claim result entries must be objects")
            claim_id = str(claim.get("id", ""))
            if not claim_id or claim_id in verified_by_id:
                raise ResponseManifestError("claim result ids must be unique and non-empty")
            verified_by_id[claim_id] = claim
            if result is action_result:
                action_ids.add(claim_id)

    included: list[str] = []
    omitted: list[str] = []
    rendered_from: dict[str, str] = {}
    rendered: list[str] = []
    seen_segments: set[str] = set()
    for segment in raw["segments"]:
        if not isinstance(segment, Mapping):
            raise ResponseManifestError("every response segment must be an object")
        seg_claim_id = segment.get("claim_id")
        text = segment.get("text")
        if not isinstance(seg_claim_id, str) or not seg_claim_id or seg_claim_id in seen_segments:
            raise ResponseManifestError("response claim ids must be unique and non-empty")
        if not isinstance(text, str) or not text.strip():
            raise ResponseManifestError(f"claim {seg_claim_id}: text is required")
        seen_segments.add(seg_claim_id)
        verified = verified_by_id.get(seg_claim_id)
        if verified is None:
            raise ResponseManifestError(f"claim {seg_claim_id}: no verification result")
        if verified.get("statement_hash") != _statement_hash(text):
            raise ResponseManifestError(f"claim {seg_claim_id}: text does not match verified claim")
        # A grounded claim can still carry a credential the agent copied into its prose; the
        # safe response is user-facing, so such segments are withheld rather than echoed.
        # Action claims prove only that a recorded event happened, so their display text is
        # rebuilt from the checked fields; the author's prose is never shown as verified.
        # Factual claims are shown as written because the statement itself was checked
        # against provenance-bound evidence.
        if seg_claim_id in action_ids:
            display = verified.get("verified_text")
            source = "trace_fields"
        else:
            display = text.strip()
            source = "factual_evidence"
        if verified.get("status") == "grounded" and isinstance(display, str) and display and not contains_secret(display):
            included.append(seg_claim_id)
            rendered.append(display)
            rendered_from[seg_claim_id] = source
        else:
            omitted.append(seg_claim_id)

    status = "PASS" if not omitted else "REDACTED"
    if omitted:
        rendered.append("Some claims were omitted because evidence was insufficient or contradictory.")
    return {
        "status": status,
        "text": "\n\n".join(rendered),
        "included_claim_ids": included,
        "omitted_claim_ids": omitted,
        "rendered_from": rendered_from,
    }


def render_verified_response(
    response_manifest_path: str | Path,
    action_result: Mapping[str, object] | None,
    factual_result: Mapping[str, object] | None,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> dict[str, object]:
    """Load a response manifest from disk and emit only hash-bound grounded segments."""
    content = safe_read_text(response_manifest_path, allowed_roots=allowed_roots, max_bytes=max_bytes)
    try:
        raw = loads_strict_json(content)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ResponseManifestError("response manifest contains invalid JSON") from exc
    return render_verified_segments(raw, action_result, factual_result)
