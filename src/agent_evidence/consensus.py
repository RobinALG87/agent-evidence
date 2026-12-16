"""Consensus promotion between primary NLI candidates and an independent secondary verifier."""

from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy


def apply_secondary_labels(
    factual_result: Mapping[str, object],
    secondary_labels: Mapping[str, str],
) -> dict[str, object]:
    """Promote NLI candidates only when an independent verifier agrees."""
    updated = deepcopy(dict(factual_result))
    claims = updated.get("claims")
    if not isinstance(claims, list):
        raise ValueError("factual result must contain claims")

    for claim in claims:
        if not isinstance(claim, dict) or claim.get("reason_code") != "SECOND_VERIFIER_REQUIRED":
            continue
        claim_id = str(claim.get("id", ""))
        secondary = secondary_labels.get(claim_id, "unknown")
        raw_evidence = claim.get("evidence")
        evidence: list[object] = raw_evidence if isinstance(raw_evidence, list) else []
        primary_labels = {
            str(item.get("label"))
            for item in evidence
            if isinstance(item, dict)
        }
        if "candidate_entailed" in primary_labels and secondary == "entailed":
            claim["status"] = "grounded"
            claim["reason_code"] = "CONSENSUS_ENTAILMENT"
        elif "candidate_contradicted" in primary_labels and secondary == "contradicted":
            claim["status"] = "unsupported"
            claim["reason_code"] = "CONSENSUS_CONTRADICTION_REVIEW"
        else:
            claim["status"] = "unsupported"
            claim["reason_code"] = "CONSENSUS_NOT_REACHED"
        claim["secondary_label"] = secondary

    updated["summary"] = {
        status: sum(isinstance(item, dict) and item.get("status") == status for item in claims)
        for status in ("grounded", "unsupported", "contradicted")
    }
    return updated
