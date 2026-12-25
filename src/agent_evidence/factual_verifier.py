"""Deterministic and optional local-NLI verification for factual claims."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, Protocol

from .claims import ALLOWED_ACTION_EVENT_TYPES
from .errors import FactualClaimValidationError, PathSecurityError
from .schema import NormalizedEvent
from .validation import DEFAULT_MAX_FILE_BYTES, loads_strict_json, required_text, safe_read_text


@dataclass(frozen=True, slots=True)
class NliPrediction:
    entailment: float
    contradiction: float
    neutral: float


class NliBackend(Protocol):
    def predict(self, evidence: str, claim: str) -> NliPrediction: ...


# A unit is one or two words; the second word may not be a connective, otherwise
# "rose by 10 dollars in 2023" would capture the unit "dollars in".
_UNIT = r"([a-z]+(?:\s+(?!(?:in|to|between|during|from|over|since|until|and|for)\b)[a-z]+)?)"
_DELTA_EVIDENCE_PATTERN = re.compile(
    r"\b(increased|rose|decreased|fell)\s+from\s+(-?\d+(?:\.\d+)?)\s+"
    + _UNIT
    + r"(?:\s+in\s+\d{4})?\s+to\s+(-?\d+(?:\.\d+)?)\s+\3(?:\s+in\s+\d{4})?",
    re.IGNORECASE,
)
_DELTA_CLAIM_PATTERN = re.compile(
    r"\b(increased|rose|decreased|fell)\s+by\s+(-?\d+(?:\.\d+)?)\s+" + _UNIT,
    re.IGNORECASE,
)
_NUMBER_RE = re.compile(r"(?<![A-Za-z0-9_.])-?\d+(?:\.\d+)?(?![A-Za-z0-9_])")
_YEAR_RE = re.compile(r"\b(?:in|during|since|until|for|between|and|from|to)\s+(\d{4})\b", re.IGNORECASE)
_CLAUSE_BOUNDARY = re.compile(
    r"[,;:!?]|\.(?!\d)|\b(?:while|whilst|whereas|but|however|although|though|and)\b",
    re.IGNORECASE,
)
_INCREASE_WORDS = frozenset({"increased", "rose"})
_NEGATION_WORDS = frozenset(
    {
        "not",
        "never",
        "no",
        "didnt",
        "didn't",
        "doesn't",
        "don't",
        "won't",
        "wasn't",
        "weren't",
        "isn't",
        "aren't",
        "cannot",
        "can't",
        "couldn't",
        "hasn't",
        "haven't",
        "hadn't",
        "without",
    }
)
_STOPWORDS = frozenset(
    {
        "the",
        "a",
        "an",
        "in",
        "on",
        "at",
        "to",
        "from",
        "by",
        "of",
        "for",
        "and",
        "or",
        "was",
        "were",
        "is",
        "are",
        "it",
        "its",
        "this",
        "that",
        "increased",
        "rose",
        "decreased",
        "fell",
    }
)
_WORD_RE = re.compile(r"[a-zA-Z']+")
_SUBJECT_TOKEN_RE = re.compile(r"[a-zA-Z0-9']+")
_TRAILING_CLAIM_RE = re.compile(
    r"^\s*(?:(?:in\s+\d{4}|from\s+\d{4}\s+to\s+\d{4}|between\s+\d{4}\s+and\s+\d{4})\s*)?[.!?;]*\s*$",
    re.IGNORECASE,
)
_SOURCE_KINDS = frozenset({"tool_output", "file", "url", "database", "document"})
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def _clause_subject(text: str, match_start: int) -> set[str]:
    """Content tokens of the clause that directly precedes the delta verb.

    Single-character tokens are kept when they are digits or capital letters, so "Company A"
    and "Company B" stay distinct; a sentence-initial article "A" is still dropped.
    """
    prefix = text[:match_start]
    clause_start = 0
    for boundary in _CLAUSE_BOUNDARY.finditer(prefix):
        clause_start = boundary.end()
    clause = prefix[clause_start:]
    stripped_clause = clause.strip()
    leading_offset = len(clause) - len(clause.lstrip())
    tokens: set[str] = set()
    for match in _SUBJECT_TOKEN_RE.finditer(clause):
        raw_tok = match.group(0).strip("'")
        if not raw_tok:
            continue
        lower_tok = raw_tok.lower()
        if len(raw_tok) == 1:
            is_leading_article = raw_tok == "A" and match.start() == leading_offset and len(stripped_clause) > 1
            if raw_tok.isdigit() or (raw_tok.isupper() and not is_leading_article):
                tokens.add(lower_tok)
            continue
        if lower_tok not in _STOPWORDS:
            tokens.add(lower_tok)
    return tokens


def _has_negation(text: str) -> bool:
    tokens = {tok.lower() for tok in _WORD_RE.findall(text)}
    return bool(tokens.intersection(_NEGATION_WORDS))


def _years_and_amount_count(text: str) -> tuple[set[str], int]:
    year_spans = {match.span(1) for match in _YEAR_RE.finditer(text)}
    years = {text[start:end] for start, end in year_spans}
    amounts = sum(1 for match in _NUMBER_RE.finditer(text) if match.span() not in year_spans)
    return years, amounts


def _numeric_delta_label(evidence: str, claim: str) -> str | None:
    """Conservatively verify simple numeric delta arithmetic.

    Returns None (defer to NLI, which can never ground on its own) unless the sentence pair is
    unambiguous: exactly one delta on each side, nothing but an optional year phrase after the
    claimed delta, the claim's subject is a subset of the subject of the evidence clause, no
    extra amounts ride along in the claim, and every year the claim mentions is one the
    evidence covers.
    """
    evidence_matches = list(_DELTA_EVIDENCE_PATTERN.finditer(evidence))
    claim_matches = list(_DELTA_CLAIM_PATTERN.finditer(claim))
    if len(evidence_matches) != 1 or len(claim_matches) != 1:
        return None
    # Reject compound claims with trailing clauses beyond an optional year phrase/punctuation
    if not _TRAILING_CLAIM_RE.fullmatch(claim[claim_matches[0].end() :]):
        return None
    evidence_match, claim_match = evidence_matches[0], claim_matches[0]
    # Prevent negation-swap fail-open bypasses
    if _has_negation(evidence) != _has_negation(claim):
        return None
    ev_subjects = _clause_subject(evidence, evidence_match.start())
    cl_subjects = _clause_subject(claim, claim_match.start())
    if not ev_subjects or not cl_subjects or not cl_subjects.issubset(ev_subjects):
        return None
    evidence_years, evidence_amounts = _years_and_amount_count(evidence)
    claim_years, claim_amounts = _years_and_amount_count(claim)
    if evidence_amounts != 2 or claim_amounts != 1 or not claim_years.issubset(evidence_years):
        return None

    evidence_direction, start_text, evidence_unit, end_text = evidence_match.groups()
    claim_direction, delta_text, claim_unit = claim_match.groups()
    if evidence_unit.lower() != claim_unit.lower():
        return None
    if evidence_unit.lower() in {"percent", "percentage"}:
        return "unknown"
    evidence_increases = evidence_direction.lower() in _INCREASE_WORDS
    claim_increases = claim_direction.lower() in _INCREASE_WORDS
    if evidence_increases != claim_increases:
        return "contradicted"
    start = Decimal(start_text)
    end = Decimal(end_text)
    stated_delta = Decimal(delta_text)
    actual_delta = end - start if evidence_increases else start - end
    if actual_delta < 0 or stated_delta < 0:
        return "unknown"
    return "entailed" if actual_delta == stated_delta else "contradicted"


_QUOTE_OPEN = frozenset(".!?:;\n\"'(\u201c\u2018[")
_QUOTE_CLOSE = frozenset(" \t\r\n.!?;:,)\"'\u201d\u2019]")


def _quoted_in_context(evidence_text: str, source_text: str) -> bool:
    """True when evidence_text occurs in source_text as a whole sentence-level unit.

    A bare substring check lets "X" be lifted out of "It is false that X." The quote must start
    at the beginning of the source, a line, or a sentence, and end at a sentence/clause boundary.
    """
    position = source_text.find(evidence_text)
    while position != -1:
        before = source_text[:position].rstrip(" \t")
        end = position + len(evidence_text)
        after = source_text[end : end + 1]
        if (not before or before[-1] in _QUOTE_OPEN) and (not after or after in _QUOTE_CLOSE):
            return True
        position = source_text.find(evidence_text, position + 1)
    return False


def _valid_provenance(
    evidence_raw: Mapping[str, Any],
    evidence_text: str,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
    indexed_events: Mapping[tuple[str, int], NormalizedEvent] | None = None,
) -> bool:
    source = evidence_raw.get("source")
    if not isinstance(source, Mapping):
        return False
    kind = source.get("kind")
    supplied_hash = source.get("sha256")
    if kind not in _SOURCE_KINDS:
        return False
    if not isinstance(supplied_hash, str) or not _SHA256_PATTERN.fullmatch(supplied_hash.lower()):
        return False
    actual_hash = hashlib.sha256(evidence_text.encode("utf-8")).hexdigest()
    if supplied_hash.lower() != actual_hash:
        return False

    if kind == "tool_output":
        if indexed_events is None:
            return False
        run_id = source.get("run_id")
        seq = source.get("event_sequence")
        if not isinstance(run_id, str) or not run_id.strip():
            return False
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
            return False
        event = indexed_events.get((run_id.strip(), seq))
        if event is None or event.event_type.lower() not in ALLOWED_ACTION_EVENT_TYPES or not event.output:
            return False
        return _quoted_in_context(evidence_text, event.output)

    if kind != "file":
        return False
    locator = source.get("locator")
    if not isinstance(locator, str) or not locator.strip():
        return False
    try:
        source_text = safe_read_text(locator, allowed_roots=allowed_roots, max_bytes=max_bytes)
    except (FileNotFoundError, PathSecurityError, OSError, UnicodeError):
        return False
    return _quoted_in_context(evidence_text, source_text)


DEFAULT_NLI_REVISION = "fa2804872c3b4bd748f38c0185cc85775361e735"
_FULL_COMMIT_SHA = re.compile(r"[0-9a-f]{40}")


class TransformerNliBackend:
    """Local NLI adapter. Evidence is the premise and the claim is the hypothesis."""

    def __init__(
        self,
        model_name: str = "cross-encoder/nli-deberta-v3-small",
        *,
        revision: str = DEFAULT_NLI_REVISION,
        tokenizer: Any | None = None,
        model: Any | None = None,
    ) -> None:
        if tokenizer is None or model is None:
            if not isinstance(revision, str) or not _FULL_COMMIT_SHA.fullmatch(revision):
                raise ValueError("NLI model revision must be a 40-character lowercase hex commit SHA")
            try:
                from transformers import AutoModelForSequenceClassification, AutoTokenizer
            except ImportError as exc:  # pragma: no cover - depends on optional installation
                raise RuntimeError("install the 'nli' optional dependencies to use factual verification") from exc
            tokenizer = AutoTokenizer.from_pretrained(
                model_name,
                revision=revision,
                trust_remote_code=False,
            )
            try:
                model = AutoModelForSequenceClassification.from_pretrained(
                    model_name,
                    revision=revision,
                    trust_remote_code=False,
                    use_safetensors=True,
                )
            except (ImportError, OSError, ValueError) as exc:
                raise RuntimeError(
                    "failed to load NLI model with safetensors enabled (refusing unsafe pickle fallback)"
                ) from exc
        self.tokenizer = tokenizer
        self.model = model
        if hasattr(self.model, "eval"):
            self.model.eval()

    def predict(self, evidence: str, claim: str) -> NliPrediction:
        import torch

        encoded = self.tokenizer(
            evidence,
            claim,
            return_tensors="pt",
            truncation=True,
            max_length=512,
        )
        with torch.no_grad():
            logits = self.model(**encoded).logits[0]
            probabilities = torch.softmax(logits, dim=-1).tolist()
        by_label = {
            str(self.model.config.id2label[index]).lower(): float(probability)
            for index, probability in enumerate(probabilities)
        }
        return NliPrediction(
            entailment=by_label.get("entailment", 0.0),
            contradiction=by_label.get("contradiction", 0.0),
            neutral=by_label.get("neutral", 0.0),
        )


def _decisive_label(prediction: NliPrediction, threshold: float, margin: float) -> str:
    scores = {
        "entailed": prediction.entailment,
        "contradicted": prediction.contradiction,
        "neutral": prediction.neutral,
    }
    ordered = sorted(scores.items(), key=lambda item: item[1], reverse=True)
    label, confidence = ordered[0]
    if confidence < threshold or confidence - ordered[1][1] < margin:
        return "unknown"
    return label if label != "neutral" else "unknown"


def verify_factual_claims(
    raw: Any,
    backend: NliBackend,
    *,
    threshold: float = 0.80,
    margin: float = 0.20,
    allow_nli_grounding: bool = False,
    allow_nli_contradiction: bool = False,
    require_provenance: bool = False,
    allowed_roots: Sequence[str | Path] | None = None,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
    events: Sequence[NormalizedEvent] | None = None,
) -> dict[str, object]:
    """Verify factual claims in memory against supplied evidence items."""
    if not isinstance(raw, Mapping) or not isinstance(raw.get("claims"), list):
        raise FactualClaimValidationError("factual claim manifest must contain a claims list")

    indexed_events = {(event.run_id, event.sequence): event for event in events} if events is not None else None

    results: list[dict[str, object]] = []
    seen_ids: set[str] = set()
    for claim_raw in raw["claims"]:
        if not isinstance(claim_raw, Mapping):
            raise FactualClaimValidationError("every factual claim must be an object")
        claim_id = required_text(claim_raw, "id", "factual claim", FactualClaimValidationError)
        if claim_id in seen_ids:
            raise FactualClaimValidationError(f"duplicate factual claim id: {claim_id}")
        seen_ids.add(claim_id)
        statement = required_text(claim_raw, "statement", f"claim {claim_id}", FactualClaimValidationError)
        evidence_items = claim_raw.get("evidence")
        if not isinstance(evidence_items, list):
            raise FactualClaimValidationError(f"claim {claim_id}: evidence must be a list")

        evidence_results: list[dict[str, object]] = []
        seen_evidence_ids: set[str] = set()
        labels: set[str] = set()
        for evidence_raw in evidence_items:
            if not isinstance(evidence_raw, Mapping):
                raise FactualClaimValidationError(f"claim {claim_id}: every evidence item must be an object")
            evidence_id = required_text(
                evidence_raw, "id", f"claim {claim_id} evidence", FactualClaimValidationError
            )
            if evidence_id in seen_evidence_ids:
                raise FactualClaimValidationError(
                    f"claim {claim_id}: duplicate evidence id {evidence_id}"
                )
            seen_evidence_ids.add(evidence_id)
            evidence_text = required_text(
                evidence_raw,
                "text",
                f"claim {claim_id} evidence {evidence_id}",
                FactualClaimValidationError,
            )
            if require_provenance and not _valid_provenance(
                evidence_raw,
                evidence_text,
                allowed_roots=allowed_roots,
                max_bytes=max_bytes,
                indexed_events=indexed_events,
            ):
                labels.add("untrusted")
                evidence_results.append(
                    {
                        "id": evidence_id,
                        "label": "untrusted",
                        "confidence": 0.0,
                        "method": "provenance",
                    }
                )
                continue
            label = _numeric_delta_label(evidence_text, statement)
            if label is not None:
                confidence = 1.0
                method = "deterministic_numeric_delta"
            else:
                prediction = backend.predict(evidence_text, statement)
                label = _decisive_label(prediction, threshold, margin)
                confidence = max(prediction.entailment, prediction.contradiction, prediction.neutral)
                method = "nli"
                if label == "entailed" and not allow_nli_grounding:
                    label = "candidate_entailed"
                elif label == "contradicted" and not allow_nli_contradiction:
                    label = "candidate_contradicted"
            labels.add(label)
            evidence_results.append(
                {
                    "id": evidence_id,
                    "label": label,
                    "confidence": round(confidence, 6),
                    "method": method,
                }
            )

        positive_labels = {"entailed", "candidate_entailed"}
        negative_labels = {"contradicted", "candidate_contradicted"}
        if labels.intersection(positive_labels) and labels.intersection(negative_labels):
            status, reason_code = "unsupported", "EVIDENCE_CONFLICT"
        elif "contradicted" in labels:
            status, reason_code = "contradicted", "EVIDENCE_CONTRADICTS_CLAIM"
        elif "entailed" in labels:
            status, reason_code = "grounded", "EVIDENCE_ENTAILS_CLAIM"
        elif "candidate_entailed" in labels or "candidate_contradicted" in labels:
            status, reason_code = "unsupported", "SECOND_VERIFIER_REQUIRED"
        elif "untrusted" in labels:
            status, reason_code = "unsupported", "EVIDENCE_PROVENANCE_REQUIRED"
        else:
            status, reason_code = "unsupported", "EVIDENCE_INSUFFICIENT"
        results.append(
            {
                "id": claim_id,
                "status": status,
                "reason_code": reason_code,
                "statement_hash": hashlib.sha256(statement.encode("utf-8")).hexdigest(),
                "evidence": evidence_results,
            }
        )

    summary = {
        status: sum(item["status"] == status for item in results)
        for status in ("grounded", "unsupported", "contradicted")
    }
    return {"claims": results, "summary": summary}


def verify_factual_claims_file(
    path: str | Path,
    backend: NliBackend,
    *,
    threshold: float = 0.80,
    margin: float = 0.20,
    allow_nli_grounding: bool = False,
    allow_nli_contradiction: bool = False,
    require_provenance: bool = False,
    allowed_roots: Sequence[str | Path] | None = None,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
    events: Sequence[NormalizedEvent] | None = None,
) -> dict[str, object]:
    """Load a factual claims manifest from disk and verify it."""
    content = safe_read_text(path, allowed_roots=allowed_roots, max_bytes=max_bytes)
    try:
        raw = loads_strict_json(content)
    except (json.JSONDecodeError, ValueError) as exc:
        raise FactualClaimValidationError("factual claim manifest contains invalid JSON") from exc
    return verify_factual_claims(
        raw,
        backend,
        threshold=threshold,
        margin=margin,
        allow_nli_grounding=allow_nli_grounding,
        allow_nli_contradiction=allow_nli_contradiction,
        require_provenance=require_provenance,
        allowed_roots=allowed_roots,
        max_bytes=max_bytes,
        events=events,
    )
