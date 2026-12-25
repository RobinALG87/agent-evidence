"""Input commitments: the caller, not the agent, pins which input bytes a decision may judge.

A trace, baseline and policy are only evidence if someone other than the agent fixed them before
verification. ``commit_inputs`` hashes the files at capture time (for example in the CI step that
records the agent run, which the agent cannot influence); the gate then refuses to ALLOW unless
the bytes it judges match that commitment.

The commitment carries no signature of its own: its trust comes from where it is produced and
stored (a CI job output, a protected artifact). It is deliberately plain JSON so a third party can
recreate it with ``sha256sum``.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .evidence import ATTESTATION_INPUT_KEYS
from .validation import DEFAULT_MAX_FILE_BYTES, loads_strict_json, safe_read_bytes, safe_read_text

COMMITMENT_SCHEMA_VERSION = "agent-evidence-commitment-1.0"
# Without these three pinned, the decision is about bytes the agent could have chosen.
REQUIRED_COMMITTED_INPUTS: tuple[str, ...] = ("trace", "baseline", "policy")

INPUT_COMMITMENT_MISMATCH_REASON = "INPUT_COMMITMENT_MISMATCH"
INPUTS_NOT_COMMITTED_REASON = "INPUTS_NOT_COMMITTED"

_HEX_DIGEST = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class InputCommitment:
    """Expected SHA-256 of the exact bytes of each committed input file."""

    inputs: Mapping[str, str]

    def __post_init__(self) -> None:
        if not isinstance(self.inputs, Mapping) or not self.inputs:
            raise ValueError("commitment must name at least one input")
        clean: dict[str, str] = {}
        for name, digest in self.inputs.items():
            if name not in ATTESTATION_INPUT_KEYS:
                raise ValueError(f"unknown committed input: {name}")
            if not isinstance(digest, str) or not _HEX_DIGEST.fullmatch(digest.lower()):
                raise ValueError(f"committed input {name} must be a SHA-256 hex digest")
            clean[name] = digest.lower()
        object.__setattr__(self, "inputs", dict(sorted(clean.items())))

    @classmethod
    def from_mapping(cls, raw: Any) -> InputCommitment:
        """Accept ``{"schema_version": ..., "inputs": {...}}`` or a plain ``{name: sha256}``."""
        if not isinstance(raw, Mapping):
            raise ValueError("commitment must be a JSON object")
        if "inputs" in raw:
            version = raw.get("schema_version")
            if version != COMMITMENT_SCHEMA_VERSION:
                raise ValueError(f"unsupported commitment schema_version: {version!r}")
            return cls(raw["inputs"])
        return cls(dict(raw))

    def merged(self, other: InputCommitment | None) -> InputCommitment:
        """Combine two commitments; the same input pinned to two digests is an error."""
        if other is None:
            return self
        for name, digest in other.inputs.items():
            if self.inputs.get(name, digest) != digest:
                raise ValueError(f"conflicting commitments for input {name}")
        return InputCommitment({**self.inputs, **other.inputs})

    def to_dict(self) -> dict[str, object]:
        return {"schema_version": COMMITMENT_SCHEMA_VERSION, "inputs": dict(self.inputs)}


def commit_inputs(
    paths: Mapping[str, str | Path | None],
    *,
    allowed_roots: Sequence[str | Path] | None = None,
) -> InputCommitment:
    """Hash each named input file (``None`` paths are skipped). Unreadable files raise."""
    inputs: dict[str, str] = {}
    for name, path in paths.items():
        if path is None:
            continue
        data = safe_read_bytes(path, allowed_roots=allowed_roots, max_bytes=DEFAULT_MAX_FILE_BYTES)
        inputs[name] = hashlib.sha256(data).hexdigest()
    return InputCommitment(inputs)


def load_commitment(path: str | Path, *, allowed_roots: Sequence[str | Path] | None = None) -> InputCommitment:
    content = safe_read_text(path, allowed_roots=allowed_roots, max_bytes=DEFAULT_MAX_FILE_BYTES)
    return InputCommitment.from_mapping(loads_strict_json(content))


def coerce_commitment(value: InputCommitment | Mapping[str, Any] | None) -> InputCommitment | None:
    if value is None or isinstance(value, InputCommitment):
        return value
    return InputCommitment.from_mapping(value)


def check_commitment(
    commitment: InputCommitment | None,
    digests: Mapping[str, str | None],
) -> dict[str, list[str]]:
    """Compare judged input digests with a commitment.

    Only inputs that are keys of ``digests`` are considered (a decision without a rendered
    response ignores a pinned ``response_manifest``). ``committed``: inputs whose judged bytes
    match the commitment. ``mismatched``: pinned inputs whose bytes differ or were not supplied.
    ``missing``: required inputs that were not pinned.
    """
    committed: list[str] = []
    mismatched: list[str] = []
    pinned = commitment.inputs if commitment is not None else {}
    for name, expected in pinned.items():
        if name in digests:
            (committed if digests[name] == expected else mismatched).append(name)
    missing = [name for name in REQUIRED_COMMITTED_INPUTS if name not in pinned]
    return {"committed": sorted(committed), "mismatched": sorted(mismatched), "missing": missing}


__all__ = [
    "COMMITMENT_SCHEMA_VERSION",
    "INPUTS_NOT_COMMITTED_REASON",
    "INPUT_COMMITMENT_MISMATCH_REASON",
    "REQUIRED_COMMITTED_INPUTS",
    "InputCommitment",
    "check_commitment",
    "coerce_commitment",
    "commit_inputs",
    "load_commitment",
]
