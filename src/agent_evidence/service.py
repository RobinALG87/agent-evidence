"""File-loading service facade for trace auditing."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

from .checks import AuditPolicy
from .errors import PolicyValidationError
from .evidence import compile_evidence
from .normalizer import group_runs, load_jsonl
from .schema import NormalizedEvent
from .signing import SigningKey
from .validation import DEFAULT_MAX_FILE_BYTES, loads_strict_json, safe_read_text


def load_policy(
    path: str | Path,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> AuditPolicy:
    """Load and strictly validate a JSON audit policy file."""
    content = safe_read_text(path, allowed_roots=allowed_roots, max_bytes=max_bytes)
    try:
        raw = loads_strict_json(content)
    except (json.JSONDecodeError, ValueError) as exc:
        raise PolicyValidationError("policy file contains invalid JSON") from exc
    return AuditPolicy.from_mapping(raw)


def audit_trace(
    input_path: str | Path,
    baseline_path: str | Path,
    policy_path: str | Path,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
    signing_key: SigningKey | None = None,
) -> dict[str, object]:
    """Load trace, baseline, and policy files and compile a verified evidence bundle."""
    events = load_jsonl(input_path, allowed_roots=allowed_roots)
    return audit_events(
        events, baseline_path, policy_path, allowed_roots=allowed_roots, signing_key=signing_key
    )


def audit_events(
    events: Sequence[NormalizedEvent],
    baseline_path: str | Path,
    policy_path: str | Path,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
    signing_key: SigningKey | None = None,
) -> dict[str, object]:
    """Compile a verified evidence bundle for trace events that were already loaded."""
    baseline_runs = group_runs(load_jsonl(baseline_path, allowed_roots=allowed_roots))
    policy = load_policy(policy_path, allowed_roots=allowed_roots)
    return compile_evidence(events, policy, baseline_runs, signing_key=signing_key)
