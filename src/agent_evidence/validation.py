"""Shared validation, path confinement, and status constants."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .errors import PathSecurityError

SUCCESS_STATUSES: frozenset[str] = frozenset({"ok", "success", "passed", "complete", "completed"})
FAILURE_STATUSES: frozenset[str] = frozenset({"error", "failed", "failure"})
APPROVED_STATES: frozenset[str] = frozenset({"approved", "granted"})
APPROVAL_GAP_STATES: frozenset[str] = frozenset({"missing", "denied"})

DEFAULT_MAX_FILE_BYTES: int = 10 * 1024 * 1024  # 10 MiB


def required_text(
    raw: Mapping[str, Any],
    key: str,
    context: str,
    exc_type: type[ValueError],
) -> str:
    """Extract a required non-empty string field or raise exc_type."""
    value = raw.get(key)
    if not isinstance(value, str) or not value.strip():
        raise exc_type(f"{context}: {key} is required")
    return value.strip()


def resolve_safe_path(
    path: str | Path,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
) -> Path:
    """Resolve a path and optionally enforce confinement within allowed_roots."""
    candidate = Path(path)
    try:
        resolved = candidate.resolve(strict=False)
    except OSError as exc:
        raise PathSecurityError("invalid file path") from exc

    if allowed_roots is not None:
        roots = [Path(root).resolve(strict=False) for root in allowed_roots]
        if not roots:
            raise PathSecurityError("no allowed roots configured")
        if not any(_is_within(resolved, root) for root in roots):
            raise PathSecurityError("path escapes allowed workspace root")
    return resolved


def _is_within(target: Path, root: Path) -> bool:
    try:
        target.relative_to(root)
        return True
    except ValueError:
        return False


def safe_read_bytes(
    path: str | Path,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> bytes:
    """Read a regular file's exact bytes safely with optional root confinement and size cap."""
    resolved = resolve_safe_path(path, allowed_roots=allowed_roots)
    if not resolved.exists():
        raise FileNotFoundError(f"file not found: {resolved.name}")
    if not resolved.is_file():
        raise PathSecurityError(f"path is not a regular file: {resolved.name}")
    size = resolved.stat().st_size
    if size > max_bytes:
        raise PathSecurityError(f"file exceeds maximum allowed size ({max_bytes} bytes)")
    data = resolved.read_bytes()
    if len(data) > max_bytes:  # the file grew after stat()
        raise PathSecurityError(f"file exceeds maximum allowed size ({max_bytes} bytes)")
    return data


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def loads_strict_json(text: str) -> Any:
    """Parse JSON while rejecting duplicate object keys."""
    return json.loads(text, object_pairs_hook=_no_duplicate_keys_hook)


def safe_read_text(
    path: str | Path,
    *,
    allowed_roots: Sequence[str | Path] | None = None,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> str:
    """Read a UTF-8 regular file safely with optional root confinement and size cap."""
    return safe_read_bytes(path, allowed_roots=allowed_roots, max_bytes=max_bytes).decode("utf-8")
