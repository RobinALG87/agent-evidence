"""Unified exception hierarchy for agent-evidence."""

from __future__ import annotations


class AgentEvidenceError(Exception):
    """Base exception for all agent-evidence domain and validation errors."""


class TraceValidationError(AgentEvidenceError, ValueError):
    """Raised when an input trace cannot be normalized safely."""


class PolicyValidationError(AgentEvidenceError, ValueError):
    """Raised when an audit policy definition is invalid."""


class ClaimValidationError(AgentEvidenceError, ValueError):
    """Raised when an action claim manifest cannot be evaluated safely."""


class FactualClaimValidationError(AgentEvidenceError, ValueError):
    """Raised when factual claim evidence cannot be evaluated safely."""


class ResponseManifestError(AgentEvidenceError, ValueError):
    """Raised when a response manifest attempts to bypass verified claim text."""


class InsufficientBaselineError(AgentEvidenceError, ValueError):
    """Raised when baseline calibration would be statistically meaningless."""


class PathSecurityError(AgentEvidenceError, ValueError):
    """Raised when a file path violates workspace confinement or size limits."""


class SecondaryVerifierError(AgentEvidenceError, RuntimeError):
    """Raised when an independent secondary verifier cannot return a valid decision."""
