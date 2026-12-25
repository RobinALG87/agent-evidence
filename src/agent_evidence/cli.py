"""Command-line interface for agent-evidence.

Exit codes:
  0  PASS / ALLOW
  1  FAIL / BLOCK
  2  REVIEW / INSUFFICIENT_EVIDENCE / validation or I/O error
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import __version__
from .adapters import SUPPORTED_ADAPTER_FORMATS, import_trace
from .commitment import InputCommitment, commit_inputs, load_commitment
from .errors import AgentEvidenceError
from .evidence import ATTESTATION_INPUT_KEYS
from .gate import (
    check_claims,
    check_factual_claims,
    release_decision,
    verify_and_render,
    verify_evidence_manifest,
    verify_release_attestation,
)
from .sarif import sarif_report
from .service import audit_trace
from .signing import load_private_key, load_public_key, write_keypair

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_REVIEW = 2


def _add_common_output_flags(subparser: argparse.ArgumentParser, *, required_output: bool = False) -> None:
    subparser.add_argument(
        "--output",
        required=required_output,
        default="-" if not required_output else None,
        help="Output JSON path, or '-' for stdout.",
    )
    subparser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="Optional workspace root directory to confine all file reads.",
    )


def _input_file_arg(value: str) -> tuple[str, Path]:
    name, sep, path = value.partition("=")
    if not sep or not path or name not in ATTESTATION_INPUT_KEYS:
        raise argparse.ArgumentTypeError(
            f"expected NAME=PATH with NAME in {', '.join(ATTESTATION_INPUT_KEYS)}"
        )
    return name, Path(path)


def _expect_arg(value: str) -> tuple[str, str]:
    name, sep, digest = value.partition("=")
    if not sep or name not in ATTESTATION_INPUT_KEYS or not digest:
        raise argparse.ArgumentTypeError(
            f"expected NAME=SHA256 with NAME in {', '.join(ATTESTATION_INPUT_KEYS)}"
        )
    return name, digest


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be > 0")
    return parsed


def _add_attestation_metadata_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--ttl-seconds",
        type=_positive_int,
        default=None,
        help="Optional attestation lifetime in seconds (> 0); records UTC issued_at and expires_at.",
    )
    parser.add_argument(
        "--repo",
        default=None,
        help="Optional repository identifier bound into the attestation.",
    )
    parser.add_argument(
        "--commit-sha",
        default=None,
        help="Optional git commit SHA bound into the attestation.",
    )


def _add_commitment_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--commitment",
        type=Path,
        default=None,
        help="Input commitment JSON from `agent-evidence commit`, made where the trace was captured.",
    )
    parser.add_argument(
        "--expect",
        action="append",
        type=_expect_arg,
        default=[],
        metavar="NAME=SHA256",
        help="Pin one input's expected SHA-256 (repeatable; combines with --commitment).",
    )
    parser.add_argument(
        "--allow-uncommitted",
        action="store_true",
        help="Allow ALLOW without pinned trace/baseline/policy (the attestation then records no "
        "committed inputs, and verifiers must re-hash them).",
    )


def _commitment_from_args(args: argparse.Namespace, roots: list[Path] | None) -> InputCommitment | None:
    commitment = load_commitment(args.commitment, allowed_roots=roots) if args.commitment else None
    if args.expect:
        expected: dict[str, str] = {}
        for name, digest in args.expect:
            if expected.get(name, digest) != digest:
                raise ValueError(f"conflicting --expect values for {name}")
            expected[name] = digest
        commitment = InputCommitment(expected).merged(commitment)
    return commitment


def _add_signing_flags(parser: argparse.ArgumentParser) -> None:
    keys = parser.add_mutually_exclusive_group()
    keys.add_argument("--signing-key", default=None, help="Optional HMAC-SHA256 signing key (shared secret).")
    keys.add_argument(
        "--signing-key-file",
        type=Path,
        default=None,
        help="Ed25519 private key PEM (from `agent-evidence keygen`; needs the [sign] extra).",
    )


def _add_verify_flags(parser: argparse.ArgumentParser) -> None:
    keys = parser.add_mutually_exclusive_group()
    keys.add_argument("--signing-key", default=None, help="HMAC-SHA256 key to check the signature with.")
    keys.add_argument(
        "--verify-key-file",
        type=Path,
        default=None,
        help="Ed25519 public key PEM to check the signature with (needs the [sign] extra).",
    )


def _key_from_args(args: argparse.Namespace) -> Any:
    """The HMAC secret or loaded Ed25519 key; the key's type fixes the signature algorithm."""
    if getattr(args, "signing_key_file", None) is not None:
        return load_private_key(args.signing_key_file)
    if getattr(args, "verify_key_file", None) is not None:
        return load_public_key(args.verify_key_file)
    return getattr(args, "signing_key", None)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-evidence",
        description="Deterministic, local-first evidence and claim verification for AI agent traces.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit = subparsers.add_parser("audit", help="Compile a tamper-evident evidence bundle from a trace.")
    audit.add_argument("--input", required=True, type=Path, help="Path to JSONL agent trace.")
    audit.add_argument("--baseline", required=True, type=Path, help="Path to healthy baseline JSONL trace.")
    audit.add_argument("--policy", required=True, type=Path, help="Path to JSON audit policy.")
    _add_signing_flags(audit)
    _add_common_output_flags(audit, required_output=True)

    verify = subparsers.add_parser("verify", help="Verify an evidence bundle manifest hash and optional signature.")
    verify.add_argument("--bundle", required=True, type=Path, help="Path to evidence bundle JSON.")
    _add_verify_flags(verify)
    _add_common_output_flags(verify)

    verify_att = subparsers.add_parser(
        "verify-attestation",
        help="Verify a saved release attestation envelope (schema, hash, and optional signature).",
    )
    verify_att.add_argument("--attestation", required=True, type=Path, help="Path to attestation or gate/render JSON.")
    _add_verify_flags(verify_att)
    verify_att.add_argument(
        "--input-file",
        action="append",
        type=_input_file_arg,
        default=[],
        metavar="NAME=PATH",
        help="Re-hash a local input file and require it to match the attested digest (repeatable).",
    )
    verify_att.add_argument(
        "--require-signature",
        action="store_true",
        help="Fail unless the attestation carries a valid verified signature.",
    )
    verify_att.add_argument(
        "--expected-repo",
        default=None,
        help="Require the attestation repo binding to match this repository identifier.",
    )
    verify_att.add_argument(
        "--expected-commit-sha",
        default=None,
        help="Require the attestation commit_sha binding to match this git commit SHA.",
    )
    _add_common_output_flags(verify_att)

    claims = subparsers.add_parser("check-claims", help="Verify structured action claims against a trace.")
    claims.add_argument("--input", required=True, type=Path, help="Path to JSONL agent trace.")
    claims.add_argument("--claims", required=True, type=Path, help="Path to action claims JSON.")
    _add_common_output_flags(claims)

    factual = subparsers.add_parser("check-factual", help="Verify factual claims against provenance-checked evidence.")
    factual.add_argument("--claims", required=True, type=Path, help="Path to factual claims JSON.")
    _add_common_output_flags(factual)

    gate = subparsers.add_parser("gate", help="Run the unified fail-closed release decision gate.")
    gate.add_argument("--input", required=True, type=Path, help="Path to JSONL agent trace.")
    gate.add_argument("--baseline", required=True, type=Path, help="Path to healthy baseline JSONL trace.")
    gate.add_argument("--policy", required=True, type=Path, help="Path to JSON audit policy.")
    gate.add_argument("--claims", required=True, type=Path, help="Path to action claims JSON.")
    gate.add_argument("--factual-claims", type=Path, default=None, help="Optional path to factual claims JSON.")
    _add_signing_flags(gate)
    gate.add_argument("--key-id", default=None, help="Optional key identifier recorded with the signature (requires a signing key).")
    _add_attestation_metadata_flags(gate)
    _add_commitment_flags(gate)
    _add_common_output_flags(gate)

    render = subparsers.add_parser("render", help="Run the release gate and emit only verified response segments.")
    render.add_argument("--input", required=True, type=Path, help="Path to JSONL agent trace.")
    render.add_argument("--baseline", required=True, type=Path, help="Path to healthy baseline JSONL trace.")
    render.add_argument("--policy", required=True, type=Path, help="Path to JSON audit policy.")
    render.add_argument("--claims", required=True, type=Path, help="Path to action claims JSON.")
    render.add_argument("--response-manifest", required=True, type=Path, help="Path to response manifest JSON.")
    render.add_argument("--factual-claims", type=Path, default=None, help="Optional path to factual claims JSON.")
    _add_signing_flags(render)
    render.add_argument("--key-id", default=None, help="Optional key identifier recorded with the signature (requires a signing key).")
    _add_attestation_metadata_flags(render)
    _add_commitment_flags(render)
    _add_common_output_flags(render)

    for command in (audit, verify, verify_att, claims, factual, gate, render):
        command.add_argument("--format", choices=("json", "sarif"), default="json", help="Verification output format.")

    commit = subparsers.add_parser(
        "commit",
        help="Pin the SHA-256 of input files before verification (run where the trace is captured).",
    )
    commit.add_argument("--input", required=True, type=Path, help="Path to JSONL agent trace.")
    commit.add_argument("--baseline", required=True, type=Path, help="Path to healthy baseline JSONL trace.")
    commit.add_argument("--policy", required=True, type=Path, help="Path to JSON audit policy.")
    commit.add_argument("--claims", type=Path, default=None, help="Optional path to action claims JSON.")
    commit.add_argument("--factual-claims", type=Path, default=None, help="Optional path to factual claims JSON.")
    commit.add_argument("--response-manifest", type=Path, default=None, help="Optional path to response manifest JSON.")
    _add_common_output_flags(commit)

    imp = subparsers.add_parser(
        "import",
        help="Import a Claude Code JSONL, JUnit XML, or OpenTelemetry JSON trace into normalized JSONL.",
    )
    imp.add_argument(
        "--format",
        required=True,
        choices=sorted(SUPPORTED_ADAPTER_FORMATS),
        help="Source trace format.",
    )
    imp.add_argument("--input", required=True, type=Path, help="Path to source trace file.")
    imp.add_argument("--claims-output", type=Path, default=None, help="Optional path for suggested claims JSON.")
    imp.add_argument("--run-id", default=None, help="Optional run_id override for imported events.")
    _add_common_output_flags(imp, required_output=True)

    keygen = subparsers.add_parser(
        "keygen",
        help="Create an Ed25519 key pair for signing (private key) and verifying (public key).",
    )
    keygen.add_argument("--private-key", required=True, type=Path, help="Where to write the private key PEM (never overwritten).")
    keygen.add_argument("--public-key", required=True, type=Path, help="Where to write the public key PEM.")
    keygen.add_argument("--output", default="-", help="Where to write the key fingerprint JSON (default stdout).")

    return parser


def _write_output(payload: Any, output: str) -> None:
    rendered = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False)
    if output == "-":
        print(rendered)
    else:
        target = Path(output)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(rendered + "\n", encoding="utf-8")


def _exit_code_for_verification(result: dict[str, object]) -> int:
    """Exit 0 only when the verified file permits a release; an authentic BLOCK is exit 1.

    ``status`` in the JSON stays the authenticity verdict; the exit code is what automation acts on.
    """
    status = str(result.get("status", ""))
    if status != "PASS":
        return _exit_code_for_status(status)
    if "release_allowed" in result:  # attestations, gate and render outputs
        if result["release_allowed"] is True:
            return EXIT_OK
        attested = str(result.get("attested_status", ""))
        return EXIT_FAIL if attested in {"BLOCK", "FAIL"} else EXIT_REVIEW
    return _exit_code_for_status(str(result.get("attested_status", "")))  # evidence bundles


def _exit_code_for_status(status: str) -> int:
    if status in {"PASS", "ALLOW"}:
        return EXIT_OK
    if status in {"FAIL", "BLOCK"}:
        return EXIT_FAIL
    return EXIT_REVIEW


def _report(args: argparse.Namespace, result: dict[str, Any], artifact: Path, exit_code: int) -> int:
    if args.format == "sarif":
        level = {EXIT_OK: None, EXIT_FAIL: "error", EXIT_REVIEW: "warning"}[exit_code]
        result = sarif_report(result, artifact, level)
    _write_output(result, args.output)
    return exit_code


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if getattr(args, "key_id", None) is not None and not (
        getattr(args, "signing_key", None) or getattr(args, "signing_key_file", None)
    ):
        parser.error("--key-id requires --signing-key or --signing-key-file")
    roots = [args.root] if getattr(args, "root", None) is not None else None

    try:
        if args.command == "audit":
            bundle = audit_trace(
                args.input,
                args.baseline,
                args.policy,
                allowed_roots=roots,
                signing_key=_key_from_args(args),
            )
            coverage = bundle.get("coverage", {})
            if bundle.get("findings"):
                # Policy findings are hard evidence and outrank a too-small baseline.
                code = EXIT_FAIL
            elif isinstance(coverage, dict) and (
                "insufficient_baseline" in coverage.values() or "empty_trace" in coverage.values()
            ):
                code = EXIT_REVIEW
            else:
                code = EXIT_OK
            return _report(args, bundle, args.input, code)

        if args.command == "verify":
            result = verify_evidence_manifest(
                str(args.bundle),
                allowed_roots=roots,
                signing_key=_key_from_args(args),
            )
            return _report(args, result, args.bundle, _exit_code_for_verification(result))

        if args.command == "verify-attestation":
            result = verify_release_attestation(
                str(args.attestation),
                allowed_roots=roots,
                signing_key=_key_from_args(args),
                input_paths=dict(args.input_file) if args.input_file else None,
                expected_repo=args.expected_repo,
                expected_commit_sha=args.expected_commit_sha,
                require_signature=args.require_signature,
            )
            return _report(args, result, args.attestation, _exit_code_for_verification(result))

        if args.command == "check-claims":
            result = check_claims(str(args.input), str(args.claims), allowed_roots=roots)
            return _report(args, result, args.input, _exit_code_for_status(str(result.get("status", ""))))

        if args.command == "check-factual":
            result = check_factual_claims(str(args.claims), allowed_roots=roots)
            return _report(args, result, args.claims, _exit_code_for_status(str(result.get("status", ""))))

        if args.command == "keygen":
            public = write_keypair(args.private_key, args.public_key)
            _write_output(
                {"algorithm": "ed25519", "fingerprint": public.fingerprint(), "public_key": str(args.public_key)},
                args.output,
            )
            return EXIT_OK

        if args.command == "commit":
            commitment = commit_inputs(
                {
                    "trace": args.input,
                    "baseline": args.baseline,
                    "policy": args.policy,
                    "claims_manifest": args.claims,
                    "factual_claims_manifest": args.factual_claims,
                    "response_manifest": args.response_manifest,
                },
                allowed_roots=roots,
            )
            _write_output(commitment.to_dict(), args.output)
            return EXIT_OK

        if args.command == "gate":
            result = release_decision(
                str(args.input),
                str(args.baseline),
                str(args.policy),
                str(args.claims),
                str(args.factual_claims) if args.factual_claims else None,
                allowed_roots=roots,
                signing_key=_key_from_args(args),
                key_id=args.key_id,
                commitment=_commitment_from_args(args, roots),
                require_commitment=not args.allow_uncommitted,
                ttl_seconds=args.ttl_seconds,
                repo=args.repo,
                commit_sha=args.commit_sha,
            )
            return _report(args, result, args.input, _exit_code_for_status(str(result.get("status", ""))))

        if args.command == "render":
            result = verify_and_render(
                str(args.input),
                str(args.baseline),
                str(args.policy),
                str(args.claims),
                str(args.response_manifest),
                str(args.factual_claims) if args.factual_claims else None,
                allowed_roots=roots,
                signing_key=_key_from_args(args),
                key_id=args.key_id,
                commitment=_commitment_from_args(args, roots),
                require_commitment=not args.allow_uncommitted,
                ttl_seconds=args.ttl_seconds,
                repo=args.repo,
                commit_sha=args.commit_sha,
            )
            return _report(args, result, args.input, _exit_code_for_status(str(result.get("status", ""))))

        if args.command == "import":
            imported = import_trace(
                args.input,
                args.format,
                run_id=args.run_id,
                suggest_claims=args.claims_output is not None,
                allowed_roots=roots,
            )
            jsonl_text = imported.to_jsonl()
            if args.output == "-":
                sys.stdout.write(jsonl_text)
            else:
                target = Path(args.output)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(jsonl_text, encoding="utf-8")
            if args.claims_output is not None:
                _write_output(imported.claims_manifest(), str(args.claims_output))
            return EXIT_OK if imported.events else EXIT_REVIEW
    except (FileNotFoundError, AgentEvidenceError, ValueError, OSError, UnicodeError, json.JSONDecodeError) as exc:
        print(f"agent-evidence error: {exc}", file=sys.stderr)
        return EXIT_REVIEW

    return EXIT_REVIEW


if __name__ == "__main__":  # python -m agent_evidence.cli
    raise SystemExit(main())
