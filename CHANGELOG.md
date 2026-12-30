# Changelog

All notable changes to `agent-evidence` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.2] - 2026-12-30

### Added
- **GitHub Actions PR gate example (`examples/`):** Added copy-pasteable `examples/github-actions-pr-gate.yml` and `examples/README.md` with least-privilege permissions (`contents: read`, `pull-requests: write`), deterministic offline fixture verification, sticky PR comment updates, fork-PR safety, and fail-closed exit code propagation.
- **Official MCP Registry workflow:** Added `.github/workflows/mcp-registry-publish.yml` to validate and publish `server.json` (`io.github.RobinALG87/agent-evidence-mcp`) via GitHub OIDC.

### Changed
- **PyPI metadata & README rendering:** Rewrote relative README image and repository links to absolute GitHub URLs so images render properly on PyPI, added an install command above the fold, and expanded `pyproject.toml` description and keywords (`in-toto`, `dsse`, `sarif`, `ed25519`, `release-gate`, `github-actions`, `claude-code`, `codex`, `cursor`, `zero-dependency`).
- **Release workflow test parity:** `.github/workflows/release-publish.yml` now installs `.[dev,mcp,sign]` so Ed25519 tests run during release builds too.
- **MCP docstrings:** Documented `AGENT_EVIDENCE_SIGNING_KEY_FILE` and `AGENT_EVIDENCE_VERIFY_KEY_FILE` alongside `AGENT_EVIDENCE_SIGNING_KEY`.

### Fixed
- **Stop hook fallback with foreign `agent_evidence` packages:** `integrations/claude-code/stop-hook.py` now evicts partial or unrelated `agent_evidence` entries from `sys.modules` before falling back to the checkout's `src/` directory.
- **v1.0.0 artifacts verify again:** v1.0.1 changed number formatting in canonical JSON without a new schema version, so authentic bundles and gate/render outputs from v1.0.0 were reported as `FAIL`. Verification now accepts both forms of schema 1.0; new artifacts are still written in RFC 8785 form.
- **Hostile JSON is judged, not a crash:** JSON nested deeper than 128 levels or holding an unpaired surrogate is invalid input. The gate returns `BLOCK` with a report and attestation instead of an unhandled `RecursionError` / `UnicodeEncodeError`. The Claude Code and OpenTelemetry importers replace unpaired surrogates with U+FFFD, since truncated output can split an emoji.
- **Repeated Claude Code records:** compacted and resumed sessions write tool calls and results again. The importer now yields one event per call id instead of duplicates and events without a tool name (`MISSING_TOOL_NAME`). A repeated result cannot hide an error.
- **Claude Code Stop hook:**
  - Reads transcripts from `~/.claude/projects` (or `$CLAUDE_CONFIG_DIR/projects`) by default; before, every session was blocked unless `AGENT_EVIDENCE_ALLOW_TRANSCRIPT_OUTSIDE_CWD=1` was set. Set it to `0` to turn this off.
  - Accepts transcripts up to 200 MiB instead of 10 MiB.
  - A failed last command is reported as such instead of "command is required", and messages name the command, file or tool.

### Known limitations
- The Stop hook checks the whole session and matches failure words in command output, so long sessions can be blocked by old or harmless output. It does not check claims made only in prose.

## [1.0.1] - 2026-12-25

### Fixed
- **PyPI extra install hints (`agent-evidence-core`):** Fixed remaining `pip install` hints in `mcp_server.py`, `signing.py`, and `SECURITY.md` to reference `agent-evidence-core[mcp]` / `agent-evidence-core[sign]`.
- **Duplicate JSON key rejection:** Added shared `loads_strict_json()` (`object_pairs_hook`) and switched untrusted JSON parsing across verification, gate, policy, claims, commitment, normalizer, renderer, in-toto/DSSE, secondary verifier, and trace adapters to reject duplicate object keys fail-closed.
- **Repository & commit SHA binding:** Normalized `repo` (trim whitespace, lowercase, strip trailing `/` and `.git`), validated `commit_sha` (lowercase hex, 7–64 chars), and added optional `expected_repo` / `expected_commit_sha` (`--expected-repo` / `--expected-commit-sha` on `verify-attestation`) failing closed with `REPO_MISMATCH` / `COMMIT_MISMATCH`.
- **MCP response wire-size cap:** `_cap_mcp_response` now measures ASCII-escaped JSON wire bytes incrementally without materializing oversized strings, trims preserved fields (`error`, `reason_codes`, etc.) to stay within `max_bytes`, and falls back to `{"truncated": true}` if needed.
- **RFC 8785 (JCS) number serialization:** Implemented ECMAScript `Number::toString(10)` formatting in `canonical_json` (`1.0 -> "1"`, `1e20 -> "100000000000000000000"`, `1e-6 -> "0.000001"`, `1e-7 -> "1e-7"`, `-0.0 -> "0"`, rejecting `NaN`/`Infinity`) while preserving UTF-16BE key ordering and integer serialization.
- **Preserved signature failure codes:** `verify_release_attestation` now preserves `SIGNATURE_INVALID` and `SIGNATURE_MISSING` alongside `ATTESTATION_EXPIRED`, `SIGNATURE_REQUIRED`, `REPO_MISMATCH`, and `COMMIT_MISMATCH` instead of masking them.
- **Outer/inner attestation metadata cross-check:** `_render_output_problems` now fails closed when `repo`, `commit_sha`, `issued_at`, or `expires_at` differ between the outer render attestation and embedded `decision.attestation`.
- **Timestamp & optional-field validation:** Rejected `issued_at > expires_at`, malformed `issued_at`/`expires_at`, empty/control-char `repo`, and invalid `commit_sha` in both `compile_attestation` and `_valid_attestation_structure`; expiry checks now treat `now >= expires_at` as expired.
- **NLI loader hardening:** `TransformerNliBackend` validates `revision` as a 40-character lowercase hex SHA before Hub loading, sets `trust_remote_code=False` and `use_safetensors=True`, and fails closed instead of falling back to unsafe pickle weights.
- **Anomaly threshold single-read & validation:** `_policy_anomaly_threshold` now reads and strictly parses the policy file once (removing the internal TOCTOU double-read) and verifies `math.isfinite` and `> 0`; `_build_trace_result` fails closed on non-finite anomaly scores and documents strict `>` (`ANOMALY_THRESHOLD_EXCEEDED`).

## [1.0.0] - 2026-12-16

### Added
- **Ed25519 public-key signing (`[sign]` extra, `agent_evidence.signing`):** `agent-evidence keygen` writes an Ed25519 key pair (private key owner-only, never overwritten) and prints its fingerprint. `audit`, `gate` and `render` sign with `--signing-key-file`; `verify` and `verify-attestation` check with `--verify-key-file`, so verifiers need no secret. The Python API accepts `Ed25519PrivateKey` / `Ed25519PublicKey` (`load_private_key`, `load_public_key`) wherever it took an HMAC key, including in-toto DSSE envelopes. The MCP server reads `AGENT_EVIDENCE_SIGNING_KEY_FILE` / `AGENT_EVIDENCE_VERIFY_KEY_FILE`. The verifier's key type decides the algorithm (no algorithm confusion), PEM keys are refused as HMAC secrets, and Ed25519 uses the `cryptography` package; the core stays dependency-free.
- **Input commitments (`agent_evidence.commitment`, `agent-evidence commit`):** the caller pins the SHA-256 of the trace, baseline and policy (optionally claims, factual claims and response manifests) where the trace is captured, out of the agent's reach. `gate` and `render` take `--commitment FILE` and/or `--expect NAME=SHA256`; the Python API takes `commitment=` (`InputCommitment`, `commit_inputs`, `load_commitment`). A pinned input with different bytes is `BLOCK` (`INPUT_COMMITMENT_MISMATCH`). Attestations record `committed_inputs`, and the decision output a `commitment` section (`committed`, `mismatched`, `missing`). The GitHub Action gains `commitment-path` and `allow-uncommitted` inputs.
- **Zero-dependency core:** Core trace normalization, policy auditing, statistical baseline anomaly scoring, claim verification, response rendering, release gate, and CLI use only the Python standard library (`requires-python = ">=3.10"`).
- **Separated release-gate module (`agent_evidence.gate`):** Decoupled core `check_trace`, `verify_evidence_manifest`, `check_claims`, `check_factual_claims`, `release_decision`, and `verify_and_render` from the optional MCP server adapter.
- **Expanded deterministic action claim types:** Added `file_changed` and `command_succeeded` alongside `tool_succeeded` and `test_passed` (including zero-tests-executed detection).
- **Tamper-evident bundle & release attestation hardening:** `schema_version = "agent-evidence-1.0"`, `ATTESTATION_SCHEMA_VERSION = "agent-evidence-attestation-1.0"`, `compile_attestation()` / `verify_attestation()` / `verify_release_attestation()` binding trace manifest, claims, factual claims, and rendered response hashes with constant-time `hmac.compare_digest` and optional HMAC-SHA256 signing (`signing_key`).
- **Input-bound release attestations:** attestations now carry `tool` (`name`, `version`) and `inputs` — the SHA-256 of the exact bytes of the trace, baseline, policy, claims, factual-claims and response manifests (`null` when not supplied), checkable offline with `sha256sum`. Optional `signature.key_id` (`--key-id` on `gate`/`render`) names the signing key as an unauthenticated hint.
- **Re-checking inputs:** `verify-attestation --input-file NAME=PATH` (repeatable), `verify_release_attestation(input_paths=...)`, `verify_attestation(expected_inputs=...)` and the MCP tool's `input_paths` re-hash local files against the attested digests.
- **Whole-file verification:** `verify-attestation` / `verify_release_attestation` verify a full `gate` or `render` output part by part (status, reason codes, trace section and evidence manifest, claims, factual claims, inputs, safe response, embedded decision); extra, changed or missing parts fail. Results add `scope`, `signature`, `attested_status`, `release_allowed` and `inputs_checked`, so authenticity and release permission are read separately.
- **Explicit signature state** for bundles and attestations: `verified`, `invalid`, `absent` or `not_checked`. The MCP verify tools check signatures with a key from the server's own `AGENT_EVIDENCE_SIGNING_KEY` environment, never from tool arguments.
- **`py.typed`** now ships in the wheel and sdist; CI checks it and runs a signed gate/render/verify flow from the installed wheel.
- **Reproducible Quick Start:** `fixtures/claims_grounded.json`, `claims_unsupported.json` and `response_grounded.json` give documented `ALLOW` / `REVIEW` / `BLOCK` examples; `tests/test_readme_examples.py` runs the README commands and checks their exit codes.
- **MCP-signed gate decisions:** with `AGENT_EVIDENCE_SIGNING_KEY` (and optional `AGENT_EVIDENCE_KEY_ID`) in the server environment, the MCP `release_decision` and `verify_and_render` tools sign their attestations. Attestations carry a signed `issuer` (`local` or `mcp-server`); for MCP-issued ones `release_allowed` requires every bound input to be re-hashed by the verifier (`unchecked_inputs` lists what is missing), so the server cannot act as a signing oracle for agent-chosen inputs.
- **Race protection:** the gate hashes its inputs before and after verification; any change forces `REVIEW` (a `BLOCK` stays `BLOCK`) with reason `INPUTS_CHANGED_DURING_VERIFICATION`.
- **in-toto / DSSE export (`agent_evidence.intoto`):** wrap a release attestation or evidence bundle in an in-toto v1 Statement and sign/verify it as an HMAC-SHA256 DSSE envelope.
- **Claude Code Stop hook (`integrations/claude-code/stop-hook.py`):** blocks a turn from ending while a completion claim in the transcript is contradicted or unsupported; see `settings.example.json`.
- **GitHub Action (`action.yml`):** runs the release gate in CI and exposes `status` and `attestation-hash` outputs.
- **JUnit XML limits:** element-count and nesting-depth caps during parsing.
- **Zero-dependency real-world trace adapters (`agent_evidence.adapters`):** Added `claude-code`, `junit`, and `otel` (OpenTelemetry GenAI) importers (`import_trace`, `load_claude_code_jsonl`, `load_junit_xml`, `load_otel_json`, `parse_*`) with automatic suggested action-claim generation and XXE/DTD rejection.
- **Workspace confinement & size caps:** Added `AGENT_EVIDENCE_ROOT` / `allowed_roots` path confinement and file-size caps across gate, loader, adapters, and provenance checks (including `tool_output` provenance bound to verified trace events).
- **Full CLI (`agent-evidence`):** Added `audit`, `verify`, `verify-attestation`, `import`, `check-claims`, `check-factual`, `gate`, and `render` subcommands with deterministic exit codes (`0` = PASS/ALLOW, `1` = FAIL/BLOCK, `2` = REVIEW/INSUFFICIENT_EVIDENCE).
- **Pluggable `SecondaryVerifier` Protocol**, zero-dependency HTTP `OpenAICompatibleVerifier` (OpenAI, Ollama, vLLM, xAI via `AGENT_EVIDENCE_SECOND_VERIFIER=openai-compatible`), and hardened `GrokCliVerifier` error/executable handling.
- **Public Python API (`agent_evidence.__all__`)** and unified `AgentEvidenceError` exception hierarchy.
- **GitHub Actions CI/CD** across Python 3.10–3.13 (Ubuntu + Windows), `ruff`, `mypy`, `bandit`, and wheel smoke testing.
- **Updated MCP integrations** for Claude Code, Codex, OpenCode, Cursor, VS Code, and Grok Build.

### Changed (breaking vs. pre-release snapshots)
- **No `ALLOW` without an input commitment:** a decision whose trace, baseline and policy were not all pinned is at most `REVIEW` (`INPUTS_NOT_COMMITTED`, exit `2`), because the agent's own files agreeing with each other is not evidence. `--allow-uncommitted` / `require_commitment=False` restores `ALLOW` for local use; such attestations record no committed inputs, and `release_allowed` then requires the verifier to re-hash the trace, baseline and policy (`unchecked_inputs`). The MCP gate tools accept no commitment, so their decisions never carry committed inputs.
- **Malformed input blocks:** a duplicate trace line, an unknown claim kind, a missing or out-of-root file, or invalid JSON/UTF-8 is `BLOCK` (`INVALID_TRACE`, `INVALID_CLAIMS`, `INVALID_FACTUAL_CLAIMS`) instead of `REVIEW`, so one extra line cannot turn a `BLOCK` into `REVIEW`. Environment problems (missing NLI backend, secondary verifier, permissions) stay `REVIEW`. `INSUFFICIENT_EVIDENCE` is reported for every insufficient component, also under `BLOCK`.
- **`command_succeeded` reads the output:** a command recorded as successful whose output reports test failures or a non-zero exit is `contradicted` (`COMMAND_OUTPUT_REPORTS_FAILURE`); redacted output is `unsupported` (`COMMAND_OUTPUT_REDACTED`).
- **Verification exit codes follow release permission:** `verify` and `verify-attestation` keep `status` as the authenticity verdict, but exit `0` only for a releasable file (`release_allowed`, or a bundle whose `attested_status` is `PASS`), `1` for an authentic `BLOCK` or a bundle with findings, `2` otherwise. `verify_evidence_manifest` reports `attested_status`.
- **An `ALLOW` must bind evidence:** attestations claiming `ALLOW` without the trace bytes, audit and claims bound fail verification; `compile_attestation` downgrades such a decision to `REVIEW` (`ALLOW_WITHOUT_BOUND_EVIDENCE`).
- Tool events (`tool_call`, `tool_result`, `file_edit`, `test_result`, `command_result`) without `tool_name` are a high-severity `MISSING_TOOL_NAME` finding instead of skipping the policy checks.
- JUnit import counts passes only from `<testcase>` elements; a `tests="N"` attribute without test cases is no longer `N passed`.
- `agent-evidence-mcp` without `AGENT_EVIDENCE_ROOT` confines its tools to the current directory instead of running unconfined.
- `command_succeeded` claims now require a `command` field, matched against the event's recorded command (raw input or `command`/`cmd`/`script`). Adapters fill it in automatically.
- `test_passed` requires positive pass-count evidence in the recorded output; empty, redacted, all-deselected and zero-test output is `unsupported`, and failure markers are `contradicted`.
- `file_changed` no longer falls back to free-text or output matching; only structured path keys and patch headers count.
- Verifying a signed attestation or evidence bundle without a signing key now returns `REVIEW` (`SIGNATURE_NOT_VERIFIED`, exit `2`) instead of `PASS`; this includes the MCP `verify_release_attestation` tool, which never receives a key.
- **Rendered action claims show what the trace proves, not the agent's wording:** grounded action claims carry `verified_text` built from checked fields (tool, run, event, path, command), and `render` emits that instead of the claim's free-text `statement`; `safe_response.rendered_from` records `trace_fields` or `factual_evidence` per claim. A recorded search call can no longer carry "all tests passed".
- Policy findings (`UNAUTHORIZED_TOOL`, `MISSING_APPROVAL`, ...) now make the trace `FAIL` (decision `BLOCK`, exit `1` for `audit` and `gate`) even when the baseline is too small; a clean trace with a short baseline is still `REVIEW`.
- Attestations also bind `issuer` and `trace_hash` (the whole trace section), and `render` output gains top-level `reason_codes`.
- Verifying with a key now fails for an unsigned artifact (`signature: absent`).
- Release attestations require the `tool` and `inputs` fields; envelopes produced by pre-release snapshots no longer verify. `schema_version` stays `agent-evidence-attestation-1.0`.
- `verify_manifest` / `verify_attestation` return `False` (never raise) for malformed or non-hex hashes and empty signing keys.

### Fixed
- `python -m agent_evidence.cli` silently did nothing; it now runs the CLI.
- The gate read the trace up to three times per decision, so a log still being written could be judged against different versions and claims could be grounded in events missing from the attested bytes. The trace is now read and hashed once, and the same events feed the policy audit, action claims and factual provenance.
- Fixed a quadratic-time (ReDoS) secret-redaction regex: a 40 KB crafted string took ~7.5 s; all redaction patterns are now linear-time.
- Fixed secret-redaction bypasses via JSON-escaped keys (`\"api_key\": …`), compound env names (`AWS_SECRET_ACCESS_KEY`, `SECRET_KEY`), full-width characters, and missing Stripe/GitLab/npm/Hugging Face prefixes, without redacting token-count metadata such as `prompt_tokens`.
- Fixed numeric-delta false entailments (subject taken from another clause, subjectless claims, extra amounts in the claim).
- Factual provenance (file and `tool_output`) must now quote evidence at a sentence boundary, so "X" cannot be lifted out of "It is false that X."
- The response renderer withholds grounded segments that contain credentials.
- Fixed unhandled `KeyError` and uncaught `ResponseManifestError` in `verify_and_render` when upstream claim checks fail or return errors.
- Fixed fail-open vacuous `PASS`/`ALLOW` on empty traces, empty claim manifests, and empty response segments.
- Fixed TOCTOU double-read of `claims_path` in `check_factual_claims`.
- Fixed JSON colon secret redaction bypass (`{"api_key": "..."}`) and expanded redaction coverage across payloads and metadata fields.
- Fixed deterministic numeric-delta subject/negation mismatch bypass in `factual_verifier`.
- Offloaded blocking MCP tool calls to `asyncio.to_thread()` and made `AGENT_EVIDENCE_PRELOAD_NLI=1` degrade gracefully when `.[nli]` is not installed.
- Replaced per-concatenation anomaly scoring with independent per-run scoring and rounded `RunFeatures` for cross-platform hash determinism.
