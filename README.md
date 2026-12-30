<p align="center">
  <img src="https://raw.githubusercontent.com/RobinALG87/agent-evidence/main/docs/assets/logo.jpg" alt="agent-evidence logo" width="96" />
</p>

<h1 align="center">agent-evidence</h1>

<p align="center">
  <strong>Deterministic, local-first evidence and claim verification for any AI agent.</strong><br/>
  Zero-dependency Python core (≥3.10) · Works with <strong>Claude Code, Codex, Cursor, VS Code, OpenCode, Grok Build, GitHub Actions &amp; MCP</strong> · Cryptographic <code>ReleaseAttestation</code> &amp; <code>in-toto</code> DSSE
</p>

<p align="center">
  <a href="https://github.com/RobinALG87/agent-evidence/actions/workflows/ci.yml"><img src="https://github.com/RobinALG87/agent-evidence/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
  <a href="https://pypi.org/project/agent-evidence-core/"><img src="https://img.shields.io/pypi/v/agent-evidence-core?color=22d3ee" alt="PyPI version" /></a>
  <a href="https://pypi.org/project/agent-evidence-core/"><img src="https://img.shields.io/pypi/pyversions/agent-evidence-core" alt="Python versions" /></a>
  <img src="https://img.shields.io/badge/Core%20Dependencies-Zero%20(stdlib)-2ea44f?style=flat-square" alt="Core Dependencies: Zero (stdlib)" />
  <a href="https://github.com/RobinALG87/agent-evidence/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-10b981" alt="MIT License" /></a>
  <a href="https://huggingface.co/Granis87/agent-evidence"><img src="https://img.shields.io/badge/Hugging%20Face-Model%20%26%20Demo-f59e0b" alt="Hugging Face" /></a>
</p>

<p align="center">
  <code>pip install agent-evidence-core</code>
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/RobinALG87/agent-evidence/main/docs/assets/architecture-hero.jpg" alt="agent-evidence architecture: Any Agent or CI -> Zero-Dep Core -> Fail-Closed Gate -> Signed ReleaseAttestation" width="100%" />
</p>

<!-- mcp-name: io.github.RobinALG87/agent-evidence-mcp -->

**Zero-dependency Python core** (`>=3.10`) for auditing agent tool traces, grounding completion claims (`test_passed`, `file_changed`, `command_succeeded`, `tool_succeeded`), compiling tamper-evident SHA-256/HMAC evidence bundles and `in-toto` DSSE envelopes, and enforcing fail-closed release gates (`ALLOW` / `REVIEW` / `BLOCK`).

## Works With Your Stack (Provider-Neutral)

`agent-evidence` has **zero vendor lock-in** and verifies traces from any coding agent, orchestrator, or CI runner:

| Ecosystem / Tool | Integration Path |
| --- | --- |
| **Claude Code** | Native `Stop` hook ([setup](https://github.com/RobinALG87/agent-evidence/blob/main/integrations/README.md#claude-code-stop-hook)), JSONL importer (`--format claude-code`), &amp; stdio MCP |
| **Codex** | Codex plugin &amp; skill (`integrations/codex/agent-evidence/`), CLI, &amp; stdio MCP |
| **Cursor** | Stdio MCP config (`integrations/cursor/mcp.json`) &amp; CLI |
| **VS Code / GitHub Copilot** | Stdio MCP config (`integrations/vscode/mcp.json`) &amp; CLI |
| **OpenCode &amp; Grok Build** | Ready-to-use MCP configs (`integrations/opencode/`, `integrations/grok-build/`) |
| **GitHub Actions / Any CI** | Reusable Composite Action (`action.yml`), [PR gate example](https://github.com/RobinALG87/agent-evidence/blob/main/examples/README.md), &amp; JUnit XML importer (`--format junit`) |
| **LangGraph / CrewAI / AutoGen / Custom** | OpenTelemetry GenAI importer (`--format otel`), native JSONL, or zero-dep Python API |

## Architecture

```mermaid
flowchart LR
    subgraph Traces["1. Any Agent or CI Trace (Zero-Dep Importers)"]
        CC["Claude Code / Coding Agents"]
        JU["JUnit / Pytest / CI Runners"]
        OT["OpenTelemetry GenAI / JSONL"]
    end

    subgraph Core["2. agent-evidence Core (Python stdlib)"]
        NR["Normalize & Redact Secrets"]
        PA["Policy & Anomaly Audit"]
        CG["Deterministic Claim Grounding"]
    end

    subgraph Gate["3. Fail-Closed Release Gate"]
        AL["ALLOW (exit 0)"]
        RV["REVIEW (exit 2)"]
        BL["BLOCK (exit 1)"]
    end

    subgraph Proof["4. Tamper-Evident Proof"]
        AT["ReleaseAttestation (SHA-256 Inputs + HMAC)"]
        DS["in-toto v1 / DSSE Envelope"]
        VR["Offline verify-attestation"]
    end

    CC --> NR
    JU --> NR
    OT --> NR
    NR --> PA --> CG
    CG --> AL & RV & BL
    AL & RV & BL --> AT --> DS --> VR
```

## Why `agent-evidence`?

Coding and autonomous agents routinely report *"all tests passed"* or *"updated `auth.py`"* when tests never ran, failed, or a different tool was invoked. `agent-evidence` verifies those claims deterministically against the actual execution trace before a run is allowed to finish:

- **Trace normalization & secret redaction:** Validates and sorts JSONL traces while redacting API keys, tokens, passwords, JWTs, URL credentials, and PEM keys before hashing.
- **Deterministic policy checks:** Flags `UNAUTHORIZED_TOOL`, `MISSING_APPROVAL`, `REPEATED_FAILURE_LOOP`, and `EVENT_BUDGET_EXCEEDED`.
- **Statistical baseline anomaly scoring:** Compares each run independently against a healthy baseline (`>=3` runs) using deterministic positive z-scores.
- **Action-claim grounding:** Verifies claims against exact `(run_id, event_sequence)` action events (`thought`/`plan` events never ground a claim):
  - `test_passed` needs positive evidence in the recorded output (e.g. `12 passed`, `Ran 4 tests … OK`, go `ok pkg`, dotnet `Passed: 42`). Empty, redacted, zero-test, all-deselected or failure-bearing output never grounds.
  - `file_changed` matches only structured path arguments or patch headers (`*** Update File:`, `diff --git`), never free text or tool output.
  - `command_succeeded` requires a `command` field that must equal the recorded command.
  - `tool_succeeded` checks the recorded tool status.
- **Tamper-evident evidence bundles & release attestations:** Canonical JSON SHA-256 `manifest_hash` and `ReleaseAttestation` envelopes (`agent-evidence-attestation-1.0`) binding `status`, `trace_manifest_hash`, `claims_hash`, `factual_claims_hash`, `safe_response_hash`, the producing `tool` version, and the SHA-256 of every exact input file (`inputs`), with optional HMAC-SHA256 or Ed25519 signing and a `key_id` hint.
- **Zero-dependency trace import adapters:** Import real-world **Claude Code** JSONL transcripts, **JUnit XML** test reports, and **OpenTelemetry (OTel GenAI)** JSON spans directly into normalized traces and suggested action-claim manifests.
- **Fail-closed release gate & response renderer:** Returns `ALLOW`, `REVIEW`, or `BLOCK` with an embedded attestation and renders only hash-bound grounded response segments (`verify_and_render`).
- **Pluggable secondary verifiers & optional local NLI / MCP server:** Includes a zero-dependency `OpenAICompatibleVerifier` (OpenAI, Ollama, vLLM, xAI) alongside `GrokCliVerifier`, optional `[mcp]` stdio tooling, and optional `[nli]` local factual entailment verification (supporting `file` and `tool_output` provenance).

## Installation

Core library & CLI (zero third-party dependencies):

```bash
pip install agent-evidence-core
```

With stdio MCP server:

```bash
pip install "agent-evidence-core[mcp]"
```

With Ed25519 public-key signing (`cryptography`):

```bash
pip install "agent-evidence-core[sign]"
```

With local NLI factual verifier (`torch` + `transformers`):

```bash
pip install "agent-evidence-core[all]"
```

## Quick Start (CLI)

Every command below runs from a checkout of this repository; `tests/test_readme_examples.py` keeps the exit codes honest. Exit codes: `0` = `ALLOW`/`PASS`, `1` = `BLOCK`/`FAIL`, `2` = `REVIEW`/`INSUFFICIENT_EVIDENCE`.

First pin the inputs. `commit` records the SHA-256 of the trace, baseline and policy; run it where the trace is captured (for example the CI step that records the agent run), so the agent cannot swap the files afterwards. Without a commitment the gate never says `ALLOW`, because the files would only prove that the agent's own files agree with each other:

```bash
agent-evidence commit --input fixtures/healthy.jsonl --baseline fixtures/healthy.jsonl \
  --policy fixtures/policy.json --root . --output commitment.json

# REVIEW (exit 2): everything checks out, but nothing pinned the inputs (INPUTS_NOT_COMMITTED)
agent-evidence gate --input fixtures/healthy.jsonl --baseline fixtures/healthy.jsonl \
  --policy fixtures/policy.json --claims fixtures/claims_grounded.json --root .
```

Then run the fail-closed release gate against the commitment. The same healthy trace gives different decisions depending on what is claimed about it:

```bash
# ALLOW (exit 0): the claim matches a recorded, successful search event
agent-evidence gate --input fixtures/healthy.jsonl --baseline fixtures/healthy.jsonl \
  --policy fixtures/policy.json --claims fixtures/claims_grounded.json --root . \
  --commitment commitment.json

# REVIEW (exit 2): "all tests passed", but no test runner was ever recorded
agent-evidence gate --input fixtures/healthy.jsonl --baseline fixtures/healthy.jsonl \
  --policy fixtures/policy.json --claims fixtures/claims_unsupported.json --root . \
  --commitment commitment.json

# BLOCK (exit 1): a different trace than the one that was committed (INPUT_COMMITMENT_MISMATCH)
agent-evidence gate --input fixtures/risky.jsonl --baseline fixtures/healthy.jsonl \
  --policy fixtures/policy.json --claims fixtures/claims_grounded.json --root . \
  --commitment commitment.json
```

A committed trace that breaks policy is blocked too:

```bash
agent-evidence commit --input fixtures/risky.jsonl --baseline fixtures/healthy.jsonl \
  --policy fixtures/policy.json --root . --output risky_commitment.json

# BLOCK (exit 1): policy violations plus a claim the trace contradicts
agent-evidence gate --input fixtures/risky.jsonl --baseline fixtures/healthy.jsonl \
  --policy fixtures/policy.json --claims fixtures/claims_contradicted.json --root . \
  --commitment risky_commitment.json
```

For GitHub Code Scanning, run from the repository root and upload the SARIF file even on nonzero exit. Keep the exit code as the release decision:

```bash
# BLOCK (exit 1): report the gate reasons against fixtures/risky.jsonl
agent-evidence gate --input fixtures/risky.jsonl --baseline fixtures/healthy.jsonl \
  --policy fixtures/policy.json --claims fixtures/claims_contradicted.json --root . \
  --commitment risky_commitment.json --format sarif --output results.sarif
```

`--format sarif` replaces the default JSON report, not the checks. Keep default JSON if you need the bundle, attestation or rendered response. `gate` and `render` report decision reasons; `audit` reports policy findings; `check-claims` and `check-factual` report ungrounded claim reasons. Locations point to the trace (the claims file for `check-factual`), not guessed line numbers. `verify` and `verify-attestation` point to the artifact being verified. Passing scans have no results. Failures are errors and review findings are warnings. `import --format` still selects the input adapter.

Instead of a file, single digests can be passed with `--expect NAME=SHA256` (repeatable), which is convenient for CI job outputs. `--allow-uncommitted` restores the old behaviour for local experiments; the attestation then records no committed inputs, and a verifier must re-hash the trace, baseline and policy itself before it treats the `ALLOW` as a release.

Render only verified text. Action claims are shown as what the trace proves, never as the agent's own wording:

```bash
agent-evidence render --input fixtures/healthy.jsonl --baseline fixtures/healthy.jsonl \
  --policy fixtures/policy.json --claims fixtures/claims_grounded.json \
  --response-manifest fixtures/response_grounded.json --root . --commitment commitment.json
# safe_response.text: "Tool `search` completed successfully (run `h1`, event 1)."
```

Sign a gate result, then verify it later (see [Verifying a release attestation](#verifying-a-release-attestation)):

```bash
export SIGNING_KEY=change-me   # in CI: a secret the agent cannot read
agent-evidence gate --input fixtures/healthy.jsonl --baseline fixtures/healthy.jsonl \
  --policy fixtures/policy.json --claims fixtures/claims_grounded.json --root . \
  --commitment commitment.json --signing-key "$SIGNING_KEY" --key-id ci-2026-12 --output gate_output.json
agent-evidence verify-attestation --attestation gate_output.json --root . \
  --signing-key "$SIGNING_KEY" \
  --input-file trace=fixtures/healthy.jsonl --input-file claims_manifest=fixtures/claims_grounded.json
```

Compile and verify a tamper-evident evidence bundle:

```bash
agent-evidence audit --input fixtures/healthy.jsonl --baseline fixtures/healthy.jsonl \
  --policy fixtures/policy.json --output evidence.json
agent-evidence verify --bundle evidence.json
```

Import a real-world trace (`claude-code`, `junit`, or `otel`) into normalized JSONL and suggested claims:

```bash
agent-evidence import \
  --format junit \
  --input pytest-junit.xml \
  --output trace.jsonl \
  --claims-output claims.json
```

## Pull Request Gate Example

For a copy-pasteable GitHub Actions workflow that runs `agent-evidence` offline against fixtures with least-privilege permissions (`contents: read`, `pull-requests: write`) and posts a concise pass/fail summary comment on pull requests, see [`examples/github-actions-pr-gate.yml`](https://github.com/RobinALG87/agent-evidence/blob/main/examples/github-actions-pr-gate.yml) and [`examples/README.md`](https://github.com/RobinALG87/agent-evidence/blob/main/examples/README.md).

## Verifying a release attestation

Every `gate` and `render` result embeds an `attestation`. Its `inputs` block records the SHA-256 of the exact bytes of each file the decision was made from (`null` when a file was not supplied):

```json
"tool": {"name": "agent-evidence", "version": "1.0.2"},
"inputs": {
  "trace": "9171821d…", "baseline": "9171821d…", "policy": "672b32de…",
  "claims_manifest": "b56430b0…", "factual_claims_manifest": null, "response_manifest": null
},
"committed_inputs": ["baseline", "policy", "trace"],
"signature": {"algorithm": "hmac-sha256", "key_id": "ci-2026-12", "value": "…"}
```

`committed_inputs` names the inputs whose bytes were pinned by an input commitment before the gate ran and were found unchanged. Pin them where the trace is captured, sign in CI with a key the agent cannot read, and optionally name the key with `--key-id`:

```bash
agent-evidence commit --input trace.jsonl --baseline baseline.jsonl --policy policy.json \
  --root . --output commitment.json          # capture step, out of the agent's reach
agent-evidence gate --input trace.jsonl --baseline baseline.jsonl --policy policy.json \
  --claims claims.json --root . --commitment commitment.json \
  --signing-key "$SIGNING_KEY" --key-id ci-2026-12 --output gate.json
```

The commitment is plain JSON with no signature of its own: it is only as trustworthy as the place it is stored (a job output or protected artifact the agent cannot write). A pinned input with different bytes is `BLOCK` (`INPUT_COMMITMENT_MISMATCH`); a decision without pinned trace, baseline and policy is at most `REVIEW` (`INPUTS_NOT_COMMITTED`).

Later, check the signature **and** that the files you have are the ones that were judged (repeat `--input-file` per file; names are `trace`, `baseline`, `policy`, `claims_manifest`, `factual_claims_manifest`, `response_manifest`):

```bash
agent-evidence verify-attestation --attestation gate.json --root . \
  --signing-key "$SIGNING_KEY" \
  --input-file trace=trace.jsonl --input-file claims_manifest=claims.json
```

`verify-attestation` accepts a bare attestation, a full `gate` output or a full `render` output. For a full file it checks **every** bound part against the attestation (status, reason codes, the trace section and its evidence manifest, claims, factual claims, inputs, and for `render` the safe response and the embedded decision); an edited, added or removed part fails. The result separates authenticity from permission:

| Field | Meaning |
| --- | --- |
| `status` | `PASS` authentic, `FAIL` tampered or wrong key, `REVIEW` signature present but not checked |
| `scope` | `attestation`, `gate_output` or `render_output`: what was checked |
| `signature` | `verified`, `invalid`, `absent` or `not_checked` |
| `attested_status` | the release decision the file carries (`ALLOW` / `REVIEW` / `BLOCK`) |
| `release_allowed` | `true` only for `PASS` + `verified` signature + attested `ALLOW`, with trace, baseline and policy either in `committed_inputs` or re-hashed now with `--input-file` (for `issuer: "mcp-server"` every bound input must be re-hashed) |
| `committed_inputs` | inputs pinned by a commitment when the gate ran |
| `unchecked_inputs` | inputs that still need `--input-file` before an `ALLOW` counts |
| `issuer` | `local` (CLI / API / CI) or `mcp-server` (decided on behalf of the calling agent) |

An authentic `BLOCK` is valid but never releasable. A bare attestation proves only itself; add `--input-file` to tie it to the original files.

A changed file, a wrong key, or an `--input-file` the attestation never covered all fail (exit `1`). Verifying a signed attestation without `--signing-key` gives `REVIEW` with `SIGNATURE_NOT_VERIFIED` (exit `2`), because the signature was not checked. The attestation and input files must lie under `--root` (or `AGENT_EVIDENCE_ROOT`); paths outside it give `INSUFFICIENT_EVIDENCE`. Because the digests are of the raw bytes, `sha256sum trace.jsonl` gives the same value without installing anything. If an input file changes while the gate is running, the decision is downgraded to `REVIEW` with `INPUTS_CHANGED_DURING_VERIFICATION`.

### Public-key signing (Ed25519)

HMAC is a shared secret: everyone who can verify can also forge. With the `[sign]` extra, CI signs with an Ed25519 private key and verifiers only need the public key:

```bash
agent-evidence keygen --private-key ci.key --public-key ci.pub   # prints the key fingerprint
agent-evidence gate --input trace.jsonl --baseline baseline.jsonl --policy policy.json \
  --claims claims.json --root . --commitment commitment.json \
  --signing-key-file ci.key --key-id "ed25519:…" --output gate.json
agent-evidence verify-attestation --attestation gate.json --root . --verify-key-file ci.pub
```

`--signing-key-file` works for `audit`, `gate` and `render`; `--verify-key-file` for `verify` and `verify-attestation`. The algorithm is decided by the verifier's key, never by the artifact: a public key only accepts `ed25519` signatures, and a PEM key passed as an HMAC `--signing-key` is refused (otherwise anyone could "sign" with the public key). in-toto DSSE envelopes (`sign_dsse_envelope`) accept an `Ed25519PrivateKey` too and produce standard Ed25519 DSSE signatures. Without `cryptography` installed, Ed25519 keys cannot be loaded and the command fails (exit `2`), never verifying anything. In Python, pass `load_private_key(path)` / `load_public_key(path)` as `signing_key`.

## Quick Start (Python API)

```python
from agent_evidence import (
    AuditPolicy,
    compile_evidence,
    group_runs,
    load_jsonl,
    release_decision,
    verify_manifest,
)

events = load_jsonl("fixtures/healthy.jsonl")
baseline = group_runs(events)
policy = AuditPolicy(
    allowed_tools=frozenset({"read", "search", "write", "pytest"}),
    approval_required=frozenset({"write"}),
    max_events=25,
)

bundle = compile_evidence(events, policy, baseline, signing_key="ci-secret")
assert verify_manifest(bundle, signing_key="ci-secret")
```

## MCP Server

Start the local stdio MCP server (or run zero-install via `uvx`):

```bash
AGENT_EVIDENCE_ROOT=. agent-evidence-mcp
# or without pre-installing:
AGENT_EVIDENCE_ROOT=. uvx --from "agent-evidence-core[mcp]" agent-evidence-mcp
```

Signing keys live only in the **server's** own environment, never in tool arguments, so the calling model cannot supply or read them:

```bash
AGENT_EVIDENCE_ROOT=. AGENT_EVIDENCE_SIGNING_KEY="$SIGNING_KEY" AGENT_EVIDENCE_KEY_ID=mcp-2026-12 agent-evidence-mcp
```

With the key set, `release_decision` and `verify_and_render` sign their attestations and the verify tools check signatures; without it, MCP attestations are unsigned and signed artifacts are reported as `REVIEW` / `not_checked`. For Ed25519 use `AGENT_EVIDENCE_SIGNING_KEY_FILE` (private key PEM, to sign) and/or `AGENT_EVIDENCE_VERIFY_KEY_FILE` (public key PEM, to verify); a server that only verifies then holds no secret at all. Configuring both an HMAC key and Ed25519 key files is an error.

MCP-issued attestations carry `issuer: "mcp-server"` inside the signed body. The calling agent chose every input path (trace, policy, baseline, claims), so the server's signature proves only that the decision was computed correctly from those exact bytes, not that they were the right ones: an agent can point the gate at its own permissive policy and get a genuine, signed `ALLOW`. For that reason `release_allowed` stays `false` for MCP-issued attestations until the verifier has re-hashed **every** bound input from files it trusts (`--input-file`); the result lists what is still missing in `unchecked_inputs`. Attestations from the CLI or Python API carry `issuer: "local"`. MCP tools accept no input commitment (one supplied by the agent would prove nothing), so their attestations always have empty `committed_inputs`; the MCP `release_decision` still reports `ALLOW` as a self-check for the agent, but it is never a release on its own.

Exposed MCP tools:
- `check_trace` — policy and baseline anomaly audit
- `verify_evidence_manifest` — bundle schema + hash verification, with the signature state
- `verify_release_attestation` — attestation, gate or render file verification (see the table above), optionally re-hashing local `input_paths`
- `check_claims` — deterministic action-claim grounding
- `check_factual_claims` — provenance-checked factual verification (deterministic + optional NLI / `OpenAICompatibleVerifier`)
- `release_decision` — unified fail-closed gate (`ALLOW` / `REVIEW` / `BLOCK`) with embedded attestation
- `verify_and_render` — release gate + hash-bound verified response rendering with embedded attestation

Ready-to-use configs for Claude Code, Codex, Cursor, VS Code, OpenCode, and Grok Build live under [`integrations/`](https://github.com/RobinALG87/agent-evidence/blob/main/integrations/README.md).

## Benchmarks

Run the deterministic benchmarks (stdout-only by default):

```bash
python benchmarks/run_benchmark.py
python benchmarks/hallucination_benchmark.py
```

## Security

See [`SECURITY.md`](https://github.com/RobinALG87/agent-evidence/blob/main/SECURITY.md) for workspace confinement (`AGENT_EVIDENCE_ROOT`), HMAC and Ed25519 signing, and vulnerability reporting.

## Related Tools

- **[MnemoCore](https://github.com/RobinALG87/MnemoCore-Persistent-Cognitive-Ai-Memory)** — Local-first, zero-dependency bitemporal SQLite memory engine & read-only-by-default stdio MCP server for AI agents (`pip install mnemocore`, OWASP ASI06 provenance & cryptographic erasure). Pairs naturally with `agent-evidence` for end-to-end auditable agent workflows.
- **[agent-firewall](https://github.com/RobinALG87/agent-firewall)** — Deterministic, zero-dependency stdio MCP security proxy with tool pinning, durable taint tracking, secret scrubbing, and native `agent-evidence` trace output.

## License

MIT — see [`LICENSE`](https://github.com/RobinALG87/agent-evidence/blob/main/LICENSE).
