# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Security Model & Threat Boundaries

`agent-evidence` is designed with **fail-closed** verification semantics:

- **Workspace confinement:** Set `AGENT_EVIDENCE_ROOT` (or pass `--root` / `allowed_roots`) whenever running the MCP server or evaluating untrusted manifests so file reads and provenance checks cannot escape the target workspace.
- **Tamper-evident bundles:** Evidence bundles bind normalized events (`input_hash`), policy (`policy_hash`), baseline (`baseline_hash`), findings, and anomaly scores into a canonical SHA-256 `manifest_hash`. When verifying bundles produced in an environment where an agent has write access, provide an out-of-band HMAC `--signing-key`.
- **Input commitments:** an attestation proves that a decision was computed from certain bytes, not that they were the right bytes. Run `agent-evidence commit` where the trace is captured, in a step the agent cannot influence, and store the commitment somewhere the agent cannot write (a CI job output or protected artifact): the commitment is unsigned and only as trustworthy as that place. The gate never returns `ALLOW` without pinned trace, baseline and policy (`INPUTS_NOT_COMMITTED`), and a pinned input with other bytes is `BLOCK` (`INPUT_COMMITMENT_MISMATCH`). A commitment does not make the trace true: if the agent itself writes the trace that the harness pins, the commitment only fixes the agent's version. Capture the trace from the harness (tool runner, transcript, CI logs), not from the agent's own output.
- **Release attestations:** `gate`/`render` attestations bind the decision to the SHA-256 of each exact input file (`inputs`), the producing `tool` version, and the hashes of claims, factual claims and the rendered response. Without a signing key, `attestation_hash` only detects accidental corruption: anyone who can edit the file can recompute it. Verifying a *signed* attestation or bundle without a key returns `REVIEW` (`SIGNATURE_NOT_VERIFIED`, exit `2`), never `PASS`; a tampered one still returns `FAIL`. An attacker can still strip the signature and recompute the hash, which only a verifier holding the key catches, so **always pass `--signing-key` when authenticity matters**. Keep the key outside the agent's reach (e.g. a CI secret); for that reason the MCP tools never take a key as a tool argument: they read it from the server's own `AGENT_EVIDENCE_SIGNING_KEY` environment and, without it, report signed artifacts as `REVIEW` / `not_checked`. With a key, a missing (`absent`) or `invalid` signature fails.
- **MCP-signed decisions are not a release on their own:** with `AGENT_EVIDENCE_SIGNING_KEY` set, the MCP gate signs its decisions with `issuer: "mcp-server"`. The calling agent chose the trace, policy, baseline and claims paths, so the server would otherwise be a signing oracle: a permissive policy of the agent's own yields a genuine, signed `ALLOW`. Verification therefore keeps `release_allowed` false for MCP-issued attestations until every bound input has been re-hashed from trusted files (`unchecked_inputs` lists the rest). The issuer is inside the signed body and cannot be relabelled. Prefer a separate key for the MCP server from the CI key, so a CI-only consumer can reject MCP decisions outright.
- **Authentic is not the same as releasable:** verification reports `status` (is the file authentic), `attested_status` (the decision it carries) and `release_allowed` (`PASS` + `verified` signature + attested `ALLOW`). Full gate/render files are checked part by part, so surrounding text, sections or an outer status edited after signing fail. Automation should require `release_allowed`, not just `PASS`.
- **Verified text:** for action claims the renderer shows only text built from checked trace fields; the agent's own wording is never presented as verified. Factual claims are shown as written only after their statement was checked against provenance-bound evidence. Who may author verified free text beyond that is a product decision; until it is made, have a human review free text.
- **HMAC vs. Ed25519:** HMAC-SHA256 is symmetric, so every verifier holds a key that can also forge. Prefer Ed25519 (`pip install "agent-evidence-core[sign]"`, `agent-evidence keygen`) whenever verifiers are not fully trusted: CI keeps the private key (`--signing-key-file`), everyone else gets the public key (`--verify-key-file`). The verifier's key type fixes the algorithm, so an artifact cannot downgrade an Ed25519 verifier to HMAC, and PEM keys are refused as HMAC secrets. Ed25519 is implemented by the `cryptography` package, not by this project; without it Ed25519 keys cannot be loaded and nothing verifies. Signing is still optional by default and the signature carries no time, subject or nonce, so a signed decision does not expire and is not tied to a repository or commit on its own.
- **`key_id` is a hint, not proof:** like DSSE `keyid`, `signature.key_id` is not covered by the signature. It only helps select a key; a forged id just selects a key that then fails the HMAC check.
- **Input binding and races:** `verify-attestation --input-file NAME=PATH` re-hashes local files against the attested digests; an input the attestation did not cover fails rather than passing vacuously. The gate hashes its inputs before and after verification and never returns `ALLOW` if they changed in between (`INPUTS_CHANGED_DURING_VERIFICATION`).
- **Secret redaction:** Trace normalization redacts common secret formats (`api_key`, `password`, `token`, `Bearer`/`Basic`, URL credentials, GitHub/AWS/Slack/Google/xAI/OpenAI keys, JWTs, PEM private keys) across payload and metadata fields before hashing or bundling.
- **No self-grading:** Deterministic checks always take precedence over model-based NLI; NLI alone never auto-grounds or auto-blocks without explicit opt-in or independent consensus.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.
Instead, use GitHub Security Advisories ("Report a vulnerability" in the repository Security tab) with:

- A clear description of the issue and affected component
- Minimal reproduction steps or test fixture
- Any suggested mitigation

You will receive an acknowledgement as quickly as possible.
