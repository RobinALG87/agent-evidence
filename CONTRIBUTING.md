# Contributing to `agent-evidence`

Thank you for your interest in contributing to `agent-evidence`!

## Development Setup

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows: .\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev,mcp]"
```

## Verification Gate

Before opening a pull request, please ensure all checks pass:

```bash
python -m pytest
ruff check src tests benchmarks
mypy src/agent_evidence
bandit -r src/agent_evidence -ll
```

## Design Principles

1. **Zero-dependency core:** Core verification (`normalizer`, `checks`, `anomaly`, `evidence`, `claims`, `gate`, `cli`) must remain Python standard library only. Optional features (`mcp`, `nli`) belong in optional extras.
2. **Fail-closed by default:** Empty traces, empty claim manifests, missing provenance, or malformed inputs must never return `PASS` or `ALLOW`.
3. **Deterministic & canonical:** Given identical inputs, bundles and hashes must be byte-for-byte reproducible across platforms.
4. **No real secrets in tests:** Use clearly synthetic or string-concatenated fixtures for redaction tests.
