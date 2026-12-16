# Agent Evidence Hallucination Benchmarks

This directory contains deterministic and optional NLI benchmarks for evaluating `agent-evidence`'s fail-closed release gate.

## 1. Trace Audit & Determinism (`run_benchmark.py`)

Verifies healthy vs. risky trace separation, statistical baseline anomaly scoring, and byte-for-byte manifest hash repeatability:

```bash
python benchmarks/run_benchmark.py
```

## 2. Deterministic Action-Claim Simulation (`hallucination_benchmark.py`)

Tests 8 coding-agent completion scenarios against the real `release_decision` gate:
- Grounded `test_passed` and `file_changed` claims (`ALLOW`)
- Contradicted test failures (`BLOCK`)
- Zero-tests-executed disguised as pass (`REVIEW`)
- Invented tool calls, wrong tool citations, mixed claims, and semantic tool mismatches (`REVIEW`)

```bash
python benchmarks/hallucination_benchmark.py
```

## 3. Optional NLI Factual Benchmarks (`factual_hallucination_benchmark.py`, `anli_benchmark.py`)

Requires `pip install -e ".[nli]"`:

```bash
python benchmarks/factual_hallucination_benchmark.py
python benchmarks/anli_benchmark.py --dataset path/to/anli_r3_test.jsonl
```

All benchmark scripts print JSON to stdout by default and do not write untracked files into the repository unless `--output` / `--output-dir` is explicitly provided.
