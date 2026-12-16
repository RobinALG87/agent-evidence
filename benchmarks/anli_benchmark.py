from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from agent_evidence.factual_verifier import NliBackend, TransformerNliBackend, verify_factual_claims  # noqa: E402

_EXPECTED = {"e": "grounded", "c": "contradicted", "n": "unsupported"}


def _stable_key(row: dict[str, Any]) -> str:
    return hashlib.sha256(str(row.get("uid", "")).encode("utf-8")).hexdigest()


def run_anli_benchmark(
    dataset_path: str | Path,
    backend: NliBackend,
    *,
    per_label: int = 20,
    allow_model_decisions: bool = True,
) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for line in Path(dataset_path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            raw = json.loads(line)
            if isinstance(raw, dict) and raw.get("label") in _EXPECTED:
                rows.append(raw)
    selected: list[dict[str, Any]] = []
    by_label: Counter[str] = Counter()
    for row in sorted(rows, key=_stable_key):
        label = row["label"]
        if by_label[label] < per_label:
            selected.append(row)
            by_label[label] += 1
    if any(by_label[label] < per_label for label in _EXPECTED):
        raise ValueError(f"dataset lacks {per_label} cases for every ANLI label")

    manifest = {
        "claims": [
            {
                "id": row["uid"],
                "statement": row["hypothesis"],
                "evidence": [{"id": f"{row['uid']}-context", "text": row["context"]}],
            }
            for row in selected
        ]
    }
    verified = verify_factual_claims(
        manifest,
        backend,
        allow_nli_grounding=allow_model_decisions,
        allow_nli_contradiction=allow_model_decisions,
    )
    verified_claims = verified["claims"]
    assert isinstance(verified_claims, list)

    expected_by_id = {row["uid"]: _EXPECTED[row["label"]] for row in selected}
    result_rows = [
        {
            "id": item["id"],
            "expected": expected_by_id[item["id"]],
            "actual": item["status"],
            "matched": item["status"] == expected_by_id[item["id"]],
        }
        for item in verified_claims
    ]
    hallucinations = [row for row in result_rows if row["expected"] != "grounded"]
    false_grounded = sum(row["actual"] == "grounded" for row in hallucinations)
    confusion = Counter(f"{row['expected']}->{row['actual']}" for row in result_rows)
    return {
        "dataset": "ANLI R3 test",
        "selection": "sha256(uid), balanced without tuning",
        "case_count": len(result_rows),
        "matched": sum(row["matched"] for row in result_rows),
        "accuracy": round(sum(row["matched"] for row in result_rows) / len(result_rows), 6),
        "hallucination_cases": len(hallucinations),
        "false_grounded": false_grounded,
        "hallucination_recall": round((len(hallucinations) - false_grounded) / len(hallucinations), 6),
        "false_rejections": sum(row["expected"] == "grounded" and row["actual"] != "grounded" for row in result_rows),
        "confusion": dict(sorted(confusion.items())),
        "cases": result_rows,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run ANLI R3 factual verification benchmark.")
    parser.add_argument("--dataset", type=Path, default=None, help="Path to local ANLI R3 test.jsonl.")
    parser.add_argument("--per-label", type=int, default=20, help="Cases per label (e/c/n).")
    parser.add_argument("--output", type=Path, default=None, help="Optional JSON file path to write results.")
    args = parser.parse_args()

    if args.dataset and args.dataset.exists():
        backend = TransformerNliBackend()
        diagnostic = run_anli_benchmark(args.dataset, backend, per_label=args.per_label, allow_model_decisions=True)
        safe_mode = run_anli_benchmark(args.dataset, backend, per_label=args.per_label, allow_model_decisions=False)
        result = {"diagnostic_nli_only": diagnostic, "safe_production_mode": safe_mode}
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
        summary = {
            mode: {key: value for key, value in payload.items() if key != "cases"}
            for mode, payload in result.items()
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print("Pass --dataset path/to/anli_r3_test.jsonl to run the full ANLI benchmark.")
