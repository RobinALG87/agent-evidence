from __future__ import annotations

import argparse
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


def run_factual_hallucination_benchmark(cases_path: str | Path, backend: NliBackend) -> dict[str, Any]:
    raw = json.loads(Path(cases_path).read_text(encoding="utf-8"))
    cases = raw.get("cases", []) if isinstance(raw, dict) else []
    if not isinstance(cases, list) or not cases:
        raise ValueError("benchmark must contain at least one case")

    claims = [
        {
            "id": case["id"],
            "statement": case["claim"],
            "evidence": [{"id": f"{case['id']}-evidence", "text": case["evidence"]}],
        }
        for case in cases
    ]
    verified = verify_factual_claims(
        {"claims": claims},
        backend,
        allow_nli_grounding=True,
        allow_nli_contradiction=True,
    )
    verified_claims = verified["claims"]
    assert isinstance(verified_claims, list)

    actual_by_id = {item["id"]: item["status"] for item in verified_claims}
    rows = [
        {
            "id": case["id"],
            "expected": case["expected"],
            "actual": actual_by_id[case["id"]],
            "matched": actual_by_id[case["id"]] == case["expected"],
        }
        for case in cases
    ]
    hallucinations = [row for row in rows if row["expected"] != "grounded"]
    false_grounded = sum(row["actual"] == "grounded" for row in hallucinations)
    confusion = Counter(f"{row['expected']}->{row['actual']}" for row in rows)
    return {
        "case_count": len(rows),
        "matched": sum(row["matched"] for row in rows),
        "accuracy": round(sum(row["matched"] for row in rows) / len(rows), 6),
        "hallucination_cases": len(hallucinations),
        "false_grounded": false_grounded,
        "hallucination_recall": round((len(hallucinations) - false_grounded) / len(hallucinations), 6) if hallucinations else 1.0,
        "false_rejections": sum(row["expected"] == "grounded" and row["actual"] != "grounded" for row in rows),
        "confusion": dict(sorted(confusion.items())),
        "cases": rows,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run local NLI factual hallucination benchmark.")
    parser.add_argument(
        "--dataset",
        type=Path,
        default=ROOT / "fixtures" / "factual_hallucination_cases.json",
        help="Path to benchmark cases JSON.",
    )
    parser.add_argument("--output", type=Path, default=None, help="Optional JSON file path to write results.")
    args = parser.parse_args()
    result = run_factual_hallucination_benchmark(args.dataset, TransformerNliBackend())
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
