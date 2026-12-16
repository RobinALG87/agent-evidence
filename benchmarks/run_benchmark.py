from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from agent_evidence.checks import AuditPolicy  # noqa: E402
from agent_evidence.evidence import compile_evidence  # noqa: E402
from agent_evidence.normalizer import group_runs, load_jsonl  # noqa: E402


def _policy() -> AuditPolicy:
    raw = json.loads((ROOT / "fixtures" / "policy.json").read_text(encoding="utf-8"))
    return AuditPolicy.from_mapping(raw)


def run_benchmark(output_dir: Path | None = None) -> dict[str, Any]:
    healthy_runs = group_runs(load_jsonl(ROOT / "fixtures" / "healthy.jsonl"))
    healthy_candidate = healthy_runs.pop("healthy_candidate")
    risky = group_runs(load_jsonl(ROOT / "fixtures" / "risky.jsonl"))["risky"]
    policy = _policy()
    healthy_bundle = compile_evidence(healthy_candidate, policy, healthy_runs)
    risky_bundle = compile_evidence(risky, policy, healthy_runs)
    risky_repeat = compile_evidence(risky, policy, healthy_runs)
    healthy_findings = healthy_bundle["findings"]
    risky_findings = risky_bundle["findings"]
    healthy_anomaly = healthy_bundle["anomaly"]
    risky_anomaly = risky_bundle["anomaly"]
    assert isinstance(healthy_findings, list)
    assert isinstance(risky_findings, list)
    assert isinstance(healthy_anomaly, dict)
    assert isinstance(risky_anomaly, dict)
    result: dict[str, Any] = {
        "healthy_finding_count": len(healthy_findings),
        "risky_finding_count": len(risky_findings),
        "healthy_anomaly_score": healthy_anomaly["score"],
        "risky_anomaly_score": risky_anomaly["score"],
        "deterministic_repeat": risky_bundle == risky_repeat,
        "risky_manifest_verified": risky_bundle["manifest_hash"] == risky_repeat["manifest_hash"],
    }
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "benchmark.json").write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run deterministic trace audit separation benchmark.")
    parser.add_argument("--output-dir", type=Path, default=None, help="Optional directory to write benchmark.json.")
    args = parser.parse_args()
    print(json.dumps(run_benchmark(output_dir=args.output_dir), indent=2, sort_keys=True))
