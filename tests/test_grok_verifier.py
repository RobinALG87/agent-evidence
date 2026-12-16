import json
import subprocess

import pytest

from agent_evidence.grok_verifier import GrokCliVerifier, GrokVerifierError, ReviewItem


def test_grok_verifier_uses_structured_offline_review(tmp_path):
    seen = {}

    def fake_runner(command, **kwargs):
        seen["command"] = command
        prompt_path = command[command.index("--prompt-file") + 1]
        assert prompt_path.endswith(".txt")
        with open(prompt_path, encoding="utf-8") as handle:
            assert handle.read().startswith("Items to classify as JSON data:")
        return subprocess.CompletedProcess(
            command,
            0,
            stdout=json.dumps(
                {
                    "structuredOutput": {
                        "results": [
                            {"id": "c1", "label": "entailed"},
                            {"id": "c2", "label": "unknown"},
                        ]
                    }
                }
            ),
            stderr="",
        )

    verifier = GrokCliVerifier(runner=fake_runner, temp_dir=tmp_path)

    result = verifier.review(
        [
            ReviewItem("c1", "Evidence one.", "Claim one."),
            ReviewItem("c2", "Evidence two.", "Claim two."),
        ]
    )

    assert result == {"c1": "entailed", "c2": "unknown"}
    assert "--json-schema" in seen["command"]
    assert "--disable-web-search" in seen["command"]
    assert "--no-memory" in seen["command"]


def test_grok_verifier_rejects_missing_result(tmp_path):
    def fake_runner(command, **kwargs):
        return subprocess.CompletedProcess(
            command,
            0,
            stdout=json.dumps({"structuredOutput": {"results": [{"id": "c1", "label": "entailed"}]}}),
            stderr="",
        )

    verifier = GrokCliVerifier(runner=fake_runner, temp_dir=tmp_path)

    with pytest.raises(GrokVerifierError, match="result ids"):
        verifier.review(
            [
                ReviewItem("c1", "Evidence one.", "Claim one."),
                ReviewItem("c2", "Evidence two.", "Claim two."),
            ]
        )


def test_grok_verifier_surfaces_cli_error(tmp_path):
    def fake_runner(command, **kwargs):
        return subprocess.CompletedProcess(command, 1, stdout="", stderr="invalid option")

    verifier = GrokCliVerifier(runner=fake_runner, temp_dir=tmp_path)

    with pytest.raises(GrokVerifierError, match="invalid option"):
        verifier.review([ReviewItem("c1", "Evidence.", "Claim.")])
