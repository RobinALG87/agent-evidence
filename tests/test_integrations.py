import json
from pathlib import Path

ROOT = Path(__file__).parents[1]


def test_harness_integrations_launch_agent_evidence_mcp():
    json_files = [
        ROOT / "integrations/codex/agent-evidence/.mcp.json",
        ROOT / "integrations/claude-code/.mcp.json",
        ROOT / "integrations/opencode/opencode.json",
        ROOT / "integrations/cursor/mcp.json",
        ROOT / "integrations/vscode/mcp.json",
    ]
    for path in json_files:
        raw = json.loads(path.read_text(encoding="utf-8"))
        serialized = json.dumps(raw)
        assert "agent-evidence-mcp" in serialized
        assert "omega" not in serialized.lower()
        assert "PRELOAD_NLI" not in serialized

    grok_installer = (ROOT / "integrations/grok-build/install.ps1").read_text(encoding="utf-8")
    assert "agent-evidence-mcp" in grok_installer
    assert "omega" not in grok_installer.lower()


def test_codex_plugin_manifest_declares_mcp_server():
    manifest = json.loads(
        (ROOT / "integrations/codex/agent-evidence/.codex-plugin/plugin.json").read_text(
            encoding="utf-8"
        )
    )

    assert manifest["name"] == "agent-evidence"
    assert manifest["mcpServers"] == "./.mcp.json"


def test_github_actions_pr_gate_example_contract():
    workflow_path = ROOT / "examples/github-actions-pr-gate.yml"
    readme_path = ROOT / "examples/README.md"
    assert workflow_path.is_file()
    assert readme_path.is_file()

    text = workflow_path.read_text(encoding="utf-8")
    assert "contents: read" in text
    assert "pull-requests: write" in text
    assert "github.event.pull_request.head.repo.full_name == github.repository" in text
    assert "agent-evidence commit" in text
    assert "agent-evidence gate" in text
    assert 'exit "${{ steps.gate.outputs.exit_code || 2 }}"' in text
    for fixture in ("fixtures/healthy.jsonl", "fixtures/policy.json", "fixtures/claims_grounded.json"):
        assert fixture in text
        assert (ROOT / fixture).is_file()

    assert "github-actions-pr-gate.yml" in (ROOT / "README.md").read_text(encoding="utf-8")


def test_mcp_registry_workflow_contract():
    wf = (ROOT / ".github/workflows/mcp-registry-publish.yml").read_text(encoding="utf-8")
    assert "id-token: write" in wf
    assert "contents: read" in wf
    assert "./mcp-publisher validate" in wf
    assert "./mcp-publisher publish --skip-existing" in wf
    assert "sha256sum -c -" in wf
