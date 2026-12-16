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
