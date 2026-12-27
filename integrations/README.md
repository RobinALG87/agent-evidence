# MCP Client Integrations

`agent-evidence` exposes a local stdio MCP server (`agent-evidence-mcp`) backed by the same fail-closed release gate as the CLI and Python API.

## Prerequisites

Install with the optional `mcp` extra:

```bash
pip install "agent-evidence-core[mcp]"
```

Optional local NLI factual verification:

```bash
pip install "agent-evidence-core[all]"
```

## Available Client Configs

| Client | Config Path |
| --- | --- |
| Claude Code | `integrations/claude-code/.mcp.json` |
| Codex | `integrations/codex/agent-evidence/` |
| Cursor | `integrations/cursor/mcp.json` |
| VS Code / Copilot | `integrations/vscode/mcp.json` |
| OpenCode | `integrations/opencode/opencode.json` |
| Grok Build | `integrations/grok-build/install.ps1` |

## Claude Code Stop hook

`integrations/claude-code/stop-hook.py` checks the session transcript when Claude Code is about to finish, and blocks once if a recorded command, test or file edit failed or cannot be verified.

1. Install the package for the Python that runs the hook: `pip install agent-evidence-core`.
2. Copy `stop-hook.py` into your project and merge `integrations/claude-code/settings.example.json` into `.claude/settings.json`. Adjust the path to the script, and use `python` instead of `python3` on Windows.

Transcripts are read only from `~/.claude/projects` (or `$CLAUDE_CONFIG_DIR/projects`), the project directory and `AGENT_EVIDENCE_ROOT`. Set `AGENT_EVIDENCE_ALLOW_TRANSCRIPT_OUTSIDE_CWD=0` to leave out the Claude Code directory.

The hook reads the whole session and looks for failure words in command output, so a long session can be blocked by old or harmless output. Claims made only in prose are not checked.

## Environment Variables

- `AGENT_EVIDENCE_ROOT` *(recommended)*: Confines all file reads and provenance checks to this workspace directory.
- `AGENT_EVIDENCE_PRELOAD_NLI=1` *(optional)*: Preloads the local NLI model on server startup (requires `.[nli]`; degrades gracefully with a warning if not installed).
- `AGENT_EVIDENCE_SECOND_VERIFIER=grok` *(optional, experimental)*: Enables secondary CLI consensus for NLI candidate claims.
