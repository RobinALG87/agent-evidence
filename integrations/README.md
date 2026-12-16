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

## Environment Variables

- `AGENT_EVIDENCE_ROOT` *(recommended)*: Confines all file reads and provenance checks to this workspace directory.
- `AGENT_EVIDENCE_PRELOAD_NLI=1` *(optional)*: Preloads the local NLI model on server startup (requires `.[nli]`; degrades gracefully with a warning if not installed).
- `AGENT_EVIDENCE_SECOND_VERIFIER=grok` *(optional, experimental)*: Enables secondary CLI consensus for NLI candidate claims.
