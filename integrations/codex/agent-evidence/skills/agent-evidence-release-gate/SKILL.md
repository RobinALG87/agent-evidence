---
name: agent-evidence-release-gate
description: Verify agent traces, completion claims, and response manifests through the agent-evidence MCP server before reporting work as done.
---

# Agent Evidence Release Gate

Before reporting a coding task as complete:

1. Ensure the agent execution trace is recorded in JSONL format and completion claims (`test_passed`, `file_changed`, `command_succeeded`, `tool_succeeded`) are written to a claims manifest.
2. Call `verify_and_render` (or `release_decision`) on the `agent-evidence` MCP server.
3. Respect the fail-closed decision:
   - `ALLOW`: emit the verified response segments.
   - `REVIEW`: escalate to a human with the exact `reason_codes` and unverified claims.
   - `BLOCK`: do not claim completion; fix the policy violation or contradicted claim first.
