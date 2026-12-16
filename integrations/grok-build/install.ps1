param(
    [string]$ProjectPath = (Get-Location).Path
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $ProjectPath)) {
    throw "Project path does not exist: $ProjectPath"
}

$resolved = (Resolve-Path $ProjectPath).Path
$env:AGENT_EVIDENCE_ROOT = $resolved
Write-Output "Configured AGENT_EVIDENCE_ROOT=$resolved"
Write-Output "Register MCP server command: agent-evidence-mcp"
