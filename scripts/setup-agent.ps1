<#
.SYNOPSIS
  Idempotently register GeminiDock MCP server and Skill into Windows host agents.
  NEVER installs Skill into ~/.gemini/config/skills/ (avoids Gemini.app recursion).
#>
[CmdletBinding()]
param(
  [ValidateSet("antigravity", "codex", "claude", "cursor", "all")]
  [string]$Agent = "antigravity",
  [string]$Prefix = (Join-Path $env:LOCALAPPDATA "geminidock"),
  [switch]$NoAgentsMd,
  [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$McpServer = Join-Path $Prefix "mcp_server.py"
if (-not (Test-Path $McpServer)) {
  $McpServer = Join-Path $RepoRoot "mcp_server.py"
}
$SkillSrc = Join-Path $RepoRoot "skills\gemini-app\SKILL.md"
$PythonExe = (Get-Command python -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1)
if (-not $PythonExe) { throw "python not found in PATH" }

function Write-Plan([string]$Msg) {
  if ($DryRun) { Write-Output "[DRY-RUN] $Msg" } else { Write-Output $Msg }
}

function Update-JsonMcpConfig([string]$ConfigPath, [string]$Label) {
  Write-Plan "[$Label] Upsert gemini-app in $ConfigPath (python=$PythonExe, server=$McpServer)"
  if ($DryRun) { return }
  $dir = Split-Path -Parent $ConfigPath
  if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
  $root = @{}
  if (Test-Path $ConfigPath) {
    Copy-Item -Force $ConfigPath "$ConfigPath.bak"
    $raw = Get-Content $ConfigPath -Raw -Encoding UTF8
    if (-not [string]::IsNullOrWhiteSpace($raw)) {
      $parsed = $raw | ConvertFrom-Json
      foreach ($p in $parsed.PSObject.Properties) { $root[$p.Name] = $p.Value }
    }
  }
  $servers = @{}
  if ($root.ContainsKey("mcpServers") -and $root["mcpServers"]) {
    foreach ($p in $root["mcpServers"].PSObject.Properties) { $servers[$p.Name] = $p.Value }
  }
  $servers["gemini-app"] = @{
    command = $PythonExe
    args = @($McpServer)
    env = @{
      PYTHONUTF8 = "1"
    }
  }
  $root["mcpServers"] = $servers
  $json = $root | ConvertTo-Json -Depth 32
  [System.IO.File]::WriteAllText($ConfigPath, $json + "`n", (New-Object System.Text.UTF8Encoding($false)))
}

function Install-SkillFile([string]$DestPath, [string]$Label) {
  Write-Plan "[$Label] Install skill -> $DestPath"
  if ($DryRun -or -not (Test-Path $SkillSrc)) { return }
  $dir = Split-Path -Parent $DestPath
  if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
  Copy-Item -Force $SkillSrc $DestPath
}

$Targets = if ($Agent -eq "all") { @("antigravity", "codex", "claude", "cursor") } else { @($Agent) }

foreach ($t in $Targets) {
  switch ($t) {
    "antigravity" {
      # NEVER write to ~/.gemini/config/skills/ — keep in ~/.agents/skills/gemini-app/SKILL.md
      Update-JsonMcpConfig (Join-Path $env:USERPROFILE ".gemini\config\mcp_config.json") "antigravity"
      Install-SkillFile (Join-Path $env:USERPROFILE ".agents\skills\gemini-app\SKILL.md") "antigravity"
    }
    "cursor" {
      Update-JsonMcpConfig (Join-Path $env:USERPROFILE ".cursor\mcp.json") "cursor"
      Install-SkillFile (Join-Path $env:USERPROFILE ".agents\skills\gemini-app\SKILL.md") "cursor"
    }
    "codex" {
      $codexCfg = Join-Path $env:USERPROFILE ".codex\config.toml"
      Write-Plan "[codex] Would append [mcp_servers.gemini-app] block to $codexCfg (timeout=3600)"
      Install-SkillFile (Join-Path $env:USERPROFILE ".codex\skills\gemini-app\SKILL.md") "codex"
      if (-not $DryRun) {
        $dir = Split-Path -Parent $codexCfg
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
        $existing = if (Test-Path $codexCfg) { Get-Content $codexCfg -Raw -Encoding UTF8 } else { "" }
        if ($existing -notmatch "\[mcp_servers\.gemini-app\]") {
          if (Test-Path $codexCfg) { Copy-Item -Force $codexCfg "$codexCfg.bak" }
          $escPy = $PythonExe.Replace("\", "\\")
          $escSrv = $McpServer.Replace("\", "\\")
          $block = "`n[mcp_servers.gemini-app]`ncommand = `"$escPy`"`nargs = [`"$escSrv`"]`ntool_timeout_sec = 3600`n"
          [System.IO.File]::WriteAllText($codexCfg, $existing + $block, (New-Object System.Text.UTF8Encoding($false)))
        }
      }
      if (-not $NoAgentsMd) {
        Write-Plan "[codex] AGENTS-snippet.md reminder skipped (pass -NoAgentsMd to silence)"
      }
    }
    "claude" {
      $claudeCmd = Get-Command claude -ErrorAction SilentlyContinue
      if ($claudeCmd) {
        Write-Plan "[claude] Would run: claude mcp add -s user gemini-app -- `"$PythonExe`" `"$McpServer`""
        if (-not $DryRun) {
          & $claudeCmd.Source mcp add -s user gemini-app -- $PythonExe $McpServer
        }
      } else {
        Write-Plan "[claude] claude CLI not found; skipping MCP registration."
      }
      Install-SkillFile (Join-Path $env:USERPROFILE ".claude\skills\gemini-app\SKILL.md") "claude"
    }
  }
}

Write-Output "setup-agent complete (DryRun=$DryRun)."
