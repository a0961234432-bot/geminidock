<#
.SYNOPSIS
  Uninstall GeminiDock on Windows 11.
#>
[CmdletBinding()]
param(
  [string]$Prefix = (Join-Path $env:LOCALAPPDATA "geminidock"),
  [switch]$All,
  [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$BinDir = Join-Path $Prefix "bin"

function Write-Plan([string]$Msg) {
  if ($DryRun) { Write-Output "[DRY-RUN] $Msg" } else { Write-Output $Msg }
}

if ([string]::IsNullOrWhiteSpace($Prefix)) {
  throw "Refusing to uninstall empty Prefix."
}
$FullPrefix = [System.IO.Path]::GetFullPath($Prefix).TrimEnd("\")
$PrefixRoot = [System.IO.Path]::GetPathRoot($FullPrefix).TrimEnd("\")
if ($FullPrefix -ieq $PrefixRoot -or $FullPrefix -ieq ($env:USERPROFILE.TrimEnd("\"))) {
  throw "Refusing to uninstall drive root or user profile: $FullPrefix"
}

if (Test-Path $FullPrefix) {
  Write-Plan "Remove directory: $FullPrefix"
  if (-not $DryRun) {
    Remove-Item -Recurse -Force -Path $FullPrefix
  }
} else {
  Write-Plan "Install directory not present: $FullPrefix"
}

$desktopLnk = Join-Path ([Environment]::GetFolderPath("Desktop")) "Gemini (GeminiDock A11y).lnk"
if (Test-Path $desktopLnk) {
  Write-Plan "Remove shortcut: $desktopLnk"
  if (-not $DryRun) {
    Remove-Item -Force -Path $desktopLnk
  }
}

# Remove BinDir from User PATH if present
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath) {
  $parts = @($userPath.Split(";") | Where-Object { $_ -and ($_.TrimEnd("\") -ine $BinDir.TrimEnd("\")) })
  $newPath = $parts -join ";"
  if ($newPath -ne $userPath) {
    Write-Plan "Remove from User PATH: $BinDir"
    if (-not $DryRun) {
      [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    }
  }
}

if ($All) {
  $skillPath = Join-Path $env:USERPROFILE ".agents\skills\gemini-app"
  if (Test-Path $skillPath) {
    Write-Plan "Remove Antigravity Skill: $skillPath"
    if (-not $DryRun) {
      Remove-Item -Recurse -Force -Path $skillPath
    }
  }
  Write-Plan "NOTE: Please remove 'gemini-app' entry manually from ~/.gemini/config/mcp_config.json / ~/.cursor/mcp.json / ~/.codex/config.toml if configured."
}

Write-Output "Uninstall complete (DryRun=$DryRun)."
