<#
.SYNOPSIS
  Install GeminiDock for Windows 11 (compile win_helper.cs with built-in csc.exe, create cmd shims).
.DESCRIPTION
  Zero external dependencies. Supports -DryRun, -AddPath, -CreateShortcut, -Prefix.
#>
[CmdletBinding()]
param(
  [string]$Prefix = (Join-Path $env:LOCALAPPDATA "geminidock"),
  [switch]$AddPath,
  [switch]$CreateShortcut,
  [switch]$SkipCompile,
  [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$BinDir = Join-Path $Prefix "bin"

function Write-Plan([string]$Msg) {
  if ($DryRun) { Write-Output "[DRY-RUN] $Msg" } else { Write-Output $Msg }
}

$FilesToCopy = @(
  "gemini-app-run",
  "mcp_server.py",
  "platform_compat.py",
  "win_backend.py",
  "win_helper.cs",
  "run_status.py"
)

Write-Plan "Install prefix: $Prefix"
Write-Plan "Bin dir: $BinDir"

if (-not $DryRun) {
  New-Item -ItemType Directory -Force -Path $Prefix | Out-Null
  New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
  New-Item -ItemType Directory -Force -Path (Join-Path $Prefix "skills\gemini-app") | Out-Null
}

foreach ($rel in $FilesToCopy) {
  $src = Join-Path $RepoRoot $rel
  $dst = Join-Path $Prefix $rel
  if (-not (Test-Path $src)) {
    throw "Missing source file: $src"
  }
  Write-Plan "Copy $src -> $dst"
  if (-not $DryRun) {
    Copy-Item -Force -Path $src -Destination $dst
  }
}

$skillSrc = Join-Path $RepoRoot "skills\gemini-app\SKILL.md"
$skillDst = Join-Path $Prefix "skills\gemini-app\SKILL.md"
if (Test-Path $skillSrc) {
  Write-Plan "Copy $skillSrc -> $skillDst"
  if (-not $DryRun) {
    Copy-Item -Force -Path $skillSrc -Destination $skillDst
  }
}

# Compile win_helper.cs -> gemini-win-helper.exe using built-in .NET Framework 4.x csc.exe
$helperSrc = Join-Path $Prefix "win_helper.cs"
$helperOut = Join-Path $Prefix "gemini-win-helper.exe"
$csc = Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) {
  $csc = Join-Path $env:WINDIR "Microsoft.NET\Framework\v4.0.30319\csc.exe"
}
if (-not $SkipCompile) {
  if (-not (Test-Path $csc)) {
    throw "Built-in csc.exe not found under $env:WINDIR\Microsoft.NET"
  }
  $wpfDir = Join-Path (Split-Path -Parent $csc) "WPF"
  Write-Plan "Compile win_helper.cs -> $helperOut via $csc"
  if (-not $DryRun) {
    $tmpExe = Join-Path $Prefix ".gemini-win-helper.tmp.$PID.exe"
    & $csc /nologo /optimize /codepage:65001 /utf8output `
      "/r:$wpfDir\UIAutomationClient.dll" `
      "/r:$wpfDir\UIAutomationTypes.dll" `
      "/r:$wpfDir\WindowsBase.dll" `
      "/r:System.Web.Extensions.dll" `
      "/out:$tmpExe" `
      $helperSrc
    if ($LASTEXITCODE -ne 0) {
      if (Test-Path $tmpExe) { Remove-Item -Force $tmpExe }
      throw "csc.exe failed with exit code $LASTEXITCODE"
    }
    Move-Item -Force -Path $tmpExe -Destination $helperOut
  }
}

# Create cmd shims
$pythonExe = (Get-Command python -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1)
if (-not $pythonExe) { $pythonExe = "python" }
$shimContent = "@echo off`r`nchcp 65001 >nul`r`nset PYTHONUTF8=1`r`n`"$pythonExe`" `"$Prefix\gemini-app-run`" %*`r`n"
foreach ($shimName in @("geminidock.cmd", "gemini-app-run.cmd")) {
  $shimPath = Join-Path $BinDir $shimName
  Write-Plan "Write shim: $shimPath"
  if (-not $DryRun) {
    [System.IO.File]::WriteAllText($shimPath, $shimContent, (New-Object System.Text.UTF8Encoding($false)))
  }
}

if ($AddPath) {
  $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
  if (-not $userPath) { $userPath = "" }
  $parts = $userPath.Split(";") | Where-Object { $_ }
  if ($parts -notcontains $BinDir) {
    $newPath = ($parts + $BinDir) -join ";"
    Write-Plan "Add to User PATH: $BinDir"
    if (-not $DryRun) {
      [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    }
  } else {
    Write-Plan "User PATH already contains: $BinDir"
  }
}

if ($CreateShortcut) {
  $gemBase = Join-Path $env:LOCALAPPDATA "Google\Gemini"
  $appDir = Get-ChildItem $gemBase -Directory -Filter "app-*" -ErrorAction SilentlyContinue |
    Sort-Object {
      $v = $null
      if ([Version]::TryParse($_.Name.Substring(4), [ref]$v)) { $v } else { [Version]"0.0" }
    } -Descending | Select-Object -First 1
  $gemExe = if ($appDir) { Join-Path $appDir.FullName "Gemini.exe" } else { Join-Path $gemBase "Gemini.exe" }
  $desktopLnk = Join-Path ([Environment]::GetFolderPath("Desktop")) "Gemini (GeminiDock A11y).lnk"
  Write-Plan "Create shortcut: $desktopLnk -> $gemExe --force-renderer-accessibility"
  if (-not $DryRun) {
    if (-not (Test-Path $gemExe)) {
      Write-Warning "Gemini.exe not found at $gemExe; skipping shortcut."
    } else {
      $ws = New-Object -ComObject WScript.Shell
      $sc = $ws.CreateShortcut($desktopLnk)
      $sc.TargetPath = $gemExe
      $sc.Arguments = "--force-renderer-accessibility"
      $sc.WorkingDirectory = Split-Path -Parent $gemExe
      $sc.Description = "Launch Google Gemini with UIA accessibility enabled for GeminiDock"
      $sc.Save()
    }
  }
}

Write-Output "Done (DryRun=$DryRun)."
