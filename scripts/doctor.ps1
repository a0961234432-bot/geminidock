<#
.SYNOPSIS
  8-dimension Windows 11 environment diagnostic check for GeminiDock.
#>
[CmdletBinding()]
param(
  [string]$Prefix = (Join-Path $env:LOCALAPPDATA "geminidock")
)

$RepoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$pass = 0; $warn = 0; $fail = 0

function Report([string]$Status, [string]$Dim, [string]$Detail) {
  switch ($Status) {
    "PASS" { $script:pass++ }
    "WARN" { $script:warn++ }
    "FAIL" { $script:fail++ }
  }
  Write-Output ("[{0}] {1}: {2}" -f $Status, $Dim, $Detail)
}

# 1. Python 3.9+ & UTF-8
$py = Get-Command python -ErrorAction SilentlyContinue
if ($py) {
  $ver = & python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')" 2>$null
  $okVer = & python -c "import sys; raise SystemExit(0 if sys.version_info >= (3,9) else 1)" 2>$null
  if ($LASTEXITCODE -eq 0) {
    Report "PASS" "Python" "$($py.Source) (v$ver)"
  } else {
    Report "FAIL" "Python" "Version too old: $ver (need 3.9+)"
  }
} else {
  Report "FAIL" "Python" "python not found in PATH"
}

# 2. csc.exe & gemini-win-helper.exe
$csc = Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) { $csc = Join-Path $env:WINDIR "Microsoft.NET\Framework\v4.0.30319\csc.exe" }
$helper = Join-Path $Prefix "gemini-win-helper.exe"
if (-not (Test-Path $helper)) { $helper = Join-Path $RepoRoot "gemini-win-helper.exe" }
if ((Test-Path $csc) -and (Test-Path $helper)) {
  Report "PASS" "Helper" "csc.exe OK; helper=$helper"
} elseif (Test-Path $csc) {
  Report "WARN" "Helper" "csc.exe OK, but gemini-win-helper.exe not built yet"
} else {
  Report "FAIL" "Helper" "Built-in csc.exe not found"
}

# 3. Gemini.exe installation & running status
$gemBase = Join-Path $env:LOCALAPPDATA "Google\Gemini"
$appDir = Get-ChildItem $gemBase -Directory -Filter "app-*" -ErrorAction SilentlyContinue | Select-Object -First 1
$gemProc = Get-Process -Name "Gemini" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($appDir) {
  $runTxt = if ($gemProc) { "running (PID $($gemProc.Id))" } else { "not running" }
  Report "PASS" "GeminiApp" "$($appDir.Name), $runTxt"
} else {
  Report "FAIL" "GeminiApp" "Not found under $gemBase"
}

# 4. UIA RootWebArea (--force-renderer-accessibility) & 5. account_config / connected_folders
if (Test-Path $helper) {
  $rawCheck = & $helper check 2>$null
  if ($rawCheck) {
    try {
      $chk = $rawCheck | ConvertFrom-Json
      if ($chk.active_user_alias) {
        Report "PASS" "AccountConfig" "active_user_alias=$($chk.active_user_alias), connected=$($chk.connected_folders.Count)"
      } else {
        Report "WARN" "AccountConfig" "active_user_alias empty (single account or missing account_config)"
      }
      if ($chk.ok -and $chk.trusted) {
        Report "PASS" "UIA" "RootWebArea ready; model=$($chk.model_tier); composer_ready=$($chk.composer_ready)"
      } elseif (-not $chk.gemini_running) {
        Report "WARN" "UIA" "Gemini.exe not running; launch with --force-renderer-accessibility"
      } else {
        Report "WARN" "UIA" "$($chk.error)"
      }
    } catch {
      Report "FAIL" "UIA" "Invalid JSON from helper check"
    }
  } else {
    Report "FAIL" "UIA" "Empty output from helper check"
  }
} else {
  Report "WARN" "AccountConfig" "Skipped (helper missing)"
  Report "WARN" "UIA" "Skipped (helper missing)"
}

# 6. State dir health
$stateDir = if ($env:GEMINI_APP_RUN_STATE_DIR) { $env:GEMINI_APP_RUN_STATE_DIR } else { Join-Path ([System.IO.Path]::GetTempPath()) "gemini-app-run-state" }
if (Test-Path $stateDir) {
  $pool = Test-Path (Join-Path $stateDir "conv_pool.json")
  Report "PASS" "StateDir" "$stateDir (pool_exists=$pool)"
} else {
  Report "PASS" "StateDir" "$stateDir (will be created on first run)"
}

# 7. MCP Server smoke (initialize + tools/list)
$mcp = Join-Path $Prefix "mcp_server.py"
if (-not (Test-Path $mcp)) { $mcp = Join-Path $RepoRoot "mcp_server.py" }
if ((Test-Path $mcp) -and $py) {
  $smoke = @'
import json, subprocess, sys
p = subprocess.Popen([sys.executable, sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8")
p.stdin.write(json.dumps({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"doctor","version":"1"}}})+"\n")
p.stdin.write(json.dumps({"jsonrpc":"2.0","id":2,"method":"tools/list"})+"\n")
p.stdin.flush(); p.stdin.close()
lines = [l.strip() for l in p.stdout.readlines() if l.strip()]
p.wait(timeout=5)
assert len(lines) >= 2
tools = [t["name"] for t in json.loads(lines[1])["result"]["tools"]]
print(",".join(tools))
'@
  $out = $smoke | python - $mcp 2>$null
  if ($LASTEXITCODE -eq 0 -and $out) {
    Report "PASS" "MCP" "tools=$out"
  } else {
    Report "FAIL" "MCP" "mcp_server.py smoke test failed"
  }
} else {
  Report "FAIL" "MCP" "mcp_server.py or python missing"
}

# 8. Host configs
$hosts = @(
  @{ Name = "Antigravity"; Path = (Join-Path $env:USERPROFILE ".gemini\config\mcp_config.json") },
  @{ Name = "AntigravitySkill"; Path = (Join-Path $env:USERPROFILE ".agents\skills\gemini-app\SKILL.md") },
  @{ Name = "Cursor"; Path = (Join-Path $env:USERPROFILE ".cursor\mcp.json") },
  @{ Name = "Codex"; Path = (Join-Path $env:USERPROFILE ".codex\config.toml") }
)
$foundHosts = @()
foreach ($h in $hosts) {
  if (Test-Path $h.Path) {
    if ($h.Name -eq "Antigravity" -or $h.Name -eq "Cursor") {
      try {
        $raw = Get-Content $h.Path -Raw -Encoding UTF8
        if (-not [string]::IsNullOrWhiteSpace($raw)) {
          $j = $raw | ConvertFrom-Json
          if ($j.mcpServers -and $j.mcpServers.PSObject.Properties.Name -contains "gemini-app") {
            $foundHosts += "$($h.Name)(gemini-app)"
          } else {
            $foundHosts += "$($h.Name)(missing-entry)"
          }
        }
      } catch {
        $foundHosts += "$($h.Name)(invalid-json)"
      }
    } else {
      $foundHosts += $h.Name
    }
  }
}
Report "PASS" "Hosts" ("detected=" + ($foundHosts -join ","))

Write-Output ("Summary: PASS={0} WARN={1} FAIL={2}" -f $pass, $warn, $fail)
if ($fail -gt 0) { exit 1 } else { exit 0 }
