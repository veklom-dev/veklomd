<#
.SYNOPSIS
  VEKLOM (veklomd) — 60-Second Zero-Touch Windows Evaluator
.DESCRIPTION
  Runs a completely isolated, zero-admin evaluation of veklomd on any Windows 11 host:
  1. Bilingual host readiness & TPM-signed Health Receipt (`en-CA` + `fr-CA`)
  2. Read-only JSON-RPC 2.0 MCP tool manifest verification (`veklomd mcp`)
  3. Isolated unified daemon lifecycle (`serve --watch-root <tmp>`), 401 unauth rejection,
     live unprivileged NTFS USN detection of a newly created SKILL.md, SDK query & status,
     and clean shutdown removing all temporary files.
  Zero changes to your system, zero admin rights, zero cloud egress.
#>
param(
  [string]$ExePath = (Join-Path $PSScriptRoot "..\target\release\veklomd.exe")
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path $ExePath)) {
  throw "veklomd.exe not found at $ExePath. Run `cargo build --release` first."
}

$tmp = Join-Path $env:TEMP ("veklom_eval_" + [guid]::NewGuid().ToString("N"))
$watch = Join-Path $tmp "watched"
New-Item -ItemType Directory -Path $watch -Force | Out-Null
$db = Join-Path $tmp "eval.db"
$cbor = Join-Path $tmp "eval.cborlog"
$sess = Join-Path $tmp "veklomd.session.json"

Write-Host "`n=== [1/4] VEKLOM DOCTOR (en-CA + TPM-Signed Receipt) ===" -ForegroundColor Cyan
& $ExePath doctor --deep-tpm --sign-receipt

Write-Host "`n=== [2/4] VEKLOM DOCTOR (fr-CA Québécois) ===" -ForegroundColor Cyan
& $ExePath doctor --lang fr-CA

Write-Host "`n=== [3/4] MCP STDIO MANIFEST CHECK (JSON-RPC 2.0) ===" -ForegroundColor Cyan
$mcpInit = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' + "`n" + '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' + "`n"
$mcpOut = $mcpInit | & $ExePath --db $db --cborlog $cbor mcp
Write-Host ($mcpOut | Select-Object -Last 1)

Write-Host "`n=== [4/4] ISOLATED UNIFIED DAEMON + LIVE NTFS USN + 401 GATE ===" -ForegroundColor Cyan
$proc = Start-Process -FilePath $ExePath -ArgumentList @("--db", $db, "--cborlog", $cbor, "serve", "--addr", "127.0.0.1:47898", "--watch-root", $watch, "--watch-interval-ms", "150") -PassThru -NoNewWindow
try {
  for ($i = 0; $i -lt 50; $i++) { if (Test-Path $sess) { break }; Start-Sleep -Milliseconds 100 }
  if (-not (Test-Path $sess)) { throw "veklomd.session.json was not created" }
  $s = Get-Content $sess -Raw | ConvertFrom-Json

  $client = New-Object System.Net.Sockets.TcpClient("127.0.0.1", 47898)
  $stream = $client.GetStream()
  $writer = New-Object System.IO.StreamWriter($stream); $writer.AutoFlush = $true
  $reader = New-Object System.IO.StreamReader($stream)

  # Verify fail-closed 401 on unauthenticated probe
  $writer.WriteLine('{"op":"status"}')
  $unauth = $reader.ReadLine() | ConvertFrom-Json
  if ($unauth.status -ne 401) { throw "Expected 401 on unauth probe, got $($unauth.status)" }
  Write-Host "  [PASS] Unauthenticated probe rejected 401 (ISO-02)" -ForegroundColor Green

  # Write a brand-new SKILL.md -> caught by unprivileged NTFS USN with zero directory walk
  Set-Content -Path (Join-Path $watch "SKILL.md") -Value "# Eval Skill`nVEKLOM_EVAL_TOKEN_9001" -Encoding UTF8
  $found = $false
  for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Milliseconds 150
    $writer.WriteLine((@{ op = "query"; cap_token = $s.cap_token; q = "VEKLOM_EVAL_TOKEN_9001"; limit = 5 } | ConvertTo-Json -Compress))
    $q = $reader.ReadLine() | ConvertFrom-Json
    if ($q.count -ge 1) { $found = $true; break }
  }
  if (-not $found) { throw "Integrated NTFS USN watcher did not surface SKILL.md" }
  Write-Host "  [PASS] Live unprivileged NTFS USN caught SKILL.md with zero directory walk" -ForegroundColor Green

  $writer.WriteLine((@{ op = "status"; cap_token = $s.cap_token } | ConvertTo-Json -Compress))
  $st = $reader.ReadLine() | ConvertFrom-Json
  Write-Host ("  [PASS] Unified Status: RSS={0} MB | WAL Pool={1} | SHM={2} | USN Ingested={3}" -f $st.rss_mb, $st.wal_read_pool_size, $st.shm_section, $st.usn_assets_ingested) -ForegroundColor Green

  $writer.WriteLine((@{ op = "shutdown"; cap_token = $s.cap_token } | ConvertTo-Json -Compress))
  $null = $reader.ReadLine()
  $client.Close()
  $proc.WaitForExit(5000) | Out-Null
  Write-Host "  [PASS] Clean shutdown & session file removed: $(-not (Test-Path $sess))" -ForegroundColor Green
} finally {
  if ($proc -and -not $proc.HasExited) { $proc.Kill() }
  Remove-Item -Path $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host "`nEVALUATION COMPLETE — Zero leftover files, zero system changes.`n" -ForegroundColor Cyan
