<#
.SYNOPSIS
  Independent clean-machine Windows 11 reproduction harness for veklomd.
  Produces a SHA-256-sealed reproduction_receipt.json for third-party review.
#>
param(
  [string]$OutDir = (Join-Path $env:TEMP ("veklomd_repro_" + [guid]::NewGuid().ToString("N")))
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$tpm = $null
try { $tpm = Get-Tpm } catch {}

Push-Location $RepoRoot
try {
  Write-Host "[1/4] Running Rust test suite..."
  & cargo test -- --test-threads=1 | Tee-Object -FilePath (Join-Path $OutDir "cargo_test.log")
  $cargoTestExit = $LASTEXITCODE

  Write-Host "[2/4] Building debug binary for clean verification..."
  & cargo build
  $buildExit = $LASTEXITCODE
  $exe = Join-Path $RepoRoot "target\debug\veklomd.exe"
  $exeHash = (Get-FileHash $exe -Algorithm SHA256).Hash

  Write-Host "[3/4] Scanning isolated test fixture & verifying RFC 6962 merkle-proof..."
  $scanDir = Join-Path $OutDir "fixture"
  New-Item -ItemType Directory -Force -Path $scanDir | Out-Null
  Set-Content -Path (Join-Path $scanDir "SKILL.md") -Value "# Reproduction Fixture Skill"
  Set-Content -Path (Join-Path $scanDir "mcp.json") -Value '{"mcpServers":{}}'
  $db = Join-Path $OutDir "repro.db"
  $cbor = Join-Path $OutDir "repro.cborlog"
  & $exe --db $db --cborlog $cbor scan --root $scanDir | Out-Null
  $verifyJson = & $exe --db $db --cborlog $cbor --json verify --check-disk
  $merkleJson = & $exe --db $db --cborlog $cbor --json merkle-proof
  $verifyJson | Out-File -Encoding utf8 (Join-Path $OutDir "verify.json")
  $merkleJson | Out-File -Encoding utf8 (Join-Path $OutDir "merkle.json")

  Write-Host "[4/4] Writing reproduction_receipt.json..."
  $receipt = [ordered]@{
    schema = "veklom.clean_win11_reproduction.v1"
    timestamp_utc = (Get-Date).ToUniversalTime().ToString("o")
    os_caption = $os.Caption
    os_version = $os.Version
    os_build = $os.BuildNumber
    cpu = $cpu.Name
    ram_gb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
    tpm_present = if ($tpm) { [bool]$tpm.TpmPresent } else { $null }
    tpm_ready = if ($tpm) { [bool]$tpm.TpmReady } else { $null }
    exe_sha256 = $exeHash
    cargo_test_exit = $cargoTestExit
    cargo_build_exit = $buildExit
    verify_status = (ConvertFrom-Json ($verifyJson -join "`n")).integrity_failures.Count
    merkle_inclusion_verified = (ConvertFrom-Json ($merkleJson -join "`n")).inclusion_verified
    merkle_consistency_verified = (ConvertFrom-Json ($merkleJson -join "`n")).consistency_verified
  }
  $receiptPath = Join-Path $OutDir "reproduction_receipt.json"
  $receipt | ConvertTo-Json -Depth 5 | Out-File -Encoding utf8 $receiptPath
  $rHash = (Get-FileHash $receiptPath -Algorithm SHA256).Hash
  Write-Host ""
  Write-Host "REPRODUCTION COMPLETE: $receiptPath"
  Write-Host "RECEIPT SHA-256:       $rHash"
} finally {
  Pop-Location
}
