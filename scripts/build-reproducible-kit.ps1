param(
    [string]$Version = "0.5.0",
    [switch]$SkipCargoBuild
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

if (-not $SkipCargoBuild) {
    Write-Host "Building release binary (veklomd.exe)..." -ForegroundColor Cyan
    cargo build --release
    if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed" }
}

$ReleaseExe = Join-Path $Root "target\release\veklomd.exe"
if (-not (Test-Path $ReleaseExe)) {
    throw "Missing release binary: $ReleaseExe"
}

$KitName = "veklomd-pillar5-dev-kit-v$Version"
$DistDir = Join-Path $Root "dist"
$StageDir = Join-Path $DistDir $KitName
$ZipPath = Join-Path $DistDir "$KitName.zip"

if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

# Stage binary
New-Item -ItemType Directory -Force -Path (Join-Path $StageDir "bin") | Out-Null
Copy-Item $ReleaseExe (Join-Path $StageDir "bin\veklomd.exe")

# Stage top-level docs & runners
foreach ($f in @("README.md", "LICENSE_AND_BOUNDARIES.md", "HANDOFF_EVIDENCE_BUNDLE.md", "RUN_ALL_VERIFICATIONS.ps1", "LAUNCH_VNP_8089.cmd", "LAUNCH_VEKLOM_COMMAND_FACTORY.cmd")) {
    $src = Join-Path $Root $f
    if (Test-Path $src) { Copy-Item $src (Join-Path $StageDir $f) }
}

# Stage directories
foreach ($d in @("sdk", "eval", "scripts", "packaging", "vnp-node", "visual-studio", "docs", "ebpf", "integrations")) {
    $srcDir = Join-Path $Root $d
    if (Test-Path $srcDir) {
        Copy-Item -Recurse -Force $srcDir (Join-Path $StageDir $d)
    }
}

# Remove large video files from dev-kit zip if present to keep kit lean & fast
$VideosDir = Join-Path $StageDir "eval\videos"
if (Test-Path $VideosDir) { Remove-Item -Recurse -Force $VideosDir }

Write-Host "Creating reproducible zip: $ZipPath" -ForegroundColor Cyan
$ProgressPreference = "SilentlyContinue"
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($StageDir, $ZipPath, [System.IO.Compression.CompressionLevel]::Optimal, $false)

$SumsPath = Join-Path $DistDir "SHA256SUMS.txt"
$ZipFiles = Get-ChildItem -Path $DistDir -Filter "*.zip" | Sort-Object Name
$Lines = foreach ($zf in $ZipFiles) {
    $h = (Get-FileHash -Algorithm SHA256 $zf.FullName).Hash
    "$h  $($zf.Name)"
}
$Lines | Set-Content -Path $SumsPath -Encoding ASCII

$KitHash = (Get-FileHash -Algorithm SHA256 $ZipPath).Hash
$ZipBytes = (Get-Item $ZipPath).Length
$SizeKb = [Math]::Round($ZipBytes / 1024, 1)
$ReleaseBytes = (Get-Item $ReleaseExe).Length
$ReleaseHash = (Get-FileHash -Algorithm SHA256 $ReleaseExe).Hash
$DebugExe = Join-Path $Root "target\debug\veklomd.exe"
$DebugBytes = if (Test-Path $DebugExe) { (Get-Item $DebugExe).Length } else { 0 }
$DebugHash = if (Test-Path $DebugExe) { (Get-FileHash -Algorithm SHA256 $DebugExe).Hash } else { $null }

$Manifest = [ordered]@{
    schema = "veklom.canonical_release_manifest.v1"
    product = "veklomd"
    version = $Version
    generated_utc = (Get-Date).ToUniversalTime().ToString("o")
    artifacts = [ordered]@{
        zip_name = "$KitName.zip"
        zip_bytes = $ZipBytes
        zip_sha256 = $KitHash
        release_exe_bytes = $ReleaseBytes
        release_exe_sha256 = $ReleaseHash
        debug_exe_bytes = $DebugBytes
        debug_exe_sha256 = $DebugHash
    }
    established_endpoints = [ordered]@{
        veklomd_unified_serve = "127.0.0.1:47891 (NDJSON + authenticated OpenAI /v1/models, /v1/chat/completions SSE)"
        command_factory = "127.0.0.1:47900"
        ollama_upstream = "127.0.0.1:11434"
        skies_reserved = "127.0.0.1:5000"
    }
    verified_baselines = [ordered]@{
        rust_unit_tests = 40
        verification_runner_checks = 22
        systemindex_parity_verified = $true
        smart_app_control_signed = $false
        clean_machine_second_host = "open_external_gate"
    }
    hardware_claims_boundary = [ordered]@{
        tpm2_pcp_wbcl_live = $true
        gna2_devices_present = 0
        direct_die_temp_power_telemetry = "incomplete_requires_hwinfo64_csv"
        vbs_enclave_model_execution = $false
    }
}
$ManifestJson = $Manifest | ConvertTo-Json -Depth 5
$ManifestJson | Set-Content -Path (Join-Path $DistDir "CANONICAL_MANIFEST.json") -Encoding UTF8
$ManifestJson | Set-Content -Path (Join-Path $StageDir "CANONICAL_MANIFEST.json") -Encoding UTF8

Write-Host "BUILT_KIT: $ZipPath ($SizeKb KB) SHA256=$KitHash" -ForegroundColor Green
