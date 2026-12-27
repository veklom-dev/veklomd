param(
    [switch]$DryRun,
    [string]$Version = "0.4.1",
    [string]$Channel = "stable"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$ReleaseExe = Join-Path $Root "target\release\veklomd.exe"
$OutputDir = Join-Path $Root "dist\velopack"

if (-not (Test-Path $ReleaseExe)) {
    throw "Missing release binary: $ReleaseExe"
}

$vpkArgs = @(
    "pack",
    "--packId", "VEKLOMNode",
    "--packVersion", $Version,
    "--packDir", (Split-Path -Parent $ReleaseExe),
    "--mainExe", "veklomd.exe",
    "--packTitle", "VEKLOM Sovereign Asset Observer",
    "--msi",
    "--instLocation", "Either",
    "--channel", $Channel,
    "--outputDir", $OutputDir
)

if ($DryRun) {
    $report = [ordered]@{
        schema               = "veklom.velopack_atomic_packaging.v1"
        dry_run              = $true
        pack_id              = "VEKLOMNode"
        version              = $Version
        main_exe             = "veklomd.exe"
        install_scope        = "%LocalAppData%\VEKLOMNode\current (non-elevated atomic swap) | Either (--msi)"
        delta_updates        = "differential .nupkg"
        release_binary_found = $true
        vpk_command          = "vpk " + ($vpkArgs -join " ")
    }
    $report | ConvertTo-Json -Depth 4
    exit 0
}

$vpk = Get-Command vpk -ErrorAction SilentlyContinue
if (-not $vpk) {
    throw "Velopack CLI (vpk) not found in PATH. Install via: dotnet tool install -g vpk"
}

New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
& $vpk.Source @vpkArgs
if ($LASTEXITCODE -ne 0) {
    throw "vpk pack failed with exit code $LASTEXITCODE"
}
