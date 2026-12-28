#requires -Version 7.5
param(
    [string]$BinaryPath = (Join-Path $PSScriptRoot "veklomd.exe"),
    [string]$DataDir    = (Join-Path $env:LOCALAPPDATA "VEKLOM\veklomd"),
    [string]$ApprovedSha256,
    [string]$PublisherThumbprint,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$exe = [System.IO.Path]::GetFullPath($BinaryPath)
. (Join-Path $PSScriptRoot 'Deployment.ps1')
if (!$DryRun) { Assert-ReleaseBinary $exe $ApprovedSha256 $PublisherThumbprint }
$DataDir = [IO.Path]::GetFullPath($DataDir)
$db  = Join-Path $DataDir "veklom.db"
$log = Join-Path $DataDir "veklom.cborlog"

$serverEntry = [ordered]@{
    command = $exe
    args    = @("--db", $db, "--cborlog", $log, "mcp")
}

$targets = @(
    @{ Name = "Claude Desktop"; Path = (Join-Path $env:APPDATA "Claude\claude_desktop_config.json"); RootKey = "mcpServers" },
    @{ Name = "VS Code User";   Path = (Join-Path $env:APPDATA "Code\User\mcp.json");                RootKey = "servers" },
    @{ Name = "Cursor Global";  Path = (Join-Path $env:USERPROFILE ".cursor\mcp.json");              RootKey = "mcpServers" }
)

Write-Host "VEKLOM MCP Installer (DryRun=$DryRun)" -ForegroundColor Cyan
Write-Host "  Binary:  $exe"
Write-Host "  DB:      $db"
Write-Host "  CBORLog: $log`n"

if (-not $DryRun) {
    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
}

foreach ($t in $targets) {
    $cfgPath = $t.Path
    $rootKey = $t.RootKey
    Write-Host "[$($t.Name)] $cfgPath" -ForegroundColor Yellow

    if ($DryRun) {
        Write-Host "  Would register 'veklomd' under '$rootKey' -> $($serverEntry | ConvertTo-Json -Compress)"
        continue
    }

    Set-ServerConfig $cfgPath $rootKey $serverEntry
}
