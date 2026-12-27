<#
.SYNOPSIS
  Registers veklomd as a read-only local MCP server in Claude Desktop, VS Code, and Cursor.
.EXAMPLE
  .\install-mcp.ps1 -DryRun
  .\install-mcp.ps1
#>
param(
    [string]$BinaryPath = (Join-Path $PSScriptRoot "..\target\release\veklomd.exe"),
    [string]$DataDir    = (Join-Path $env:LOCALAPPDATA "VEKLOM\veklomd"),
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$exe = [System.IO.Path]::GetFullPath($BinaryPath)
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

    $dir = Split-Path -Parent $cfgPath
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }

    $jsonObj = if (Test-Path $cfgPath) {
        Get-Content $cfgPath -Raw | ConvertFrom-Json
    } else {
        [PSCustomObject]@{}
    }

    if (-not ($jsonObj.PSObject.Properties.Name -contains $rootKey)) {
        $jsonObj | Add-Member -NotePropertyName $rootKey -NotePropertyValue ([PSCustomObject]@{})
    }
    $container = $jsonObj.$rootKey
    if ($container.PSObject.Properties.Name -contains "veklomd") {
        $container.veklomd = $serverEntry
    } else {
        $container | Add-Member -NotePropertyName "veklomd" -NotePropertyValue $serverEntry
    }

    $jsonObj | ConvertTo-Json -Depth 10 | Set-Content -Path $cfgPath -Encoding UTF8
    Write-Host "  Registered 'veklomd' successfully." -ForegroundColor Green
}
