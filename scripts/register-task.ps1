#requires -Version 7.5
param(
    [string]$BinaryPath = (Join-Path $PSScriptRoot "veklomd.exe"),
    [string]$DataDir    = (Join-Path $env:LOCALAPPDATA "VEKLOM\veklomd"),
    [Parameter(Mandatory)][string]$WatchRoot,
    [ValidateRange(100,3600000)][int]$IntervalMs    = 1000,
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
$taskName = "VEKLOM-Sovereign-Observer"
$WatchRoot = (Get-Item -LiteralPath $WatchRoot -ErrorAction Stop).FullName
if (![IO.Directory]::Exists($WatchRoot) -or $WatchRoot.EndsWith('\')) { throw 'Choose a specific directory below the volume root' }
$argStr = "--db `"$db`" --cborlog `"$log`" watch --root `"$WatchRoot`" --interval-ms $IntervalMs"

Write-Host "VEKLOM Background Observer Task Registration (DryRun=$DryRun)" -ForegroundColor Cyan
Write-Host "  Task:   $taskName"
Write-Host "  Binary: $exe"
Write-Host "  Args:   $argStr"

if ($DryRun) {
    Write-Host "  [DRY-RUN] Would register unprivileged user-logon Scheduled Task." -ForegroundColor Yellow
    return
}

New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
$action   = New-ScheduledTaskAction -Execute $exe -Argument $argStr
$trigger  = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries:$false -DontStopIfGoingOnBatteries:$false -StartWhenAvailable -Priority 7
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -RunLevel Limited | Out-Null
Write-Host "  Registered '$taskName' (unprivileged user-logon, paused on battery)." -ForegroundColor Green
