<#
.SYNOPSIS
  Registers veklomd watch as an unprivileged user-logon Windows Scheduled Task (zero UAC required).
.EXAMPLE
  .\register-task.ps1 -DryRun
  .\register-task.ps1
#>
param(
    [string]$BinaryPath = (Join-Path $PSScriptRoot "..\target\release\veklomd.exe"),
    [string]$DataDir    = (Join-Path $env:LOCALAPPDATA "VEKLOM\veklomd"),
    [string]$WatchRoot  = $env:USERPROFILE,
    [int]$IntervalMs    = 1000,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$exe = [System.IO.Path]::GetFullPath($BinaryPath)
$db  = Join-Path $DataDir "veklom.db"
$log = Join-Path $DataDir "veklom.cborlog"
$taskName = "VEKLOM-Sovereign-Observer"
$argStr = "--db `"$db`" --cborlog `"$log`" watch --root `"$WatchRoot`" --interval-ms $IntervalMs"

Write-Host "VEKLOM Background Observer Task Registration (DryRun=$DryRun)" -ForegroundColor Cyan
Write-Host "  Task:   $taskName"
Write-Host "  Binary: $exe"
Write-Host "  Args:   $argStr"

if ($DryRun) {
    Write-Host "  [DRY-RUN] Would register unprivileged user-logon Scheduled Task." -ForegroundColor Yellow
    exit 0
}

New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
$action   = New-ScheduledTaskAction -Execute $exe -Argument $argStr
$trigger  = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries:$false -DontStopIfGoingOnBatteries:$false -StartWhenAvailable -Priority 7
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
Write-Host "  Registered '$taskName' (unprivileged user-logon, paused on battery)." -ForegroundColor Green
