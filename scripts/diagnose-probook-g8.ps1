# Read-only diagnostic check for HP ProBook G8 endpoint bottlenecks
# Never disables HVCI/VBS, HP Wolf Security, or FMAPOService automatically.

Write-Host "=== 1. FMAPOService & HP Wolf Security Services ==="
$targets = @("FMAPOService", "BrService", "HPSureClick*", "HPSureSense*")
$regServices = Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services" -ErrorAction SilentlyContinue | Where-Object {
    $n = $_.PSChildName
    ($targets | Where-Object { $n -like $_ }).Count -gt 0
}
if ($regServices) {
    $rows = foreach ($svcKey in $regServices) {
        $props = Get-ItemProperty $svcKey.PSPath -ErrorAction SilentlyContinue
        $startLabel = switch ($props.Start) {
            0 { "Boot(0)" }
            1 { "System(1)" }
            2 { "Automatic(2)" }
            3 { "Manual(3)" }
            4 { "Disabled(4)" }
            default { "Unknown($($props.Start))" }
        }
        $scmStatus = "Unprivileged-SCM-Blocked"
        try {
            $s = Get-Service -Name $svcKey.PSChildName -ErrorAction Stop
            $scmStatus = $s.Status.ToString()
        } catch {
            # Unprivileged user cannot open SCM; registry Start + ImagePath still verified
        }
        [pscustomobject]@{
            Name      = $svcKey.PSChildName
            SCMStatus = $scmStatus
            StartType = $startLabel
            ImagePath = $props.ImagePath
        }
    }
    $rows | Format-Table -AutoSize
} else {
    Write-Host "None of FMAPOService / HP Wolf Security services found."
}

Write-Host "`n=== 2. Windows Power Throttling Policy ==="
$pt = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Power\PowerThrottling" -Name "PowerThrottlingOff" -ErrorAction SilentlyContinue).PowerThrottlingOff
Write-Host "PowerThrottlingOff: $(if ($null -eq $pt) { 'Not Set (Windows default)' } else { $pt })"

Write-Host "`n=== 3. Active Windows Power Scheme ==="
powercfg /getactivescheme

Write-Host "`n=== 4. HVCI / VBS Status (Keep ON in production) ==="
$hvci = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" -Name "Enabled" -ErrorAction SilentlyContinue).Enabled
Write-Host "HypervisorEnforcedCodeIntegrity Enabled: $(if ($null -eq $hvci) { 'Not Set' } else { $hvci })"
