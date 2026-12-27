param(
    [string]$ScanDir = "C:\Users\veklom\.gemini\antigravity\scratch\veklomd\target\release"
)

$ErrorActionPreference = "SilentlyContinue"

Write-Host "=== 1. Smart App Control (SAC) Registry State ==="
$ciPath = "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy"
$sacVal = (Get-ItemProperty -Path $ciPath -Name "VerifiedAndReputablePolicyState").VerifiedAndReputablePolicyState
$sacLabel = switch ($sacVal) {
    0 { "Off (0)" }
    1 { "On - Enforcement (1)" }
    2 { "Evaluation (2)" }
    default { "Not Present / Unknown ($sacVal)" }
}
Write-Host "VerifiedAndReputablePolicyState: $sacLabel"

Write-Host "`n=== 2. PE Binary Authenticode Audit ($ScanDir) ==="
if (Test-Path $ScanDir) {
    $bins = Get-ChildItem -Path $ScanDir -File | Where-Object { $_.Extension -in '.exe','.dll','.tmp','.sys' }
    if ($bins.Count -eq 0) {
        Write-Host "No PE binaries found in $ScanDir"
    } else {
        $results = foreach ($b in $bins) {
            $sig = Get-AuthenticodeSignature -FilePath $b.FullName
            [pscustomobject]@{
                File   = $b.Name
                SizeKB = [math]::Round($b.Length / 1KB, 1)
                Status = $sig.Status
            }
        }
        $results | Format-Table -AutoSize
        $unsigned = @($results | Where-Object { $_.Status -ne 'Valid' }).Count
        Write-Host "Summary: $($results.Count) PE binaries scanned, $unsigned not Valid (unsigned/untrusted)."
    }
} else {
    Write-Host "Directory not found: $ScanDir"
}

Write-Host "`n=== 3. CodeIntegrity/Operational Event IDs (3076, 3077, 3089) ==="
$events = Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-CodeIntegrity/Operational"
    Id      = 3076, 3077, 3089
} -MaxEvents 10 2>$null
if ($events) {
    $events | Select-Object TimeCreated, Id, @{n='Message';e={($_.Message -split "`n")[0]}} | Format-Table -AutoSize
} else {
    Write-Host "No recent 3076/3077/3089 events visible (may be empty or require elevated PowerShell)."
}
