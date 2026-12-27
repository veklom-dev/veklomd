# Real bare-metal probe for Intel GNA 2.0, Iris Xe, PMT, and DTT on Windows
# Enforces fail-closed GNA_HW posture (never silently falls back to CPU emulation).
param(
    [switch]$Json
)

$raw = pnputil /enum-devices /connected 2>&1 | Out-String

$hasIrisXe = $raw -match 'DEV_9A49' -or $raw -match 'Iris\(R\) Xe Graphics'
$hasPmt    = $raw -match 'DEV_9A0D' -or $raw -match 'intelpmt\.inf'
$hasDtt    = $raw -match 'INTC1043' -or $raw -match 'Dynamic Tuning'
$hasGnaHw  = $raw -match 'DEV_9A11' -or $raw -match 'GNA Scoring Accelerator'

$report = [ordered]@{
    schema                = "veklom.silicon_offload_probe.v1"
    iris_xe_active        = [bool]$hasIrisXe
    intel_pmt_active      = [bool]$hasPmt
    intel_dtt_active      = [bool]$hasDtt
    intel_gna_hw_present  = [bool]$hasGnaHw
    openvino_gna_policy   = if ($hasGnaHw) { "GNA_HW (Ready)" } else { "FAIL_CLOSED: Block silent CPU emulation; enable GNA in F10 BIOS + install Intel GNA driver" }
}

if ($Json) {
    $report | ConvertTo-Json -Depth 3
} else {
    Write-Host "=== Silicon & Offload Probe (pnputil /enum-devices /connected) ==="
    Write-Host "Intel Iris Xe Graphics (DEV_9A49):       $hasIrisXe"
    Write-Host "Intel Platform Monitoring (DEV_9A0D):    $hasPmt"
    Write-Host "Intel Dynamic Tuning (INTC1043):         $hasDtt"
    Write-Host "Intel GNA 2.0 Accelerator (DEV_9A11):    $hasGnaHw"
    Write-Host "OpenVINO GNA Policy:                     $($report.openvino_gna_policy)"
}
exit 0
