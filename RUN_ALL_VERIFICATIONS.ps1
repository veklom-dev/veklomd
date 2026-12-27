# One-command live verification runner for veklomd Pillar #5 Developer Kit
$ErrorActionPreference = "Continue"
$Root = $PSScriptRoot
Set-Location $Root

$checks = @()
function Run-Check($Name, [scriptblock]$Block) {
    Write-Host "`n=== $Name ===" -ForegroundColor Cyan
    $global:LASTEXITCODE = 0
    try {
        & $Block
        $ok = ($LASTEXITCODE -eq 0 -or $null -eq $LASTEXITCODE)
    } catch {
        Write-Host "ERROR: $_" -ForegroundColor Red
        $ok = $false
    }
    $script:checks += [pscustomobject]@{ Check = $Name; Status = if ($ok) { "PASS" } else { "FAIL" } }
}

Run-Check "1. Typed SDK Contract Test" { node --test "$Root\sdk\veklom-client.test.mjs" }
Run-Check "2. Six-Plane Solvency / RARA / FinOps Verifier" { node "$Root\eval\verify-six-plane-solvency.mjs" }
Run-Check "3. Deterministic Lineage Falsification Harness (96.12% Denoise)" { node "$Root\eval\verify-deterministic-lineage.mjs" }
Run-Check "4. Smart App Control & Authenticode Pre-Flight Audit" { powershell -NoProfile -ExecutionPolicy Bypass -File "$Root\scripts\audit-signing-and-sac.ps1" }
Run-Check "5. ProBook G8 Read-Only Diagnostic" { powershell -NoProfile -ExecutionPolicy Bypass -File "$Root\scripts\diagnose-probook-g8.ps1" }
Run-Check "6. MCP Auto-Installer Dry-Run" { powershell -NoProfile -ExecutionPolicy Bypass -File "$Root\scripts\install-mcp.ps1" -DryRun }
Run-Check "7. Unprivileged Observer Task Dry-Run" { powershell -NoProfile -ExecutionPolicy Bypass -File "$Root\scripts\register-task.ps1" -DryRun }
Run-Check "8. MSIX AppxManifest + AppInstaller XML Check" {
    [xml](Get-Content "$Root\packaging\msix\AppxManifest.xml") | Out-Null
    [xml](Get-Content "$Root\packaging\msix\veklomd.appinstaller") | Out-Null
    Write-Host "XML_VALID: AppxManifest.xml + veklomd.appinstaller"
}
Run-Check "9. Authority Graph v1 vs Execution Graph v1 Reconciliation" { node "$Root\eval\verify-authority-vs-execution.mjs" }
Run-Check "10. Live Win32 Authz Authority Probe (GetNamedSecurityInfoW + AuthzAccessCheck)" {
    $exe = "$Root\target\debug\veklomd.exe"
    & $exe --json authority --path "$Root\Cargo.toml"
    & $exe --json authority --path "C:\Windows\System32\drivers\etc\hosts"
}
Run-Check "11. Live Silicon & GNA 2.0 Fail-Closed Offload Probe" { powershell -NoProfile -ExecutionPolicy Bypass -File "$Root\scripts\check-gna-and-offload.ps1" -Json }
Run-Check "12. Layers 6-7 Cold-Key 0->1 Permit Loop + VNP Guardrail Check" { node "$Root\eval\verify-coldkey-permit-loop.mjs" }
Run-Check "13. CapabilityOS 5-Part Microsoft Partner & Technical Validation" { node "$Root\eval\verify-capabilityos-5part.mjs" }
Run-Check "14. Velopack User-Space Atomic Packaging Dry-Run" { powershell -NoProfile -ExecutionPolicy Bypass -File "$Root\packaging\velopack\pack-velopack.ps1" -DryRun }
Run-Check "15. HWiNFO64 A/B Thermal & 14W PL1 Parser Self-Test" { node "$Root\eval\parse-hwinfo-ab.mjs" --self-test }
Run-Check "16. Five Latent Windows APIs (MOTW ADS, WBCL, Tbsip_Submit_Command, NCryptClaim)" { node "$Root\eval\verify-latent-windows-apis.mjs" }
Run-Check "17. Zero-Config OpenAI Sanctuary (/v1/models, /v1/chat/completions + SSE + MOTW/SLA/Budget Falsifiers)" { node "$Root\eval\verify-openai-sanctuary.mjs" }
Run-Check "18. End-to-End Telemetry -> Merkle -> TPM -> Tamper Falsification Chain" { node "$Root\eval\verify-e2e-telemetry-crypto-chain.mjs" }
Run-Check "19. Native eBPF (PREVAIL) + MISA (Sentinel ASIM, MDE, Security Copilot) + FY27 CSD Gate" { node "$Root\eval\verify-misa-ebpf-csd.mjs" }
Run-Check "20. Win11 25H2 TPM 2.0 & VBS Server-Side Anti-Rollback Gates (Gates 1-4)" { node "$Root\eval\verify-win11-25h2-tpm-vbs-gates.mjs" }
Run-Check "21. Live Endpoint HDO + 20% Uncertainty Oracle + 2PC + SCITT Merkle + 200-Req Benchmark" { node "$Root\eval\verify-hdo-oracle-scitt-endpoint.mjs" }
Run-Check "22. VEKLOM-RAG-ATP-001 Pre-Inference Resource Admission Gate (Healthy/Constrained/Exhausted/Recovery)" { node "$Root\eval\verify-resource-admission-gate.mjs" }

Write-Host "`n================ SCORECARD ================" -ForegroundColor Yellow
$checks | Format-Table -AutoSize
$failed = @($checks | Where-Object { $_.Status -ne "PASS" }).Count
Write-Host "TOTAL: $($checks.Count - $failed) / $($checks.Count) PASS"
if ($failed -gt 0) { exit 1 } else { exit 0 }
