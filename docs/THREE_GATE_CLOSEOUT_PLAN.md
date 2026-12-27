# VEKLOM (`veklomd`) — 3-Gate Hardiness Closeout Plan

> **Status:** Active Closeout Record (`2026-12-26`)  
> **Hardware Baseline:** HP ProBook 440 G8 (`i5-1135G7`, `BIOS T70 Ver. 01.25.01`, `15W` nominal TDP)  
> **Related Live Evidence:** [`WINDOWS_LIVE_VERIFICATION_REPORT.md`](./WINDOWS_LIVE_VERIFICATION_REPORT.md)

---

## Gate 1: Thermal & 15W TDP A/B Proof (Bypassing the Latched BIOS Stub)

- **Verified Trap:** On `BIOS T70 Ver. 01.25.01`, `MSAcpi_ThermalZoneTemperature` (`CPUZ_0 = 58.05 °C`, `LOCZ_0 = 51.05 °C`, `EXTZ_0 = 47.05 °C`, `SK1Z_0 = 39.05 °C`, `GFXZ_0 = 25.05 °C`) and `Win32_Processor.CurrentClockSpeed` (`2,419 MHz`) are firmware-latched across `31%–100%` load.
- **Verified Live Clock Counter:** `\Processor Information(_Total)\% Processor Performance` is live (`88.6%–110.5%`, `2,142–2,673 MHz` at `48.2%–82.3%` utilization).
- **Remaining Proof:** 60-second A/B stress comparison (unmitigated Windows load vs. `veklomd`-gated run) pairing `% Processor Performance` with a direct MSR/PECI reader (HWiNFO64 / LibreHardwareMonitor / Intel Processor Diagnostic Tool) for live die °C and package wattage.
- **Pass Criteria:** Keeps `i5-1135G7` inside its `15W` nominal envelope without hitting `90–98 °C` throttling wall or collapsing below base clock; verify dual-channel `DDR4-3200`.

---

## Gate 2: Zero-Cost Smart App Control & WDAC Validation (`os error 4551`)

- **Verified Live State:** `VerifiedAndReputablePolicyState: On - Enforcement (1)`, `target\release\veklomd.exe` (`3634.5 KB`, `NotSigned`).
- **Pre-Flight Tooling Ready:** [`packaging/artifact-signing/metadata.json`](../packaging/artifact-signing/metadata.json) and [`scripts/audit-signing-and-sac.ps1`](../scripts/audit-signing-and-sac.ps1).
- **Zero-Cost Test VM Audit (`SmartAppControlAuditNoISG.bin`):**
  ```powershell
  # Verify active policy mode (VerifiedAndReputableDesktop = enforcing)
  citool.exe -lp

  # Check Event ID 3076 (audit dry-run) and 3077 (hard enforcement blocks)
  Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CodeIntegrity/Operational'; Id=3076,3077} -MaxEvents 10 |
    Format-List TimeCreated, Id, Message
  ```
- **Zero-Cost Managed Host Allowlist (WDAC):**
  ```powershell
  # Generate SHA-256 hash for a WDAC file-hash rule
  Get-FileHash -Algorithm SHA256 .\target\release\veklomd.exe

  # Or generate a Code Integrity .cat catalog for all binaries in a directory
  winapp create-external-catalog .\bin --recursive --use-page-hashes --output .\dist\CodeIntegrityExternal.cat --if-exists Overwrite
  ```
- **Public Release Signing Gate:** Sign `veklomd.exe`, every `.dll`, and any extracted `.tmp` helpers via Microsoft Artifact Signing (`RFC 3161` timestamping mandatory for 3-day certs) or Microsoft Store `MSIX`. Re-run `scripts\audit-signing-and-sac.ps1` **elevated** to confirm zero Event ID `3077`/`3089` entries.

---

## Gate 3: Second Clean Windows 11 Host (`reproduce-clean-win11.ps1`)

- Run [`eval/reproduce-clean-win11.ps1`](../eval/reproduce-clean-win11.ps1) on a second clean Windows 11 host across all sub-modules and dynamic DLL load paths.
- Confirm:
  - SHA-256-sealed `reproduction_receipt.json` generated cleanly.
  - Zero Event ID `3077` / `3089` entries in `CodeIntegrity\Operational`.
  - TPM 2.0 attestation and Bounded Capability Contract enforcement verified.
