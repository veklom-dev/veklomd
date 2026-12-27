# Windows & VEKLOM Hardiness Verification Report: Hardware-Anchored Governance, 15W TDP Telemetry, and Smart App Control Compliance

> **Date:** December 26, 2026  
> **Host:** HP ProBook 440 G8 (`i5-1135G7`, `15.73 GB` usable RAM, `BIOS T70 Ver. 01.25.01`, Windows 11)  
> **Chart:** ![Live Performance Counter Turbo Scaling](./assets/turbo-scaling-2026-12-26.jpg)

## 1. Windows Substrate Layering and Verification Posture

| Verification Domain | Current Status | Proven Evidence & Artifacts | Remaining External Gate |
| :--- | :--- | :--- | :--- |
| **Core `veklomd` Runtime & Integrity** | **PASS (Verified Live)** | `199` governed assets, `220` graph edges, `199/199` `.cborlog` CRC-32C frames, RFC 6962 Merkle proofs, BLAKE3 dedupe (`233,090` bytes), `0.61s` NTFS USN delta, `97%` RAM gate, TPM 2.0 CNG KSP, WSearch `SystemIndex`. | None for debug binary (`target\debug\veklomd.exe`). |
| **Gate 1: Thermal & 15W TDP Envelope** | **PARTIAL (Stub Exposed)** | Confirmed `MSAcpi_ThermalZoneTemperature` (`58.05 °C`) and `Win32_Processor.CurrentClockSpeed` (`2,419 MHz`) are firmware-latched; proved live Turbo scaling (`2,142–2,673 MHz`, `88.6%–110.5%`) via `% Processor Performance`. | 60-second A/B stress comparison pairing `% Processor Performance` with direct MSR/PECI die °C and package wattage. |
| **Gate 2: Smart App Control (`os error 4551`)** | **OPEN (Pre-Flight Ready)** | Confirmed `VerifiedAndReputablePolicyState: On - Enforcement (1)` and `target\release\veklomd.exe` (`3634.5 KB`, `NotSigned`); `metadata.json` and `audit-signing-and-sac.ps1` integrated. | Clear `ci.dll` block via WDAC hash/catalog allowlist, `SmartAppControlAuditNoISG.bin` test audit, or Artifact Signing / Store `MSIX` + elevated `3077`/`3089` check. |
| **Gate 3: Clean-Host Reproduction** | **OPEN (Script Ready)** | Verification harness (`eval/reproduce-clean-win11.ps1`) and six-plane solvency verifier (`eval/verify-six-plane-solvency.mjs`) staged. | Execute `.\eval\reproduce-clean-win11.ps1` on a second clean Windows 11 host across all dynamic DLL load paths. |

## 2. Live Runtime Verification of `veklomd` on Windows 11

- **Windows AI/Dev Folder Scan:** `PASS` (`199` governed assets, `220` graph edges across `.gemini\config` (129), `skiesbyveklom` (12), and `Downloads` (58)).
- **`.cborlog` CRC-32C Integrity:** `PASS` (`199/199` frames, `68,655` bytes, `valid: true`).
- **Invariant 5 Lineage Chain:** `PASS` (`lineage_valid: true`, root `8c8bc327956e277b9165ca81af6855444881d4299d935cac7591f8a9a3c34d09`).
- **Live Disk Re-Hash (`verify --check-disk`):** `PASS (4-State)` (`198` `verified_unchanged`, `1` `modified_concurrent` `raftslab.db`, `0` inaccessible, `0` `integrity_failures`).
- **RFC 6962 / SCITT Merkle Proof:** `PASS` (`199` leaves, inclusion `#198` `path_len=4`, consistency `99 -> 199` `hashes=9`, root `88b600fdae939b4b2153167dae7341a7024412e0a4340811caec72fc2a79ceae`).
- **BLAKE3 Deduplication (`dedupe`):** `PASS` (`16` duplicate groups, `233,090` bytes reclaimable).
- **Unprivileged NTFS USN Delta:** `PASS` (`0.61s`, `records=7`, `unique_resolved=2`, `detected_new_skill=true`).
- **ActiveCore RAM Gate (`97%` Load):** `PASS` (`0.32 GB / 15.73 GB` free, degraded deterministically to `Fts5Only`).
- **TPM 2.0 CNG Provider:** `PASS` (Nuvoton NPCT75x `PS256` signing ready).

## 3. Gate 1: 15W TDP Telemetry Diagnostics

- `eval/thermal-60s.csv`: `60` samples, `31%–100%` load, `CPUZ_0` flat at `58.05 °C`.
- `eval/thermal-zones-clock.csv`: `15` samples, `43%–97%` load, all 4 zones + `2,419 MHz` clock flat.
- `eval/thermal-clock-60s.csv`: `60` samples, `33%–100%` load, all 5 zones + `2,419 MHz` clock flat.
- Live `\Processor Information(_Total)\% Processor Performance`: `15` samples (`07:16:42`–`07:16:56`), `88.6%–110.5%` (`2,142–2,673 MHz`), proving live dynamic turbo scaling.

## 4. Gate 2: Smart App Control & Code Integrity

- `VerifiedAndReputablePolicyState: On - Enforcement (1)`
- `target\release\veklomd.exe` (`3634.5 KB`): `Status: NotSigned`
- Zero-cost validation paths: `SmartAppControlAuditNoISG.bin` (Event ID `3076`), WDAC SHA-256 hash rule / `winapp create-external-catalog`, WDSI submission, or 24H2+ reversible toggle.
- Public signing paths: Microsoft Artifact Signing (`$9.99/mo`, Basic tier, mandatory `RFC 3161` timestamping) or Microsoft Store `MSIX` (`~$19` one-time).

## 5. Gate 3: Clean-Host Reproduction & 4-Stage Rollout

1. Hardware Attestation and Firmware Baseline (HP Sure Start Gen 6, dual-channel DDR4-3200, TPM 2.0).
2. VEKLOM Middleware and Identity Binding (`veklomd` bound to TPM 2.0 PCR measurements + RAM gate).
3. Enterprise Packaging and Capability Contracts (`PSADT` + `IntuneWinAppUtil.exe` + Autopilot ESP).
4. Execution Governance and NVMe Ledger Auditing (`.cborlog` receipts + TTL token revocation).

## 6. Verified Live RAM Channel Topology (`Win32_PhysicalMemory`)

| Slot | Capacity | Rated Speed | Configured Speed | Manufacturer |
| :--- | :--- | :--- | :--- | :--- |
| `Bottom-Slot 1(left)` | `8 GB` | `3200 MT/s` | **`2667 MT/s`** | Samsung |
| `Bottom-Slot 2(right)` | `8 GB` | `2667 MT/s` | **`2667 MT/s`** | Micron |

- **Verdict:** **Dual-channel (`2 × 8 GB = 16 GB`) is ACTIVE** (full Intel Iris Xe `80 EU` enabled), downclocked to **`2667 MT/s`** due to the mixed `3200` / `2667` DIMMs.
