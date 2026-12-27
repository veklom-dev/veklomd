# Technical Feasibility and Architecture for Deterministic Execution Lineage on Microsoft Windows

> **Date:** December 26, 2026  
> **Repo Integration:** `veklomd` (`docs/DETERMINISTIC_LINEAGE_ARCHITECTURE.md`)  
> **Live Falsification Harness:** [`eval/verify-deterministic-lineage.mjs`](../eval/verify-deterministic-lineage.mjs)

## 1. The 7-Tier Execution Lineage Target

$$\text{File} \longrightarrow \text{Created By} \longrightarrow \text{Modified By} \longrightarrow \text{Referenced By} \longrightarrow \text{Connected To} \longrightarrow \text{Authorized Through} \longrightarrow \text{Currently Executing}$$

## 2. Four Architectural Failure Modes in Native Windows Telemetry

1. **IPC Dependency Explosion:** Long-lived hosts (`svchost.exe`, `lsass.exe`, `services.exe`, `csrss.exe`) handle unrelated ALPC/RPC/COM calls; treating them as monolithic nodes merges unrelated client graphs.
2. **Identifier Discontinuity:**
   - Recycled 32-bit PIDs collide across time.
   - Process-local `HANDLE_TABLE` indices are non-unique across processes and reused after `NtClose`.
   - Substrate disconnect: Kernel ETW emits PIDs/paths without NTFS `FRN`s, while `$Extend\$UsnJrnl:$J` emits 64-bit `FRN`s (`48-bit index + 16-bit sequence`) without PID/TID/SID.
3. **ETW Tampering & Buffer Loss:** User-mode ETW providers can be patched in-process; Security Event `4688` is relayed via user-mode `lsass.exe`; kernel ETW sessions drop events (`EventsLost` / `RealTimeBuffersLost`) under heavy bursts.
4. **MDE Relational Limits:** Nested KQL joins across `DeviceProcessEvents` / `DeviceFileEvents` / `DeviceNetworkEvents`, heuristic IP/time correlation, missing `FRN`s, multi-minute cloud batch latency, and 30-day online retention cap.

## 3. VEKLOM Dual-Layer Architecture (Honest Ring-3 vs. Future Kernel Boundary)

| Capability | Ring-3 `veklomd` Today (Verified, Zero Driver) | Future Kernel / PPL Tier (Requires EV/WHQL Driver) |
| :--- | :--- | :--- |
| **Persistent File Identity** | Unprivileged `FSCTL_READ_UNPRIVILEGED_USN_JOURNAL` + `OpenFileById` + BLAKE3 | `FltRegisterFilter` Minifilter correlating `PVOID FileObject` directly with `FRN` |
| **Immutable Evidence Ledger** | Append-only `.cborlog` (CRC-32C) + RFC 6962 Merkle proofs + TPM 2.0 `PS256` | Hash-chained graph-vectorized ledger + kernel SRM token capture |
| **Dependency Denoising** | Verified in [`eval/verify-deterministic-lineage.mjs`](../eval/verify-deterministic-lineage.mjs) | Live ALPC/RPC `Execution Unit (EU)` partitioning in kernel/PPL |
| **Process / Memory Telemetry** | ActiveCore RAM gate + Win32 Authz | `ObRegisterCallbacks`, `ETW-TI` (Antimalware PPL), `PsSetCreateProcessNotifyRoutineEx` |

> **Critical Honesty Note:** `veklomd` **today** is strictly an unprivileged Ring-3 daemon (no kernel driver, no PPL cert, zero BSOD risk). The `ObRegisterCallbacks` / `FltRegisterFilter` / `ETW-TI` PPL tier is documented strictly as the **optional enterprise kernel-sensor roadmap**, never claimed as shipped in `veklomd.exe v0.1.0`.
