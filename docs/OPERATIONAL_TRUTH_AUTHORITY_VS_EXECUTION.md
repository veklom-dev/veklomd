# Operational Truth: `Authority Graph v1` vs. `Execution Graph v1`

> **Date:** December 26, 2026  
> **Repo Integration:** `veklomd` (`docs/OPERATIONAL_TRUTH_AUTHORITY_VS_EXECUTION.md`)  
> **Live Falsification Harness:** [`eval/verify-authority-vs-execution.mjs`](../eval/verify-authority-vs-execution.mjs)

## 1. The Four Microsoft Cloud-to-Local Gaps

| Microsoft Platform | Native Strength | Concrete Boundary / Gap | VEKLOM Complement |
| :--- | :--- | :--- | :--- |
| **Microsoft Intune** | Config baselines & app delivery | 6-hour drift polling, 800 checks/tenant/day cap, no full before/after OS snapshots | Continuous local state reconciliation independent of cloud polling |
| **Azure Policy Machine Config** | Static JSON/DSC guest audits | No dynamic process token privilege evaluation | Maps live object DACLs + active token privileges to running PIDs |
| **Defender for Endpoint (MDE)** | Behavioral XDR & inline AI loop inspection | Event-reactive; does not shrink local identity blast radius between alerts | Reconciles active process privileges against DACLs continuously |
| **Entra ID (PIM)** | Cloud identity & directory RBAC | Cloud revocations do not purge residual local SIDs / DACLs / cached creds | Checks live local SID memberships (`CheckTokenMembership`) vs. policy |

## 2. The Two Veklom Shifts

- **Shift 1 — `Authority Graph v1`:** Synthesizes `GetNamedSecurityInfoW`, `GetTokenInformation`, `CheckTokenMembership`, `AccessCheck`, and `LookupAccountSid` to model *theoretical access authority*.
- **Shift 2 — `Execution Graph v1`:** Synthesizes `Win32_Process`, `GetExtendedTcpTable`, `Get-NetTCPConnection`, and SCM data to model *actual runtime behavior*.
- **Reconciliation Question:** Moves from *"What is running?"* to *"Should this process be running under these specific privilege, access control, and network socket semantics?"*

## 3. Tiger Lake & HP ESC Gen6 Hardware Primitives (Reference Baseline)

- **Intel Core i5-1135G7 (`10nm SuperFin`, `4C/8T`, `2.4–4.2 GHz`):** `DL Boost / VNNI` (INT8), `GNA 2.0` (low-power telemetry offload via OpenVINO), `Iris Xe` (`80 EUs`, dual-channel `2 × 8 GB @ 2667 MT/s` verified live).
- **HP ESC Gen6:** `HP Sure Start Gen6` self-healing BIOS, `RTID` SMM monitoring, `TPM 2.0` (`Nuvoton NPCT75x`, verified live).

## 4. Partnership Vectors

- **Microsoft Security Copilot Plugin:** Exposes reconciled Authority/Execution graph diffs for SOC triage.
- **MISA Membership:** Integrates with MDE + Entra ID/Intune (2+ qualifying products).
- **Azure IP Co-Sell:** Transactable Marketplace SaaS offer eligible for customer MACC budgets.
