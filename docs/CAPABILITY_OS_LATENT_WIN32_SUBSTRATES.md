# Unifying Latent Windows Substrates: CapabilityOS Architecture & Partner Validation Framework

> **Date:** December 26, 2026  
> **Repo Integration:** `veklomd` (`docs/CAPABILITY_OS_LATENT_WIN32_SUBSTRATES.md`)  
> **Related Live Evidence:** [`RUN_ALL_VERIFICATIONS.ps1`](../RUN_ALL_VERIFICATIONS.ps1) (`9 / 9 PASS`)

## 1. The 5 Latent Windows API Footholds

| Foothold | Latent Windows APIs | Graph Output |
| :--- | :--- | :--- |
| **1. Asset Intelligence** | `GetFileInformationByHandleEx` (`FILE_ID_INFO`), `OpenFileById`, `FSCTL_READ_UNPRIVILEGED_USN_JOURNAL` (`USN_RECORD_V3`) | Persistent **Asset Graph** (NTFS 64-bit / ReFS 128-bit IDs) |
| **2. Provenance & Evidence** | `ETW`, `EvtQuery`, `EvtSubscribe`, `.cborlog`, RFC 6962 Merkle proofs | Auditable **Evidence Graph** (7-tier execution lineage) |
| **3. Operational Truth** | `GetNamedSecurityInfoW`, `GetTokenInformation`, `CheckTokenMembership`, `AccessCheck`, `LookupAccountSid`, `Win32_Process`, `GetExtendedTcpTable`, SCM | Dynamic **Authority Graph v1** vs. **Execution Graph v1** |
| **4. Sovereign AI Infrastructure** | Local-only OS eventing & policy evaluation (zero public SIEM egress) | **Quebec Law 25 (s. 17)** / **PIPEDA** compliant, mitigates US CLOUD Act |
| **5. Verified Execution & TPM** | `Tbsi_Context_Create`, `Tbsip_Submit_Command`, `Tbsi_Get_TCG_Log`, CNG `PCPKSP` (`NCrypt`) | **Verified Asset Graph** anchored to hardware PCR measurements |

## 2. Staged Build Path (Phase A–D)

- **Phase A (Substrate Discovery):** Asset Graph + Authority Graph (`veklomd` **verified live**).
- **Phase B (Evidence Ledger):** `.cborlog` + Merkle proofs + lineage denoising (**`96.12%` verified live**).
- **Phase C (Hardware TPM Integrity):** Live discrete Nuvoton NPCT75x TPM 2.0 `PS256` (**verified live**); full `tbs.dll` PCR sealing roadmap.
- **Phase D (Natural Language Agent Governance):** Local policy query interface & edge boundary enforcement.

## 3. Microsoft Commercialization Milestones

- **MISA (ISV Track):** Transactable Marketplace offer + 2+ qualifying security integrations (Defender / Entra / Sentinel) + engineering sponsorship + customer references.
- **Solutions Partner with Certified Software:** Technical interoperability audit + `$100K USD` trailing 12-month ACR or Marketplace Billed Sales (mandatory Jan 1, 2026).
- **Frontier Accelerate for Marketplace:** Consolidated scaling path (Build & Publish, Grow, Differentiate) aligned with Marketplace Billed Sales transition (FY27).
