# Partner Readiness & Verification Addendum: 7-Layer HP ProBook G8 and VEKLOM Stack

> **Date:** December 26, 2026  
> **Repo Integration:** `veklomd` (`docs/PARTNER_READINESS_ADDENDUM.md`)  
> **Related Release:** `dist/veklomd-pillar5-dev-kit-v0.4.1.zip` (`13 / 13 PASS`)

## 1. 7-Layer Verification Scoreboard

| Layer | Status Today | Verified Live Evidence | Still Roadmap / External |
| :--- | :--- | :--- | :--- |
| **Layer 7: Application Gateway** | Partial (Spec + SDK + Guardrails) | `sdk/veklom-client.test.mjs` PASS; Command Factory (`:47900`) & 11-line `.mcp.json` ready; VNP `:8089` startup guardrails verified | Live Vite/FastAPI `:8089` VNP node running on host (`vnp_8089_live_on_host: false`) |
| **Layer 6: Governance Boundary** | PASS (Verified Logic + `0->1` Loop) | Six-Plane Solvency/RARA/FinOps `6/6 PASS`; live `veklomd.exe lease-check` shadow-deny & registered-allow + `0->1` Cold-Key receipt (`IDEMPOTENCY_REPLAY`) | Live hardware cold-key commitment across every Windows action |
| **Layer 5: Immutable Ledger** | PASS (Verified Live) | `199/199` `.cborlog` frames, RFC 6962 Merkle proofs, tamper detection PASS | Optional Coolify PostgreSQL remote sync |
| **Layer 4: OS & Graph Runtimes** | PASS (Verified Live) | `0.61s` NTFS USN delta, `96.12%` lineage denoise, `Authority vs. Execution` PASS, live `AuthzAccessCheck` (`0x001F01FF`), `SystemIndex` parity | Optional Tier-2 Kernel/PPL driver (`ObRegisterCallbacks`, `ETW-TI`) |
| **Layer 3: Process Boundary & HVCI** | Verified Decoupled Boundary | `scripts/diagnose-probook-g8.ps1` PASS (`HVCI Enabled: 1`, `FMAPOService` `Start=2`); `BrService`/`HPSureClick*` not installed—cold-key permit engine decoupled from 4–6 GB micro-VMs (~11.5 MB RSS) | Optional Sure Click micro-VM containment for untrusted browser/Office tabs only (non-critical path for 8 GB fleet compatibility) |
| **Layer 2: Acceleration Stack** | Verified Baseline + Fail-Closed Probe | `2 × 8 GB @ 2667 MT/s` dual-channel Iris Xe; live turbo `2,142–2,673 MHz`; `check-gna-and-offload.ps1` (`iris_xe_active: true`, `intel_pmt_active: true`, `intel_dtt_active: true`, fail-closed `intel_gna_hw_present: false`) | Enable GNA in F10 BIOS + Intel GNA driver + OpenVINO 2023.3 LTS binding + HWiNFO64 die °C/W A/B run |
| **Layer 1: Silicon & Firmware** | Verified TPM 2.0 + OIDC CI | Discrete Nuvoton NPCT75x TPM 2.0 `PS256` live (`TBS_raw=true`, `PCP=true`); `artifact-signing-ci.yml` OIDC wired | Azure Artifact Signing / Store `MSIX` run (`os error 4551`) + second clean Win11 host |

## 2. FY27 Microsoft Partner & 5-Part Validation Alignment

- **CapabilityOS 5-Part Validation (`eval/verify-capabilityos-5part.mjs`):** Verifies persistent `FILE_ID_INFO` / NTFS USN (`Part 1`), live Win32 `AuthzAccessCheck` (`Part 2`), 7-tier causal lineage (`Part 3`), live TPM 2.0 `PS256` root-of-trust (`Part 4`), and Quebec Law 25 / PIPEDA sovereign boundary + MISA 2+ product interoperability (`Part 5`).
- **FY27 Partner Gates:** **Frontier Accelerate** (GA Sept 28, 2026) + **Solutions Partner with Certified Software** + **MISA** (2+ integrations: Defender for Endpoint + Entra ID / Sentinel / Intune) + **Azure IP Co-Sell** via **Marketplace Billed Sales (MBS)** (PRACR retired in FY27; `$100K` standard ACR/MBS or `$8K/mo × 3 mo` Startup Acceleration 120-day fast-track).

## 3. Priority Closure Sequence (External / Hardware-Gated)

1. **Layer 1:** Run `.github/workflows/artifact-signing-ci.yml` with Azure Artifact Signing / Store `MSIX` credentials (`os error 4551`) + test on a second clean Windows 11 host.
2. **Layer 2:** Enable Intel GNA 2.0 in F10 BIOS, install Intel GNA driver + OpenVINO 2023.3 LTS (`GNA_HW`), and capture 60s HWiNFO64 die °C/W A/B telemetry.
3. **Layer 7:** Deploy `veklom-vnp` (`docker compose up -d --build`) on `:8089` with PostgreSQL `DATABASE_URL` and `VNP_ALLOW_DEMO_DATA=false`.
4. **Layer 3:** Run `scripts/diagnose-probook-g8.ps1` elevated to confirm live SCM state alongside `HVCI Enabled: 1`.
