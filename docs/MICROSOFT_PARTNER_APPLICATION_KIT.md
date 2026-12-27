# Microsoft Partner, Founders Hub & Store Application Kit — `veklomd` (Product A)

**Company:** Veklom Cloud (Canada — pre-incorporation) · **Founder:** Anthony Millwater · **Contact:** `founder@veklom.com`  
**Verified Live Front Door:** https://veklom.com (Cloudflare Edge mirror: https://veklom-pages.pages.dev/)  
**Evaluation Bundle (`v0.1.0`, Google Drive):** https://drive.google.com/file/d/1A8azQfVC5tUyMo68SwABcIvEMiEp4Xsr/view  
**Pillar #5 Dev Kit (`v0.4.0`, 10/10 PASS, Google Drive):** https://drive.google.com/file/d/1v5f_38KjHxHoq-d0VWiBl6RuZp7wfboT/view  
**Pillar #5 Dev Kit (`v0.3.0`, 9/9 PASS, Google Drive):** https://drive.google.com/file/d/1HWAPbQvcq-0t_CkCNVu-QM8j2lJ9MsIY/view  
**Pillar #5 Dev Kit (`v0.2.0`, 8/8 PASS, Google Drive):** https://drive.google.com/file/d/1iCWNwEWA8n_Fzy6JF6YB7ofhRT3yYPm3/view  
**60s Executive Proof Video (Cut B — 5-Question Knockout):** https://drive.google.com/file/d/14KCQqqWzkLdBMqbdgn291eyInFaKXxCF/view  
**55s Engineering Auto-Zoom Proof Video (Cut A):** https://drive.google.com/file/d/14Qv19xSMpAJ-GOq91-71-iwsi6Oxwn3c/view

---

## 1. Master Playbook Port Registry Entry (Zero Collisions Verified)

Paste these two rows directly into Section 1 of your **VEKLOM Full Launch Master Playbook**:

| Product / Division | Locked Port(s) | Live Public URL (Today) | Target Production URL | Local Runtime Path | Persistence / Cloud | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`veklomd` (Windows-Native Sovereign Trust Layer + MCP)** | `47891` (`127.0.0.1` only, clear of `:47821` browser bridge) | Localhost only | Microsoft Store (`MSIX`) / WinGet / VS Marketplace | `scratch\veklomd` | Local SQLite WAL + FTS5 + RFC 6962 Merkle + `.cborlog` + TPM 2.0 | Verified (`26/26` Rust tests, `0` warnings, `4/4` live evaluator gates PASS) |
| **VEKLOM Modular Command Factory (Spatial OS Surface)** | `47900` (`127.0.0.1` only, COOP/COEP `SharedArrayBuffer`) | Localhost only (`LAUNCH_VEKLOM_COMMAND_FACTORY.cmd`) | Local Desktop / MSIX WebView2 | `scratch\veklomd\command-factory` | Stateless COOP/COEP UI mirror over live `veklomd.exe` | Verified (Playwright E2E PASS, `500k–781k ops/s` SAB burst, HTTP 423 E-STOP) |

---

## 2. Copy-Paste Application Answers (Microsoft Founders Hub & ISV Success)

### Portal URLs
- **Microsoft for Startups Founders Hub:** https://www.microsoft.com/en-us/startups
- **Microsoft AI Cloud Partner Program / ISV Success:** https://partner.microsoft.com/en-us/partnership/isv-success
- **Microsoft Store (`MSIX` — automatic Microsoft Store signing for Smart App Control):** https://partner.microsoft.com/dashboard
- **Visual Studio Marketplace (`.vsix` / `.mcp.json`):** https://marketplace.visualstudio.com/manage

### One-Line Description (<= 160 chars)
> Lightweight (`~11 MB RSS`) Windows-native Rust trust layer using NTFS USN, Authz, TPM 2.0, and Visual Studio MCP to prove AI-era workstation provenance.

### Problem Statement
> As enterprises roll out AI coding agents, Copilot Agent Mode, and local MCP servers on Windows 11 developer laptops, teams face a visibility and governance blind spot: hidden AI control-plane files (`.gemini`, `.copilot`, `.cursor`, `SKILL.md`, `mcp.json`) sit outside default Windows Search scope, signed shells (`powershell.exe`) bypass traditional file-drop AV in browser ClickFix attacks, and legacy kernel agents consume 400+ MB RAM on 16 GB corporate laptops while risking kernel instability.

### Solution ("Build on Windows, Never Against It")
> `veklomd` is a zero-driver, unprivileged Ring-3 Rust daemon (`~11 MB RSS`) paired with a bilingual (`en-CA`/`fr-CA`) spatial Command Factory that extends native Windows 11 primitives without rebuilding them:
> - **Complements Windows Search** (leaves ordinary Office/PDF documents to `ISearchQueryHelper` + IFilters; covers hidden AI control planes + BLAKE3 deduplication via unprivileged `FSCTL_READ_UNPRIVILEGED_USN_JOURNAL` + `OpenFileById`).
> - **Leverages Hardware TPM 2.0** (`MS_PLATFORM_CRYPTO_PROVIDER` + `tbs.dll` sign RFC 8785 health & provenance receipts with `JOSE PS256` alongside RFC 6962 $O(\log n)$ Merkle inclusion & append-only consistency proofs).
> - **Respects Smart App Control & Win32 Authz** (`GetNamedSecurityInfoW` + `AuthzAccessCheck`, zero kernel drivers, zero UAC).
> - **Extends Visual Studio 2026** (drop-in 11-line read-only `.mcp.json` sidecar — not yet tested inside Visual Studio 2026 itself — plus 1-command `.\eval\evaluate-veklomd.ps1` isolated evaluator).

### Current Traction & Measured Proof (HP ProBook 440 G8, Zero Mocks)
> - Working Rust release binary (`3.72 MB`, `0` build warnings; unsigned, pending Artifact Signing for Smart App Control) and `26/26` live unit & hardware integration tests passing.
> - Real `dogfood\veklom.db` scan over 199 AI/dev assets across `.gemini\config`, `skiesbyveklom`, and `Downloads`: `199/199` `.cborlog` frames valid, RFC 6962 Merkle root `88b600fdae939b4b2153167dae7341a7024412e0a4340811caec72fc2a79ceae` (inclusion + append-only consistency proofs verified offline), 4-state disk verification (`198` unchanged, `1` concurrent `raftslab.db`, `0` inaccessible, `0` integrity failures).
> - Live `SystemIndex` (`Search.CollatorDSO`) connectivity verified (`5/5` settled `.txt` files returned in `18.15 s` with `SCOPE` predicate), alongside `0.61 s` unprivileged NTFS USN delta detection and real Nuvoton NPCT75x TPM 2.0 `PS256` signing (`132.0 ms`, `NCRYPT_SILENT_FLAG=true`).
> - Designed to support Quebec Law 25 and EU AI Act Article 14 workflows (bilingual `en-CA` / Québécois `fr-CA`; formal legal review pending).

### What We Are Applying For (Azure / Partner Use)
> 1. **Microsoft Artifact Signing** & **Microsoft Store `MSIX` packaging** so `veklomd.exe` runs seamlessly under Windows 11 Smart App Control from day one.
> 2. **Azure CI & Visual Studio Enterprise** to package and publish our Visual Studio 2026 MCP sidecar extension on the Visual Studio Marketplace.
> 3. **1:1 Microsoft Engineering Co-Design Feedback** on our 4 open seams (Windows Search handoff, TPM 2.0 / Entra Conditional Access receipt schema, VS 2026 MCP hooks, and Intune/Artifact Signing conventions).

---

## 3. Ready-to-Send 3-Sentence Outreach Email (Microsoft / Enterprise Reviewer)

**Subject:** 60-second Windows 11 AI provenance prototype (`veklomd`) — 4 open co-design seams

Hi [Name],

We built a lightweight (`~11 MB` Ring-3 Rust) Windows-native trust layer (`veklomd`) that builds strictly *on top of* existing NTFS USN, Win32 Authz, TPM 2.0, and Visual Studio 2026 MCP—without kernel drivers or admin rights—to give enterprises verifiable AI-era provenance receipts.

Here is the 60-second proof video answering the 5 core reviewer questions on real hardware:
- **60s Executive Proof (Cut B):** https://drive.google.com/file/d/14KCQqqWzkLdBMqbdgn291eyInFaKXxCF/view
- **55s Engineering Auto-Zoom Proof (Cut A):** https://drive.google.com/file/d/14Qv19xSMpAJ-GOq91-71-iwsi6Oxwn3c/view
- **Self-Contained Evaluation Bundle (`.\eval\evaluate-veklomd.ps1`):** https://drive.google.com/file/d/1A8azQfVC5tUyMo68SwABcIvEMiEp4Xsr/view

We intentionally kept 4 co-design seams open (Windows Search handoff, TPM/Entra receipt schema, VS 2026 MCP hooks, and Artifact Signing/MSIX) and would value 15 minutes of candid engineering feedback.

Best,  
Anthony Millwater  
Founder, Veklom Cloud · https://veklom.com · `founder@veklom.com`
