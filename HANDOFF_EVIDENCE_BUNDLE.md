# VEKLOM (`veklomd`) — Working Reference Prototype & Co-Design RFC (v0.1)

> **Executive Summary (One Sentence):** VEKLOM (`veklomd`) is a lightweight (**~11.5 MB RSS**) Windows-native trust layer that uses existing **NTFS, TPM 2.0, Authz, and Visual Studio** capabilities to generate verifiable AI-era provenance and attestation receipts—**without requiring kernel drivers, admin rights, or cloud dependencies.**

---

## 1. The Problem: Answering the AI Ecosystem's Missing Question

As AI coding agents, MCP servers, and local models execute directly on Windows 11 developer laptops, enterprises, security architects, and IDE teams are converging on one core question:

> **"How do we know what happened on this machine, who caused it, and whether we can trust it?"**

Today, organizations face a painful gap on standard 16 GB Windows 11 endpoints:
- **Invisible AI Control Plane:** Local agent skills, configs, and prompts (`.gemini`, `.copilot`, `.cursor`, `SKILL.md`, `mcp_config.json`) sit outside default Windows Search scope and duplicate without content-addressed identity.
- **No Unprivileged Hardware Receipts:** Proving file provenance, startup persistence posture, and lease enforcement usually requires either invasive kernel drivers (high crash/Smart-App-Control risk) or cloud telemetry (violating data-sovereignty rules like **Quebec Law 25**).
- **16 GB RAM Reality:** Commodity enterprise laptops routinely sit at 90%+ RAM utilization from browser/Electron sprawl—there is zero room for another 200 MB+ indexer or heavy background agent.

---

## 2. Design Philosophy: Build on Windows, Never Against It

We do **not** replace Microsoft's primitives—we complement and extend them strictly from unprivileged Ring-3:

| Layer | Owned by Microsoft / Windows (We Leverage, Never Rebuild) | Added by VEKLOM (`veklomd`, ~11.5 MB RSS) |
| :--- | :--- | :--- |
| **Document & File Search** | We **complement** Windows Search (`ISearchQueryHelper` + IFilters for `.pdf`, `.docx`, `.xlsx`, `.txt`) | Content-addressed **BLAKE3** identity + automatic duplicate collapse for hidden AI/dev control-plane files |
| **Change Detection** | We **leverage** NTFS persistent 64-bit File IDs (`FileIdInfo`) + unprivileged USN Change Journal | Zero-directory-walk incremental ingestion into SQLite WAL + RFC 8949 `.cborlog` |
| **Access & Governance** | We **respect** Win32 Security Descriptors, `AuthzAccessCheck`, and Smart App Control | 60-second fail-closed **CAPPO** pre-execution leases + **Quebec Law 25** auditing + bilingual **`en-CA` / `fr-CA`** diagnostics |
| **Hardware Trust** | We **leverage** discrete TPM 2.0 (`MS_PLATFORM_CRYPTO_PROVIDER` + `tbs.dll`) | Epoch-batched state-root signing (JOSE `PS256` / `RS256`) + RFC 8785 JCS signed Health & Persistence Receipts (`--sign-receipt`) |
| **Visual Studio 2026** | We **extend** Visual Studio (Roslyn, MSBuild, Dev Drive, Copilot Agent Mode) | Drop-in 8-line read-only `.mcp.json` sidecar + 192-byte header-only `VirtualLock` working-set hygiene |

---

## 3. Open Co-Design Seams (Where Microsoft Engineers Shape v1.0)

Rather than claiming every interface is final, we intentionally left four architectural seams open so Windows, Security, and Visual Studio engineers can act as collaborators and shape what v1.0 should become:

1. **Windows Search (`ISearchQueryHelper`) Handoff Boundary:** `veklomd` covers hidden developer/AI control-plane files while deferring standard documents to Windows Search. *Open question:* What query-routing contract or AQS/SQL split makes `veklomd` the cleanest complement to `SystemIndex` without duplicating index I/O?
2. **TPM 2.0 Consent & Attestation Schema (`PCPKsp.dll` vs. `tbs.dll`):** Our live hardware probe verified native JOSE `PS256` (`109–131 ms`) and unprivileged `tbs.dll` access while honestly documenting PCP session-scoped PIN caching. *Open question:* Which attestation schema (JOSE `PS256` health receipt, Entra Conditional Access claim format, or TBS EA `policyDigest`) aligns best with Microsoft's endpoint trust roadmap?
3. **Visual Studio 2026 MCP & `PreToolUse` Hook Surface:** `visual-studio/.mcp.json` exposes 8 read-only tools with `additionalProperties: false` strict schemas and a 192-byte header-only `VirtualLock`. *Open question:* Which additional read-only signals (e.g., solution persistence drift, `.vsconfig` preflight, or Copilot Agent Mode hook fields) would make this immediately useful in daily engineering workflows?
4. **Enterprise Distribution & Signing Pipeline:** Single static Rust binary ready for **Microsoft Artifact Signing** (`signtool` + `Azure.CodeSigning.Dlib.dll`) and `.vsix` / MSIX packaging. *Feedback welcome* on preferred Intune / Group Policy / Marketplace conventions.

---

## 4. Why We Built This (Unsolicited) & What We're Looking For

Nobody at Microsoft commissioned this work. We hit these exact 16 GB Windows 11 / hidden AI-file / TPM / Smart App Control friction points while building VEKLOM, and chose to build a working reference prototype *on top of* Microsoft's own primitives rather than fight them.

Evaluation and CI verification are free and require **zero changes to your codebase**. If this prototype proves useful to your team, we are open to four concrete, mutually beneficial next steps:
1. **30-Minute Engineering / Co-Design Review:** Candid technical feedback from Windows Search, Security/TPM, or Visual Studio engineers on the 4 Open Co-Design Seams above.
2. **Ecosystem Onboarding & Signing Path:** Guidance or sponsorship into **Microsoft for Startups Founders Hub / ISV Success** so VEKLOM can put `veklomd` through **Microsoft Artifact Signing**, **WDSI**, and the **Visual Studio Marketplace** cleanly.
3. **Joint Pilot / Reference Architecture:** Co-validating `veklomd` as a lightweight zero-bloat sidecar for Visual Studio 2026 / Windows 11 AI developers—including regulated bilingual **`en-CA` / `fr-CA` (Quebec Law 25)** enterprise environments.
4. **Commercial Licensing / Microsoft Marketplace IP Co-Sell:** Production embedding, OEM bundling, or enterprise commercial distribution under standard licensing or **Microsoft Marketplace IP Co-Sell**.

---

## 5. Supporting Engineering Proof (Measured Live on Commodity 16 GB Hardware)

- **Host:** HP ProBook 440 G8 — Windows 11 Pro (Build 26300), Intel Core i5-1135G7 (4C/8T, no NPU), 15.73 GB usable RAM, SK hynix BC501 TLC NVMe, discrete **Nuvoton NPCT75x** TPM 2.0 (FW `7.2.2.0`, Spec `1.38`).
- **Build Hygiene:** `cargo build --release` — **0 errors, 0 warnings** (`-D warnings` clean).

| Capability Verified | Live Measured Result | Engineering Takeaway |
| :--- | :--- | :--- |
| **Unified Daemon Footprint (`veklomd serve`)** | **8.65 MB** boot / **11.54 MB** active RSS | ~20× smaller than `SearchIndexer` (`226.5 MB`), ~120× smaller than 1 Electron app |
| **Unprivileged NTFS USN Live Catch** | New `SKILL.md` caught with **zero UAC & zero directory walk** → returned via FTS5 in **`970 µs` (`0.97 ms`)** | Real-time hidden AI-file awareness without admin rights or kernel minifilters |
| **Persistent Daemon vs. CLI Spawn** | **`3.205 ms` p50 / `16.324 ms` p99** vs. `212.499 ms` p50 (**66.3× faster p50, -98.9% p99**) | Eliminates process-spawn tax via 4-handle SQLite WAL read pool |
| **Win32 Shared-Memory Ring IPC (`bench-shm`)** | **`0.40 µs` p50 / `1.20 µs` p99** (`580k+ ev/s`), `VirtualLock(192 B)=true`, `RAII_reclaimed=true` | **8,012× faster p50** than TCP loopback; zero-byte leak & non-admin working-set safe |
| **Zero-Downtime Policy Swap (`RCPT-1337` Seqlock)** | **`0 ns` p50 / `100 ns` p99** swap (`0.221 µs` avg verify, `128 B` fixed RAM) across `5,000` swaps & `28,368` concurrent reads (`0` errors) | Caught & fixed a real Windows-scheduler ABA race (`2559 < 2560`) without OS locks or `6–80 µs` TLB shootdowns |
| **NVMe `.cborlog` Grouped WAL (`batch=50`)** | **`91.22 µs/ev` (`10,962 ev/s`)** vs. `3,591.20 µs` per-event `fsync` (**39.4× faster**); cold crash recovery **`1000/1000` frames (`0` lost)** | Protects consumer TLC NVMe endurance with zero durability loss |
| **Hardware TPM 2.0 Qualification (`tpm-qualify`)** | `PCP=true`, native **JOSE `PS256=true` (`109–131 ms`)**, `RS256=true`, unprivileged `tbs.dll=true`, `50` burst events → **`2` TPM strikes (`0` dropped)** | Real silicon signing without stalling concurrent FTS5 queries (`p50=3.34 ms`) |
| **Ambient Localhost Defense (`ISO-02`)** | **`10/10` (`100%`)** unauthenticated / forged-token requests rejected **`401`** | Per-instance 256-bit capability token; zero ambient localhost trust |
| **Live RAM Admission Gate (`GlobalMemoryStatusEx`)** | Automatically degraded to `Fts5Only` and fired `<5%` free guard (`tpm_rejected_ram_503=1`) at `0.77 GB` free (`95.1%` load) | Never pushes 16 GB enterprise laptops into swap thrashing |

---

## 6. One-Command Reproducible Verification & Included Kit

```powershell
# 60-second zero-touch evaluator (doctor en-CA/fr-CA + TPM receipt + MCP + isolated USN daemon + 401 gate + auto-cleanup)
.\eval\evaluate-veklomd.ps1

# Build & run full Rust + SDK test suites
$env:RUSTFLAGS = "-D warnings"; cargo build --release
cargo test --release -- --nocapture
node --test sdk/veklom-client.test.mjs
```

- **Ownership, Terms & 5 Honest Limits:** `LICENSE_AND_BOUNDARIES.md`
- **Typed Node.js / TypeScript SDK:** `sdk/veklom-client.mjs`, `sdk/veklom-client.d.ts`, `sdk/veklom-client.test.mjs`
- **Visual Studio 2026 Sidecar Kit:** `visual-studio/.mcp.json` + `visual-studio/README.md`
- **Automated Microsoft-Hosted CI:** `.github/workflows/windows-ci.yml` (`windows-latest`)
- **Signing Readiness:** Single static binary ready for **Microsoft Artifact Signing** (`signtool sign /v /dlib Azure.CodeSigning.Dlib.dll /dmdf metadata.json /tr http://timestamp.acs.microsoft.com /td SHA256 target\release\veklomd.exe`)
