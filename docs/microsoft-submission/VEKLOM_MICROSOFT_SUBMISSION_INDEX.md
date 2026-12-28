# VEKLOM Microsoft Partner Evaluation v1.0 — Submission Index

**Package Version:** `v1.0 — Controlled External Review Candidate` (Frozen `2026-12-28`)  
**Release Classification:** `BUILD VERIFIED / WINDOWS-NATIVE API TESTS REPORTED PASS / TPM PROVIDER AVAILABLE / HARDWARE-BACKED ATTESTATION PENDING / AUTHENTICODE SIGNING PENDING`

## Four-Layer Evaluation Package + Companion Video Brief
1. **Layer A — Executive Introduction** *(Why the opportunity matters)*: [LAYER_A_EXECUTIVE_INTRODUCTION.md](LAYER_A_EXECUTIVE_INTRODUCTION.md)
2. **Layer B — Technical Evidence & Integration Boundaries** *(What VEKLOM has demonstrated)*: [LAYER_B_TECHNICAL_EVIDENCE.md](LAYER_B_TECHNICAL_EVIDENCE.md)
3. **Layer C — Commercial Proposal & Controlled Pilot Path** *(How the technology becomes commercially viable)*: [LAYER_C_COMMERCIAL_PROPOSAL.md](LAYER_C_COMMERCIAL_PROPOSAL.md)
4. **Layer D — Capability OS & MISA Stage 5 Pathway** *(Long-term security ecosystem roadmap; not yet MISA-ready)*: [LAYER_D_MISA_CAPABILITY_OS_PATHWAY.md](LAYER_D_MISA_CAPABILITY_OS_PATHWAY.md)
5. **Companion Video Brief**: [VEKLOM_WINDOWS_EXECUTIVE_VIDEO_BRIEF.md](VEKLOM_WINDOWS_EXECUTIVE_VIDEO_BRIEF.md)

## Indexed Evidence & Artifact Pointers
- **`veklomd v0.7.4` CI (`401f6e6`)**:
  - `Release Build & Microsoft Artifact Signing` #6 (`52179306449` / Artifact `18004740152`, ZIP `4ca40f3d…`, `NotSigned`)
  - `VEKLOM Sovereign Windows CI` #6 (`52179304277` / Artifact `18004055672`, ZIP `1a54f915…`, `NotSigned`)
- **`veklomd v0.7.0` Local Dev Kit**: `veklomd/dist/veklomd-pillar5-dev-kit-v0.7.0.zip` (`17,193,597` B, `C75C1959…`)
- **Physical Host Parity Report**: `docs/microsoft-submission/doctor_probook_g8_report.json` (`HP ProBook 440 G8`, Win11 Pro `26H2`)
- **Visual Studio 2026 Interactive MCP (`VEKLOM-VS2026-E2E-001`)**: `PASS_INTERACTIVE_MCP_E2E` (**Gates `1, 2, 3, 4, 6 PASS`**; **`28 / 28`** verified files; `SHA256SUMS.txt` manifest digest `3F35B8B7574C9CF3AF0306FD6A588FCF256121D13F49ADBAD8BAE95FC4732ECE`)
- **Live Unified Session (`VEKLOM-UNIFIED-SESSION-001`)**: `7 / 7 PASS` (`unified-session-receipt.json`, raw JSON bytes SHA-256 `8EED4D8D6F9C8ED689CF740C5D5C2544CDCDC82CEF2830CD11BE9D4E5E556074`)
- **Brand Kit**: `docs/brand/` (`9` dual-surface SVGs + `14` RGBA PNG icons + `512×512` avatar)

## Explicitly Tracked Open Gates
- **Engineering:** Independent cryptographic receipt verification (Gate 5 & unified session), independent MCP `2026-07-28` conformance validation, and multi-user collaboration scale.
- **Microsoft Live Integrations:** **None claimed by this package** (Sentinel, Defender for Endpoint, Security Copilot, and Entra ID remain local schema/harness validations).
- **Release & Hardware:** Signed release artifact (`Get-AuthenticodeSignature` = `Valid` + publisher cert + signed SHA-256), post-reboot idle HWiNFO64 CSV, `VBS` enclave execution (`false`), WDK/PREVAIL `eBPF` `.sys` loading, clean 2nd Windows 11 host, and first customer pilot.
