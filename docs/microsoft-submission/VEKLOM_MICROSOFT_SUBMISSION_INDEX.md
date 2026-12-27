# VEKLOM — Microsoft Partner Submission Index

## 3-Layer Evaluation Package
1. **Layer A — Executive Introduction**: [LAYER_A_EXECUTIVE_INTRODUCTION.md](LAYER_A_EXECUTIVE_INTRODUCTION.md)
2. **Layer B — Technical Evidence & Integration Boundaries**: [LAYER_B_TECHNICAL_EVIDENCE.md](LAYER_B_TECHNICAL_EVIDENCE.md)
3. **Layer C — Commercial Proposal & Controlled Pilot Path**: [LAYER_C_COMMERCIAL_PROPOSAL.md](LAYER_C_COMMERCIAL_PROPOSAL.md)

## Verified Release & Evidence Artifacts
- **`veklomd v0.7.0` Release Kit**: `veklomd/dist/veklomd-pillar5-dev-kit-v0.7.0.zip` (`17,193,597` bytes, SHA-256 `C75C195932C92C44A90C9F096F784557117D0C600CE6FBF6994007FC0747510C`)
- **`veklomd.exe` Release Binary**: `veklomd/target/release/veklomd.exe` (`3,876,864` bytes, SHA-256 `D3104EBAC7ACFE78F2E6803FACF029AB30E5B3E48CCE0C29F3D17C9656F335B4`)
- **Native Windows SDK Baseline**: `ResonantGenesis.NativeSdk/dist/ResonantGenesis.NativeSdk-v1.0.0-win-x64.zip` (`0.17 MB`, SHA-256 `9698D687A8257B0DFB60FF2E5EC25E91AAAFF2C31097C726F1C7AD84306876BF`)
- **Visual Studio 2026 E2E Evidence Package**: `scratch/VEKLOM-VS2026-E2E-001/` (`15` SHA-256-indexed files; current interactive verdict: `INCONCLUSIVE`)

## Current Verified Status
- **Demonstrated Live on Host**: `veklomd v0.7.0` (`40/40` unit tests, `8/8` `VEKLOM-RAG-ATP-001`), live port `47892` probe, headless MCP discovery & `veklom_seked_evaluate` tool call, separated registry assurance (`PlatformAssurance` / `WorkloadExecutionAssurance`), global `%USERPROFILE%\.mcp.json`.
- **Open External Gates**: Interactive VS 2026 Copilot Chat UI walkthrough + screenshots, CI Authenticode / signed Velopack packaging, post-reboot idle HWiNFO64 CSV, live Microsoft tenant connectors (Sentinel/MDE/Entra/Security Copilot), clean 2nd Windows 11 host, and single regulated-organization pilot.
