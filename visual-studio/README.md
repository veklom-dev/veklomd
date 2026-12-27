# VEKLOM for Visual Studio 2026 — Zero-Bloat MCP Sidecar Kit

Drop-in integration kit connecting `veklomd` (~11.5 MB RSS native Rust) to Visual Studio 2026 / GitHub Copilot Agent Mode **without duplicating Roslyn, Windows Content Indexer, or Dev Drive**.

## What Visual Studio Keeps vs. What VEKLOM Adds

| Visual Studio Owns (Never Rebuilt) | VEKLOM Adds (`~11.5 MB` RSS) |
| :--- | :--- |
| Roslyn semantic indexing & Solution Explorer | Hidden AI/agent control-plane discovery (`.gemini`, `.copilot`, `.cursor`, `SKILL.md`, `AGENTS.md`, `mcp_config.json`) |
| MSBuild / CMake / Dev Drive | Content-addressed **BLAKE3** identity & automatic duplicate collapse |
| Copilot Agent Mode UI & model routing | **Read-only local MCP server (`veklomd mcp`)** + **CAPPO 60s fail-closed leases** |
| Windows Security & Defender | Hardware **TPM 2.0** (`PS256` / `RS256`) signed health & persistence receipts (`veklomd doctor --sign-receipt`) |

## Quick Setup (Zero Admin, \$0)

1. Copy `.mcp.json` to your solution root (or `%USERPROFILE%\.mcp.json` for global Visual Studio access).
2. Update the `command` path if `veklomd.exe` is installed in a different folder.
3. Restart Visual Studio or reload MCP servers in Copilot Chat (Agent Mode) — all 8 read-only VEKLOM tools appear immediately with `additionalProperties: false` strict schemas.
4. Run `veklomd doctor --sign-receipt` (or `--lang fr-CA`) before opening untrusted repos to verify host RAM admission, unprivileged NTFS USN, and user startup persistence integrity.

> **Non-Admin Working-Set Hygiene:** `veklomd` pins only its 192-byte Win32 shared-memory control header (1 OS page) via `VirtualLock`, ensuring standard non-admin Visual Studio users never approach Windows' ~19 MB minimum working-set lock ceiling.
