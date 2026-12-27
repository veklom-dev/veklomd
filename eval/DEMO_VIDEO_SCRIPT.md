# `veklomd` — 45-Second Quick-Cut Proof Video Script (For Microsoft / Visual Studio / Enterprise Evaluators)

> **Why this video exists:** Busy staff engineers don't open cold repos from a wall of text. They open a repo after seeing **45 seconds of real, unedited proof** on real hardware.
>
> **Recording Tool ($0, Built into Windows 11):** Press **`Win + Shift + R`** (Windows Snipping Tool screen recorder) — select your terminal/browser window, hit Record, and save as `veklomd-45s-proof.mp4`.

---

## Shot-by-Shot Storyboard (45 Seconds Total)

| Time | What's on Screen | On-Screen Caption (Bold, High-Contrast) | Voiceover (Calm, Engineer-to-Engineer) |
| :--- | :--- | :--- | :--- |
| **0:00–0:05** | **Hook:** Task Manager showing 16 GB laptop at ~93% RAM (`SearchIndexer` ~226 MB, Electron/browser sprawl) next to `veklomd` at **`11.5 MB` RSS**. | **`11.5 MB` Rust Daemon · Zero Admin · Zero Kernel Driver** | *"We didn't try to rebuild Windows. We built an 11.5 MB native Rust observer strictly on top of what Windows 11 already ships."* |
| **0:05–0:16** | **Live Proof #1 (CI / Evaluator):** Run `.\eval\evaluate-veklomd.ps1` (or show the live `windows-latest` GitHub Actions run executing it). Highlight `doctor --deep-tpm --sign-receipt` (`en-CA` + `fr-CA`). | **Unprivileged NTFS USN + Hardware TPM 2.0 (`PS256`) + Bilingual `en-CA / fr-CA`** | *"One command, zero code changes. It probes unprivileged NTFS USN, live RAM admission, startup persistence, and seals an RFC 8785 receipt in hardware TPM 2.0 — in Canadian English and Québécois French."* |
| **0:16–0:28** | **Live Proof #2 (Security + Speed):** Highlight the green `[PASS]` lines: `401` rejected on unauthenticated localhost probe (`ISO-02`), new `SKILL.md` caught via USN in **`0.97 ms`** with zero directory walk, and `0.40 µs` Win32 SHM ring (`192 B` `VirtualLock`). | **`401` Fail-Closed · `0.97 ms` USN Catch · `0.40 µs` Win32 SHM Ring** | *"Unauthenticated localhost probes fail closed with 401. A new hidden AI skill file is caught via unprivileged USN in under a millisecond — zero UAC, zero directory walk."* |
| **0:28–0:38** | **Live Proof #3 (Drop-In Dev & VS 2026):** Quick cut to `visual-studio/.mcp.json` (8 lines, zero hardcoded paths) and `sdk/veklom-client.mjs` (`1/1 PASSED` in `59 ms`). | **Drop-In Visual Studio 2026 `.mcp.json` + Zero-Dep SDK** | *"Drop this 8-line `.mcp.json` into Visual Studio 2026 and Copilot gets 8 read-only, schema-strict tools immediately. Plus a zero-dependency TypeScript SDK."* |
| **0:38–0:45** | **Clean Teardown + Clear Ask:** Show `EVALUATION COMPLETE — Zero leftover files` + split card: **GitHub URL** + **"4 Open Co-Design Seams · Evaluation Free · Feedback Welcome"**. | **60-Second Zero-Touch Eval · Built on Windows, Never Against It** | *"Zero leftover files, zero cloud egress, and 4 open co-design seams if your team wants to shape v1.0. Link's right below."* |

---

## Cold Message Template to Pair With the Video (3 Lines Max)

> Built an **11.5 MB** zero-admin Rust observer/MCP sidecar (`veklomd`) strictly on top of Windows 11's own NTFS USN, Authz, TPM 2.0, and `CreateFileMappingW` primitives (zero kernel drivers, zero code changes to evaluate).
>
> Here's a **45-second quick-cut** showing the 60-second evaluator, `0.97 ms` unprivileged USN catch, `401` localhost gate, and Visual Studio 2026 `.mcp.json` sidecar: `[video link / attached mp4]`
>
> Repo + green `windows-latest` CI + 4 open co-design seams: `[GitHub URL]` — would love 15–30 min of blunt engineering feedback if this hits anything on your team's radar.
