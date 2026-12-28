# VEKLOM for Windows — Executive Pitch Video Script & Storyboard (~2:45)

**Target Audience:** Microsoft Partner / Security / MISA Evaluators  
**Core Framing:** *AI proposes. CapabilityOS governs. Windows executes through its existing capabilities. Evidence records the outcome.*  
**Tone:** Calm, grounded, technical honesty — **show real verified output, never overclaim unverified items.**

---

## Scene-by-Scene Storyboard

### Scene 1 — The Enterprise Blocker (0:00 – 0:25)
- **Visual:** Clean dark title card (`VEKLOM × Windows — Where Cloud Meets Its Private Side`), transitioning to a simple 3-box diagram: *Regulated Enterprise* → *Blocked AI Workload* → *Delayed Adoption*.
- **Narration:**
  > "Regulated organizations in banking, government, healthcare, and critical infrastructure want to deploy more AI on Windows. What stops them isn't model intelligence — it's proving *what* ran, *under whose authority*, and *whether the machine can safely execute it* without destabilizing the endpoint."

### Scene 2 — Native to Windows, Never Replacing It (0:25 – 0:55)
- **Visual:** Clean architecture spine across the top: **`AI Intent → cAPI → CAPPO Authorization → Bounded Execution → GnomLedger Evidence`**. Underneath, show **Windows 11 Primitives** supporting the execution environment (`NTFS File ID / USN Journal`, `AuthzAccessCheck`, Windows Search `SystemIndex`, TPM 2.0 provider, `GlobalMemoryStatusEx` / `GetSystemTimes`). Zero custom kernel hacks.
- **Narration:**
  > "Instead of bolting another heavy overlay onto Windows or replacing Microsoft's stack, VEKLOM is built natively on primitives Windows already ships — NTFS USN delta tracking, Win32 Authz token checks, Windows Search parity, TPM 2.0 provider availability (with hardware-backed attestation pending), and unprivileged OS resource telemetry. CAPPO remains the sole designated consequence authority, while your existing Windows, Defender, Sentinel, and Entra investments stay in charge."

### Scene 3 — Real Verified Proof on Bare Metal (0:55 – 1:40)
- **Visual:** Real terminal / JSON recording on HP ProBook 440 G8 (`i5-1135G7`, `16 GB` DDR4, Windows 11 Pro `26H2`):
  1. `veklomd.exe` (`v0.7.0` Release): **`40 / 40`** Rust unit tests PASS.
  2. **`VEKLOM-RAG-ATP-001` (`8 / 8` PASS)**: Show the real contention finding (`30 MB` free RAM, `99.98%` CPU, `77.4 s` vs `45 s` deadline) — and show VEKLOM **refusing** unsafe execution (`503 HOST_MEMORY_EXHAUSTED`, `429 CPU_SATURATED_DEFER`, `503 DEADLINE_UNSATISFIABLE_HISTORY`) while recovering automatically (`200 EXECUTE`) once resources clear.
  3. **Port Discipline & Live Probe**: `11434` Ollama · `47892` VeklomGateway (`VEKLOM Ready: Hardware-Assisted`) · `47891` `veklomd` · `47900` Command Factory · `5000` Skies.
  4. **Agent In A Box (`MCP 2026-07-28`)**: `114 / 114` tests PASS, `safeOutboundFetch` SSRF guard (`4/4` blocked HTTP `400`), `server/discover` + `structuredContent` across all `15` tools, live `VEKLOM-UNIFIED-SESSION-001` loop (`Create → Control → Verify → Improve`).
- **Narration:**
  > "Every claim here was tested live on a standard 16 GB HP ProBook 440 G8. Under severe resource contention, VEKLOM's admission gate rejected requests that exceeded configured limits and subsequently permitted execution when the test conditions recovered. We also separate platform capability from per-request workload execution, so we never overstate what's verified."

### Scene 4 — Zero-Friction Developer Experience (1:40 – 2:05)
- **Visual:** `ResonantGenesis.NativeSdk` built with Visual Studio Professional 2026 MSBuild + `C:\Users\veklom\.mcp.json` + one-click `LAUNCH_AGENT_IN_A_BOX.cmd` + real **Visual Studio 2026 Copilot Chat screenshots (`01`–`06`)** showing `VeklomGateway` discovery, `veklom_seked_evaluate`, `veklom_validate_contract` (`kernel.driver.load` → `CONTRACT_API_VIOLATION`, `475.4 µs` tool-reported), and post-restart persistence (**`VEKLOM-VS2026-E2E-001` Gates `1, 2, 3, 4, 6 PASS`**).
- **Narration:**
  > "For developers, setup is one global `.mcp.json` and one launcher. Zero port collisions, zero config sprawl, and machine-readable execution records with demonstrated SHA-256 integrity checks, while independent cryptographic receipt verification remains pending."

### Scene 5 — Honest Boundaries & The Ask (2:05 – 2:45)
- **Visual:** Split screen kept visible throughout Scene 5: **Verified Today (Local Windows 11)** (VS 2026 Copilot Chat Gates `1, 2, 3, 4, 6 PASS`, `doctor --json`, `VEKLOM-RAG-ATP-001`, local integration schemas and harnesses) vs. **Open Validation Gates** (**Live Microsoft tenant integrations: Not yet demonstrated** — Sentinel, Defender, Entra, Security Copilot; independent cryptographic receipt verification / Gate 5; hardware-backed TPM attestation; CI Authenticode signing; clean 2nd host; post-reboot idle HWiNFO64 CSV). Close on **Program Sequencing Ask**.
- **Narration:**
  > "We're transparent about what's still ahead: CI code-signing for Smart App Control, connecting our local Sentinel, Defender, and Entra schemas to live Microsoft tenants, and running a clean second-host check. We're not asking Microsoft to waive eligibility or take over our sales. We're asking for an early technical and program eligibility assessment — and the chance to prove this in one narrowly scoped pilot with a single regulated customer. Thank you."

---

## Recording Checklist (Before Sending)
- [x] Visual Studio screenshots captured and indexed, according to the recorded acceptance package (`VEKLOM-VS2026-E2E-001/screenshots/`).
- [ ] Independently inspect the recorded Visual Studio restart sequence.
- [ ] Record final Windows readiness and resource admission demonstrations.
- [ ] Complete the final video edit.
- [ ] Verify all video claims against the frozen evidence package.
- [ ] Attach `LAYER_A`, `LAYER_B`, `LAYER_C`, `LAYER_D`, `CAPABILITY_OS_CANONICAL_REFERENCE.md`, and `VEKLOM_MICROSOFT_SUBMISSION_V1_SHA256SUMS.txt`.
- [ ] Never claim: VBS enclave model execution, hardware-backed TPM attestation, loaded eBPF `.sys` driver, live MISA membership, live Sentinel/MDE tenant ingestion, or zero bottlenecks until verified live.
