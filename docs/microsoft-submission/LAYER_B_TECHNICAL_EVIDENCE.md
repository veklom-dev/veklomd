# VEKLOM — Layer B: Technical Evidence & Integration Boundaries

**Release Classification:** `BUILD VERIFIED / WINDOWS-NATIVE API TESTS REPORTED PASS / TPM PROVIDER AVAILABLE / HARDWARE-BACKED ATTESTATION PENDING / AUTHENTICODE SIGNING PENDING`  
**Host Tested:** HP ProBook 440 G8 (`i5-1135G7`, `16 GB` DDR4 dual-channel, Windows 11 Pro Build `26300.10253` / `26H2`)

---

## 1. Release Identity & Artifact Provenance

Each record identifies the exact hashed object, associated source version or commit, environment, verification status, and applicable assurance boundary. Executable, archive, manifest, and receipt-file hashes are distinguished explicitly.

| Artifact / Record | Version / Commit | Type & Size | Raw-File SHA-256 | Status |
| :--- | :--- | :--- | :--- | :--- |
| `veklomd/dist/veklomd-pillar5-dev-kit-v0.7.0.zip` | `v0.7.0` (local) | Dev kit ZIP (`17,193,597` B) | `C75C195932C92C44A90C9F096F784557117D0C600CE6FBF6994007FC0747510C` | Hash reported (local) |
| `veklomd/target/release/veklomd.exe` | `v0.7.0` (local GNU) | Executable (`3,876,864` B) | `D3104EBAC7ACFE78F2E6803FACF029AB30E5B3E48CCE0C29F3D17C9656F335B4` | Hash reported (unsigned) |
| `veklomd-windows-x64` (CI Artifact `18004740152`, run `52179306449`) | `v0.7.4` / `401f6e6` | Release ZIP (`1,824,636` B) | `4ca40f3dc9464b249fe398e32068699094d6d4bee86d8ce3fd8c1c35f4b8909a` | CI Success (`3m 18s`, `NotSigned`) |
| `veklomd-windows-x64-ci` (CI Artifact `18004055672`, run `52179304277`) | `main` / `401f6e6` | CI ZIP (`1,826,402` B) | `1a54f9156a25fb5fd17ba7e9160889a199a08256cfb7cda82a0b6860b94c861f` | CI Success (`1m 54s`, `NotSigned`) |
| `veklomd.exe` (inside CI Artifact `18002455004`) | `v0.7.3` / `d4a33c8` | MSVC `1.101.0` executable | `BDD61D679C9441BC0D7770A6EF19AF7BDE74B0B4A5141BD34B2232C8D5174FD9` | Exact match with CI `SHA256SUMS.txt` |
| `veklomd-windows-x64` (CI Artifact `18002455004`) | `v0.7.3` / `d4a33c8` | Release ZIP (`1,824,533` B) | `b332e2083152f228d03ac93eb2e21db6fcd5e7aa329c3d89b40f5dc030fa8a79` | Distinct ZIP hash |
| `veklomd-windows-x64-ci` (CI Artifact `18001981315`) | `v0.7.3` / `d4a33c8` | CI ZIP (`1,826,255` B) | `a371ce2718d98b71c554b25fe91bf6a065e16bed110fec665c4025b53ac51f95` | Distinct ZIP hash |
| `VEKLOM-VS2026-E2E-001/SHA256SUMS.txt` | `2026-12-28` local | Manifest covering `28` files | `3F35B8B7574C9CF3AF0306FD6A588FCF256121D13F49ADBAD8BAE95FC4732ECE` | **`28 / 28` verified on disk (`0` bad)** |
| `VEKLOM-UNIFIED-SESSION-001/unified-session-receipt.json` | `2026-12-27` local | Raw JSON file bytes | `8EED4D8D6F9C8ED689CF740C5D5C2544CDCDC82CEF2830CD11BE9D4E5E556074` | `7 / 7` live probe; independent verification pending |
| `veklomd/docs/brand/png/SHA256SUMS.txt` | `5224d7c` | Manifest covering `14` PNGs | See `docs/brand/png/SHA256SUMS.txt` | `16–512 px` light/dark RGBA |

> **Verbatim `v0.7.4` (`401f6e6`) CI Gate A/B & signing log lines:**  
> `Gate A PASS: ebpf/veklom_lineage_probe.o compiled cleanly.` (`-O2 -Werror -Iebpf/sdk/build/native/include`)  
> `Gate B SKIP: eBPF runtime (netsh ebpf) not installed on standard windows-latest runner.`  
> `SIGNING PENDING: AZURE_CLIENT_ID is not configured; artifact is UNSIGNED (build verified only).` / `Observed Status: NotSigned`

---

## 2. Physical Windows Execution Evidence

Raw local report: `docs/microsoft-submission/doctor_probook_g8_report.json` (`v0.7.0` local GNU binary).

| Capability & Specific Check | Hosted CI (`Windows Server 2025`, `eastus2`) | Physical Host (`HP ProBook 440 G8`, `Win11 Pro 26H2`) | Scope Boundary |
| :--- | :--- | :--- | :--- |
| **Overall `doctor --json` verdict** | `READY (CONTROLLED DEGRADATION)` (`9.91 MB` RSS) | `READY (CONTROLLED DEGRADATION)` (`9.84 MB` RSS) | Diagnostic self-check only |
| **Memory Admission (`GlobalMemoryStatusEx`)** | `verified` (`13.32 / 15.99 GB` free, `16%` load, `Slm3bAllowed`) | `degraded` (`1.15 / 15.73 GB` free, `92%` load, `EmbedderOnly`) | Selected configured degraded operating tier under observed memory pressure; does not claim crash prevention outside ATP fixtures |
| **Unprivileged NTFS USN (`OpenFileById`)** | `verified` (zero UAC) | `verified` (zero UAC, `7` control-plane roots) | Verifies unprivileged handle/root read access, not exhaustive multi-volume indexing |
| **Win32 `AuthzAccessCheck`** | `verified` (`BUILTIN\Administrators`) | `verified` (`DESKTOP-82OM713\veklom`) | Verifies local DACL access check |
| **Win32 Shared Memory (`CreateFileMappingW`)** | `verified` (`65,728 B`, `VirtualLock=true`, `RAII_reclaimed=true`) | `verified` (`65,728 B`, `VirtualLock=true`, `RAII_reclaimed=true`) | Verifies allocation, lock, and RAII cleanup |
| **TPM 2.0 Provider (`MS_PLATFORM_CRYPTO_PROVIDER`)** | `degraded` (`0x80090030` — no physical TPM on VM) | `verified` (provider available, `ready=true`) | Provider availability only; **not** TPM-backed signing or remote attestation |
| **eBPF Runtime (`netsh ebpf`)** | `SKIP` (runtime not installed on runner) | `NOT RUN` | Requires WDK / eBPF-for-Windows runtime |
| **Authenticode (`Get-AuthenticodeSignature`)** | `SIGNING PENDING` (`AZURE_CLIENT_ID` empty) | `NotSigned` (Smart App Control enforcing) | Release signing required for distribution |

---

## 3. Copilot, MCP & Unified Session Evidence

- **Interactive Visual Studio 2026 (`VEKLOM-VS2026-E2E-001` — `PASS_INTERACTIVE_MCP_E2E`, `28 / 28` files verified):**
  - Gate 1 (`01-visual-studio-ready.png`): VS 2026 (`18.13.12514.329`), `ResonantGenesis.NativeSdk`, Copilot authenticated, Agent Mode ON.
  - Gate 2 (`02-mcp-tools-discovered.png`): Visual Studio discovered both installed MCP registrations (`VeklomGateway` and `veklom-native-sdk`). Subsequent interactive testing demonstrated successful `VeklomGateway` activation, tool discovery (`3` tools), and invocation.
  - Gate 3 (`03-copilot-tool-invocation.jpg`, `C4D95AAF…`): `✓ Ran veklom_seked_evaluate` (`mcp_VeklomGateway_veklom_seked_evaluate`, `{e:5,r:2,c:7,d:4,s:6}`).
  - Gate 4 (`04-governance-rejection-tool-call.png`, `04-governance-rejection.jpg`): `✓ tool_search_tool` → `✓ Ran veklom_validate_contract` (`kernel.driver.load` → `IsAllowed: false`, `CONTRACT_API_VIOLATION`, `DEV_SANCTUARY_001`, `475.4 µs` tool-reported policy-gate latency). Policy-gate rejection only; does not intercept a live kernel syscall.
  - Gate 6 (`06-after-vs-restart.jpg`, `06-after-vs-restart-summary.jpg`, `2026-12-28 12:40–12:43 AM`): Confirms successful post-restart MCP invocation according to the recorded test sequence (`OPTIMAL / EXECUTE / X / 4096 / STANDARD_CERA_SLORA_INFERENCE`, zero config edits). Supporting recordings (`Screen Recording 2026-12-27 175627.mp4`, `175747.mp4`, `191828.mp4`, `192739.mp4`, `193749.mp4`) and screenshots are indexed in `SHA256SUMS.txt`. *(For independent acceptance, identify the exact recording segment capturing Visual Studio closing and reopening.)*
  - Five `.mp4` screen recordings archived in `VEKLOM-VS2026-E2E-001/recordings/` and verified in `SHA256SUMS.txt`.
- **Headless MCP Round-Trip (`mcp-tool-response.json`):** JSON-RPC 2.0 `initialize`, `tools/list`, `tools/call` (`e2e-seked-3`), negative schema/unknown-tool checks, SHA-256 tamper rejection.
- **Live Unified Session (`VEKLOM-UNIFIED-SESSION-001`):** `7 / 7 PASS` across `veklomd.exe sanctuary` (`:47892`, `tpm_pcp_ok: true`, `wbcl_bytes: 104224`, `vbs_enclave_model_execution: false`), `agent-in-a-box` (`:47910`, MCP `2026-07-28`, `ttlMs: 300000`, `15` tools), and live Ollama (`:11434`): `create`, `control (orbitSpeed=1.5)`, `verify`, `improve`, `seked`, `unknown_param_rejected (-32002)`, `unknown_tool_rejected`. Single-session only; does not establish multi-user scale.

---

## 4. Microsoft Interoperability Boundaries

> **Explicit Scope Statement:** **No production Sentinel, Defender for Endpoint, Security Copilot, or Entra integration is claimed by this evidence package.**

| Integration | Current Validation Level | Next Live Validation Required |
| :--- | :--- | :--- |
| **Microsoft Sentinel (ASIM)** | Local `ProcessEvent v0.1.4` schema exporter & PII stripping tests | Live ingestion into a Sentinel workspace |
| **Microsoft Defender for Endpoint** | Local Custom Indicator JSON mapping (`MOTW ZoneId >= 3`) | Live MDE API call & indicator enforcement |
| **Microsoft Security Copilot** | Local OpenAPI/plugin manifest YAML | Live Security Copilot tenant plugin import |
| **Microsoft Entra ID** | Local Win32 `AuthzAccessCheck` token/DACL reconciliation | Live Entra token / Conditional Access integration |

---

## 5. Outstanding Assurance & Deployment Gates

1. **Cryptographic Receipt Verification (Gate 5 & Unified Session):** `Code: "X"` is a SEKED directive, not a cryptographic receipt; independent verification of `receipt-verification.json` and `unified-session-receipt.json` remains open.
2. **Independent MCP `2026-07-28` Conformance & Multi-User Scale:** Protocol conformance suite and multi-user / classroom / enterprise collaboration testing remain open.
3. **Authenticode / Smart App Control:** Unsigned local debug binaries and `vpk.exe` are blocked by Smart App Control. Production signing remains pending. Acceptance requires a successfully signed release artifact, `Get-AuthenticodeSignature` reporting `Valid`, verification of the expected publisher certificate, and preservation of the signed artifact's SHA-256 digest. Configuring signing credentials alone is a prerequisite, not proof of signing.
4. **Hardware & Kernel Baselines:** Clean post-reboot idle HWiNFO64 Sensors CSV (prior 33-sample run was under heavy contention: `99.77%` CPU, `30 MB` min free RAM), optional F10 BIOS Intel GNA 2.0, `VBS` enclave execution (`false`), and `bpf2c`/WDK `.sys` signing + PREVAIL runtime loading remain open.
5. **Clean Second-Host Reproduction:** Pending on a second Windows 11 host with signed packaging.

---

## Appendix A: Local Test & Benchmark Details (`v0.7.0`)
- **`veklomd` Unit Tests:** `40 / 40 PASS` (`10.44s`), including `12` `VEKLOM-RAG-001` resource admission tests.
- **`VEKLOM-RAG-ATP-001` (Check #22 on `release/veklomd.exe`):** `8 / 8 PASS` (`healthy_execute 200`, `constrained_defer 429`, `constrained_fallback 200`, `exhausted_30mb_reject 503`, `rolling_cpu_99_77_defer 429`, `latency_history_77402ms_reject 503`, `missing_telemetry_fail_closed 503`, `recovery_without_restart 200`).
- **Port Discipline:** Ollama (`11434`), VEKLOM Gateway (`47892`), `veklomd` (`47891`), Command Factory (`47900`), Skies (`5000`).
- **Two-Tier FTS5 + Cached Neural Gate (`RCPT-1320` / `1322` / `1323`):** `100/100` OOD zero-result accuracy (`0.0%` FPR), `p50 = 0.22 ms` / `p95 = 0.60 ms` cached Rust scan (`10,000` runs, `0` trips on `5 ms` circuit breaker); `all-minilm` `7/7` paraphrase recall, `p99 = 636 ms/doc` CPU embed latency (async/background only).
- **Classifier Patterns (`src/classifier.rs`):** All `7` patterns verified (`*.system.md`, `*.persona.md`, `system_prompt.txt`, content-gated `prompt.txt`, `*.pipeline.yaml`, `*.pipeline.json`, `*.dsl`).
- **Registry Assurance Separation:** `HKCU\Software\Microsoft\Windows\MCP\Servers\VeklomGateway` separates `PlatformAssurance` (`TPM2_PCP_WBCL_Observed_VBS_Enclave_NotVerified`) from `WorkloadExecutionAssurance` (`Ring3_Unprivileged_Verified_Per_Request`).
