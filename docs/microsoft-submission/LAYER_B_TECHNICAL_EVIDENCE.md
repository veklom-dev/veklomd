# VEKLOM — Layer B: Technical Evidence & Integration Boundaries

**Release Classification:** `BUILD VERIFIED / SIGNING PENDING / HARDWARE ASSURANCE PENDING`  
**Host Tested:** HP ProBook 440 G8 (`i5-1135G7`, `16 GB` DDR4 dual-channel, Windows 11 Pro Build `26300.10253` / `26H2`)

## 1. Reproducible Artifacts & Distinct SHA-256 Hashes
| Artifact | Size | SHA-256 |
| :--- | :--- | :--- |
| `veklomd/dist/veklomd-pillar5-dev-kit-v0.7.0.zip` | `17,193,597` bytes | `C75C195932C92C44A90C9F096F784557117D0C600CE6FBF6994007FC0747510C` |
| `veklomd/target/release/veklomd.exe` (local GNU `v0.7.0`) | `3,876,864` bytes | `D3104EBAC7ACFE78F2E6803FACF029AB30E5B3E48CCE0C29F3D17C9656F335B4` |
| `VEKLOM-VS2026-E2E-001/SHA256SUMS.txt` | `28` evidence files | Verdict `PASS_INTERACTIVE_MCP_E2E` (`Gates 1, 2, 3, 4, 6 PASS`; includes `01`–`06` VS 2026 screenshots + `5` `.mp4` screen recordings) |
| `VEKLOM-UNIFIED-SESSION-001/unified-session-receipt.json` | Live `:47892` + `:47910` probe | `8EED4D8D6F9C8ED689CF740C5D5C2544CDCDC82CEF2830CD11BE9D4E5E556074` (`7/7 PASS`, MCP `2026-07-28`, `15` tools) |
| `veklomd/docs/brand/png/SHA256SUMS.txt` | `14` RGBA PNG icons | `16, 24, 32, 48, 64, 128, 512 px` light & dark (synced to `agent-in-a-box/public/brand/png/`) |
| CI `Release Build & Microsoft Artifact Signing` #6 (`v0.7.4` / `401f6e6`, run `52179306449`) | `1,824,636` bytes (Artifact `18004740152`) | `4ca40f3dc9464b249fe398e32068699094d6d4bee86d8ce3fd8c1c35f4b8909a` (`Success`, `3m 18s`) |
| CI `VEKLOM Sovereign Windows CI` #6 (`main` / `401f6e6`, run `52179304277`) | `1,826,402` bytes (Artifact `18004055672`) | `1a54f9156a25fb5fd17ba7e9160889a199a08256cfb7cda82a0b6860b94c861f` (`Success`, `1m 54s`) |
| CI `veklomd.exe` (`v0.7.3` / `d4a33c8`, MSVC `1.101.0`, `eastus2`) | inside Artifact `18002455004` | `BDD61D679C9441BC0D7770A6EF19AF7BDE74B0B4A5141BD34B2232C8D5174FD9` *(exact match with CI `SHA256SUMS.txt`)* |
| CI Artifact ZIP `veklomd-windows-x64` (`ID 18002455004`) | `1,824,533` bytes | `b332e2083152f228d03ac93eb2e21db6fcd5e7aa329c3d89b40f5dc030fa8a79` |
| CI Artifact ZIP `veklomd-windows-x64-ci` (`ID 18001981315`) | `1,826,255` bytes | `a371ce2718d98b71c554b25fe91bf6a065e16bed110fec665c4025b53ac51f95` |

> *Note on `v0.7.4` CI Gate A/B & signing output:* `Gate A PASS: ebpf/veklom_lineage_probe.o compiled cleanly.` (strict `-O2 -Werror -Iebpf/sdk/build/native/include`); `Gate B SKIP: eBPF runtime (netsh ebpf) not installed on standard windows-latest runner.`; `SIGNING PENDING: AZURE_CLIENT_ID is not configured; artifact is UNSIGNED (build verified only).` / `Observed Status: NotSigned`.

> *Note on distinct hashes:* `veklomd.exe` and the uploaded `.zip` archive are different files and therefore have different SHA-256 digests. Both are preserved above.

## 2. Windows Host Parity Matrix (Hosted CI vs. Physical HP ProBook 440 G8)
Raw local report saved at `docs/microsoft-submission/doctor_probook_g8_report.json`.

| Capability | Hosted CI (`Windows Server 2025`, `eastus2`) | Physical Host (`HP ProBook 440 G8`, `Win11 Pro 26H2`) |
| :--- | :--- | :--- |
| **Overall `doctor --json` verdict** | `READY (CONTROLLED DEGRADATION)` (`9.91 MB` RSS) | `READY (CONTROLLED DEGRADATION)` (`9.84 MB` RSS) |
| **Memory Admission (`GlobalMemoryStatusEx`)** | `verified` (`13.32 / 15.99 GB` free, `16%` load, `Slm3bAllowed`) | `degraded` (`1.15 / 15.73 GB` free, `92%` load, `EmbedderOnly`) |
| **Unprivileged NTFS USN (`OpenFileById`)** | `verified` (zero UAC) | `verified` (zero UAC, `7` control-plane roots found) |
| **Win32 `AuthzAccessCheck`** | `verified` (`BUILTIN\Administrators`) | `verified` (`DESKTOP-82OM713\veklom`) |
| **Win32 Shared Memory (`CreateFileMappingW`)** | `verified` (`65,728 B`, `VirtualLock=true`, `RAII_reclaimed=true`) | `verified` (`65,728 B`, `VirtualLock=true`, `RAII_reclaimed=true`) |
| **Hardware TPM 2.0 (`MS_PLATFORM_CRYPTO_PROVIDER`)** | `degraded` (`0x80090030` — no physical TPM on VM) | **`verified`** (`Hardware TPM 2.0 ready=true`) |
| **eBPF Runtime (`netsh ebpf`)** | `SKIP` (runtime not installed on runner) | `NOT RUN` (requires WDK/eBPF-for-Windows runtime) |
| **Authenticode Signing (`Get-AuthenticodeSignature`)** | `SIGNING PENDING` (`AZURE_CLIENT_ID` empty) | `NotSigned` (Smart App Control enforcing) |

## 2. Demonstrated Live on Windows 11 Host
- **`veklomd` Unit Tests**: `40 / 40 PASS` (`10.44s`), including `12` `VEKLOM-RAG-001` resource admission tests.
- **`VEKLOM-RAG-ATP-001` (Check #22 on `release/veklomd.exe`)**: `8 / 8 PASS` (`healthy_execute 200`, `constrained_defer 429`, `constrained_fallback 200`, `exhausted_30mb_reject 503`, `rolling_cpu_99_77_defer 429`, `latency_history_77402ms_reject 503`, `missing_telemetry_fail_closed 503`, `recovery_without_restart 200`).
- **Port `47892` Live Probe**: `HEALTH=ok`, `READINESS=VEKLOM Ready: Hardware-Assisted`, `MODELS=2`, zero port collisions across `11434`, `47892`, `47891`, `47900`, `5000`.
- **Verification Matrix**: `22 / 22` checks verified (`#17` passed with explicit healthy fixture while host RAM was `< 1536 MB` reserve; `RCPT-4FC910C5`, SSE streaming verified).
- **Windows-Native APIs**: NTFS File ID / USN delta, `AuthzAccessCheck`, Windows Search (`SystemIndex`) parity, MOTW `ZoneId=3` blocking (`403`), TPM 2.0 PCP/WBCL read (`104,224` bytes).
- **Headless MCP Round-Trip (`VEKLOM-VS2026-E2E-001`)**: JSON-RPC 2.0 `initialize`, `tools/list` (`veklom_attest_hardware`, `veklom_validate_contract`, `veklom_seked_evaluate`), `tools/call` (`id: "e2e-seked-3"`, `Zone: "OPTIMAL"`, `Directive: "EXECUTE"`), negative tests (unknown tool rejected, invalid schema `-32700`), SHA-256 tamper rejection.
- **Two-Tier FTS5 + Cached Neural Gate (`RCPT-1320` / `1322` / `1323`)**: `100/100` OOD zero-result accuracy (`0.0%` FPR), `p50 = 0.22 ms` / `p95 = 0.60 ms` cached Rust scan (`10,000` runs, `0` trips on `5 ms` circuit breaker); local `all-minilm` achieved `7/7` true `Q7-A` paraphrase recall, `1,060`-word truncation recovered via 20%-overlap sliding window max-chunk pooling (`cos: -0.0216 -> +0.1580`), and `p99 = 636 ms/doc` CPU embed latency (kept async/background only). *(Note: CI microbenchmarks reporting `0ns` / `0.000 us` p50 reflect OS timer granularity, not literal zero-latency physics.)*
- **Classifier Coverage (`src/classifier.rs`)**: All 7 prompt/pipeline patterns (`*.system.md`, `*.persona.md`, `system_prompt.txt`, content-gated `prompt.txt`, `*.pipeline.yaml`, `*.pipeline.json`, `*.dsl`) verified live in source.
- **Registry Security Correction**: `HKCU\Software\Microsoft\Windows\MCP\Servers\VeklomGateway` updated to separate `PlatformAssurance` (`TPM2_PCP_WBCL_Observed_VBS_Enclave_NotVerified`) from `WorkloadExecutionAssurance` (`Ring3_Unprivileged_Verified_Per_Request`).

## 3. Validated Locally via Schema / Harness (NOT Live Microsoft Tenant Services)
| Integration | Current Validation Level | Next Live Validation Required |
| :--- | :--- | :--- |
| **Microsoft Sentinel (ASIM)** | Local `ProcessEvent v0.1.4` schema exporter & PII stripping tests | Live ingestion into a Sentinel workspace |
| **Microsoft Defender for Endpoint** | Local Custom Indicator JSON mapping (`MOTW ZoneId >= 3`) | Live MDE API call & indicator enforcement |
| **Microsoft Security Copilot** | Local OpenAPI/plugin manifest YAML | Live Security Copilot tenant plugin import |
| **Microsoft Entra ID** | Local Win32 `AuthzAccessCheck` token/DACL reconciliation | Live Entra token / Conditional Access integration |

## 4. Documented Limitations & Open External Gates
1. **Visual Studio 2026 Interactive MCP (`VEKLOM-VS2026-E2E-001`)**: **Gates `1, 2, 3, 4, 6 PASS`** (`PASS_INTERACTIVE_MCP_E2E`, `28` SHA-256-indexed files): live GitHub Copilot Agent Mode discovered `VeklomGateway`, invoked `veklom_seked_evaluate` (`03-copilot-tool-invocation.jpg`, `{e:5,r:2,c:7,d:4,s:6}` → `OPTIMAL / EXECUTE / X / 4096 / STANDARD_CERA_SLORA_INFERENCE`), invoked `veklom_validate_contract` (`04-governance-rejection-tool-call.png` + `04-governance-rejection.jpg`, `kernel.driver.load` → `CONTRACT_API_VIOLATION`, `475.4 µs` tool-reported), and persisted across sessions with zero config edits (`06-after-vs-restart.jpg` + `06-after-vs-restart-summary.jpg`, `2026-12-28 12:40–12:43 AM`). Separate open engineering items: independent cryptographic receipt verification (Gate 5 + `unified-session-receipt.json`), independent MCP `2026-07-28` conformance validation, and multi-user / classroom / enterprise collaboration scale.
2. **Authenticode / Smart App Control**: Local unsigned debug binaries and `vpk.exe` are blocked by Smart App Control; CI signing (`Azure.CodeSigning.Dlib.dll`) is required for distribution.
3. **Thermal & Silicon Baseline**: Prior 33-sample benchmark was under heavy contention (`99.77%` CPU, `30 MB` min free RAM). Clean post-reboot idle HWiNFO64 Sensors CSV (watts / °C) and F10 BIOS Intel GNA 2.0 remain open.
4. **VBS Enclave Execution & eBPF `.sys`**: Model execution inside a VBS enclave is **false**; `ebpf/veklom_lineage_probe.o` compiles with Clang `23.1.7`, but `bpf2c`/WDK `.sys` signing & PREVAIL runtime loading remain open.
5. **Clean Second-Host Reproduction**: Pending on a second Windows 11 host with signed packaging.
