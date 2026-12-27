# VEKLOM Enterprise Gold-Standard Verification & Azure Co-Sell Baseline

**Host Verified:** Windows 11 Pro Build `26300.10253` (`26H2`) · HP ProBook 440 G8 (`HP 87E0`, `BIOS T70 Ver. 01.25.01`, `11th Gen Intel(R) Core(TM) i5-1135G7`, `28 W` TDP displayed in HWiNFO64 v8.70-6150 — *not* live package-power watts, `16 GB` Dual-Channel mixed DIMMs: Slot 1 Samsung DDR4-3200 `M471A1G44AB0-CWE` + Slot 2 Micron DDR4-2667 `8ATF1G64HZ-2G6E1` => `ConfiguredClockSpeed = 2667 MT/s`, `Intel(R) Iris(R) Xe Graphics 80 EU / 640 ALUs PCI\VEN_8086&DEV_9A49`, `UEFI / Secure Boot / TPM / HVCI Enabled: 1`, `Balanced` power scheme `381b4222-f694-41f0-9685-ff5bb260df2e`).

### Measured Idle vs. Governed Inference Baseline (`eval/hw_baseline_idle_vs_inference.csv` / `_summary.json`)
* **Ollama Processor Split (`ollama ps`)**: `llama3.2:latest` (`4.1 GB`, `16384` context, `llamacpp`) ran on **`100% CPU`** (NOT Intel Iris Xe GPU).
* **Contention Run (VS 2026 installer active in background)**:
  * `idle` (6 samples): `avg_cpu_util_pct: 99.77%`, `avg_eff_clock_mhz: 2228.9 MHz`, `avg_gpu_3d_util_pct: 12.93%`, `min_mem_available_mb: 1510 MB`
  * `workload_inference` (23 samples): `avg_cpu_util_pct: 99.98%`, `avg_eff_clock_mhz: 2362.8 MHz`, `avg_gpu_3d_util_pct: 39.25%` (`max: 50.96%`), `min_mem_available_mb: 30 MB`
  * `cooldown` (4 samples): `avg_cpu_util_pct: 100%`, `avg_eff_clock_mhz: 2311.1 MHz`, `avg_gpu_3d_util_pct: 6.54%`, `min_mem_available_mb: 726 MB`
  * Result: 4-sentence prompt took `77,402.1 ms` (exceeded `veklomd`'s `45s` upstream timeout); `veklomd` honestly emitted `execution_backend: "software_governance_fallback"`, `workload_execution_verified: false`, `receipt_id: "RCPT-4D16AB8A"`.
* **Still Requires HWiNFO64 Sensors CSV**: Live ring-0 CPU package power (watts), CPU package temperature (°C), and thermal-throttling flags (cannot be read by unprivileged Windows perf counters).

---

## 1. Reproducible Release Artifacts & SHA-256 Hashes

| Artifact | Size | SHA-256 |
| :--- | :--- | :--- |
| `veklomd/dist/veklomd-pillar5-dev-kit-v0.7.0.zip` | `16790.6 KB` (`17,193,597` bytes) | `C75C195932C92C44A90C9F096F784557117D0C600CE6FBF6994007FC0747510C` |
| `veklomd/target/release/veklomd.exe` (`v0.7.0`) | `3,876,864` bytes | `D3104EBAC7ACFE78F2E6803FACF029AB30E5B3E48CCE0C29F3D17C9656F335B4` |
| `ResonantGenesis.NativeSdk/dist/ResonantGenesis.NativeSdk-v1.0.0-win-x64.zip` | `0.17 MB` | `9698D687A8257B0DFB60FF2E5EC25E91AAAFF2C31097C726F1C7AD84306876BF` |

---

## 2. Verified Live Test & Benchmark Matrix

| Suite / Command | Result | Key Measured Evidence |
| :--- | :--- | :--- |
| `veklomd`: `cargo test --quiet` | `40 / 40 PASS` (`10.44s`) | `28` core + `12` `VEKLOM-RAG-001` tests (loaded-model memory headroom, rolling CPU window, observed latency history p95, `EXECUTE`/`DEFER`/`FALLBACK`/`REJECT`, fail-closed missing telemetry, invalid params, deadline, concurrency) |
| `veklomd`: `RUN_ALL_VERIFICATIONS.ps1` | `22 / 22 PASS` (`#22` expanded & re-verified on `release/veklomd.exe`) | Check #22 (`VEKLOM-RAG-ATP-001`): `healthy_execute 200`, `constrained_defer 429`, `constrained_fallback 200`, `exhausted_30mb_reject 503`, `rolling_cpu_99_77_defer 429`, `latency_history_77402ms_reject 503`, `missing_telemetry_fail_closed 503`, `recovery_without_restart 200`. Live port `47892` verified (`HEALTH=ok`, `READINESS=VEKLOM Ready: Hardware-Assisted`, `MODELS=2`, `AVAIL_MB=673 / 16112`, `RESERVE_MB=1536`). |
| Live Ollama E2E (`eval/verify-live-e2e-ollama-workload.mjs`) | `PASS` (`all_passed: true`) | `execution_backend: "ollama_11434"`, `llama3.2:latest` -> `"VEKLOM_VERIFIED"`, `RCPT-B4FFE303`, `platform_verified: true`, `runtime_provider_verified: true`, `workload_execution_verified: true` |
| Live 4-Layer HDO + Oracle + 2PC + SCITT Benchmark (`Check #21`) | `PASS` (`200` reqs) | `318.2 req/sec`, `p50 = 2.593 ms`, `p95 = 7.005 ms`, `p99 = 9.53 ms` (`< 10 ms` 2PC gate); rejects `>20%` uncertainty (`422`), HDO depth `>3` (`400`), collusion (`403`), missing 2PC Prepare (`409`), tampered Ed25519 receipt |
| Windows Search Parity (`eval/verify-systemindex-parity.ps1`) | `WINDOWS_NATIVE_SEARCH_PARITY_PASS` | `108 ms` `veklomd` vs `367 ms` `SystemIndex`, `canonical_path_parity: true` |
| Win11 25H2 TPM/VBS Anti-Rollback (`Check #20`) | `PASS` | Rejects Hyper-V/Azure/AVD/W365/DevBox (`403`), private TPM NV counters (`403`), nonce replay (`403`), rollback (`409`), ephemeral/prefer-VBS/debuggable trustlet (`400`/`403`) |
| `ResonantGenesis.NativeSdk.Falsifier` + `--mcp-stdio` | `7 / 7 PASS` | `313,126 ops/sec` (`3.19 us/check`), `104224B` WBCL, `VEKLOM Ready: Hardware-Verified` |
| `uacpv4-control-plane` (`tsc`, `npm test`, `vite build`) | `67 / 67 PASS` (`14` suites) | `SEKED v1.0` (`100,000` states), `CeRA` `SiLU`, `ML-KEM-512/768`, `ML-DSA-44/65`, `SCITT/ACR`, `VNCI/VDX`, `Skies/Law 25` |

---

## 3. Native Microsoft & Azure Co-Sell Multiplier (MISA + FY27 Frontier Accelerate)

1. **Microsoft Sentinel (`integrations/microsoft/sentinel_asim_exporter.mjs`)**: Emits schema-validated ASIM `ProcessEvent v0.1.4` records with `LAW25_PII_STRIPPED_LOCAL_FIRST` (strips raw prompts/PII).
2. **Microsoft Defender for Endpoint (`integrations/microsoft/defender_mde_bridge.mjs`)**: Maps MOTW `ZoneId >= 3` and policy drift to `FileSha256` `BlockAndRemediate` Custom Indicators.
3. **Microsoft Security Copilot (`integrations/microsoft/security_copilot_plugin.yaml`)**: Exposes `VeklomCapabilityOS` (`Bearer` auth) over `/health`, `/api/reconcile`, and `/api/evidence/verify`.
4. **Microsoft Entra ID / Authz (`src/win32/authz.rs`)**: Reconciles static DACLs against runtime tokens via `GetNamedSecurityInfoW` + `AuthzAccessCheck`.
5. **FY27 CSD & Frontier Accelerate (`integrations/microsoft/csd_misa_package.json`)**: Aligned to `Marketplace Billed Sales (MBS)` (`$4M MBS` | `12 >$10k` | `30 txns >=8 customers`) and `$275,000` MCI assessment + deployment incentives.

---

## 4. 3-Way IP / Data Ownership & Documented Limits

* **Microsoft Corporation**: Windows 11 Kernel/ETW/USN, TPM 2.0 (`tbs.dll`/`ncrypt.dll`), WDAC/HVCI (`ci.dll`/`skci.dll`), Sentinel/MDE/Entra.
* **VEKLOM**: CapabilityOS (`veklomd`), VNP (`:8089`) + Cold-Key Permits, HDO + 20% Uncertainty Oracle + SCITT Receipts, Skies Law 25 Boundary.
* **Customer / Evaluator**: 100% Endpoint Telemetry & Logs, 100% Tenant Signing Keys & Secrets, 100% Business/Compliance Decisions.

### External & Host Gates (Explicitly Separated, Never Faked)
1. **CI Authenticode Signing & WDK eBPF `.sys` Build**: Smart App Control (`VerifiedAndReputablePolicyState: On - Enforcement (1)`) requires `Azure.CodeSigning.Dlib.dll` + `clang`/`bpf2c` `.sys` driver build on `windows-latest` CI.
2. **Interactive Visual Studio 2026 Acceptance**: Visual Studio Professional 2026 (`18.13.12514.329`, `isComplete: true`, `isLaunchable: true`) is installed locally and `ResonantGenesis.NativeSdk` builds via MSBuild on dedicated port `47892`; interactive Copilot Chat MCP invocation and clean 2nd-host Windows 11 acceptance remain open external gates.
3. **Physical Silicon & Production Services**: F10 BIOS Intel GNA 2.0 + HWiNFO64 CSVs, production PostgreSQL `DATABASE_URL` for `:8089`, Windows Developer Support Gate 5 ticket, and Microsoft Partner Center enrollment.
