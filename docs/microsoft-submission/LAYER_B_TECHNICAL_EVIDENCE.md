# VEKLOM — Layer B: Technical Evidence & Integration Boundaries

**Host Tested:** HP ProBook 440 G8 (`i5-1135G7`, `16 GB` DDR4 dual-channel, Windows 11 Pro Build `26300.10253` / `26H2`)

## 1. Reproducible Artifacts & SHA-256 Hashes
| Artifact | Size | SHA-256 |
| :--- | :--- | :--- |
| `veklomd/dist/veklomd-pillar5-dev-kit-v0.7.0.zip` | `17,193,597` bytes | `C75C195932C92C44A90C9F096F784557117D0C600CE6FBF6994007FC0747510C` |
| `veklomd/target/release/veklomd.exe` (`v0.7.0`) | `3,876,864` bytes | `D3104EBAC7ACFE78F2E6803FACF029AB30E5B3E48CCE0C29F3D17C9656F335B4` |
| `VEKLOM-VS2026-E2E-001/SHA256SUMS.txt` | `13` evidence files | Verified local manifest in `scratch/VEKLOM-VS2026-E2E-001/` |

## 2. Demonstrated Live on Windows 11 Host
- **`veklomd` Unit Tests**: `40 / 40 PASS` (`10.44s`), including `12` `VEKLOM-RAG-001` resource admission tests.
- **`VEKLOM-RAG-ATP-001` (Check #22 on `release/veklomd.exe`)**: `8 / 8 PASS` (`healthy_execute 200`, `constrained_defer 429`, `constrained_fallback 200`, `exhausted_30mb_reject 503`, `rolling_cpu_99_77_defer 429`, `latency_history_77402ms_reject 503`, `missing_telemetry_fail_closed 503`, `recovery_without_restart 200`).
- **Port `47892` Live Probe**: `HEALTH=ok`, `READINESS=VEKLOM Ready: Hardware-Assisted`, `MODELS=2`, zero port collisions across `11434`, `47892`, `47891`, `47900`, `5000`.
- **Verification Matrix**: `22 / 22` checks verified (`#17` passed with explicit healthy fixture while host RAM was `< 1536 MB` reserve; `RCPT-4FC910C5`, SSE streaming verified).
- **Windows-Native APIs**: NTFS File ID / USN delta, `AuthzAccessCheck`, Windows Search (`SystemIndex`) parity, MOTW `ZoneId=3` blocking (`403`), TPM 2.0 PCP/WBCL read (`104,224` bytes).
- **Headless MCP Round-Trip (`VEKLOM-VS2026-E2E-001`)**: JSON-RPC 2.0 `initialize`, `tools/list` (`veklom_attest_hardware`, `veklom_validate_contract`, `veklom_seked_evaluate`), `tools/call` (`id: "e2e-seked-3"`, `Zone: "OPTIMAL"`, `Directive: "EXECUTE"`), negative tests (unknown tool rejected, invalid schema `-32700`), SHA-256 tamper rejection.
- **Registry Security Correction**: `HKCU\Software\Microsoft\Windows\MCP\Servers\VeklomGateway` updated to separate `PlatformAssurance` (`TPM2_PCP_WBCL_Observed_VBS_Enclave_NotVerified`) from `WorkloadExecutionAssurance` (`Ring3_Unprivileged_Verified_Per_Request`).

## 3. Validated Locally via Schema / Harness (NOT Live Microsoft Tenant Services)
| Integration | Current Validation Level | Next Live Validation Required |
| :--- | :--- | :--- |
| **Microsoft Sentinel (ASIM)** | Local `ProcessEvent v0.1.4` schema exporter & PII stripping tests | Live ingestion into a Sentinel workspace |
| **Microsoft Defender for Endpoint** | Local Custom Indicator JSON mapping (`MOTW ZoneId >= 3`) | Live MDE API call & indicator enforcement |
| **Microsoft Security Copilot** | Local OpenAPI/plugin manifest YAML | Live Security Copilot tenant plugin import |
| **Microsoft Entra ID** | Local Win32 `AuthzAccessCheck` token/DACL reconciliation | Live Entra token / Conditional Access integration |

## 4. Documented Limitations & Open External Gates
1. **Interactive Visual Studio 2026 GUI**: Copilot Chat MCP selection, UI screenshots, VS restart, and Windows reboot recovery are **NOT RUN**.
2. **Authenticode / Smart App Control**: Local unsigned debug binaries and `vpk.exe` are blocked by Smart App Control; CI signing (`Azure.CodeSigning.Dlib.dll`) is required for distribution.
3. **Thermal & Silicon Baseline**: Prior 33-sample benchmark was under heavy contention (`99.77%` CPU, `30 MB` min free RAM). Clean post-reboot idle HWiNFO64 Sensors CSV (watts / °C) and F10 BIOS Intel GNA 2.0 remain open.
4. **VBS Enclave Execution & eBPF `.sys`**: Model execution inside a VBS enclave is **false**; `ebpf/veklom_lineage_probe.o` compiles with Clang `23.1.7`, but `bpf2c`/WDK `.sys` signing & PREVAIL runtime loading remain open.
5. **Clean Second-Host Reproduction**: Pending on a second Windows 11 host with signed packaging.
