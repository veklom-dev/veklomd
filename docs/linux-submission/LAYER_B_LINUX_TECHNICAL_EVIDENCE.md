# VEKLOM CapabilityOS — Layer B: Linux Technical Evidence & Assurance Boundaries

**Release Classification:** `LINUX USERSPACE & WSL2 CONTAINERIZED INTEGRATION REPORTED / NATIVE BARE-METAL LINUX ASSURANCE PENDING / RELEASE SIGNING PENDING`

## 1. Three-Tier Linux Evidence Matrix
| Capability / Gate | Linux Userspace | WSL2 (`Ubuntu 24.04.5 LTS`) | Native Bare-Metal Linux |
| :--- | :--- | :--- | :--- |
| **`veklomd` Rust build (`x86_64-unknown-linux-gnu`)** | **`PASS` — `Success` (`2m 10s`)** on `ubuntu-latest` (`Ubuntu 26.04.1 LTS`, `7.0.0-1024-azure`, run `52272342551`, `c9a7139`, artifact `18041595548`, `1.82 MB`, `sha256:7612d6f85a91c738886a8e57e74b9fdd0a84354bb1055db9cc231aa49fa60f3e`) | Source present; `windows` deps gated by `cfg(windows)` | **PENDING** |
| **`veklomd` cross-platform Rust tests** | **`34 passed; 0 failed; 5 filtered out`** (`0.60s`) + SDK wire test **`1/1 PASS`** (`271 ms`) | Not run in WSL2 | **PENDING** |
| **`terminalclicurrent` (`uacpv4-control-plane`)** | **`49 / 49 PASS`**, `tsc --noEmit` `0` errors (`1,588 ms`) | Live on `:4400` (`https://terminal.veklom.com/` HTTP 200) | **PENDING** |
| **CapabilityOS RC1.1 Cleanroom (`13` containers)** | N/A | Brought up cleanly (`docker-compose.rc1-frozen.yml`, `Docker 29.1.3`, `cgroup2fs`) | **PENDING** |
| **`/dev/kvm` node** | Runner-dependent (present on `ubuntu-latest`) | **Measured PRESENT** (`crw-rw---- 1 root kvm 10, 232 /dev/kvm`) | **PENDING** *(WSL2 KVM ≠ native bare-metal equivalence)* |
| **Firecracker microVM / `AF_VSOCK`** | HTTP `501` on non-KVM hosts | **PENDING** (not tested) | **PENDING** |
| **`/dev/tpm*` / PKCS#11 HSM signing** | Software Ed25519 (`hardwareBacked: false`) | **Measured ABSENT** | **PENDING** |
| **`memfd_secret(2)` / eBPF / Tetragon LSM** | Specified / simulated | `bpftool` **measured ABSENT** | **PENDING** (requires Linux kernel ≥ 5.14 with eBPF/LSM enforced) |
| **Intel PKU / `ospke` vs. `mprotect(2x)`** | N/A | **`mprotect(2x)` measured:** `p50 = 2.285 µs`, `p99 = 8.071 µs`, `max = 596.9 µs`; **`PKU_FLAGS=ABSENT`**, `pkey_alloc errno=28 (ENOSPC)`. *Intel PKU was unavailable to the tested WSL2 guest. The precise cause requires additional host and virtualization capability evidence.* | **PENDING** (bare-metal Linux host or PKU-enabled VM) |
| **Signed release artifacts (Cosign / Sigstore / SLSA)** | **PENDING** | **PENDING** | **PENDING** |
| **Clean 2nd-host reproduction (`REP-001`)** | **PENDING** | **PENDING** | **PENDING** |

## 2. Reconciled Ubuntu 24.04 WSL2 Environment (`ubuntu_wsl2_env_probe.json`)
- **Distro:** `Ubuntu 24.04.5 LTS (Noble Numbat)` (`x86_64`)
- **Kernel (raw `uname -a`):** `Linux DESKTOP-82OM713 6.18.58.1-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Tue Oct 27 00:24:11 UTC 2026 x86_64 x86_64 x86_64 GNU/Linux` *(reconciled: earlier `3.6.10` string resulted from PowerShell double-quoted subshell expansion)*
- **cgroup FS:** `cgroup2fs` · **Docker:** `29.1.3, build 29.1.3-0ubuntu3~24.04.2`
- **`/dev/kvm`:** `crw-rw---- 1 root kvm 10, 232 /dev/kvm` · **`/dev/tpm*`:** `ABSENT` · **`bpftool`:** `ABSENT`

## 3. Complete 13-Container Inventory (`docker-compose.rc1-frozen.yml`)
| # | Container | Pinned Image Digest | Observed Bring-Up Status | Host Port | Restart Policy |
| :- | :--- | :--- | :--- | :--- | :--- |
| 1 | `veklom-capi` | `veklom/capi@sha256:f04c64b6…5b35` | Healthy (`17.9s`) | `127.0.0.1:3003` | `unless-stopped` |
| 2 | `veklom-capi-redis` | `redis@sha256:ff02b58f…eadf` | Healthy (`15.7s`) | internal `6379` | `unless-stopped` |
| 3 | `veklom-cappo` | `cappo-backend@sha256:83ae8afe…4502` | Healthy (`29.2s`) | `127.0.0.1:8002` | `unless-stopped` |
| 4 | `veklom-cappo-postgres` | `postgres@sha256:cf78e766…0685` | Healthy (`12.4s`) | internal `5432` | `unless-stopped` |
| 5 | `veklom-frontend` | `veklom/frontend@sha256:a2161a2d…1709` | Running | `127.0.0.1:3002` | `unless-stopped` |
| 6 | `veklom-gnomledger` | `veklom/gnomledger@sha256:a2b618ce…8b9b` | Healthy (`29.2s`) | `127.0.0.1:8001` | `unless-stopped` |
| 7 | `veklom-lockerphycer` | `veklom/lockerphycer@sha256:095debd4…a956` | Healthy (`29.2s`) | `127.0.0.1:8092` | `unless-stopped` |
| 8 | `veklom-lockerphycer-postgres` | `postgres@sha256:cf78e766…0685` | Healthy (`13.2s`) | internal `5432` | `unless-stopped` |
| 9 | `veklom-lockerphycer-redis` | `redis@sha256:ff02b58f…eadf` | Healthy (`13.2s`) | internal `6379` | `unless-stopped` |
| 10 | `veklom-lockerphycer-schema` | `veklom/lockerphycer@sha256:095debd4…a956` | Exited (`exit=0`, one-shot migration) | none | `'no'` |
| 11 | `veklom-lockerphycer-worker` | `veklom/lockerphycer@sha256:095debd4…a956` | Running | internal `8092` | `unless-stopped` |
| 12 | `veklom-capability-os-rc1-mailpit-1` | `axllent/mailpit@sha256:ed9b00c6…d10d` | Started (`0.5s`) | internal | default (`no`) |
| 13 | `veklom-vlink` | `veklom/vlink@sha256:0b9e34b9…0a77` | Healthy (`29.2s`) | `127.0.0.1:3000` | `unless-stopped` |

## 4. Explanation of the 5 Filtered Tests on Linux CI (`c9a7139`)
All 5 filtered tests exercise **Windows-only OS APIs or local Windows hardware/filesystem paths** and cannot pass on a Linux VM:
1. `daemon::tests::test_unified_daemon_lifecycle` — requires Win32 shared-memory section (`CreateFileMappingW`).
2. `integration_tests::live_candidate_d_verification` — asserts discovery of Windows control-plane roots (`C:\`).
3. `integration_tests::live_usn_delta_detects_new_skill` — requires NTFS unprivileged USN journal on `C:\`.
4. `win32::authz::tests::test_live_authz_effective_rights_on_temp_file` — requires Win32 `AuthzAccessCheck`.
5. `win32::tpm_qual::tests::test_live_tpm_phase1b_qualification_and_ea_policy_digest` — requires physical Windows TPM 2.0 PCP (`MS_PLATFORM_CRYPTO_PROVIDER`).

## 5. Operational Note
A subsequent external HTTP probe from Windows saw `os.`, `capi.`, `cappo.`, `lockerphycer.`, and `pgl.` return `HTTP 502`; a later WSL2 probe also hit `Wsl/Service/WSAETIMEDOUT`. Root-cause diagnosis across service processes, WSL memory state, and Cloudflare Tunnel logs remains open before adopting any permanent keep-alive configuration.
