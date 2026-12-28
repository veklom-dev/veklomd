# VEKLOM CapabilityOS — Layer B: Linux Technical Evidence & Assurance Boundaries

**Release Classification:** `LINUX USERSPACE & WSL2 CONTAINERIZED INTEGRATION REPORTED / NATIVE BARE-METAL LINUX ASSURANCE PENDING / RELEASE SIGNING PENDING`

## 1. Three-Tier Linux Evidence Matrix
| Capability / Gate | Linux Userspace | WSL2 (`Ubuntu 24.04.5 LTS`) | Native Bare-Metal Linux |
| :--- | :--- | :--- | :--- |
| **`veklomd` Rust build (`x86_64-unknown-linux-gnu`)** | **`PASS` — `Success` (`2m 10s`)** on `ubuntu-latest` (`Ubuntu 26.04.1 LTS`, `7.0.0-1024-azure`, run `52272342551`, `c9a7139`, artifact `18041595548`, `1.82 MB`, `sha256:7612d6f85a91c738886a8e57e74b9fdd0a84354bb1055db9cc231aa49fa60f3e`) | Source present; `windows` deps gated by `cfg(windows)` | **PENDING** |
| **`veklomd` cross-platform Rust unit tests** | **`34 passed; 0 failed; 5 filtered out`** (`0.60s`) + SDK wire test **`1/1 PASS`** (`271 ms`) | Not run in WSL2 | **PENDING** |
| **`terminalclicurrent` (`uacpv4-control-plane`)** | **`49 / 49 PASS`**, `tsc --noEmit` `0` errors (`1,588 ms`) | Live on `:4400` (`https://terminal.veklom.com/` HTTP 200) | **PENDING** |
| **CapabilityOS RC1.1 Cleanroom (`13` containers)** | N/A | Brought up cleanly (`docker-compose.rc1-frozen.yml`, `Docker 29.1.3`, `cgroup2fs`) | **PENDING** |
| **`/dev/kvm` node** | Runner-dependent (logged in `linux-ci.yml`) | **Measured PRESENT** (`crw-rw---- 1 root kvm 10, 232 /dev/kvm`) | **PENDING** *(WSL2 KVM ≠ native bare-metal equivalence)* |
| **Firecracker microVM / `AF_VSOCK`** | HTTP `501` on non-KVM hosts | **PENDING** (not tested) | **PENDING** |
| **`/dev/tpm*` / PKCS#11 HSM signing** | Software Ed25519 (`hardwareBacked: false`) | **Measured ABSENT** | **PENDING** |
| **`memfd_secret(2)` / eBPF / Tetragon LSM** | Specified / simulated | `bpftool` **measured ABSENT** | **PENDING** (requires Linux kernel ≥ 5.14 with eBPF/LSM enforced) |
| **Intel PKU / `ospke` vs. `mprotect(2x)`** | N/A | **`mprotect(2x)` measured:** `p50 = 2.285 µs`, `p99 = 8.071 µs`, `max = 596.9 µs`; **`PKU_FLAGS=ABSENT`**, `pkey_alloc errno=28` *(Hyper-V masks `pku`/`ospke` from WSL2 guest)* | **PENDING** (bare-metal Linux live USB on `i5-1135G7` or PKU-enabled cloud VM) |
| **Signed release artifacts (Cosign / Sigstore / SLSA)** | **PENDING** | **PENDING** | **PENDING** |
| **Clean 2nd-host reproduction (`REP-001`)** | **PENDING** | **PENDING** | **PENDING** |

## 2. Measured Ubuntu 24.04 WSL2 Probe (`ubuntu_wsl2_env_probe.json`)
- **Distro:** `Ubuntu 24.04.5 LTS (Noble Numbat)` (`x86_64`)
- **Kernel:** `3.6.10-5a1665c8.x86_64` (WSL2 guest kernel)
- **cgroup FS:** `cgroup2fs` (cgroup v2)
- **Docker:** `29.1.3, build 29.1.3-0ubuntu3~24.04.2`
- **`/dev/kvm`:** `crw-rw---- 1 root kvm 10, 232 /dev/kvm` *(presence measured directly; bare-metal equivalence NOT claimed)*
- **`/dev/tpm*`:** `ABSENT`
- **`bpftool`:** `ABSENT`

## 3. RC1.1 Cleanroom Container Port Map (Zero Collisions)
| Container | Host Binding | Role |
| :--- | :--- | :--- |
| `veklom-vlink` | `127.0.0.1:3000` | VLink transport |
| `veklom-frontend` | `127.0.0.1:3002` | CapabilityOS Web UI |
| `veklom-capi` | `127.0.0.1:3003` | Connection / discovery (`not` authority) |
| `veklom-gnomledger` | `127.0.0.1:8001` | Durable tamper-evident evidence |
| `veklom-cappo` | `127.0.0.1:8002` | Sole consequence authority |
| `veklom-lockerphycer` | `127.0.0.1:8092` | Execution containment |
| `veklom-lockerphycer-schema` | One-shot job | Exited `exit=0` (clean DB schema migration) |

## 4. Operational Note (WSL2 Persistence)
A subsequent external HTTP probe from Windows saw `os.`, `capi.`, `cappo.`, `lockerphycer.`, and `pgl.` return `HTTP 502` after WSL2 idled between one-shot commands. Root-cause diagnosis across service processes, WSL state, and tunnel logs remains open before adopting any permanent keep-alive configuration.
