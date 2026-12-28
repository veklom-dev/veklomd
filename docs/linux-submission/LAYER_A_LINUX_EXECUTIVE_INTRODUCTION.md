# VEKLOM CapabilityOS — Linux Executive Introduction (v1.0)

**One governed execution architecture. Multiple operating-system integration layers.**

- **Windows:** Reported native API and GitHub Copilot MCP integration evidence (`VEKLOM Microsoft Partner Evaluation v1.0`).
- **Linux:** Userspace and containerized integration evidence (`Ubuntu 24.04.5 LTS` under WSL2 + `ubuntu-latest` CI workflow).
- **Bare-metal Linux:** Hardware and kernel assurance targets **awaiting verification** (`PENDING`).

## 1. Purpose
VEKLOM is **not** pitching Linux as a separate product. CapabilityOS is a single **Consequence Authority Infrastructure (CAI)** architecture enforcing **`Mount → Authority → Execute → Evidence`**, where **CAPPO** is the sole designated consequence authority, **`cAPI / Covenant`** handles discovery/integration, **`Lockerphycer`** enforces containment, **`Gnomledger / PGL`** stores tamper-evident evidence, **`VNP`** measures, and **`SEKED`** provides optional policy input.

The goal of this Linux evaluation package is to establish **which governance guarantees survive across operating systems and which depend on platform-specific enforcement**.

## 2. Three Strict Linux Evidence Categories
1. **Linux Userspace Verification** — Language/runtime tests and Linux compilation (`terminalclicurrent` `49/49` TS/Node tests; `veklomd` `ubuntu-latest` CI workflow added).
2. **WSL2 Execution** — Live `Ubuntu 24.04.5 LTS` (`Docker 29.1.3`, `cgroup2fs`, measured `/dev/kvm` node present, `/dev/tpm*` absent, `bpftool` absent) running the 13-container `CapabilityOS RC1.1` cleanroom stack.
3. **Native Bare-Metal Linux Assurance** — **`PENDING`** (Firecracker microVMs, native `/dev/kvm` equivalence, `AF_VSOCK`, `memfd_secret(2)`, eBPF/Tetragon LSM, physical TPM/HSM signing, signed release artifacts, and clean 2nd host reproduction).

## 3. Partnership Request
VEKLOM requests technical evaluation and partner-pathway guidance — **not** endorsement or waived criteria — in priority order:
1. **Canonical / Ubuntu** (Ubuntu 24.04-native integration & technical collaboration)
2. **Red Hat** (RHEL / OpenShift enterprise Linux compatibility)
3. **OpenSSF** (software supply-chain security)
4. **CNCF** (cloud-native ecosystem participation)
5. **Azure / AWS Marketplace** (distribution after release readiness)
