# VEKLOM CapabilityOS — Layer D: Linux Ecosystem Partnership Roadmap

**Status:** `ROADMAP — POTENTIAL ENGAGEMENT ROUTES (NOT CONFIRMED PROGRAM ELIGIBILITY)`

| Priority | Ecosystem | Commercial / Technical Objective | Current Status |
| :--- | :--- | :--- | :--- |
| **1** | **Canonical / Ubuntu** | Ubuntu 24.04-native integration & technical collaboration | WSL2 Ubuntu `24.04.5 LTS` RC1.1 base running; bare-metal pending |
| **2** | **Red Hat** | RHEL / OpenShift enterprise Linux compatibility | Roadmap (post-Ubuntu baseline) |
| **3** | **OpenSSF** | Software supply-chain security (Cosign / Sigstore / SLSA) | Roadmap (unsigned artifacts today) |
| **4** | **CNCF** | Cloud-native ecosystem participation | Roadmap (containerized RC1.1 compose baseline) |
| **5** | **Azure / AWS Marketplace** | Commercial distribution after release readiness | Roadmap (requires signed release & bare-metal qualification) |

## Next Technical Milestones Required
1. Execute `.github/workflows/linux-ci.yml` on `ubuntu-latest` against the exact pushed commit.
2. Qualify **bare-metal Linux** host with native `/dev/kvm` + VT-x/AMD-V (`Firecracker` + `AF_VSOCK`).
3. Validate **kernel ≥ 5.14** `memfd_secret(2)` + eBPF / Tetragon LSM enforcement.
4. Integrate **physical TPM 2.0 / PKCS#11 HSM** signing (`hardwareBacked: true`) and **Cosign / SLSA** provenance.
5. Complete **clean second-host reproduction (`REP-001`)**.
