# VEKLOM CapabilityOS — Linux Evaluation Package v1.0 Index

**Package Version:** `v1.0 — Controlled External Review Candidate` (`2026-12-28`)  
**Framing:** *One governed execution architecture (CapabilityOS). Multiple operating-system integration layers.*  
**Release Classification:** `LINUX USERSPACE & WSL2 CONTAINERIZED INTEGRATION REPORTED / NATIVE BARE-METAL LINUX ASSURANCE PENDING / RELEASE SIGNING PENDING`

## Four-Layer Evaluation Package
1. **Layer A — Linux Executive Introduction**: [LAYER_A_LINUX_EXECUTIVE_INTRODUCTION.md](LAYER_A_LINUX_EXECUTIVE_INTRODUCTION.md)
2. **Layer B — Linux Technical Evidence & Assurance Boundaries**: [LAYER_B_LINUX_TECHNICAL_EVIDENCE.md](LAYER_B_LINUX_TECHNICAL_EVIDENCE.md)
3. **Layer C — Linux Commercial Proposal & Pilot Path**: [LAYER_C_LINUX_COMMERCIAL_PROPOSAL.md](LAYER_C_LINUX_COMMERCIAL_PROPOSAL.md)
4. **Layer D — Linux Ecosystem Partnership Roadmap**: [LAYER_D_LINUX_ECOSYSTEM_ROADMAP.md](LAYER_D_LINUX_ECOSYSTEM_ROADMAP.md)
5. **Canonical Architecture Reference**: [CAPABILITY_OS_CANONICAL_REFERENCE.md](CAPABILITY_OS_CANONICAL_REFERENCE.md)
6. **Measured WSL2 Environment Probe**: [ubuntu_wsl2_env_probe.json](ubuntu_wsl2_env_probe.json)
7. **Executive Outreach Message**: [LINUX_OUTREACH_MESSAGE.txt](LINUX_OUTREACH_MESSAGE.txt)
8. **Integrity Manifest**: [VEKLOM_LINUX_SUBMISSION_V1_SHA256SUMS.txt](VEKLOM_LINUX_SUBMISSION_V1_SHA256SUMS.txt)

## Companion CI Workflow
- **`.github/workflows/linux-ci.yml`** (`ubuntu-latest`, `x86_64-unknown-linux-gnu` release build + tests + SDK test + `SHA256SUMS.txt` artifact)

## Explicitly Pending Bare-Metal Gates
- Firecracker microVM execution, native `/dev/kvm` validation, `AF_VSOCK` communication
- Kernel-backed `memfd_secret(2)` memory protection and eBPF / Tetragon LSM enforcement
- Physical TPM 2.0 / PKCS#11 HSM signing (`hardwareBacked: false` today)
- Signed release artifacts (Cosign / Sigstore / SLSA)
- Independent clean second-host reproduction (`REP-001`)
