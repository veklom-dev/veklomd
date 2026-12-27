# VEKLOM (`veklomd`) — Ownership, Evaluation Terms, Limits & Restrictions

## 1. Clear Ownership Boundary ("Who Owns What")

| Component / Layer | Owner | Notes |
| :--- | :--- | :--- |
| **NTFS, MFT, `FileIdInfo`, Unprivileged USN Journal, Windows Search (`SystemIndex`/`IFilter`), Win32 `AuthzAccessCheck`, TPM 2.0 CNG/TBS, `CreateFileMappingW`, Visual Studio Roslyn / Dev Drive** | **Microsoft Corporation** | Never rebuilt, modified, or hooked at kernel level by VEKLOM. `veklomd` is strictly an unprivileged Ring-3 consumer of documented Windows APIs. |
| **`veklomd` Source Code, Compiled Binary, BLAKE3 Asset Graph, RFC 8949 `.cborlog` Lineage, CAPPO 60s Lease Engine, Win32 SHM Ring Protocol, Bilingual `doctor` & Typed SDK** | **VEKLOM (Founder / Legal Assignee)** | Provided for technical evaluation and co-design feedback under the terms below. |
| **Customer / Evaluator Files, Indexes, Telemetry & TPM Keys** | **100% Customer / Evaluator** | All data remains strictly local on the host NVMe (`veklom.db` + `.cborlog`). Zero cloud egress, zero analytics, Quebec Law 25 compliant by default. |

---

## 2. Evaluation & Co-Design Terms (Plain English)

- **Permitted Evaluation:** Microsoft engineers, Visual Studio teams, and enterprise evaluators may compile, run, benchmark, and inspect `veklomd` locally or in CI (`windows-latest`) to verify performance, security posture, and integration fit.
- **No Implicit IP Transfer:** Evaluating or providing feedback on the open Co-Design RFC seams does not transfer ownership of VEKLOM's background IP, nor does it grant VEKLOM rights to Microsoft's proprietary internals.
- **Commercial / Co-Sell / Licensing:** Production redistribution, OEM bundling, or commercial marketplace deployment is governed by a mutually agreed commercial / Microsoft Marketplace IP Co-Sell license with VEKLOM.

---

## 3. Honest Known Limits & Restrictions (Zero Exaggeration)

1. **Authenticode / Smart App Control Signing:** Pre-release local builds are unsigned and may be blocked by Windows 11 Smart App Control in strict Enforcement mode until signed via **Microsoft Artifact Signing** (`Azure.CodeSigning.Dlib.dll`). Public CI builds run cleanly on `windows-latest`.
2. **TPM 2.0 PCP Consent Posture:** `veklomd tpm-qualify` honestly reports `NCRYPT_SILENT_FLAG=true` on Windows Platform Crypto Provider (`PCPKsp.dll`), reflecting Windows KSP session-scoped PIN caching. Per-signature hardware consent requires raw `tbs.dll` / Enhanced Authorization (`policyDigest`) or WebAuthn/FIDO2—explicitly left as Co-Design Seam #2.
3. **16 GB RAM Admission Ceiling:** On 16 GB laptops under heavy browser/IDE load (`< 1.0 GB` free), `veklomd` intentionally degrades to `Fts5Only` and rejects heavy local SLM/embedding loads (`HTTP 503` below 5% free RAM) rather than causing Windows swap thrashing.
4. **Consumer TLC NVMe vs. Enterprise FDP:** `veklomd` uses grouped sequential `.cborlog` WAL batches (`batch=50`) to minimize write amplification on consumer TLC SSDs; hardware NVMe 2.3 Flexible Data Placement (FDP) is reserved for enterprise server tiers.
5. **Read-Only MCP Surface:** `veklomd mcp` intentionally exposes read-only discovery, verification, and lease-check tools (`additionalProperties: false`); it does not mutate user files or run arbitrary shell commands.
