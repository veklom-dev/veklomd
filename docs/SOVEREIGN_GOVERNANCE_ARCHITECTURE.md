# Standardizing Sovereign Machine Governance on Windows (`veklomd`)

**Version:** `v0.1.0` · **Author:** Anthony Millwater · Veklom Cloud Inc. (`veklomdev@gmail.com`)

## 1. Executive Architecture: Build on Windows, Never Against It

Modern AI coding agents and autonomous tool fleets create a structural governance gap on Windows 11 endpoints: cloud reasoning models can propose actions, but enterprises require **local, unprivileged, hardware-backed execution boundaries** without introducing kernel minifilter BSOD risk or replacing native Windows Search for ordinary office documents.

`veklomd` resolves this cleanly from **unprivileged Ring-3 user space**:

| Layer | Native Windows Primitive (Owned by Microsoft) | VEKLOM Sovereign Layer (Added by `veklomd`) |
| :--- | :--- | :--- |
| **Change Discovery** | `FSCTL_READ_UNPRIVILEGED_USN_JOURNAL` + `OpenFileById` (`ntfs.rs`) | Persistent `(VolumeSerialNumber, FileId)` identity across hidden AI control planes (`.gemini`, `.copilot`, `.ollama`, `%APPDATA%`) |
| **Access Authority** | `GetNamedSecurityInfoW` + `LookupAccountSidW` + `AuthzAccessCheck` (`authz.rs`) | Owner SID + effective rights (`0x001F01FF`) bound directly to persistent NTFS File IDs & 60s fail-closed `CAPPO` execution leases |
| **Audit Integrity** | Local NTFS + SQLite WAL | **RFC 6962 Domain-Separated Merkle Tree** (`src/crypto/merkle.rs`, `0x00`/`0x01` prefix, $O(\log n)$ inclusion & append-only consistency proofs) + RFC 8949 `.cborlog` CRC-32C + RFC 8785 JCS |
| **Hardware Anchor** | `MS_PLATFORM_CRYPTO_PROVIDER` + `tbs.dll` (`tpm_qual.rs`) | Epoch-batched TPM 2.0 `JOSE PS256` & `RSA-2048` hardware receipts (`NCRYPT_SILENT_FLAG=true`) |
| **Operator Surface** | Edge / Chrome + Win32 SHM (`CreateFileMappingW`) | **VEKLOM Modular Command Factory** (Zero-Tab Spatial OS + COOP/COEP `SharedArrayBuffer` `RCPT-1410` + Zone-1 Admin-Pinned `E-STOP` `HTTP 423`) |

## 2. RFC 6962 / IETF SCITT Offline Merkle Verification

Every ledger event committed to `veklom.db` can be independently audited offline using `veklomd merkle-proof`:

- **Leaf Hashing (Second-Preimage Resistant):** $H_{\text{leaf}} = \text{SHA-256}(0\text{x00} \parallel \text{payload})$
- **Internal Node Hashing:** $H_{\text{parent}} = \text{SHA-256}(0\text{x01} \parallel L \parallel R)$
- **Inclusion Proof ($O(\log n)$):** Proves a specific receipt exists inside the committed Merkle root without downloading the full ledger.
- **Consistency Proof ($O(\log n)$):** Proves a newer tree head is a strictly append-only extension of an earlier state with zero retroactive history rewrites.

```powershell
# Generate and verify an offline RFC 6962 inclusion + append-only consistency proof
.\target\release\veklomd.exe merkle-proof --json
```

## 3. Data Sovereignty vs. Data Residency

Hosting workloads in a regional cloud datacenter satisfies **data residency** (server geography), not **data sovereignty** (jurisdictional control under laws such as **Quebec Law 25 Section 17**, **GDPR Article 48**, **EU Data Act Chapter VII**, and the **Schrems II** ruling vs. extraterritorial reach under the US CLOUD Act, 18 U.S.C. § 2713).

`veklomd` enforces **client-controlled cryptographic sovereignty**:
1. Raw files, SQLite indexes, and local embeddings stay strictly on the local Windows workstation (`127.0.0.1` loopback, zero cloud egress).
2. Cryptographic signing keys remain anchored inside the machine's discrete **TPM 2.0** silicon (`MS_PLATFORM_CRYPTO_PROVIDER`).
3. Upstream reasoning agents receive only scoped read-only MCP tool responses (`additionalProperties: false`, `readOnlyHint: true`) and cannot mutate host state without local policy approval.
