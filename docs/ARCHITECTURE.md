# VEKLOM Sovereign Observer Daemon (`veklomd`) — Architecture

## 1. Purpose & Bottom-Up Design

`veklomd` is a single-file native Rust binary (`2.95 MB` release) that implements **Stage 2: Sovereign Asset Observer Daemon, CLI, and Local Read-Only MCP Server** directly on Windows NTFS/Win32 primitives without relying on Windows Search as the system of record.

Empirical Stage 0 + Stage 1 probing on the target **HP ProBook 440 G8** (`i5-1135G7`, 2×8 GB dual-channel DDR4 @ 2667 MT/s, `SK hynix BC501` 512 GB TLC NVMe, discrete `Nuvoton NPCT75x` TPM 2.0) demonstrated that **96.6% (172 / 178)** of local AI/MCP control-plane assets are absent from Windows Search `SystemIndex`.

## 2. Raft Slab Layer Mapping

| Layer | Component | Implementation |
| :--- | :--- | :--- |
| **Layer 1: Immutable Store & WAL** | `src/db.rs`, `src/crypto/cborlog.rs` | Single-file SQLite (`veklom.db`, `PRAGMA journal_mode=WAL; synchronous=NORMAL;`, batched 100-item commits to protect 512 GB NVMe), FTS5 `unicode61` lexical index, relational asset graph (`assets` + `edges`), and RFC 8949 Section 4.2 Deterministic CBOR + Castagnoli CRC-32C (`0x1EDC6F41`) `.cborlog` append-only journal. |
| **Layer 2: High-Throughput Hashing & Classification** | `src/crypto/lineage.rs`, `src/classifier.rs`, `src/scanner.rs` | SIMD/AVX-512 `blake3` content hashing, deterministic-first asset classification (`skill`, `agent_rule`, `prompt`, `mcp_config`, `workflow`, `database`, `sovereign_spec`), SQLite magic-byte detection, and Quebec Law 25 Section 3.3 / 12.1 / 17 rule extraction. |
| **Layer 3: Deterministic Control Plane & OS Primitives** | `src/win32/ntfs.rs`, `src/win32/ports.rs`, `src/crypto/jcs.rs` | Win32 `GetFileInformationByHandleEx(FileIdInfo)` persistent NTFS File IDs, `GetNamedSecurityInfoW(READ_CONTROL)` Owner SIDs, CNG `NCryptOpenStorageProvider(MS_PLATFORM_CRYPTO_PROVIDER)` TPM 2.0 probe, live TCP listening port ownership mapping, strict RFC 8785 JCS canonicalization, and Invariant 5 State Root Lineage (`S_k = SHA-256(S_{k-1} || SHA-256(CanonicalReceiptBytes_k))`). |
| **Layer 4: Unified CLI & Read-Only MCP Surface** | `src/main.rs`, `src/mcp.rs` | Single canonical contract exposed via CLI (`scan`, `query`, `verify`, `audit-law25`, `status`, `watch`, `mcp` with `--json` and `--dry-run`) and JSON-RPC 2.0 stdio MCP server (`veklom_query_assets`, `veklom_verify_lineage`, `veklom_audit_law25`, `veklom_status`) with strict JSON Schemas (`additionalProperties: false`) and read-only `ToolAnnotations`. |

## 3. Cryptographic & Forensic Invariants

1. **RFC 8785 (JCS)**: Raw unescaped UTF-8 (`>= 0x20`), ECMAScript number formatting (`-0.0 -> 0`, exact integers `< 1e21` without `.0`), and UTF-16 code-unit key sorting (`src/crypto/jcs.rs`).
2. **Invariant 5 State Root Lineage**: Every `DISCOVERED` / `MODIFIED` event computes `S_k = SHA-256(S_{k-1} || SHA-256(CanonicalReceiptBytes_k))` from genesis `CR0 = SHA-256("VEKLOM_GENESIS_CR0")`, verified by `veklomd verify --check-disk`.
3. **Deterministic CBOR + Castagnoli CRC-32C**: Every ledger event emits a `4-Byte BE Len || Deterministic CBOR || 4-Byte BE CRC-32C` frame into `veklom.cborlog`, verified against the standard Castagnoli test vector `crc32c("123456789") == 0xE3069283`.

## 4. Building & Running

```powershell
# Build & test (uses .cargo/config.toml link-self-contained=yes for w64devkit)
cargo test --offline
cargo build --release --offline

# Scan, query, verify, and audit
.\target\release\veklomd.exe --db data\veklom.db --cborlog data\veklom.cborlog scan --root C:\Users\veklom\Downloads
.\target\release\veklomd.exe --db data\veklom.db query "Switchboard"
.\target\release\veklomd.exe --db data\veklom.db --cborlog data\veklom.cborlog verify --check-disk
.\target\release\veklomd.exe --db data\veklom.db audit-law25 --include-ports
.\target\release\veklomd.exe --db data\veklom.db --cborlog data\veklom.cborlog mcp
```
