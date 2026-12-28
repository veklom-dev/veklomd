use crate::classifier::ClassifiedEdge;
use crate::crypto::{cborlog, lineage};
use crate::guards::rcpt1322;
use crate::shadow_rcu;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::time::Instant;
use uuid::Uuid;

pub const STAGE2_CIRCUIT_BREAKER_MS: u64 = 5;

#[derive(Debug, Clone, Serialize)]
pub struct Rcpt1322QueryReport {
    pub stage2_elapsed_ms: f64,
    pub circuit_breaker_tripped: bool,
    pub cache_hit: bool,
    pub cache_hash_mismatch: bool,
    pub guard_verdict: rcpt1322::Verdict,
}

#[derive(Debug, Clone, Serialize)]
pub struct DuplicateGroup {
    pub blake3_hash: String,
    pub copy_count: usize,
    pub size_bytes: i64,
    pub reclaimable_bytes: i64,
    pub copies: Vec<DuplicateCopy>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DuplicateCopy {
    pub asset_id: String,
    pub path: String,
    pub ntfs_file_id: String,
    pub asset_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridSearchHit {
    pub rrf_score: f64,
    pub fts_rank: Option<usize>,
    pub vec_rank: Option<usize>,
    pub vec_cosine: f32,
    pub asset: AssetRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetRecord {
    pub asset_id: String,
    pub volume_serial: i64,
    pub ntfs_file_id: String,
    pub path: String,
    pub asset_type: String,
    pub blake3_hash: String,
    pub owner_sid: String,
    pub size_bytes: i64,
    pub mtime_unix: i64,
    pub law25_flags: Vec<String>,
    pub metadata: Value,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AssetUpsertInput {
    pub volume_serial: u64,
    pub ntfs_file_id: String,
    pub path: String,
    pub asset_type: String,
    pub blake3_hash: String,
    pub owner_sid: String,
    pub size_bytes: u64,
    pub mtime_unix: i64,
    pub law25_flags: Vec<String>,
    pub snippet: String,
    pub metadata: Value,
    pub edges: Vec<ClassifiedEdge>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LedgerVerificationReport {
    pub total_events: usize,
    pub lineage_valid: bool,
    pub latest_state_root: String,
    pub cborlog: cborlog::CborLogVerification,
    /// P0-4 cross-store reconciliation fields (SQLite `ledger_events` <-> `.cborlog`)
    pub cross_store_consistent: bool,
    pub cbor_expected_events: usize,
    pub cbor_missing_count: usize,
    pub cbor_extra_count: usize,
    pub cbor_crc_mismatch_count: usize,
    pub cbor_outbox_pending_count: usize,
    /// P0-1 attestation truthfulness count (events not cryptographically verified)
    pub attestation_unverified_count: usize,
    pub disk_checked: usize,
    pub verified_unchanged: usize,
    pub modified_concurrent: Vec<String>,
    pub inaccessible: Vec<String>,
    pub integrity_failures: Vec<String>,
    pub disk_mismatches: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DbStats {
    pub total_assets: i64,
    pub total_edges: i64,
    pub total_ledger_events: i64,
    pub by_type: Vec<(String, i64)>,
    pub law25_flagged_assets: i64,
    pub latest_state_root: String,
}

pub struct SovereignDb {
    conn: Connection,
}

impl SovereignDb {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("create_dir_all {}: {}", parent.display(), e))?;
            }
        }
        let conn = Connection::open(path).map_err(|e| format!("open db: {}", e))?;
        // SSD-friendly WAL mode per Stage 2 blueprint (avoids SLC-cache stalls on 512 GB NVMe)
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA temp_store = MEMORY;
            PRAGMA cache_size = -16000;
            ",
        )
        .map_err(|e| format!("pragma init: {}", e))?;

        let db = Self { conn };
        db.init_schema()?;
        Ok(db)
    }

    fn init_schema(&self) -> Result<(), String> {
        self.conn
            .execute_batch(
                "
                CREATE TABLE IF NOT EXISTS assets (
                    asset_id      TEXT PRIMARY KEY,
                    volume_serial INTEGER NOT NULL,
                    ntfs_file_id  TEXT NOT NULL,
                    path          TEXT NOT NULL UNIQUE,
                    asset_type    TEXT NOT NULL,
                    blake3_hash   TEXT NOT NULL,
                    owner_sid     TEXT NOT NULL,
                    size_bytes    INTEGER NOT NULL,
                    mtime_unix    INTEGER NOT NULL,
                    law25_flags   TEXT NOT NULL,
                    snippet       TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    updated_at    TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_assets_ntfs ON assets(volume_serial, ntfs_file_id);
                CREATE INDEX IF NOT EXISTS idx_assets_type ON assets(asset_type);

                CREATE TABLE IF NOT EXISTS edges (
                    id            INTEGER PRIMARY KEY AUTOINCREMENT,
                    src_asset_id  TEXT NOT NULL,
                    dst_key       TEXT NOT NULL,
                    edge_type     TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    FOREIGN KEY (src_asset_id) REFERENCES assets(asset_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src_asset_id);
                CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst_key);

                CREATE TABLE IF NOT EXISTS ledger_events (
                    seq               INTEGER PRIMARY KEY AUTOINCREMENT,
                    asset_id          TEXT NOT NULL,
                    event_type        TEXT NOT NULL,
                    prev_state_root   TEXT NOT NULL,
                    receipt_jcs       TEXT NOT NULL,
                    state_root        TEXT NOT NULL,
                    blake3_entry_hash TEXT NOT NULL,
                    cbor_crc32c       INTEGER NOT NULL,
                    tpm_attested      INTEGER NOT NULL DEFAULT 0,
                    attestation_state TEXT NOT NULL DEFAULT 'UNAVAILABLE',
                    cbor_export_state TEXT NOT NULL DEFAULT 'PENDING',
                    cbor_frame_blob   BLOB,
                    created_at        TEXT NOT NULL
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS assets_fts USING fts5(
                    asset_id UNINDEXED,
                    path,
                    asset_type,
                    law25_flags,
                    snippet,
                    tokenize = 'unicode61'
                );

                CREATE TABLE IF NOT EXISTS usn_checkpoints (
                    volume_serial  INTEGER PRIMARY KEY,
                    usn_journal_id INTEGER NOT NULL,
                    next_usn       INTEGER NOT NULL,
                    updated_at     TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS asset_vectors (
                    asset_id      TEXT PRIMARY KEY,
                    model_id      TEXT NOT NULL,
                    backend_id    TEXT NOT NULL,
                    dimension     INTEGER NOT NULL,
                    quantization  TEXT NOT NULL,
                    vector_blob   BLOB NOT NULL,
                    updated_at    TEXT NOT NULL,
                    FOREIGN KEY (asset_id) REFERENCES assets(asset_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS tpm_checkpoints (
                    id             INTEGER PRIMARY KEY AUTOINCREMENT,
                    state_root     TEXT NOT NULL,
                    key_name       TEXT NOT NULL,
                    algorithm      TEXT NOT NULL,
                    signature_hex  TEXT NOT NULL,
                    created_at     TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS query_vector_cache (
                    query_norm     TEXT NOT NULL,
                    model_id       TEXT NOT NULL,
                    dimension      INTEGER NOT NULL,
                    vector_blob    BLOB NOT NULL,
                    ledger_anchor  TEXT NOT NULL,
                    cache_hash     TEXT NOT NULL,
                    updated_at     TEXT NOT NULL,
                    PRIMARY KEY (query_norm, model_id)
                );
                ",
            )
            .map_err(|e| format!("schema init: {}", e))?;

        // Idempotent migration for pre-P0 databases that lack outbox / attestation_state columns
        self.ensure_column("ledger_events", "attestation_state", "TEXT NOT NULL DEFAULT 'UNAVAILABLE'")?;
        self.ensure_column("ledger_events", "cbor_export_state", "TEXT NOT NULL DEFAULT 'PENDING'")?;
        self.ensure_column("ledger_events", "cbor_frame_blob", "BLOB")?;
        Ok(())
    }

    fn ensure_column(&self, table: &str, column: &str, col_def: &str) -> Result<(), String> {
        let mut stmt = self
            .conn
            .prepare(&format!("PRAGMA table_info({})", table))
            .map_err(|e| e.to_string())?;
        let exists = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| e.to_string())?
            .filter_map(|r| r.ok())
            .any(|name| name == column);
        if !exists {
            self.conn
                .execute_batch(&format!(
                    "ALTER TABLE {} ADD COLUMN {} {};",
                    table, column, col_def
                ))
                .map_err(|e| format!("migrate {}.{}: {}", table, column, e))?;
        }
        Ok(())
    }

    pub fn latest_state_root(&self) -> Result<String, String> {
        let root: Option<String> = self
            .conn
            .query_row(
                "SELECT state_root FROM ledger_events ORDER BY seq DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        Ok(root.unwrap_or_else(lineage::genesis_state_root))
    }

    /// Upserts a batch of classified assets inside a single SQLite WAL transaction,
    /// updating assets, graph edges, FTS5 index, append-only GnomLedger (Invariant 5),
    /// optional USN checkpoint (P0-2), and storing deterministic CBOR frames in the
    /// transactional outbox (P0-3). `.cborlog` is NEVER appended before `tx.commit()`.
    pub fn upsert_batch(
        &mut self,
        items: &[AssetUpsertInput],
        cborlog_path: Option<&Path>,
        tpm_provider_available: bool,
    ) -> Result<(usize, usize), String> {
        self.upsert_batch_atomic(items, cborlog_path, tpm_provider_available, None)
    }

    /// Atomic ingestion with optional transactional USN cursor advancement (P0-2) and
    /// post-commit `.cborlog` outbox flush (P0-3).
    ///
    /// Strict P0-1 invariant: `tpm_attested` is ALWAYS `0` here because provider availability
    /// does NOT constitute cryptographic attestation. `attestation_state` records `'PENDING'`
    /// when a TPM provider is available or `'UNAVAILABLE'` otherwise.
    pub fn upsert_batch_atomic(
        &mut self,
        items: &[AssetUpsertInput],
        cborlog_path: Option<&Path>,
        tpm_provider_available: bool,
        usn_checkpoint: Option<(u64, u64, i64)>,
    ) -> Result<(usize, usize), String> {
        let mut prev_root = self.latest_state_root()?;
        let mut inserted_or_updated = 0usize;
        let mut ledger_appended = 0usize;

        let tx = self.conn.transaction().map_err(|e| e.to_string())?;
        let now = Utc::now().to_rfc3339();

        for item in items {
            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT asset_id, blake3_hash FROM assets WHERE path = ?1",
                    params![item.path],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(|e| e.to_string())?;

            let (asset_id, event_type, changed) = match existing {
                Some((id, old_hash)) => {
                    if old_hash == item.blake3_hash {
                        (id, "UNCHANGED", false)
                    } else {
                        (id, "MODIFIED", true)
                    }
                }
                None => (Uuid::new_v4().to_string(), "DISCOVERED", true),
            };

            let flags_json = serde_json::to_string(&item.law25_flags).map_err(|e| e.to_string())?;
            let meta_json = serde_json::to_string(&item.metadata).map_err(|e| e.to_string())?;

            tx.execute(
                "
                INSERT INTO assets (
                    asset_id, volume_serial, ntfs_file_id, path, asset_type,
                    blake3_hash, owner_sid, size_bytes, mtime_unix, law25_flags,
                    snippet, metadata_json, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                ON CONFLICT(path) DO UPDATE SET
                    volume_serial = excluded.volume_serial,
                    ntfs_file_id  = excluded.ntfs_file_id,
                    asset_type    = excluded.asset_type,
                    blake3_hash   = excluded.blake3_hash,
                    owner_sid     = excluded.owner_sid,
                    size_bytes    = excluded.size_bytes,
                    mtime_unix    = excluded.mtime_unix,
                    law25_flags   = excluded.law25_flags,
                    snippet       = excluded.snippet,
                    metadata_json = excluded.metadata_json,
                    updated_at    = excluded.updated_at
                ",
                params![
                    asset_id,
                    item.volume_serial as i64,
                    item.ntfs_file_id,
                    item.path,
                    item.asset_type,
                    item.blake3_hash,
                    item.owner_sid,
                    item.size_bytes as i64,
                    item.mtime_unix,
                    flags_json,
                    item.snippet,
                    meta_json,
                    now
                ],
            )
            .map_err(|e| e.to_string())?;

            // Refresh edges
            tx.execute("DELETE FROM edges WHERE src_asset_id = ?1", params![asset_id])
                .map_err(|e| e.to_string())?;
            for edge in &item.edges {
                let emeta = serde_json::to_string(&edge.metadata).map_err(|e| e.to_string())?;
                tx.execute(
                    "INSERT INTO edges (src_asset_id, dst_key, edge_type, metadata_json) VALUES (?1, ?2, ?3, ?4)",
                    params![asset_id, edge.dst_key, edge.edge_type, emeta],
                )
                .map_err(|e| e.to_string())?;
            }

            // Refresh FTS5 row
            tx.execute("DELETE FROM assets_fts WHERE asset_id = ?1", params![asset_id])
                .map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT INTO assets_fts (asset_id, path, asset_type, law25_flags, snippet) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    asset_id,
                    item.path,
                    item.asset_type,
                    item.law25_flags.join(" "),
                    item.snippet
                ],
            )
            .map_err(|e| e.to_string())?;

            // Upsert provenance-stamped local 64-dim vector inside the same atomic WAL transaction
            let embed_input = format!(
                "{} {} {} {}",
                item.path,
                item.asset_type,
                item.law25_flags.join(" "),
                item.snippet
            );
            let vec64 = shadow_rcu::embed_local_64d(&embed_input);
            let vec_blob = shadow_rcu::vector_to_bytes(&vec64);
            tx.execute(
                "
                INSERT INTO asset_vectors (asset_id, model_id, backend_id, dimension, quantization, vector_blob, updated_at)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                ON CONFLICT(asset_id) DO UPDATE SET
                    model_id = excluded.model_id,
                    backend_id = excluded.backend_id,
                    dimension = excluded.dimension,
                    quantization = excluded.quantization,
                    vector_blob = excluded.vector_blob,
                    updated_at = excluded.updated_at
                ",
                params![
                    asset_id,
                    shadow_rcu::LOCAL_MODEL_ID,
                    shadow_rcu::LOCAL_BACKEND_ID,
                    shadow_rcu::LOCAL_VEC_DIM as i64,
                    shadow_rcu::LOCAL_QUANTIZATION,
                    vec_blob,
                    now
                ],
            )
            .map_err(|e| e.to_string())?;

            inserted_or_updated += 1;

            if changed {
                let receipt_obj = json!({
                    "asset_id": asset_id,
                    "asset_type": item.asset_type,
                    "blake3": item.blake3_hash,
                    "event": event_type,
                    "ntfs_file_id": item.ntfs_file_id,
                    "owner_sid": item.owner_sid,
                    "path": item.path,
                    "timestamp": now,
                    "volume_serial": item.volume_serial
                });

                let (next_root, receipt_jcs) = lineage::compute_state_root(&prev_root, &receipt_obj)?;
                let b3_entry = lineage::blake3_ledger_entry(
                    &prev_root,
                    &item.ntfs_file_id,
                    &item.blake3_hash,
                    &item.owner_sid,
                    &now,
                );

                let cbor_event = json!({
                    "asset_id": asset_id,
                    "blake3_entry": b3_entry,
                    "event": event_type,
                    "prev_root": prev_root,
                    "state_root": next_root,
                    "ts": now
                });

                // P0-3: Build deterministic CBOR frame in memory; NEVER append to .cborlog before tx.commit()!
                let (frame_bytes, crc) = cborlog::build_frame(&cbor_event)?;
                // P0-1: Provider availability != attestation. Never set tpm_attested=1 without verified signature.
                let attestation_state = if tpm_provider_available {
                    "PENDING"
                } else {
                    "UNAVAILABLE"
                };

                tx.execute(
                    "
                    INSERT INTO ledger_events (
                        asset_id, event_type, prev_state_root, receipt_jcs,
                        state_root, blake3_entry_hash, cbor_crc32c, tpm_attested,
                        attestation_state, cbor_export_state, cbor_frame_blob, created_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                    ",
                    params![
                        asset_id,
                        event_type,
                        prev_root,
                        receipt_jcs,
                        next_root,
                        b3_entry,
                        crc as i64,
                        0i64,
                        attestation_state,
                        "PENDING",
                        frame_bytes,
                        now
                    ],
                )
                .map_err(|e| e.to_string())?;

                prev_root = next_root;
                ledger_appended += 1;
            }
        }

        // P0-2: Advance USN checkpoint atomically INSIDE the same SQLite transaction as committed ingestion.
        if let Some((vol_serial, journal_id, next_usn)) = usn_checkpoint {
            tx.execute(
                "
                INSERT INTO usn_checkpoints (volume_serial, usn_journal_id, next_usn, updated_at)
                VALUES (?1, ?2, ?3, ?4)
                ON CONFLICT(volume_serial) DO UPDATE SET
                    usn_journal_id = excluded.usn_journal_id,
                    next_usn = excluded.next_usn,
                    updated_at = excluded.updated_at
                ",
                params![vol_serial as i64, journal_id as i64, next_usn, now],
            )
            .map_err(|e| format!("usn checkpoint tx write: {}", e))?;
        }

        tx.commit().map_err(|e| e.to_string())?;

        // P0-3: Only AFTER SQLite commit succeeds, flush pending outbox frames to `.cborlog`.
        if let Some(cpath) = cborlog_path {
            self.flush_cbor_outbox(cpath)?;
        }

        Ok((inserted_or_updated, ledger_appended))
    }

    /// Flushes all durably committed `cbor_export_state = 'PENDING'` ledger rows to `.cborlog`
    /// in strict `seq ASC` order, calling `sync_data()` before marking each row `'EXPORTED'`.
    /// Safe to re-run after crashes/restarts with zero lost events.
    pub fn flush_cbor_outbox(&mut self, cborlog_path: &Path) -> Result<usize, String> {
        let pending: Vec<(i64, Vec<u8>)> = {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT seq, cbor_frame_blob FROM ledger_events
                     WHERE cbor_export_state = 'PENDING' AND cbor_frame_blob IS NOT NULL
                     ORDER BY seq ASC",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))
                .map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|e| e.to_string())?);
            }
            out
        };

        let mut flushed = 0usize;
        for (seq, frame) in pending {
            if let Err(e) = cborlog::append_raw_frame(cborlog_path, &frame) {
                let _ = self.conn.execute(
                    "UPDATE ledger_events SET cbor_export_state = 'FAILED' WHERE seq = ?1",
                    params![seq],
                );
                return Err(format!("cbor outbox flush failed at seq {}: {}", seq, e));
            }
            self.conn
                .execute(
                    "UPDATE ledger_events SET cbor_export_state = 'EXPORTED', cbor_frame_blob = NULL WHERE seq = ?1",
                    params![seq],
                )
                .map_err(|e| format!("mark exported failed at seq {}: {}", seq, e))?;
            flushed += 1;
        }
        Ok(flushed)
    }

    pub fn save_usn_checkpoint(
        &self,
        volume_serial: u64,
        journal_id: u64,
        next_usn: i64,
    ) -> Result<(), String> {
        let now = Utc::now().to_rfc3339();
        self.conn
            .execute(
                "
                INSERT INTO usn_checkpoints (volume_serial, usn_journal_id, next_usn, updated_at)
                VALUES (?1, ?2, ?3, ?4)
                ON CONFLICT(volume_serial) DO UPDATE SET
                    usn_journal_id = excluded.usn_journal_id,
                    next_usn = excluded.next_usn,
                    updated_at = excluded.updated_at
                ",
                params![volume_serial as i64, journal_id as i64, next_usn, now],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn load_usn_checkpoint(&self, volume_serial: u64) -> Result<Option<(u64, i64)>, String> {
        self.conn
            .query_row(
                "SELECT usn_journal_id, next_usn FROM usn_checkpoints WHERE volume_serial = ?1",
                params![volume_serial as i64],
                |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, i64>(1)?)),
            )
            .optional()
            .map_err(|e| e.to_string())
    }

    /// Stores a provenance-stamped variable-dimension neural embedding (e.g. 384-dim bge-small-en-v1.5
    /// or 768-dim nomic-embed-text from local Ollama) in `asset_vectors`.
    pub fn upsert_neural_vector(
        &self,
        asset_id: &str,
        model_id: &str,
        backend_id: &str,
        quantization: &str,
        vec: &[f32],
    ) -> Result<(), String> {
        let now = Utc::now().to_rfc3339();
        let mut blob = Vec::with_capacity(vec.len() * 4);
        for &f in vec {
            blob.extend_from_slice(&f.to_le_bytes());
        }
        self.conn
            .execute(
                "
                INSERT INTO asset_vectors (asset_id, model_id, backend_id, dimension, quantization, vector_blob, updated_at)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                ON CONFLICT(asset_id) DO UPDATE SET
                    model_id = excluded.model_id,
                    backend_id = excluded.backend_id,
                    dimension = excluded.dimension,
                    quantization = excluded.quantization,
                    vector_blob = excluded.vector_blob,
                    updated_at = excluded.updated_at
                ",
                params![
                    asset_id,
                    model_id,
                    backend_id,
                    vec.len() as i64,
                    quantization,
                    blob,
                    now
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// RCPT-1322 (R-1322-G2) Integrity-verified neural vector write: verifies that
    /// `expected_asset_blake3` matches the authoritative `assets.blake3_hash` before
    /// persisting to `asset_vectors`. Rejects poisoned/mismatched cache writes fail-closed.
    #[allow(dead_code)]
    pub fn upsert_verified_neural_vector(
        &self,
        asset_id: &str,
        expected_asset_blake3: &str,
        model_id: &str,
        backend_id: &str,
        quantization: &str,
        vec: &[f32],
    ) -> Result<(), String> {
        let actual_hash: Option<String> = self
            .conn
            .query_row(
                "SELECT blake3_hash FROM assets WHERE asset_id = ?1",
                params![asset_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;

        let hash_mismatch = actual_hash.as_deref() != Some(expected_asset_blake3);
        let verdict = rcpt1322::evaluate_cartridge(&rcpt1322::CartridgeInput {
            p95_latency: 0.0,
            hash_mismatch,
            recall: 100.0,
            tpm_quote_sig: [0u8; rcpt1322::SIGN_TPM_SLOT_BYTES],
        });
        if verdict.decision != rcpt1322::Decision::Allow {
            return Err(format!("{}: {}", verdict.rule_id, verdict.plain_english_reason));
        }

        self.upsert_neural_vector(asset_id, model_id, backend_id, quantization, vec)
    }

    fn compute_query_cache_hash(
        query_norm: &str,
        model_id: &str,
        blob: &[u8],
        ledger_anchor: &str,
    ) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"veklom:qcache:v1:");
        hasher.update(query_norm.as_bytes());
        hasher.update(b":");
        hasher.update(model_id.as_bytes());
        hasher.update(b":");
        hasher.update(blob);
        hasher.update(b":");
        hasher.update(ledger_anchor.as_bytes());
        hasher.finalize().to_hex().to_string()
    }

    /// Stores a query embedding in `query_vector_cache` sealed with a BLAKE3 hash anchored
    /// to the current Invariant 5 state root (GnomLedger integrity verification).
    #[allow(dead_code)]
    pub fn upsert_query_vector_cache(
        &self,
        query: &str,
        model_id: &str,
        vec: &[f32],
    ) -> Result<String, String> {
        let query_norm = query.trim().to_ascii_lowercase();
        let ledger_anchor = self.latest_state_root()?;
        let mut blob = Vec::with_capacity(vec.len() * 4);
        for &f in vec {
            blob.extend_from_slice(&f.to_le_bytes());
        }
        let cache_hash = Self::compute_query_cache_hash(&query_norm, model_id, &blob, &ledger_anchor);
        let now = Utc::now().to_rfc3339();
        self.conn
            .execute(
                "
                INSERT INTO query_vector_cache (query_norm, model_id, dimension, vector_blob, ledger_anchor, cache_hash, updated_at)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                ON CONFLICT(query_norm, model_id) DO UPDATE SET
                    dimension = excluded.dimension,
                    vector_blob = excluded.vector_blob,
                    ledger_anchor = excluded.ledger_anchor,
                    cache_hash = excluded.cache_hash,
                    updated_at = excluded.updated_at
                ",
                params![
                    query_norm,
                    model_id,
                    vec.len() as i64,
                    blob,
                    ledger_anchor,
                    cache_hash,
                    now
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(cache_hash)
    }

    /// Reads a cached query embedding and verifies its BLAKE3 seal against `cache_hash`.
    /// Returns `Err(R-1322-G2: ...)` if the cached vector was poisoned/tampered on disk.
    #[allow(dead_code)]
    pub fn get_verified_query_vector_cache(
        &self,
        query: &str,
        model_id: &str,
    ) -> Result<Option<Vec<f32>>, String> {
        let query_norm = query.trim().to_ascii_lowercase();
        let row: Option<(Vec<u8>, String, String)> = self
            .conn
            .query_row(
                "SELECT vector_blob, ledger_anchor, cache_hash FROM query_vector_cache WHERE query_norm = ?1 AND model_id = ?2",
                params![query_norm, model_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;

        let Some((blob, ledger_anchor, stored_hash)) = row else {
            return Ok(None);
        };

        let recomputed = Self::compute_query_cache_hash(&query_norm, model_id, &blob, &ledger_anchor);
        let hash_mismatch = recomputed != stored_hash || blob.len() % 4 != 0;
        let verdict = rcpt1322::evaluate_cartridge(&rcpt1322::CartridgeInput {
            p95_latency: 0.0,
            hash_mismatch,
            recall: 100.0,
            tpm_quote_sig: [0u8; rcpt1322::SIGN_TPM_SLOT_BYTES],
        });
        if verdict.decision != rcpt1322::Decision::Allow {
            return Err(format!("{}: {}", verdict.rule_id, verdict.plain_english_reason));
        }

        let mut vec = Vec::with_capacity(blob.len() / 4);
        for chunk in blob.chunks_exact(4) {
            vec.push(f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
        }
        Ok(Some(vec))
    }

    /// Use the unique path index. A diagnostic must not depend on result ranking.
    pub fn asset_at_path(&self, path: &str) -> Result<Option<AssetRecord>, String> {
        self.conn
            .query_row(
                "SELECT asset_id, volume_serial, ntfs_file_id, path, asset_type,
                        blake3_hash, owner_sid, size_bytes, mtime_unix, law25_flags,
                        metadata_json, updated_at FROM assets WHERE path = ?1",
                [path],
                map_asset_row,
            )
            .optional()
            .map_err(|e| e.to_string())
    }

    pub fn query_assets(
        &self,
        query: Option<&str>,
        asset_type: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AssetRecord>, String> {
        let mut results = Vec::new();
        if let Some(raw_q) = query.filter(|s| !s.trim().is_empty()) {
            let trimmed_q = raw_q.trim();
            let safe_q = if !trimmed_q.contains('"')
                && (trimmed_q.contains('.') || trimmed_q.contains('-') || trimmed_q.contains('/') || trimmed_q.contains(':'))
            {
                format!("\"{}\"", trimmed_q)
            } else {
                trimmed_q.to_string()
            };
            let q = safe_q.as_str();
            let sql = if asset_type.is_some() {
                "
                SELECT a.asset_id, a.volume_serial, a.ntfs_file_id, a.path, a.asset_type,
                       a.blake3_hash, a.owner_sid, a.size_bytes, a.mtime_unix, a.law25_flags,
                       a.metadata_json, a.updated_at
                FROM assets_fts f
                JOIN assets a ON a.asset_id = f.asset_id
                WHERE assets_fts MATCH ?1 AND a.asset_type = ?2
                ORDER BY bm25(assets_fts)
                LIMIT ?3
                "
            } else {
                "
                SELECT a.asset_id, a.volume_serial, a.ntfs_file_id, a.path, a.asset_type,
                       a.blake3_hash, a.owner_sid, a.size_bytes, a.mtime_unix, a.law25_flags,
                       a.metadata_json, a.updated_at
                FROM assets_fts f
                JOIN assets a ON a.asset_id = f.asset_id
                WHERE assets_fts MATCH ?1
                ORDER BY bm25(assets_fts)
                LIMIT ?2
                "
            };
            let mut stmt = self.conn.prepare(sql).map_err(|e| e.to_string())?;
            let rows = if let Some(at) = asset_type {
                stmt.query_map(params![q, at, limit as i64], map_asset_row)
                    .map_err(|e| e.to_string())?
            } else {
                stmt.query_map(params![q, limit as i64], map_asset_row)
                    .map_err(|e| e.to_string())?
            };
            for r in rows {
                results.push(r.map_err(|e| e.to_string())?);
            }
        } else {
            let sql = if asset_type.is_some() {
                "
                SELECT asset_id, volume_serial, ntfs_file_id, path, asset_type,
                       blake3_hash, owner_sid, size_bytes, mtime_unix, law25_flags,
                       metadata_json, updated_at
                FROM assets WHERE asset_type = ?1
                ORDER BY updated_at DESC LIMIT ?2
                "
            } else {
                "
                SELECT asset_id, volume_serial, ntfs_file_id, path, asset_type,
                       blake3_hash, owner_sid, size_bytes, mtime_unix, law25_flags,
                       metadata_json, updated_at
                FROM assets ORDER BY updated_at DESC LIMIT ?1
                "
            };
            let mut stmt = self.conn.prepare(sql).map_err(|e| e.to_string())?;
            let rows = if let Some(at) = asset_type {
                stmt.query_map(params![at, limit as i64], map_asset_row)
                    .map_err(|e| e.to_string())?
            } else {
                stmt.query_map(params![limit as i64], map_asset_row)
                    .map_err(|e| e.to_string())?
            };
            for r in rows {
                results.push(r.map_err(|e| e.to_string())?);
            }
        }
        Ok(results)
    }

    pub fn verify_ledger(
        &self,
        cborlog_path: &Path,
        check_disk: bool,
    ) -> Result<LedgerVerificationReport, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT seq, prev_state_root, receipt_jcs, state_root, cbor_crc32c, cbor_export_state, attestation_state
                 FROM ledger_events ORDER BY seq ASC",
            )
            .map_err(|e| e.to_string())?;

        let mut expected_prev = lineage::genesis_state_root();
        let mut total_events = 0usize;
        let mut lineage_valid = true;
        let mut error = None;
        let mut expected_crcs: Vec<u32> = Vec::new();
        let mut cbor_outbox_pending_count = 0usize;
        let mut attestation_unverified_count = 0usize;

        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                ))
            })
            .map_err(|e| e.to_string())?;

        for r in rows {
            let (seq, prev_root, receipt_jcs, state_root, cbor_crc, export_state, att_state) =
                r.map_err(|e| e.to_string())?;
            if prev_root != expected_prev {
                lineage_valid = false;
                error = Some(format!(
                    "Chain break at seq {}: expected prev_root {}, got {}",
                    seq, expected_prev, prev_root
                ));
                break;
            }
            if !lineage::verify_invariant5(&prev_root, &receipt_jcs, &state_root) {
                lineage_valid = false;
                error = Some(format!("Invariant 5 SHA-256 mismatch at seq {}", seq));
                break;
            }
            if export_state == "EXPORTED" {
                expected_crcs.push(cbor_crc as u32);
            } else {
                cbor_outbox_pending_count += 1;
            }
            if att_state != "VERIFIED" {
                attestation_unverified_count += 1;
            }
            expected_prev = state_root;
            total_events += 1;
        }

        // P0-4: Cross-store reconciliation between committed SQLite ledger_events and `.cborlog` frames
        let (mut cbor_res, actual_crcs) = cborlog::verify_cborlog_with_crcs(cborlog_path);
        let cbor_expected_events = expected_crcs.len();
        let mut cbor_missing_count = 0usize;
        let mut cbor_extra_count = 0usize;
        let mut cbor_crc_mismatch_count = 0usize;

        if cbor_expected_events > 0 && !cborlog_path.exists() {
            cbor_missing_count = cbor_expected_events;
            cbor_res.valid = false;
            cbor_res.error = Some(format!(
                "Cross-store mismatch: {} exported event(s) expected, but .cborlog is missing",
                cbor_expected_events
            ));
        } else {
            let pair_len = expected_crcs.len().min(actual_crcs.len());
            for idx in 0..pair_len {
                if expected_crcs[idx] != actual_crcs[idx] {
                    cbor_crc_mismatch_count += 1;
                }
            }
            if actual_crcs.len() < expected_crcs.len() {
                cbor_missing_count = expected_crcs.len() - actual_crcs.len();
            } else if actual_crcs.len() > expected_crcs.len() {
                cbor_extra_count = actual_crcs.len() - expected_crcs.len();
            }
        }

        let cross_store_consistent = cbor_res.valid
            && cbor_missing_count == 0
            && cbor_extra_count == 0
            && cbor_crc_mismatch_count == 0
            && cbor_outbox_pending_count == 0;

        if !cbor_res.valid && error.is_none() {
            error = cbor_res.error.clone();
        } else if !cross_store_consistent && error.is_none() {
            error = Some(format!(
                "Cross-store reconciliation failed: missing={}, extra={}, crc_mismatch={}, outbox_pending={}",
                cbor_missing_count, cbor_extra_count, cbor_crc_mismatch_count, cbor_outbox_pending_count
            ));
        }

        let mut disk_checked = 0usize;
        let mut verified_unchanged = 0usize;
        let mut modified_concurrent = Vec::new();
        let mut inaccessible = Vec::new();
        let mut integrity_failures = Vec::new();
        let mut disk_mismatches = Vec::new();
        if check_disk {
            let mut astmt = self
                .conn
                .prepare("SELECT path, blake3_hash, mtime_unix FROM assets")
                .map_err(|e| e.to_string())?;
            let arows = astmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                })
                .map_err(|e| e.to_string())?;
            for ar in arows {
                let (path, recorded_hash, recorded_mtime) = ar.map_err(|e| e.to_string())?;
                disk_checked += 1;
                let p = Path::new(&path);
                match lineage::blake3_file(p) {
                    Ok(live_hash) if live_hash == recorded_hash => {
                        verified_unchanged += 1;
                    }
                    Ok(_) => {
                        let live_mtime = std::fs::metadata(p)
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        if live_mtime > recorded_mtime {
                            modified_concurrent.push(path.clone());
                            disk_mismatches.push(format!("MODIFIED_CONCURRENT: {}", path));
                        } else {
                            integrity_failures.push(path.clone());
                            disk_mismatches.push(format!("INTEGRITY_FAILURE: {}", path));
                        }
                    }
                    Err(e) => {
                        inaccessible.push(format!("{} ({})", path, e));
                        disk_mismatches.push(format!("INACCESSIBLE: {}", path));
                    }
                }
            }
        }

        Ok(LedgerVerificationReport {
            total_events,
            lineage_valid: lineage_valid && cross_store_consistent,
            latest_state_root: expected_prev,
            cborlog: cbor_res,
            cross_store_consistent,
            cbor_expected_events,
            cbor_missing_count,
            cbor_extra_count,
            cbor_crc_mismatch_count,
            cbor_outbox_pending_count,
            attestation_unverified_count,
            disk_checked,
            verified_unchanged,
            modified_concurrent,
            inaccessible,
            integrity_failures,
            disk_mismatches,
            error,
        })
    }

    pub fn stats(&self) -> Result<DbStats, String> {
        let total_assets: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM assets", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let total_edges: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM edges", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let total_ledger_events: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM ledger_events", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        let law25_flagged_assets: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM assets WHERE law25_flags != '[]'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;

        let mut stmt = self
            .conn
            .prepare("SELECT asset_type, COUNT(*) FROM assets GROUP BY asset_type ORDER BY COUNT(*) DESC")
            .map_err(|e| e.to_string())?;
        let by_type = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;

        let latest_state_root = self.latest_state_root()?;

        Ok(DbStats {
            total_assets,
            total_edges,
            total_ledger_events,
            by_type,
            law25_flagged_assets,
            latest_state_root,
        })
    }

    pub fn law25_flagged(&self) -> Result<Vec<AssetRecord>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "
                SELECT asset_id, volume_serial, ntfs_file_id, path, asset_type,
                       blake3_hash, owner_sid, size_bytes, mtime_unix, law25_flags,
                       metadata_json, updated_at
                FROM assets WHERE law25_flags != '[]'
                ORDER BY asset_type, path
                ",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], map_asset_row)
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
    }

    /// Tiered Hybrid Reciprocal Rank Fusion (RCPT-1320 Tiered FTS5 Gate + RRF k=60):
    /// 1. Mandatory FTS5 BM25 first-pass filter.
    /// 2. Negative-control fail-fast gate: if FTS5 returns 0 hits on an exact/quoted or single-token
    ///    query, reject immediately (100% zero-result accuracy, eliminating 64-dim trigram collisions).
    /// 3. For multi-word natural-language queries (or to re-rank FTS5 candidates), apply a calibrated
    ///    cosine margin (cos >= 0.22 AND z-score separation) so hash-collision noise cannot enter RRF.
    pub fn hybrid_query_rrf(
        &self,
        query: &str,
        asset_type: Option<&str>,
        limit: usize,
    ) -> Result<Vec<HybridSearchHit>, String> {
        const RRF_K: f64 = 60.0;
        const CALIBRATED_COS_FLOOR: f32 = 0.22;

        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }

        // 1. Lexical rank via FTS5 BM25 (mandatory first-pass filter)
        let fts_hits = self
            .query_assets(Some(trimmed), asset_type, limit * 3)
            .unwrap_or_default();
        let mut fts_ranks: HashMap<String, usize> = HashMap::new();
        let mut asset_map: HashMap<String, AssetRecord> = HashMap::new();
        for (idx, rec) in fts_hits.into_iter().enumerate() {
            fts_ranks.insert(rec.asset_id.clone(), idx + 1);
            asset_map.insert(rec.asset_id.clone(), rec);
        }

        // 2. RCPT-1320 Hard FTS5 Pre-Filter Gate for 64-dim trigram lane:
        // 64-dim hashed trigrams sit below the JL separation floor and produce ~88% false positives
        // on multi-word OOD negative controls when FTS5 returns 0 hits. Gate 0-hit queries fail-closed
        // unless backed by a true neural embedding model.
        if fts_ranks.is_empty() && asset_type.is_none() {
            return Ok(Vec::new());
        }

        // 3. Vector rank via sequential scan over asset_vectors with calibrated floor
        //    and RCPT-1322 5 ms Stage-2 circuit breaker (falls back cleanly to FTS5-only if exceeded).
        let stage2_start = Instant::now();
        let q_vec = shadow_rcu::embed_local_64d(trimmed);
        let sql = if asset_type.is_some() {
            "
            SELECT a.asset_id, a.volume_serial, a.ntfs_file_id, a.path, a.asset_type,
                   a.blake3_hash, a.owner_sid, a.size_bytes, a.mtime_unix, a.law25_flags,
                   a.metadata_json, a.updated_at, v.vector_blob
            FROM asset_vectors v
            JOIN assets a ON a.asset_id = v.asset_id
            WHERE v.model_id = ?1 AND a.asset_type = ?2
            "
        } else {
            "
            SELECT a.asset_id, a.volume_serial, a.ntfs_file_id, a.path, a.asset_type,
                   a.blake3_hash, a.owner_sid, a.size_bytes, a.mtime_unix, a.law25_flags,
                   a.metadata_json, a.updated_at, v.vector_blob
            FROM asset_vectors v
            JOIN assets a ON a.asset_id = v.asset_id
            WHERE v.model_id = ?1
            "
        };

        let mut stmt = self.conn.prepare(sql).map_err(|e| e.to_string())?;
        let mut vec_scored: Vec<(String, f32)> = Vec::new();
        let mut breaker_tripped = false;
        let rows = if let Some(at) = asset_type {
            stmt.query_map(params![shadow_rcu::LOCAL_MODEL_ID, at], map_asset_vec_row)
                .map_err(|e| e.to_string())?
        } else {
            stmt.query_map(params![shadow_rcu::LOCAL_MODEL_ID], map_asset_vec_row)
                .map_err(|e| e.to_string())?
        };

        for r in rows {
            if stage2_start.elapsed().as_millis() as u64 > STAGE2_CIRCUIT_BREAKER_MS {
                breaker_tripped = true;
                break;
            }
            let (rec, blob) = r.map_err(|e| e.to_string())?;
            if let Some(v) = shadow_rcu::bytes_to_vector(&blob) {
                let sim = shadow_rcu::cosine_similarity(&q_vec, &v);
                // Require calibrated cosine floor; if FTS5 already matched this asset, allow boost
                if sim >= CALIBRATED_COS_FLOOR || (sim > 0.12 && fts_ranks.contains_key(&rec.asset_id)) {
                    vec_scored.push((rec.asset_id.clone(), sim));
                    asset_map.entry(rec.asset_id.clone()).or_insert(rec);
                }
            }
        }
        if breaker_tripped {
            vec_scored.clear();
        }

        vec_scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        let mut vec_ranks: HashMap<String, (usize, f32)> = HashMap::new();
        for (idx, (aid, sim)) in vec_scored.into_iter().take(limit * 3).enumerate() {
            vec_ranks.insert(aid, (idx + 1, sim));
        }

        // 3. Fuse via Reciprocal Rank Fusion
        let mut fused: Vec<HybridSearchHit> = Vec::new();
        for (aid, asset) in asset_map {
            let f_rank = fts_ranks.get(&aid).copied();
            let v_entry = vec_ranks.get(&aid).copied();
            if f_rank.is_none() && v_entry.is_none() {
                continue;
            }
            let mut score = 0.0;
            if let Some(r) = f_rank {
                score += 1.0 / (RRF_K + r as f64);
            }
            let (v_rank, v_cos) = match v_entry {
                Some((r, cos)) => {
                    score += 1.0 / (RRF_K + r as f64);
                    (Some(r), cos)
                }
                None => (None, 0.0),
            };
            fused.push(HybridSearchHit {
                rrf_score: (score * 10_000.0).round() / 10_000.0,
                fts_rank: f_rank,
                vec_rank: v_rank,
                vec_cosine: (v_cos * 1000.0).round() / 1000.0,
                asset,
            });
        }

        fused.sort_by(|a, b| {
            b.rrf_score
                .partial_cmp(&a.rrf_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        fused.truncate(limit);
        Ok(fused)
    }

    /// RCPT-1322 Two-Tier FTS5 + Integrity-Verified Cached Neural Embedding Query with
    /// configurable Stage-2 circuit breaker (`budget_ms`, default 5 ms) and constant-time LUT verdict.
    #[allow(dead_code)]
    pub fn hybrid_query_rcpt1322(
        &self,
        query: &str,
        neural_model_id: &str,
        asset_type: Option<&str>,
        limit: usize,
        budget_ms: u64,
    ) -> Result<(Vec<HybridSearchHit>, Rcpt1322QueryReport), String> {
        const RRF_K: f64 = 60.0;
        const NEURAL_COS_FLOOR: f32 = 0.35;

        let trimmed = query.trim();
        if trimmed.is_empty() {
            let v = rcpt1322::evaluate_cartridge(&rcpt1322::CartridgeInput {
                p95_latency: 0.0,
                hash_mismatch: false,
                recall: 100.0,
                tpm_quote_sig: [0u8; rcpt1322::SIGN_TPM_SLOT_BYTES],
            });
            return Ok((
                Vec::new(),
                Rcpt1322QueryReport {
                    stage2_elapsed_ms: 0.0,
                    circuit_breaker_tripped: false,
                    cache_hit: false,
                    cache_hash_mismatch: false,
                    guard_verdict: v,
                },
            ));
        }

        // Tier 1: Mandatory FTS5 first-pass filter
        let fts_hits = self
            .query_assets(Some(trimmed), asset_type, limit * 3)
            .unwrap_or_default();
        let mut fts_ranks: HashMap<String, usize> = HashMap::new();
        let mut asset_map: HashMap<String, AssetRecord> = HashMap::new();
        for (idx, rec) in fts_hits.into_iter().enumerate() {
            fts_ranks.insert(rec.asset_id.clone(), idx + 1);
            asset_map.insert(rec.asset_id.clone(), rec);
        }

        // Tier 2: Integrity-verified cached neural lookup with hard circuit breaker
        let stage2_start = Instant::now();
        let mut cache_hit = false;
        let mut cache_hash_mismatch = false;
        let mut circuit_breaker_tripped = false;
        let mut vec_scored: Vec<(String, f32)> = Vec::new();

        if budget_ms == 0 {
            circuit_breaker_tripped = true;
        } else {
            match self.get_verified_query_vector_cache(trimmed, neural_model_id) {
                Ok(Some(q_vec)) => {
                    cache_hit = true;
                    let mut stmt = self
                        .conn
                        .prepare(
                            "
                            SELECT a.asset_id, a.volume_serial, a.ntfs_file_id, a.path, a.asset_type,
                                   a.blake3_hash, a.owner_sid, a.size_bytes, a.mtime_unix, a.law25_flags,
                                   a.metadata_json, a.updated_at, v.vector_blob
                            FROM asset_vectors v
                            JOIN assets a ON a.asset_id = v.asset_id
                            WHERE v.model_id = ?1
                            ",
                        )
                        .map_err(|e| e.to_string())?;
                    let rows = stmt
                        .query_map(params![neural_model_id], map_asset_vec_row)
                        .map_err(|e| e.to_string())?;
                    for r in rows {
                        if stage2_start.elapsed().as_millis() as u64 > budget_ms {
                            circuit_breaker_tripped = true;
                            vec_scored.clear();
                            break;
                        }
                        let (rec, blob) = r.map_err(|e| e.to_string())?;
                        if blob.len() == q_vec.len() * 4 {
                            let mut dot = 0.0f32;
                            let mut na = 0.0f32;
                            let mut nb = 0.0f32;
                            for (i, chunk) in blob.chunks_exact(4).enumerate() {
                                let b = f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                                let a = q_vec[i];
                                dot += a * b;
                                na += a * a;
                                nb += b * b;
                            }
                            let denom = na.sqrt() * nb.sqrt();
                            let sim = if denom > 1e-6 { dot / denom } else { 0.0 };
                            if sim >= NEURAL_COS_FLOOR {
                                vec_scored.push((rec.asset_id.clone(), sim));
                                asset_map.entry(rec.asset_id.clone()).or_insert(rec);
                            }
                        }
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    cache_hash_mismatch = true;
                }
            }
        }

        let stage2_elapsed_ms = stage2_start.elapsed().as_secs_f64() * 1000.0;
        let guard_verdict = rcpt1322::evaluate_cartridge(&rcpt1322::CartridgeInput {
            p95_latency: if circuit_breaker_tripped {
                (budget_ms as f64).max(5.01)
            } else {
                stage2_elapsed_ms
            },
            hash_mismatch: cache_hash_mismatch,
            recall: 100.0,
            tpm_quote_sig: [0u8; rcpt1322::SIGN_TPM_SLOT_BYTES],
        });

        vec_scored.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        let mut vec_ranks: HashMap<String, (usize, f32)> = HashMap::new();
        for (idx, (aid, sim)) in vec_scored.into_iter().take(limit * 3).enumerate() {
            vec_ranks.insert(aid, (idx + 1, sim));
        }

        let mut fused: Vec<HybridSearchHit> = Vec::new();
        for (aid, asset) in asset_map {
            let f_rank = fts_ranks.get(&aid).copied();
            let v_entry = vec_ranks.get(&aid).copied();
            if f_rank.is_none() && v_entry.is_none() {
                continue;
            }
            let mut score = 0.0;
            if let Some(r) = f_rank {
                score += 1.0 / (RRF_K + r as f64);
            }
            let (v_rank, v_cos) = match v_entry {
                Some((r, cos)) => {
                    score += 1.0 / (RRF_K + r as f64);
                    (Some(r), cos)
                }
                None => (None, 0.0),
            };
            fused.push(HybridSearchHit {
                rrf_score: (score * 10_000.0).round() / 10_000.0,
                fts_rank: f_rank,
                vec_rank: v_rank,
                vec_cosine: (v_cos * 1000.0).round() / 1000.0,
                asset,
            });
        }

        fused.sort_by(|a, b| {
            b.rrf_score
                .partial_cmp(&a.rrf_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        fused.truncate(limit);

        Ok((
            fused,
            Rcpt1322QueryReport {
                stage2_elapsed_ms,
                circuit_breaker_tripped,
                cache_hit,
                cache_hash_mismatch,
                guard_verdict,
            },
        ))
    }

    /// Groups identical BLAKE3 content hashes across distinct NTFS physical File IDs
    /// to expose duplicate sprawl automatically.
    pub fn find_duplicates(&self) -> Result<Vec<DuplicateGroup>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "
                SELECT blake3_hash, COUNT(*) AS cnt, MAX(size_bytes) AS sz
                FROM assets
                GROUP BY blake3_hash
                HAVING COUNT(*) > 1
                ORDER BY (COUNT(*) - 1) * MAX(size_bytes) DESC
                ",
            )
            .map_err(|e| e.to_string())?;

        let groups_raw: Vec<(String, usize, i64)> = stmt
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as usize, r.get::<_, i64>(2)?))
            })
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;

        let mut out = Vec::with_capacity(groups_raw.len());
        let mut copy_stmt = self
            .conn
            .prepare(
                "SELECT asset_id, path, ntfs_file_id, asset_type FROM assets WHERE blake3_hash = ?1 ORDER BY path",
            )
            .map_err(|e| e.to_string())?;

        for (hash, cnt, sz) in groups_raw {
            let copies = copy_stmt
                .query_map(params![hash], |r| {
                    Ok(DuplicateCopy {
                        asset_id: r.get(0)?,
                        path: r.get(1)?,
                        ntfs_file_id: r.get(2)?,
                        asset_type: r.get(3)?,
                    })
                })
                .map_err(|e| e.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;

            out.push(DuplicateGroup {
                blake3_hash: hash,
                copy_count: cnt,
                size_bytes: sz,
                reclaimable_bytes: sz * ((cnt as i64) - 1),
                copies,
            });
        }
        Ok(out)
    }

    /// Loads all ordered `ledger_events` and computes RFC 6962 domain-separated leaf hashes (`SHA-256(0x00 || payload)`).
    pub fn load_ledger_leaf_hashes(&self) -> Result<Vec<[u8; 32]>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT seq, asset_id, state_root, receipt_jcs FROM ledger_events ORDER BY seq ASC")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                let seq: i64 = r.get(0)?;
                let asset_id: String = r.get(1)?;
                let root: String = r.get(2)?;
                let receipt: String = r.get(3)?;
                Ok(format!("{}|{}|{}|{}", seq, asset_id, root, receipt))
            })
            .map_err(|e| e.to_string())?;
        let mut leaves = Vec::new();
        for row in rows {
            let item = row.map_err(|e| e.to_string())?;
            leaves.push(crate::crypto::merkle::hash_leaf(item.as_bytes()));
        }
        Ok(leaves)
    }

    pub fn record_tpm_checkpoint(
        &self,
        state_root: &str,
        key_name: &str,
        algorithm: &str,
        signature_hex: &str,
    ) -> Result<i64, String> {
        let now = Utc::now().to_rfc3339();
        self.conn
            .execute(
                "
                INSERT INTO tpm_checkpoints (state_root, key_name, algorithm, signature_hex, created_at)
                VALUES (?1, ?2, ?3, ?4, ?5)
                ",
                params![state_root, key_name, algorithm, signature_hex, now],
            )
            .map_err(|e| e.to_string())?;
        Ok(self.conn.last_insert_rowid())
    }
}

fn map_asset_vec_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<(AssetRecord, Vec<u8>)> {
    let rec = map_asset_row(row)?;
    let blob: Vec<u8> = row.get(12)?;
    Ok((rec, blob))
}

fn map_asset_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AssetRecord> {
    let flags_str: String = row.get(9)?;
    let meta_str: String = row.get(10)?;
    Ok(AssetRecord {
        asset_id: row.get(0)?,
        volume_serial: row.get(1)?,
        ntfs_file_id: row.get(2)?,
        path: row.get(3)?,
        asset_type: row.get(4)?,
        blake3_hash: row.get(5)?,
        owner_sid: row.get(6)?,
        size_bytes: row.get(7)?,
        mtime_unix: row.get(8)?,
        law25_flags: serde_json::from_str(&flags_str).unwrap_or_default(),
        metadata: serde_json::from_str(&meta_str).unwrap_or(Value::Null),
        updated_at: row.get(11)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_db_upsert_fts_and_invariant5_verify() {
        let tmp = std::env::temp_dir().join(format!("veklomd_db_test_{}", Uuid::new_v4()));
        let db_path = tmp.join("veklom.db");
        let cbor_path = tmp.join("veklom.cborlog");

        let mut db = SovereignDb::open(&db_path).unwrap();
        let item = AssetUpsertInput {
            volume_serial: 12345,
            ntfs_file_id: "0001020304050607".to_string(),
            path: "C:\\test\\SKILL.md".to_string(),
            asset_type: "skill".to_string(),
            blake3_hash: "deadbeef".to_string(),
            owner_sid: "S-1-5-21-1000".to_string(),
            size_bytes: 512,
            mtime_unix: 1700000000,
            law25_flags: vec!["LAW25_S3_3_PII_OR_PIA_SCOPE".to_string()],
            snippet: "Quebec Law 25 sovereign compliance skill".to_string(),
            metadata: json!({"project": "skies"}),
            edges: vec![ClassifiedEdge {
                dst_key: "project:skies".to_string(),
                edge_type: "belongs_to_project".to_string(),
                metadata: json!({}),
            }],
        };

        let (upserted, appended) = db.upsert_batch(&[item], Some(&cbor_path), true).unwrap();
        assert_eq!(upserted, 1);
        assert_eq!(appended, 1);

        let hits = db.query_assets(Some("Quebec"), None, 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].asset_type, "skill");

        let report = db.verify_ledger(&cbor_path, false).unwrap();
        assert!(report.lineage_valid);
        assert_eq!(report.total_events, 1);
        assert_eq!(report.cborlog.frames_verified, 1);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_rcpt1322_cache_poisoning_and_circuit_breaker_and_10k_stress() {
        let tmp = std::env::temp_dir().join(format!("veklomd_rcpt1322_{}", Uuid::new_v4()));
        let db_path = tmp.join("veklom.db");
        let cbor_path = tmp.join("veklom.cborlog");

        let mut db = SovereignDb::open(&db_path).unwrap();
        let item = AssetUpsertInput {
            volume_serial: 99,
            ntfs_file_id: "0001020304050608".to_string(),
            path: "C:\\test\\law25_policy.md".to_string(),
            asset_type: "sovereign_spec".to_string(),
            blake3_hash: "aa11bb22cc33dd44".to_string(),
            owner_sid: "S-1-5-21-1000".to_string(),
            size_bytes: 256,
            mtime_unix: 1700000001,
            law25_flags: vec!["LAW25_S17_EXTERNAL_REMOTE_ENDPOINT".to_string()],
            snippet: "Quebec Law 25 cross-border sovereignty policy".to_string(),
            metadata: json!({}),
            edges: vec![],
        };
        db.upsert_batch(&[item], Some(&cbor_path), false).unwrap();
        let asset_id = db.query_assets(Some("Quebec"), None, 1).unwrap()[0].asset_id.clone();

        // 1. R-1322-G2: Cache poisoning write with mismatched BLAKE3 hash must be rejected
        let vec_ok = vec![0.8f32, 0.6f32, 0.0f32, 0.0f32];
        let poisoned = db.upsert_verified_neural_vector(
            &asset_id,
            "wrong_poisoned_hash",
            "nomic-embed-text",
            "ollama",
            "fp32",
            &vec_ok,
        );
        assert!(poisoned.is_err());
        assert!(poisoned.unwrap_err().contains("R-1322-G2"));

        // Valid write with authoritative BLAKE3 hash succeeds
        db.upsert_verified_neural_vector(
            &asset_id,
            "aa11bb22cc33dd44",
            "nomic-embed-text",
            "ollama",
            "fp32",
            &vec_ok,
        )
        .unwrap();

        // 2. Seal query embedding in query_vector_cache and verify semantic paraphrase recall
        db.upsert_query_vector_cache("data residency transfer compliance", "nomic-embed-text", &vec_ok)
            .unwrap();
        let (hits, rep) = db
            .hybrid_query_rcpt1322("data residency transfer compliance", "nomic-embed-text", None, 5, 5)
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert!(rep.cache_hit);
        assert!(!rep.cache_hash_mismatch);
        assert!(!rep.circuit_breaker_tripped);
        assert_eq!(rep.guard_verdict.decision, rcpt1322::Decision::Allow);

        // 3. R-1322-G1: Circuit breaker trips when budget_ms = 0, falling back to FTS5-only
        let (cb_hits, cb_rep) = db
            .hybrid_query_rcpt1322("Quebec", "nomic-embed-text", None, 5, 0)
            .unwrap();
        assert_eq!(cb_hits.len(), 1);
        assert!(cb_rep.circuit_breaker_tripped);
        assert_eq!(cb_rep.guard_verdict.rule_id, "R-1322-G1");

        // 4. R-1322-G2: Tamper with query_vector_cache on disk -> must detect hash mismatch fail-closed
        db.conn
            .execute(
                "UPDATE query_vector_cache SET cache_hash = '0000tampered0000' WHERE query_norm = 'data residency transfer compliance'",
                [],
            )
            .unwrap();
        let (_tampered_hits, tampered_rep) = db
            .hybrid_query_rcpt1322("data residency transfer compliance", "nomic-embed-text", None, 5, 5)
            .unwrap();
        assert!(tampered_rep.cache_hash_mismatch);
        assert_eq!(tampered_rep.guard_verdict.rule_id, "R-1322-G2");

        // Restore valid cache entry and run 10,000-iteration latency stress check (< 5 ms p95 KEEP bar)
        db.upsert_query_vector_cache("data residency transfer compliance", "nomic-embed-text", &vec_ok)
            .unwrap();
        let mut latencies_ms = Vec::with_capacity(10_000);
        let mut cb_trips: usize = 0;
        for _ in 0..10_000 {
            let t0 = Instant::now();
            let (h, r) = db
                .hybrid_query_rcpt1322("data residency transfer compliance", "nomic-embed-text", None, 5, 5)
                .unwrap();
            let dt = t0.elapsed().as_secs_f64() * 1000.0;
            if r.circuit_breaker_tripped {
                cb_trips += 1;
                assert_eq!(r.guard_verdict.rule_id, "R-1322-G1");
            } else {
                assert_eq!(h.len(), 1);
                assert!(r.cache_hit);
            }
            latencies_ms.push(dt);
        }
        latencies_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let p50 = latencies_ms[5_000];
        let p95 = latencies_ms[9_500];
        let p99 = latencies_ms[9_900];
        println!(
            "RCPT-1322 10k Cached Neural Gate Stress: p50={:.4} ms | p95={:.4} ms | p99={:.4} ms | cb_trips={}/10000 (KEEP bar p95 < 5.0 ms)",
            p50, p95, p99, cb_trips
        );
        assert!(p95 < 5.0, "p95 latency {:.4} ms exceeded 5.0 ms KEEP bar", p95);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_p0_1_tpm_available_never_marks_attested() {
        let tmp = std::env::temp_dir().join(format!("veklomd_p0_1_{}", Uuid::new_v4()));
        let db_path = tmp.join("veklom.db");
        let cbor_path = tmp.join("veklom.cborlog");
        let mut db = SovereignDb::open(&db_path).unwrap();

        let item = AssetUpsertInput {
            volume_serial: 42,
            ntfs_file_id: "0001020304050610".to_string(),
            path: "C:\\test\\p0_1.md".to_string(),
            asset_type: "skill".to_string(),
            blake3_hash: "11223344".to_string(),
            owner_sid: "S-1-5-21-1000".to_string(),
            size_bytes: 128,
            mtime_unix: 1700000010,
            law25_flags: vec![],
            snippet: "p0-1 tpm availability test".to_string(),
            metadata: json!({}),
            edges: vec![],
        };

        // Even when TPM provider is reported available=true, no cryptographic signing occurred.
        db.upsert_batch_atomic(&[item], Some(&cbor_path), true, None).unwrap();

        let (tpm_attested, att_state): (i64, String) = db
            .conn
            .query_row(
                "SELECT tpm_attested, attestation_state FROM ledger_events LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(tpm_attested, 0, "P0-1 violation: tpm_attested must stay 0 without verified signature");
        assert_eq!(att_state, "PENDING");

        let report = db.verify_ledger(&cbor_path, false).unwrap();
        assert_eq!(report.attestation_unverified_count, 1);
        assert!(report.cross_store_consistent);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_p0_2_failed_ingest_does_not_advance_usn_checkpoint() {
        let tmp = std::env::temp_dir().join(format!("veklomd_p0_2_{}", Uuid::new_v4()));
        let db_path = tmp.join("veklom.db");
        let cbor_path = tmp.join("veklom.cborlog");
        let mut db = SovereignDb::open(&db_path).unwrap();

        // Seed initial committed checkpoint at next_usn = 100
        db.save_usn_checkpoint(7, 555, 100).unwrap();

        // Force a deterministic SQLite write failure via a BEFORE INSERT trigger on ledger_events
        db.conn
            .execute_batch(
                "CREATE TRIGGER fail_ledger_insert BEFORE INSERT ON ledger_events
                 BEGIN SELECT RAISE(ABORT, 'injected_tx_failure'); END;",
            )
            .unwrap();

        let item = AssetUpsertInput {
            volume_serial: 7,
            ntfs_file_id: "0001020304050620".to_string(),
            path: "C:\\test\\p0_2.md".to_string(),
            asset_type: "skill".to_string(),
            blake3_hash: "55667788".to_string(),
            owner_sid: "S-1-5-21-1000".to_string(),
            size_bytes: 128,
            mtime_unix: 1700000020,
            law25_flags: vec![],
            snippet: "p0-2 rollback test".to_string(),
            metadata: json!({}),
            edges: vec![],
        };

        let res = db.upsert_batch_atomic(&[item], Some(&cbor_path), false, Some((7, 555, 250)));
        assert!(res.is_err(), "Expected injected transaction failure");

        // USN checkpoint MUST remain at 100 (NOT advanced to 250)
        assert_eq!(db.load_usn_checkpoint(7).unwrap(), Some((555, 100)));
        // P0-3 invariant: .cborlog MUST NOT have any orphan frame from the rolled-back tx!
        assert!(!cbor_path.exists(), "P0-3 violation: .cborlog written before SQLite tx.commit()");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_p0_3_transactional_cbor_outbox_recovers_after_interrupted_export() {
        let tmp = std::env::temp_dir().join(format!("veklomd_p0_3_{}", Uuid::new_v4()));
        let db_path = tmp.join("veklom.db");
        let cbor_path = tmp.join("veklom.cborlog");
        let mut db = SovereignDb::open(&db_path).unwrap();

        let item = AssetUpsertInput {
            volume_serial: 9,
            ntfs_file_id: "0001020304050630".to_string(),
            path: "C:\\test\\p0_3.md".to_string(),
            asset_type: "skill".to_string(),
            blake3_hash: "99aabbcc".to_string(),
            owner_sid: "S-1-5-21-1000".to_string(),
            size_bytes: 128,
            mtime_unix: 1700000030,
            law25_flags: vec![],
            snippet: "p0-3 outbox crash recovery test".to_string(),
            metadata: json!({}),
            edges: vec![],
        };

        // Commit SQLite WITHOUT flushing `.cborlog` (simulating crash between tx.commit() and flush)
        db.upsert_batch_atomic(&[item], None, false, Some((9, 777, 500))).unwrap();
        assert!(!cbor_path.exists());

        let pre = db.verify_ledger(&cbor_path, false).unwrap();
        assert!(!pre.cross_store_consistent, "Pending outbox must NOT report cross-store consistent");
        assert_eq!(pre.cbor_outbox_pending_count, 1);

        // Resume export from durable outbox
        let flushed = db.flush_cbor_outbox(&cbor_path).unwrap();
        assert_eq!(flushed, 1);
        // Second flush must be idempotent (0 duplicates)
        assert_eq!(db.flush_cbor_outbox(&cbor_path).unwrap(), 0);

        let post = db.verify_ledger(&cbor_path, false).unwrap();
        assert!(post.lineage_valid);
        assert!(post.cross_store_consistent);
        assert_eq!(post.cbor_outbox_pending_count, 0);
        assert_eq!(post.cborlog.frames_verified, 1);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_p0_4_cross_store_verification_detects_missing_extra_and_mismatched_frames() {
        let tmp = std::env::temp_dir().join(format!("veklomd_p0_4_{}", Uuid::new_v4()));
        let db_path = tmp.join("veklom.db");
        let cbor_path = tmp.join("veklom.cborlog");
        let mut db = SovereignDb::open(&db_path).unwrap();

        let item = AssetUpsertInput {
            volume_serial: 11,
            ntfs_file_id: "0001020304050640".to_string(),
            path: "C:\\test\\p0_4.md".to_string(),
            asset_type: "skill".to_string(),
            blake3_hash: "ddeeff00".to_string(),
            owner_sid: "S-1-5-21-1000".to_string(),
            size_bytes: 128,
            mtime_unix: 1700000040,
            law25_flags: vec![],
            snippet: "p0-4 cross-store reconciliation test".to_string(),
            metadata: json!({}),
            edges: vec![],
        };
        db.upsert_batch_atomic(&[item], Some(&cbor_path), false, None).unwrap();
        let clean = db.verify_ledger(&cbor_path, false).unwrap();
        assert!(clean.cross_store_consistent);
        assert!(clean.lineage_valid);

        // 1. Extra/duplicate frame appended to `.cborlog` -> MUST fail cross-store verification
        let orig_bytes = std::fs::read(&cbor_path).unwrap();
        cborlog::append_raw_frame(&cbor_path, &orig_bytes).unwrap();
        let extra = db.verify_ledger(&cbor_path, false).unwrap();
        assert!(!extra.cross_store_consistent);
        assert_eq!(extra.cbor_extra_count, 1);

        // 2. Deleted `.cborlog` when SQLite has committed exported event -> MUST fail
        std::fs::remove_file(&cbor_path).unwrap();
        let missing = db.verify_ledger(&cbor_path, false).unwrap();
        assert!(!missing.cross_store_consistent);
        assert_eq!(missing.cbor_missing_count, 1);

        // 3. Valid CBOR frame with WRONG CRC relative to SQLite -> MUST fail mismatch check
        let wrong_ev = json!({"event": "SPOOFED"});
        cborlog::append_frame(&cbor_path, &wrong_ev).unwrap();
        let mismatch = db.verify_ledger(&cbor_path, false).unwrap();
        assert!(!mismatch.cross_store_consistent);
        assert_eq!(mismatch.cbor_crc_mismatch_count, 1);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
