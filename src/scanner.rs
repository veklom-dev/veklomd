use crate::classifier;
use crate::crypto::lineage;
use crate::db::{AssetUpsertInput, SovereignDb};
use crate::win32::ntfs;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize)]
pub struct ScanSummary {
    pub root: String,
    pub dry_run: bool,
    pub dirs_scanned: usize,
    pub assets_discovered: usize,
    pub ledger_events_appended: usize,
    pub elapsed_ms: u128,
    pub tpm_cng_ready: bool,
    pub usn_journal_available: bool,
    pub sample_paths: Vec<String>,
}

const BATCH_SIZE: usize = 100;

/// Returns the default Windows AI/dev control-plane roots (closing the %APPDATA% & dot-folder
/// blind spot that Windows Search excludes by default) filtered to paths that exist on disk.
pub fn default_control_plane_roots() -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        let base = PathBuf::from(appdata);
        candidates.push(base.join("Claude"));
        candidates.push(base.join("Code").join("User"));
        candidates.push(base.join("Cursor").join("User"));
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let home = PathBuf::from(profile);
        candidates.push(home.join(".gemini").join("config"));
        candidates.push(home.join(".copilot"));
        candidates.push(home.join(".ollama"));
        candidates.push(home.join(".cursor"));
        candidates.push(home.join(".claude"));
        candidates.push(home.join("skiesbyveklom"));
        candidates.push(home.join("Downloads"));
    }
    candidates.into_iter().filter(|p| p.exists()).collect()
}

pub fn scan_directory(
    root: &Path,
    db: Option<&mut SovereignDb>,
    cborlog_path: Option<&Path>,
    dry_run: bool,
) -> Result<ScanSummary, String> {
    let start = Instant::now();
    let tpm = ntfs::probe_tpm_cng();
    let usn = ntfs::probe_usn_journal('C');

    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    let mut dirs_scanned = 0usize;
    let mut assets_discovered = 0usize;
    let mut ledger_events_appended = 0usize;
    let mut batch: Vec<AssetUpsertInput> = Vec::with_capacity(BATCH_SIZE);
    let mut sample_paths: Vec<String> = Vec::new();

    let mut db_opt = db;

    while let Some(dir) = stack.pop() {
        dirs_scanned += 1;
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };

        for entry in entries.flatten() {
            let path = entry.path();
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };

            // Avoid symlink/junction cycles
            if ft.is_symlink() {
                continue;
            }

            if ft.is_dir() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if classifier::should_skip_dir(name) {
                        continue;
                    }
                }
                stack.push(path);
                continue;
            }

            if !ft.is_file() {
                continue;
            }

            let Some(cls) = classifier::classify_path(&path) else {
                continue;
            };

            let meta = match fs::metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };

            let size_bytes = meta.len();
            let mtime_unix = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);

            let blake3_hash = match lineage::blake3_file(&path) {
                Ok(h) => h,
                Err(_) => continue,
            };

            let file_id = ntfs::get_ntfs_file_id(&path);
            let owner_sid = ntfs::get_file_owner_sid(&path);
            let path_str = path.to_string_lossy().into_owned();

            if sample_paths.len() < 15 {
                sample_paths.push(path_str.clone());
            }

            assets_discovered += 1;

            if !dry_run {
                batch.push(AssetUpsertInput {
                    volume_serial: file_id.volume_serial,
                    ntfs_file_id: if file_id.available {
                        file_id.file_id_hex
                    } else {
                        "UNAVAILABLE".to_string()
                    },
                    path: path_str,
                    asset_type: cls.asset_type,
                    blake3_hash,
                    owner_sid,
                    size_bytes,
                    mtime_unix,
                    law25_flags: cls.law25_flags,
                    snippet: cls.snippet,
                    metadata: cls.metadata,
                    edges: cls.edges,
                });

                if batch.len() >= BATCH_SIZE {
                    if let Some(ref mut database) = db_opt {
                        let (_, appended) =
                            database.upsert_batch(&batch, cborlog_path, tpm.provider_available)?;
                        ledger_events_appended += appended;
                    }
                    batch.clear();
                }
            }
        }
    }

    if !dry_run && !batch.is_empty() {
        if let Some(ref mut database) = db_opt {
            // P0-2: Pass USN checkpoint into the atomic SQLite transaction (never outside, never swallowed).
            let usn_ckpt = if usn.available {
                if let (Some(jid), Some(next_usn)) = (usn.journal_id, usn.next_usn) {
                    Some((0u64, jid, next_usn))
                } else {
                    None
                }
            } else {
                None
            };
            let (_, appended) = database.upsert_batch_atomic(
                &batch,
                cborlog_path,
                tpm.provider_available,
                usn_ckpt,
            )?;
            ledger_events_appended += appended;
        }
    }

    Ok(ScanSummary {
        root: root.to_string_lossy().into_owned(),
        dry_run,
        dirs_scanned,
        assets_discovered,
        ledger_events_appended,
        elapsed_ms: start.elapsed().as_millis(),
        tpm_cng_ready: tpm.provider_available,
        usn_journal_available: usn.available,
        sample_paths,
    })
}

/// Incrementally classifies, BLAKE3-hashes, and commits ONLY the specific file paths
/// resolved from an unprivileged NTFS USN Journal delta (zero full-tree rescan!).
pub fn ingest_usn_delta_paths(
    paths: &[String],
    scope_prefix: Option<&Path>,
    db: &mut SovereignDb,
    cborlog_path: Option<&Path>,
) -> Result<(usize, usize), String> {
    let tpm = ntfs::probe_tpm_cng();
    let prefix_lower = scope_prefix.map(|p| p.to_string_lossy().to_ascii_lowercase());
    let mut batch: Vec<AssetUpsertInput> = Vec::new();

    for p_str in paths {
        if let Some(ref pfx) = prefix_lower {
            if !p_str.to_ascii_lowercase().starts_with(pfx) {
                continue;
            }
        }
        let path = Path::new(p_str);
        if !path.is_file() {
            continue;
        }
        let Some(cls) = classifier::classify_path(path) else {
            continue;
        };
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let blake3_hash = match lineage::blake3_file(path) {
            Ok(h) => h,
            Err(_) => continue,
        };
        let file_id = ntfs::get_ntfs_file_id(path);
        let owner_sid = ntfs::get_file_owner_sid(path);
        let mtime_unix = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        batch.push(AssetUpsertInput {
            volume_serial: file_id.volume_serial,
            ntfs_file_id: if file_id.available {
                file_id.file_id_hex
            } else {
                "UNAVAILABLE".to_string()
            },
            path: p_str.clone(),
            asset_type: cls.asset_type,
            blake3_hash,
            owner_sid,
            size_bytes: meta.len(),
            mtime_unix,
            law25_flags: cls.law25_flags,
            snippet: cls.snippet,
            metadata: cls.metadata,
            edges: cls.edges,
        });
    }

    if batch.is_empty() {
        return Ok((0, 0));
    }
    db.upsert_batch(&batch, cborlog_path, tpm.provider_available)
}
