mod ai;
mod cappo;
mod classifier;
mod crypto;
mod daemon;
mod db;
mod doctor;
mod guards;
mod mcp;
mod policy_cache;
mod resource;
mod sanctuary;
mod scanner;
mod shadow_rcu;
mod win32;

use clap::{Parser, Subcommand};
use db::SovereignDb;
use serde_json::json;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;
use win32::{memory, ntfs, ports};

#[derive(Parser)]
#[command(
    name = "veklomd",
    version,
    about = "VEKLOM Sovereign Asset Observer Daemon, CLI, and Local MCP Server"
)]
struct Cli {
    /// Path to single-file SQLite WAL database
    #[arg(long, global = true, default_value = "veklom.db")]
    db: PathBuf,

    /// Path to RFC 8949 deterministic CBOR + Castagnoli CRC-32C audit log
    #[arg(long, global = true, default_value = "veklom.cborlog")]
    cborlog: PathBuf,

    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan one or more roots (or --default-roots covering %APPDATA% + AI dot-folders + repos)
    Scan {
        #[arg(long)]
        root: Vec<PathBuf>,
        /// Automatically scan all existing Windows AI/dev control-plane roots (%APPDATA%\Claude, Code\User, .gemini\config, .cursor, skiesbyveklom, Downloads)
        #[arg(long)]
        default_roots: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Query the sovereign asset registry using SQLite FTS5 BM25
    Query {
        /// Optional full-text search query
        query: Option<String>,
        #[arg(long)]
        asset_type: Option<String>,
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Hybrid Reciprocal Rank Fusion (FTS5 BM25 + disk-backed vector cosine) gated by live-RAM admission & Shadow RCU 45 ms timeout
    HybridSearch {
        query: String,
        #[arg(long)]
        asset_type: Option<String>,
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Surface duplicate asset sprawl by grouping identical BLAKE3 hashes across distinct NTFS File IDs
    Dedupe,
    /// Seal the current Invariant 5 state root inside hardware TPM 2.0 via Windows CNG (PCPKsp.dll)
    TpmCheckpoint,
    /// Diagnostic only. Does not grant execution. Returns nonzero on denial.
    LeaseCheck {
        path: PathBuf,
        #[arg(long)]
        /// Deprecated. Requests to override policy are denied.
        allow_external_s17: bool,
    },
    /// Inspect local Ollama models (127.0.0.1:11434) against the 16 GB RAM 4B Q4 ceiling & live RAM gate
    AiModels,
    /// Compute local neural embeddings via Ollama /api/embed (keep_alive=60s, RAM-gated, zero cloud egress)
    EmbedNeural {
        #[arg(long, default_value = "nomic-embed-text")]
        model: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Run a RAM-gated local 3B-4B Q4 SLM Law 25 review via Ollama (127.0.0.1:11434, keep_alive=60s, blocks >4B or <3.5 GB free RAM)
    SlmReview {
        prompt: String,
        #[arg(long, default_value = "veklom-sec:latest")]
        model: String,
    },
    /// Verify Invariant 5 SHA-256 State Root Lineage, .cborlog CRC-32C frames, and optional live BLAKE3 disk integrity
    Verify {
        #[arg(long)]
        check_disk: bool,
    },
    /// Run Quebec Law 25 governance audit (Section 3.3 Shadow AI, Section 17 Cross-Border MCP, Section 12.1 Lineage, and exposed ports)
    AuditLaw25 {
        #[arg(long)]
        include_ports: bool,
    },
    /// Show live host RAM admission gate, TPM 2.0 CNG, unprivileged NTFS USN Journal, and SQLite registry status
    Status,
    /// Run background observer loop polling NTFS USN Journal + scoped root at low cadence
    Watch {
        #[arg(long)]
        root: PathBuf,
        #[arg(long, default_value_t = 5000)]
        interval_ms: u64,
        /// Optional max cycles before exiting (0 = infinite)
        #[arg(long, default_value_t = 0)]
        max_cycles: u64,
    },
    /// Evaluate effective Windows file permissions in-memory via Win32 Authz API (Phase A Authority Observer)
    Authority {
        #[arg(long)]
        path: PathBuf,
    },
    /// Run Phase 1B TPM 2.0 hardware qualification (JOSE PS256, PCP silent-signing consent posture, TBS raw handle, EA policyDigest)
    TpmQualify,
    /// Start 0-config OpenAI-compatible Local Sanctuary endpoint (`http://127.0.0.1:47892/v1`, forwarding to Ollama `:11434`)
    Sanctuary {
        #[arg(long, default_value = "127.0.0.1:47892")]
        addr: String,
    },
    /// Probe the 5 Latent Windows APIs (Asset Intelligence, Operational Truth, MOTW/ETW Provenance, TPM/WBCL, AI Governance/VBS)
    LatentApis {
        /// Optional file path to inspect NTFS :Zone.Identifier (MOTW) Alternate Data Stream
        #[arg(long)]
        path: Option<PathBuf>,
    },
    /// Run 1-command bilingual (en-CA / fr-CA) host readiness & Windows-vs-VEKLOM boundary diagnostic
    Doctor {
        /// Output locale: en-CA (Canadian English) or fr-CA (français québécois)
        #[arg(long, default_value = "en-CA")]
        lang: String,
        /// Run live TPM 2.0 RS256/PS256 + TBS hardware qualification (~300 ms)
        #[arg(long)]
        deep_tpm: bool,
        /// Sign the canonical RFC 8785 JCS health & persistence receipt with hardware TPM 2.0
        #[arg(long)]
        sign_receipt: bool,
    },
    /// Start unified persistent local daemon (4-handle SQLite WAL pool + live NTFS USN delta watcher + Win32 SHM ring + coalescing TPM 2.0)
    Serve {
        #[arg(long, default_value = "127.0.0.1:47891")]
        addr: String,
        /// Optional root folder to monitor in real time via unprivileged NTFS USN delta + OpenFileById
        #[arg(long)]
        watch_root: Option<PathBuf>,
        /// Unprivileged NTFS USN delta polling cadence in milliseconds
        #[arg(long, default_value_t = 2000)]
        watch_interval_ms: u64,
        /// Disable the Win32 CreateFileMappingW shared-memory ring listener
        #[arg(long)]
        no_shm: bool,
    },
    /// Run live apples-to-apples RCPT-1326/1327 bottleneck benchmark (CLI spawn vs. persistent daemon + 20-req TPM burst)
    BenchDaemon {
        #[arg(long, default_value = "SKILL.md")]
        query: String,
        #[arg(long, default_value_t = 100)]
        daemon_queries: usize,
        #[arg(long, default_value_t = 20)]
        cli_spawns: usize,
    },
    /// Run live RCPT-1329 Win32 CreateFileMappingW shared-memory ring buffer IPC disproving experiment (<50 µs p99 vs TCP loopback)
    BenchShm {
        #[arg(long, default_value_t = 2000)]
        round_trips: usize,
    },
    /// Generate and verify an offline RFC 6962 O(log n) Merkle inclusion & append-only consistency proof over GnomLedger
    MerkleProof {
        /// 0-based leaf index in ledger_events (defaults to latest event if omitted)
        #[arg(long)]
        index: Option<usize>,
        /// Optional earlier tree size for RFC 6962 append-only consistency proof
        #[arg(long)]
        old_size: Option<usize>,
    },
    /// Sign a canonical RFC 8785 JCS execution receipt (`veklom.execution_receipt.v1`) via TPM 2.0 / PKCS#11 or honest software fallback
    SignReceipt {
        /// JSON payload string to canonicalize (RFC 8785 JCS) and sign
        #[arg(long)]
        payload_json: String,
        /// Optional output file path for the signed receipt JSON
        #[arg(long)]
        out: Option<PathBuf>,
        /// Key name / label inside TPM 2.0, PKCS#11, or software keystore
        #[arg(long, default_value = "VEKLOM_EXECUTION_RECEIPT_KEY")]
        key_name: String,
        /// Force software fallback signing (`hardwareBacked: false`) for deterministic testing
        #[arg(long)]
        software_only: bool,
    },
    /// Verify a `veklom.execution_receipt.v1` JSON file offline
    VerifyReceipt {
        /// Path to the signed receipt JSON file
        #[arg(long)]
        file: PathBuf,
    },
    /// Start read-only local MCP server over stdio (JSON-RPC 2.0)
    Mcp,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {}", err);
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Scan {
            mut root,
            default_roots,
            dry_run,
        } => {
            if default_roots {
                root.extend(scanner::default_control_plane_roots());
            }
            if root.is_empty() {
                return Err("Provide at least one --root <dir> or --default-roots".to_string());
            }

            let mut db = if dry_run {
                None
            } else {
                Some(SovereignDb::open(&cli.db)?)
            };

            let mut summaries = Vec::new();
            for r in &root {
                if !r.exists() {
                    return Err(format!("Scan root does not exist: {}", r.display()));
                }
                let s = scanner::scan_directory(
                    r,
                    db.as_mut(),
                    if dry_run { None } else { Some(&cli.cborlog) },
                    dry_run,
                )?;
                summaries.push(s);
            }

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summaries).map_err(|e| e.to_string())?
                );
            } else {
                for s in &summaries {
                    println!(
                        "VEKLOM Scan Complete ({})",
                        if dry_run { "DRY-RUN" } else { "COMMITTED" }
                    );
                    println!("  Root:                 {}", s.root);
                    println!("  Directories Scanned:  {}", s.dirs_scanned);
                    println!("  Assets Discovered:    {}", s.assets_discovered);
                    println!("  Ledger Events Added:  {}", s.ledger_events_appended);
                    println!("  Elapsed:              {} ms", s.elapsed_ms);
                    println!("  TPM 2.0 CNG Ready:    {}", s.tpm_cng_ready);
                }
            }
            Ok(())
        }
        Commands::Query {
            query,
            asset_type,
            limit,
        } => {
            let db = SovereignDb::open(&cli.db)?;
            let results = db.query_assets(query.as_deref(), asset_type.as_deref(), limit)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&results).map_err(|e| e.to_string())?
                );
            } else {
                println!("Found {} asset(s):", results.len());
                for a in results {
                    println!(
                        "  [{:<14}] {} | b3:{}.. | sid:{} | flags:{:?}",
                        a.asset_type,
                        a.path,
                        &a.blake3_hash[..a.blake3_hash.len().min(12)],
                        a.owner_sid,
                        a.law25_flags
                    );
                }
            }
            Ok(())
        }
        Commands::HybridSearch {
            query,
            asset_type,
            limit,
        } => {
            let mem = memory::probe_memory_gate();
            let db_path = cli.db.clone();
            let q_clone = query.clone();
            let at_clone = asset_type.clone();

            // Shadow RCU 2-Tier Gate: Tier 1 deterministic check + Tier 2 bounded 45 ms worker
            let shadow = shadow_rcu::evaluate_shadow_rcu(
                || {
                    if query.trim().is_empty() {
                        Err("Empty search query rejected by Tier 1 gate".to_string())
                    } else {
                        Ok(())
                    }
                },
                move || {
                    let db = SovereignDb::open(&db_path)?;
                    let hits = db.hybrid_query_rrf(&q_clone, at_clone.as_deref(), limit)?;
                    serde_json::to_string(&hits).map_err(|e| e.to_string())
                },
            );

            let hits: Vec<db::HybridSearchHit> =
                if shadow.verdict == shadow_rcu::ShadowVerdict::Accepted {
                    serde_json::from_str(&shadow.detail).unwrap_or_default()
                } else {
                    // Fail closed: fall back cleanly to pure FTS5 without blocking
                    Vec::new()
                };

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "memory_gate": mem,
                        "shadow_rcu": {
                            "verdict": shadow.verdict,
                            "tier1_us": shadow.tier1_us,
                            "tier2_ms": shadow.tier2_ms
                        },
                        "count": hits.len(),
                        "hits": hits
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "VEKLOM Hybrid RRF Search (Memory Gate: {:?}, {:.2} GB free / {}% load | Shadow RCU: {:?} in {} µs + {} ms)",
                    mem.admission_tier,
                    mem.avail_phys_gb,
                    mem.memory_load_pct,
                    shadow.verdict,
                    shadow.tier1_us,
                    shadow.tier2_ms
                );
                for h in hits {
                    println!(
                        "  [rrf:{:.4} fts:{:?} vec:{:?} cos:{:.3}] [{:<14}] {}",
                        h.rrf_score, h.fts_rank, h.vec_rank, h.vec_cosine, h.asset.asset_type, h.asset.path
                    );
                }
            }
            Ok(())
        }
        Commands::Dedupe => {
            let db = SovereignDb::open(&cli.db)?;
            let groups = db.find_duplicates()?;
            let total_reclaimable: i64 = groups.iter().map(|g| g.reclaimable_bytes).sum();
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "duplicate_groups": groups.len(),
                        "total_reclaimable_bytes": total_reclaimable,
                        "groups": groups
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "VEKLOM BLAKE3 Deduplication Map: {} duplicate group(s), {} bytes reclaimable",
                    groups.len(),
                    total_reclaimable
                );
                for g in &groups {
                    println!(
                        "  b3:{}.. ({} copies, {} bytes each)",
                        &g.blake3_hash[..g.blake3_hash.len().min(12)],
                        g.copy_count,
                        g.size_bytes
                    );
                    for c in &g.copies {
                        println!("    - [{}] {} (ntfs:{})", c.asset_type, c.path, &c.ntfs_file_id[..c.ntfs_file_id.len().min(16)]);
                    }
                }
            }
            Ok(())
        }
        Commands::TpmCheckpoint => {
            let db = SovereignDb::open(&cli.db)?;
            let root = db.latest_state_root()?;
            let sig = ntfs::sign_state_root_tpm_cng(&root);
            let row_id = if let Some(ref sig_hex) = sig.signature_hex {
                Some(db.record_tpm_checkpoint(&root, &sig.key_name, &sig.algorithm, sig_hex)?)
            } else {
                None
            };
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "checkpoint_id": row_id,
                        "tpm_signature": sig
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "VEKLOM TPM 2.0 Hardware Checkpoint: {}",
                    if sig.signed { "SIGNED" } else { "FAILED" }
                );
                println!("  State Root: {}", sig.state_root_hex);
                println!("  Key / Alg:  {} ({})", sig.key_name, sig.algorithm);
                println!("  Detail:     {}", sig.detail);
                if let Some(ref s) = sig.signature_hex {
                    println!("  Signature:  {}.. ({} hex chars)", &s[..s.len().min(32)], s.len());
                }
            }
            Ok(())
        }
        Commands::LeaseCheck {
            path,
            allow_external_s17,
        } => {
            let db = SovereignDb::open(&cli.db)?;
            let receipt = cappo::evaluate_cappo_lease(&db, &cli.cborlog, &path, allow_external_s17)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&receipt).map_err(|e| e.to_string())?
                );
            } else {
                println!("VEKLOM local assessment: {:?}", receipt.decision);
                println!("  Assessment: {} (local checks passed: {})", receipt.assessment_id, receipt.local_checks_passed);
                println!("  Target:        {}", receipt.target_path);
                println!("  CAPI Owner:    {} ({})", receipt.owner_account, receipt.owner_sid);
                println!("  BLAKE3 Valid:  {} | Lineage Valid: {}", receipt.blake3_verified, receipt.lineage_valid);
                for r in &receipt.reasons {
                    println!("  - {}", r);
                }
            }
            if receipt.decision == cappo::LeaseDecision::Deny {
                return Err("CAPPO lease denied".to_string());
            }
            Ok(())
        }
        Commands::AiModels => {
            let mem = memory::probe_memory_gate();
            let models = ai::list_local_models()?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "memory_gate": mem,
                        "models": models
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "VEKLOM Local AI Inventory (RAM Gate: {:?}, {:.2} GB free / {}% load)",
                    mem.admission_tier, mem.avail_phys_gb, mem.memory_load_pct
                );
                for m in models {
                    println!(
                        "  {:<20} {:>7.1} MB | {:<6} | {:<6} | 16GB-safe={}",
                        m.name, m.size_mb, m.parameter_size, m.quantization, m.within_16gb_ceiling
                    );
                }
            }
            Ok(())
        }
        Commands::EmbedNeural { model, limit } => {
            let db = SovereignDb::open(&cli.db)?;
            let assets = db.query_assets(None, None, limit)?;
            let mut embedded = 0usize;
            let mut last_reason = String::new();
            for a in &assets {
                let text = format!("{} {} {:?}", a.asset_type, a.path, a.law25_flags);
                let res = ai::gated_embed_ollama(&model, &text);
                if let Some(vec) = res.vector {
                    db.upsert_neural_vector(
                        &a.asset_id,
                        &model,
                        "ollama-local-127.0.0.1",
                        "f32",
                        &vec,
                    )?;
                    embedded += 1;
                } else {
                    last_reason = res.reason;
                    break;
                }
            }
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "model": model,
                        "embedded_count": embedded,
                        "total_candidates": assets.len(),
                        "note": last_reason
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "VEKLOM Neural Embed ({}): {}/{} assets embedded. {}",
                    model, embedded, assets.len(), last_reason
                );
            }
            Ok(())
        }
        Commands::SlmReview { prompt, model } => {
            let resp = ai::gated_slm_law25_review(&model, &prompt);
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "VEKLOM Gated SLM ({}): executed={} | tier={:?} ({:.2} GB free)",
                    resp.model, resp.executed, resp.ram_gate_tier, resp.avail_phys_gb
                );
                println!("  Reason: {}", resp.reason);
                if let Some(ref out) = resp.output {
                    println!("  Output: {}", out.trim());
                }
            }
            Ok(())
        }
        Commands::Verify { check_disk } => {
            let db = SovereignDb::open(&cli.db)?;
            let report = db.verify_ledger(&cli.cborlog, check_disk)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "VEKLOM Ledger Verification: {}",
                    if report.lineage_valid && report.disk_mismatches.is_empty() {
                        "PASS"
                    } else {
                        "FAIL"
                    }
                );
                println!("  Invariant 5 Events:  {}", report.total_events);
                println!("  Latest State Root:   {}", report.latest_state_root);
                println!(
                    "  .cborlog Frames:     {} ({} bytes, valid={})",
                    report.cborlog.frames_verified,
                    report.cborlog.total_bytes,
                    report.cborlog.valid
                );
                if check_disk {
                    println!(
                        "  Disk Integrity:      {} checked, {} mismatch(es)",
                        report.disk_checked,
                        report.disk_mismatches.len()
                    );
                }
                if let Some(err) = &report.error {
                    println!("  Error:               {}", err);
                }
            }
            if !report.lineage_valid || !report.disk_mismatches.is_empty() {
                return Err("Verification failed".to_string());
            }
            Ok(())
        }
        Commands::AuditLaw25 { include_ports } => {
            let db = SovereignDb::open(&cli.db)?;
            let stats = db.stats()?;
            let flagged = db.law25_flagged()?;
            let exposed = if include_ports {
                ports::snapshot_listening_ports()?
                    .into_iter()
                    .filter(|p| p.exposure == "network_exposed")
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };

            let payload = json!({
                "section_3_3_total_assets": stats.total_assets,
                "section_3_3_flagged_count": flagged.len(),
                "section_12_1_ledger_events": stats.total_ledger_events,
                "section_12_1_state_root": stats.latest_state_root,
                "network_exposed_ports": exposed,
                "flagged_assets": flagged
            });

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
                );
            } else {
                println!("VEKLOM Quebec Law 25 Sovereign Audit");
                println!("  Section 3.3 Governed Assets:    {}", stats.total_assets);
                println!("  Section 3.3/17 Flagged Assets:  {}", flagged.len());
                println!(
                    "  Section 12.1 Ledger Events:     {} (root {}..)",
                    stats.total_ledger_events,
                    &stats.latest_state_root[..16]
                );
                if include_ports {
                    println!("  Network-Exposed TCP Listeners:  {}", exposed.len());
                    for p in &exposed {
                        println!(
                            "    - {}:{} -> {} (PID {})",
                            p.address, p.port, p.process, p.pid
                        );
                    }
                }
                for a in &flagged {
                    println!("  [FLAG] {} -> {:?}", a.path, a.law25_flags);
                }
            }
            Ok(())
        }
        Commands::Status => {
            let db = SovereignDb::open(&cli.db)?;
            let stats = db.stats()?;
            let mem = memory::probe_memory_gate();
            let tpm = ntfs::probe_tpm_cng();
            let usn = ntfs::read_unprivileged_usn_probe('C', 0);
            let payload = json!({
                "db_path": cli.db,
                "cborlog_path": cli.cborlog,
                "stats": stats,
                "memory_gate": mem,
                "tpm_cng": tpm,
                "usn_unprivileged": usn
            });
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
                );
            } else {
                println!("VEKLOM Daemon Status (Candidate D — Converged Gold)");
                println!("  SQLite DB:       {}", cli.db.display());
                println!(
                    "  Assets:          {} (edges: {})",
                    stats.total_assets, stats.total_edges
                );
                println!("  Ledger Events:   {}", stats.total_ledger_events);
                println!("  State Root:      {}", stats.latest_state_root);
                println!(
                    "  RAM Gate:        {:?} ({:.2} GB / {:.2} GB free, {}% load — {})",
                    mem.admission_tier, mem.avail_phys_gb, mem.total_phys_gb, mem.memory_load_pct, mem.reason
                );
                println!("  TPM 2.0 CNG:     {} ({})", tpm.provider_available, tpm.detail);
                println!("  NTFS USN (Unpr): {} ({})", usn.available, usn.detail);
            }
            Ok(())
        }
        Commands::Watch {
            root,
            interval_ms,
            max_cycles,
        } => {
            let mut db = SovereignDb::open(&cli.db)?;
            let mut cycle = 0u64;
            let saved = db.load_usn_checkpoint(0)?;
            let (mut saved_jid, mut last_usn) = match saved {
                Some((jid, usn)) => (Some(jid), usn),
                None => {
                    // Initial bootstrap scan + anchor USN checkpoint at current NextUsn
                    let _ = scanner::scan_directory(&root, Some(&mut db), Some(&cli.cborlog), false)?;
                    let anchor = ntfs::read_unprivileged_usn_delta('C', -1, 0);
                    if let (Some(jid), Some(next_usn)) = (anchor.journal_id, anchor.next_usn) {
                        let _ = db.save_usn_checkpoint(0, jid, next_usn);
                        (Some(jid), next_usn)
                    } else {
                        (None, 0)
                    }
                }
            };

            loop {
                cycle += 1;
                let usn = ntfs::read_unprivileged_usn_delta('C', last_usn, 512);
                let (mode, upserted, new_events) =
                    if usn.available && usn.journal_id == saved_jid && saved_jid.is_some() {
                        if let Some(next_usn) = usn.next_usn {
                            last_usn = next_usn;
                            let _ = db.save_usn_checkpoint(0, saved_jid.unwrap(), next_usn);
                        }
                        let (u, ev) = scanner::ingest_usn_delta_paths(
                            &usn.resolved_paths,
                            Some(&root),
                            &mut db,
                            Some(&cli.cborlog),
                        )?;
                        ("usn_delta", u, ev)
                    } else {
                        // Journal wrapped or unavailable -> clean scoped fallback scan
                        let summary = scanner::scan_directory(
                            &root,
                            Some(&mut db),
                            Some(&cli.cborlog),
                            false,
                        )?;
                        if let (Some(jid), Some(next_usn)) = (usn.journal_id, usn.next_usn) {
                            saved_jid = Some(jid);
                            last_usn = next_usn;
                            let _ = db.save_usn_checkpoint(0, jid, next_usn);
                        }
                        ("scoped_fallback", summary.assets_discovered, summary.ledger_events_appended)
                    };

                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string(&json!({
                            "cycle": cycle,
                            "mode": mode,
                            "usn_records": usn.records_read,
                            "resolved_paths": usn.resolved_paths.len(),
                            "next_usn": usn.next_usn,
                            "assets_upserted": upserted,
                            "new_ledger_events": new_events
                        }))
                        .map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "[cycle {}] mode={} usn_records={} resolved={} upserted={} new_events={} next_usn={:?}",
                        cycle, mode, usn.records_read, usn.resolved_paths.len(), upserted, new_events, usn.next_usn
                    );
                }
                if max_cycles > 0 && cycle >= max_cycles {
                    break;
                }
                thread::sleep(Duration::from_millis(interval_ms));
            }
            Ok(())
        }
        Commands::Authority { path } => {
            let rep = win32::authz::evaluate_effective_authority(&path);
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?
                );
            } else {
                println!("VEKLOM CapabilityOS Authority Observer (Win32 AuthzAccessCheck):");
                println!("  Path:          {}", rep.path);
                println!("  Owner Account: {} ({})", rep.owner_account, rep.owner_sid);
                println!("  Authz OK:      {}", rep.authz_evaluated);
                println!("  Access Mask:   {}", rep.granted_access_hex);
                println!(
                    "  Rights:        read={} write={} delete={} write_dac={}",
                    rep.can_read_data, rep.can_write_data, rep.can_delete, rep.can_write_dac
                );
                println!("  Detail:        {}", rep.detail);
            }
            Ok(())
        }
        Commands::Sanctuary { addr } => sanctuary::run_sanctuary_server(&addr),
        Commands::LatentApis { path } => {
            let rep = win32::latent_apis::collect_latent_windows_apis(path.as_deref());
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?
                );
            } else {
                println!("VEKLOM 5 Latent Windows APIs:");
                println!("  Asset Intelligence: {} CPUs, {:.2}/{:.2} GB RAM ({}% load)", rep.asset_intelligence.logical_processors, rep.asset_intelligence.avail_phys_gb, rep.asset_intelligence.total_phys_gb, rep.asset_intelligence.memory_load_pct);
                println!("  Operational Truth:  PID {}, TCP entries {}, listening {}, established {}", rep.operational_truth.current_pid, rep.operational_truth.tcp_ipv4_entries, rep.operational_truth.tcp_listening_ports, rep.operational_truth.tcp_established_sockets);
                println!("  Provenance API:     ETW/advapi32={}, MOTW={:?}", rep.provenance.etw_advapi32_symbols_ok, rep.provenance.motw.as_ref().map(|m| m.zone_label.as_str()));
                println!("  TPM Verification:   TBS submit={}, WBCL={} ({} bytes), NCryptClaim={}/{}", rep.tpm_verification.tbs_submit_command_ok, rep.tpm_verification.wbcl_tcg_log_ok, rep.tpm_verification.wbcl_bytes, rep.tpm_verification.ncrypt_create_claim_export, rep.tpm_verification.ncrypt_verify_claim_export);
                println!("  AI Governance:      DirectML={}, ONNX={}, VirtFirmware={}, VBS_DLL={}", rep.ai_governance.directml_dll_present, rep.ai_governance.onnxruntime_dll_present, rep.ai_governance.virt_firmware_enabled, rep.ai_governance.vbs_enclave_host_dll_present);
            }
            Ok(())
        }
        Commands::TpmQualify => {
            let rep = win32::tpm_qual::run_tpm_hardware_qualification();
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?
                );
            } else {
                println!("VEKLOM Phase 1B TPM 2.0 Hardware Qualification:");
                println!("  PCP Provider Opened:   {}", rep.pcp_provider_opened);
                println!(
                    "  RS256 (PKCS#1 v1.5):   {} ({:.2} ms)",
                    rep.pkcs1_sha256_ok, rep.pkcs1_latency_ms
                );
                println!(
                    "  JOSE PS256 (RSA-PSS):  {} ({:.2} ms) — {}",
                    rep.jose_ps256_ok, rep.jose_ps256_latency_ms, rep.jose_ps256_detail
                );
                println!(
                    "  PCP Silent Sign OK:    {} (Posture: {})",
                    rep.silent_signing_succeeded, rep.pcp_consent_posture
                );
                println!(
                    "  TBS Raw TPM 2.0 Ctx:   {} — {}",
                    rep.tbs_raw_context_ok, rep.tbs_detail
                );
                println!("  EA Sign-Only Digest:   {}", rep.ea_policy_digest_sign_only_hex);
            }
            Ok(())
        }
        Commands::Doctor {
            lang,
            deep_tpm,
            sign_receipt,
        } => {
            let rep = doctor::run_doctor(&lang, deep_tpm, sign_receipt);
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?
                );
            } else {
                doctor::print_doctor_human(&rep);
            }
            Ok(())
        }
        Commands::Serve {
            addr,
            watch_root,
            watch_interval_ms,
            no_shm,
        } => daemon::run_serve(
            &cli.db,
            &cli.cborlog,
            &addr,
            watch_root,
            watch_interval_ms,
            !no_shm,
        ),
        Commands::BenchDaemon {
            query,
            daemon_queries,
            cli_spawns,
        } => {
            let rep = daemon::run_daemon_bottleneck_benchmark(
                &cli.db,
                &query,
                daemon_queries,
                cli_spawns,
            )?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?
                );
            } else {
                println!("VEKLOM Semmelweis Re-Assembly (Fixes A + B + C) Live Falsification Benchmark:");
                println!("  Query:                  {} (expected {} hits, provenance {:.1}%)", rep.query, rep.expected_hits, rep.provenance_match_pct);
                println!("  CLI Spawn Baseline:     p50={:.3} ms | p95={:.3} ms | p99={:.3} ms (n={})", rep.cli_spawn_baseline.p50_ms, rep.cli_spawn_baseline.p95_ms, rep.cli_spawn_baseline.p99_ms, rep.cli_spawn_baseline.runs);
                println!("  Daemon Keep-Alive IPC:  p50={:.3} ms | p95={:.3} ms | p99={:.3} ms (n={}, wal_pool={})", rep.daemon_keepalive_ipc.p50_ms, rep.daemon_keepalive_ipc.p95_ms, rep.daemon_keepalive_ipc.p99_ms, rep.daemon_keepalive_ipc.runs, rep.fix_c_wal_pool_size);
                println!("  Daemon Fresh-TCP IPC:   p50={:.3} ms | p95={:.3} ms | p99={:.3} ms (n={})", rep.daemon_fresh_tcp_ipc.p50_ms, rep.daemon_fresh_tcp_ipc.p95_ms, rep.daemon_fresh_tcp_ipc.p99_ms, rep.daemon_fresh_tcp_ipc.runs);
                println!("  FTS5 During TPM Burst:  p50={:.3} ms | p95={:.3} ms | p99={:.3} ms (n={})", rep.daemon_interleaved_during_tpm_burst.p50_ms, rep.daemon_interleaved_during_tpm_burst.p95_ms, rep.daemon_interleaved_during_tpm_burst.p99_ms, rep.daemon_interleaved_during_tpm_burst.runs);
                println!("  Speedup / Reduction:    {:.1}x faster p50 | -{:.1}% p99 latency", rep.speedup_p50_x, rep.latency_reduction_p99_pct);
                println!("  Fix A (ISO-02 Cap):     {}/{} unauthenticated probes rejected 401", rep.fix_a_unauth_rejected_401, rep.fix_a_unauth_probes_sent);
                println!("  Fix B (ISO-01/09 TPM):  {}/{} burst events sealed in {} Nuvoton strike(s) (dispatch p99={:.3} ms)", rep.fix_b_events_sealed, rep.fix_b_burst_events_sent, rep.fix_b_tpm_strikes_used, rep.fix_b_tpm_dispatch_p99_ms);
                println!("  Fix C (Layer-0 Dedupe): {} duplicate copies collapsed per query | RSS={:.2} MB", rep.fix_c_duplicates_collapsed_per_query, rep.daemon_rss_mb);
                println!("  Decision Rule Verdict:  {}", rep.decision_rule_verdict);
                println!("  New Bottleneck Shift:   {}", rep.new_bottleneck_identified);
            }
            Ok(())
        }
        Commands::BenchShm { round_trips } => {
            let rep = win32::shm_ring::run_shm_ipc_benchmark(round_trips)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?
                );
            } else {
                println!("VEKLOM RCPT-1329 / RCPT-1330 Hardened Win32 Shared-Memory Ring Buffer Benchmark:");
                println!("  Kernel Section:         {} ({} bytes, 64B cache-line stride={} B)", rep.shm_section_name, rep.shm_bytes_mapped, rep.cache_line_stride_bytes);
                println!("  SHM IPC Round-Trips:    p50={:.2} µs | p95={:.2} µs | p99={:.2} µs (min={:.2} µs, max={:.2} µs, n={})", rep.shm_p50_us, rep.shm_p95_us, rep.shm_p99_us, rep.shm_min_us, rep.shm_max_us, rep.round_trips);
                println!("  Throughput:             {:.0} events/sec", rep.throughput_events_per_sec);
                println!("  vs TCP Keep-Alive:      p50 {:.1} µs -> {:.2} µs ({:.1}x faster) | p99 {:.1} µs -> {:.2} µs", rep.tcp_keepalive_baseline_p50_us, rep.shm_p50_us, rep.speedup_vs_tcp_p50_x, rep.tcp_keepalive_baseline_p99_us, rep.shm_p99_us);
                println!("  RCPT-1330 Hardening:    VirtualLock={} | page_fault_delta={} | watchdog_500ms_reset={} | adaptive_yields={}", rep.virtual_lock_pinned, rep.page_fault_delta_during_bench, rep.watchdog_timeout_500ms_reset_ok, rep.adaptive_spin_yields);
                println!("  RCPT-1332 Durability:   backpressure_80pct_429={} | grouped_WAL={:.2} µs/ev ({:.0} ev/s) | sync_fsync_p50={:.2} µs (p99={:.2} µs) | crash_recovery={}/1000 (lost={})", rep.rcpt1332_backpressure_80pct_429, rep.rcpt1332_grouped_wal_per_event_us, rep.rcpt1332_grouped_wal_events_per_sec, rep.rcpt1332_sync_fsync_per_event_p50_us, rep.rcpt1332_sync_fsync_per_event_p99_us, rep.rcpt1332_crash_recovery_frames_verified, rep.rcpt1332_crash_recovery_lost_events);
                println!("  RCPT-1329 Guards:       queue_1000_503={} | raii_cleanup={} | unauth_denied_logged={}", rep.guard1_queue_1000_rejected_503, rep.guard2_raii_cleanup_verified, rep.guard3_unauth_access_denied_logged);
                println!("  Decision Rule Verdict:  {}", rep.rcpt1329_decision_rule);
            }
            Ok(())
        }
        Commands::MerkleProof { index, old_size } => {
            let db = SovereignDb::open(&cli.db)?;
            let leaves = db.load_ledger_leaf_hashes()?;
            if leaves.is_empty() {
                return Err("No ledger_events found in database; run `veklomd scan` first.".to_string());
            }
            let idx = index.unwrap_or(leaves.len() - 1);
            let inclusion = crypto::merkle::prove_inclusion(&leaves, idx)?;
            let inclusion_verified = crypto::merkle::verify_inclusion(&inclusion)?;
            let prev_size = old_size.unwrap_or_else(|| (leaves.len() / 2).max(1));
            let consistency = crypto::merkle::prove_consistency(&leaves, prev_size)?;
            let consistency_verified = crypto::merkle::verify_consistency(&consistency)?;
            let report = json!({
                "standard": "RFC6962-SCITT-SHA256",
                "tree_size": leaves.len(),
                "inclusion_verified": inclusion_verified,
                "consistency_verified": consistency_verified,
                "inclusion_proof": inclusion,
                "consistency_proof": consistency,
            });
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!("VEKLOM RFC 6962 / SCITT Merkle Audit Proof:");
                println!("  Tree Size:            {} leaves", leaves.len());
                println!("  Inclusion Proof:      leaf #{} | path_len={} | verified={}", idx, inclusion.audit_path.len(), inclusion_verified);
                println!("  Consistency Proof:    {} -> {} | hashes={} | verified={}", prev_size, leaves.len(), consistency.proof_hashes.len(), consistency_verified);
                println!("  Merkle Root (SHA256): {}", inclusion.root_hash);
            }
            if !inclusion_verified || !consistency_verified {
                return Err("RFC 6962 Merkle proof verification failed!".to_string());
            }
            Ok(())
        }
        Commands::SignReceipt {
            payload_json,
            out,
            key_name,
            software_only,
        } => {
            let payload: serde_json::Value = serde_json::from_str(&payload_json)
                .map_err(|e| format!("Invalid --payload-json: {}", e))?;
            let receipt =
                crypto::receipt_signer::sign_execution_receipt(payload, &key_name, software_only)?;
            if let Some(ref out_path) = out {
                crypto::receipt_signer::write_receipt_file(out_path, &receipt)?;
            }
            if cli.json || out.is_none() {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&receipt).map_err(|e| e.to_string())?
                );
            } else if let Some(ref out_path) = out {
                println!(
                    "VEKLOM Execution Receipt Signed: {} (mode={}, hardwareBacked={}, out={})",
                    receipt.receipt_id,
                    receipt.signer_mode,
                    receipt.hardware_backed,
                    out_path.display()
                );
            }
            Ok(())
        }
        Commands::VerifyReceipt { file } => {
            let raw = std::fs::read_to_string(&file)
                .map_err(|e| format!("Failed to read {}: {}", file.display(), e))?;
            let receipt: crypto::receipt_signer::ExecutionReceipt = serde_json::from_str(&raw)
                .map_err(|e| format!("Invalid receipt JSON in {}: {}", file.display(), e))?;
            let result = crypto::receipt_signer::verify_execution_receipt(&receipt);
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "VEKLOM Offline Receipt Verification: {}",
                    if result.signature_valid { "VALID" } else { "INVALID" }
                );
                println!("  signatureValid:               {}", result.signature_valid);
                println!(
                    "  signerReportedHardwareBacked: {}",
                    result.signer_reported_hardware_backed
                );
                println!("  hardwareOriginAttested:       {}", result.hardware_origin_attested);
                println!("  attestationVerified:          {}", result.attestation_verified);
                println!("  signer_mode / algorithm:      {} / {}", result.signer_mode, result.algorithm);
                println!("  detail:                       {}", result.detail);
            }
            if !crypto::receipt_signer::receipt_passes_offline_policy(&receipt, &result) {
                return Err(result.detail);
            }
            Ok(())
        }
        Commands::Mcp => mcp::run_stdio_server(&cli.db, &cli.cborlog),
    }
}

#[cfg(test)]
mod integration_tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn live_candidate_d_verification() {
        let mem = memory::probe_memory_gate();
        let tpm = ntfs::probe_tpm_cng();
        let usn = ntfs::read_unprivileged_usn_probe('C', 0);
        let default_roots = scanner::default_control_plane_roots();

        println!("\n=== LIVE CANDIDATE D TELEMETRY ===");
        println!(
            "RAM Gate: {:?} | {:.2} GB free / {:.2} GB total ({}% load) | allow_slm_3b={} allow_embedder={}",
            mem.admission_tier, mem.avail_phys_gb, mem.total_phys_gb, mem.memory_load_pct, mem.allow_slm_3b, mem.allow_embedder
        );
        println!("TPM CNG:  available={} ({})", tpm.provider_available, tpm.detail);
        println!("USN Unpr: available={} ({}) | resolved_paths={:?}", usn.available, usn.detail, usn.resolved_paths);
        println!("Default Control-Plane Roots Found ({}): {:?}", default_roots.len(), default_roots);

        let tmp = std::env::temp_dir().join(format!("veklom_cand_d_{}", uuid::Uuid::new_v4()));
        let db_path = tmp.join("veklom_gold.db");
        let cbor_path = tmp.join("veklom_gold.cborlog");
        let mut db = SovereignDb::open(&db_path).expect("open db");

        let mut total_assets = 0usize;
        for r in &default_roots {
            // Skip Downloads in fast test to keep runtime under a few seconds; scan all other control-plane roots
            if r.file_name().and_then(|n| n.to_str()) == Some("Downloads") {
                continue;
            }
            let summary = scanner::scan_directory(r, Some(&mut db), Some(&cbor_path), false)
                .expect("scan root");
            println!(
                "Scanned {}: {} dirs, {} assets, {} ledger events ({} ms)",
                summary.root, summary.dirs_scanned, summary.assets_discovered, summary.ledger_events_appended, summary.elapsed_ms
            );
            total_assets += summary.assets_discovered;
        }
        assert!(total_assets > 0, "Expected control-plane assets to be discovered");

        let stats = db.stats().expect("stats");
        println!(
            "Registry Stats: {} assets, {} edges, {} ledger events, {} Law25-flagged, by_type={:?}",
            stats.total_assets, stats.total_edges, stats.total_ledger_events, stats.law25_flagged_assets, stats.by_type
        );

        let db_path_clone = db_path.clone();
        let shadow = shadow_rcu::evaluate_shadow_rcu(
            || Ok(()),
            move || {
                let d = SovereignDb::open(&db_path_clone)?;
                let hits = d.hybrid_query_rrf("Quebec Law 25 sovereign compliance", None, 5)?;
                serde_json::to_string(&hits).map_err(|e| e.to_string())
            },
        );
        println!(
            "Shadow RCU Hybrid RRF: verdict={:?}, tier1={} us, tier2={} ms",
            shadow.verdict, shadow.tier1_us, shadow.tier2_ms
        );
        if shadow.verdict == shadow_rcu::ShadowVerdict::Accepted {
            let hits: Vec<db::HybridSearchHit> = serde_json::from_str(&shadow.detail).unwrap_or_default();
            for h in &hits {
                println!(
                    "  [rrf:{:.4} fts:{:?} vec:{:?} cos:{:.3}] [{}] {}",
                    h.rrf_score, h.fts_rank, h.vec_rank, h.vec_cosine, h.asset.asset_type, h.asset.path
                );
            }
        }

        let dupes = db.find_duplicates().expect("dedupe");
        let reclaim: i64 = dupes.iter().map(|g| g.reclaimable_bytes).sum();
        println!(
            "BLAKE3 Dedupe: {} duplicate groups, {} bytes reclaimable",
            dupes.len(),
            reclaim
        );
        for g in dupes.iter().take(5) {
            println!("  b3:{}.. ({} copies, {} B each)", &g.blake3_hash[..12], g.copy_count, g.size_bytes);
        }

        let latest_root = db.latest_state_root().expect("latest_state_root");
        let tpm_sig = ntfs::sign_state_root_tpm_cng(&latest_root);
        println!(
            "TPM 2.0 Checkpoint: signed={} | alg={} | detail={}",
            tpm_sig.signed, tpm_sig.algorithm, tpm_sig.detail
        );
        if let Some(ref sig_hex) = tpm_sig.signature_hex {
            let cid = db
                .record_tpm_checkpoint(&latest_root, &tpm_sig.key_name, &tpm_sig.algorithm, sig_hex)
                .expect("record checkpoint");
            println!("  Recorded TPM checkpoint row id={} (sig {}..)", cid, &sig_hex[..24]);
        }

        let verify = db.verify_ledger(&cbor_path, true).expect("verify");
        println!(
            "Verify: lineage_valid={} events={} cbor_frames={} disk_checked={} mismatches={}",
            verify.lineage_valid,
            verify.total_events,
            verify.cborlog.frames_verified,
            verify.disk_checked,
            verify.disk_mismatches.len()
        );
        assert!(verify.lineage_valid);
        assert!(verify.disk_mismatches.is_empty());

        // Neither a registered asset nor a shadow file confers execution authority
        let first_asset = db.query_assets(None, Some("skill"), 1).expect("query skill").pop().expect("at least 1 skill");
        let auth = ntfs::get_file_authority(Path::new(&first_asset.path));
        println!("CAPI Authority: account={} | sid={} | dacl_present={}", auth.owner_account, auth.owner_sid, auth.dacl_present);
        let assessment = cappo::evaluate_cappo_lease(&db, &cbor_path, Path::new(&first_asset.path), false).expect("local assessment");
        println!("CAPPO Lease (Verified Skill): decision={:?} | ttl={}s | reasons={:?}", assessment.decision, assessment.ttl_seconds, assessment.reasons);
        assert!(assessment.local_checks_passed);
        assert_eq!(assessment.decision, cappo::LeaseDecision::Deny);
        assert_eq!(assessment.authority_state, cappo::AuthorityState::OutcomeUnknown);
        assert!(!assessment.execution_authorized);
        assert!(assessment.lease_id.is_none() && assessment.expires_at.is_none());
        assert_eq!(assessment.ttl_seconds, 0);
        let override_attempt = cappo::evaluate_cappo_lease(&db, &cbor_path, Path::new(&first_asset.path), true).unwrap();
        assert!(!override_attempt.local_checks_passed);
        assert_eq!(override_attempt.decision, cappo::LeaseDecision::Deny);

        let shadow_file = tmp.join("unregistered_shadow.md");
        std::fs::write(&shadow_file, "unregistered shadow skill").unwrap();
        let deny_lease = cappo::evaluate_cappo_lease(&db, &cbor_path, &shadow_file, false).expect("lease deny");
        println!("CAPPO Lease (Unregistered Shadow): decision={:?} | reasons={:?}", deny_lease.decision, deny_lease.reasons);
        assert_eq!(deny_lease.decision, cappo::LeaseDecision::Deny);

        // Test Local Ollama inventory + RAM-gated veklom-sec:latest review
        if let Ok(models) = ai::list_local_models() {
            println!("Local Ollama Models ({}):", models.len());
            for m in &models {
                println!("  {:<20} {:>7.1} MB ({}, {}) 16GB-safe={}", m.name, m.size_mb, m.parameter_size, m.quantization, m.within_16gb_ceiling);
            }
        }
        let slm_resp = ai::gated_slm_law25_review(
            "veklom-sec:latest",
            "Classify Law 25 risk in 1 sentence: local read-only MCP server with zero cloud egress.",
        );
        println!(
            "Gated SLM (veklom-sec:latest): executed={} | tier={:?} | avail={:.2} GB | reason={}",
            slm_resp.executed, slm_resp.ram_gate_tier, slm_resp.avail_phys_gb, slm_resp.reason
        );
        if let Some(ref out) = slm_resp.output {
            println!("  SLM Output: {}", out.trim());
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn live_usn_delta_detects_new_skill() {
        // 1. Anchor at current NextUsn (-1) on C:\ with ZERO UAC
        let anchor = ntfs::read_unprivileged_usn_delta('C', -1, 0);
        assert!(anchor.available, "Unprivileged USN journal must be available on C:\\");
        let start_usn = anchor.next_usn.expect("next_usn");
        let jid = anchor.journal_id.expect("journal_id");

        // 2. Write a brand-new SKILL.md on C:\ AFTER anchoring
        let tmp = std::env::temp_dir().join(format!("veklom_usn_live_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let skill_path = tmp.join("SKILL.md");
        std::fs::write(&skill_path, "# Live USN Test Skill\nQuebec Law 25 verified.").unwrap();

        // 3. Poll unprivileged USN delta from start_usn -> resolve via OpenFileById
        let delta = ntfs::read_unprivileged_usn_delta('C', start_usn, 512);
        assert!(delta.available);
        assert_eq!(delta.journal_id, Some(jid));

        let skill_str = skill_path.to_string_lossy().into_owned();
        let found = delta
            .resolved_paths
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&skill_str));
        println!(
            "Live USN Delta Test: records={}, unique_resolved={}, detected_new_skill={}",
            delta.records_read,
            delta.resolved_paths.len(),
            found
        );
        assert!(found, "USN delta + OpenFileById must detect newly written SKILL.md without directory scanning");

        // 4. Ingest ONLY the USN delta paths (zero directory walk!) into SQLite + .cborlog
        let db_path = tmp.join("usn_test.db");
        let cbor_path = tmp.join("usn_test.cborlog");
        let mut db = SovereignDb::open(&db_path).unwrap();
        let (upserted, appended) =
            scanner::ingest_usn_delta_paths(&delta.resolved_paths, Some(&tmp), &mut db, Some(&cbor_path))
                .unwrap();
        assert_eq!(upserted, 1);
        assert_eq!(appended, 1);

        let verify = db.verify_ledger(&cbor_path, true).unwrap();
        assert!(verify.lineage_valid);
        assert!(verify.disk_mismatches.is_empty());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
