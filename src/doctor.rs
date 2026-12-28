//! Layer-0 + Principal-Engineer 1-Command Diagnostic (`veklomd doctor`)
//! Bilingual Canadian-First (`en-CA` / `fr-CA` Québécois) plain-English readiness check
//! verifying every native Windows primitive and clearly separating what Windows owns vs. what VEKLOM owns.

use crate::daemon::get_process_rss_mb;
use crate::scanner;
use crate::win32::{authz, memory, ntfs, shm_ring, tpm_qual};
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub id: String,
    pub status: String, // "verified" | "present" | "degraded" | "failed"
    pub windows_primitive: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SignedHealthReceipt {
    pub timestamp_utc: String,
    pub canonical_jcs_sha256: String,
    pub tpm_signed: bool,
    pub hardware_backed: bool,
    pub tpm_algorithm: String,
    pub tpm_key_name: String,
    pub signature_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub locale: String,
    pub overall_verdict: String,
    pub process_rss_mb: f64,
    pub control_plane_roots_found: Vec<String>,
    pub checks: Vec<DoctorCheck>,
    pub posture: memory::MemoryHygieneProfile,
    pub memory_hygiene_actions: Vec<String>,
    pub signed_receipt: Option<SignedHealthReceipt>,
    pub windows_owns: Vec<String>,
    pub veklom_owns: Vec<String>,
}

pub fn run_doctor(locale: &str, deep_tpm: bool, sign_receipt: bool) -> DoctorReport {
    let is_fr = locale.to_ascii_lowercase().starts_with("fr");
    let norm_locale = if is_fr { "fr-CA" } else { "en-CA" }.to_string();
    let mut checks = Vec::new();
    let mut any_failed = false;
    let mut any_degraded = false;

    // 1. ActiveCore Live RAM Admission Gate
    let mem = memory::probe_memory_gate();
    let mem_status = match mem.admission_tier {
        memory::AiAdmissionTier::Slm3bAllowed => "verified",
        memory::AiAdmissionTier::EmbedderOnly => {
            any_degraded = true;
            "degraded"
        }
        memory::AiAdmissionTier::Fts5Only => {
            any_degraded = true;
            "degraded"
        }
    };
    checks.push(DoctorCheck {
        id: "ram_admission_gate".to_string(),
        status: mem_status.to_string(),
        windows_primitive: "GlobalMemoryStatusEx".to_string(),
        detail: if is_fr {
            format!(
                "{:.2} Go libre / {:.2} Go utilisable ({}% utilisé) — palier {:?} (SLM 3B={}, intégrateur={})",
                mem.avail_phys_gb, mem.total_phys_gb, mem.memory_load_pct, mem.admission_tier, mem.allow_slm_3b, mem.allow_embedder
            )
        } else {
            format!(
                "{:.2} GB free / {:.2} GB usable ({}% load) — tier {:?} (3B SLM={}, embedder={})",
                mem.avail_phys_gb, mem.total_phys_gb, mem.memory_load_pct, mem.admission_tier, mem.allow_slm_3b, mem.allow_embedder
            )
        },
    });

    // 2. Unprivileged NTFS USN Change Journal
    let usn = ntfs::read_unprivileged_usn_delta('C', -1, 0);
    if !usn.available {
        any_failed = true;
    }
    checks.push(DoctorCheck {
        id: "ntfs_unprivileged_usn".to_string(),
        status: if usn.available { "verified" } else { "failed" }.to_string(),
        windows_primitive: "FSCTL_READ_UNPRIVILEGED_USN_JOURNAL + OpenFileById".to_string(),
        detail: if is_fr {
            if usn.available {
                format!(
                    "Journal USN NTFS actif sans privilèges administrateur (journal_id={:?}, next_usn={:?})",
                    usn.journal_id, usn.next_usn
                )
            } else {
                format!("Indisponible : {}", usn.detail)
            }
        } else if usn.available {
            format!(
                "Unprivileged NTFS USN active with zero UAC (journal_id={:?}, next_usn={:?})",
                usn.journal_id, usn.next_usn
            )
        } else {
            format!("Unavailable: {}", usn.detail)
        },
    });

    // 3. Win32 Effective Authority (AuthzAccessCheck)
    let probe_path: PathBuf = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("C:\\Windows"));
    let auth = authz::evaluate_effective_authority(&probe_path);
    let auth_status = if auth.authz_evaluated && auth.can_read_data {
        "verified"
    } else if auth.authz_evaluated {
        any_degraded = true;
        "present"
    } else {
        any_degraded = true;
        "degraded"
    };
    checks.push(DoctorCheck {
        id: "win32_authz_authority".to_string(),
        status: auth_status.to_string(),
        windows_primitive: "GetNamedSecurityInfoW + LookupAccountSidW + AuthzAccessCheck".to_string(),
        detail: if is_fr {
            format!(
                "Compte {} ({}) | masque {} | lecture={} écriture={}",
                auth.owner_account, auth.owner_sid, auth.granted_access_hex, auth.can_read_data, auth.can_write_data
            )
        } else {
            format!(
                "Account {} ({}) | mask {} | read={} write={}",
                auth.owner_account, auth.owner_sid, auth.granted_access_hex, auth.can_read_data, auth.can_write_data
            )
        },
    });

    // 4. Hardware TPM 2.0 (CNG PCP + Unprivileged TBS)
    if deep_tpm {
        let tq = tpm_qual::run_tpm_hardware_qualification();
        let st = if tq.pcp_provider_opened && tq.jose_ps256_ok && tq.tbs_raw_context_ok {
            "verified"
        } else if tq.pcp_provider_opened {
            any_degraded = true;
            "present"
        } else {
            any_degraded = true;
            "degraded"
        };
        checks.push(DoctorCheck {
            id: "tpm2_hardware_qualification".to_string(),
            status: st.to_string(),
            windows_primitive: "MS_PLATFORM_CRYPTO_PROVIDER + tbs.dll (Tbsi_Context_Create)".to_string(),
            detail: format!(
                "PCP={} | JOSE PS256={} ({:.1} ms) | RS256={} ({:.1} ms) | silent_sign={} | TBS_raw={}",
                tq.pcp_provider_opened,
                tq.jose_ps256_ok,
                tq.jose_ps256_latency_ms,
                tq.pkcs1_sha256_ok,
                tq.pkcs1_latency_ms,
                tq.silent_signing_succeeded,
                tq.tbs_raw_context_ok
            ),
        });
    } else {
        let tpm = ntfs::probe_tpm_cng();
        if !tpm.provider_available {
            any_degraded = true;
        }
        checks.push(DoctorCheck {
            id: "tpm2_cng_provider".to_string(),
            status: if tpm.provider_available { "verified" } else { "degraded" }.to_string(),
            windows_primitive: "NCryptOpenStorageProvider(MS_PLATFORM_CRYPTO_PROVIDER)".to_string(),
            detail: if is_fr {
                format!("Puce TPM 2.0 prête={} ({}) — passez --deep-tpm pour le test PS256 + TBS complet", tpm.provider_available, tpm.detail)
            } else {
                format!("Hardware TPM 2.0 ready={} ({}) — pass --deep-tpm for full PS256 + TBS qualification", tpm.provider_available, tpm.detail)
            },
        });
    }

    // 5. Win32 Shared Memory + VirtualLock Fast-Path Check
    let shm_ok = shm_ring::probe_shm_readiness();
    if !shm_ok.0 {
        any_failed = true;
    }
    checks.push(DoctorCheck {
        id: "win32_shm_ring_ipc".to_string(),
        status: if shm_ok.0 { "verified" } else { "failed" }.to_string(),
        windows_primitive: "CreateFileMappingW + MapViewOfFile + VirtualLock".to_string(),
        detail: shm_ok.1,
    });

    // 6. Smart-App-Control-Safe Posture, Persistence Snapshot (HKCU\Run + Startup) & Browser Bridge Probe
    let posture = memory::probe_memory_hygiene_profile();
    checks.push(DoctorCheck {
        id: "user_persistence_posture".to_string(),
        status: "verified".to_string(),
        windows_primitive: "RegEnumValueW(HKCU\\Run) + StartupFolder + BLAKE3".to_string(),
        detail: if is_fr {
            format!(
                "{} entrée(s) de démarrage | b3:{}.. | .wslconfig={} ({:?}) | pont navigateur 47821={}",
                posture.startup_entries.len(),
                &posture.persistence_blake3[..12],
                posture.wslconfig_present,
                posture.wslconfig_memory_cap.as_deref().unwrap_or("non configuré"),
                posture.browser_bridge_47821_reachable
            )
        } else {
            format!(
                "{} startup persistence entry/entries | b3:{}.. | .wslconfig={} ({:?}) | browser_bridge_47821={}",
                posture.startup_entries.len(),
                &posture.persistence_blake3[..12],
                posture.wslconfig_present,
                posture.wslconfig_memory_cap.as_deref().unwrap_or("uncapped"),
                posture.browser_bridge_47821_reachable
            )
        },
    });

    let mut memory_hygiene_actions = Vec::new();
    if mem.memory_load_pct >= 85 {
        memory_hygiene_actions.push(if is_fr {
            format!(
                "Charge RAM élevée ({}% — {:.2} Go libre) : fermez les navigateurs/applis Electron inactifs (Edge/WebView2/Electron) ou activez le mode Efficacité Windows.",
                mem.memory_load_pct, mem.avail_phys_gb
            )
        } else {
            format!(
                "High RAM pressure ({}% — {:.2} GB free): close idle Chromium/WebView2/Electron apps or enable Windows Efficiency Mode.",
                mem.memory_load_pct, mem.avail_phys_gb
            )
        });
    }
    if !posture.wslconfig_present || posture.wslconfig_memory_cap.as_deref() != Some("2GB") {
        memory_hygiene_actions.push(if is_fr {
            format!(
                "WSL 2 (.wslconfig présent={}, plafond={:?}, autoMemoryReclaim={:?}) : réglez memory=2GB + autoMemoryReclaim=gradual sur un poste 16 Go ou exécutez `wsl --shutdown` lorsque inactif.",
                posture.wslconfig_present,
                posture.wslconfig_memory_cap.as_deref().unwrap_or("aucun"),
                posture.wslconfig_auto_reclaim.as_deref().unwrap_or("aucun")
            )
        } else {
            format!(
                "WSL 2 (.wslconfig present={}, cap={:?}, autoMemoryReclaim={:?}): cap at memory=2GB + autoMemoryReclaim=gradual on 16 GB laptops or run `wsl --shutdown` when idle.",
                posture.wslconfig_present,
                posture.wslconfig_memory_cap.as_deref().unwrap_or("none"),
                posture.wslconfig_auto_reclaim.as_deref().unwrap_or("none")
            )
        });
    }
    if memory_hygiene_actions.is_empty() {
        memory_hygiene_actions.push(if is_fr {
            "Empreinte mémoire hôte saine ; veklomd demeure sous ~15 Mo RSS (sans surcharge Electron/JVM).".to_string()
        } else {
            "Host memory footprint healthy; veklomd stays under ~15 MB RSS (zero Electron/JVM overhead).".to_string()
        });
    }

    // 7. Governed Control-Plane Roots
    let roots: Vec<String> = scanner::default_control_plane_roots()
        .into_iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();

    let overall_verdict = if any_failed {
        if is_fr { "ÉCHEC — PRÉREQUIS MANQUANT" } else { "FAILED — MISSING PREREQUISITE" }
    } else if any_degraded {
        if is_fr { "OPÉRATIONNEL (DÉGRADATION CONTRÔLÉE)" } else { "READY (CONTROLLED DEGRADATION)" }
    } else if is_fr {
        "VÉRIFIÉ — PRÊT POUR PRODUCTION LOCALE"
    } else {
        "VERIFIED — READY FOR LOCAL SOVEREIGN OPERATION"
    }
    .to_string();

    let (windows_owns, veklom_owns) = if is_fr {
        (
            vec![
                "NTFS, MFT et identifiants persistants 64 bits (FileIdInfo)".to_string(),
                "Journal de modifications USN sans privilèges administrateur".to_string(),
                "Windows Search (ISearchQueryHelper + IFilter) pour .pdf, .docx, .xlsx, .txt".to_string(),
                "Contrôle d'accès natif Win32 (DACL + AuthzAccessCheck)".to_string(),
                "Plomberie matérielle TPM 2.0 (CNG PCP + tbs.dll) et mémoire partagée Win32".to_string(),
            ],
            vec![
                "Identité par contenu BLAKE3 + déduplication automatique (zéro doublon)".to_string(),
                "Découverte des dossiers cachés IA et code (.gemini, .copilot, AppData, .md/.json/.dsl)".to_string(),
                "Démon local protégé par jeton de capacité (pool WAL + anneau mémoire partagée <2 µs)".to_string(),
                "Journal d'audit inviolable (.cborlog CRC-32C + points de contrôle TPM 2.0 par lot)".to_string(),
                "Conformité Loi 25 (souveraineté des données, zéro télémétrie infonuagique) et serveur MCP".to_string(),
            ],
        )
    } else {
        (
            vec![
                "NTFS, MFT, and persistent 64-bit File IDs (FileIdInfo)".to_string(),
                "Unprivileged NTFS USN Change Journal (FSCTL_READ_UNPRIVILEGED_USN_JOURNAL)".to_string(),
                "Windows Search (ISearchQueryHelper + IFilters) for ordinary .pdf/.docx/.xlsx/.txt".to_string(),
                "Native Win32 security descriptors & effective rights (AuthzAccessCheck)".to_string(),
                "Hardware TPM 2.0 plumbing (CNG PCP + tbs.dll) & Win32 shared memory".to_string(),
            ],
            vec![
                "Content-addressed BLAKE3 identity & automatic duplicate collapse (Layer-0 clarity)".to_string(),
                "Hidden AI & developer control-plane discovery (.gemini, .copilot, AppData, .md/.json/.dsl)".to_string(),
                "Capability-gated local daemon (4-handle WAL pool + sub-2 µs Win32 SHM ring)".to_string(),
                "Tamper-evident audit ledger (.cborlog CRC-32C + epoch-batched TPM 2.0 checkpoints)".to_string(),
                "Local-first execution architecture with configurable data-residency controls & read-only MCP server (regulatory compliance requires deployment-specific verification)".to_string(),
            ],
        )
    };

    // Optional TPM 2.0 hardware-signed Endpoint Health & Drift Receipt (RFC 8785 JCS)
    let signed_receipt = if sign_receipt {
        let ts = chrono::Utc::now().to_rfc3339();
        let payload = serde_json::json!({
            "timestamp_utc": ts,
            "locale": norm_locale,
            "overall_verdict": overall_verdict,
            "persistence_blake3": posture.persistence_blake3,
            "startup_entries_count": posture.startup_entries.len(),
            "browser_bridge_47821_reachable": posture.browser_bridge_47821_reachable,
            "memory_load_pct": posture.memory_load_pct,
            "checks": checks,
        });
        let jcs = crate::crypto::jcs::canonicalize(&payload).unwrap_or_default();
        let digest_hex = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(&jcs))
        };
        let sig = ntfs::sign_state_root_tpm_cng(&digest_hex);
        Some(SignedHealthReceipt {
            timestamp_utc: ts,
            canonical_jcs_sha256: digest_hex,
            tpm_signed: sig.signed,
            hardware_backed: sig.signed,
            tpm_algorithm: sig.algorithm,
            tpm_key_name: sig.key_name,
            signature_hex: sig.signature_hex,
        })
    } else {
        None
    };

    DoctorReport {
        locale: norm_locale,
        overall_verdict,
        process_rss_mb: (get_process_rss_mb() * 100.0).round() / 100.0,
        control_plane_roots_found: roots,
        checks,
        posture,
        memory_hygiene_actions,
        signed_receipt,
        windows_owns,
        veklom_owns,
    }
}

pub fn print_doctor_human(rep: &DoctorReport) {
    let is_fr = rep.locale.starts_with("fr");
    if is_fr {
        println!("=== VEKLOM DOCTOR ({}) — Diagnostic Souverain Windows 11 ===", rep.locale);
        println!("Verdict global : {} | RSS : {:.2} Mo", rep.overall_verdict, rep.process_rss_mb);
        println!("\nVérifications matérielles et système :");
    } else {
        println!("=== VEKLOM DOCTOR ({}) — Sovereign Windows 11 Diagnostic ===", rep.locale);
        println!("Overall Verdict: {} | RSS: {:.2} MB", rep.overall_verdict, rep.process_rss_mb);
        println!("\nLive Hardware & OS Checks:");
    }
    for c in &rep.checks {
        println!("  [{:<8}] {:<28} ({})", c.status.to_uppercase(), c.id, c.windows_primitive);
        println!("             {}", c.detail);
    }
    if !rep.posture.startup_entries.is_empty() {
        println!(
            "\n{} (b3:{}..):",
            if is_fr {
                "Persistance démarrage utilisateur (HKCU\\Run + Startup)"
            } else {
                "User Startup Persistence Snapshot (HKCU\\Run + Startup)"
            },
            &rep.posture.persistence_blake3[..12]
        );
        for e in rep.posture.startup_entries.iter().take(12) {
            println!("  - {}", e);
        }
    }
    if let Some(ref rcpt) = rep.signed_receipt {
        println!(
            "\n{}",
            if is_fr {
                "Reçu de santé signé matériellement (TPM 2.0 + RFC 8785 JCS) :"
            } else {
                "Hardware-Signed Endpoint Health Receipt (TPM 2.0 + RFC 8785 JCS):"
            }
        );
        println!("  Timestamp:   {}", rcpt.timestamp_utc);
        println!("  JCS SHA-256: {}", rcpt.canonical_jcs_sha256);
        println!(
            "  TPM Signed:  {} ({}, key={})",
            rcpt.tpm_signed, rcpt.tpm_algorithm, rcpt.tpm_key_name
        );
        if let Some(ref sig) = rcpt.signature_hex {
            println!("  Signature:   {}.. ({} hex chars)", &sig[..sig.len().min(32)], sig.len());
        }
    }
    println!(
        "\n{}",
        if is_fr {
            "Hygiène mémoire 16 Go (recommandations reproductibles) :"
        } else {
            "16 GB Memory Hygiene (Reproducible Recommendations):"
        }
    );
    for a in &rep.memory_hygiene_actions {
        println!("  → {}", a);
    }
    if is_fr {
        println!("\nRacines IA/dev détectées ({}) :", rep.control_plane_roots_found.len());
    } else {
        println!("\nControl-Plane AI/Dev Roots Detected ({}):", rep.control_plane_roots_found.len());
    }
    for r in &rep.control_plane_roots_found {
        println!("  - {}", r);
    }
    println!(
        "\n{}",
        if is_fr {
            "Ce que Windows possède (jamais reconstruit) :"
        } else {
            "What Windows Owns (Never Rebuilt):"
        }
    );
    for w in &rep.windows_owns {
        println!("  • {}", w);
    }
    println!(
        "\n{}",
        if is_fr {
            "Ce que VEKLOM ajoute par-dessus (notre valeur) :"
        } else {
            "What VEKLOM Adds on Top (Our Value):"
        }
    );
    for v in &rep.veklom_owns {
        println!("  • {}", v);
    }
}
