use crate::crypto::lineage;
use crate::db::SovereignDb;
use crate::win32::ntfs;
use chrono::{Duration, Utc};
use serde::Serialize;
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum LeaseDecision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Serialize)]
pub struct CappoLeaseReceipt {
    pub lease_id: String,
    pub decision: LeaseDecision,
    pub target_path: String,
    pub ttl_seconds: i64,
    pub issued_at: String,
    pub expires_at: String,
    pub blake3_verified: bool,
    pub lineage_valid: bool,
    pub owner_sid: String,
    pub owner_account: String,
    pub state_root: String,
    pub reasons: Vec<String>,
}

/// Evaluates a single-use 60-second CAPPO execution lease before an agent invokes
/// a skill, prompt, or MCP server config (fail-closed: ΔC_unauthorized ≡ 0).
pub fn evaluate_cappo_lease(
    db: &SovereignDb,
    cborlog_path: &Path,
    target_path: &Path,
    allow_external_s17: bool,
) -> Result<CappoLeaseReceipt, String> {
    let now = Utc::now();
    let expires = now + Duration::seconds(60);
    let target_str = target_path.to_string_lossy().into_owned();
    let authority = ntfs::get_file_authority(target_path);

    let mut reasons = Vec::new();
    let mut blake3_verified = false;

    let verify = db.verify_ledger(cborlog_path, false)?;
    if !verify.lineage_valid {
        reasons.push("DENY: Invariant 5 GnomLedger or .cborlog CRC-32C integrity failed".to_string());
    }

    let asset = db
        .query_assets(None, None, 5000)?
        .into_iter()
        .find(|a| a.path.eq_ignore_ascii_case(&target_str));

    match asset {
        None => {
            reasons.push("DENY: Asset is not registered in veklom.db (unverified shadow file)".to_string());
        }
        Some(rec) => {
            match lineage::blake3_file(target_path) {
                Ok(live_hash) if live_hash == rec.blake3_hash => {
                    blake3_verified = true;
                }
                Ok(_) => {
                    reasons.push("DENY: Live disk BLAKE3 digest differs from verified ledger digest (tampered or uncommitted edit)".to_string());
                }
                Err(e) => {
                    reasons.push(format!("DENY: Cannot read target file for BLAKE3 check: {}", e));
                }
            }

            if !allow_external_s17
                && rec
                    .law25_flags
                    .iter()
                    .any(|f| f == "LAW25_S17_EXTERNAL_REMOTE_ENDPOINT")
            {
                reasons.push("DENY: Blocked by Quebec Law 25 Section 17 (external non-Canadian remote endpoint without explicit override)".to_string());
            }
        }
    }

    let decision = if reasons.is_empty() && blake3_verified && verify.lineage_valid {
        reasons.push("ALLOW: BLAKE3 digest verified, Invariant 5 lineage intact, Law 25 compliant".to_string());
        LeaseDecision::Allow
    } else {
        LeaseDecision::Deny
    };

    Ok(CappoLeaseReceipt {
        lease_id: Uuid::new_v4().to_string(),
        decision,
        target_path: target_str,
        ttl_seconds: 60,
        issued_at: now.to_rfc3339(),
        expires_at: expires.to_rfc3339(),
        blake3_verified,
        lineage_valid: verify.lineage_valid,
        owner_sid: authority.owner_sid,
        owner_account: authority.owner_account,
        state_root: verify.latest_state_root,
        reasons,
    })
}
