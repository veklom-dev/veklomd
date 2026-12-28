use crate::crypto::lineage;
use crate::db::SovereignDb;
use crate::win32::ntfs;
use chrono::Utc;
use serde::Serialize;
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum LeaseDecision {
    Allow,
    Deny,
}

/// Constructive 3-state authorization algebra (MATH-03, inspired by open complemented
/// subsets `(A1, A0)` with explicit contradiction rejection; formal Lean proof pending).
/// Only `Verified` may ever produce `LeaseDecision::Allow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum AuthorityState {
    Verified,
    OutcomeUnknown,
    ContradictionRejected,
    Denied,
}

#[derive(Debug, Clone, Copy)]
pub struct Math03WitnessInput {
    pub allow_witness: bool,
    pub deny_witness: bool,
    pub headroom_mb: i64,
    pub e_stop_active: bool,
    pub already_consumed: bool,
    pub lease_expired: bool,
    pub direct_bypass_attempt: bool,
}

pub enum GateInput<'a> {
    Diagnostic { local_checks_passed: bool },
    Runtime(&'a Math03WitnessInput),
}

impl<'a> From<&'a Math03WitnessInput> for GateInput<'a> {
    fn from(value: &'a Math03WitnessInput) -> Self {
        Self::Runtime(value)
    }
}

/// Pure witness model only. Never mint a lease from a local diagnostic.
/// Missing or contradictory evidence can NEVER silently become execution permission.
pub fn evaluate_math03_gate<'a>(input: impl Into<GateInput<'a>>) -> (AuthorityState, LeaseDecision, &'static str) {
    let input = match input.into() {
        GateInput::Diagnostic { local_checks_passed } => {
            return classify_witnesses(false, !local_checks_passed);
        }
        GateInput::Runtime(value) => value,
    };
    if input.direct_bypass_attempt {
        return (
            AuthorityState::Denied,
            LeaseDecision::Deny,
            "DENY: MATH-03 direct bypass attempt rejected (unissued lease)",
        );
    }
    if input.e_stop_active {
        return (
            AuthorityState::Denied,
            LeaseDecision::Deny,
            "DENY: MATH-03 E-STOP active (fail-closed halt)",
        );
    }
    if input.already_consumed {
        return (
            AuthorityState::Denied,
            LeaseDecision::Deny,
            "DENY: MATH-03 single-use permit replay rejected (0->1 already consumed)",
        );
    }
    if input.lease_expired {
        return (
            AuthorityState::Denied,
            LeaseDecision::Deny,
            "DENY: MATH-03 lease TTL expired",
        );
    }
    if input.headroom_mb < 0 {
        return (
            AuthorityState::Denied,
            LeaseDecision::Deny,
            "DENY: MATH-03 negative resource headroom safety modulus violation",
        );
    }
    classify_witnesses(input.allow_witness, input.deny_witness)
}

fn classify_witnesses(allow: bool, deny: bool) -> (AuthorityState, LeaseDecision, &'static str) {
    match (allow, deny) {
        (true, true) => (
            AuthorityState::ContradictionRejected,
            LeaseDecision::Deny,
            "DENY: MATH-03 contradictory witnesses (A1 && A0)",
        ),
        (false, false) => (
            AuthorityState::OutcomeUnknown,
            LeaseDecision::Deny,
            "DENY: MATH-03 missing authorization evidence (OUTCOME_UNKNOWN)",
        ),
        (false, true) => (
            AuthorityState::Denied,
            LeaseDecision::Deny,
            "DENY: MATH-03 explicit denial witness (A0)",
        ),
        (true, false) => (
            AuthorityState::Verified,
            LeaseDecision::Allow,
            "ALLOW: MATH-03 constructive allow witness verified (A1 && !A0, headroom >= 0)",
        ),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CappoLeaseReceipt {
    pub assessment_id: String,
    pub lease_id: Option<String>,
    pub local_checks_passed: bool,
    pub execution_authorized: bool,
    pub decision: LeaseDecision,
    pub authority_state: AuthorityState,
    pub target_path: String,
    pub ttl_seconds: i64,
    pub checked_at: String,
    pub expires_at: Option<String>,
    pub blake3_verified: bool,
    pub lineage_valid: bool,
    pub owner_sid: String,
    pub owner_account: String,
    pub state_root: String,
    pub reasons: Vec<String>,
}

/// Local diagnostics cannot authenticate an actor or commit an effect.
pub fn evaluate_cappo_lease(
    db: &SovereignDb,
    cborlog_path: &Path,
    target_path: &Path,
    allow_external_s17: bool,
) -> Result<CappoLeaseReceipt, String> {
    let now = Utc::now();

    let target_str = target_path.to_str().ok_or("Invalid target path encoding")?.to_owned();
    let authority = ntfs::get_file_authority(target_path);

    let mut reasons = Vec::new();
    let mut blake3_verified = false;

    let verify = db.verify_ledger(cborlog_path, false)?;
    if !verify.lineage_valid {
        reasons.push("DENY: Invariant 5 GnomLedger or .cborlog CRC-32C integrity failed".to_string());
    }

    let asset = db.asset_at_path(&target_str)?;

    let mut asset_registered = false;
    let mut law25_blocked = false;

    match asset {
        None => {
            reasons.push("DENY: Asset is not registered in veklom.db (unverified shadow file)".to_string());
        }
        Some(rec) => {
            asset_registered = true;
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

            if rec
                    .law25_flags
                    .iter()
                    .any(|f| f == "LAW25_S17_EXTERNAL_REMOTE_ENDPOINT")
            {
                law25_blocked = true;
                reasons.push("DENY: Blocked by Quebec Law 25 Section 17 (external non-Canadian remote endpoint without explicit override)".to_string());
            }
        }
    }

    if allow_external_s17 {
        reasons.push("DENY: Local callers cannot override external endpoint policy".into());
    }
    let local_checks_passed = blake3_verified && verify.lineage_valid && asset_registered
        && !law25_blocked && reasons.is_empty();
    reasons.push("DENY: Diagnostic only. No authenticated identity, authoritative policy, operation-bound grant, execution boundary or durable effect receipt verified here. Use CAPPO.".into());

    // Absence of a CAPPO witness is unknown even when every disk check passes.
    // Never infer a grant from local state. No caller-supplied runtime flags.
    let (authority_state, _, reason) = evaluate_math03_gate(GateInput::Diagnostic { local_checks_passed });
    reasons.push(reason.into());
    Ok(CappoLeaseReceipt {
        assessment_id: Uuid::new_v4().to_string(),
        lease_id: None,
        local_checks_passed,
        execution_authorized: false,
        decision: LeaseDecision::Deny,
        authority_state,
        target_path: target_str,
        ttl_seconds: 0,
        checked_at: now.to_rfc3339(),
        expires_at: None,
        blake3_verified,
        lineage_valid: verify.lineage_valid,
        owner_sid: authority.owner_sid,
        owner_account: authority.owner_account,
        state_root: verify.latest_state_root,
        reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_witness_and_runtime_combinations_fail_closed() {
        for bits in 0u8..64 {
            for headroom_mb in [-1, 0, 1] {
                let input = Math03WitnessInput {
                    allow_witness: bits & 1 != 0,
                    deny_witness: bits & 2 != 0,
                    e_stop_active: bits & 4 != 0,
                    already_consumed: bits & 8 != 0,
                    lease_expired: bits & 16 != 0,
                    direct_bypass_attempt: bits & 32 != 0,
                    headroom_mb,
                };
                let (state, decision, _) = evaluate_math03_gate(&input);
                let eligible = bits == 1 && headroom_mb >= 0;
                assert_eq!(decision == LeaseDecision::Allow, eligible);
                assert_eq!(state == AuthorityState::Verified, eligible);
            }
        }
    }

    fn base_valid() -> Math03WitnessInput {
        Math03WitnessInput {
            allow_witness: true,
            deny_witness: false,
            headroom_mb: 128,
            e_stop_active: false,
            already_consumed: false,
            lease_expired: false,
            direct_bypass_attempt: false,
        }
    }

    #[test]
    fn test_math03_1_valid_authorization_permits() {
        let (st, dec, _) = evaluate_math03_gate(&base_valid());
        assert_eq!(st, AuthorityState::Verified);
        assert_eq!(dec, LeaseDecision::Allow);
    }

    #[test]
    fn test_math03_2_missing_evidence_denies_as_unknown() {
        let mut inp = base_valid();
        inp.allow_witness = false;
        inp.deny_witness = false;
        let (st, dec, _) = evaluate_math03_gate(&inp);
        assert_eq!(st, AuthorityState::OutcomeUnknown);
        assert_eq!(dec, LeaseDecision::Deny);
    }

    #[test]
    fn test_math03_3_contradictory_witnesses_reject() {
        let mut inp = base_valid();
        inp.allow_witness = true;
        inp.deny_witness = true;
        let (st, dec, _) = evaluate_math03_gate(&inp);
        assert_eq!(st, AuthorityState::ContradictionRejected);
        assert_eq!(dec, LeaseDecision::Deny);
    }

    #[test]
    fn test_math03_4_negative_headroom_denies() {
        let mut inp = base_valid();
        inp.headroom_mb = -1;
        let (st, dec, _) = evaluate_math03_gate(&inp);
        assert_eq!(st, AuthorityState::Denied);
        assert_eq!(dec, LeaseDecision::Deny);
    }

    #[test]
    fn test_math03_5_replay_rejected() {
        let mut inp = base_valid();
        inp.already_consumed = true;
        let (st, dec, _) = evaluate_math03_gate(&inp);
        assert_eq!(st, AuthorityState::Denied);
        assert_eq!(dec, LeaseDecision::Deny);
    }

    #[test]
    fn test_math03_6_estop_blocks() {
        let mut inp = base_valid();
        inp.e_stop_active = true;
        let (st, dec, _) = evaluate_math03_gate(&inp);
        assert_eq!(st, AuthorityState::Denied);
        assert_eq!(dec, LeaseDecision::Deny);
    }

    #[test]
    fn test_math03_7_expired_lease_denies() {
        let mut inp = base_valid();
        inp.lease_expired = true;
        let (st, dec, _) = evaluate_math03_gate(&inp);
        assert_eq!(st, AuthorityState::Denied);
        assert_eq!(dec, LeaseDecision::Deny);
    }

    #[test]
    fn test_math03_8_direct_bypass_rejected() {
        let mut inp = base_valid();
        inp.direct_bypass_attempt = true;
        let (st, dec, _) = evaluate_math03_gate(&inp);
        assert_eq!(st, AuthorityState::Denied);
        assert_eq!(dec, LeaseDecision::Deny);
    }
}
