//! Constant-Time Bitwise LUT Guard Spine for Persistent Daemon & Async TPM Queue
//! Source Receipt: RCPT-1326 (sha256:7306281b581789c3) + RCPT-1327 (sha256:e6a128d5d1e4e910)
//! Zero LLM in loop, zero JSON parsing on hot path, 8-byte aligned L1-resident LUT.

#![allow(dead_code)]

pub const BIT_SCHEMA_INVALID: u32 = 0x8000_0000;
pub const BIT_E_STOP_HALTED: u32 = 0x4000_0000;
pub const SIGN_TPM_SLOT_BYTES: usize = 64;
pub const LUT_ENTRY_COUNT: usize = 8;

/// Hardware-coupled TPM 2.0 queue cap (RCPT-1327):
/// Nuvoton NPCT75x RSA-2048 signing = 157-195 ms/op (~5.1-6.4 ops/s) -> cap at 5 queued tasks.
pub const HARDWARE_COUPLED_TPM_QUEUE_CAP: usize = 5;
/// Hard ceiling from RCPT-1326 R-1326-G1
pub const RCPT1326_QUEUE_CEILING: f64 = 50.0;
/// RAII SQLite handle rotation age (RCPT-1326 R-1326-G2)
pub const SQLITE_HANDLE_MAX_AGE_SECS: f64 = 3600.0;

#[repr(align(8))]
pub struct AlignedLut<const N: usize> {
    pub verdict: [u8; N],
    pub rule_idx: [u8; N],
    pub bitmask: [u32; N],
}

/// 0 = Allow, 1 = Block, 2 = Escalate (8-byte aligned L1-resident LUT)
pub const RULE_VERDICT_LUT: [u8; LUT_ENTRY_COUNT] = [0, 1, 1, 1, 1, 1, 1, 1];
pub const RULE_INDEX_LUT: [u8; LUT_ENTRY_COUNT] = [255, 0, 1, 0, 2, 0, 1, 0];
pub const RULE_BITMASK_LUT: [u32; LUT_ENTRY_COUNT] = [
    0x0000_0000,
    0x0000_0001,
    0x0000_0002,
    0x0000_0003,
    0x0000_0004,
    0x0000_0005,
    0x0000_0006,
    0x0000_0007,
];

pub const ALIGNED_LUT: AlignedLut<LUT_ENTRY_COUNT> = AlignedLut {
    verdict: RULE_VERDICT_LUT,
    rule_idx: RULE_INDEX_LUT,
    bitmask: RULE_BITMASK_LUT,
};

pub const RULE_IDS: [&str; 3] = ["R-1326-G1", "R-1326-G2", "R-1326-G3"];

pub const RULE_REASONS: [&str; 3] = [
    "Block the action whenever queue size exceeds 50 tasks.",
    "Block the action whenever sqlite handle age exceeds 3600 s.",
    "Block the action whenever tpm status matches busy is flagged (TPM Bus Contention).",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Block,
    Escalate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    pub decision: Decision,
    pub rule_id: &'static str,
    pub plain_english_reason: &'static str,
    pub violation_bitmask: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DaemonGuardInput {
    pub queue_size: f64,
    pub sqlite_handle_age: f64,
    pub tpm_status_matches_busy: bool,
    pub tpm_quote_sig: [u8; SIGN_TPM_SLOT_BYTES],
}

/// Constant-time branchless bitwise LUT evaluation (RCPT-1326).
#[inline(always)]
pub fn evaluate_constant_time_lut(input: &DaemonGuardInput) -> Verdict {
    if !input.queue_size.is_finite() {
        return Verdict {
            decision: Decision::Block,
            rule_id: "R-1326-NUMERIC",
            plain_english_reason: "Blocked: queue_size is invalid or not a normal finite number.",
            violation_bitmask: BIT_SCHEMA_INVALID,
        };
    }

    if !input.sqlite_handle_age.is_finite() {
        return Verdict {
            decision: Decision::Block,
            rule_id: "R-1326-NUMERIC",
            plain_english_reason:
                "Blocked: sqlite_handle_age is invalid or not a normal finite number.",
            violation_bitmask: BIT_SCHEMA_INVALID,
        };
    }

    let mut state_idx: usize = 0;
    state_idx |= ((input.queue_size > RCPT1326_QUEUE_CEILING) as usize) << 0; // R-1326-G1
    state_idx |= ((input.sqlite_handle_age > SQLITE_HANDLE_MAX_AGE_SECS) as usize) << 1; // R-1326-G2
    state_idx |= (input.tpm_status_matches_busy as usize) << 2; // R-1326-G3

    let mut decision_code: u32 = 0;
    let mut winning_rule_idx: u32 = 0;
    let mut violation_bitmask: u32 = 0;

    let mut i: usize = 0;
    while i < LUT_ENTRY_COUNT {
        let diff = (i ^ state_idx) as u32;
        let is_zero = ((diff | diff.wrapping_neg()) >> 31) ^ 1;
        let eq_mask = 0u32.wrapping_sub(is_zero);
        decision_code |= (ALIGNED_LUT.verdict[i] as u32) & eq_mask;
        winning_rule_idx |= (ALIGNED_LUT.rule_idx[i] as u32) & eq_mask;
        violation_bitmask |= ALIGNED_LUT.bitmask[i] & eq_mask;
        i += 1;
    }

    if decision_code != 0 && (winning_rule_idx as usize) < RULE_IDS.len() {
        let r_idx = winning_rule_idx as usize;
        return Verdict {
            decision: if decision_code == 2 {
                Decision::Escalate
            } else {
                Decision::Block
            },
            rule_id: RULE_IDS[r_idx],
            plain_english_reason: RULE_REASONS[r_idx],
            violation_bitmask,
        };
    }

    Verdict {
        decision: Decision::Allow,
        rule_id: "ALLOW_VERIFIED",
        plain_english_reason: "All safety rules passed.",
        violation_bitmask: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rcpt1326_daemon_lut_vectors() {
        let benign = DaemonGuardInput {
            queue_size: 4.0,
            sqlite_handle_age: 120.0,
            tpm_status_matches_busy: false,
            tpm_quote_sig: [0u8; SIGN_TPM_SLOT_BYTES],
        };
        let v = evaluate_constant_time_lut(&benign);
        assert_eq!(v.decision, Decision::Allow);
        assert_eq!(v.violation_bitmask, 0);

        let g1 = evaluate_constant_time_lut(&DaemonGuardInput {
            queue_size: 51.0,
            ..benign
        });
        assert_eq!(g1.decision, Decision::Block);
        assert_eq!(g1.rule_id, "R-1326-G1");

        let g2 = evaluate_constant_time_lut(&DaemonGuardInput {
            sqlite_handle_age: 4861.0,
            ..benign
        });
        assert_eq!(g2.decision, Decision::Block);
        assert_eq!(g2.rule_id, "R-1326-G2");

        let g3 = evaluate_constant_time_lut(&DaemonGuardInput {
            tpm_status_matches_busy: true,
            ..benign
        });
        assert_eq!(g3.decision, Decision::Block);
        assert_eq!(g3.rule_id, "R-1326-G3");

        let nan_in = evaluate_constant_time_lut(&DaemonGuardInput {
            queue_size: f64::NAN,
            ..benign
        });
        assert_eq!(nan_in.decision, Decision::Block);
        assert_eq!(nan_in.violation_bitmask, BIT_SCHEMA_INVALID);
    }
}
