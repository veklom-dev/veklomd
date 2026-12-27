//! Constant-Time Bitwise LUT Guard Spine for Shared-Memory Ring Buffer IPC
//! Source Receipt: RCPT-1330 (sha256:ea459d694b41fa3e)
//! Zero LLM in loop, zero JSON parsing on hot path, 8-byte aligned L1-resident LUT.

#![allow(dead_code)]

pub const BIT_SCHEMA_INVALID: u32 = 0x8000_0000;
pub const SIGN_TPM_SLOT_BYTES: usize = 64;
pub const LUT_ENTRY_COUNT: usize = 8;

#[repr(align(8))]
pub struct AlignedLut<const N: usize> {
    pub verdict: [u8; N],
    pub rule_idx: [u8; N],
    pub bitmask: [u32; N],
}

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

pub const RULE_IDS: [&str; 3] = ["R-1330-G1", "R-1330-G2", "R-1330-G3"];

pub const RULE_REASONS: [&str; 3] = [
    "Block the action whenever cache miss rate exceeds 10 %.",
    "Block the action whenever page fault count exceeds 0.",
    "Block the action whenever producer heartbeat timeout is flagged (Process Crash Recovery).",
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
pub struct ShmGuardInput {
    pub cache_miss_rate: f64,
    pub page_fault_count: f64,
    pub producer_heartbeat_timeout: bool,
    pub tpm_quote_sig: [u8; SIGN_TPM_SLOT_BYTES],
}

#[inline(always)]
pub fn evaluate_constant_time_lut(input: &ShmGuardInput) -> Verdict {
    if !input.cache_miss_rate.is_finite() || !input.page_fault_count.is_finite() {
        return Verdict {
            decision: Decision::Block,
            rule_id: "R-1330-NUMERIC",
            plain_english_reason: "Blocked: non-finite numeric telemetry input.",
            violation_bitmask: BIT_SCHEMA_INVALID,
        };
    }

    let mut state_idx: usize = 0;
    state_idx |= ((input.cache_miss_rate > 10.0) as usize) << 0; // R-1330-G1
    state_idx |= ((input.page_fault_count > 0.0) as usize) << 1; // R-1330-G2
    state_idx |= (input.producer_heartbeat_timeout as usize) << 2; // R-1330-G3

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
