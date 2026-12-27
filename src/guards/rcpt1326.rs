// Mounted from RCPT-1326 Cartridge IR (rcpt-1326-a-sovereign-windows-execution-bo)
// Schema: veklom.cartridge.ir.v1 | Digest: sha256:1b220ddaa5071401
// Constant-Time Bitwise LUT Spine (RCPT-1310) | LUT Digest: sha256:5b9aea227734fcff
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

pub const RULE_IDS: [&str; 3] = ["R-1326-G1", "R-1326-G2", "R-1326-G3"];
pub const RULE_REASONS: [&str; 3] = [
    "Block the action whenever cachemiss is flagged (fail-closed policy gate).",
    "Block the action whenever cachettl drops below 100 ms (background refresh required).",
    "Block the action whenever signatureinvalid is flagged (TPM signature verification failed).",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum Decision {
    Allow,
    Block,
    Escalate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct Verdict {
    pub decision: Decision,
    pub rule_id: &'static str,
    pub plain_english_reason: &'static str,
    pub violation_bitmask: u32,
}

#[repr(C)]
pub struct CartridgeInput {
    pub cachemiss: bool,
    pub cachettl: f64,
    pub signatureinvalid: bool,
    pub tpm_quote_sig: [u8; SIGN_TPM_SLOT_BYTES],
}

#[inline(always)]
pub fn evaluate_cartridge(input: &CartridgeInput) -> Verdict {
    if !input.cachettl.is_finite() {
        return Verdict {
            decision: Decision::Block,
            rule_id: "R-1326-NUMERIC",
            plain_english_reason: "Blocked: cachettl is invalid or not a normal finite number.",
            violation_bitmask: BIT_SCHEMA_INVALID,
        };
    }

    let mut state_idx: usize = 0;
    state_idx |= (input.cachemiss as usize) << 0; // R-1326-G1
    state_idx |= ((input.cachettl < 100f64) as usize) << 1; // R-1326-G2
    state_idx |= (input.signatureinvalid as usize) << 2; // R-1326-G3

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
