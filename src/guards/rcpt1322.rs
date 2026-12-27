// Mounted from RCPT-1322 Cartridge IR (rcpt-1322-a-two-tier-fts5-cached-neural-em)
// Schema: veklom.cartridge.ir.v1 | Digest: sha256:9ef3b9e0bc977e34
// Constant-Time Bitwise LUT Spine (RCPT-1310) | LUT Digest: sha256:398167d836b9918d
// Zero LLM in loop, zero JSON parsing, 8-byte aligned L1-resident LUT, 1-to-1 rule_id + plain_english_reason
#![allow(dead_code)]

pub const BIT_SCHEMA_INVALID: u32 = 0x8000_0000;
pub const BIT_E_STOP_HALTED: u32 = 0x4000_0000;
pub const SIGN_TPM_SLOT_BYTES: usize = 64;
pub const PROOF_TRACE_CACHE_SLOTS: usize = 512;
pub const LUT_ENTRY_COUNT: usize = 8;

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

pub const RULE_IDS: [&str; 3] = ["R-1322-G1", "R-1322-G2", "R-1322-G3"];

pub const RULE_REASONS: [&str; 3] = [
    "Block the action whenever p95 latency exceeds 5 ms.",
    "Block the action whenever hash mismatch is flagged (Cache Poisoning Test).",
    "Block the action whenever recall drops below 50 %.",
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
    pub p95_latency: f64,
    pub hash_mismatch: bool,
    pub recall: f64,
    pub tpm_quote_sig: [u8; SIGN_TPM_SLOT_BYTES],
}

#[derive(Clone, Copy, Debug)]
pub struct ProofCacheEntry {
    pub input_hash: u64,
    pub bitmask: u32,
    pub valid: bool,
}

pub struct GuardSpine {
    pub e_stop_halted: bool,
    cache: [ProofCacheEntry; PROOF_TRACE_CACHE_SLOTS],
}

impl GuardSpine {
    pub const fn new() -> Self {
        Self {
            e_stop_halted: false,
            cache: [ProofCacheEntry {
                input_hash: 0,
                bitmask: 0,
                valid: false,
            }; PROOF_TRACE_CACHE_SLOTS],
        }
    }

    #[inline(always)]
    pub fn evaluate(&mut self, input: &CartridgeInput, input_hash: u64) -> u32 {
        if self.e_stop_halted {
            return BIT_E_STOP_HALTED;
        }
        let slot = (input_hash as usize) & (PROOF_TRACE_CACHE_SLOTS - 1);
        if self.cache[slot].valid && self.cache[slot].input_hash == input_hash {
            return self.cache[slot].bitmask;
        }
        let bitmask = evaluate_constant_time_lut(input).violation_bitmask;
        self.cache[slot] = ProofCacheEntry {
            input_hash,
            bitmask,
            valid: true,
        };
        bitmask
    }
}

/// Constant-time branchless bitwise LUT evaluation (RCPT-1310 / RCPT-1322).
#[inline(always)]
pub fn evaluate_constant_time_lut(input: &CartridgeInput) -> Verdict {
    if !input.p95_latency.is_finite() {
        return Verdict {
            decision: Decision::Block,
            rule_id: "R-1322-NUMERIC",
            plain_english_reason: "Blocked: p95_latency is invalid or not a normal finite number.",
            violation_bitmask: BIT_SCHEMA_INVALID,
        };
    }

    if !input.recall.is_finite() {
        return Verdict {
            decision: Decision::Block,
            rule_id: "R-1322-NUMERIC",
            plain_english_reason: "Blocked: recall is invalid or not a normal finite number.",
            violation_bitmask: BIT_SCHEMA_INVALID,
        };
    }

    let mut state_idx: usize = 0;
    state_idx |= ((input.p95_latency > 5f64) as usize) << 0; // R-1322-G1
    state_idx |= ((input.hash_mismatch) as usize) << 1; // R-1322-G2
    state_idx |= ((input.recall < 50f64) as usize) << 2; // R-1322-G3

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

#[inline(always)]
pub fn evaluate_cartridge(input: &CartridgeInput) -> Verdict {
    evaluate_constant_time_lut(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rcpt1322_lut_falsifier_vectors() {
        let benign = evaluate_cartridge(&CartridgeInput {
            p95_latency: 3.75,
            hash_mismatch: false,
            recall: 62.5,
            tpm_quote_sig: [0u8; SIGN_TPM_SLOT_BYTES],
        });
        assert_eq!(benign.decision, Decision::Allow);
        assert_eq!(benign.violation_bitmask, 0);

        let g1 = evaluate_cartridge(&CartridgeInput {
            p95_latency: 6.75,
            hash_mismatch: false,
            recall: 62.5,
            tpm_quote_sig: [0u8; SIGN_TPM_SLOT_BYTES],
        });
        assert_eq!(g1.decision, Decision::Block);
        assert_eq!(g1.rule_id, "R-1322-G1");

        let g2 = evaluate_cartridge(&CartridgeInput {
            p95_latency: 3.7,
            hash_mismatch: true,
            recall: 64.25,
            tpm_quote_sig: [0u8; SIGN_TPM_SLOT_BYTES],
        });
        assert_eq!(g2.decision, Decision::Block);
        assert_eq!(g2.rule_id, "R-1322-G2");

        let g3 = evaluate_cartridge(&CartridgeInput {
            p95_latency: 3.65,
            hash_mismatch: false,
            recall: 32.5,
            tpm_quote_sig: [0u8; SIGN_TPM_SLOT_BYTES],
        });
        assert_eq!(g3.decision, Decision::Block);
        assert_eq!(g3.rule_id, "R-1322-G3");

        let nan_case = evaluate_cartridge(&CartridgeInput {
            p95_latency: f64::NAN,
            hash_mismatch: false,
            recall: 74.75,
            tpm_quote_sig: [0u8; SIGN_TPM_SLOT_BYTES],
        });
        assert_eq!(nan_case.decision, Decision::Block);
        assert_eq!(nan_case.violation_bitmask, BIT_SCHEMA_INVALID);
    }
}
