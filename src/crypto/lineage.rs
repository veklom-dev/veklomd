use crate::crypto::jcs;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Genesis state root CR0 (64 lowercase hex chars of SHA-256("VEKLOM_GENESIS_CR0"))
pub fn genesis_state_root() -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"VEKLOM_GENESIS_CR0");
    hex::encode(hasher.finalize())
}

/// Fast AVX-512/SIMD BLAKE3 content hash for a file on disk.
pub fn blake3_file(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("open {}: {}", path.display(), e))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read {}: {}", path.display(), e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

/// Computes GnomLedger BLAKE3 entry hash:
/// entry_hash = BLAKE3(prev_hash || file_id || content_hash || owner_sid || timestamp)
pub fn blake3_ledger_entry(
    prev_hash: &str,
    file_id: &str,
    content_hash: &str,
    owner_sid: &str,
    timestamp: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(file_id.as_bytes());
    hasher.update(b"|");
    hasher.update(content_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(owner_sid.as_bytes());
    hasher.update(b"|");
    hasher.update(timestamp.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Invariant 5 State Root Lineage:
/// S_k = SHA-256(lowercase_hex(S_{k-1}) || lowercase_hex(SHA-256(CanonicalReceiptBytes_k)))
/// Forms a 128-byte ASCII preimage per Section 6.2 of the Veklom Forensic Hardening Spec.
pub fn compute_state_root(prev_root_hex: &str, receipt_obj: &Value) -> Result<(String, String), String> {
    let canonical_bytes = jcs::canonicalize(receipt_obj)?;
    let receipt_hash_hex = hex::encode(Sha256::digest(&canonical_bytes));
    let preimage = format!("{}{}", prev_root_hex.to_lowercase(), receipt_hash_hex);
    let next_root_hex = hex::encode(Sha256::digest(preimage.as_bytes()));
    let canonical_str = String::from_utf8(canonical_bytes).map_err(|e| e.to_string())?;
    Ok((next_root_hex, canonical_str))
}

pub fn verify_invariant5(prev_root_hex: &str, receipt_jcs: &str, expected_root_hex: &str) -> bool {
    let receipt_hash_hex = hex::encode(Sha256::digest(receipt_jcs.as_bytes()));
    let preimage = format!("{}{}", prev_root_hex.to_lowercase(), receipt_hash_hex);
    let computed = hex::encode(Sha256::digest(preimage.as_bytes()));
    constant_time_eq(computed.as_bytes(), expected_root_hex.to_lowercase().as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_invariant5_chain() {
        let cr0 = genesis_state_root();
        let receipt = json!({
            "asset_id": "test-1",
            "event": "DISCOVERED",
            "blake3": "abc123",
            "delta_c": -0.0
        });
        let (s1, jcs_str) = compute_state_root(&cr0, &receipt).unwrap();
        assert!(verify_invariant5(&cr0, &jcs_str, &s1));
        assert!(!verify_invariant5(&cr0, &jcs_str, &cr0));
    }
}
