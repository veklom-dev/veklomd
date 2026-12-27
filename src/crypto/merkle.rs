//! RFC 6962 Domain-Separated Binary Merkle Tree (SCITT / CCF Aligned)
//! - Leaf hash:     SHA-256(0x00 || payload)   (prevents second-preimage attacks)
//! - Internal hash: SHA-256(0x01 || left || right)
//! - Provides O(log n) Inclusion Proofs and O(log n) Append-Only Consistency Proofs.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

pub fn hash_leaf(payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([LEAF_PREFIX]);
    h.update(payload);
    h.finalize().into()
}

pub fn hash_children(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([NODE_PREFIX]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Largest power of 2 strictly less than `n` (for n >= 2).
fn largest_power_of_two_less_than(n: usize) -> usize {
    let mut k = 1usize;
    while (k << 1) < n {
        k <<= 1;
    }
    k
}

/// Computes the RFC 6962 Merkle Tree Head (MTH) over a slice of leaf hashes.
pub fn compute_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => Sha256::digest([]).into(),
        1 => leaves[0],
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = compute_root(&leaves[..k]);
            let right = compute_root(&leaves[k..]);
            hash_children(&left, &right)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InclusionProof {
    pub standard: String,
    pub leaf_index: usize,
    pub tree_size: usize,
    pub leaf_hash: String,
    pub root_hash: String,
    pub audit_path: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsistencyProof {
    pub standard: String,
    pub old_size: usize,
    pub new_size: usize,
    pub old_root: String,
    pub new_root: String,
    pub proof_hashes: Vec<String>,
}

fn build_audit_path(m: usize, leaves: &[[u8; 32]], out: &mut Vec<[u8; 32]>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m < k {
        build_audit_path(m, &leaves[..k], out);
        out.push(compute_root(&leaves[k..]));
    } else {
        build_audit_path(m - k, &leaves[k..], out);
        out.push(compute_root(&leaves[..k]));
    }
}

/// Generates an RFC 6962 O(log n) inclusion proof for `leaf_index`.
pub fn prove_inclusion(leaves: &[[u8; 32]], leaf_index: usize) -> Result<InclusionProof, String> {
    if leaf_index >= leaves.len() {
        return Err(format!(
            "leaf_index {} out of bounds for tree_size {}",
            leaf_index,
            leaves.len()
        ));
    }
    let mut path = Vec::new();
    build_audit_path(leaf_index, leaves, &mut path);
    let root = compute_root(leaves);
    Ok(InclusionProof {
        standard: "RFC6962-SCITT-SHA256".to_string(),
        leaf_index,
        tree_size: leaves.len(),
        leaf_hash: hex::encode(leaves[leaf_index]),
        root_hash: hex::encode(root),
        audit_path: path.into_iter().map(hex::encode).collect(),
    })
}

/// Verifies an RFC 6962 inclusion proof offline with zero access to other leaves.
pub fn verify_inclusion(proof: &InclusionProof) -> Result<bool, String> {
    if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
        return Ok(false);
    }
    let mut hash: [u8; 32] = hex::decode(&proof.leaf_hash)
        .map_err(|e| format!("invalid leaf_hash hex: {}", e))?
        .try_into()
        .map_err(|_| "leaf_hash must be 32 bytes".to_string())?;
    let expected_root: [u8; 32] = hex::decode(&proof.root_hash)
        .map_err(|e| format!("invalid root_hash hex: {}", e))?
        .try_into()
        .map_err(|_| "root_hash must be 32 bytes".to_string())?;

    let mut fn_idx = proof.leaf_index;
    let mut sn = proof.tree_size - 1;

    for hex_node in &proof.audit_path {
        let sib: [u8; 32] = hex::decode(hex_node)
            .map_err(|e| format!("invalid audit_path hex: {}", e))?
            .try_into()
            .map_err(|_| "audit_path hash must be 32 bytes".to_string())?;
        if sn == 0 {
            return Ok(false);
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            hash = hash_children(&sib, &hash);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            hash = hash_children(&hash, &sib);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }

    Ok(sn == 0 && hash == expected_root)
}

fn subproof(m: usize, leaves: &[[u8; 32]], complete: bool, out: &mut Vec<[u8; 32]>) {
    let n = leaves.len();
    if m == n {
        if !complete {
            out.push(compute_root(leaves));
        }
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if m <= k {
        subproof(m, &leaves[..k], complete, out);
        out.push(compute_root(&leaves[k..]));
    } else {
        subproof(m - k, &leaves[k..], false, out);
        out.push(compute_root(&leaves[..k]));
    }
}

/// Generates an RFC 6962 O(log n) append-only consistency proof between `old_size` and `leaves.len()`.
pub fn prove_consistency(leaves: &[[u8; 32]], old_size: usize) -> Result<ConsistencyProof, String> {
    let new_size = leaves.len();
    if old_size == 0 || old_size > new_size {
        return Err(format!(
            "invalid consistency range: old_size={} new_size={}",
            old_size, new_size
        ));
    }
    let old_root = compute_root(&leaves[..old_size]);
    let new_root = compute_root(leaves);
    let mut hashes = Vec::new();
    if old_size < new_size {
        subproof(old_size, leaves, true, &mut hashes);
    }
    Ok(ConsistencyProof {
        standard: "RFC6962-SCITT-SHA256".to_string(),
        old_size,
        new_size,
        old_root: hex::encode(old_root),
        new_root: hex::encode(new_root),
        proof_hashes: hashes.into_iter().map(hex::encode).collect(),
    })
}

/// Verifies an RFC 6962 append-only consistency proof offline (RFC 6962 §2.1.4.2 / RFC 9162 §2.1.4.2).
pub fn verify_consistency(proof: &ConsistencyProof) -> Result<bool, String> {
    let first = proof.old_size;
    let second = proof.new_size;
    if first == 0 || first > second {
        return Ok(false);
    }
    let old_root: [u8; 32] = hex::decode(&proof.old_root)
        .map_err(|e| format!("invalid old_root hex: {}", e))?
        .try_into()
        .map_err(|_| "old_root must be 32 bytes".to_string())?;
    let new_root: [u8; 32] = hex::decode(&proof.new_root)
        .map_err(|e| format!("invalid new_root hex: {}", e))?
        .try_into()
        .map_err(|_| "new_root must be 32 bytes".to_string())?;

    if first == second {
        return Ok(proof.proof_hashes.is_empty() && old_root == new_root);
    }
    if proof.proof_hashes.is_empty() {
        return Ok(false);
    }

    let mut nodes: Vec<[u8; 32]> = Vec::with_capacity(proof.proof_hashes.len() + 1);
    let first_is_pow2 = first.is_power_of_two();
    if first_is_pow2 {
        nodes.push(old_root);
    }
    for h in &proof.proof_hashes {
        let arr: [u8; 32] = hex::decode(h)
            .map_err(|e| format!("invalid proof_hashes hex: {}", e))?
            .try_into()
            .map_err(|_| "proof hash must be 32 bytes".to_string())?;
        nodes.push(arr);
    }

    let mut fn_idx = first - 1;
    let mut sn = second - 1;
    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn >>= 1;
    }

    let mut fr = nodes[0];
    let mut sr = nodes[0];

    for c in &nodes[1..] {
        if sn == 0 {
            return Ok(false);
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            fr = hash_children(c, &fr);
            sr = hash_children(c, &sr);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            sr = hash_children(&sr, c);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }

    Ok(sn == 0 && fr == old_root && sr == new_root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc6962_domain_separation_and_inclusion_proofs() {
        // Verify 0x00 vs 0x01 domain separation prevents second-preimage forgery
        let a = hash_leaf(b"event-a");
        let b = hash_leaf(b"event-b");
        let parent = hash_children(&a, &b);
        let mut concat = Vec::with_capacity(64);
        concat.extend_from_slice(&a);
        concat.extend_from_slice(&b);
        assert_ne!(parent, hash_leaf(&concat), "0x00/0x01 domain separation must hold");

        // Verify inclusion proofs across tree sizes 1..=17
        for size in 1..=17usize {
            let leaves: Vec<[u8; 32]> = (0..size)
                .map(|i| hash_leaf(format!("veklom-receipt-{}", i).as_bytes()))
                .collect();
            for idx in 0..size {
                let mut proof = prove_inclusion(&leaves, idx).unwrap();
                assert!(verify_inclusion(&proof).unwrap(), "failed size={} idx={}", size, idx);
                // Tamper with leaf hash -> must fail closed
                proof.leaf_hash = hex::encode(hash_leaf(b"tampered"));
                assert!(!verify_inclusion(&proof).unwrap(), "tampered leaf must fail");
            }
        }
    }

    #[test]
    fn test_rfc6962_append_only_consistency_proofs() {
        let all_leaves: Vec<[u8; 32]> = (0..25usize)
            .map(|i| hash_leaf(format!("gnomledger-epoch-{}", i).as_bytes()))
            .collect();

        for new_size in 1..=25usize {
            for old_size in 1..=new_size {
                let mut cp = prove_consistency(&all_leaves[..new_size], old_size).unwrap();
                assert!(
                    verify_consistency(&cp).unwrap(),
                    "consistency failed old={} new={}",
                    old_size,
                    new_size
                );
                if old_size < new_size {
                    cp.old_root = hex::encode(hash_leaf(b"rewritten-history"));
                    assert!(
                        !verify_consistency(&cp).unwrap(),
                        "rewritten history must fail consistency verification"
                    );
                }
            }
        }
    }
}
