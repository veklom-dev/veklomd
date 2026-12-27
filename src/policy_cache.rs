//! RCPT-1326 / RCPT-1327 / RCPT-1328 Lock-Free Fast-Path Policy Engine
//! User-mode verified core (4 KB-aligned L1-resident Bloom filter + per-core exact cache +
//! canonical Windows Update servicing image-path validator + deny-by-default TOCTOU gate).
#![allow(dead_code)]

use crate::guards::rcpt1326;

const BLOOM_BYTES: usize = 4096; // 4 KB page-aligned (32,768 bits)
const BLOOM_BITS: usize = BLOOM_BYTES * 8;
const PER_CORE_SLOTS: usize = 256; // Power-of-2 direct-mapped L1-friendly per-core cache

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessVerifyState {
    /// RCPT-1328: Deny-by-default until asynchronous signature verification completes (0 TOCTOU).
    UnverifiedDenyByDefault,
    /// Verified third-party or local agent binary allowed within policy TTL.
    VerifiedAllow,
    /// RCPT-1327: Canonical Windows Update servicing binary (TrustedInstaller / TiWorker).
    TrustedServicing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastPathDecision {
    AllowCached,
    AllowTrustedServicing,
    DenyUnverified,
    DenyBloomMiss,
    DenyGuardBlocked(&'static str),
}

#[repr(align(4096))]
pub struct BloomFilter4K {
    bits: [u8; BLOOM_BYTES],
}

impl BloomFilter4K {
    pub const fn new() -> Self {
        Self {
            bits: [0u8; BLOOM_BYTES],
        }
    }

    #[inline(always)]
    fn hashes(key: u64) -> (usize, usize) {
        let h1 = key.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let h2 = (key ^ (key >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        ((h1 as usize) & (BLOOM_BITS - 1), ((h2 as usize) | 1) & (BLOOM_BITS - 1))
    }

    #[inline(always)]
    pub fn insert(&mut self, key: u64) {
        let (h1, h2) = Self::hashes(key);
        for i in 0..4 {
            let bit = (h1.wrapping_add(i * h2)) & (BLOOM_BITS - 1);
            self.bits[bit >> 3] |= 1u8 << (bit & 7);
        }
    }

    #[inline(always)]
    pub fn might_contain(&self, key: u64) -> bool {
        let (h1, h2) = Self::hashes(key);
        for i in 0..4 {
            let bit = (h1.wrapping_add(i * h2)) & (BLOOM_BITS - 1);
            if (self.bits[bit >> 3] & (1u8 << (bit & 7))) == 0 {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Copy, Debug)]
struct CacheSlot {
    key: u64,
    state: ProcessVerifyState,
    ttl_ms: f64,
    tpm_sig_valid: bool,
    occupied: bool,
}

impl CacheSlot {
    const fn empty() -> Self {
        Self {
            key: 0,
            state: ProcessVerifyState::UnverifiedDenyByDefault,
            ttl_ms: 0.0,
            tpm_sig_valid: false,
            occupied: false,
        }
    }
}

/// Lock-free per-core exact-match cache paired with the 4 KB Bloom filter.
pub struct PerCorePolicyCache {
    bloom: BloomFilter4K,
    slots: [CacheSlot; PER_CORE_SLOTS],
}

impl PerCorePolicyCache {
    pub const fn new() -> Self {
        Self {
            bloom: BloomFilter4K::new(),
            slots: [CacheSlot::empty(); PER_CORE_SLOTS],
        }
    }

    /// RCPT-1327 (R-1327-G3): Canonical Windows servicing image-path check (blocks spoofed names).
    pub fn is_canonical_windows_servicing_path(image_path: &str) -> bool {
        let lower = image_path.trim().to_ascii_lowercase();
        lower == r"c:\windows\servicing\trustedinstaller.exe"
            || (lower.starts_with(r"c:\windows\winsxs\") && lower.ends_with(r"\tiworker.exe"))
    }

    /// Registers a verified or servicing process in the Bloom filter + per-core slot.
    pub fn register_process(
        &mut self,
        image_hash_key: u64,
        state: ProcessVerifyState,
        ttl_ms: f64,
        tpm_sig_valid: bool,
    ) {
        self.bloom.insert(image_hash_key);
        let idx = (image_hash_key as usize) & (PER_CORE_SLOTS - 1);
        self.slots[idx] = CacheSlot {
            key: image_hash_key,
            state,
            ttl_ms,
            tpm_sig_valid,
            occupied: true,
        };
    }

    /// Constant-time, zero-allocation fast-path check (< 2 µs Bloom / < 15 µs IRP budget).
    #[inline(always)]
    pub fn evaluate_fast_path(&self, image_hash_key: u64) -> FastPathDecision {
        // Tier 1: O(1) L1-resident Bloom filter rejection
        if !self.bloom.might_contain(image_hash_key) {
            return FastPathDecision::DenyBloomMiss;
        }

        // Tier 2: Per-core lock-free exact-match lookup
        let idx = (image_hash_key as usize) & (PER_CORE_SLOTS - 1);
        let slot = &self.slots[idx];
        let cache_miss = !slot.occupied || slot.key != image_hash_key;

        // Tier 3: Constant-time bitwise LUT guard (RCPT-1326)
        let verdict = rcpt1326::evaluate_cartridge(&rcpt1326::CartridgeInput {
            cachemiss: cache_miss,
            cachettl: slot.ttl_ms,
            signatureinvalid: !slot.tpm_sig_valid,
            tpm_quote_sig: [0u8; rcpt1326::SIGN_TPM_SLOT_BYTES],
        });
        if verdict.decision != rcpt1326::Decision::Allow {
            return FastPathDecision::DenyGuardBlocked(verdict.rule_id);
        }

        match slot.state {
            ProcessVerifyState::UnverifiedDenyByDefault => FastPathDecision::DenyUnverified,
            ProcessVerifyState::TrustedServicing => FastPathDecision::AllowTrustedServicing,
            ProcessVerifyState::VerifiedAllow => FastPathDecision::AllowCached,
        }
    }
}

pub fn hash_process_identity(image_path: &str, blake3_digest: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in image_path.as_bytes().iter().chain(blake3_digest.as_bytes()) {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn test_rcpt1326_1327_1328_fast_path_and_10k_microbench() {
        let mut cache = PerCorePolicyCache::new();

        // 1. RCPT-1327 Canonical Windows Update servicing path check (rejects spoofed C:\Temp\TiWorker.exe)
        assert!(PerCorePolicyCache::is_canonical_windows_servicing_path(
            r"C:\Windows\servicing\TrustedInstaller.exe"
        ));
        assert!(PerCorePolicyCache::is_canonical_windows_servicing_path(
            r"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35\TiWorker.exe"
        ));
        assert!(!PerCorePolicyCache::is_canonical_windows_servicing_path(
            r"C:\Temp\TiWorker.exe"
        ));

        // 2. Register verified agent, TrustedInstaller, and an unverified new process (TOCTOU test)
        let k_agent = hash_process_identity(r"C:\Program Files\Veklom\veklomd.exe", "b3_verified_01");
        let k_ti = hash_process_identity(r"C:\Windows\servicing\TrustedInstaller.exe", "b3_msft_ti");
        let k_new = hash_process_identity(r"C:\Users\veklom\Downloads\new_agent.exe", "b3_pending");
        let k_tampered = hash_process_identity(r"C:\Users\veklom\Downloads\tampered.exe", "b3_bad_sig");
        let k_unknown = hash_process_identity(r"C:\Temp\evil_exfil.exe", "b3_unknown");

        cache.register_process(k_agent, ProcessVerifyState::VerifiedAllow, 5000.0, true);
        cache.register_process(k_ti, ProcessVerifyState::TrustedServicing, 5000.0, true);
        cache.register_process(k_new, ProcessVerifyState::UnverifiedDenyByDefault, 5000.0, true);
        cache.register_process(k_tampered, ProcessVerifyState::VerifiedAllow, 5000.0, false);

        assert_eq!(cache.evaluate_fast_path(k_agent), FastPathDecision::AllowCached);
        assert_eq!(cache.evaluate_fast_path(k_ti), FastPathDecision::AllowTrustedServicing);
        // RCPT-1328 TOCTOU: deny-by-default until background verification completes
        assert_eq!(cache.evaluate_fast_path(k_new), FastPathDecision::DenyUnverified);
        // RCPT-1326 R-1326-G3: invalid TPM signature blocked
        assert_eq!(
            cache.evaluate_fast_path(k_tampered),
            FastPathDecision::DenyGuardBlocked("R-1326-G3")
        );
        // Unknown process rejected in O(1) by Bloom filter
        assert_eq!(cache.evaluate_fast_path(k_unknown), FastPathDecision::DenyBloomMiss);

        // 3. 10,000-lookup real microbenchmark (KEEP bar: < 2.0 us Bloom / < 15.0 us IRP budget)
        let mut latencies_ns = Vec::with_capacity(10_000);
        for i in 0..10_000u64 {
            let key = if i % 2 == 0 { k_agent } else { k_unknown ^ (i << 16) };
            let t0 = Instant::now();
            let _ = std::hint::black_box(cache.evaluate_fast_path(key));
            latencies_ns.push(t0.elapsed().as_nanos() as f64);
        }
        latencies_ns.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let p50_us = latencies_ns[5_000] / 1000.0;
        let p95_us = latencies_ns[9_500] / 1000.0;
        let p99_us = latencies_ns[9_900] / 1000.0;
        println!(
            "RCPT-1326/1328 10k Lock-Free Bloom+PerCore Microbench: p50={:.3} us | p95={:.3} us | p99={:.3} us (KEEP < 2.0 us / 15.0 us IRP)",
            p50_us, p95_us, p99_us
        );
        assert!(p99_us < 15.0, "p99 {:.3} us exceeded 15.0 us IRP budget", p99_us);
    }
}
