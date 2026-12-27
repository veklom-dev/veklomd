//! Phase 1B TPM 2.0 Hardware Qualification & Honest Consent Posture Probe
//! Verifies on live silicon:
//!   1. JOSE PS256 (RSA-PSS SHA-256, MGF1-SHA256, 32-byte salt) via MS_PLATFORM_CRYPTO_PROVIDER
//!   2. Honest PCP silent-signing check (NCRYPT_SILENT_FLAG) exposing OS/KSP authorization caching
//!   3. Direct Windows TBS (tbs.dll) raw TPM 2.0 context probe for future TSS 2.0 EA sessions
//!   4. Deterministic TCG TPM2_PolicyCommandCode(TPM2_CC_Sign) SHA-256 policyDigest computation

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::time::Instant;

/// TCG TPM 2.0 Command Codes (Part 2 / Part 3)
pub const TPM2_CC_SIGN: u32 = 0x0000_015D;
pub const TPM2_CC_POLICY_COMMAND_CODE: u32 = 0x0000_016C;

#[derive(Debug, Clone, Serialize)]
pub struct TpmQualificationReport {
    pub pcp_provider_opened: bool,
    pub pkcs1_sha256_ok: bool,
    pub pkcs1_latency_ms: f64,
    pub jose_ps256_ok: bool,
    pub jose_ps256_latency_ms: f64,
    pub jose_ps256_detail: String,
    pub silent_signing_succeeded: bool,
    pub pcp_consent_posture: String,
    pub tbs_raw_context_ok: bool,
    pub tbs_detail: String,
    pub ea_policy_digest_sign_only_hex: String,
}

/// Computes the canonical TCG TPM 2.0 Enhanced Authorization policy digest:
/// policyDigest_new = SHA-256(policyDigest_old || TPM2_CC_PolicyCommandCode || TPM2_CC_Sign)
/// starting from the 32-byte zero initial policy digest.
pub fn compute_tpm2_policy_command_code_sign_digest() -> String {
    let initial_digest = [0u8; 32];
    let mut hasher = Sha256::new();
    hasher.update(initial_digest);
    hasher.update(TPM2_CC_POLICY_COMMAND_CODE.to_be_bytes());
    hasher.update(TPM2_CC_SIGN.to_be_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(windows)]
fn probe_tbs_raw_context() -> (bool, String) {
    use std::ffi::c_void;

    #[repr(C)]
    struct TbsContextParams2 {
        version: u32,
        flags: u32,
    }

    type FnTbsiContextCreate =
        unsafe extern "system" fn(*const TbsContextParams2, *mut u32) -> u32;
    type FnTbsipContextClose = unsafe extern "system" fn(u32) -> u32;

    extern "system" {
        fn LoadLibraryA(lp_lib_file_name: *const u8) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
    }

    unsafe {
        let hmod = LoadLibraryA(b"tbs.dll\0".as_ptr());
        if hmod.is_null() {
            return (
                false,
                "LoadLibraryA(tbs.dll) returned null (TBS subsystem unavailable)".to_string(),
            );
        }

        let p_create = GetProcAddress(hmod, b"Tbsi_Context_Create\0".as_ptr());
        let p_close = GetProcAddress(hmod, b"Tbsip_Context_Close\0".as_ptr());
        if p_create.is_null() || p_close.is_null() {
            let _ = FreeLibrary(hmod);
            return (
                false,
                "tbs.dll loaded but Tbsi_Context_Create/Tbsip_Context_Close symbols missing"
                    .to_string(),
            );
        }

        let tbsi_context_create: FnTbsiContextCreate = std::mem::transmute(p_create);
        let tbsip_context_close: FnTbsipContextClose = std::mem::transmute(p_close);

        // TBS_CONTEXT_VERSION_TWO = 2, includeTpm20 = 0x00000004
        let params = TbsContextParams2 {
            version: 2,
            flags: 0x0000_0004,
        };
        let mut handle: u32 = 0;
        let status = tbsi_context_create(&params, &mut handle);
        let result = if status == 0 {
            let _ = tbsip_context_close(handle);
            (
                true,
                "Tbsi_Context_Create (TPM 2.0 raw TBS handle via tbs.dll) succeeded unprivileged; ready for TSS 2.0 EA sessions (TPM2_PolicyCommandCode + TPM2_FlushContext)".to_string(),
            )
        } else {
            (
                false,
                format!(
                    "Tbsi_Context_Create returned 0x{:08X} (raw TBS command channel blocked/requires admin or TBS ACL)",
                    status
                ),
            )
        };
        let _ = FreeLibrary(hmod);
        result
    }
}

#[cfg(windows)]
pub fn run_tpm_hardware_qualification() -> TpmQualificationReport {
    use windows::core::PCWSTR;
    use windows::Win32::Security::Cryptography::{
        NCryptCreatePersistedKey, NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey,
        NCryptOpenStorageProvider, NCryptSignHash, BCRYPT_PKCS1_PADDING_INFO,
        BCRYPT_PSS_PADDING_INFO, BCRYPT_RSA_ALGORITHM, BCRYPT_SHA256_ALGORITHM, CERT_KEY_SPEC,
        MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_FLAGS, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE,
        NCRYPT_PAD_PKCS1_FLAG, NCRYPT_PAD_PSS_FLAG, NCRYPT_PROV_HANDLE, NCRYPT_SILENT_FLAG,
    };

    let ea_digest = compute_tpm2_policy_command_code_sign_digest();
    let (tbs_ok, tbs_detail) = probe_tbs_raw_context();

    let key_name: Vec<u16> = "VEKLOM_SOVEREIGN_STATE_ROOT_KEY"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let test_hash: [u8; 32] = Sha256::digest(b"VEKLOM_PHASE1B_HARDWARE_QUALIFICATION_VECTOR").into();

    unsafe {
        let mut prov = NCRYPT_PROV_HANDLE::default();
        if NCryptOpenStorageProvider(&mut prov, MS_PLATFORM_CRYPTO_PROVIDER, 0).is_err() {
            return TpmQualificationReport {
                pcp_provider_opened: false,
                pkcs1_sha256_ok: false,
                pkcs1_latency_ms: 0.0,
                jose_ps256_ok: false,
                jose_ps256_latency_ms: 0.0,
                jose_ps256_detail: "MS_PLATFORM_CRYPTO_PROVIDER unavailable".to_string(),
                silent_signing_succeeded: false,
                pcp_consent_posture: "UNAVAILABLE".to_string(),
                tbs_raw_context_ok: tbs_ok,
                tbs_detail,
                ea_policy_digest_sign_only_hex: ea_digest,
            };
        }

        let mut key = NCRYPT_KEY_HANDLE::default();
        if NCryptOpenKey(
            prov,
            &mut key,
            PCWSTR(key_name.as_ptr()),
            CERT_KEY_SPEC(0),
            NCRYPT_FLAGS(0),
        )
        .is_err()
        {
            if NCryptCreatePersistedKey(
                prov,
                &mut key,
                BCRYPT_RSA_ALGORITHM,
                PCWSTR(key_name.as_ptr()),
                CERT_KEY_SPEC(0),
                NCRYPT_FLAGS(0),
            )
            .is_err()
                || NCryptFinalizeKey(key, NCRYPT_FLAGS(0)).is_err()
            {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0));
                return TpmQualificationReport {
                    pcp_provider_opened: true,
                    pkcs1_sha256_ok: false,
                    pkcs1_latency_ms: 0.0,
                    jose_ps256_ok: false,
                    jose_ps256_latency_ms: 0.0,
                    jose_ps256_detail: "Failed to open or create persisted TPM key".to_string(),
                    silent_signing_succeeded: false,
                    pcp_consent_posture: "KEY_INIT_FAILED".to_string(),
                    tbs_raw_context_ok: tbs_ok,
                    tbs_detail,
                    ea_policy_digest_sign_only_hex: ea_digest,
                };
            }
        }

        // 1. Test RSA-PKCS1-SHA256
        let pkcs1_pad = BCRYPT_PKCS1_PADDING_INFO {
            pszAlgId: BCRYPT_SHA256_ALGORITHM,
        };
        let mut sig_len = 0u32;
        let t0 = Instant::now();
        let pkcs1_ok = NCryptSignHash(
            key,
            Some(&pkcs1_pad as *const _ as *const core::ffi::c_void),
            &test_hash,
            None,
            &mut sig_len,
            NCRYPT_PAD_PKCS1_FLAG,
        )
        .is_ok()
            && {
                let mut sig = vec![0u8; sig_len as usize];
                let mut out_len = 0u32;
                NCryptSignHash(
                    key,
                    Some(&pkcs1_pad as *const _ as *const core::ffi::c_void),
                    &test_hash,
                    Some(&mut sig),
                    &mut out_len,
                    NCRYPT_PAD_PKCS1_FLAG,
                )
                .is_ok()
            };
        let pkcs1_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;

        // 2. Test JOSE PS256 (RSA-PSS SHA-256, MGF1-SHA256, fixed 32-byte salt)
        let pss_pad = BCRYPT_PSS_PADDING_INFO {
            pszAlgId: BCRYPT_SHA256_ALGORITHM,
            cbSalt: 32,
        };
        let mut pss_len = 0u32;
        let t1 = Instant::now();
        let (pss_ok, pss_detail) = match NCryptSignHash(
            key,
            Some(&pss_pad as *const _ as *const core::ffi::c_void),
            &test_hash,
            None,
            &mut pss_len,
            NCRYPT_PAD_PSS_FLAG,
        ) {
            Ok(()) => {
                let mut sig = vec![0u8; pss_len as usize];
                let mut out_len = 0u32;
                match NCryptSignHash(
                    key,
                    Some(&pss_pad as *const _ as *const core::ffi::c_void),
                    &test_hash,
                    Some(&mut sig),
                    &mut out_len,
                    NCRYPT_PAD_PSS_FLAG,
                ) {
                    Ok(()) => (
                        true,
                        format!(
                            "JOSE PS256 (RSA-PSS SHA-256, 32-byte salt) succeeded natively on hardware TPM ({} bytes)",
                            out_len
                        ),
                    ),
                    Err(e) => (false, format!("JOSE PS256 signing failed: {:?}", e)),
                }
            }
            Err(e) => (false, format!("JOSE PS256 size query failed: {:?}", e)),
        };
        let pss_ms = (t1.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;

        // 3. Honest Consent Caching Check: verify whether NCRYPT_SILENT_FLAG signs silently
        let mut silent_len = 0u32;
        let silent_ok = NCryptSignHash(
            key,
            Some(&pkcs1_pad as *const _ as *const core::ffi::c_void),
            &test_hash,
            None,
            &mut silent_len,
            NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG,
        )
        .is_ok()
            && {
                let mut sig = vec![0u8; silent_len as usize];
                let mut out_len = 0u32;
                NCryptSignHash(
                    key,
                    Some(&pkcs1_pad as *const _ as *const core::ffi::c_void),
                    &test_hash,
                    Some(&mut sig),
                    &mut out_len,
                    NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG,
                )
                .is_ok()
            };

        let _ = NCryptFreeObject(NCRYPT_HANDLE(key.0));
        let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0));

        let posture = if silent_ok {
            "PCP_OS_SESSION_SCOPED_SILENT_SIGN_ALLOWED (valid for automated ledger checkpoints; NOT sufficient for per-signature human cold-key consent — use raw TPM 2.0 EA PolicyCommandCode + FlushContext or PinCacheAlwaysPrompt smart card)".to_string()
        } else {
            "PCP_SILENT_SIGN_REJECTED".to_string()
        };

        TpmQualificationReport {
            pcp_provider_opened: true,
            pkcs1_sha256_ok: pkcs1_ok,
            pkcs1_latency_ms: pkcs1_ms,
            jose_ps256_ok: pss_ok,
            jose_ps256_latency_ms: pss_ms,
            jose_ps256_detail: pss_detail,
            silent_signing_succeeded: silent_ok,
            pcp_consent_posture: posture,
            tbs_raw_context_ok: tbs_ok,
            tbs_detail,
            ea_policy_digest_sign_only_hex: ea_digest,
        }
    }
}

#[cfg(not(windows))]
pub fn run_tpm_hardware_qualification() -> TpmQualificationReport {
    TpmQualificationReport {
        pcp_provider_opened: false,
        pkcs1_sha256_ok: false,
        pkcs1_latency_ms: 0.0,
        jose_ps256_ok: false,
        jose_ps256_latency_ms: 0.0,
        jose_ps256_detail: "Non-Windows platform".to_string(),
        silent_signing_succeeded: false,
        pcp_consent_posture: "NON_WINDOWS".to_string(),
        tbs_raw_context_ok: false,
        tbs_detail: "Non-Windows platform".to_string(),
        ea_policy_digest_sign_only_hex: compute_tpm2_policy_command_code_sign_digest(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_live_tpm_phase1b_qualification_and_ea_policy_digest() {
        let digest = compute_tpm2_policy_command_code_sign_digest();
        assert_eq!(digest.len(), 64);

        let rep = run_tpm_hardware_qualification();
        println!(
            "Phase 1B TPM Qualification: pcp={} | pkcs1={} ({:.2}ms) | jose_ps256={} ({:.2}ms) | silent_sign={} | tbs_raw={}",
            rep.pcp_provider_opened,
            rep.pkcs1_sha256_ok,
            rep.pkcs1_latency_ms,
            rep.jose_ps256_ok,
            rep.jose_ps256_latency_ms,
            rep.silent_signing_succeeded,
            rep.tbs_raw_context_ok
        );
        println!("  PS256 Detail:   {}", rep.jose_ps256_detail);
        println!("  Consent Posture: {}", rep.pcp_consent_posture);
        println!("  TBS Detail:     {}", rep.tbs_detail);
        println!("  EA PolicyDigest (TPM2_CC_Sign): {}", rep.ea_policy_digest_sign_only_hex);

        assert!(rep.pcp_provider_opened, "Nuvoton TPM 2.0 PCP must open");
        assert!(rep.pkcs1_sha256_ok, "RSA-PKCS1-SHA256 must succeed");
    }
}
