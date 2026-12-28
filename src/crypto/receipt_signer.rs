use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

pub const RECEIPT_SCHEMA_V1: &str = "veklom.execution_receipt.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionReceipt {
    pub schema: String,
    pub receipt_id: String,
    pub issued_at_utc: String,
    pub payload: serde_json::Value,
    pub canonical_jcs_sha256: String,
    #[serde(rename = "hardwareBacked")]
    pub hardware_backed: bool,
    pub signer_mode: String,
    pub algorithm: String,
    pub key_name: String,
    pub public_key_pem: Option<String>,
    pub signature_hex: Option<String>,
    pub hardware_origin_attestation: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptVerificationResult {
    pub schema_valid: bool,
    pub canonical_jcs_sha256_match: bool,
    #[serde(rename = "signatureValid")]
    pub signature_valid: bool,
    #[serde(rename = "signerReportedHardwareBacked")]
    pub signer_reported_hardware_backed: bool,
    #[serde(rename = "hardwareOriginAttested")]
    pub hardware_origin_attested: bool,
    #[serde(rename = "attestationVerified")]
    pub attestation_verified: bool,
    pub signer_mode: String,
    pub algorithm: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
struct SigningOutcome {
    hardware_backed: bool,
    signer_mode: String,
    algorithm: String,
    key_name: String,
    public_key_pem: Option<String>,
    signature_hex: Option<String>,
    hardware_origin_attestation: Option<serde_json::Value>,
}

/// Sign an arbitrary JSON payload under `veklom.execution_receipt.v1`.
/// Strict invariant: `hardwareBacked` is `true` ONLY when real TPM 2.0 or PKCS#11 HSM hardware
/// produced the signature. Software/fallback paths MUST emit `hardwareBacked: false`.
pub fn sign_execution_receipt(
    payload: serde_json::Value,
    key_name: &str,
    software_only: bool,
) -> Result<ExecutionReceipt, String> {
    let jcs_bytes = crate::crypto::jcs::canonicalize(&payload)?;
    let digest: [u8; 32] = Sha256::digest(&jcs_bytes).into();
    let digest_hex = hex::encode(digest);

    let outcome = sign_digest_platform(&jcs_bytes, &digest, key_name, software_only);

    Ok(ExecutionReceipt {
        schema: RECEIPT_SCHEMA_V1.to_string(),
        receipt_id: format!("RCPT-{}", uuid::Uuid::new_v4()),
        issued_at_utc: chrono::Utc::now().to_rfc3339(),
        payload,
        canonical_jcs_sha256: digest_hex,
        hardware_backed: outcome.hardware_backed,
        signer_mode: outcome.signer_mode,
        algorithm: outcome.algorithm,
        key_name: outcome.key_name,
        public_key_pem: outcome.public_key_pem,
        signature_hex: outcome.signature_hex,
        hardware_origin_attestation: outcome.hardware_origin_attestation,
    })
}

fn is_structured_attestation(att: Option<&serde_json::Value>) -> bool {
    let Some(serde_json::Value::Object(map)) = att else {
        return false;
    };
    ["quote", "ak_certificate_pem", "attestation_type"]
        .iter()
        .any(|k| {
            matches!(
                map.get(*k),
                Some(serde_json::Value::String(s)) if !s.trim().is_empty()
            )
        })
}

pub fn attestation_present(receipt: &ExecutionReceipt) -> bool {
    receipt
        .hardware_origin_attestation
        .as_ref()
        .is_some_and(|v| !v.is_null())
}

pub fn receipt_passes_offline_policy(
    receipt: &ExecutionReceipt,
    res: &ReceiptVerificationResult,
) -> bool {
    res.signature_valid && (!attestation_present(receipt) || res.attestation_verified)
}

/// Verify an `ExecutionReceipt` offline.
/// Never trusts `receipt.hardware_backed` as proof of hardware origin.
pub fn verify_execution_receipt(receipt: &ExecutionReceipt) -> ReceiptVerificationResult {
    let schema_valid = receipt.schema == RECEIPT_SCHEMA_V1;
    let signer_reported_hw = receipt.hardware_backed;
    let has_structured_att = is_structured_attestation(receipt.hardware_origin_attestation.as_ref());
    let has_any_att = attestation_present(receipt);

    let jcs_bytes = match crate::crypto::jcs::canonicalize(&receipt.payload) {
        Ok(b) => b,
        Err(e) => {
            return ReceiptVerificationResult {
                schema_valid,
                canonical_jcs_sha256_match: false,
                signature_valid: false,
                signer_reported_hardware_backed: signer_reported_hw,
                hardware_origin_attested: has_structured_att,
                attestation_verified: false,
                signer_mode: receipt.signer_mode.clone(),
                algorithm: receipt.algorithm.clone(),
                detail: format!("Payload RFC 8785 JCS canonicalization failed: {}", e),
            };
        }
    };

    let digest: [u8; 32] = Sha256::digest(&jcs_bytes).into();
    let computed_hex = hex::encode(digest);
    let jcs_match = computed_hex.eq_ignore_ascii_case(&receipt.canonical_jcs_sha256);

    if !schema_valid {
        return ReceiptVerificationResult {
            schema_valid: false,
            canonical_jcs_sha256_match: jcs_match,
            signature_valid: false,
            signer_reported_hardware_backed: signer_reported_hw,
            hardware_origin_attested: has_structured_att,
            attestation_verified: false,
            signer_mode: receipt.signer_mode.clone(),
            algorithm: receipt.algorithm.clone(),
            detail: format!("Unsupported receipt schema: {}", receipt.schema),
        };
    }

    if !jcs_match {
        return ReceiptVerificationResult {
            schema_valid: true,
            canonical_jcs_sha256_match: false,
            signature_valid: false,
            signer_reported_hardware_backed: signer_reported_hw,
            hardware_origin_attested: has_structured_att,
            attestation_verified: false,
            signer_mode: receipt.signer_mode.clone(),
            algorithm: receipt.algorithm.clone(),
            detail: format!(
                "Canonical JCS SHA-256 mismatch: expected {}, computed {}",
                receipt.canonical_jcs_sha256, computed_hex
            ),
        };
    }

    let (pub_pem, sig_hex) = match (&receipt.public_key_pem, &receipt.signature_hex) {
        (Some(p), Some(s)) if !p.trim().is_empty() && !s.is_empty() => (p, s),
        _ => {
            return ReceiptVerificationResult {
                schema_valid: true,
                canonical_jcs_sha256_match: true,
                signature_valid: false,
                signer_reported_hardware_backed: signer_reported_hw,
                hardware_origin_attested: has_structured_att,
                attestation_verified: false,
                signer_mode: receipt.signer_mode.clone(),
                algorithm: receipt.algorithm.clone(),
                detail: "Receipt has no public_key_pem or signature_hex (unsigned)".to_string(),
            };
        }
    };

    if sig_hex.len() % 2 != 0 || !sig_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return ReceiptVerificationResult {
            schema_valid: true,
            canonical_jcs_sha256_match: true,
            signature_valid: false,
            signer_reported_hardware_backed: signer_reported_hw,
            hardware_origin_attested: has_structured_att,
            attestation_verified: false,
            signer_mode: receipt.signer_mode.clone(),
            algorithm: receipt.algorithm.clone(),
            detail: "Invalid signature_hex encoding (whitespace, odd length, or non-hex character)"
                .to_string(),
        };
    }

    let sig_bytes = match hex::decode(sig_hex) {
        Ok(b) if !b.is_empty() => b,
        _ => {
            return ReceiptVerificationResult {
                schema_valid: true,
                canonical_jcs_sha256_match: true,
                signature_valid: false,
                signer_reported_hardware_backed: signer_reported_hw,
                hardware_origin_attested: has_structured_att,
                attestation_verified: false,
                signer_mode: receipt.signer_mode.clone(),
                algorithm: receipt.algorithm.clone(),
                detail: "Invalid signature_hex encoding".to_string(),
            };
        }
    };

    let (sig_ok, mut detail) = match verify_rsa_pkcs1_sha256_pem(&jcs_bytes, &digest, pub_pem, &sig_bytes) {
        Ok(()) => (
            true,
            format!(
                "Signature verified offline against SPKI PEM ({})",
                receipt.signer_mode
            ),
        ),
        Err(e) => (false, format!("Signature verification failed: {}", e)),
    };

    if has_any_att {
        detail.push_str(if has_structured_att {
            "; hardware_origin_attestation present but offline cryptographic attestation verification failed closed (attestationVerified=false)"
        } else {
            "; malformed or unstructured hardware_origin_attestation present (fail closed)"
        });
    }

    ReceiptVerificationResult {
        schema_valid: true,
        canonical_jcs_sha256_match: true,
        signature_valid: sig_ok,
        signer_reported_hardware_backed: signer_reported_hw,
        hardware_origin_attested: has_structured_att,
        attestation_verified: false,
        signer_mode: receipt.signer_mode.clone(),
        algorithm: receipt.algorithm.clone(),
        detail,
    }
}

// ============================================================================
// Pure-Rust ASN.1 DER SubjectPublicKeyInfo (RSA) + Base64 Encoder/Decoder
// ============================================================================

const RSA_ENCRYPTION_ALGID_DER: [u8; 15] = [
    0x30, 0x0D, // SEQUENCE (13 bytes)
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, // OID 1.2.840.113549.1.1.1
    0x05, 0x00, // NULL
];

fn push_der_length(buf: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        buf.push(len as u8);
    } else if len <= 0xFF {
        buf.push(0x81);
        buf.push(len as u8);
    } else if len <= 0xFFFF {
        buf.push(0x82);
        buf.push((len >> 8) as u8);
        buf.push((len & 0xFF) as u8);
    } else {
        buf.push(0x83);
        buf.push((len >> 16) as u8);
        buf.push(((len >> 8) & 0xFF) as u8);
        buf.push((len & 0xFF) as u8);
    }
}

fn encode_der_unsigned_integer(be: &[u8]) -> Vec<u8> {
    let stripped = match be.iter().position(|&b| b != 0) {
        Some(idx) => &be[idx..],
        None => &[0u8][..],
    };
    let needs_pad = stripped[0] >= 0x80;
    let payload_len = stripped.len() + usize::from(needs_pad);
    let mut out = Vec::with_capacity(2 + payload_len);
    out.push(0x02); // INTEGER
    push_der_length(&mut out, payload_len);
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(stripped);
    out
}

pub fn encode_rsa_spki_pem(modulus_be: &[u8], exponent_be: &[u8]) -> Result<String, String> {
    if modulus_be.is_empty() || exponent_be.is_empty() {
        return Err("RSA modulus and exponent must be non-empty".to_string());
    }
    let mod_der = encode_der_unsigned_integer(modulus_be);
    let exp_der = encode_der_unsigned_integer(exponent_be);

    let mut rsa_pub_seq = Vec::with_capacity(4 + mod_der.len() + exp_der.len());
    rsa_pub_seq.push(0x30); // SEQUENCE
    push_der_length(&mut rsa_pub_seq, mod_der.len() + exp_der.len());
    rsa_pub_seq.extend_from_slice(&mod_der);
    rsa_pub_seq.extend_from_slice(&exp_der);

    let mut bit_string = Vec::with_capacity(5 + rsa_pub_seq.len());
    bit_string.push(0x03); // BIT STRING
    push_der_length(&mut bit_string, 1 + rsa_pub_seq.len());
    bit_string.push(0x00); // 0 unused bits
    bit_string.extend_from_slice(&rsa_pub_seq);

    let mut spki = Vec::with_capacity(4 + RSA_ENCRYPTION_ALGID_DER.len() + bit_string.len());
    spki.push(0x30); // SEQUENCE
    push_der_length(&mut spki, RSA_ENCRYPTION_ALGID_DER.len() + bit_string.len());
    spki.extend_from_slice(&RSA_ENCRYPTION_ALGID_DER);
    spki.extend_from_slice(&bit_string);

    let b64 = base64_encode(&spki);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        pem.push('\n');
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    Ok(pem)
}

fn read_der_tlv(data: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), String> {
    if data.is_empty() {
        return Err("Unexpected EOF in DER".to_string());
    }
    if data[0] != expected_tag {
        return Err(format!(
            "Unexpected DER tag: expected 0x{:02X}, got 0x{:02X}",
            expected_tag, data[0]
        ));
    }
    if data.len() < 2 {
        return Err("Truncated DER length".to_string());
    }
    let (len, hdr_len) = if data[1] < 0x80 {
        (data[1] as usize, 2usize)
    } else {
        let count = (data[1] & 0x7F) as usize;
        if count == 0 || count > 4 || data.len() < 2 + count {
            return Err("Invalid DER long-form length".to_string());
        }
        let mut l = 0usize;
        for &b in &data[2..2 + count] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + count)
    };
    if data.len() < hdr_len + len {
        return Err("Truncated DER value".to_string());
    }
    Ok((&data[hdr_len..hdr_len + len], &data[hdr_len + len..]))
}

pub fn decode_rsa_spki_pem(pem: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut b64 = String::new();
    let mut in_block = false;
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN PUBLIC KEY-----" {
            in_block = true;
            continue;
        }
        if trimmed == "-----END PUBLIC KEY-----" {
            break;
        }
        if in_block {
            b64.push_str(trimmed);
        }
    }
    if b64.is_empty() {
        return Err("Missing PEM PUBLIC KEY block".to_string());
    }
    let der = base64_decode(&b64)?;
    let (spki_body, rest) = read_der_tlv(&der, 0x30)?;
    if !rest.is_empty() {
        return Err("Trailing bytes after SPKI SEQUENCE".to_string());
    }
    let (alg_id, after_alg) = read_der_tlv(spki_body, 0x30)?;
    let rsa_oid: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
    let (oid_bytes, _) = read_der_tlv(alg_id, 0x06)?;
    if oid_bytes != rsa_oid {
        return Err("Unsupported SPKI AlgorithmIdentifier (expected rsaEncryption)".to_string());
    }
    let (bit_str, after_bs) = read_der_tlv(after_alg, 0x03)?;
    if !after_bs.is_empty() || bit_str.is_empty() || bit_str[0] != 0x00 {
        return Err("Invalid SPKI BIT STRING".to_string());
    }
    let (rsa_pub_body, _) = read_der_tlv(&bit_str[1..], 0x30)?;
    let (mod_raw, after_mod) = read_der_tlv(rsa_pub_body, 0x02)?;
    let (exp_raw, after_exp) = read_der_tlv(after_mod, 0x02)?;
    if !after_exp.is_empty() {
        return Err("Trailing bytes in RSAPublicKey".to_string());
    }
    let modulus = mod_raw
        .iter()
        .position(|&b| b != 0)
        .map(|i| mod_raw[i..].to_vec())
        .unwrap_or_else(|| vec![0]);
    let exponent = exp_raw
        .iter()
        .position(|&b| b != 0)
        .map(|i| exp_raw[i..].to_vec())
        .unwrap_or_else(|| vec![0]);
    Ok((modulus, exponent))
}

fn base64_encode(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TBL[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TBL[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TBL[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Result<u8, String> {
        match c {
            b'A'..=b'Z' => Ok(c - b'A'),
            b'a'..=b'z' => Ok(c - b'a' + 26),
            b'0'..=b'9' => Ok(c - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(format!("Invalid base64 byte: 0x{:02X}", c)),
        }
    }
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return Err("Invalid base64 length".to_string());
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks_exact(4) {
        let a = val(chunk[0])? as u32;
        let b = val(chunk[1])? as u32;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        let c = if pad2 { 0 } else { val(chunk[2])? as u32 };
        let d = if pad3 { 0 } else { val(chunk[3])? as u32 };
        let triple = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((triple >> 16) & 0xFF) as u8);
        if !pad2 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if !pad3 {
            out.push((triple & 0xFF) as u8);
        }
    }
    Ok(out)
}

// ============================================================================
// Windows CNG Implementation (TPM 2.0 PCP + Software KSP Fallback)
// ============================================================================

#[cfg(windows)]
fn sign_digest_platform(
    _jcs_bytes: &[u8],
    digest: &[u8; 32],
    key_name: &str,
    software_only: bool,
) -> SigningOutcome {
    use windows::Win32::Security::Cryptography::{
        MS_KEY_STORAGE_PROVIDER, MS_PLATFORM_CRYPTO_PROVIDER,
    };

    if !software_only {
        if let Ok((sig_hex, pub_pem)) =
            sign_and_export_win32_cng(MS_PLATFORM_CRYPTO_PROVIDER, key_name, digest)
        {
            return SigningOutcome {
                hardware_backed: true,
                signer_mode: "WINDOWS_TPM2_CNG".to_string(),
                algorithm: "RSA-2048-PKCS1-SHA256".to_string(),
                key_name: key_name.to_string(),
                public_key_pem: Some(pub_pem),
                signature_hex: Some(sig_hex),
                hardware_origin_attestation: None,
            };
        }
    }

    // Honest software fallback via Microsoft Software Key Storage Provider (hardwareBacked: false)
    let sw_key_name = format!("{}_SW", key_name);
    match sign_and_export_win32_cng(MS_KEY_STORAGE_PROVIDER, &sw_key_name, digest) {
        Ok((sig_hex, pub_pem)) => SigningOutcome {
            hardware_backed: false,
            signer_mode: "WINDOWS_CNG_SOFTWARE".to_string(),
            algorithm: "RSA-2048-PKCS1-SHA256".to_string(),
            key_name: sw_key_name,
            public_key_pem: Some(pub_pem),
            signature_hex: Some(sig_hex),
            hardware_origin_attestation: None,
        },
        Err(_) => SigningOutcome {
            hardware_backed: false,
            signer_mode: "UNSIGNED_DIGEST_ONLY".to_string(),
            algorithm: "NONE".to_string(),
            key_name: key_name.to_string(),
            public_key_pem: None,
            signature_hex: None,
            hardware_origin_attestation: None,
        },
    }
}

#[cfg(windows)]
fn sign_and_export_win32_cng(
    provider: windows::core::PCWSTR,
    key_name: &str,
    digest: &[u8; 32],
) -> Result<(String, String), String> {
    use std::ffi::c_void;
    use windows::core::PCWSTR;
    use windows::Win32::Security::Cryptography::{
        NCryptCreatePersistedKey, NCryptExportKey, NCryptFinalizeKey, NCryptFreeObject,
        NCryptOpenKey, NCryptOpenStorageProvider, NCryptSetProperty, NCryptSignHash,
        BCRYPT_PKCS1_PADDING_INFO, BCRYPT_RSAPUBLIC_BLOB, BCRYPT_RSA_ALGORITHM,
        BCRYPT_RSAKEY_BLOB, BCRYPT_SHA256_ALGORITHM, CERT_KEY_SPEC, NCRYPT_FLAGS,
        NCRYPT_HANDLE, NCRYPT_KEY_HANDLE, NCRYPT_LENGTH_PROPERTY, NCRYPT_PAD_PKCS1_FLAG,
        NCRYPT_PROV_HANDLE,
    };

    let key_wide: Vec<u16> = key_name.encode_utf16().chain(std::iter::once(0)).collect();

    unsafe {
        let mut prov = NCRYPT_PROV_HANDLE::default();
        NCryptOpenStorageProvider(&mut prov, provider, 0)
            .map_err(|e| format!("NCryptOpenStorageProvider failed: {}", e))?;

        let mut key = NCRYPT_KEY_HANDLE::default();
        let open_res = NCryptOpenKey(
            prov,
            &mut key,
            PCWSTR(key_wide.as_ptr()),
            CERT_KEY_SPEC(0),
            NCRYPT_FLAGS(0),
        );

        if open_res.is_err() {
            if let Err(e) = NCryptCreatePersistedKey(
                prov,
                &mut key,
                BCRYPT_RSA_ALGORITHM,
                PCWSTR(key_wide.as_ptr()),
                CERT_KEY_SPEC(0),
                NCRYPT_FLAGS(0),
            ) {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0));
                return Err(format!("NCryptCreatePersistedKey failed: {}", e));
            }
            let bits = 2048u32.to_le_bytes();
            let _ = NCryptSetProperty(
                NCRYPT_HANDLE(key.0),
                NCRYPT_LENGTH_PROPERTY,
                &bits,
                NCRYPT_FLAGS(0),
            );
            if let Err(e) = NCryptFinalizeKey(key, NCRYPT_FLAGS(0)) {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(key.0));
                let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0));
                return Err(format!("NCryptFinalizeKey failed: {}", e));
            }
        }

        // 1. Export public key blob (BCRYPT_RSAPUBLIC_BLOB) -> ASN.1 DER SPKI PEM
        let mut blob_len = 0u32;
        if let Err(e) = NCryptExportKey(
            key,
            None,
            BCRYPT_RSAPUBLIC_BLOB,
            None,
            None,
            &mut blob_len,
            NCRYPT_FLAGS(0),
        ) {
            let _ = NCryptFreeObject(NCRYPT_HANDLE(key.0));
            let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0));
            return Err(format!("NCryptExportKey(size) failed: {}", e));
        }

        let mut blob = vec![0u8; blob_len as usize];
        if let Err(e) = NCryptExportKey(
            key,
            None,
            BCRYPT_RSAPUBLIC_BLOB,
            None,
            Some(&mut blob),
            &mut blob_len,
            NCRYPT_FLAGS(0),
        ) {
            let _ = NCryptFreeObject(NCRYPT_HANDLE(key.0));
            let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0));
            return Err(format!("NCryptExportKey(data) failed: {}", e));
        }
        blob.truncate(blob_len as usize);

        let hdr_size = std::mem::size_of::<BCRYPT_RSAKEY_BLOB>();
        if blob.len() < hdr_size {
            let _ = NCryptFreeObject(NCRYPT_HANDLE(key.0));
            let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0));
            return Err("Exported BCRYPT_RSAPUBLIC_BLOB smaller than header".to_string());
        }
        let hdr = std::ptr::read_unaligned(blob.as_ptr() as *const BCRYPT_RSAKEY_BLOB);
        let exp_start = hdr_size;
        let exp_end = exp_start + hdr.cbPublicExp as usize;
        let mod_end = exp_end + hdr.cbModulus as usize;
        if mod_end > blob.len() {
            let _ = NCryptFreeObject(NCRYPT_HANDLE(key.0));
            let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0));
            return Err("Truncated BCRYPT_RSAPUBLIC_BLOB components".to_string());
        }
        let pub_pem = encode_rsa_spki_pem(&blob[exp_end..mod_end], &blob[exp_start..exp_end])?;

        // 2. Sign SHA-256 digest with PKCS#1 v1.5
        let pad_info = BCRYPT_PKCS1_PADDING_INFO {
            pszAlgId: BCRYPT_SHA256_ALGORITHM,
        };
        let mut sig_len = 0u32;
        if let Err(e) = NCryptSignHash(
            key,
            Some(&pad_info as *const _ as *const c_void),
            digest,
            None,
            &mut sig_len,
            NCRYPT_PAD_PKCS1_FLAG,
        ) {
            let _ = NCryptFreeObject(NCRYPT_HANDLE(key.0));
            let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0));
            return Err(format!("NCryptSignHash(size) failed: {}", e));
        }
        let mut sig = vec![0u8; sig_len as usize];
        let sign_res = NCryptSignHash(
            key,
            Some(&pad_info as *const _ as *const c_void),
            digest,
            Some(&mut sig),
            &mut sig_len,
            NCRYPT_PAD_PKCS1_FLAG,
        );
        let _ = NCryptFreeObject(NCRYPT_HANDLE(key.0));
        let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0));
        sign_res.map_err(|e| format!("NCryptSignHash failed: {}", e))?;
        sig.truncate(sig_len as usize);

        Ok((hex::encode(sig), pub_pem))
    }
}

#[cfg(windows)]
fn verify_rsa_pkcs1_sha256_pem(
    _jcs_bytes: &[u8],
    digest: &[u8; 32],
    pub_pem: &str,
    sig_bytes: &[u8],
) -> Result<(), String> {
    use std::ffi::c_void;
    use windows::Win32::Security::Cryptography::{
        BCryptCloseAlgorithmProvider, BCryptDestroyKey, BCryptImportKeyPair, BCryptOpenAlgorithmProvider,
        BCryptVerifySignature, BCRYPT_ALG_HANDLE, BCRYPT_FLAGS, BCRYPT_KEY_HANDLE,
        BCRYPT_PAD_PKCS1, BCRYPT_PKCS1_PADDING_INFO, BCRYPT_RSAPUBLIC_BLOB,
        BCRYPT_RSA_ALGORITHM, BCRYPT_RSAKEY_BLOB, BCRYPT_RSAPUBLIC_MAGIC, BCRYPT_SHA256_ALGORITHM,
    };

    let (modulus, exponent) = decode_rsa_spki_pem(pub_pem)?;
    if sig_bytes.len() != modulus.len() {
        return Err(format!(
            "Invalid RSA signature length: expected {} bytes, got {}",
            modulus.len(),
            sig_bytes.len()
        ));
    }
    let hdr = BCRYPT_RSAKEY_BLOB {
        Magic: BCRYPT_RSAPUBLIC_MAGIC,
        BitLength: (modulus.len() * 8) as u32,
        cbPublicExp: exponent.len() as u32,
        cbModulus: modulus.len() as u32,
        cbPrime1: 0,
        cbPrime2: 0,
    };
    let hdr_bytes = unsafe {
        std::slice::from_raw_parts(
            &hdr as *const BCRYPT_RSAKEY_BLOB as *const u8,
            std::mem::size_of::<BCRYPT_RSAKEY_BLOB>(),
        )
    };
    let mut blob = Vec::with_capacity(hdr_bytes.len() + exponent.len() + modulus.len());
    blob.extend_from_slice(hdr_bytes);
    blob.extend_from_slice(&exponent);
    blob.extend_from_slice(&modulus);

    unsafe {
        let mut alg = BCRYPT_ALG_HANDLE::default();
        BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_RSA_ALGORITHM, None, Default::default())
            .ok()
            .map_err(|e| format!("BCryptOpenAlgorithmProvider failed: {:?}", e))?;

        let mut key = BCRYPT_KEY_HANDLE::default();
        let imp_res = BCryptImportKeyPair(
            alg,
            None,
            BCRYPT_RSAPUBLIC_BLOB,
            &mut key,
            &blob,
            0,
        )
        .ok();
        if let Err(e) = imp_res {
            let _ = BCryptCloseAlgorithmProvider(alg, 0);
            return Err(format!("BCryptImportKeyPair failed: {:?}", e));
        }

        let pad_info = BCRYPT_PKCS1_PADDING_INFO {
            pszAlgId: BCRYPT_SHA256_ALGORITHM,
        };
        let ver_res = BCryptVerifySignature(
            key,
            Some(&pad_info as *const _ as *const c_void),
            digest,
            sig_bytes,
            BCRYPT_FLAGS(BCRYPT_PAD_PKCS1.0),
        )
        .ok();
        let _ = BCryptDestroyKey(key);
        let _ = BCryptCloseAlgorithmProvider(alg, 0);
        ver_res.map_err(|e| format!("BCryptVerifySignature failed: {:?}", e))
    }
}

// ============================================================================
// Non-Windows (Linux) Implementation (tpm2_sign / pkcs11-tool / OpenSSL)
// ============================================================================

#[cfg(not(windows))]
fn sign_digest_platform(
    jcs_bytes: &[u8],
    _digest: &[u8; 32],
    key_name: &str,
    software_only: bool,
) -> SigningOutcome {
    if !software_only {
        if let Some(outcome) = try_linux_tpm2_sign(jcs_bytes, key_name) {
            return outcome;
        }
        if let Some(outcome) = try_linux_pkcs11_sign(jcs_bytes, key_name) {
            return outcome;
        }
    }

    if let Some(outcome) = try_linux_openssl_software_sign(jcs_bytes, key_name) {
        return outcome;
    }

    SigningOutcome {
        hardware_backed: false,
        signer_mode: "UNSIGNED_DIGEST_ONLY".to_string(),
        algorithm: "NONE".to_string(),
        key_name: key_name.to_string(),
        public_key_pem: None,
        signature_hex: None,
        hardware_origin_attestation: None,
    }
}

#[cfg(not(windows))]
fn try_linux_tpm2_sign(jcs_bytes: &[u8], key_name: &str) -> Option<SigningOutcome> {
    use std::path::Path;
    use std::process::Command;

    if !Path::new("/dev/tpmrm0").exists() {
        return None;
    }
    let ctx = std::env::var("VEKLOM_TPM2_CTX").ok()?;
    if ctx.trim().is_empty() {
        return None;
    }

    let tmp_dir = std::env::temp_dir().join(format!("veklom_tpm2_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).ok()?;
    let msg_path = tmp_dir.join("msg.bin");
    let sig_path = tmp_dir.join("sig.bin");
    let pub_path = tmp_dir.join("pub.pem");
    std::fs::write(&msg_path, jcs_bytes).ok()?;

    let pub_ok = Command::new("tpm2_readpublic")
        .args(["-c", ctx.trim(), "-f", "pem", "-o"])
        .arg(&pub_path)
        .output()
        .ok()
        .is_some_and(|o| o.status.success());
    let sign_ok = pub_ok
        && Command::new("tpm2_sign")
            .args(["-c", ctx.trim(), "-g", "sha256", "-s", "rsassa", "-f", "plain", "-o"])
            .arg(&sig_path)
            .arg(&msg_path)
            .output()
            .ok()
            .is_some_and(|o| o.status.success());

    let res = if sign_ok {
        let sig_bytes = std::fs::read(&sig_path).ok()?;
        let pub_pem = std::fs::read_to_string(&pub_path).ok()?;
        if sig_bytes.is_empty() || !pub_pem.contains("BEGIN PUBLIC KEY") {
            None
        } else {
            Some(SigningOutcome {
                hardware_backed: true,
                signer_mode: "LINUX_TPM2_TOOLS".to_string(),
                algorithm: "RSA-2048-PKCS1-SHA256".to_string(),
                key_name: key_name.to_string(),
                public_key_pem: Some(pub_pem),
                signature_hex: Some(hex::encode(sig_bytes)),
                hardware_origin_attestation: None,
            })
        }
    } else {
        None
    };

    let _ = std::fs::remove_dir_all(&tmp_dir);
    res
}

#[cfg(not(windows))]
fn try_linux_pkcs11_sign(jcs_bytes: &[u8], key_name: &str) -> Option<SigningOutcome> {
    use std::path::Path;
    use std::process::Command;

    let module_path = std::env::var("VEKLOM_PKCS11_MODULE").ok()?;
    if module_path.trim().is_empty() || !Path::new(module_path.trim()).exists() {
        return None;
    }

    let tmp_dir = std::env::temp_dir().join(format!("veklom_p11_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).ok()?;
    let msg_path = tmp_dir.join("msg.bin");
    let sig_path = tmp_dir.join("sig.bin");
    let der_pub_path = tmp_dir.join("pub.der");
    let pem_pub_path = tmp_dir.join("pub.pem");
    std::fs::write(&msg_path, jcs_bytes).ok()?;

    let mut sign_cmd = Command::new("pkcs11-tool");
    sign_cmd.args([
        "--module",
        module_path.trim(),
        "--sign",
        "--mechanism",
        "SHA256-RSA-PKCS",
        "--input-file",
    ]);
    sign_cmd.arg(&msg_path);
    sign_cmd.arg("--output-file");
    sign_cmd.arg(&sig_path);

    if let Ok(label) = std::env::var("VEKLOM_PKCS11_LABEL") {
        if !label.trim().is_empty() {
            sign_cmd.args(["--label", label.trim()]);
        }
    }
    if let Ok(pin) = std::env::var("VEKLOM_PKCS11_PIN") {
        if !pin.trim().is_empty() {
            sign_cmd.args(["--pin", pin.trim()]);
        }
    }

    let sign_ok = sign_cmd.output().ok().is_some_and(|o| o.status.success());

    let pub_pem = if let Ok(env_pem_path) = std::env::var("VEKLOM_PKCS11_PUB_PEM") {
        std::fs::read_to_string(env_pem_path).ok()
    } else {
        let mut pub_cmd = Command::new("pkcs11-tool");
        pub_cmd.args(["--module", module_path.trim(), "--read-object", "--type", "pubkey", "--output-file"]);
        pub_cmd.arg(&der_pub_path);
        if let Ok(label) = std::env::var("VEKLOM_PKCS11_LABEL") {
            if !label.trim().is_empty() {
                pub_cmd.args(["--label", label.trim()]);
            }
        }
        let read_ok = pub_cmd.output().ok().is_some_and(|o| o.status.success());
        if read_ok {
            let conv_ok = Command::new("openssl")
                .args(["rsa", "-pubin", "-inform", "DER", "-in"])
                .arg(&der_pub_path)
                .args(["-outform", "PEM", "-out"])
                .arg(&pem_pub_path)
                .output()
                .ok()
                .is_some_and(|o| o.status.success());
            if conv_ok {
                std::fs::read_to_string(&pem_pub_path).ok()
            } else {
                None
            }
        } else {
            None
        }
    };

    let res = if sign_ok {
        let sig_bytes = std::fs::read(&sig_path).ok()?;
        let pem = pub_pem?;
        if sig_bytes.is_empty() || !pem.contains("BEGIN PUBLIC KEY") {
            None
        } else {
            Some(SigningOutcome {
                hardware_backed: true,
                signer_mode: "PKCS11_HSM".to_string(),
                algorithm: "RSA-2048-PKCS1-SHA256".to_string(),
                key_name: key_name.to_string(),
                public_key_pem: Some(pem),
                signature_hex: Some(hex::encode(sig_bytes)),
                hardware_origin_attestation: None,
            })
        }
    } else {
        None
    };

    let _ = std::fs::remove_dir_all(&tmp_dir);
    res
}

#[cfg(not(windows))]
fn try_linux_openssl_software_sign(jcs_bytes: &[u8], key_name: &str) -> Option<SigningOutcome> {
    use std::process::Command;

    let sanitized: String = key_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect();
    let key_path = std::env::temp_dir().join(format!("veklom_sw_{}.pem", sanitized));

    if !key_path.exists() {
        let gen_ok = Command::new("openssl")
            .args(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out"])
            .arg(&key_path)
            .output()
            .ok()
            .is_some_and(|o| o.status.success());
        if !gen_ok {
            return None;
        }
    }

    let tmp_dir = std::env::temp_dir().join(format!("veklom_ossl_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).ok()?;
    let msg_path = tmp_dir.join("msg.bin");
    let sig_path = tmp_dir.join("sig.bin");
    let pub_path = tmp_dir.join("pub.pem");
    std::fs::write(&msg_path, jcs_bytes).ok()?;

    let pub_ok = Command::new("openssl")
        .args(["pkey", "-in"])
        .arg(&key_path)
        .args(["-pubout", "-out"])
        .arg(&pub_path)
        .output()
        .ok()
        .is_some_and(|o| o.status.success());
    let sign_ok = pub_ok
        && Command::new("openssl")
            .args(["dgst", "-sha256", "-sign"])
            .arg(&key_path)
            .arg("-out")
            .arg(&sig_path)
            .arg(&msg_path)
            .output()
            .ok()
            .is_some_and(|o| o.status.success());

    let res = if sign_ok {
        let sig_bytes = std::fs::read(&sig_path).ok()?;
        let pub_pem = std::fs::read_to_string(&pub_path).ok()?;
        Some(SigningOutcome {
            hardware_backed: false,
            signer_mode: "LINUX_OPENSSL_SOFTWARE".to_string(),
            algorithm: "RSA-2048-PKCS1-SHA256".to_string(),
            key_name: format!("{}_SW", key_name),
            public_key_pem: Some(pub_pem),
            signature_hex: Some(hex::encode(sig_bytes)),
            hardware_origin_attestation: None,
        })
    } else {
        None
    };

    let _ = std::fs::remove_dir_all(&tmp_dir);
    res
}

#[cfg(not(windows))]
fn verify_rsa_pkcs1_sha256_pem(
    jcs_bytes: &[u8],
    _digest: &[u8; 32],
    pub_pem: &str,
    sig_bytes: &[u8],
) -> Result<(), String> {
    use std::process::Command;

    let (modulus, _exponent) = decode_rsa_spki_pem(pub_pem)?;
    if sig_bytes.len() != modulus.len() {
        return Err(format!(
            "Invalid RSA signature length: expected {} bytes, got {}",
            modulus.len(),
            sig_bytes.len()
        ));
    }

    let tmp_dir = std::env::temp_dir().join(format!("veklom_ver_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;
    let msg_path = tmp_dir.join("msg.bin");
    let pub_path = tmp_dir.join("pub.pem");
    let sig_path = tmp_dir.join("sig.bin");
    std::fs::write(&msg_path, jcs_bytes).map_err(|e| e.to_string())?;
    std::fs::write(&pub_path, pub_pem).map_err(|e| e.to_string())?;
    std::fs::write(&sig_path, sig_bytes).map_err(|e| e.to_string())?;

    let out = Command::new("openssl")
        .args(["dgst", "-sha256", "-verify"])
        .arg(&pub_path)
        .arg("-signature")
        .arg(&sig_path)
        .arg(&msg_path)
        .output();
    let _ = std::fs::remove_dir_all(&tmp_dir);

    match out {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_string()),
        Err(e) => Err(format!("openssl verify unavailable: {}", e)),
    }
}

pub fn write_receipt_file(path: &PathBuf, receipt: &ExecutionReceipt) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let json = serde_json::to_string_pretty(receipt).map_err(|e| e.to_string())?;
    std::fs::write(path, json).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_spki_der_and_base64_roundtrip() {
        let mut modulus = vec![0x80u8; 256];
        modulus[255] = 0x01;
        let exponent = vec![0x01u8, 0x00, 0x01];

        let pem = encode_rsa_spki_pem(&modulus, &exponent).expect("encode spki");
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert!(pem.trim_end().ends_with("-----END PUBLIC KEY-----"));

        let (dec_mod, dec_exp) = decode_rsa_spki_pem(&pem).expect("decode spki");
        assert_eq!(dec_mod, modulus);
        assert_eq!(dec_exp, exponent);
    }

    #[test]
    fn test_software_receipt_signing_and_tamper_detection() {
        let payload = json!({
            "action": "test_software_receipt",
            "epoch": 42,
            "msg": "€100 ΔC≡0",
            "neg_zero": -0.0
        });
        let receipt = sign_execution_receipt(payload, "VEKLOM_UNIT_TEST_SW_KEY", true)
            .expect("software receipt signing");
        assert_eq!(receipt.schema, RECEIPT_SCHEMA_V1);
        assert!(!receipt.hardware_backed, "software_only MUST emit hardwareBacked=false");
        assert!(receipt.hardware_origin_attestation.is_none());

        let ver = verify_execution_receipt(&receipt);
        assert!(!ver.signer_reported_hardware_backed);
        assert!(!ver.hardware_origin_attested);
        assert!(!ver.attestation_verified);

        if receipt.signature_hex.is_some() {
            assert!(ver.signature_valid, "valid software receipt must verify: {}", ver.detail);

            // Tamper 1 field in payload -> MUST fail closed
            let mut tampered = receipt.clone();
            tampered.payload["epoch"] = json!(43);
            let ver_tampered = verify_execution_receipt(&tampered);
            assert!(!ver_tampered.signature_valid);
            assert!(!ver_tampered.canonical_jcs_sha256_match);

            // Tamper 1 byte in signature -> MUST fail closed
            let mut sig_tampered = receipt.clone();
            if let Some(ref mut s) = sig_tampered.signature_hex {
                let first = if s.starts_with('a') { 'b' } else { 'a' };
                s.replace_range(0..1, &first.to_string());
            }
            let ver_sig_tampered = verify_execution_receipt(&sig_tampered);
            assert!(!ver_sig_tampered.signature_valid);
        } else {
            assert_eq!(receipt.signer_mode, "UNSIGNED_DIGEST_ONLY");
            assert!(!ver.signature_valid);
        }
    }

    #[test]
    fn live_tpm_receipt_signing() {
        let payload = json!({
            "action": "live_tpm_receipt_signing",
            "epoch": 1,
            "product": "CapabilityOS"
        });
        let receipt = sign_execution_receipt(payload, "VEKLOM_EXECUTION_RECEIPT_KEY", false)
            .expect("live receipt signing");
        println!(
            "live_tpm_receipt_signing: mode={} hardwareBacked={} alg={}",
            receipt.signer_mode, receipt.hardware_backed, receipt.algorithm
        );
        let ver = verify_execution_receipt(&receipt);
        assert!(ver.signature_valid, "live signed receipt must verify: {}", ver.detail);
        assert_eq!(
            receipt.hardware_backed,
            receipt.signer_mode == "WINDOWS_TPM2_CNG"
                || receipt.signer_mode == "LINUX_TPM2_TOOLS"
                || receipt.signer_mode == "PKCS11_HSM"
        );
    }

    #[test]
    fn test_strict_signature_hex_and_attestation_fail_closed() {
        let payload = json!({"action": "strict_checks", "n": 1e21, "eps": 1e-7});
        let receipt = sign_execution_receipt(payload, "VEKLOM_UNIT_TEST_SW_KEY", true)
            .expect("software receipt signing");
        if receipt.signature_hex.is_none() {
            return;
        }
        assert!(receipt_passes_offline_policy(&receipt, &verify_execution_receipt(&receipt)));

        // 1. Whitespace, empty, odd-length, non-hex, wrong byte length must all fail closed
        let orig_sig = receipt.signature_hex.clone().unwrap();
        for bad_sig in [
            format!(" {}", orig_sig),
            format!("{} ", orig_sig),
            String::new(),
            "abc".to_string(),
            "zzzz".to_string(),
            orig_sig[..orig_sig.len() - 2].to_string(),
            format!("{}00", orig_sig),
        ] {
            let mut r = receipt.clone();
            r.signature_hex = Some(bad_sig.clone());
            let v = verify_execution_receipt(&r);
            assert!(!v.signature_valid, "expected invalid signature for {:?}", bad_sig);
            assert!(!receipt_passes_offline_policy(&r, &v));
        }

        // 2. Malformed / unstructured hardware_origin_attestation must keep hardwareOriginAttested=false AND fail closed
        for malformed in [
            json!({}),
            json!("str"),
            json!([1]),
            json!(123),
            json!({"foo": "bar"}),
            json!({"quote": ""}),
        ] {
            let mut r = receipt.clone();
            r.hardware_origin_attestation = Some(malformed.clone());
            let v = verify_execution_receipt(&r);
            assert!(!v.hardware_origin_attested, "malformed {:?} must not set hardwareOriginAttested", malformed);
            assert!(!v.attestation_verified);
            assert!(!receipt_passes_offline_policy(&r, &v), "malformed {:?} must fail closed", malformed);
        }

        // 3. Structured unverified hardware_origin_attestation must set hardwareOriginAttested=true, attestationVerified=false, AND fail closed
        let mut r = receipt.clone();
        r.hardware_origin_attestation = Some(json!({"quote": "stub_quote"}));
        let v = verify_execution_receipt(&r);
        assert!(v.hardware_origin_attested);
        assert!(!v.attestation_verified);
        assert!(!receipt_passes_offline_policy(&r, &v));
    }
}
