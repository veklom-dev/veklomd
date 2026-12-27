use serde_json::Value;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::Path;

/// Castagnoli CRC-32C (polynomial 0x1EDC6F41, bit-reversed 0x82F63B78).
/// Standard check value on ASCII "123456789" == 0xE3069283.
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    const POLY: u32 = 0x82F6_3B78;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ POLY;
            } else {
                crc >>= 1;
            }
        }
    }
    crc ^ 0xFFFF_FFFF
}

fn encode_uint(major: u8, val: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if val < 24 {
        out.push(prefix | (val as u8));
    } else if val <= 0xFF {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= 0xFFFF {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= 0xFFFF_FFFF {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

/// RFC 8949 Section 4.2 Deterministic CBOR encoder for JSON-compatible values.
/// Map keys are sorted in bytewise lexicographic order of their deterministic CBOR encodings.
pub fn encode_deterministic(val: &Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    encode_value(val, &mut out)?;
    Ok(out)
}

fn encode_value(val: &Value, out: &mut Vec<u8>) -> Result<(), String> {
    match val {
        Value::Null => out.push(0xF6),
        Value::Bool(b) => out.push(if *b { 0xF5 } else { 0xF4 }),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                encode_uint(0, u, out);
            } else if let Some(i) = n.as_i64() {
                if i >= 0 {
                    encode_uint(0, i as u64, out);
                } else {
                    encode_uint(1, (-1 - i) as u64, out);
                }
            } else if let Some(f) = n.as_f64() {
                // Canonical float64 encoding (major 7, additional 27)
                out.push(0xFB);
                out.extend_from_slice(&f.to_be_bytes());
            } else {
                return Err("Unsupported CBOR number".to_string());
            }
        }
        Value::String(s) => {
            let bytes = s.as_bytes();
            encode_uint(3, bytes.len() as u64, out);
            out.extend_from_slice(bytes);
        }
        Value::Array(arr) => {
            encode_uint(4, arr.len() as u64, out);
            for item in arr {
                encode_value(item, out)?;
            }
        }
        Value::Object(map) => {
            let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(map.len());
            for (k, v) in map {
                let mut k_buf = Vec::new();
                let kb = k.as_bytes();
                encode_uint(3, kb.len() as u64, &mut k_buf);
                k_buf.extend_from_slice(kb);
                let mut v_buf = Vec::new();
                encode_value(v, &mut v_buf)?;
                pairs.push((k_buf, v_buf));
            }
            // RFC 8949 Section 4.2.1 bytewise lexicographic sort of encoded keys
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            encode_uint(5, pairs.len() as u64, out);
            for (k_buf, v_buf) in pairs {
                out.extend_from_slice(&k_buf);
                out.extend_from_slice(&v_buf);
            }
        }
    }
    Ok(())
}

/// Frame = 4-Byte BE Length || Deterministic CBOR Payload || 4-Byte BE Castagnoli CRC-32C
pub fn build_frame(event_map: &Value) -> Result<(Vec<u8>, u32), String> {
    let payload = encode_deterministic(event_map)?;
    let crc = crc32c(&payload);
    let len = u32::try_from(payload.len()).map_err(|_| "CBOR frame exceeds 4 GiB")?;
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&payload);
    frame.extend_from_slice(&crc.to_be_bytes());
    Ok((frame, crc))
}

pub fn append_frame(path: &Path, event_map: &Value) -> Result<u32, String> {
    let (frame, crc) = build_frame(event_map)?;
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("Failed to open cborlog {}: {}", path.display(), e))?;
    f.write_all(&frame)
        .map_err(|e| format!("Failed to write cborlog frame: {}", e))?;
    Ok(crc)
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CborLogVerification {
    pub frames_verified: usize,
    pub total_bytes: u64,
    pub valid: bool,
    pub error: Option<String>,
}

pub fn verify_cborlog(path: &Path) -> CborLogVerification {
    if !path.exists() {
        return CborLogVerification {
            frames_verified: 0,
            total_bytes: 0,
            valid: true,
            error: None,
        };
    }
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            return CborLogVerification {
                frames_verified: 0,
                total_bytes: 0,
                valid: false,
                error: Some(format!("Cannot open cborlog: {}", e)),
            };
        }
    };
    let mut data = Vec::new();
    if let Err(e) = f.read_to_end(&mut data) {
        return CborLogVerification {
            frames_verified: 0,
            total_bytes: 0,
            valid: false,
            error: Some(format!("Cannot read cborlog: {}", e)),
        };
    }
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < data.len() {
        if pos + 8 > data.len() {
            return CborLogVerification {
                frames_verified: count,
                total_bytes: data.len() as u64,
                valid: false,
                error: Some(format!("Truncated frame header at offset {}", pos)),
            };
        }
        let len = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + len + 4 > data.len() {
            return CborLogVerification {
                frames_verified: count,
                total_bytes: data.len() as u64,
                valid: false,
                error: Some(format!("Truncated frame payload at frame {}", count)),
            };
        }
        let payload = &data[pos..pos + len];
        pos += len;
        let expected_crc = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        pos += 4;
        let actual_crc = crc32c(payload);
        if actual_crc != expected_crc {
            return CborLogVerification {
                frames_verified: count,
                total_bytes: data.len() as u64,
                valid: false,
                error: Some(format!(
                    "CRC-32C mismatch at frame {}: expected 0x{:08X}, got 0x{:08X}",
                    count, expected_crc, actual_crc
                )),
            };
        }
        count += 1;
    }
    CborLogVerification {
        frames_verified: count,
        total_bytes: data.len() as u64,
        valid: true,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_crc32c_standard_vector() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn test_cbor_frame_roundtrip() {
        let ev = json!({"z": 1, "a": "ok", "epoch": 42});
        let (frame, crc) = build_frame(&ev).unwrap();
        let len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
        assert_eq!(frame.len(), 4 + len + 4);
        let tail_crc = u32::from_be_bytes([
            frame[4 + len],
            frame[5 + len],
            frame[6 + len],
            frame[7 + len],
        ]);
        assert_eq!(crc, tail_crc);
    }
}
