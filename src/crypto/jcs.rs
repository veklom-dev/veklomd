use serde_json::Value;

/// Strict RFC 8785 (JSON Canonicalization Scheme - JCS) serializer.
///
/// Guarantees:
/// - Section 3.2.2.2: Raw unescaped UTF-8 for code points >= 0x20 (except `"` and `\`).
/// - Section 3.2.2.3: Standards-conformant ECMAScript §7.1.12.1 (`Number::toString`) serialization
///   (`-0.0` -> `0`, fixed notation for `-6 < n <= 21`, exponential `e+`/`e-` otherwise).
/// - Section 3.2.3: Object keys sorted by UTF-16 code units (big-endian u16 sequence).
///
/// Note on historical receipts: signed artifacts generated under prior releases are preserved
/// untouched on disk; new signing and verification paths enforce full RFC 8785 §3.2.2.3 parity.
pub fn canonicalize(value: &Value) -> Result<Vec<u8>, String> {
    let mut out = String::new();
    serialize_value(value, &mut out)?;
    Ok(out.into_bytes())
}

fn serialize_value(v: &Value, out: &mut String) -> Result<(), String> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                out.push_str(&format_number(f)?);
            } else {
                return Err("Unsupported JSON number representation".to_string());
            }
        }
        Value::String(s) => escape_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (idx, el) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                serialize_value(el, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            // RFC 8785 Section 3.2.3: sort by UTF-16 code units
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, (k, val)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                escape_string(k, out);
                out.push(':');
                serialize_value(val, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Standards-conformant ECMAScript §7.1.12.1 / RFC 8785 §3.2.2.3 number serializer.
/// Uses Rust's shortest round-trip IEEE-754 exponential representation (`{:e}`) to obtain
/// decimal digits `s` (length `k`) and decimal point position `n = exp + 1`, then applies
/// the exact ECMAScript formatting rules with zero special-casing.
pub fn format_number(val: f64) -> Result<String, String> {
    if val.is_nan() || val.is_infinite() {
        return Err("RFC 8785 forbids NaN or Infinity".to_string());
    }
    if val == 0.0 {
        return Ok("0".to_string());
    }

    let neg = val.is_sign_negative();
    let abs = val.abs();
    let raw = format!("{:e}", abs);
    let (mantissa, exp_str) = raw
        .split_once('e')
        .ok_or_else(|| format!("Unexpected exponential format: {}", raw))?;
    let exp: i32 = exp_str
        .parse()
        .map_err(|_| format!("Invalid exponent in {}", raw))?;

    let mut s = String::with_capacity(mantissa.len());
    for ch in mantissa.chars() {
        if ch != '.' {
            s.push(ch);
        }
    }
    while s.len() > 1 && s.ends_with('0') {
        s.pop();
    }

    let k = s.len() as i32;
    let n = exp + 1;

    let body = if k <= n && n <= 21 {
        format!("{}{}", s, "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        format!("{}.{}", &s[..split], &s[split..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{}", "0".repeat((-n) as usize), s)
    } else {
        let e = n - 1;
        let sign = if e >= 0 { "+" } else { "-" };
        if k == 1 {
            format!("{}e{}{}", s, sign, e.abs())
        } else {
            format!("{}.{}e{}{}", &s[..1], &s[1..], sign, e.abs())
        }
    };

    if neg {
        Ok(format!("-{}", body))
    } else {
        Ok(body)
    }
}

fn escape_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        let cp = ch as u32;
        match cp {
            0x08 => out.push_str("\\b"),
            0x09 => out.push_str("\\t"),
            0x0A => out.push_str("\\n"),
            0x0C => out.push_str("\\f"),
            0x0D => out.push_str("\\r"),
            0x22 => out.push_str("\\\""),
            0x5C => out.push_str("\\\\"),
            0x00..=0x1F => out.push_str(&format!("\\u{:04x}", cp)),
            _ => out.push(ch),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_jcs_utf8_and_numbers() {
        let val = json!({
            "msg": "€100 ΔC≡0",
            "neg_zero": -0.0,
            "epoch": 150.0
        });
        let bytes = canonicalize(&val).unwrap();
        let s = String::from_utf8(bytes).unwrap();
        assert_eq!(s, "{\"epoch\":150,\"msg\":\"€100 ΔC≡0\",\"neg_zero\":0}");
    }

    #[test]
    fn test_jcs_utf16_key_order() {
        // U+10000 (UTF-16: 0xD800 0xDC00) must sort BEFORE U+E000 (UTF-16: 0xE000)
        let mut map = serde_json::Map::new();
        map.insert("\u{E000}".to_string(), json!(1));
        map.insert("\u{10000}".to_string(), json!(2));
        let bytes = canonicalize(&Value::Object(map)).unwrap();
        let s = String::from_utf8(bytes).unwrap();
        assert_eq!(s, "{\"\u{10000}\":2,\"\u{E000}\":1}");
    }

    #[test]
    fn test_jcs_rfc8785_ecmascript_numbers_and_challenger_vectors() {
        let cases: &[(f64, &str)] = &[
            (0.0, "0"),
            (-0.0, "0"),
            (1.0, "1"),
            (-1.0, "-1"),
            (0.3, "0.3"),
            (0.1 + 0.2, "0.30000000000000004"),
            (1e20, "100000000000000000000"),
            (1e21, "1e+21"),
            (-1e21, "-1e+21"),
            (1e23, "1e+23"),
            (1.23e21, "1.23e+21"),
            (1e-6, "0.000001"),
            (1e-7, "1e-7"),
            (-1e-7, "-1e-7"),
            (1.23e-10, "1.23e-10"),
            (5e-324, "5e-324"),
            (-5e-324, "-5e-324"),
            (f64::MIN_POSITIVE, "2.2250738585072014e-308"),
            (f64::MAX, "1.7976931348623157e+308"),
            (-f64::MAX, "-1.7976931348623157e+308"),
            (333333333.3333333, "333333333.3333333"),
            (1e-15, "1e-15"),
            (123456789012345670000.0, "123456789012345670000"),
        ];
        for &(val, expected) in cases {
            assert_eq!(format_number(val).unwrap(), expected, "failed for {:?}", val);
        }
        assert!(format_number(f64::NAN).is_err());
        assert!(format_number(f64::INFINITY).is_err());
        assert!(format_number(f64::NEG_INFINITY).is_err());
    }

    #[test]
    fn test_jcs_rfc8785_appendix_b_structures_and_unicode() {
        // RFC 8785 Appendix B inspired vectors: arrays, nested objects, unicode, weird keys
        let val = json!({
            "numbers": [333333333.3333333, 1E30, 4.50, 2e-3, 0.0000001, -0.0],
            "weird": {
                "\u{0008}\u{0009}\u{000a}\u{000c}\u{000d}\"\\": "ctrl",
                "\u{20ac}": "euro",
                "\r\n": "crlf",
                "1": "one",
                "10": "ten"
            },
            "french": {
                "a": [],
                "ö": {},
                "résumé": "Vérifié"
            }
        });
        let s = String::from_utf8(canonicalize(&val).unwrap()).unwrap();
        assert_eq!(
            s,
            concat!(
                "{\"french\":{\"a\":[],\"résumé\":\"Vérifié\",\"ö\":{}},",
                "\"numbers\":[333333333.3333333,1e+30,4.5,0.002,1e-7,0],",
                "\"weird\":{\"\\b\\t\\n\\f\\r\\\"\\\\\":\"ctrl\",\"\\r\\n\":\"crlf\",\"1\":\"one\",\"10\":\"ten\",\"€\":\"euro\"}}"
            )
        );
    }
}
