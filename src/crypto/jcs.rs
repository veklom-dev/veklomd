use serde_json::Value;

/// Strict RFC 8785 (JSON Canonicalization Scheme - JCS) serializer.
///
/// Guarantees:
/// - Section 3.2.2.2: Raw unescaped UTF-8 for code points >= 0x20 (except `"` and `\`).
/// - Section 3.2.2.3: ECMAScript number serialization (`-0.0` -> `0`, integer floats < 1e21 omit `.0`).
/// - Section 3.2.3: Object keys sorted by UTF-16 code units (big-endian u16 sequence).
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
            entries.sort_by(|(a, _), (b, _)| {
                a.encode_utf16().cmp(b.encode_utf16())
            });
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

pub fn format_number(val: f64) -> Result<String, String> {
    if val.is_nan() || val.is_infinite() {
        return Err("RFC 8785 forbids NaN or Infinity".to_string());
    }
    if val == 0.0 {
        return Ok("0".to_string());
    }
    if val.fract() == 0.0 && val.abs() < 1e21 {
        return Ok(format!("{:.0}", val));
    }
    let s = format!("{}", val);
    if let Some((mantissa, exp)) = s.split_once(['e', 'E']) {
        let m = mantissa.strip_suffix(".0").unwrap_or(mantissa);
        let exp_int: i32 = exp.parse().map_err(|_| "Invalid exponent".to_string())?;
        let sign = if exp_int >= 0 { "+" } else { "-" };
        return Ok(format!("{}e{}{}", m, sign, exp_int.abs()));
    }
    Ok(s)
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
}
