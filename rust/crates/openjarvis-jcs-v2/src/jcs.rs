use std::fmt::Write as _;

use sha2::{Digest, Sha256};

use crate::parser::RawJsonValue;
use crate::schema::{
    JcsV2Error, JCS_V2_SCHEME, MAX_AGGREGATE_STRING_BYTES, MAX_ARRAY_ELEMENTS,
    MAX_CANONICAL_OUTPUT_BYTES, MAX_DECODED_STRING_BYTES, MAX_NESTING_DEPTH, MAX_OBJECT_MEMBERS,
    MAX_SAFE_INT, MAX_TOTAL_JSON_VALUES, MIN_SAFE_INT, V2_DIGEST_DOMAINS,
};

pub fn format_jcs_number(num: f64) -> Result<String, JcsV2Error> {
    if !num.is_finite() {
        return Err(JcsV2Error::Schema("Non-finite float rejected".into()));
    }
    if num == 0.0 {
        return Ok("0".to_string());
    }
    let sign = if num < 0.0 { "-" } else { "" };
    let ax = num.abs();
    let mut buf = ryu::Buffer::new();
    let s = buf.format_finite(ax);

    let (mant_s, exp): (&str, isize) =
        if let Some((m, e)) = s.split_once('e').or_else(|| s.split_once('E')) {
            (
                m,
                e.parse::<isize>()
                    .map_err(|_| JcsV2Error::Schema("Invalid ryu exponent".into()))?,
            )
        } else {
            (s, 0)
        };

    let (digits, mut n): (String, isize) = if let Some((int_p, frac_p)) = mant_s.split_once('.') {
        if int_p == "0" {
            let stripped = frac_p.trim_start_matches('0');
            let leading_zeros = (frac_p.len() - stripped.len()) as isize;
            let d = stripped.trim_end_matches('0').to_string();
            (d, -leading_zeros)
        } else {
            let combined = format!("{int_p}{frac_p}");
            let d = combined.trim_end_matches('0').to_string();
            (d, int_p.len() as isize)
        }
    } else {
        let d = mant_s.trim_end_matches('0').to_string();
        (d, mant_s.len() as isize + exp)
    };

    if (s.contains('e') || s.contains('E')) && mant_s.contains('.') {
        n += exp;
    }

    let k = digits.len() as isize;
    let body = if k <= n && n <= 21 {
        format!("{digits}{}", "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        format!("{}.{}", &digits[..split], &digits[split..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{digits}", "0".repeat((-n) as usize))
    } else {
        let mant = if k == 1 {
            digits
        } else {
            format!("{}.{}", &digits[..1], &digits[1..])
        };
        let e = n - 1;
        let e_sign = if e >= 0 { "+" } else { "-" };
        format!("{mant}e{e_sign}{}", e.abs())
    };
    Ok(format!("{sign}{body}"))
}

fn escape_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        let cp = ch as u32;
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if cp < 0x20 => {
                let _ = write!(out, "\\u{cp:04x}");
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
}

fn check_limits(
    val: &RawJsonValue,
    depth: usize,
    total_values: &mut usize,
    agg_str_bytes: &mut usize,
) -> Result<(), JcsV2Error> {
    if depth > MAX_NESTING_DEPTH {
        return Err(JcsV2Error::ResourceLimit(format!(
            "Nesting depth {depth} exceeds limit {MAX_NESTING_DEPTH}"
        )));
    }
    *total_values += 1;
    if *total_values > MAX_TOTAL_JSON_VALUES {
        return Err(JcsV2Error::ResourceLimit(format!(
            "Total JSON values exceeded limit {MAX_TOTAL_JSON_VALUES}"
        )));
    }
    match val {
        RawJsonValue::Null | RawJsonValue::Bool(_) => Ok(()),
        RawJsonValue::Int(i) => {
            if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(i) {
                return Err(JcsV2Error::Schema(format!("Integer {i} out of safe range")));
            }
            Ok(())
        }
        RawJsonValue::Float(f) => {
            if !f.is_finite() {
                return Err(JcsV2Error::Schema("Non-finite float rejected".into()));
            }
            Ok(())
        }
        RawJsonValue::Str(s) => {
            if s.len() > MAX_DECODED_STRING_BYTES {
                return Err(JcsV2Error::ResourceLimit(format!(
                    "String byte length {} exceeds limit {MAX_DECODED_STRING_BYTES}",
                    s.len()
                )));
            }
            *agg_str_bytes += s.len();
            if *agg_str_bytes > MAX_AGGREGATE_STRING_BYTES {
                return Err(JcsV2Error::ResourceLimit(format!(
                    "Aggregate string bytes exceeded limit {MAX_AGGREGATE_STRING_BYTES}"
                )));
            }
            Ok(())
        }
        RawJsonValue::Array(arr) => {
            if arr.len() > MAX_ARRAY_ELEMENTS {
                return Err(JcsV2Error::ResourceLimit(format!(
                    "Array length {} exceeds limit {MAX_ARRAY_ELEMENTS}",
                    arr.len()
                )));
            }
            for item in arr {
                check_limits(item, depth + 1, total_values, agg_str_bytes)?;
            }
            Ok(())
        }
        RawJsonValue::Object(entries) => {
            if entries.len() > MAX_OBJECT_MEMBERS {
                return Err(JcsV2Error::ResourceLimit(format!(
                    "Object member count {} exceeds limit {MAX_OBJECT_MEMBERS}",
                    entries.len()
                )));
            }
            for (k, v) in entries {
                if k.len() > MAX_DECODED_STRING_BYTES {
                    return Err(JcsV2Error::ResourceLimit(format!(
                        "Key byte length {} exceeds limit {MAX_DECODED_STRING_BYTES}",
                        k.len()
                    )));
                }
                *agg_str_bytes += k.len();
                if *agg_str_bytes > MAX_AGGREGATE_STRING_BYTES {
                    return Err(JcsV2Error::ResourceLimit(format!(
                        "Aggregate string/key bytes exceeded limit {MAX_AGGREGATE_STRING_BYTES}"
                    )));
                }
                check_limits(v, depth + 1, total_values, agg_str_bytes)?;
            }
            Ok(())
        }
    }
}

fn serialize_inner(val: &RawJsonValue, out: &mut String) -> Result<(), JcsV2Error> {
    match val {
        RawJsonValue::Null => out.push_str("null"),
        RawJsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        RawJsonValue::Int(i) => {
            if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(i) {
                return Err(JcsV2Error::Schema(format!("Integer {i} out of safe range")));
            }
            let _ = write!(out, "{i}");
        }
        RawJsonValue::Float(f) => {
            out.push_str(&format_jcs_number(*f)?);
        }
        RawJsonValue::Str(s) => escape_jcs_string(s, out),
        RawJsonValue::Array(arr) => {
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                serialize_inner(item, out)?;
            }
            out.push(']');
        }
        RawJsonValue::Object(entries) => {
            out.push('{');
            let mut sorted: Vec<(&str, &RawJsonValue)> =
                entries.iter().map(|(k, v)| (k.as_str(), v)).collect();
            sorted.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                escape_jcs_string(k, out);
                out.push(':');
                serialize_inner(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

pub fn jcs_canonicalize(val: &RawJsonValue) -> Result<Vec<u8>, JcsV2Error> {
    let mut total_values = 0;
    let mut agg_str_bytes = 0;
    check_limits(val, 1, &mut total_values, &mut agg_str_bytes)?;
    let mut out = String::new();
    serialize_inner(val, &mut out)?;
    let bytes = out.into_bytes();
    if bytes.len() > MAX_CANONICAL_OUTPUT_BYTES {
        return Err(JcsV2Error::ResourceLimit(format!(
            "Canonical JCS output {} bytes exceeds limit {MAX_CANONICAL_OUTPUT_BYTES}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

pub fn compute_v2_digest(domain: &str, val: &RawJsonValue) -> Result<String, JcsV2Error> {
    if !V2_DIGEST_DOMAINS.contains(&domain) {
        return Err(JcsV2Error::Schema(format!(
            "Invalid V2 digest domain: {domain:?}"
        )));
    }
    let canonical = jcs_canonicalize(val)?;
    let mut hasher = Sha256::new();
    hasher.update(format!("Jarvis\0{JCS_V2_SCHEME}\0{domain}\0").as_bytes());
    hasher.update(&canonical);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}
