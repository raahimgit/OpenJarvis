use std::collections::HashSet;

use crate::schema::{
    JcsV2Error, MAX_AGGREGATE_STRING_BYTES, MAX_ARRAY_ELEMENTS, MAX_DECODED_STRING_BYTES,
    MAX_NESTING_DEPTH, MAX_OBJECT_MEMBERS, MAX_RAW_JSON_BYTES, MAX_SAFE_INT, MAX_TOTAL_JSON_VALUES,
    MIN_SAFE_INT,
};

#[derive(Debug, Clone, PartialEq)]
pub enum RawJsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<RawJsonValue>),
    Object(Vec<(String, RawJsonValue)>),
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    total_values: usize,
    agg_str_bytes: usize,
}

impl<'a> Parser<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            pos: 0,
            total_values: 0,
            agg_str_bytes: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn count_value(&mut self) -> Result<(), JcsV2Error> {
        self.total_values += 1;
        if self.total_values > MAX_TOTAL_JSON_VALUES {
            return Err(JcsV2Error::ResourceLimit(format!(
                "Total JSON values exceeded limit {MAX_TOTAL_JSON_VALUES}"
            )));
        }
        Ok(())
    }

    fn record_string_bytes(&mut self, len: usize) -> Result<(), JcsV2Error> {
        if len > MAX_DECODED_STRING_BYTES {
            return Err(JcsV2Error::ResourceLimit(format!(
                "String byte length {len} exceeds limit {MAX_DECODED_STRING_BYTES}"
            )));
        }
        self.agg_str_bytes += len;
        if self.agg_str_bytes > MAX_AGGREGATE_STRING_BYTES {
            return Err(JcsV2Error::ResourceLimit(format!(
                "Aggregate string bytes exceeded limit {MAX_AGGREGATE_STRING_BYTES}"
            )));
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<RawJsonValue, JcsV2Error> {
        if depth > MAX_NESTING_DEPTH {
            return Err(JcsV2Error::ResourceLimit(format!(
                "Nesting depth {depth} exceeds limit {MAX_NESTING_DEPTH}"
            )));
        }
        self.skip_ws();
        self.count_value()?;
        match self.peek() {
            Some(b'n') => self.parse_literal(b"null", RawJsonValue::Null),
            Some(b't') => self.parse_literal(b"true", RawJsonValue::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", RawJsonValue::Bool(false)),
            Some(b'"') => Ok(RawJsonValue::Str(self.parse_string()?)),
            Some(b'[') => self.parse_array(depth),
            Some(b'{') => self.parse_object(depth),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b) => Err(JcsV2Error::Schema(format!(
                "Unexpected byte 0x{b:02x} at offset {}",
                self.pos
            ))),
            None => Err(JcsV2Error::Schema("Unexpected EOF in JSON".into())),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: RawJsonValue) -> Result<RawJsonValue, JcsV2Error> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(JcsV2Error::Schema(format!(
                "Invalid literal at offset {}",
                self.pos
            )))
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, JcsV2Error> {
        if self.pos + 4 > self.bytes.len() {
            return Err(JcsV2Error::Schema("Truncated \\uXXXX escape".into()));
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| JcsV2Error::Schema("Invalid UTF-8 in \\uXXXX".into()))?;
        let v = u16::from_str_radix(s, 16)
            .map_err(|_| JcsV2Error::Schema(format!("Invalid hex escape \\u{s}")))?;
        self.pos += 4;
        Ok(v)
    }

    fn parse_string(&mut self) -> Result<String, JcsV2Error> {
        if self.bump() != Some(b'"') {
            return Err(JcsV2Error::Schema("Expected '\"'".into()));
        }
        let mut out = String::new();
        while let Some(b) = self.peek() {
            if b == b'"' {
                self.pos += 1;
                self.record_string_bytes(out.len())?;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(JcsV2Error::Schema(format!(
                    "Unescaped control char 0x{b:02x} in string"
                )));
            }
            if b == b'\\' {
                self.pos += 1;
                match self.bump() {
                    Some(b'"') => out.push('"'),
                    Some(b'\\') => out.push('\\'),
                    Some(b'/') => out.push('/'),
                    Some(b'b') => out.push('\u{0008}'),
                    Some(b'f') => out.push('\u{000c}'),
                    Some(b'n') => out.push('\n'),
                    Some(b'r') => out.push('\r'),
                    Some(b't') => out.push('\t'),
                    Some(b'u') => {
                        let u1 = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&u1) {
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err(JcsV2Error::Schema(
                                    "Lone high surrogate in JSON string".into(),
                                ));
                            }
                            self.pos += 2;
                            let u2 = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&u2) {
                                return Err(JcsV2Error::Schema(
                                    "Invalid surrogate pair in JSON string".into(),
                                ));
                            }
                            let cp =
                                0x10000 + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                            let ch = char::from_u32(cp).ok_or_else(|| {
                                JcsV2Error::Schema(
                                    "Invalid Unicode scalar from surrogate pair".into(),
                                )
                            })?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&u1) {
                            return Err(JcsV2Error::Schema(
                                "Lone low surrogate in JSON string".into(),
                            ));
                        } else {
                            let ch = char::from_u32(u1 as u32).ok_or_else(|| {
                                JcsV2Error::Schema("Invalid Unicode scalar".into())
                            })?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(JcsV2Error::Schema("Invalid JSON string escape".into())),
                }
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|e| JcsV2Error::Schema(format!("Invalid UTF-8: {e}")))?;
                let ch = s
                    .chars()
                    .next()
                    .ok_or_else(|| JcsV2Error::Schema("EOF".into()))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(JcsV2Error::Schema("Unterminated JSON string".into()))
    }

    fn parse_number(&mut self) -> Result<RawJsonValue, JcsV2Error> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(JcsV2Error::Schema("Leading zero in JSON number".into()));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(JcsV2Error::Schema("Invalid JSON number".into())),
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JcsV2Error::Schema(
                    "Missing digits after decimal point".into(),
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JcsV2Error::Schema("Missing digits in exponent".into()));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let token = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| JcsV2Error::Schema("Invalid UTF-8 in number".into()))?;
        if is_float {
            let f: f64 = token
                .parse()
                .map_err(|_| JcsV2Error::Schema(format!("Invalid float token: {token}")))?;
            if !f.is_finite() {
                return Err(JcsV2Error::Schema(format!(
                    "Non-finite float token rejected: {token}"
                )));
            }
            Ok(RawJsonValue::Float(f))
        } else {
            let i: i64 = token.parse().map_err(|_| {
                JcsV2Error::Schema(format!("Integer token out of safe range: {token}"))
            })?;
            if !(MIN_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
                return Err(JcsV2Error::Schema(format!(
                    "Integer token out of safe range [-(2^53-1), +(2^53-1)]: {token}"
                )));
            }
            Ok(RawJsonValue::Int(i))
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<RawJsonValue, JcsV2Error> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(RawJsonValue::Array(items));
        }
        loop {
            if items.len() >= MAX_ARRAY_ELEMENTS {
                return Err(JcsV2Error::ResourceLimit(format!(
                    "Array length exceeds limit {MAX_ARRAY_ELEMENTS}"
                )));
            }
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(RawJsonValue::Array(items)),
                _ => return Err(JcsV2Error::Schema("Expected ',' or ']' in array".into())),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<RawJsonValue, JcsV2Error> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(RawJsonValue::Object(entries));
        }
        loop {
            if entries.len() >= MAX_OBJECT_MEMBERS {
                return Err(JcsV2Error::ResourceLimit(format!(
                    "Object member count exceeds limit {MAX_OBJECT_MEMBERS}"
                )));
            }
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(JcsV2Error::Schema("Expected string key in object".into()));
            }
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(JcsV2Error::Schema(format!(
                    "Duplicate JSON object key: {key:?}"
                )));
            }
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err(JcsV2Error::Schema("Expected ':' after object key".into()));
            }
            let val = self.parse_value(depth + 1)?;
            entries.push((key, val));
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(RawJsonValue::Object(entries)),
                _ => return Err(JcsV2Error::Schema("Expected ',' or '}' in object".into())),
            }
        }
    }
}

pub fn parse_v2_json_bytes(raw: &[u8]) -> Result<RawJsonValue, JcsV2Error> {
    if raw.len() > MAX_RAW_JSON_BYTES {
        return Err(JcsV2Error::ResourceLimit(format!(
            "Raw JSON document {} bytes exceeds limit {MAX_RAW_JSON_BYTES}",
            raw.len()
        )));
    }
    std::str::from_utf8(raw)
        .map_err(|e| JcsV2Error::Schema(format!("Invalid UTF-8 in JSON document: {e}")))?;
    let mut parser = Parser::new(raw);
    let val = parser.parse_value(1)?;
    parser.skip_ws();
    if parser.pos != raw.len() {
        return Err(JcsV2Error::Schema(format!(
            "Trailing bytes at offset {}",
            parser.pos
        )));
    }
    Ok(val)
}
