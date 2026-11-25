//! Exact RFC 8785 canonical JSON parser and serializer matching `nexus_v2` `kernel-core::canonical`.
//!
//! Feature: WS-ENT-2, WS8a
//!
//! Enforces byte-for-byte parity with `nexus_v2` (`SPEC.md` §8.4):
//! - Object keys sorted by UTF-16 code units (RFC 8785 §3.2.3), which differs from UTF-8 byte
//!   order for characters above `U+FFFF`.
//! - Zero whitespace and minimal RFC 8785 string escaping (`\"`, `\\`, `\b`, `\t`, `\n`, `\f`,
//!   `\r`, `\u00xx` for remaining `0x00..=0x1f` controls).
//! - Integers strictly within `-2^53..=2^53` (`-9007199254740992..=9007199254740992`, matching
//!   `kernel_core::Int::MAX = 1 << 53`); fractions and exponents are refused.
//! - Maximum container nesting depth of 128 (`MAX_CANONICAL_DEPTH`), matching `kernel_core`.
//! - Duplicate object keys after escape resolution and invalid UTF-8 / unpaired surrogates are
//!   refused on parse.

use core::fmt;
use serde_json::{Map, Number, Value};

/// Maximum container nesting depth accepted by `nexus_v2` `kernel-core::canonical`.
pub const MAX_CANONICAL_DEPTH: usize = 128;

/// Maximum signed integer allowed in `nexus_v2` canonical JSON (`+2^53`).
pub const MAX_CANONICAL_SIGNED_INT: i64 = 1_i64 << 53;

/// Minimum signed integer allowed in `nexus_v2` canonical JSON (`-2^53`).
pub const MIN_CANONICAL_SIGNED_INT: i64 = -(1_i64 << 53);

/// Maximum unsigned integer allowed in `nexus_v2` canonical JSON (`2^53`).
pub const MAX_CANONICAL_UNSIGNED_INT: u64 = 1_u64 << 53;

/// Maximum byte length of canonical `declarations.authority` JSON (`SPEC.md` §8.4, matching
/// `nexus_v2` `kernel/deploy/values.schema.json` `declarations.publish.max`).
pub const MAX_CANONICAL_AUTHORITY_BYTES: usize = 786_423;

/// Canonical JSON bytes of the `nexus-kernel` chart bootstrap default for `declarations.authority`
/// when `kernel/enterprise.generated.yaml` is absent on `base` or `head` (`SPEC.md` §8.4).
pub const EMPTY_BOOTSTRAP_AUTHORITY_CANONICAL: &[u8] = br#"{"capabilities":[],"rows":[]}"#;

/// Typed error matching `nexus_v2` `kernel_core::Error` codes for canonical JSON parsing/encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalJsonError {
    Syntax,
    Fraction,
    Exponent,
    IntRange,
    DuplicateKey,
    Unicode,
    Depth,
}

impl CanonicalJsonError {
    /// Exact machine-readable error code matching `nexus_v2` `kernel_core::Error::code`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Syntax => "json-syntax",
            Self::Fraction => "json-number-fraction",
            Self::Exponent => "json-number-exponent",
            Self::IntRange => "json-int-range",
            Self::DuplicateKey => "json-duplicate-key",
            Self::Unicode => "json-unicode",
            Self::Depth => "json-depth",
        }
    }

    /// Short static description for error propagation without dynamic allocations.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Syntax => "invalid RFC 8259 JSON syntax",
            Self::Fraction => {
                "floating-point JSON numbers are forbidden by nexus_v2 canonical JSON"
            }
            Self::Exponent => "exponential JSON numbers are forbidden by nexus_v2 canonical JSON",
            Self::IntRange => "JSON integer outside RFC 8785 ±2^53 range",
            Self::DuplicateKey => "duplicate JSON object key after escape resolution",
            Self::Unicode => "invalid UTF-8 or unpaired UTF-16 surrogate in JSON string",
            Self::Depth => "JSON nesting exceeds maximum canonical depth (128)",
        }
    }
}

impl fmt::Display for CanonicalJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.reason(), self.code())
    }
}

impl core::error::Error for CanonicalJsonError {}

/// Encodes `value` into exact RFC 8785 canonical JSON bytes matching `nexus_v2`
/// `kernel_core::canonical`.
pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, CanonicalJsonError> {
    let mut out = String::new();
    write_canonical_value(value, 0, &mut out)?;
    Ok(out.into_bytes())
}

fn write_canonical_value(
    value: &Value,
    depth: usize,
    out: &mut String,
) -> Result<(), CanonicalJsonError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                if !(MIN_CANONICAL_SIGNED_INT..=MAX_CANONICAL_SIGNED_INT).contains(&i) {
                    return Err(CanonicalJsonError::IntRange);
                }
                out.push_str(&i.to_string());
            } else if let Some(u) = num.as_u64() {
                if u > MAX_CANONICAL_UNSIGNED_INT {
                    return Err(CanonicalJsonError::IntRange);
                }
                out.push_str(&u.to_string());
            } else {
                return Err(CanonicalJsonError::Fraction);
            }
        }
        Value::String(s) => write_canonical_string(s, out),
        Value::Array(items) => {
            if depth >= MAX_CANONICAL_DEPTH {
                return Err(CanonicalJsonError::Depth);
            }
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_value(item, depth + 1, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            if depth >= MAX_CANONICAL_DEPTH {
                return Err(CanonicalJsonError::Depth);
            }
            let mut sorted: Vec<(&String, &Value)> = map.iter().collect();
            sorted.sort_unstable_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push('{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_string(k, out);
                out.push(':');
                write_canonical_value(v, depth + 1, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_canonical_string(s: &str, out: &mut String) {
    use core::fmt::Write as _;
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '\0'..='\u{1f}' => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            _ => out.push(c),
        }
    }
    out.push('"');
}

/// Parses an RFC 8259 JSON document enforcing exact `nexus_v2` `kernel_core::parse` rules:
/// refuses fractions, exponents, integers outside `±2^53`, duplicate keys after escape
/// resolution, invalid UTF-8 / unpaired surrogates, and container depth exceeding 128.
pub fn parse_canonical_json(bytes: &[u8]) -> Result<Value, CanonicalJsonError> {
    let mut parser = StrictJsonParser { bytes, pos: 0 };
    let value = parser.value(0)?;
    parser.space();
    if parser.pos == bytes.len() {
        Ok(value)
    } else {
        Err(CanonicalJsonError::Syntax)
    }
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl StrictJsonParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn take(&mut self) -> Result<u8, CanonicalJsonError> {
        let b = self.peek().ok_or(CanonicalJsonError::Syntax)?;
        self.pos += 1;
        Ok(b)
    }

    fn eat(&mut self, want: u8) -> bool {
        let found = self.peek() == Some(want);
        if found {
            self.pos += 1;
        }
        found
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, CanonicalJsonError> {
        self.space();
        match self.peek() {
            Some(b'n') => self.literal(b"null", Value::Null),
            Some(b't') => self.literal(b"true", Value::Bool(true)),
            Some(b'f') => self.literal(b"false", Value::Bool(false)),
            Some(b'"') => self.string().map(Value::String),
            Some(b'-' | b'0'..=b'9') => self.int().map(|n| Value::Number(Number::from(n))),
            Some(b'[' | b'{') if depth == MAX_CANONICAL_DEPTH => Err(CanonicalJsonError::Depth),
            Some(b'[') => self.array(depth + 1),
            Some(b'{') => self.object(depth + 1),
            _ => Err(CanonicalJsonError::Syntax),
        }
    }

    fn literal(&mut self, word: &[u8], value: Value) -> Result<Value, CanonicalJsonError> {
        let rest = self.bytes.get(self.pos..).unwrap_or_default();
        if rest.starts_with(word) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(CanonicalJsonError::Syntax)
        }
    }

    fn int(&mut self) -> Result<i64, CanonicalJsonError> {
        let negative = self.eat(b'-');
        let start = self.pos;
        let mut n: i64 = 0;
        while let Some(digit @ b'0'..=b'9') = self.peek() {
            if n == 0 && self.pos > start {
                return Err(CanonicalJsonError::Syntax);
            }
            n = n.saturating_mul(10).saturating_add(i64::from(digit - b'0'));
            self.pos += 1;
        }
        if self.pos == start {
            return Err(CanonicalJsonError::Syntax);
        }
        let fraction = self.eat(b'.');
        if fraction && !self.digits() {
            return Err(CanonicalJsonError::Syntax);
        }
        let exponent = self.eat(b'e') || self.eat(b'E');
        if exponent {
            self.pos += usize::from(matches!(self.peek(), Some(b'+' | b'-')));
            if !self.digits() {
                return Err(CanonicalJsonError::Syntax);
            }
        }
        match (fraction, exponent) {
            (true, _) => Err(CanonicalJsonError::Fraction),
            (_, true) => Err(CanonicalJsonError::Exponent),
            _ => {
                let signed = if negative { -n } else { n };
                if (MIN_CANONICAL_SIGNED_INT..=MAX_CANONICAL_SIGNED_INT).contains(&signed) {
                    Ok(signed)
                } else {
                    Err(CanonicalJsonError::IntRange)
                }
            }
        }
    }

    fn digits(&mut self) -> bool {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        self.pos > start
    }

    fn string(&mut self) -> Result<String, CanonicalJsonError> {
        if !self.eat(b'"') {
            return Err(CanonicalJsonError::Syntax);
        }
        let mut out = Vec::new();
        loop {
            match self.take()? {
                b'"' => return String::from_utf8(out).map_err(|_| CanonicalJsonError::Unicode),
                b'\\' => {
                    let c = self.escape()?;
                    out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                }
                0..=0x1f => return Err(CanonicalJsonError::Syntax),
                b => out.push(b),
            }
        }
    }

    fn escape(&mut self) -> Result<char, CanonicalJsonError> {
        Ok(match self.take()? {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let mut code = self.hex4()?;
                if (0xd800..0xdc00).contains(&code) {
                    if !(self.eat(b'\\') && self.eat(b'u')) {
                        return Err(CanonicalJsonError::Unicode);
                    }
                    let low = self.hex4()?;
                    if !(0xdc00..0xe000).contains(&low) {
                        return Err(CanonicalJsonError::Unicode);
                    }
                    code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                }
                char::from_u32(code).ok_or(CanonicalJsonError::Unicode)?
            }
            _ => return Err(CanonicalJsonError::Syntax),
        })
    }

    fn hex4(&mut self) -> Result<u32, CanonicalJsonError> {
        let mut code = 0u32;
        for _ in 0..4 {
            let digit = char::from(self.take()?).to_digit(16);
            code = code * 16 + digit.ok_or(CanonicalJsonError::Syntax)?;
        }
        Ok(code)
    }

    fn array(&mut self, depth: usize) -> Result<Value, CanonicalJsonError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.space();
        if self.eat(b']') {
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.value(depth)?);
            self.space();
            match self.take()? {
                b',' => {}
                b']' => return Ok(Value::Array(items)),
                _ => return Err(CanonicalJsonError::Syntax),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, CanonicalJsonError> {
        self.pos += 1;
        let mut members = Map::new();
        self.space();
        if self.eat(b'}') {
            return Ok(Value::Object(members));
        }
        loop {
            self.space();
            let name = self.string()?;
            self.space();
            if !self.eat(b':') {
                return Err(CanonicalJsonError::Syntax);
            }
            let member = self.value(depth)?;
            if members.insert(name, member).is_some() {
                return Err(CanonicalJsonError::DuplicateKey);
            }
            self.space();
            match self.take()? {
                b',' => {}
                b'}' => return Ok(Value::Object(members)),
                _ => return Err(CanonicalJsonError::Syntax),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_key_ordering_and_int_bounds_match_rfc8785() {
        // U+1F600 (surrogate pair 0xD83D 0xDE00) sorts BEFORE U+FF21 (0xFF21) in UTF-16,
        // even though U+1F600 (F0 9F 98 80) sorts AFTER U+FF21 (EF BC A1) in UTF-8!
        let parsed = parse_canonical_json(br#"{"\uff21":2,"\ud83d\ude00":1,"z":0}"#).unwrap();
        let canonical = canonical_json_bytes(&parsed).unwrap();
        assert_eq!(
            String::from_utf8(canonical).unwrap(),
            r#"{"z":0,"😀":1,"Ａ":2}"#
        );

        assert_eq!(
            canonical_json_bytes(&parse_canonical_json(b"-0").unwrap()).unwrap(),
            b"0"
        );
        assert_eq!(
            canonical_json_bytes(&parse_canonical_json(b"9007199254740992").unwrap()).unwrap(),
            b"9007199254740992"
        );
        assert_eq!(
            canonical_json_bytes(&parse_canonical_json(b"-9007199254740992").unwrap()).unwrap(),
            b"-9007199254740992"
        );
        assert_eq!(
            parse_canonical_json(b"9007199254740993"),
            Err(CanonicalJsonError::IntRange)
        );
    }

    #[test]
    fn exact_depth_128_passes_and_129_fails() {
        let ok_depth = format!("{}{}", "[".repeat(128), "]".repeat(128));
        let val = parse_canonical_json(ok_depth.as_bytes()).unwrap();
        assert_eq!(canonical_json_bytes(&val).unwrap(), ok_depth.as_bytes());

        let too_deep = format!("{}{}", "[".repeat(129), "]".repeat(129));
        assert_eq!(
            parse_canonical_json(too_deep.as_bytes()),
            Err(CanonicalJsonError::Depth)
        );
    }
}
