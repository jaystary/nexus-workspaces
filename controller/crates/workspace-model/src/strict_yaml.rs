//! Strict-YAML subset parser built on `saphyr-parser` (`SPEC.md` D20; `REPORT.md` O37).
//!
//! Feature: WS4a, WS4b
//!
//! Refuses YAML constructs that carry ambiguity across YAML 1.1 / 1.2 parsers or allow implicit
//! aliasing: `%YAML` directives, anchors, aliases, explicit tags, merge keys (`<<`), duplicate
//! mapping keys, multiple documents, non-string mapping keys, and plain scalars typed differently
//! by YAML 1.1 and 1.2 (such as `yes`, `no`, `on`, `off`, `y`, `n`, `~`, `True`, `012`, `0x1F`,
//! `1_000`, floats, exponents, sexagesimal numbers, or unquoted ISO dates).
//!
//! Error messages intentionally omit raw scalar values so secret fields in strict-YAML configs
//! can never echo into structured logs if a value fails scalar validation.

use std::collections::BTreeMap;

use saphyr_parser::{Event, Parser, ScalarStyle, Span};
use serde_json::{Map, Number, Value};

use crate::error::{ModelError, StrictYamlErrorKind};

/// Maximum container nesting depth permitted in a declaration document.
pub const MAX_YAML_NESTING_DEPTH: usize = 64;

/// Maximum UTF-8 byte length permitted for any single YAML mapping key (`#152`).
///
/// Prevents memory amplification when RFC 6901 JSON pointers in [`SpanMap`] repeat ancestor keys
/// across large sequences or nested objects.
pub const MAX_YAML_KEY_BYTES: usize = 1024;

/// Maximum total parsed YAML nodes (containers, mapping keys, and scalar values) permitted in a
/// single strict-YAML document (`#152`).
pub const MAX_YAML_NODES: usize = 100_000;

/// Maximum cumulative UTF-8 byte budget for RFC 6901 JSON pointer strings stored in [`SpanMap`]
/// across a single strict-YAML document (`#152`).
///
/// Caps worst-case pointer-table memory even under adversarial depth-64 x 1 KiB key nesting over
/// flow sequences.
pub const MAX_YAML_SPAN_BYTES: usize = 16 * 1024 * 1024;

/// 1-based `(line, column)` source coordinates indexed by RFC 6901 JSON pointer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpanMap {
    values: BTreeMap<String, (usize, usize)>,
    keys: BTreeMap<String, (usize, usize)>,
}

impl SpanMap {
    /// Returns the source `(line, column)` for a value at `pointer`, walking up parent pointers
    /// and falling back to `(1, 1)` if absent.
    #[must_use]
    pub fn value_span(&self, pointer: &str) -> (usize, usize) {
        if let Some(&coords) = self.values.get(pointer) {
            return coords;
        }
        if let Some(&coords) = self.keys.get(pointer) {
            return coords;
        }
        self.parent_fallback(pointer)
    }

    /// Returns the source `(line, column)` for a mapping key at `pointer`, falling back to the
    /// value span, parent pointers, and finally `(1, 1)`.
    #[must_use]
    pub fn key_span(&self, pointer: &str) -> (usize, usize) {
        if let Some(&coords) = self.keys.get(pointer) {
            return coords;
        }
        if let Some(&coords) = self.values.get(pointer) {
            return coords;
        }
        self.parent_fallback(pointer)
    }

    fn parent_fallback(&self, mut pointer: &str) -> (usize, usize) {
        while let Some((parent, _)) = pointer.rsplit_once('/') {
            if let Some(&coords) = self.keys.get(parent).or_else(|| self.values.get(parent)) {
                return coords;
            }
            pointer = parent;
        }
        self.values.get("").copied().unwrap_or((1, 1))
    }
}

/// Appends an RFC 6901 JSON pointer segment to `parent`.
#[must_use]
pub fn join_pointer(parent: &str, segment: &str) -> String {
    let mut out = String::with_capacity(parent.len() + 1 + segment.len());
    out.push_str(parent);
    out.push('/');
    for ch in segment.chars() {
        match ch {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            other => out.push(other),
        }
    }
    out
}

/// Appends an array index segment to an RFC 6901 JSON pointer.
#[must_use]
pub fn join_index(parent: &str, index: usize) -> String {
    format!("{parent}/{index}")
}

enum Frame {
    Sequence {
        path: String,
        items: Vec<Value>,
    },
    Mapping {
        path: String,
        entries: Map<String, Value>,
        pending_key: Option<String>,
    },
}

/// Parses a single strict-YAML document into a [`serde_json::Value`].
pub fn parse_strict_yaml(input: &str) -> Result<Value, ModelError> {
    parse_strict_yaml_with_spans(input).map(|(value, _)| value)
}

/// Parses a single strict-YAML document into a [`serde_json::Value`] together with a [`SpanMap`]
/// recording 1-based `(line, column)` coordinates for every key and value path.
pub fn parse_strict_yaml_with_spans(input: &str) -> Result<(Value, SpanMap), ModelError> {
    reject_yaml_directives(input)?;

    let mut parser = Parser::new_from_str(input);
    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<Value> = None;
    let mut spans = SpanMap::default();
    let mut doc_count: usize = 0;
    let mut in_document = false;
    let mut node_count: usize = 0;
    let mut span_bytes: usize = 0;

    for item in &mut parser {
        let (event, span) = match item {
            Ok(pair) => pair,
            Err(scan_err) => {
                let marker = scan_err.marker();
                let info = scan_err.info();
                // Pinned to `saphyr-parser = "=0.3.4"`: undefined `*alias` tokens fail in the
                // scanner with this exact string before emitting `Event::Alias`. Covered by
                // `rejects_anchors_and_aliases_with_coordinates` so upgrades cannot drift silently.
                let (kind, detail) = if info == "while parsing node, found unknown anchor" {
                    (
                        StrictYamlErrorKind::AliasForbidden,
                        "YAML aliases are forbidden".to_owned(),
                    )
                } else {
                    (
                        StrictYamlErrorKind::Syntax,
                        "invalid YAML syntax".to_owned(),
                    )
                };
                return Err(ModelError::StrictYaml {
                    kind,
                    line: marker.line(),
                    column: marker.col().saturating_add(1),
                    detail,
                });
            }
        };

        let (line, column) = span_coords(span);

        match event {
            Event::Nothing | Event::StreamStart | Event::StreamEnd => {}
            Event::DocumentStart(_) => {
                doc_count = doc_count.saturating_add(1);
                if doc_count > 1 {
                    return Err(yaml_err(
                        StrictYamlErrorKind::MultiDocumentForbidden,
                        line,
                        column,
                        "multiple YAML documents are forbidden",
                    ));
                }
                in_document = true;
            }
            Event::DocumentEnd => {
                in_document = false;
            }
            Event::Alias(_) => {
                return Err(yaml_err(
                    StrictYamlErrorKind::AliasForbidden,
                    line,
                    column,
                    "YAML aliases are forbidden",
                ));
            }
            Event::SequenceStart(anchor_id, tag) => {
                reject_anchor_and_tag(anchor_id, tag.is_some(), line, column)?;
                ensure_not_mapping_key(&stack, line, column)?;
                check_nesting_depth(&stack, line, column)?;
                count_node(&mut node_count, line, column)?;
                let child_path = next_value_path(&stack);
                record_span_bytes(&mut span_bytes, child_path.len(), line, column)?;
                spans
                    .values
                    .entry(child_path.clone())
                    .or_insert((line, column));
                push_frame(
                    &mut stack,
                    Frame::Sequence {
                        path: child_path,
                        items: Vec::new(),
                    },
                    line,
                    column,
                )?;
            }
            Event::SequenceEnd => {
                let frame = stack.pop().ok_or_else(|| {
                    yaml_err(
                        StrictYamlErrorKind::Syntax,
                        line,
                        column,
                        "unexpected sequence end",
                    )
                })?;
                let items = match frame {
                    Frame::Sequence { items, .. } => items,
                    Frame::Mapping { .. } => {
                        return Err(yaml_err(
                            StrictYamlErrorKind::Syntax,
                            line,
                            column,
                            "mismatched sequence end inside mapping",
                        ));
                    }
                };
                attach_value(&mut stack, &mut root, Value::Array(items), line, column)?;
            }
            Event::MappingStart(anchor_id, tag) => {
                reject_anchor_and_tag(anchor_id, tag.is_some(), line, column)?;
                ensure_not_mapping_key(&stack, line, column)?;
                check_nesting_depth(&stack, line, column)?;
                count_node(&mut node_count, line, column)?;
                let child_path = next_value_path(&stack);
                record_span_bytes(&mut span_bytes, child_path.len(), line, column)?;
                spans
                    .values
                    .entry(child_path.clone())
                    .or_insert((line, column));
                push_frame(
                    &mut stack,
                    Frame::Mapping {
                        path: child_path,
                        entries: Map::new(),
                        pending_key: None,
                    },
                    line,
                    column,
                )?;
            }
            Event::MappingEnd => {
                let frame = stack.pop().ok_or_else(|| {
                    yaml_err(
                        StrictYamlErrorKind::Syntax,
                        line,
                        column,
                        "unexpected mapping end",
                    )
                })?;
                let entries = match frame {
                    Frame::Mapping {
                        entries,
                        pending_key: None,
                        ..
                    } => entries,
                    Frame::Mapping {
                        pending_key: Some(_),
                        ..
                    } => {
                        return Err(yaml_err(
                            StrictYamlErrorKind::Syntax,
                            line,
                            column,
                            "mapping ended with a key missing its value",
                        ));
                    }
                    Frame::Sequence { .. } => {
                        return Err(yaml_err(
                            StrictYamlErrorKind::Syntax,
                            line,
                            column,
                            "mismatched mapping end inside sequence",
                        ));
                    }
                };
                attach_value(&mut stack, &mut root, Value::Object(entries), line, column)?;
            }
            Event::Scalar(raw, style, anchor_id, tag) => {
                reject_anchor_and_tag(anchor_id, tag.is_some(), line, column)?;
                if !in_document {
                    return Err(yaml_err(
                        StrictYamlErrorKind::Syntax,
                        line,
                        column,
                        "scalar encountered outside YAML document",
                    ));
                }
                count_node(&mut node_count, line, column)?;
                if is_expecting_mapping_key(&stack) {
                    let key = parse_mapping_key(&raw, style, line, column)?;
                    let key_path = set_pending_key(&mut stack, key, line, column)?;
                    record_span_bytes(&mut span_bytes, key_path.len(), line, column)?;
                    spans.keys.insert(key_path, (line, column));
                } else {
                    let val_path = next_value_path(&stack);
                    record_span_bytes(&mut span_bytes, val_path.len(), line, column)?;
                    spans.values.insert(val_path, (line, column));
                    let value = parse_scalar_value(&raw, style, line, column)?;
                    attach_value(&mut stack, &mut root, value, line, column)?;
                }
            }
        }
    }

    if !stack.is_empty() {
        return Err(yaml_err(
            StrictYamlErrorKind::Syntax,
            1,
            1,
            "unclosed YAML container at end of stream",
        ));
    }

    let value = root.ok_or_else(|| {
        yaml_err(
            StrictYamlErrorKind::EmptyDocument,
            1,
            1,
            "YAML input contains no document",
        )
    })?;
    Ok((value, spans))
}

fn next_value_path(stack: &[Frame]) -> String {
    match stack.last() {
        None => String::new(),
        Some(Frame::Sequence { path, items }) => join_index(path, items.len()),
        Some(Frame::Mapping {
            path,
            pending_key: Some(key),
            ..
        }) => join_pointer(path, key),
        Some(Frame::Mapping {
            path,
            pending_key: None,
            ..
        }) => path.clone(),
    }
}

/// Rejects leading `%YAML` or `%TAG` directives so documents cannot request YAML 1.1 semantics
/// or declare custom tag handles.
fn reject_yaml_directives(input: &str) -> Result<(), ModelError> {
    for (idx, raw_line) in input.lines().enumerate() {
        let trimmed = raw_line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("%YAML") || trimmed.starts_with("%TAG") {
            let kind = if trimmed.starts_with("%TAG") {
                StrictYamlErrorKind::TagForbidden
            } else {
                StrictYamlErrorKind::Syntax
            };
            return Err(yaml_err(
                kind,
                idx.saturating_add(1),
                1,
                "YAML directives (%YAML / %TAG) are forbidden in strict YAML",
            ));
        }
        break;
    }
    Ok(())
}

fn span_coords(span: Span) -> (usize, usize) {
    (span.start.line(), span.start.col().saturating_add(1))
}

fn yaml_err(
    kind: StrictYamlErrorKind,
    line: usize,
    column: usize,
    detail: impl Into<String>,
) -> ModelError {
    ModelError::StrictYaml {
        kind,
        line,
        column,
        detail: detail.into(),
    }
}

fn reject_anchor_and_tag(
    anchor_id: usize,
    has_tag: bool,
    line: usize,
    column: usize,
) -> Result<(), ModelError> {
    if anchor_id != 0 {
        return Err(yaml_err(
            StrictYamlErrorKind::AnchorForbidden,
            line,
            column,
            "YAML anchors are forbidden",
        ));
    }
    if has_tag {
        return Err(yaml_err(
            StrictYamlErrorKind::TagForbidden,
            line,
            column,
            "explicit YAML tags are forbidden",
        ));
    }
    Ok(())
}

fn is_expecting_mapping_key(stack: &[Frame]) -> bool {
    matches!(
        stack.last(),
        Some(Frame::Mapping {
            pending_key: None,
            ..
        })
    )
}

fn ensure_not_mapping_key(stack: &[Frame], line: usize, column: usize) -> Result<(), ModelError> {
    if is_expecting_mapping_key(stack) {
        return Err(yaml_err(
            StrictYamlErrorKind::NonStringKey,
            line,
            column,
            "mapping keys must be string scalars, not collections",
        ));
    }
    Ok(())
}

fn check_nesting_depth(stack: &[Frame], line: usize, column: usize) -> Result<(), ModelError> {
    if stack.len() >= MAX_YAML_NESTING_DEPTH {
        return Err(yaml_err(
            StrictYamlErrorKind::NestingLimitExceeded,
            line,
            column,
            format!("YAML nesting exceeds maximum depth of {MAX_YAML_NESTING_DEPTH}"),
        ));
    }
    Ok(())
}

fn count_node(node_count: &mut usize, line: usize, column: usize) -> Result<(), ModelError> {
    *node_count = node_count.saturating_add(1);
    if *node_count > MAX_YAML_NODES {
        return Err(yaml_err(
            StrictYamlErrorKind::NodeLimitExceeded,
            line,
            column,
            format!("YAML document exceeds maximum node count of {MAX_YAML_NODES}"),
        ));
    }
    Ok(())
}

fn record_span_bytes(
    span_bytes: &mut usize,
    added: usize,
    line: usize,
    column: usize,
) -> Result<(), ModelError> {
    *span_bytes = span_bytes.saturating_add(added);
    if *span_bytes > MAX_YAML_SPAN_BYTES {
        return Err(yaml_err(
            StrictYamlErrorKind::SpanBytesLimitExceeded,
            line,
            column,
            format!(
                "YAML document exceeds maximum pointer span memory budget of {MAX_YAML_SPAN_BYTES} bytes"
            ),
        ));
    }
    Ok(())
}

fn push_frame(
    stack: &mut Vec<Frame>,
    frame: Frame,
    line: usize,
    column: usize,
) -> Result<(), ModelError> {
    check_nesting_depth(stack, line, column)?;
    stack.push(frame);
    Ok(())
}

fn set_pending_key(
    stack: &mut [Frame],
    key: String,
    line: usize,
    column: usize,
) -> Result<String, ModelError> {
    match stack.last_mut() {
        Some(Frame::Mapping {
            path,
            entries,
            pending_key,
        }) => {
            if entries.contains_key(&key) {
                let safe_key: String = key.escape_debug().collect();
                return Err(yaml_err(
                    StrictYamlErrorKind::DuplicateKey,
                    line,
                    column,
                    format!("duplicate mapping key `{safe_key}`"),
                ));
            }
            let key_path = join_pointer(path, &key);
            *pending_key = Some(key);
            Ok(key_path)
        }
        _ => Err(yaml_err(
            StrictYamlErrorKind::Syntax,
            line,
            column,
            "internal parser state mismatch while recording mapping key",
        )),
    }
}

fn attach_value(
    stack: &mut [Frame],
    root: &mut Option<Value>,
    value: Value,
    line: usize,
    column: usize,
) -> Result<(), ModelError> {
    match stack.last_mut() {
        None => {
            if root.is_some() {
                return Err(yaml_err(
                    StrictYamlErrorKind::MultiDocumentForbidden,
                    line,
                    column,
                    "multiple top-level YAML values are forbidden",
                ));
            }
            *root = Some(value);
            Ok(())
        }
        Some(Frame::Sequence { items, .. }) => {
            items.push(value);
            Ok(())
        }
        Some(Frame::Mapping {
            entries,
            pending_key,
            ..
        }) => {
            let key = pending_key.take().ok_or_else(|| {
                yaml_err(
                    StrictYamlErrorKind::Syntax,
                    line,
                    column,
                    "mapping value encountered without preceding key",
                )
            })?;
            entries.insert(key, value);
            Ok(())
        }
    }
}

fn parse_mapping_key(
    raw: &str,
    style: ScalarStyle,
    line: usize,
    column: usize,
) -> Result<String, ModelError> {
    if raw.len() > MAX_YAML_KEY_BYTES {
        return Err(yaml_err(
            StrictYamlErrorKind::KeyLengthLimitExceeded,
            line,
            column,
            format!("YAML mapping key exceeds maximum length of {MAX_YAML_KEY_BYTES} bytes"),
        ));
    }
    if style != ScalarStyle::Plain {
        return Ok(raw.to_owned());
    }
    if raw == "<<" {
        return Err(yaml_err(
            StrictYamlErrorKind::MergeKeyForbidden,
            line,
            column,
            "YAML merge key `<<` is forbidden",
        ));
    }
    if raw.is_empty() {
        return Err(yaml_err(
            StrictYamlErrorKind::NonStringKey,
            line,
            column,
            "empty plain mapping key is forbidden; quote explicitly if intended",
        ));
    }
    match parse_plain_scalar(raw, line, column)? {
        Value::String(s) => Ok(s),
        _ => Err(yaml_err(
            StrictYamlErrorKind::NonStringKey,
            line,
            column,
            "plain non-string mapping key must be quoted",
        )),
    }
}

fn parse_scalar_value(
    raw: &str,
    style: ScalarStyle,
    line: usize,
    column: usize,
) -> Result<Value, ModelError> {
    match style {
        ScalarStyle::SingleQuoted
        | ScalarStyle::DoubleQuoted
        | ScalarStyle::Literal
        | ScalarStyle::Folded => Ok(Value::String(raw.to_owned())),
        ScalarStyle::Plain => parse_plain_scalar(raw, line, column),
    }
}

fn parse_plain_scalar(raw: &str, line: usize, column: usize) -> Result<Value, ModelError> {
    if raw.is_empty() || raw == "null" {
        return Ok(Value::Null);
    }
    if raw == "true" {
        return Ok(Value::Bool(true));
    }
    if raw == "false" {
        return Ok(Value::Bool(false));
    }

    if is_yaml11_ambiguous_keyword(raw) {
        return Err(yaml_err(
            StrictYamlErrorKind::AmbiguousScalar,
            line,
            column,
            "ambiguous YAML 1.1 plain keyword scalar must be quoted",
        ));
    }

    if is_ambiguous_special_float(raw) {
        return Err(yaml_err(
            StrictYamlErrorKind::AmbiguousScalar,
            line,
            column,
            "special float plain scalar must be quoted",
        ));
    }

    if is_yaml11_timestamp_like(raw) {
        return Err(yaml_err(
            StrictYamlErrorKind::AmbiguousScalar,
            line,
            column,
            "unquoted timestamp-like scalar must be quoted",
        ));
    }

    if is_yaml11_sexagesimal(raw) {
        return Err(yaml_err(
            StrictYamlErrorKind::AmbiguousScalar,
            line,
            column,
            "sexagesimal-like plain scalar must be quoted",
        ));
    }

    if let Some(num_result) = classify_numeric_like_scalar(raw, line, column) {
        return num_result;
    }

    Ok(Value::String(raw.to_owned()))
}

fn is_yaml11_ambiguous_keyword(raw: &str) -> bool {
    if raw == "~" || raw == "." {
        return true;
    }
    matches!(
        raw.to_ascii_lowercase().as_str(),
        "yes" | "no" | "on" | "off" | "y" | "n" | "true" | "false" | "null"
    )
}

fn is_ambiguous_special_float(raw: &str) -> bool {
    let trimmed = raw
        .strip_prefix('+')
        .or_else(|| raw.strip_prefix('-'))
        .unwrap_or(raw);
    matches!(
        trimmed.to_ascii_lowercase().as_str(),
        ".inf" | ".nan" | "inf" | "nan"
    )
}

/// Detects YAML 1.1 ISO-8601 date/timestamp scalars (`YYYY-MM-DD` or `YYYY-M-D` with optional time).
fn is_yaml11_timestamp_like(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < 8 {
        return false;
    }
    if !bytes[0..4].iter().all(u8::is_ascii_digit) || bytes[4] != b'-' {
        return false;
    }
    let rest = &raw[5..];
    let Some((month, after_month)) = rest.split_once('-') else {
        return false;
    };
    if !(1..=2).contains(&month.len()) || !month.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let day_len = after_month.bytes().take_while(u8::is_ascii_digit).count();
    if !(1..=2).contains(&day_len) {
        return false;
    }
    let trailing = &after_month.as_bytes()[day_len..];
    trailing.is_empty() || matches!(trailing[0], b'T' | b't' | b' ')
}

/// Detects YAML 1.1 base-60 sexagesimal integers and floats (`1:30`, `1_0:30`, `1:30.5`).
fn is_yaml11_sexagesimal(raw: &str) -> bool {
    let body = raw
        .strip_prefix('+')
        .or_else(|| raw.strip_prefix('-'))
        .unwrap_or(raw);
    if !body.contains(':') {
        return false;
    }
    let (head, frac_opt) = match body.split_once('.') {
        Some((h, f)) => (h, Some(f)),
        None => (body, None),
    };
    if let Some(frac) = frac_opt
        && (!frac.bytes().all(|b| b.is_ascii_digit() || b == b'_')
            || !frac.bytes().any(|b| b.is_ascii_digit()))
    {
        return false;
    }

    let mut parts = head.split(':');
    let Some(first) = parts.next() else {
        return false;
    };
    if !first.bytes().any(|b| b.is_ascii_digit())
        || !first.bytes().all(|b| b.is_ascii_digit() || b == b'_')
    {
        return false;
    }
    let mut saw_part = false;
    for part in parts {
        saw_part = true;
        let digit_count = part.bytes().filter(u8::is_ascii_digit).count();
        if digit_count == 0
            || digit_count > 2
            || !part.bytes().all(|b| b.is_ascii_digit() || b == b'_')
        {
            return false;
        }
    }
    saw_part
}

/// Classifies plain scalars that look numeric in YAML 1.1 or YAML 1.2.
///
/// Accepts ONLY canonical base-10 integers (`0` or optional `-` followed by `[1-9][0-9]*`) within
/// signed 64-bit integer range. Rejects base prefixes (`0x`, `0o`, `0b`), leading-zero octal-like
/// forms (`012`, `00`), leading `+`, underscore-grouped numbers (`1_000`), decimals, and
/// scientific notation until explicitly quoted.
fn classify_numeric_like_scalar(
    raw: &str,
    line: usize,
    column: usize,
) -> Option<Result<Value, ModelError>> {
    let (sign, rest) = if let Some(r) = raw.strip_prefix('+') {
        (Some('+'), r)
    } else if let Some(r) = raw.strip_prefix('-') {
        (Some('-'), r)
    } else {
        (None, raw)
    };

    if rest.is_empty() {
        return None;
    }

    // Explicit base prefixes: 0x..., 0o..., 0b...
    if let Some(hex_body) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X"))
        && !hex_body.is_empty()
        && hex_body.bytes().all(|b| b.is_ascii_hexdigit() || b == b'_')
    {
        return Some(Err(yaml_err(
            StrictYamlErrorKind::AmbiguousScalar,
            line,
            column,
            "hexadecimal plain scalar must be quoted",
        )));
    }
    if let Some(oct_body) = rest.strip_prefix("0o").or_else(|| rest.strip_prefix("0O"))
        && !oct_body.is_empty()
        && oct_body
            .bytes()
            .all(|b| (b'0'..=b'7').contains(&b) || b == b'_')
    {
        return Some(Err(yaml_err(
            StrictYamlErrorKind::AmbiguousScalar,
            line,
            column,
            "octal plain scalar must be quoted",
        )));
    }
    if let Some(bin_body) = rest.strip_prefix("0b").or_else(|| rest.strip_prefix("0B"))
        && !bin_body.is_empty()
        && bin_body
            .bytes()
            .all(|b| b == b'0' || b == b'1' || b == b'_')
    {
        return Some(Err(yaml_err(
            StrictYamlErrorKind::AmbiguousScalar,
            line,
            column,
            "binary plain scalar must be quoted",
        )));
    }

    // Check digits-with-optional-underscores (covers `1_000`, `012`, `+42`, `-0`, canonical ints).
    if rest.bytes().all(|b| b.is_ascii_digit() || b == b'_')
        && rest.bytes().any(|b| b.is_ascii_digit())
    {
        if rest.contains('_') {
            return Some(Err(yaml_err(
                StrictYamlErrorKind::AmbiguousScalar,
                line,
                column,
                "underscore-separated numeric scalar must be quoted",
            )));
        }
        if sign == Some('+') {
            return Some(Err(yaml_err(
                StrictYamlErrorKind::AmbiguousScalar,
                line,
                column,
                "leading `+` numeric scalar must be quoted",
            )));
        }
        if rest.len() > 1 && rest.starts_with('0') {
            return Some(Err(yaml_err(
                StrictYamlErrorKind::AmbiguousScalar,
                line,
                column,
                "leading-zero numeric scalar must be quoted",
            )));
        }
        if sign == Some('-') && rest == "0" {
            return Some(Err(yaml_err(
                StrictYamlErrorKind::AmbiguousScalar,
                line,
                column,
                "negative zero `-0` must be quoted or written as `0`",
            )));
        }
        return match raw.parse::<i64>() {
            Ok(n) => Some(Ok(Value::Number(Number::from(n)))),
            Err(_) => Some(Err(yaml_err(
                StrictYamlErrorKind::UnsupportedNumber,
                line,
                column,
                "integer is outside the supported 64-bit signed range",
            ))),
        };
    }

    // Check fractional or scientific-notation numbers (`1.5`, `.5`, `1.`, `1e5`, `1.2e-3`, `1_0.5`).
    if is_float_or_exponent_literal(rest) {
        return Some(Err(yaml_err(
            StrictYamlErrorKind::UnsupportedNumber,
            line,
            column,
            "fractional or exponent numeric scalar must be quoted",
        )));
    }

    None
}

fn is_float_or_exponent_literal(rest: &str) -> bool {
    let bytes = rest.as_bytes();
    let mut i = 0;
    let mut int_digits = 0usize;
    while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
        if bytes[i].is_ascii_digit() {
            int_digits += 1;
        }
        i += 1;
    }

    let mut saw_dot = false;
    let mut frac_digits = 0usize;
    if i < bytes.len() && bytes[i] == b'.' {
        saw_dot = true;
        i += 1;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
            if bytes[i].is_ascii_digit() {
                frac_digits += 1;
            }
            i += 1;
        }
    }

    if int_digits == 0 && frac_digits == 0 {
        return false;
    }

    let mut saw_exp = false;
    if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
        saw_exp = true;
        i += 1;
        if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
            i += 1;
        }
        let mut exp_digits = 0usize;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
            if bytes[i].is_ascii_digit() {
                exp_digits += 1;
            }
            i += 1;
        }
        if exp_digits == 0 {
            return false;
        }
    }

    i == bytes.len() && (saw_dot || saw_exp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn accepts_clean_strict_yaml_document() {
        let yaml = r#"
schema: workspaces/v1
stream:
  name: alpha
  lifecycle: active
  usesKernel: true
  fallback: false
  optional: null
  modelTokensPerDay: 2000000
  offset: -42
  zero: 0
  quoted_yes: "yes"
  quoted_octal: '012'
  quoted_float: "0.5"
  quoted_date: "2026-11-23"
  rings:
    "1":
      kubernetesVersion: "1.35.10"
  offers:
    - namespace: app
      service: app-api
      port: 8080
"#;
        let parsed = parse_strict_yaml(yaml).unwrap();
        assert_eq!(parsed["schema"], json!("workspaces/v1"));
        assert_eq!(parsed["stream"]["usesKernel"], json!(true));
        assert_eq!(parsed["stream"]["fallback"], json!(false));
        assert_eq!(parsed["stream"]["optional"], Value::Null);
        assert_eq!(parsed["stream"]["modelTokensPerDay"], json!(2_000_000));
        assert_eq!(parsed["stream"]["offset"], json!(-42));
        assert_eq!(parsed["stream"]["zero"], json!(0));
        assert_eq!(parsed["stream"]["quoted_yes"], json!("yes"));
        assert_eq!(parsed["stream"]["quoted_octal"], json!("012"));
        assert_eq!(parsed["stream"]["quoted_float"], json!("0.5"));
        assert_eq!(parsed["stream"]["offers"][0]["port"], json!(8080));
    }

    #[test]
    fn rejects_anchors_and_aliases_with_coordinates() {
        let anchored = "defaults: &base\n  port: 8080\n";
        let err = parse_strict_yaml(anchored).unwrap_err();
        assert_eq!(err.code(), "yaml-anchor-forbidden");
        assert!(matches!(
            err,
            ModelError::StrictYaml {
                kind: StrictYamlErrorKind::AnchorForbidden,
                line: 1 | 2,
                ..
            }
        ));

        let alias_only = "ref: *missing\n";
        let alias_err = parse_strict_yaml(alias_only).unwrap_err();
        assert_eq!(alias_err.code(), "yaml-alias-forbidden");
        assert!(matches!(
            alias_err,
            ModelError::StrictYaml {
                kind: StrictYamlErrorKind::AliasForbidden,
                line: 1,
                ..
            }
        ));
    }

    #[test]
    fn rejects_directives_tags_merge_keys_duplicate_keys_and_multi_docs() {
        let directive = "%YAML 1.1\n---\na: 1\n";
        assert_eq!(
            parse_strict_yaml(directive).unwrap_err().code(),
            "yaml-syntax-error"
        );

        let tag_dir = "%TAG !e! tag:example.invalid,2026:\n---\na: 1\n";
        assert_eq!(
            parse_strict_yaml(tag_dir).unwrap_err().code(),
            "yaml-tag-forbidden"
        );

        let tagged = "val: !!str hello\n";
        assert_eq!(
            parse_strict_yaml(tagged).unwrap_err().code(),
            "yaml-tag-forbidden"
        );

        let merge_key = "a:\n  <<: value\n";
        assert_eq!(
            parse_strict_yaml(merge_key).unwrap_err().code(),
            "yaml-merge-key-forbidden"
        );

        let dup = "name: alpha\nname: beta\n";
        let dup_err = parse_strict_yaml(dup).unwrap_err();
        assert_eq!(dup_err.code(), "yaml-duplicate-key");
        assert!(matches!(
            dup_err,
            ModelError::StrictYaml {
                kind: StrictYamlErrorKind::DuplicateKey,
                line: 2,
                column: 1,
                ..
            }
        ));

        let multi = "---\na: 1\n---\nb: 2\n";
        let multi_err = parse_strict_yaml(multi).unwrap_err();
        assert_eq!(multi_err.code(), "yaml-multi-document-forbidden");
        assert!(matches!(
            multi_err,
            ModelError::StrictYaml {
                kind: StrictYamlErrorKind::MultiDocumentForbidden,
                line: 3,
                ..
            }
        ));
    }

    #[test]
    fn rejects_yaml11_ambiguous_scalars_and_never_echoes_raw_values() {
        for sample in [
            "flag: yes\n",
            "flag: no\n",
            "flag: on\n",
            "flag: off\n",
            "flag: y\n",
            "flag: n\n",
            "flag: YES\n",
            "flag: No\n",
            "flag: True\n",
            "flag: FALSE\n",
            "flag: NULL\n",
            "flag: ~\n",
            "flag: .\n",
            "num: 012\n",
            "num: 00\n",
            "num: +42\n",
            "num: -0\n",
            "num: 0x1F\n",
            "num: 0o77\n",
            "num: 0b101\n",
            "num: 1_000\n",
            "num: .inf\n",
            "num: -.nan\n",
            "time: 12:30\n",
            "time: 1:30.5\n",
            "time: 1_0:30\n",
            "date: 2026-11-23\n",
            "date: 2026-1-5T10:00:00Z\n",
        ] {
            let err = parse_strict_yaml(sample).unwrap_err();
            assert_eq!(
                err.code(),
                "yaml-ambiguous-scalar",
                "expected ambiguous scalar refusal for {sample:?}, got {err:?}"
            );
        }

        // Planted secret-like scalar failures must never echo raw scalar values in error messages.
        let secret_octal = "webhookHmacSecret: 0099887766\n";
        let err_octal = parse_strict_yaml(secret_octal).unwrap_err();
        assert!(!err_octal.to_string().contains("0099887766"));

        let secret_huge = "webhookHmacSecret: 99999999999999999999999999\n";
        let err_huge = parse_strict_yaml(secret_huge).unwrap_err();
        assert_eq!(err_huge.code(), "yaml-unsupported-number");
        assert!(!err_huge.to_string().contains("99999999999999999999999999"));

        for sample in ["cpu: 0.5\n", "val: 1e5\n", "val: -2.5e+4\n"] {
            let err = parse_strict_yaml(sample).unwrap_err();
            assert_eq!(
                err.code(),
                "yaml-unsupported-number",
                "expected unsupported number refusal for {sample:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_non_string_mapping_keys_and_empty_input() {
        assert_eq!(
            parse_strict_yaml("").unwrap_err().code(),
            "yaml-empty-document"
        );
        assert_eq!(
            parse_strict_yaml("1: one\n").unwrap_err().code(),
            "yaml-non-string-key"
        );
        assert_eq!(
            parse_strict_yaml("true: yes_val\n").unwrap_err().code(),
            "yaml-non-string-key"
        );
    }

    #[test]
    fn rejects_excessive_nesting_without_stack_overflow() {
        let depth = MAX_YAML_NESTING_DEPTH + 4;
        let deep = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
        let err = parse_strict_yaml(&deep).unwrap_err();
        assert_eq!(err.code(), "yaml-nesting-limit-exceeded");
    }

    #[test]
    fn enforces_mapping_key_byte_ceiling_without_echoing_raw_key() {
        // YAML 1.2 limits implicit single-line keys to 1024 chars including quotes; explicit
        // `? <key>\n: <val>` keys have no scanner length cap and are the exact DoS vector (#152).
        let exact_plain_key = "k".repeat(MAX_YAML_KEY_BYTES);
        let ok_plain = format!("{exact_plain_key}: 1\n");
        let parsed = parse_strict_yaml(&ok_plain).unwrap();
        assert_eq!(parsed[&exact_plain_key], json!(1));

        let ok_explicit_quoted = format!("? \"{exact_plain_key}\"\n: 2\n");
        let parsed_quoted = parse_strict_yaml(&ok_explicit_quoted).unwrap();
        assert_eq!(parsed_quoted[&exact_plain_key], json!(2));

        let secret_marker = "SECRET_KEY_MARKER_DO_NOT_ECHO";
        let over_key = format!(
            "{secret_marker}{}",
            "x".repeat(MAX_YAML_KEY_BYTES + 1 - secret_marker.len())
        );
        for payload in [
            format!("? {over_key}\n: 1\n"),
            format!("? \"{over_key}\"\n: [0, 1, 2]\n"),
        ] {
            let err = parse_strict_yaml(&payload).unwrap_err();
            assert_eq!(err.code(), "yaml-key-length-limit-exceeded");
            assert!(matches!(
                err,
                ModelError::StrictYaml {
                    kind: StrictYamlErrorKind::KeyLengthLimitExceeded,
                    line: 1,
                    ..
                }
            ));
            assert!(!err.to_string().contains(secret_marker));
        }
    }

    #[test]
    fn rejects_excessive_total_node_count_fail_closed() {
        // Root sequence (1 node) + MAX_YAML_NODES scalar items = MAX_YAML_NODES + 1 total nodes.
        let mut flow = String::with_capacity(MAX_YAML_NODES * 2 + 4);
        flow.push('[');
        for idx in 0..MAX_YAML_NODES {
            if idx > 0 {
                flow.push(',');
            }
            flow.push('0');
        }
        flow.push(']');

        let err = parse_strict_yaml(&flow).unwrap_err();
        assert_eq!(err.code(), "yaml-node-limit-exceeded");
        assert!(matches!(
            err,
            ModelError::StrictYaml {
                kind: StrictYamlErrorKind::NodeLimitExceeded,
                ..
            }
        ));
    }

    #[test]
    fn rejects_nested_key_span_memory_amplification_fail_closed() {
        // Craft a valid-depth (32 < 64), valid-key-length (1000 <= MAX_YAML_KEY_BYTES, also within
        // YAML 1.2's 1024-char implicit-key token limit) nested mapping prefix (~32 KiB per
        // RFC 6901 pointer) over a short flow sequence (~600 items, far below MAX_YAML_NODES) so
        // cumulative SpanMap pointer bytes exceed MAX_YAML_SPAN_BYTES.
        let key_len = 1000usize;
        let key = "a".repeat(key_len);
        let levels = 32usize;
        let items = (MAX_YAML_SPAN_BYTES / (levels * (key_len + 1))) + 32;
        let mut yaml = String::with_capacity(levels * (key_len + 8) + items * 2 + 16);
        for level in 0..levels {
            yaml.push_str(&" ".repeat(level * 2));
            yaml.push('"');
            yaml.push_str(&key);
            yaml.push_str("\":\n");
        }
        yaml.push_str(&" ".repeat(levels * 2));
        yaml.push('[');
        for idx in 0..items {
            if idx > 0 {
                yaml.push(',');
            }
            yaml.push('0');
        }
        yaml.push_str("]\n");

        let err = parse_strict_yaml(&yaml).unwrap_err();
        assert_eq!(err.code(), "yaml-span-bytes-limit-exceeded");
        assert!(matches!(
            err,
            ModelError::StrictYaml {
                kind: StrictYamlErrorKind::SpanBytesLimitExceeded,
                ..
            }
        ));
    }

    #[test]
    fn span_map_tracks_exact_key_and_value_coordinates() {
        let yaml = "schema: workspaces/v1\nstream:\n  name: alpha\n  offers:\n    - service: api\n      port: 8080\n";
        let (_, spans) = parse_strict_yaml_with_spans(yaml).unwrap();
        assert_eq!(spans.key_span("/schema"), (1, 1));
        assert_eq!(spans.value_span("/schema"), (1, 9));
        assert_eq!(spans.key_span("/stream/name"), (3, 3));
        assert_eq!(spans.value_span("/stream/name"), (3, 9));
        assert_eq!(spans.value_span("/stream/offers/0/service"), (5, 16));
        assert_eq!(spans.value_span("/stream/offers/0/port"), (6, 13));
        // Missing field falls back to parent mapping.
        assert_eq!(spans.value_span("/stream/missing"), (2, 1));
    }
}
