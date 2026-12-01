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
/// standard `<= 1 MiB` strict-YAML document (`#152`, `SPEC.md` D20).
pub const MAX_YAML_NODES: usize = 100_000;

/// Maximum unquoted flow-collection tokens permitted during the `O(n)` pre-scan before invoking
/// `saphyr-parser` (`#152`).
///
/// Any valid strict-YAML document with at most `MAX_YAML_NODES` nodes emits at most 3 flow tokens
/// per node plus the outer collection delimiters (`[[], [], ...]` is the tightest valid ratio), so
/// `MAX_YAML_NODES * 3 + 2` never rejects a valid document while bounding `saphyr-parser`'s
/// `flow_level > 0` token queue before heap allocation.
const MAX_YAML_FLOW_TOKENS: usize = MAX_YAML_NODES * 3 + 2;

/// Maximum forbidden flow-context property tokens (`&` anchors, `*` aliases, `!` explicit tags)
/// permitted during the `O(n)` pre-scan before failing closed.
///
/// Strict YAML forbids every anchor, alias, and explicit tag (`SPEC.md` D20); keeping a tiny
/// headroom lets small invalid documents reach `saphyr-parser` for exact `AnchorForbidden` /
/// `AliasForbidden` / `TagForbidden` diagnostics while rejecting multi-megabyte `[&a &a ...]` or
/// `[!t !t ...]` token-buffer bombs in `O(1)` heap memory.
const MAX_YAML_FLOW_FORBIDDEN_PROPS: usize = 64;

/// Maximum YAML single-pair implicit mappings directly inside `[...]` flow sequences (`[a: 0, ...]`)
/// permitted during the `O(n)` pre-scan.
///
/// Each implicit mapping inside a flow sequence creates 3 YAML nodes (mapping + key + value) and
/// allocates a separate `serde_json::Map`, so `MAX_YAML_NODES / 3` (`33_333`) can never reject a
/// valid document under `DEFAULT` (`<= 100_000` nodes) and never occurs in JSON-formatted
/// `kernel/enterprise.generated.yaml` bundles while capping single-entry flow-map memory.
const MAX_YAML_FLOW_SEQ_IMPLICIT_MAPS: usize = MAX_YAML_NODES / 3;

/// Conservative per-entry heap overhead (`String` header, `(usize, usize)` value, half-full
/// `BTreeMap` leaf occupancy, and allocator rounding) charged alongside each pointer's UTF-8 byte
/// length so [`MAX_YAML_SPAN_BYTES`] and [`MAX_KERNEL_GENERATED_YAML_SPAN_BYTES`] bound total
/// [`SpanMap`] heap memory.
const SPAN_ENTRY_OVERHEAD_BYTES: usize = 96;

/// Maximum cumulative [`SpanMap`] memory budget (UTF-8 RFC 6901 pointer bytes plus per-entry
/// `BTreeMap` overhead) across a standard `<= 1 MiB` strict-YAML document (`#152`, `SPEC.md` D20).
///
/// Caps worst-case pointer-table memory even under adversarial depth-64 x 1 KiB key nesting over
/// flow sequences.
pub const MAX_YAML_SPAN_BYTES: usize = 16 * 1024 * 1024;

/// Maximum total parsed YAML nodes permitted in a `<= 4 MiB` `kernel/enterprise.generated.yaml`
/// bundle (`#152`, `SPEC.md` D20).
///
/// Accommodates valid multi-capability signed rule sets and Stage-3 coexistence bundles while
/// keeping hand-authored `<= 1 MiB` declarations, budgets, and kubeconfigs pinned to
/// [`MAX_YAML_NODES`].
pub const MAX_KERNEL_GENERATED_YAML_NODES: usize = 500_000;

/// Maximum flow-collection elements/containers/quoted scalars permitted in a `<= 4 MiB`
/// `kernel/enterprise.generated.yaml` bundle (`#152`, `SPEC.md` D20).
///
/// `bind` serializes `kernel/enterprise.generated.yaml` as indented JSON (a single outer YAML flow
/// mapping, ~187k commas+colons and ~180k quoted scalars at 4 MiB); `250_000` gives clean headroom
/// across the full `<= 4 MiB` file-size cap while bounding `saphyr-parser`'s `VecDeque<Token>`.
pub const MAX_KERNEL_GENERATED_YAML_FLOW_NODES: usize = 250_000;

/// Maximum unquoted flow-collection tokens permitted in a `<= 4 MiB`
/// `kernel/enterprise.generated.yaml` bundle (`250_000 * 3 + 2 = 750_002`, covering ~444k flow
/// tokens in a 4 MiB JSON bundle with headroom).
pub const MAX_KERNEL_GENERATED_YAML_FLOW_TOKENS: usize =
    MAX_KERNEL_GENERATED_YAML_FLOW_NODES * 3 + 2;

/// Maximum cumulative [`SpanMap`] memory budget (UTF-8 RFC 6901 pointer bytes plus per-entry
/// `BTreeMap` overhead) permitted for a `<= 4 MiB` `kernel/enterprise.generated.yaml` bundle
/// (`#152`, `SPEC.md` D20).
pub const MAX_KERNEL_GENERATED_YAML_SPAN_BYTES: usize = 64 * 1024 * 1024;

/// Explicit per-document resource budgets enforced by strict-YAML parsing (`SPEC.md` D20).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrictYamlLimits {
    /// Maximum total parsed YAML nodes (containers, mapping keys, and scalar values).
    pub max_nodes: usize,
    /// Maximum cumulative flow-collection elements/containers/quoted scalars admitted by the
    /// `O(n)` pre-scan before invoking `saphyr-parser`.
    pub max_flow_nodes: usize,
    /// Maximum cumulative unquoted flow-collection tokens admitted by the `O(n)` pre-scan.
    pub max_flow_tokens: usize,
    /// Maximum cumulative [`SpanMap`] memory budget (UTF-8 pointer bytes plus per-entry overhead).
    pub max_span_bytes: usize,
}

impl StrictYamlLimits {
    /// Strict default budget for all standard `<= 1 MiB` declarations, budgets, and kubeconfigs
    /// (`100_000` nodes, `300_002` flow tokens, `16 MiB` span budget).
    pub const DEFAULT: Self = Self {
        max_nodes: MAX_YAML_NODES,
        max_flow_nodes: MAX_YAML_NODES,
        max_flow_tokens: MAX_YAML_FLOW_TOKENS,
        max_span_bytes: MAX_YAML_SPAN_BYTES,
    };

    /// Expanded budget scoped strictly to `<= 4 MiB` `kernel/enterprise.generated.yaml` bundles
    /// (`500_000` total nodes, `250_000` flow nodes, `750_002` flow tokens, `64 MiB` span budget)
    /// so JSON-formatted enterprise bundles up to 4 MiB parse cleanly while keeping hand-authored
    /// `<= 1 MiB` declarations, budgets, and kubeconfigs on [`Self::DEFAULT`].
    pub const KERNEL_GENERATED: Self = Self {
        max_nodes: MAX_KERNEL_GENERATED_YAML_NODES,
        max_flow_nodes: MAX_KERNEL_GENERATED_YAML_FLOW_NODES,
        max_flow_tokens: MAX_KERNEL_GENERATED_YAML_FLOW_TOKENS,
        max_span_bytes: MAX_KERNEL_GENERATED_YAML_SPAN_BYTES,
    };
}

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

/// Parses a single strict-YAML document into a [`serde_json::Value`] under
/// [`StrictYamlLimits::DEFAULT`].
pub fn parse_strict_yaml(input: &str) -> Result<Value, ModelError> {
    parse_strict_yaml_with_limits(input, StrictYamlLimits::DEFAULT)
}

/// Parses a single strict-YAML document into a [`serde_json::Value`] under explicit `limits`.
pub fn parse_strict_yaml_with_limits(
    input: &str,
    limits: StrictYamlLimits,
) -> Result<Value, ModelError> {
    parse_strict_yaml_with_spans_and_limits(input, limits).map(|(value, _)| value)
}

/// Parses a single strict-YAML document into a [`serde_json::Value`] together with a [`SpanMap`]
/// recording 1-based `(line, column)` coordinates for every key and value path under
/// [`StrictYamlLimits::DEFAULT`].
pub fn parse_strict_yaml_with_spans(input: &str) -> Result<(Value, SpanMap), ModelError> {
    parse_strict_yaml_with_spans_and_limits(input, StrictYamlLimits::DEFAULT)
}

/// Parses a single strict-YAML document into a [`serde_json::Value`] together with a [`SpanMap`]
/// under explicit `limits`.
pub fn parse_strict_yaml_with_spans_and_limits(
    input: &str,
    limits: StrictYamlLimits,
) -> Result<(Value, SpanMap), ModelError> {
    reject_yaml_directives(input)?;
    prescan_flow_limits(input, limits)?;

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
                count_node(&mut node_count, limits.max_nodes, line, column)?;
                let child_path = next_value_path(&stack);
                record_span_bytes(
                    &mut span_bytes,
                    child_path.len(),
                    limits.max_span_bytes,
                    line,
                    column,
                )?;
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
                count_node(&mut node_count, limits.max_nodes, line, column)?;
                let child_path = next_value_path(&stack);
                record_span_bytes(
                    &mut span_bytes,
                    child_path.len(),
                    limits.max_span_bytes,
                    line,
                    column,
                )?;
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
                count_node(&mut node_count, limits.max_nodes, line, column)?;
                if is_expecting_mapping_key(&stack) {
                    let key = parse_mapping_key(&raw, style, line, column)?;
                    let key_path = set_pending_key(&mut stack, key, line, column)?;
                    record_span_bytes(
                        &mut span_bytes,
                        key_path.len(),
                        limits.max_span_bytes,
                        line,
                        column,
                    )?;
                    spans.keys.insert(key_path, (line, column));
                } else {
                    let val_path = next_value_path(&stack);
                    record_span_bytes(
                        &mut span_bytes,
                        val_path.len(),
                        limits.max_span_bytes,
                        line,
                        column,
                    )?;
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

/// `O(n)` zero-allocation pre-scan bounding unquoted flow-collection depth and token counts
/// BEFORE invoking `saphyr-parser` (`#152`).
///
/// Pinned `saphyr-parser 0.3.4` disables simple-key expiry while `flow_level != 0`, which lets a
/// large flow collection (e.g. a 4 MiB `[0,0,0,...]` or `["a" "a" ...]`) buffer millions of
/// `Token` structs inside `VecDeque<Token>` before emitting the first `Event` to the parser loop.
/// This scan tracks YAML 1.2 line breaks (`\n`, `\r`, `\r\n`), leading UTF-8 BOM (`\u{FEFF}`),
/// block scalars (`|`/`>` with explicit or auto-detected content indentation), `#` comments,
/// multi-line plain-scalar continuations, single/double-quoted strings, anchors/tags/aliases, and
/// flow depth so valid documents within `limits.max_flow_nodes` / `limits.max_flow_tokens` pass
/// while oversized flow collections fail closed in `O(1)` heap memory.
fn prescan_flow_limits(input: &str, limits: StrictYamlLimits) -> Result<(), ModelError> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum QuoteState {
        None,
        Single,
        Double,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum BlockScalarState {
        None,
        /// Header parsed; waiting for the first non-blank content line (or applying explicit
        /// `1..=9` indentation relative to `base_indent`).
        Pending {
            base_indent: isize,
            explicit_indent: Option<usize>,
        },
        /// Content indentation locked; lines with `indent >= content_indent` (or blank lines)
        /// stay inside the block scalar until dedent or a column-0 document marker (`---`/`...`).
        Locked {
            content_indent: usize,
        },
    }

    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i: usize = 0;
    let mut line: usize = 1;
    let mut col: usize = 1;

    // Strip leading UTF-8 BOM (`\u{FEFF}`) so `\u{FEFF}[0,0,...]` starts at node boundary.
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        i = 3;
    }

    let mut quote = QuoteState::None;
    let mut flow_depth: usize = 0;
    // Bit `d - 1` is `1` when active flow container at depth `d` (`1..=64`) is `[` (sequence)
    // and `0` when it is `{` (mapping).
    let mut flow_is_seq_mask: u64 = 0;
    let mut flow_containers: usize = 0;
    let mut flow_commas: usize = 0;
    let mut flow_colons: usize = 0;
    let mut flow_seq_implicit_maps: usize = 0;
    let mut flow_forbidden_props: usize = 0;
    let mut flow_quoted_scalars: usize = 0;
    let mut flow_tokens: usize = 0;

    let mut block_scalar = BlockScalarState::None;
    // Parent block indentation of a preceding line ending in `:`, `-`, or `?` (without a value on
    // the same line), used for standalone block scalars (`key:\n  |\n  [...]`) and multi-line plain
    // scalars (`note:\n  hello\n  [...]`).
    let mut last_block_header_indent: Option<isize> = None;
    // When `Some(min_parent_indent)`, an active block-context plain scalar may continue onto
    // subsequent non-comment lines indented strictly greater than `min_parent_indent`.
    let mut plain_scalar_parent_indent: Option<isize> = None;

    let mut at_line_start = true;
    let mut in_directive_preamble = true;
    let mut current_line_indent: usize = 0;
    let mut active_block_indent: usize = 0;
    let mut pending_key_indent: Option<usize> = None;
    let mut seen_non_ws_on_line = false;
    let mut line_ended_with_block_indicator = false;
    let mut at_node_start = true;
    let mut prev_was_ws_or_bof = true;
    let mut just_closed_quote = false;
    let mut after_closed_quote = false;

    let flow_budget_detail = || -> String {
        if limits.max_flow_nodes == limits.max_nodes {
            format!(
                "YAML document exceeds maximum node count of {}",
                limits.max_nodes
            )
        } else {
            format!(
                "YAML document exceeds maximum flow-collection node budget of {}",
                limits.max_flow_nodes
            )
        }
    };

    let flow_token_budget_detail = || -> String {
        if limits.max_flow_nodes == limits.max_nodes {
            format!(
                "YAML document exceeds maximum node count of {}",
                limits.max_nodes
            )
        } else {
            format!(
                "YAML document exceeds maximum flow-collection token budget of {}",
                limits.max_flow_tokens
            )
        }
    };

    let bump_flow_token = |tokens: &mut usize, line: usize, col: usize| -> Result<(), ModelError> {
        *tokens = tokens.saturating_add(1);
        if *tokens > limits.max_flow_tokens {
            return Err(yaml_err(
                StrictYamlErrorKind::NodeLimitExceeded,
                line,
                col,
                flow_token_budget_detail(),
            ));
        }
        Ok(())
    };

    while i < len {
        // Handle start-of-line indentation, block-scalar body skipping, and plain-scalar
        // continuation detection when outside quotes and outside flow collections.
        if at_line_start && quote == QuoteState::None && flow_depth == 0 {
            // Skip any UTF-8 BOM at start of line (YAML 1.2 allows BOM between documents).
            if bytes[i..].starts_with(&[0xEF, 0xBB, 0xBF]) {
                i += 3;
            }
            let line_start = i;
            let mut indent = 0usize;
            while i < len && bytes[i] == b' ' {
                i += 1;
                col += 1;
                indent += 1;
            }
            current_line_indent = indent;
            active_block_indent = indent;
            pending_key_indent = None;

            let mut scan = i;
            while scan < len && matches!(bytes[scan], b' ' | b'\t') {
                scan += 1;
            }
            let line_is_blank = scan == len || is_yaml_line_break(bytes[scan]);
            // In YAML 1.2 block scalars, leading tabs after spaces are literal scalar content
            // (establishing auto-detected indentation), NOT empty/blank lines.
            let block_line_is_empty = i == len || is_yaml_line_break(bytes[i]);
            let line_is_comment = !line_is_blank && bytes[scan] == b'#';
            let is_doc_marker = indent == 0
                && (bytes[line_start..].starts_with(b"---")
                    || bytes[line_start..].starts_with(b"..."))
                && bytes
                    .get(line_start + 3)
                    .is_none_or(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));

            if block_scalar != BlockScalarState::None {
                let still_in_block = if block_line_is_empty {
                    true
                } else if is_doc_marker {
                    false
                } else {
                    match block_scalar {
                        BlockScalarState::Pending {
                            base_indent,
                            explicit_indent,
                        } => {
                            if let Some(d) = explicit_indent {
                                let required = usize::try_from(base_indent.max(0)).unwrap_or(0) + d;
                                if indent >= required {
                                    block_scalar = BlockScalarState::Locked {
                                        content_indent: required,
                                    };
                                    true
                                } else {
                                    false
                                }
                            } else {
                                let min_required =
                                    usize::try_from((base_indent + 1).max(0)).unwrap_or(0);
                                if indent >= min_required {
                                    block_scalar = BlockScalarState::Locked {
                                        content_indent: indent,
                                    };
                                    true
                                } else {
                                    false
                                }
                            }
                        }
                        BlockScalarState::Locked { content_indent } => indent >= content_indent,
                        BlockScalarState::None => false,
                    }
                };
                if still_in_block {
                    skip_to_after_line_break(bytes, &mut i, &mut line, &mut col);
                    continue;
                }
                block_scalar = BlockScalarState::None;
                last_block_header_indent = None;
                plain_scalar_parent_indent = None;
            }

            if line_is_blank {
                // Blank lines preserve both `last_block_header_indent` and
                // `plain_scalar_parent_indent` (YAML 1.2 folds blank lines inside plain scalars).
                skip_to_after_line_break(bytes, &mut i, &mut line, &mut col);
                continue;
            }
            if line_is_comment {
                // A `#` comment terminates any multi-line plain scalar (YAML 1.2) while preserving
                // a preceding `key:` header indent for a block scalar on a later line.
                plain_scalar_parent_indent = None;
                skip_to_after_line_break(bytes, &mut i, &mut line, &mut col);
                continue;
            }
            if in_directive_preamble && indent == 0 && i < len && bytes[i] == b'%' {
                // Skip reserved directive lines (`%FOO ...`) in the preamble before document
                // content (`%YAML`/`%TAG` were already rejected by `reject_yaml_directives`).
                skip_to_after_line_break(bytes, &mut i, &mut line, &mut col);
                continue;
            }
            if !(is_doc_marker && bytes[line_start..].starts_with(b"...")) {
                in_directive_preamble = false;
            }

            at_line_start = false;
            seen_non_ws_on_line = false;
            line_ended_with_block_indicator = false;
            prev_was_ws_or_bof = true;
            just_closed_quote = false;
            after_closed_quote = false;

            let continuing_plain = !is_doc_marker
                && plain_scalar_parent_indent.is_some_and(|parent| (indent as isize) > parent);
            if continuing_plain {
                // Continuation of an active multi-line plain scalar: `[` / `{` at the start of
                // this line are plain scalar text, not flow collections (unless a later `: ` opens
                // a nested mapping value).
                at_node_start = false;
            } else {
                plain_scalar_parent_indent = None;
                if is_doc_marker
                    || last_block_header_indent.is_some_and(|hdr| (indent as isize) <= hdr)
                {
                    last_block_header_indent = None;
                }
                at_node_start = true;
            }
            if i >= len {
                break;
            }
        }

        let b = bytes[i];

        // Inside a single- or double-quoted scalar: only handle quotes, escapes, and line breaks.
        match quote {
            QuoteState::Single => {
                if b == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        i += 2;
                        col += 2;
                    } else {
                        i += 1;
                        col += 1;
                        quote = QuoteState::None;
                        just_closed_quote = true;
                        after_closed_quote = true;
                        prev_was_ws_or_bof = false;
                        if flow_depth == 0 {
                            // At block context, no plain scalar can follow a closing quote on the
                            // same line, while Saphyr's scanner still enters `flow_level = 1` on a
                            // malformed `"a" [0,0,...]`.
                            at_node_start = true;
                        }
                    }
                } else if is_yaml_line_break(b) {
                    consume_yaml_line_break(bytes, &mut i, &mut line, &mut col);
                } else {
                    let ch_len = utf8_char_len(b);
                    i = (i + ch_len).min(len);
                    col += 1;
                }
                continue;
            }
            QuoteState::Double => {
                if b == b'\\' {
                    i += 1;
                    col += 1;
                    if i < len {
                        if is_yaml_line_break(bytes[i]) {
                            consume_yaml_line_break(bytes, &mut i, &mut line, &mut col);
                        } else {
                            let ch_len = utf8_char_len(bytes[i]);
                            i = (i + ch_len).min(len);
                            col += 1;
                        }
                    }
                } else if b == b'"' {
                    i += 1;
                    col += 1;
                    quote = QuoteState::None;
                    just_closed_quote = true;
                    after_closed_quote = true;
                    prev_was_ws_or_bof = false;
                    if flow_depth == 0 {
                        at_node_start = true;
                    }
                } else if is_yaml_line_break(b) {
                    consume_yaml_line_break(bytes, &mut i, &mut line, &mut col);
                } else {
                    let ch_len = utf8_char_len(b);
                    i = (i + ch_len).min(len);
                    col += 1;
                }
                continue;
            }
            QuoteState::None => {}
        }

        // Unquoted scanning: handle `\n`, `\r`, and `\r\n` uniformly.
        if is_yaml_line_break(b) {
            consume_yaml_line_break(bytes, &mut i, &mut line, &mut col);
            at_line_start = true;
            prev_was_ws_or_bof = true;
            just_closed_quote = false;
            if flow_depth == 0 && line_ended_with_block_indicator {
                last_block_header_indent = Some(active_block_indent as isize);
                plain_scalar_parent_indent = None;
            }
            continue;
        }
        if matches!(b, b' ' | b'\t') {
            i += 1;
            col += 1;
            prev_was_ws_or_bof = true;
            just_closed_quote = false;
            continue;
        }

        // Comment `#` starts only after whitespace or BOF (YAML 1.2) and ends at `\n` or `\r`.
        if b == b'#' && prev_was_ws_or_bof {
            if flow_depth == 0 {
                plain_scalar_parent_indent = None;
            }
            while i < len && !is_yaml_line_break(bytes[i]) {
                i += 1;
            }
            continue;
        }

        // Quoted scalar start at a valid node boundary (or immediately / whitespace-separated
        // after a closed quote/collection inside flow context, where `saphyr-parser` buffers each
        // quoted token before parser checks — never after whitespace mid-plain-scalar!).
        if (b == b'\'' || b == b'"')
            && (at_node_start || (flow_depth > 0 && (just_closed_quote || after_closed_quote)))
        {
            if flow_depth > 0 {
                flow_quoted_scalars = flow_quoted_scalars.saturating_add(1);
                if flow_quoted_scalars > limits.max_flow_nodes {
                    return Err(yaml_err(
                        StrictYamlErrorKind::NodeLimitExceeded,
                        line,
                        col,
                        flow_budget_detail(),
                    ));
                }
                bump_flow_token(&mut flow_tokens, line, col)?;
            } else {
                if at_node_start {
                    pending_key_indent = Some(col.saturating_sub(1));
                }
                plain_scalar_parent_indent = None;
                line_ended_with_block_indicator = false;
            }
            quote = if b == b'\'' {
                QuoteState::Single
            } else {
                QuoteState::Double
            };
            i += 1;
            col += 1;
            seen_non_ws_on_line = true;
            at_node_start = false;
            prev_was_ws_or_bof = false;
            just_closed_quote = false;
            after_closed_quote = false;
            continue;
        }

        // Block scalar header (`|` or `>`) at block-context node start.
        if flow_depth == 0
            && at_node_start
            && matches!(b, b'|' | b'>')
            && let Some(explicit_indent) = parse_block_scalar_header(&bytes[i + 1..])
        {
            let base_indent = if !seen_non_ws_on_line {
                last_block_header_indent.unwrap_or(-1)
            } else {
                active_block_indent as isize
            };
            block_scalar = BlockScalarState::Pending {
                base_indent,
                explicit_indent,
            };
            plain_scalar_parent_indent = None;
            line_ended_with_block_indicator = false;
            skip_to_after_line_break(bytes, &mut i, &mut line, &mut col);
            at_line_start = true;
            prev_was_ws_or_bof = true;
            just_closed_quote = false;
            after_closed_quote = false;
            continue;
        }

        // Flow collection opening (`[` or `{`).
        if matches!(b, b'[' | b'{') && (flow_depth > 0 || at_node_start) {
            if flow_depth == 0 && at_node_start {
                pending_key_indent = Some(col.saturating_sub(1));
            }
            flow_depth = flow_depth.saturating_add(1);
            if flow_depth > MAX_YAML_NESTING_DEPTH {
                return Err(yaml_err(
                    StrictYamlErrorKind::NestingLimitExceeded,
                    line,
                    col,
                    format!("YAML nesting exceeds maximum depth of {MAX_YAML_NESTING_DEPTH}"),
                ));
            }
            let depth_bit = 1u64 << (flow_depth - 1);
            if b == b'[' {
                flow_is_seq_mask |= depth_bit;
            } else {
                flow_is_seq_mask &= !depth_bit;
            }
            flow_containers = flow_containers.saturating_add(1);
            if flow_containers > limits.max_flow_nodes {
                return Err(yaml_err(
                    StrictYamlErrorKind::NodeLimitExceeded,
                    line,
                    col,
                    flow_budget_detail(),
                ));
            }
            bump_flow_token(&mut flow_tokens, line, col)?;
            i += 1;
            col += 1;
            seen_non_ws_on_line = true;
            line_ended_with_block_indicator = false;
            plain_scalar_parent_indent = None;
            at_node_start = true;
            prev_was_ws_or_bof = false;
            just_closed_quote = false;
            after_closed_quote = false;
            continue;
        }

        if flow_depth > 0 {
            match b {
                b']' | b'}' => {
                    bump_flow_token(&mut flow_tokens, line, col)?;
                    flow_depth = flow_depth.saturating_sub(1);
                    i += 1;
                    col += 1;
                    // When returning to `flow_depth == 0`, keep `at_node_start = true` so a
                    // subsequent malformed flow collection (`[] [0,0,...]`) is still scanned.
                    at_node_start = flow_depth == 0;
                    prev_was_ws_or_bof = false;
                    just_closed_quote = true;
                    after_closed_quote = true;
                    continue;
                }
                b',' => {
                    flow_commas = flow_commas.saturating_add(1);
                    if flow_commas.saturating_add(flow_colons) >= limits.max_flow_nodes {
                        return Err(yaml_err(
                            StrictYamlErrorKind::NodeLimitExceeded,
                            line,
                            col,
                            flow_budget_detail(),
                        ));
                    }
                    bump_flow_token(&mut flow_tokens, line, col)?;
                    i += 1;
                    col += 1;
                    at_node_start = true;
                    prev_was_ws_or_bof = false;
                    just_closed_quote = false;
                    after_closed_quote = false;
                    continue;
                }
                b':' => {
                    let next_is_flow_sep = bytes.get(i + 1).is_none_or(|nb| {
                        matches!(
                            nb,
                            b' ' | b'\t' | b'\r' | b'\n' | b',' | b'[' | b']' | b'{' | b'}'
                        )
                    });
                    if just_closed_quote || after_closed_quote || next_is_flow_sep {
                        // In valid flow YAML each value-indicator `:` introduces a key+value pair
                        // (>= 2 nodes, or 3 in `[a: b]`), so `flow_commas + flow_colons` stays
                        // strictly below total node count. Additionally, bare `:` directly inside
                        // `[...]` (single-pair implicit mappings, never valid JSON) is capped at
                        // `MAX_YAML_FLOW_SEQ_IMPLICIT_MAPS` to bound per-entry `Map` allocation.
                        flow_colons = flow_colons.saturating_add(1);
                        if flow_commas.saturating_add(flow_colons) >= limits.max_flow_nodes {
                            return Err(yaml_err(
                                StrictYamlErrorKind::NodeLimitExceeded,
                                line,
                                col,
                                flow_budget_detail(),
                            ));
                        }
                        if (flow_is_seq_mask & (1u64 << (flow_depth - 1))) != 0 {
                            flow_seq_implicit_maps = flow_seq_implicit_maps.saturating_add(1);
                            if flow_seq_implicit_maps > MAX_YAML_FLOW_SEQ_IMPLICIT_MAPS {
                                return Err(yaml_err(
                                    StrictYamlErrorKind::NodeLimitExceeded,
                                    line,
                                    col,
                                    format!(
                                        "YAML document exceeds maximum flow-sequence implicit mapping budget of {MAX_YAML_FLOW_SEQ_IMPLICIT_MAPS}"
                                    ),
                                ));
                            }
                        }
                        bump_flow_token(&mut flow_tokens, line, col)?;
                        at_node_start = true;
                    } else {
                        at_node_start = false;
                    }
                    i += 1;
                    col += 1;
                    prev_was_ws_or_bof = false;
                    just_closed_quote = false;
                    after_closed_quote = false;
                    continue;
                }
                b'?' => {
                    let next_is_flow_sep = bytes.get(i + 1).is_none_or(|nb| {
                        matches!(
                            nb,
                            b' ' | b'\t' | b'\r' | b'\n' | b',' | b'[' | b']' | b'{' | b'}'
                        )
                    });
                    if at_node_start && next_is_flow_sep {
                        bump_flow_token(&mut flow_tokens, line, col)?;
                        at_node_start = true;
                    } else {
                        at_node_start = false;
                    }
                    i += 1;
                    col += 1;
                    prev_was_ws_or_bof = false;
                    just_closed_quote = false;
                    after_closed_quote = false;
                    continue;
                }
                b'&' | b'*' | b'!' if at_node_start => {
                    flow_forbidden_props = flow_forbidden_props.saturating_add(1);
                    if flow_forbidden_props > MAX_YAML_FLOW_FORBIDDEN_PROPS {
                        return Err(yaml_err(
                            StrictYamlErrorKind::NodeLimitExceeded,
                            line,
                            col,
                            format!(
                                "YAML document exceeds maximum forbidden flow-property count of {MAX_YAML_FLOW_FORBIDDEN_PROPS}"
                            ),
                        ));
                    }
                    bump_flow_token(&mut flow_tokens, line, col)?;
                    i += 1;
                    col += 1;
                    while i < len
                        && !matches!(
                            bytes[i],
                            b' ' | b'\t' | b'\r' | b'\n' | b',' | b'[' | b']' | b'{' | b'}'
                        )
                    {
                        let ch_len = utf8_char_len(bytes[i]);
                        i = (i + ch_len).min(len);
                        col += 1;
                    }
                    at_node_start = true;
                    prev_was_ws_or_bof = false;
                    just_closed_quote = false;
                    after_closed_quote = false;
                    continue;
                }
                _ => {
                    let ch_len = utf8_char_len(b);
                    i = (i + ch_len).min(len);
                    col += 1;
                    at_node_start = false;
                    prev_was_ws_or_bof = false;
                    just_closed_quote = false;
                    after_closed_quote = false;
                    continue;
                }
            }
        }

        // Block-context anchor/alias/tag (`&a`, `*a`, `!t`): keep `at_node_start = true` so
        // `&a [0,0,...]`, `!t [0,0,...]`, `*a [0,0,...]` enter flow scanning cleanly.
        if at_node_start && matches!(b, b'&' | b'*' | b'!') {
            i += 1;
            col += 1;
            while i < len
                && !matches!(
                    bytes[i],
                    b' ' | b'\t' | b'\r' | b'\n' | b',' | b'[' | b']' | b'{' | b'}'
                )
            {
                let ch_len = utf8_char_len(bytes[i]);
                i = (i + ch_len).min(len);
                col += 1;
            }
            seen_non_ws_on_line = true;
            plain_scalar_parent_indent = None;
            at_node_start = true;
            prev_was_ws_or_bof = false;
            just_closed_quote = false;
            after_closed_quote = false;
            continue;
        }

        // Block-context indicators (`:`, `-`, `?`, `---`, `...`) that open a new node position.
        if b == b':'
            && (just_closed_quote
                || bytes
                    .get(i + 1)
                    .is_none_or(|nb| matches!(nb, b' ' | b'\t' | b'\r' | b'\n')))
        {
            if let Some(key_col) = pending_key_indent.take() {
                active_block_indent = key_col;
            }
            i += 1;
            col += 1;
            seen_non_ws_on_line = true;
            line_ended_with_block_indicator = true;
            plain_scalar_parent_indent = None;
            at_node_start = true;
            prev_was_ws_or_bof = false;
            just_closed_quote = false;
            after_closed_quote = false;
            continue;
        }
        if at_node_start
            && matches!(b, b'-' | b'?')
            && bytes
                .get(i + 1)
                .is_none_or(|nb| matches!(nb, b' ' | b'\t' | b'\r' | b'\n'))
        {
            active_block_indent = col.saturating_sub(1);
            pending_key_indent = None;
            i += 1;
            col += 1;
            seen_non_ws_on_line = true;
            line_ended_with_block_indicator = true;
            plain_scalar_parent_indent = None;
            at_node_start = true;
            prev_was_ws_or_bof = false;
            just_closed_quote = false;
            after_closed_quote = false;
            continue;
        }
        if col == 1
            && current_line_indent == 0
            && (bytes[i..].starts_with(b"---") || bytes[i..].starts_with(b"..."))
            && bytes
                .get(i + 3)
                .is_none_or(|nb| matches!(nb, b' ' | b'\t' | b'\r' | b'\n'))
        {
            if bytes[i..].starts_with(b"...") {
                in_directive_preamble = true;
            }
            i += 3;
            col += 3;
            last_block_header_indent = None;
            plain_scalar_parent_indent = None;
            pending_key_indent = None;
            at_node_start = true;
            prev_was_ws_or_bof = false;
            just_closed_quote = false;
            after_closed_quote = false;
            continue;
        }

        // Plain scalar character in block context.
        if at_node_start {
            pending_key_indent = Some(col.saturating_sub(1));
            let parent = if !seen_non_ws_on_line {
                last_block_header_indent.unwrap_or(-1)
            } else {
                active_block_indent as isize
            };
            plain_scalar_parent_indent = Some(parent);
        }
        let ch_len = utf8_char_len(b);
        i = (i + ch_len).min(len);
        col += 1;
        seen_non_ws_on_line = true;
        line_ended_with_block_indicator = false;
        at_node_start = false;
        prev_was_ws_or_bof = false;
        just_closed_quote = false;
        after_closed_quote = false;
    }

    Ok(())
}

fn is_yaml_line_break(b: u8) -> bool {
    matches!(b, b'\n' | b'\r')
}

fn consume_yaml_line_break(bytes: &[u8], i: &mut usize, line: &mut usize, col: &mut usize) {
    if *i < bytes.len() {
        if bytes[*i] == b'\r' && *i + 1 < bytes.len() && bytes[*i + 1] == b'\n' {
            *i += 2;
        } else {
            *i += 1;
        }
        *line += 1;
        *col = 1;
    }
}

fn skip_to_after_line_break(bytes: &[u8], i: &mut usize, line: &mut usize, col: &mut usize) {
    while *i < bytes.len() && !is_yaml_line_break(bytes[*i]) {
        *i += 1;
    }
    if *i < bytes.len() {
        consume_yaml_line_break(bytes, i, line, col);
    }
}

fn utf8_char_len(first_byte: u8) -> usize {
    if first_byte < 0x80 {
        1
    } else if (first_byte & 0xE0) == 0xC0 {
        2
    } else if (first_byte & 0xF0) == 0xE0 {
        3
    } else {
        4
    }
}

/// Parses a YAML 1.2 block scalar header after `|` or `>` up to `\n`, `\r`, or EOF.
/// Returns `Some(explicit_indent_1_to_9)` if valid, or `None` if not a block scalar header.
fn parse_block_scalar_header(rest: &[u8]) -> Option<Option<usize>> {
    let mut i = 0;
    let mut saw_chomp = false;
    let mut explicit_indent: Option<usize> = None;
    while i < rest.len() {
        let b = rest[i];
        if matches!(b, b'+' | b'-') && !saw_chomp {
            saw_chomp = true;
            i += 1;
        } else if (b'1'..=b'9').contains(&b) && explicit_indent.is_none() {
            explicit_indent = Some((b - b'0') as usize);
            i += 1;
        } else {
            break;
        }
    }
    let mut saw_ws = false;
    while i < rest.len() && matches!(rest[i], b' ' | b'\t') {
        saw_ws = true;
        i += 1;
    }
    if i == rest.len() || is_yaml_line_break(rest[i]) || (rest[i] == b'#' && saw_ws) {
        Some(explicit_indent)
    } else {
        None
    }
}

/// Rejects leading `%YAML` or `%TAG` directives so documents cannot request YAML 1.1 semantics
/// or declare custom tag handles (handling leading UTF-8 BOM, `\r` / `\r\n` / `\n`, reserved `%...`
/// directives in the preamble, and ASCII-only whitespace so Unicode scalars like `\u{00A0}%YAML`
/// are never misclassified as directives).
fn reject_yaml_directives(input: &str) -> Result<(), ModelError> {
    fn is_directive_name(line: &str, name: &str) -> bool {
        line.strip_prefix(name)
            .is_some_and(|tail| tail.is_empty() || matches!(tail.as_bytes()[0], b' ' | b'\t'))
    }

    let mut rest = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut line_num = 1usize;
    while !rest.is_empty() {
        let (raw_line, next_rest) = match rest.find(['\n', '\r']) {
            Some(pos) => {
                let line = &rest[..pos];
                let after = if rest.as_bytes()[pos] == b'\r'
                    && rest.as_bytes().get(pos + 1) == Some(&b'\n')
                {
                    &rest[pos + 2..]
                } else {
                    &rest[pos + 1..]
                };
                (line, after)
            }
            None => (rest, ""),
        };
        let line_no_bom = raw_line.trim_start_matches('\u{FEFF}');
        let trimmed_ascii = line_no_bom.trim_start_matches([' ', '\t']);
        if trimmed_ascii.is_empty() || trimmed_ascii.starts_with('#') {
            line_num = line_num.saturating_add(1);
            rest = next_rest;
            continue;
        }
        // Saphyr skips leading document-end markers (`...`) before parsing directives for the
        // first document, so continue scanning past column-0 `...` lines (with optional ASCII
        // whitespace and `#` comment).
        if let Some(after_end) = line_no_bom.strip_prefix("...") {
            let valid_doc_end = after_end.is_empty()
                || (matches!(after_end.as_bytes()[0], b' ' | b'\t') && {
                    let t = after_end.trim_start_matches([' ', '\t']);
                    t.is_empty() || t.starts_with('#')
                });
            if valid_doc_end {
                line_num = line_num.saturating_add(1);
                rest = next_rest;
                continue;
            }
        }
        if line_no_bom.starts_with('%') {
            if is_directive_name(line_no_bom, "%YAML") {
                return Err(yaml_err(
                    StrictYamlErrorKind::Syntax,
                    line_num,
                    1,
                    "YAML directives (%YAML / %TAG) are forbidden in strict YAML",
                ));
            }
            if is_directive_name(line_no_bom, "%TAG") {
                return Err(yaml_err(
                    StrictYamlErrorKind::TagForbidden,
                    line_num,
                    1,
                    "YAML directives (%YAML / %TAG) are forbidden in strict YAML",
                ));
            }
            // Reserved directives (e.g. `%FOO bar`) can precede `%YAML` / `%TAG` in the preamble.
            line_num = line_num.saturating_add(1);
            rest = next_rest;
            continue;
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

fn count_node(
    node_count: &mut usize,
    max_nodes: usize,
    line: usize,
    column: usize,
) -> Result<(), ModelError> {
    *node_count = node_count.saturating_add(1);
    if *node_count > max_nodes {
        return Err(yaml_err(
            StrictYamlErrorKind::NodeLimitExceeded,
            line,
            column,
            format!("YAML document exceeds maximum node count of {max_nodes}"),
        ));
    }
    Ok(())
}

fn record_span_bytes(
    span_bytes: &mut usize,
    added: usize,
    max_span_bytes: usize,
    line: usize,
    column: usize,
) -> Result<(), ModelError> {
    *span_bytes = span_bytes.saturating_add(added.saturating_add(SPAN_ENTRY_OVERHEAD_BYTES));
    if *span_bytes > max_span_bytes {
        return Err(yaml_err(
            StrictYamlErrorKind::SpanBytesLimitExceeded,
            line,
            column,
            format!(
                "YAML document exceeds maximum pointer span memory budget of {max_span_bytes} bytes"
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
                return Err(yaml_err(
                    StrictYamlErrorKind::DuplicateKey,
                    line,
                    column,
                    "duplicate mapping key",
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

        let dup = "secretKeyMarker: alpha\nsecretKeyMarker: beta\n";
        let dup_err = parse_strict_yaml(dup).unwrap_err();
        assert_eq!(dup_err.code(), "yaml-duplicate-key");
        assert!(
            !dup_err.to_string().contains("secretKeyMarker"),
            "duplicate-key diagnostic must not echo raw key text: {dup_err}"
        );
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
    fn kernel_generated_limits_admit_above_100k_nodes_and_enforce_500k_ceiling() {
        use std::fmt::Write as _;

        assert_eq!(MAX_YAML_NODES, 100_000);
        assert_eq!(MAX_YAML_SPAN_BYTES, 16 * 1024 * 1024);
        assert_eq!(MAX_KERNEL_GENERATED_YAML_NODES, 500_000);
        assert_eq!(MAX_KERNEL_GENERATED_YAML_FLOW_NODES, 250_000);
        assert_eq!(MAX_KERNEL_GENERATED_YAML_FLOW_TOKENS, 750_002);
        assert_eq!(MAX_KERNEL_GENERATED_YAML_SPAN_BYTES, 64 * 1024 * 1024);
        assert_eq!(StrictYamlLimits::DEFAULT.max_flow_tokens, 300_002);
        assert_eq!(
            StrictYamlLimits::KERNEL_GENERATED.max_flow_nodes,
            MAX_KERNEL_GENERATED_YAML_FLOW_NODES
        );
        assert_eq!(
            StrictYamlLimits::KERNEL_GENERATED.max_flow_tokens,
            MAX_KERNEL_GENERATED_YAML_FLOW_TOKENS
        );

        // Exact inclusive boundary: MAX_YAML_NODES (100,000) nodes passes DEFAULT.
        let exact_default_block = "- 0\n".repeat(MAX_YAML_NODES - 1);
        let parsed_default_exact = parse_strict_yaml(&exact_default_block).unwrap();
        assert_eq!(
            parsed_default_exact.as_array().unwrap().len(),
            MAX_YAML_NODES - 1
        );

        // 1. Block-style document: 5 wrapper nodes + 5_500 * 21 = 115_505 YAML AST nodes.
        let entries = 5_500usize;
        let mut yaml = String::with_capacity(entries * 144 + 32);
        yaml.push_str("declarations:\n  rule_sets:\n");
        for idx in 0..entries {
            writeln!(&mut yaml, "    - id: rs-{idx}").unwrap();
            for field in 1..10 {
                writeln!(&mut yaml, "      k{field}: v{field}").unwrap();
            }
        }
        assert!(yaml.len() < 4 * 1024 * 1024);

        // Standard default limits MUST still reject > 100,000 nodes fail-closed.
        let default_err = parse_strict_yaml_with_spans(&yaml).unwrap_err();
        assert_eq!(default_err.code(), "yaml-node-limit-exceeded");
        let default_detail =
            format!("YAML document exceeds maximum node count of {MAX_YAML_NODES}");
        assert!(matches!(
            default_err,
            ModelError::StrictYaml {
                kind: StrictYamlErrorKind::NodeLimitExceeded,
                ref detail,
                ..
            } if detail == &default_detail
        ));

        // Scoped KERNEL_GENERATED limits admit the 115,505-node block bundle cleanly with spans.
        let (parsed, spans) =
            parse_strict_yaml_with_spans_and_limits(&yaml, StrictYamlLimits::KERNEL_GENERATED)
                .unwrap();
        let rule_sets = parsed["declarations"]["rule_sets"].as_array().unwrap();
        assert_eq!(rule_sets.len(), entries);
        assert_eq!(rule_sets[0]["id"], json!("rs-0"));
        assert_eq!(rule_sets[0]["k9"], json!("v9"));
        assert_eq!(rule_sets[entries - 1]["id"], json!("rs-5499"));
        assert_eq!(rule_sets[entries - 1]["k9"], json!("v9"));
        assert_eq!(spans.key_span("/declarations/rule_sets/0/id"), (3, 7));
        assert_eq!(spans.value_span("/declarations/rule_sets/0/id"), (3, 11));
        let last_line = 3 + (entries - 1) * 10;
        assert_eq!(
            spans.key_span("/declarations/rule_sets/5499/id"),
            (last_line, 7)
        );
        assert_eq!(
            spans.value_span("/declarations/rule_sets/5499/id"),
            (last_line, 11)
        );

        // 2. Indented JSON document (matching `bind`'s `json.dumps(indent=1, sort_keys=True)`
        //    output, which parses as one outer YAML flow mapping): 5_500 entries x 21 nodes =
        //    115_505 nodes, ~110k quoted strings, ~110k commas+colons (> 100,000 default flow cap,
        //    < 4 MiB). MUST fail under DEFAULT and pass cleanly under KERNEL_GENERATED.
        let mut json_doc = String::with_capacity(entries * 220 + 64);
        json_doc.push_str("{\n \"declarations\": {\n  \"rule_sets\": [\n");
        for idx in 0..entries {
            if idx > 0 {
                json_doc.push_str(",\n");
            }
            writeln!(&mut json_doc, "   {{").unwrap();
            writeln!(&mut json_doc, "    \"id\": \"rs-{idx}\",").unwrap();
            for field in 1..10 {
                let comma = if field < 9 { "," } else { "" };
                writeln!(&mut json_doc, "    \"k{field}\": \"v{field}\"{comma}").unwrap();
            }
            json_doc.push_str("   }");
        }
        json_doc.push_str("\n  ]\n }\n}\n");
        assert!(json_doc.len() < 4 * 1024 * 1024);

        assert_eq!(
            prescan_flow_limits(&json_doc, StrictYamlLimits::DEFAULT)
                .unwrap_err()
                .code(),
            "yaml-node-limit-exceeded"
        );
        prescan_flow_limits(&json_doc, StrictYamlLimits::KERNEL_GENERATED).unwrap();
        let (parsed_json, json_spans) =
            parse_strict_yaml_with_spans_and_limits(&json_doc, StrictYamlLimits::KERNEL_GENERATED)
                .unwrap();
        let json_rs = parsed_json["declarations"]["rule_sets"].as_array().unwrap();
        assert_eq!(json_rs.len(), entries);
        assert_eq!(json_rs[0]["id"], json!("rs-0"));
        assert_eq!(json_rs[entries - 1]["id"], json!("rs-5499"));
        assert_eq!(json_spans.key_span("/declarations/rule_sets/0/id"), (5, 5));
        assert_eq!(
            json_spans.value_span("/declarations/rule_sets/0/id"),
            (5, 11)
        );

        // 3. Exact inclusive boundary: MAX_KERNEL_GENERATED_YAML_NODES (500,000) nodes passes
        //    KERNEL_GENERATED, while 500,001 fails closed at line 500,000, column 3.
        let exact_kernel_block = "- 0\n".repeat(MAX_KERNEL_GENERATED_YAML_NODES - 1);
        let parsed_kernel_exact =
            parse_strict_yaml_with_limits(&exact_kernel_block, StrictYamlLimits::KERNEL_GENERATED)
                .unwrap();
        assert_eq!(
            parsed_kernel_exact.as_array().unwrap().len(),
            MAX_KERNEL_GENERATED_YAML_NODES - 1
        );

        let over_kernel_block = "- 0\n".repeat(MAX_KERNEL_GENERATED_YAML_NODES);
        let over_kernel_err =
            parse_strict_yaml_with_limits(&over_kernel_block, StrictYamlLimits::KERNEL_GENERATED)
                .unwrap_err();
        assert_eq!(over_kernel_err.code(), "yaml-node-limit-exceeded");
        let kernel_detail = format!(
            "YAML document exceeds maximum node count of {MAX_KERNEL_GENERATED_YAML_NODES}"
        );
        assert!(matches!(
            over_kernel_err,
            ModelError::StrictYaml {
                kind: StrictYamlErrorKind::NodeLimitExceeded,
                line,
                column: 3,
                ref detail,
            } if line == MAX_KERNEL_GENERATED_YAML_NODES && detail == &kernel_detail
        ));
    }

    #[test]
    fn rejects_excessive_total_node_count_fail_closed() {
        let expected_detail =
            format!("YAML document exceeds maximum node count of {MAX_YAML_NODES}");

        // Root sequence (1 node) + MAX_YAML_NODES scalar items = MAX_YAML_NODES + 1 total nodes.
        // With MAX_YAML_NODES - 1 commas, `prescan_flow_limits` admits the flow tokens and the
        // parser loop's `count_node` guard rejects node `MAX_YAML_NODES + 1` fail-closed at exact
        // coordinates `(1, MAX_YAML_NODES * 2)`.
        let mut flow = String::with_capacity(MAX_YAML_NODES * 2 + 4);
        flow.push('[');
        for idx in 0..MAX_YAML_NODES {
            if idx > 0 {
                flow.push(',');
            }
            flow.push('0');
        }
        flow.push(']');

        prescan_flow_limits(&flow, StrictYamlLimits::DEFAULT).unwrap();
        let err = parse_strict_yaml(&flow).unwrap_err();
        assert_eq!(err.code(), "yaml-node-limit-exceeded");
        assert!(matches!(
            err,
            ModelError::StrictYaml {
                kind: StrictYamlErrorKind::NodeLimitExceeded,
                line: 1,
                column,
                ref detail,
            } if column == MAX_YAML_NODES * 2 && detail == &expected_detail
        ));

        // Block-style sequence: 1 root SequenceStart + MAX_YAML_NODES scalar items =
        // MAX_YAML_NODES + 1 total nodes, failing closed on the exact `MAX_YAML_NODES + 1` node.
        let block = "- 0\n".repeat(MAX_YAML_NODES);
        let block_err = parse_strict_yaml(&block).unwrap_err();
        assert_eq!(block_err.code(), "yaml-node-limit-exceeded");
        assert!(matches!(
            block_err,
            ModelError::StrictYaml {
                kind: StrictYamlErrorKind::NodeLimitExceeded,
                line,
                column: 3,
                ref detail,
            } if line == MAX_YAML_NODES && detail == &expected_detail
        ));

        // Small flow documents with forbidden `&`/`*`/`!` MUST still reach Saphyr so they report
        // exact anchor/alias/tag error kinds rather than node-limit-exceeded.
        assert_eq!(
            parse_strict_yaml("[&a 1]").unwrap_err().code(),
            "yaml-anchor-forbidden"
        );
        assert_eq!(
            parse_strict_yaml("[*missing]").unwrap_err().code(),
            "yaml-alias-forbidden"
        );
        assert_eq!(
            parse_strict_yaml("[!t 1]").unwrap_err().code(),
            "yaml-tag-forbidden"
        );

        // <= 4 MiB flow-collection payloads (~2M elements / uncomma'd quoted strings / colons /
        // anchors / tags / single-entry implicit flow maps) must fail closed in the `O(n)`
        // pre-scan before `saphyr-parser` buffers tokens in `VecDeque`.
        let mut huge_commas = String::with_capacity(4 * 1024 * 1024 + 4);
        huge_commas.push('[');
        for idx in 0..(2 * 1024 * 1024) {
            if idx > 0 {
                huge_commas.push(',');
            }
            huge_commas.push('0');
        }
        huge_commas.push(']');

        let default_quoted = format!("[{}]", "\"a\" ".repeat(MAX_YAML_NODES + 16));
        let default_adjacent_quoted = format!("[{}]", "\"a\"".repeat(MAX_YAML_NODES + 16));
        let default_colons = format!("[{}]", ": ".repeat(MAX_YAML_FLOW_TOKENS + 16));
        for (label, payload) in [
            ("default-quoted", &default_quoted),
            ("default-adjacent-quoted", &default_adjacent_quoted),
            ("default-colons", &default_colons),
        ] {
            assert_eq!(
                prescan_flow_limits(payload, StrictYamlLimits::DEFAULT)
                    .unwrap_err()
                    .code(),
                "yaml-node-limit-exceeded",
                "prescan_flow_limits(DEFAULT) MUST reject `{label}`"
            );
            assert_eq!(
                parse_strict_yaml(payload).unwrap_err().code(),
                "yaml-node-limit-exceeded",
                "parse_strict_yaml MUST reject `{label}`"
            );
        }

        // Kernel-generated flow-node & flow-token ceilings (`250,000` / `750,002`) must reject
        // oversized payloads with diagnostics naming the exact limit exceeded.
        let kernel_quoted = format!(
            "[{}]",
            "\"a\" ".repeat(MAX_KERNEL_GENERATED_YAML_FLOW_NODES + 16)
        );
        assert!(kernel_quoted.len() < 4 * 1024 * 1024);
        let kernel_quoted_err =
            prescan_flow_limits(&kernel_quoted, StrictYamlLimits::KERNEL_GENERATED).unwrap_err();
        assert_eq!(kernel_quoted_err.code(), "yaml-node-limit-exceeded");
        let expected_flow_node_detail = format!(
            "YAML document exceeds maximum flow-collection node budget of {MAX_KERNEL_GENERATED_YAML_FLOW_NODES}"
        );
        assert!(matches!(
            kernel_quoted_err,
            ModelError::StrictYaml {
                kind: StrictYamlErrorKind::NodeLimitExceeded,
                ref detail,
                ..
            } if detail == &expected_flow_node_detail
        ));

        let kernel_question_tokens = format!(
            "[{}]",
            "? ".repeat(MAX_KERNEL_GENERATED_YAML_FLOW_TOKENS + 16)
        );
        assert!(kernel_question_tokens.len() < 4 * 1024 * 1024);
        let kernel_token_err =
            prescan_flow_limits(&kernel_question_tokens, StrictYamlLimits::KERNEL_GENERATED)
                .unwrap_err();
        assert_eq!(kernel_token_err.code(), "yaml-node-limit-exceeded");
        let expected_flow_token_detail = format!(
            "YAML document exceeds maximum flow-collection token budget of {MAX_KERNEL_GENERATED_YAML_FLOW_TOKENS}"
        );
        assert!(matches!(
            kernel_token_err,
            ModelError::StrictYaml {
                kind: StrictYamlErrorKind::NodeLimitExceeded,
                ref detail,
                ..
            } if detail == &expected_flow_token_detail
        ));

        // Adversarial <= 4 MiB `[&a &a ...]`, `[!t !t ...]`, `[0,0,...]`, and `[a: 0,a: 0,...]`
        // payloads must be rejected by `prescan_flow_limits` directly under BOTH DEFAULT and
        // KERNEL_GENERATED limits before Saphyr buffers tokens.
        let four_mib_anchors = format!("[{}]", "&a ".repeat((4 * 1024 * 1024 - 2) / 3));
        assert!(four_mib_anchors.len() <= 4 * 1024 * 1024);
        let four_mib_tags = format!("[{}]", "!t ".repeat((4 * 1024 * 1024 - 2) / 3));
        assert!(four_mib_tags.len() <= 4 * 1024 * 1024);
        let mut flow_maps_bomb = String::with_capacity(250_000);
        flow_maps_bomb.push('[');
        for idx in 0..(MAX_YAML_FLOW_SEQ_IMPLICIT_MAPS + 16) {
            if idx > 0 {
                flow_maps_bomb.push(',');
            }
            flow_maps_bomb.push_str("a: 0");
        }
        flow_maps_bomb.push(']');
        assert!(flow_maps_bomb.len() < 4 * 1024 * 1024);

        for (label, payload) in [
            ("huge-commas", &huge_commas),
            ("four-mib-anchors", &four_mib_anchors),
            ("four-mib-tags", &four_mib_tags),
            ("flow-maps-bomb", &flow_maps_bomb),
        ] {
            for limits in [
                StrictYamlLimits::DEFAULT,
                StrictYamlLimits::KERNEL_GENERATED,
            ] {
                assert_eq!(
                    prescan_flow_limits(payload, limits).unwrap_err().code(),
                    "yaml-node-limit-exceeded",
                    "prescan_flow_limits MUST reject `{label}` under {limits:?}"
                );
                assert_eq!(
                    parse_strict_yaml_with_limits(payload, limits)
                        .unwrap_err()
                        .code(),
                    "yaml-node-limit-exceeded",
                    "parse_strict_yaml_with_limits MUST reject `{label}` under {limits:?}"
                );
            }
        }

        // JSON-style quoted key without space after colon (`"k":[...]`) must also enter flow mode.
        let json_style = format!("\"k\":[{}]", "0,".repeat(MAX_YAML_NODES + 8));
        assert_eq!(
            parse_strict_yaml(&json_style).unwrap_err().code(),
            "yaml-node-limit-exceeded"
        );

        // Regression matrix for `#152` prescan bypass vectors: bare `\r` line breaks, BOM,
        // block-context anchors/tags/aliases, post-`]`/`}`/quote flow openings, root block-scalar
        // auto-indent dedent, flow plain-scalar apostrophes/quotes, compact sequence-mapping block
        // scalar indents, and post-comment plain-scalar termination. Call `prescan_flow_limits`
        // directly to prove O(n) pre-scan rejection BEFORE Saphyr sees the payload.
        let over_flow = format!("[{}]", "0,".repeat(MAX_YAML_NODES + 8));
        let over_flow_mid_plain_quote = format!("[a ' ,{}]", "0,".repeat(MAX_YAML_NODES + 8));
        let over_flow_mid_plain_nl_quote = format!("[a\n' ,{}]", "0,".repeat(MAX_YAML_NODES + 8));
        for (label, payload) in [
            ("bare-cr-comment", format!("#x\r{over_flow}")),
            ("bare-cr-block-header", format!("a: |\r{over_flow}")),
            ("bom-prefix", format!("\u{FEFF}{over_flow}")),
            ("block-anchor-space", format!("&a {over_flow}")),
            ("block-tag-space", format!("!t {over_flow}")),
            ("block-alias-space", format!("*a {over_flow}")),
            ("post-empty-seq", format!("[] {over_flow}")),
            ("post-empty-map", format!("{{}} {over_flow}")),
            ("post-quoted-scalar", format!("\"a\" {over_flow}")),
            ("root-block-scalar-dedent", format!("|\n  x\n{over_flow}")),
            (
                "comment-ends-plain-scalar",
                format!("note: hello # comment\n  {over_flow}"),
            ),
            ("flow-plain-scalar-apostrophe", over_flow_mid_plain_quote),
            (
                "flow-plain-scalar-nl-apostrophe",
                over_flow_mid_plain_nl_quote,
            ),
            (
                "compact-seq-map-explicit-block-indent",
                format!("- k: |2\n  sib: {over_flow}"),
            ),
            (
                "compact-seq-quoted-map-explicit-block-indent",
                format!("- \"k\": |2\n  sib: {over_flow}"),
            ),
            (
                "compact-seq-map-plain-scalar-sibling",
                format!("- k: hello\n  sib: {over_flow}"),
            ),
            ("leading-doc-end-marker", format!("...\n{over_flow}")),
            (
                "leading-doc-end-marker-comment",
                format!("... # trailing comment\n{over_flow}"),
            ),
        ] {
            assert_eq!(
                prescan_flow_limits(&payload, StrictYamlLimits::DEFAULT)
                    .unwrap_err()
                    .code(),
                "yaml-node-limit-exceeded",
                "prescan_flow_limits MUST reject `{label}` directly before Saphyr runs"
            );
            assert_eq!(
                parse_strict_yaml(&payload).unwrap_err().code(),
                "yaml-node-limit-exceeded",
                "parse_strict_yaml MUST fail closed on `{label}` with yaml-node-limit-exceeded"
            );
        }

        // Directives after BOM, bare `\r` line breaks, or reserved `%FOO` preamble directives
        // must still be caught cleanly (`M6`).
        assert_eq!(
            parse_strict_yaml("\u{FEFF}%YAML 1.1\n---\na: 1\n")
                .unwrap_err()
                .code(),
            "yaml-syntax-error"
        );
        assert_eq!(
            parse_strict_yaml("#x\r%TAG ! tag:example.org,2026:\r---\na: 1\n")
                .unwrap_err()
                .code(),
            "yaml-tag-forbidden"
        );
        assert_eq!(
            parse_strict_yaml("%FOO bar\n%YAML 1.1\n---\na: 1\n")
                .unwrap_err()
                .code(),
            "yaml-syntax-error"
        );
        assert_eq!(
            parse_strict_yaml("%FOO bar\n%TAG ! tag:example.org,2026:\n---\na: 1\n")
                .unwrap_err()
                .code(),
            "yaml-tag-forbidden"
        );
        // Leading `...` document-end markers before directives must still reject `%YAML`/`%TAG` (`M2`).
        assert_eq!(
            parse_strict_yaml("...\n%YAML 1.1\n---\na: 1\n")
                .unwrap_err()
                .code(),
            "yaml-syntax-error"
        );
        assert_eq!(
            parse_strict_yaml("... # end\n%TAG ! tag:example.org,2026:\n---\na: 1\n")
                .unwrap_err()
                .code(),
            "yaml-tag-forbidden"
        );
        // Malformed block-context `"k" :[[[[...` reports syntax error (not nesting limit, `SF2`).
        let block_bad_colon = format!("\"k\" :{}", "[".repeat(MAX_YAML_NESTING_DEPTH + 4));
        assert_eq!(
            parse_strict_yaml(&block_bad_colon).unwrap_err().code(),
            "yaml-syntax-error"
        );
    }

    #[test]
    fn flow_prescan_has_zero_false_positives_on_block_scalars_and_plain_text() {
        // A literal block scalar holding > MAX_YAML_NODES commas is ONE string scalar, not a flow
        // collection, and plain scalars with apostrophes/brackets/colons must parse cleanly.
        let mut big_flow_text = String::with_capacity(MAX_YAML_NODES * 2 + 2048);
        big_flow_text.push('[');
        for idx in 0..(MAX_YAML_NODES + 1024) {
            if idx > 0 {
                big_flow_text.push(',');
            }
            big_flow_text.push('0');
        }
        big_flow_text.push(']');

        let payload = format!(
            "reason: don't [panic] on https://example.org/a:b,c#frag\n\
             pattern: ^[a-z0-9]+$\n\
             cert: |\n  {big_flow_text}\n\
             standalone_block:\n  |\n  {big_flow_text}\n\
             explicit_indent: |2\n  {big_flow_text}\n\
             after: ok\n"
        );

        let parsed = parse_strict_yaml(&payload).unwrap();
        assert_eq!(
            parsed["reason"],
            json!("don't [panic] on https://example.org/a:b,c#frag")
        );
        assert_eq!(parsed["pattern"], json!("^[a-z0-9]+$"));
        assert_eq!(parsed["after"], json!("ok"));
        assert!(parsed["cert"].as_str().unwrap().starts_with("[0,0,0,"));
        assert!(
            parsed["standalone_block"]
                .as_str()
                .unwrap()
                .starts_with("[0,0,0,")
        );
        assert!(
            parsed["explicit_indent"]
                .as_str()
                .unwrap()
                .starts_with("[0,0,0,")
        );

        // Multi-line plain scalar whose indented continuation starts with > MAX_YAML_NESTING_DEPTH
        // `[` characters is valid YAML 1.2 plain text and must NOT falsely fail nesting checks.
        let deep_brackets = "[".repeat(MAX_YAML_NESTING_DEPTH + 4);
        let multiline_plain = format!(
            "note: hello\n  {deep_brackets}\nnext:\n  world\n  {deep_brackets}\ntail: ok\n"
        );
        let parsed_plain = parse_strict_yaml(&multiline_plain).unwrap();
        assert_eq!(
            parsed_plain["note"],
            json!(format!("hello {deep_brackets}"))
        );
        assert_eq!(
            parsed_plain["next"],
            json!(format!("world {deep_brackets}"))
        );
        assert_eq!(parsed_plain["tail"], json!("ok"));

        // Root multi-line plain scalar with column-0 continuation (`hello\n[[[[...`) is valid
        // YAML 1.2 plain text and must NOT falsely trigger `yaml-nesting-limit-exceeded`.
        let root_plain = format!("hello\n{deep_brackets}\n");
        let parsed_root = parse_strict_yaml(&root_plain).unwrap();
        assert_eq!(parsed_root, json!(format!("hello {deep_brackets}")));

        // Flow mapping with space between quoted key and `:` followed by adjacent quoted value
        // (`{"k" :"[[[[..."}`) is valid YAML 1.2 (`M4`).
        let flow_space_colon = format!("{{\"k\" :\"{deep_brackets}\"}}");
        let parsed_flow = parse_strict_yaml(&flow_space_colon).unwrap();
        assert_eq!(parsed_flow["k"], json!(deep_brackets));

        // Block scalars (`|` and `>`) whose first content line has leading spaces + tab
        // establish auto-detected indentation from that tab line (`M5`).
        let tab_literal = format!("a: |\n  \t\n    next\n  {deep_brackets}\n");
        let parsed_tab_lit = parse_strict_yaml(&tab_literal).unwrap();
        assert_eq!(
            parsed_tab_lit["a"],
            json!(format!("\t\n  next\n{deep_brackets}\n"))
        );
        let tab_folded = format!("a: >\n  \t\n    next\n  {deep_brackets}\n");
        let parsed_tab_fold = parse_strict_yaml(&tab_folded).unwrap();
        assert!(
            parsed_tab_fold["a"]
                .as_str()
                .unwrap()
                .contains(&deep_brackets)
        );

        // Leading non-ASCII whitespace before `%YAML` is a valid plain scalar, NOT a directive (`M6`).
        let nbsp_scalar = parse_strict_yaml("\u{00A0}%YAML\n").unwrap();
        assert_eq!(nbsp_scalar, json!("\u{00A0}%YAML"));

        // `--- ... [[[[...` is a valid root plain scalar after `---` (`M3a`).
        let doc_start_dots = format!("--- ... {deep_brackets}\n");
        let parsed_dots = parse_strict_yaml(&doc_start_dots).unwrap();
        assert_eq!(parsed_dots, json!(format!("... {deep_brackets}")));

        // Reserved directive argument carrying `: [[[[...` in preamble (including after `...`)
        // must not trigger a false nesting rejection (`M3b`).
        let reserved_preamble = format!("%TAG_x : {deep_brackets}\n---\na: 1\n");
        let parsed_reserved = parse_strict_yaml(&reserved_preamble).unwrap();
        assert_eq!(parsed_reserved["a"], json!(1));
        let reserved_after_end = format!("...\n%TAG_x : {deep_brackets}\n---\na: 2\n");
        let parsed_reserved_end = parse_strict_yaml(&reserved_after_end).unwrap();
        assert_eq!(parsed_reserved_end["a"], json!(2));
    }

    #[test]
    fn rejects_nested_key_span_memory_amplification_fail_closed() {
        // Craft a valid-depth (32 < 64), valid-key-length (1000 <= MAX_YAML_KEY_BYTES, also within
        // YAML 1.2's 1024-char implicit-key token limit) nested mapping prefix (~32 KiB per
        // RFC 6901 pointer) over a flow sequence (far below MAX_YAML_NODES): 600 items exceed the
        // 16 MiB default span budget (rejected under DEFAULT, admitted under KERNEL_GENERATED),
        // while ~2,100 items exceed MAX_KERNEL_GENERATED_YAML_SPAN_BYTES (64 MiB) and fail closed.
        let key_len = 1000usize;
        let key = "a".repeat(key_len);
        let levels = 32usize;
        let build_nested = |items: usize| {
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
            yaml
        };

        let mid_items = 600usize;
        let approx_mid_bytes = mid_items * (levels * (key_len + 1) + SPAN_ENTRY_OVERHEAD_BYTES);
        assert!(approx_mid_bytes > MAX_YAML_SPAN_BYTES);
        assert!(approx_mid_bytes < MAX_KERNEL_GENERATED_YAML_SPAN_BYTES);
        let mid_budget = build_nested(mid_items);

        let default_err = parse_strict_yaml(&mid_budget).unwrap_err();
        assert_eq!(default_err.code(), "yaml-span-bytes-limit-exceeded");
        let default_detail = format!(
            "YAML document exceeds maximum pointer span memory budget of {MAX_YAML_SPAN_BYTES} bytes"
        );
        assert!(matches!(
            default_err,
            ModelError::StrictYaml {
                kind: StrictYamlErrorKind::SpanBytesLimitExceeded,
                ref detail,
                ..
            } if detail == &default_detail
        ));

        parse_strict_yaml_with_spans_and_limits(&mid_budget, StrictYamlLimits::KERNEL_GENERATED)
            .unwrap();

        let over_items = (MAX_KERNEL_GENERATED_YAML_SPAN_BYTES / (levels * (key_len + 1))) + 32;
        let over_budget = build_nested(over_items);
        let kernel_err =
            parse_strict_yaml_with_limits(&over_budget, StrictYamlLimits::KERNEL_GENERATED)
                .unwrap_err();
        assert_eq!(kernel_err.code(), "yaml-span-bytes-limit-exceeded");
        let kernel_detail = format!(
            "YAML document exceeds maximum pointer span memory budget of {MAX_KERNEL_GENERATED_YAML_SPAN_BYTES} bytes"
        );
        assert!(matches!(
            kernel_err,
            ModelError::StrictYaml {
                kind: StrictYamlErrorKind::SpanBytesLimitExceeded,
                ref detail,
                ..
            } if detail == &kernel_detail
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
