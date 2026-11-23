//! Offline `check` subcommand (`SPEC.md` §§4.1–4.3, 4.6, 5.7, 10.3, 12, 14 part 4; `WS4a`, `WS4b`).
//!
//! Feature: WS4a, WS4b
//!
//! Runs completely offline with zero Kubernetes client, async runtime, or network I/O. Validates
//! strict-YAML syntax (`D20`), Draft 2020-12 schema invariants (`WS1b`), and all single-file,
//! cross-Stream, and base-vs-head PR diff rules (`W2`, `W10`, `W15`, `W21`, `W31`, `W34`, `W35`,
//! `W36`, `W38`, `W40`, `U18`), emitting deterministic JSON or sanitized text reports.

use core::fmt;
use std::fs;
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};
use workspace_model::declarations::{
    validate_installation_value, validate_stream_value, validate_tombstones_value,
};
use workspace_model::error::ModelError;
use workspace_model::quantities::parse_k8s_minor;
use workspace_model::strict_yaml::{SpanMap, parse_strict_yaml_with_spans};
use workspace_model::u18::U18Matrix;
use workspace_model::validate::{
    DeclarationSet, LoadedDoc, StreamEntry, ValidationOptions, sort_findings,
    validate_declaration_pr,
};

pub use workspace_model::declarations::{TreeSide, ValidationFinding as CheckFinding};

use crate::cli::{CheckArgs, OutputFormat};
use crate::error::ControllerError;

/// Maximum permitted size of a single declaration YAML file (1 MiB).
pub const MAX_DECLARATION_FILE_BYTES: u64 = 1024 * 1024;

/// Typed overall outcome of `workspace-controller check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Failed,
}

impl CheckStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for CheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured top-level report returned by `workspace-controller check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    pub status: CheckStatus,
    pub base_files_checked: usize,
    pub head_files_checked: usize,
    pub findings: Vec<CheckFinding>,
}

impl CheckReport {
    /// Returns `true` when zero findings were recorded.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.status == CheckStatus::Ok && self.findings.is_empty()
    }
}

/// Executes the offline declaration check over `args.base` and `args.head`.
pub fn run_check(args: &CheckArgs) -> Result<CheckReport, ControllerError> {
    ensure_dir(&args.base, "base")?;
    ensure_dir(&args.head, "head")?;

    let u18_matrix = match args.u18_matrix.as_deref() {
        Some(path) => {
            let meta = fs::metadata(path).map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    ControllerError::U18MatrixFileNotFound
                } else {
                    ControllerError::Io {
                        context: "inspecting U18 compatibility matrix file",
                    }
                }
            })?;
            if meta.len() > MAX_DECLARATION_FILE_BYTES {
                return Err(ControllerError::Io {
                    context: "reading U18 compatibility matrix file (exceeds 1 MiB limit)",
                });
            }
            let content = fs::read_to_string(path).map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    ControllerError::U18MatrixFileNotFound
                } else {
                    ControllerError::Io {
                        context: "reading U18 compatibility matrix file",
                    }
                }
            })?;
            U18Matrix::from_strict_yaml(&content)?
        }
        None => U18Matrix::default_pins(),
    };

    let host_k8s_minor = match args.host_k8s_minor.as_deref() {
        Some(raw) => Some(parse_k8s_minor(raw).map_err(|_| ControllerError::InvalidHostK8sMinor)?),
        None => None,
    };

    let mut findings = Vec::new();
    let (base_set, base_files_checked) = load_tree(&args.base, TreeSide::Base, &mut findings)?;
    let (head_set, head_files_checked) = load_tree(&args.head, TreeSide::Head, &mut findings)?;

    let opts = ValidationOptions {
        u18_matrix,
        host_k8s_minor,
    };
    let cross_findings = validate_declaration_pr(&base_set, &head_set, &opts);
    findings.extend(cross_findings);

    sort_findings(&mut findings);

    let status = if findings.is_empty() {
        CheckStatus::Ok
    } else {
        CheckStatus::Failed
    };

    Ok(CheckReport {
        status,
        base_files_checked,
        head_files_checked,
        findings,
    })
}

/// Serializes `report` in the requested format into `writer`.
pub fn write_report<W: Write>(
    report: &CheckReport,
    format: OutputFormat,
    writer: &mut W,
) -> Result<(), ControllerError> {
    match format {
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *writer, report).map_err(|_| {
                ControllerError::Io {
                    context: "serializing check report as JSON",
                }
            })?;
            writer.write_all(b"\n").map_err(|_| ControllerError::Io {
                context: "writing trailing newline to check output",
            })?;
        }
        OutputFormat::Text => {
            writeln!(
                writer,
                "status={} base_files={} head_files={} findings={}",
                report.status,
                report.base_files_checked,
                report.head_files_checked,
                report.findings.len()
            )
            .map_err(|_| ControllerError::Io {
                context: "writing check summary",
            })?;
            for finding in &report.findings {
                let safe_path = sanitize_text_line(&finding.path);
                let safe_message = sanitize_text_line(&finding.message);
                let safe_rule = sanitize_text_line(&finding.rule_ref);
                writeln!(
                    writer,
                    "[{} {}] {:?} {}:{}:{} {}",
                    finding.code,
                    safe_rule,
                    finding.side,
                    safe_path,
                    finding.line,
                    finding.column,
                    safe_message
                )
                .map_err(|_| ControllerError::Io {
                    context: "writing check finding",
                })?;
            }
        }
    }
    Ok(())
}

/// Escapes ASCII control characters (including `\n`, `\r`, and ANSI `\x1b`) in text output so
/// untrusted declaration paths or keys cannot forge output lines or terminal escape sequences.
fn sanitize_text_line(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_control() {
            for escaped in ch.escape_default() {
                out.push(escaped);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn ensure_dir(path: &Path, label: &'static str) -> Result<(), ControllerError> {
    match fs::metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(()),
        _ => Err(ControllerError::DirectoryNotFound { label }),
    }
}

fn load_tree(
    root: &Path,
    side: TreeSide,
    findings: &mut Vec<CheckFinding>,
) -> Result<(DeclarationSet, usize), ControllerError> {
    let mut set = DeclarationSet::default();
    let mut checked = 0usize;

    let entries = fs::read_dir(root).map_err(|_| ControllerError::Io {
        context: "listing declaration directory",
    })?;
    let mut root_children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| ControllerError::Io {
            context: "reading declaration directory entry",
        })?;
        let file_name = entry.file_name();
        let path = entry.path();
        let file_type = entry.file_type().map_err(|_| ControllerError::Io {
            context: "reading declaration entry file type",
        })?;
        root_children.push((file_name, path, file_type));
    }
    root_children.sort_by(|a, b| a.0.cmp(&b.0));

    for (os_name, path, file_type) in root_children {
        let name = os_name.to_string_lossy();
        if name.starts_with('.') {
            // Skip VCS and CI metadata directories/files such as `.git` and `.github`.
            continue;
        }
        if file_type.is_symlink() {
            if name == "installation.yaml" {
                set.has_installation_file = true;
            } else if name == "tombstones.yaml" {
                set.has_tombstones_file = true;
            }
            findings.push(CheckFinding::new(
                "declaration-symlink-forbidden",
                side,
                name.as_ref(),
                1,
                1,
                "D20",
                "symlinks are forbidden inside declaration trees",
            ));
            continue;
        }

        match name.as_ref() {
            "installation.yaml" => {
                set.has_installation_file = true;
                if !file_type.is_file() {
                    findings.push(CheckFinding::new(
                        "unexpected-declaration-file",
                        side,
                        "installation.yaml",
                        1,
                        1,
                        "W1",
                        "`installation.yaml` must be a regular file",
                    ));
                    continue;
                }
                if let Some((value, spans)) =
                    read_and_parse_strict(&path, "installation.yaml", side, &mut checked, findings)
                {
                    let (doc, schema_findings) =
                        validate_installation_value(&value, &spans, "installation.yaml", side);
                    findings.extend(schema_findings);
                    if let Some(doc) = doc {
                        set.installation = Some(LoadedDoc {
                            path: "installation.yaml".to_owned(),
                            doc,
                            spans,
                        });
                    }
                }
            }
            "tombstones.yaml" => {
                set.has_tombstones_file = true;
                if !file_type.is_file() {
                    findings.push(CheckFinding::new(
                        "unexpected-declaration-file",
                        side,
                        "tombstones.yaml",
                        1,
                        1,
                        "W2",
                        "`tombstones.yaml` must be a regular file",
                    ));
                    continue;
                }
                if let Some((value, spans)) =
                    read_and_parse_strict(&path, "tombstones.yaml", side, &mut checked, findings)
                {
                    let (doc, schema_findings) =
                        validate_tombstones_value(&value, &spans, "tombstones.yaml", side);
                    findings.extend(schema_findings);
                    if let Some(doc) = doc {
                        set.tombstones = Some(LoadedDoc {
                            path: "tombstones.yaml".to_owned(),
                            doc,
                            spans,
                        });
                    }
                }
            }
            "installation.yml" | "tombstones.yml" => {
                findings.push(CheckFinding::new(
                    "unexpected-declaration-file",
                    side,
                    name.as_ref(),
                    1,
                    1,
                    "W1",
                    format!(
                        "`{name}` uses `.yml`; declaration files must use `.yaml` (`SPEC.md` §4.1)"
                    ),
                ));
            }
            "streams" => {
                if !file_type.is_dir() {
                    findings.push(CheckFinding::new(
                        "unexpected-declaration-file",
                        side,
                        "streams",
                        1,
                        1,
                        "W2",
                        "`streams` must be a directory containing `<name>.yaml` files",
                    ));
                    continue;
                }
                load_streams_dir(&path, side, &mut set, &mut checked, findings)?;
            }
            _ => {
                // Non-declaration files or sibling directories (e.g. README.md, contracts/) are
                // outside the declaration set defined in SPEC.md §4.1.
            }
        }
    }

    Ok((set, checked))
}

fn load_streams_dir(
    streams_dir: &Path,
    side: TreeSide,
    set: &mut DeclarationSet,
    checked: &mut usize,
    findings: &mut Vec<CheckFinding>,
) -> Result<(), ControllerError> {
    let entries = fs::read_dir(streams_dir).map_err(|_| ControllerError::Io {
        context: "listing streams declaration directory",
    })?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| ControllerError::Io {
            context: "reading streams directory entry",
        })?;
        let file_name = entry.file_name();
        let path = entry.path();
        let file_type = entry.file_type().map_err(|_| ControllerError::Io {
            context: "reading streams entry file type",
        })?;
        children.push((file_name, path, file_type));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));

    for (os_name, path, file_type) in children {
        let name = os_name.to_string_lossy();
        if name.starts_with('.') {
            continue;
        }
        let rel = format!("streams/{name}");
        if file_type.is_symlink() {
            if let Some(stem) = name.strip_suffix(".yaml") {
                set.present_stream_stems.insert(stem.to_owned());
            }
            findings.push(CheckFinding::new(
                "declaration-symlink-forbidden",
                side,
                rel,
                1,
                1,
                "D20",
                "symlinks are forbidden inside declaration trees",
            ));
            continue;
        }
        if file_type.is_dir() {
            findings.push(CheckFinding::new(
                "unexpected-stream-entry",
                side,
                rel,
                1,
                1,
                "W2",
                "Stream declarations must be direct `streams/<name>.yaml` files, not subdirectories",
            ));
            continue;
        }
        if !file_type.is_file() {
            findings.push(CheckFinding::new(
                "unexpected-stream-entry",
                side,
                rel,
                1,
                1,
                "W2",
                "Stream entry must be a regular `.yaml` file",
            ));
            continue;
        }
        let Some(stem) = name.strip_suffix(".yaml") else {
            findings.push(CheckFinding::new(
                "invalid-stream-filename",
                side,
                rel,
                1,
                1,
                "W2",
                "files in `streams/` must use the `.yaml` extension (`SPEC.md` §§4.1, 4.4)",
            ));
            continue;
        };
        set.present_stream_stems.insert(stem.to_owned());

        if let Some((value, spans)) = read_and_parse_strict(&path, &rel, side, checked, findings) {
            let (doc, schema_findings) = validate_stream_value(&value, &spans, &rel, side);
            findings.extend(schema_findings);
            if let Some(doc) = doc {
                set.streams.push(StreamEntry {
                    file_stem: stem.to_owned(),
                    loaded: LoadedDoc {
                        path: rel,
                        doc,
                        spans,
                    },
                });
            }
        }
    }

    Ok(())
}

fn read_and_parse_strict(
    path: &Path,
    rel: &str,
    side: TreeSide,
    checked: &mut usize,
    findings: &mut Vec<CheckFinding>,
) -> Option<(serde_json::Value, SpanMap)> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) => {
            findings.push(CheckFinding::new(
                "declaration-unreadable",
                side,
                rel,
                1,
                1,
                "D20",
                format!("failed to inspect declaration file ({})", err.kind()),
            ));
            return None;
        }
    };

    if meta.len() > MAX_DECLARATION_FILE_BYTES {
        findings.push(CheckFinding::new(
            "declaration-too-large",
            side,
            rel,
            1,
            1,
            "D20",
            format!("declaration file exceeds maximum size of {MAX_DECLARATION_FILE_BYTES} bytes"),
        ));
        return None;
    }

    let content = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) => {
            findings.push(CheckFinding::new(
                "declaration-unreadable",
                side,
                rel,
                1,
                1,
                "D20",
                format!("failed to read UTF-8 declaration file ({})", err.kind()),
            ));
            return None;
        }
    };

    *checked = checked.saturating_add(1);

    match parse_strict_yaml_with_spans(&content) {
        Ok(parsed) => Some(parsed),
        Err(err) => {
            let (line, column) = match &err {
                ModelError::StrictYaml { line, column, .. } => (*line, *column),
                _ => (1, 1),
            };
            findings.push(CheckFinding::new(
                err.code(),
                side,
                rel,
                line,
                column,
                "D20",
                err.to_string(),
            ));
            None
        }
    }
}
