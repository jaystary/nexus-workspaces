//! Offline `check` subcommand skeleton (`SPEC.md` section 14, part 4; `WS4a` / `WS4b`).
//!
//! Feature: WS4a
//!
//! Runs completely offline with zero network I/O. In `WS4a` it validates that both `--base` and
//! `--head` directories exist, refuses symlinks inside checked declaration trees, caps declaration
//! file sizes, skips hidden dot-directories (e.g. `.git`, `.github`), and parses all YAML
//! declarations through the strict-YAML subset reader (`SPEC.md` D20), emitting deterministic JSON
//! or sanitized text output ready for `WS4b` schema and cross-Stream rules.

use core::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use workspace_model::error::ModelError;
use workspace_model::strict_yaml::parse_strict_yaml;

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

/// Which declaration tree produced a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TreeSide {
    Base,
    Head,
}

/// Structured diagnostic entry emitted by `workspace-controller check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckFinding {
    pub code: String,
    pub side: TreeSide,
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub message: String,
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

    let mut findings = Vec::new();
    let base_files_checked = check_tree(&args.base, TreeSide::Base, &mut findings)?;
    let head_files_checked = check_tree(&args.head, TreeSide::Head, &mut findings)?;

    findings.sort_by(|a, b| {
        (a.side, &a.path, a.line, a.column, &a.code)
            .cmp(&(b.side, &b.path, b.line, b.column, &b.code))
    });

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
                writeln!(
                    writer,
                    "[{}] {:?} {}:{}:{} {}",
                    finding.code,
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

fn rel_posix_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn check_tree(
    root: &Path,
    side: TreeSide,
    findings: &mut Vec<CheckFinding>,
) -> Result<usize, ControllerError> {
    let files = collect_yaml_files(root, side, findings)?;
    let mut checked = 0usize;

    for file in files {
        let rel = rel_posix_path(root, &file);
        let meta = match fs::symlink_metadata(&file) {
            Ok(meta) => meta,
            Err(err) => {
                findings.push(CheckFinding {
                    code: "declaration-unreadable".to_owned(),
                    side,
                    path: rel,
                    line: 1,
                    column: 1,
                    message: format!("failed to inspect declaration file ({})", err.kind()),
                });
                continue;
            }
        };

        if meta.len() > MAX_DECLARATION_FILE_BYTES {
            findings.push(CheckFinding {
                code: "declaration-too-large".to_owned(),
                side,
                path: rel,
                line: 1,
                column: 1,
                message: format!(
                    "declaration file exceeds maximum size of {MAX_DECLARATION_FILE_BYTES} bytes"
                ),
            });
            continue;
        }

        let content = match fs::read_to_string(&file) {
            Ok(text) => text,
            Err(err) => {
                findings.push(CheckFinding {
                    code: "declaration-unreadable".to_owned(),
                    side,
                    path: rel,
                    line: 1,
                    column: 1,
                    message: format!("failed to read UTF-8 declaration file ({})", err.kind()),
                });
                continue;
            }
        };

        checked = checked.saturating_add(1);

        if let Err(err) = parse_strict_yaml(&content) {
            let (line, column) = match &err {
                ModelError::StrictYaml { line, column, .. } => (*line, *column),
                _ => (1, 1),
            };
            findings.push(CheckFinding {
                code: err.code().to_owned(),
                side,
                path: rel,
                line,
                column,
                message: err.to_string(),
            });
        }
    }

    Ok(checked)
}

fn collect_yaml_files(
    root: &Path,
    side: TreeSide,
    findings: &mut Vec<CheckFinding>,
) -> Result<Vec<PathBuf>, ControllerError> {
    let mut stack = vec![root.to_path_buf()];
    let mut out = Vec::new();

    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).map_err(|_| ControllerError::Io {
            context: "listing declaration directory",
        })?;
        let mut children = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|_| ControllerError::Io {
                context: "reading directory entry",
            })?;
            let path = entry.path();
            let file_name = entry.file_name();
            let is_hidden = file_name.to_str().is_some_and(|name| name.starts_with('.'));
            let file_type = entry.file_type().map_err(|_| ControllerError::Io {
                context: "reading file type",
            })?;
            children.push((path, is_hidden, file_type));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));

        for (path, is_hidden, file_type) in children {
            if is_hidden {
                // Skip VCS and CI metadata directories such as `.git` and `.github`.
                continue;
            }
            if file_type.is_symlink() {
                findings.push(CheckFinding {
                    code: "declaration-symlink-forbidden".to_owned(),
                    side,
                    path: rel_posix_path(root, &path),
                    line: 1,
                    column: 1,
                    message: "symlinks are forbidden inside declaration trees".to_owned(),
                });
                continue;
            }
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() && is_yaml_file(&path) {
                out.push(path);
            }
        }
    }

    out.sort();
    Ok(out)
}

fn is_yaml_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|ext| ext.to_str()),
        Some("yaml" | "yml")
    )
}
