//! Offline `check` subcommand skeleton (`SPEC.md` section 14, part 4; `WS4a` / `WS4b`).
//!
//! Feature: WS4a
//!
//! Runs completely offline with zero network I/O. In `WS4a` it validates that both `--base` and
//! `--head` directories exist and parses all YAML declarations through the strict-YAML subset
//! reader (`SPEC.md` D20), emitting deterministic JSON or human-readable output ready for `WS4b`
//! schema and cross-Stream rules.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use workspace_model::error::ModelError;
use workspace_model::strict_yaml::parse_strict_yaml;

use crate::cli::{CheckArgs, OutputFormat};
use crate::error::ControllerError;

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
    pub status: String,
    pub base_files_checked: usize,
    pub head_files_checked: usize,
    pub findings: Vec<CheckFinding>,
}

impl CheckReport {
    /// Returns `true` when zero findings were recorded.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.findings.is_empty()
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
        "ok".to_owned()
    } else {
        "failed".to_owned()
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
                writeln!(
                    writer,
                    "[{}] {:?} {}:{}:{} {}",
                    finding.code,
                    finding.side,
                    finding.path,
                    finding.line,
                    finding.column,
                    finding.message
                )
                .map_err(|_| ControllerError::Io {
                    context: "writing check finding",
                })?;
            }
        }
    }
    Ok(())
}

fn ensure_dir(path: &Path, label: &'static str) -> Result<(), ControllerError> {
    match fs::metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(()),
        _ => Err(ControllerError::DirectoryNotFound { label }),
    }
}

fn check_tree(
    root: &Path,
    side: TreeSide,
    findings: &mut Vec<CheckFinding>,
) -> Result<usize, ControllerError> {
    let files = collect_yaml_files(root)?;
    let mut checked = 0usize;

    for file in files {
        let rel = file
            .strip_prefix(root)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");

        let content = fs::read_to_string(&file).map_err(|_| ControllerError::Io {
            context: "reading YAML declaration file",
        })?;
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

fn collect_yaml_files(root: &Path) -> Result<Vec<PathBuf>, ControllerError> {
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
            let file_type = entry.file_type().map_err(|_| ControllerError::Io {
                context: "reading file type",
            })?;
            if file_type.is_symlink() {
                continue;
            }
            children.push((entry.path(), file_type.is_dir(), file_type.is_file()));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));

        for (path, is_dir, is_file) in children {
            if is_dir {
                stack.push(path);
            } else if is_file && is_yaml_file(&path) {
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
