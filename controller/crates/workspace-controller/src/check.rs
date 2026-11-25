//! Offline `check` subcommand (`SPEC.md` §§4.1–4.3, 4.6, 5.7, 8.4, 10.3, 12, 14 part 4; `WS4a`, `WS4b`, `WS-ENT-2`).
//!
//! Feature: WS4a, WS4b, WS-ENT-2
//!
//! Runs completely offline with zero Kubernetes client, async runtime, or network I/O. Validates
//! strict-YAML syntax (`D20`), Draft 2020-12 schema invariants (`WS1b`), W2 enterprise/kernel
//! values slot guards (`SPEC.md` §8.4), and all single-file, cross-Stream, and base-vs-head PR
//! diff rules (`W2`, `W6`, `W10`, `W15`, `W21`, `W31`, `W34`, `W35`, `W36`, `W38`, `W40`, `U18`),
//! emitting deterministic JSON or sanitized text reports.

use core::fmt;
use std::fs::{self, File};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use workspace_model::declarations::{
    validate_installation_value, validate_stream_value, validate_tombstones_value,
};
use workspace_model::enterprise::{
    KERNEL_GENERATED_FILENAME, validate_enterprise_binding_value, validate_kernel_generated_value,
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
            let content = read_bounded_regular_file(path, MAX_DECLARATION_FILE_BYTES, false)
                .map_err(|kind| match kind {
                    BoundedReadError::NotFound => ControllerError::U18MatrixFileNotFound,
                    BoundedReadError::TooLarge => ControllerError::Io {
                        context: "reading U18 compatibility matrix file (exceeds 1 MiB limit)",
                    },
                    BoundedReadError::Symlink | BoundedReadError::NotRegularFile => {
                        ControllerError::Io {
                            context: "reading U18 compatibility matrix file (must be a regular file)",
                        }
                    }
                    BoundedReadError::Io(_) => ControllerError::Io {
                        context: "reading U18 compatibility matrix file",
                    },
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
            match name.as_ref() {
                "installation.yaml" => set.has_installation_file = true,
                "tombstones.yaml" => set.has_tombstones_file = true,
                "enterprise" => set.has_enterprise_entries = true,
                "kernel" => set.has_kernel_entries = true,
                _ => set.has_unknown_root_entries = true,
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
                set.has_unknown_root_entries = true;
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
                    set.has_unknown_root_entries = true;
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
            "enterprise" => {
                set.has_enterprise_entries = true;
                if !file_type.is_dir() {
                    findings.push(CheckFinding::new(
                        "unexpected-enterprise-entry",
                        side,
                        "enterprise",
                        1,
                        1,
                        "W6",
                        "`enterprise` must be a directory containing at most one `<enterprise>.yaml` file (`SPEC.md` §8.4)",
                    ));
                    continue;
                }
                load_enterprise_dir(&path, side, &mut set, &mut checked, findings)?;
            }
            "kernel" => {
                set.has_kernel_entries = true;
                if !file_type.is_dir() {
                    findings.push(CheckFinding::new(
                        "unexpected-kernel-entry",
                        side,
                        "kernel",
                        1,
                        1,
                        "W6",
                        "`kernel` must be a directory containing strictly `kernel/enterprise.generated.yaml` (`SPEC.md` §8.4)",
                    ));
                    continue;
                }
                load_kernel_dir(&path, side, &mut set, &mut checked, findings)?;
            }
            _ => {
                set.has_unknown_root_entries = true;
                findings.push(CheckFinding::new(
                    "unexpected-root-entry",
                    side,
                    name.as_ref(),
                    1,
                    1,
                    "W6",
                    format!(
                        "unexpected root entry `{name}`; declaration repository admits only `installation.yaml`, `tombstones.yaml`, `streams/`, and (when `installation.core` is present) `enterprise/` and `kernel/` (`SPEC.md` §§4.1, 8.4)"
                    ),
                ));
            }
        }
    }

    Ok((set, checked))
}

fn load_enterprise_dir(
    enterprise_dir: &Path,
    side: TreeSide,
    set: &mut DeclarationSet,
    checked: &mut usize,
    findings: &mut Vec<CheckFinding>,
) -> Result<(), ControllerError> {
    let entries = fs::read_dir(enterprise_dir).map_err(|_| ControllerError::Io {
        context: "listing enterprise declaration directory",
    })?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| ControllerError::Io {
            context: "reading enterprise directory entry",
        })?;
        let file_name = entry.file_name();
        let path = entry.path();
        let file_type = entry.file_type().map_err(|_| ControllerError::Io {
            context: "reading enterprise entry file type",
        })?;
        children.push((file_name, path, file_type));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));

    if children.is_empty() {
        findings.push(CheckFinding::new(
            "empty-enterprise-directory",
            side,
            "enterprise",
            1,
            1,
            "W6",
            "`enterprise/` must not be empty; omit the directory until an `enterprise/<enterprise>.yaml` binding is declared (`SPEC.md` §8.4)",
        ));
        return Ok(());
    }

    let mut yaml_files_seen = 0usize;
    for (os_name, path, file_type) in children {
        let name = os_name.to_string_lossy();
        let rel = format!("enterprise/{name}");
        if file_type.is_symlink() {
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
        if name.starts_with('.') {
            findings.push(CheckFinding::new(
                "invalid-enterprise-filename",
                side,
                rel,
                1,
                1,
                "W6",
                "dot-prefixed entries are forbidden inside `enterprise/` (`SPEC.md` §8.4)",
            ));
            continue;
        }
        if file_type.is_dir() || !file_type.is_file() {
            findings.push(CheckFinding::new(
                "unexpected-enterprise-entry",
                side,
                rel,
                1,
                1,
                "W6",
                "`enterprise/` admits only a direct regular `<enterprise>.yaml` file, not subdirectories or special files (`SPEC.md` §8.4)",
            ));
            continue;
        }
        let Some(stem) = name.strip_suffix(".yaml") else {
            findings.push(CheckFinding::new(
                "invalid-enterprise-filename",
                side,
                rel,
                1,
                1,
                "W6",
                "files in `enterprise/` must use the `.yaml` extension (`SPEC.md` §8.4)",
            ));
            continue;
        };

        yaml_files_seen = yaml_files_seen.saturating_add(1);
        if yaml_files_seen > 1 {
            findings.push(CheckFinding::new(
                "multiple-enterprise-files",
                side,
                rel,
                1,
                1,
                "W6",
                "at most one `enterprise/<enterprise>.yaml` file is admitted (`SPEC.md` §8.4)",
            ));
            continue;
        }

        if let Some((value, spans)) = read_and_parse_strict(&path, &rel, side, checked, findings) {
            let (doc, schema_findings) =
                validate_enterprise_binding_value(stem, &value, &spans, &rel, side);
            findings.extend(schema_findings);
            if let Some(doc) = doc {
                set.enterprise = Some(LoadedDoc {
                    path: rel,
                    doc,
                    spans,
                });
            }
        }
    }

    Ok(())
}

fn load_kernel_dir(
    kernel_dir: &Path,
    side: TreeSide,
    set: &mut DeclarationSet,
    checked: &mut usize,
    findings: &mut Vec<CheckFinding>,
) -> Result<(), ControllerError> {
    let entries = fs::read_dir(kernel_dir).map_err(|_| ControllerError::Io {
        context: "listing kernel declaration directory",
    })?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| ControllerError::Io {
            context: "reading kernel directory entry",
        })?;
        let file_name = entry.file_name();
        let path = entry.path();
        let file_type = entry.file_type().map_err(|_| ControllerError::Io {
            context: "reading kernel entry file type",
        })?;
        children.push((file_name, path, file_type));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));

    if children.is_empty() {
        findings.push(CheckFinding::new(
            "empty-kernel-directory",
            side,
            "kernel",
            1,
            1,
            "W6",
            "`kernel/` must not be empty; omit the directory until `kernel/enterprise.generated.yaml` is declared (`SPEC.md` §8.4)",
        ));
        return Ok(());
    }

    for (os_name, path, file_type) in children {
        let name = os_name.to_string_lossy();
        let rel = format!("kernel/{name}");
        if file_type.is_symlink() {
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
        if name.starts_with('.') {
            findings.push(CheckFinding::new(
                "unexpected-kernel-entry",
                side,
                rel,
                1,
                1,
                "W6",
                "dot-prefixed entries are forbidden inside `kernel/` (`SPEC.md` §8.4)",
            ));
            continue;
        }
        if file_type.is_dir() || !file_type.is_file() {
            findings.push(CheckFinding::new(
                "unexpected-kernel-entry",
                side,
                rel,
                1,
                1,
                "W6",
                "`kernel/` admits strictly the regular file `kernel/enterprise.generated.yaml` (`SPEC.md` §8.4)",
            ));
            continue;
        }
        if name.as_ref() != KERNEL_GENERATED_FILENAME {
            let msg = if name.as_ref() == "values.yaml" {
                "`kernel/values.yaml` is forbidden in the declaration repository; only `kernel/enterprise.generated.yaml` is admitted (`SPEC.md` §8.4, `W6`)"
            } else {
                "`kernel/` admits strictly `kernel/enterprise.generated.yaml` (`SPEC.md` §8.4, `W6`)"
            };
            findings.push(CheckFinding::new(
                "unexpected-kernel-entry",
                side,
                rel,
                1,
                1,
                "W6",
                msg,
            ));
            continue;
        }

        if let Some((value, spans)) = read_and_parse_strict(&path, &rel, side, checked, findings) {
            let (doc, schema_findings) =
                validate_kernel_generated_value(&value, &spans, &rel, side);
            findings.extend(schema_findings);
            if let Some(doc) = doc {
                set.kernel_generated = Some(LoadedDoc {
                    path: rel,
                    doc,
                    spans,
                });
            }
        }
    }

    Ok(())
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
        if name.starts_with('.') {
            // Never skip dotfiles inside `streams/`: Go `filepath.Match` globs (`streams/*.yaml`)
            // match leading dots, so silently ignoring dotfiles would let an unchecked Stream file
            // pass `check` and reach delivery (`SPEC.md` §4.1).
            if let Some(stem) = name.strip_suffix(".yaml") {
                set.present_stream_stems.insert(stem.to_owned());
            }
            findings.push(CheckFinding::new(
                "invalid-stream-filename",
                side,
                rel,
                1,
                1,
                "W2",
                "dot-prefixed entries are forbidden inside `streams/` (`SPEC.md` §4.1)",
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

enum BoundedReadError {
    NotFound,
    Symlink,
    NotRegularFile,
    TooLarge,
    Io(std::io::ErrorKind),
}

/// Reads a regular UTF-8 file up to `max_bytes` without blocking on FIFOs or following swapped
/// symlinks (verified via `fstat` and Unix `(dev, ino)` identity match after opening).
fn read_bounded_regular_file(
    path: &Path,
    max_bytes: u64,
    reject_symlinks: bool,
) -> Result<String, BoundedReadError> {
    let pre_meta = if reject_symlinks {
        fs::symlink_metadata(path)
    } else {
        fs::metadata(path)
    }
    .map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            BoundedReadError::NotFound
        } else {
            BoundedReadError::Io(err.kind())
        }
    })?;

    if reject_symlinks && pre_meta.file_type().is_symlink() {
        return Err(BoundedReadError::Symlink);
    }
    if !pre_meta.file_type().is_file() {
        return Err(BoundedReadError::NotRegularFile);
    }
    if pre_meta.len() > max_bytes {
        return Err(BoundedReadError::TooLarge);
    }

    let file = File::open(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            BoundedReadError::NotFound
        } else {
            BoundedReadError::Io(err.kind())
        }
    })?;
    let fd_meta = file
        .metadata()
        .map_err(|err| BoundedReadError::Io(err.kind()))?;
    if !fd_meta.file_type().is_file() {
        return Err(BoundedReadError::NotRegularFile);
    }
    #[cfg(unix)]
    if reject_symlinks && (pre_meta.dev() != fd_meta.dev() || pre_meta.ino() != fd_meta.ino()) {
        return Err(BoundedReadError::Symlink);
    }
    if fd_meta.len() > max_bytes {
        return Err(BoundedReadError::TooLarge);
    }

    let mut content = String::new();
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_string(&mut content)
        .map_err(|err| BoundedReadError::Io(err.kind()))?;
    if content.len() as u64 > max_bytes {
        return Err(BoundedReadError::TooLarge);
    }
    Ok(content)
}

fn read_and_parse_strict(
    path: &Path,
    rel: &str,
    side: TreeSide,
    checked: &mut usize,
    findings: &mut Vec<CheckFinding>,
) -> Option<(serde_json::Value, SpanMap)> {
    let content = match read_bounded_regular_file(path, MAX_DECLARATION_FILE_BYTES, true) {
        Ok(text) => text,
        Err(BoundedReadError::Symlink) => {
            findings.push(CheckFinding::new(
                "declaration-symlink-forbidden",
                side,
                rel,
                1,
                1,
                "D20",
                "symlinks are forbidden inside declaration trees",
            ));
            return None;
        }
        Err(BoundedReadError::TooLarge) => {
            findings.push(CheckFinding::new(
                "declaration-too-large",
                side,
                rel,
                1,
                1,
                "D20",
                format!(
                    "declaration file exceeds maximum size of {MAX_DECLARATION_FILE_BYTES} bytes"
                ),
            ));
            return None;
        }
        Err(BoundedReadError::NotRegularFile) => {
            findings.push(CheckFinding::new(
                "declaration-unreadable",
                side,
                rel,
                1,
                1,
                "D20",
                "declaration path must be a regular file",
            ));
            return None;
        }
        Err(BoundedReadError::NotFound) => {
            findings.push(CheckFinding::new(
                "declaration-unreadable",
                side,
                rel,
                1,
                1,
                "D20",
                "declaration file disappeared before reading",
            ));
            return None;
        }
        Err(BoundedReadError::Io(kind)) => {
            findings.push(CheckFinding::new(
                "declaration-unreadable",
                side,
                rel,
                1,
                1,
                "D20",
                format!("failed to read UTF-8 declaration file ({kind})"),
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
