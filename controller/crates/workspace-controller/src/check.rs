//! Offline `check` subcommand (`SPEC.md` §§4.1–4.3, 4.6, 5.7, 8.4, 8.5, 10.3, 12, 14 part 4; `WS4a`, `WS4b`, `WS-ENT-2`, `WS-ENT-1`).
//!
//! Feature: WS4a, WS4b, WS-ENT-2, WS-ENT-1, WS-COST-6
//!
//! Runs completely offline with zero Kubernetes client, async runtime, or network I/O. Validates
//! strict-YAML syntax (`D20`), Draft 2020-12 schema invariants (`WS1b`), W2 enterprise/kernel
//! values slot guards (`SPEC.md` §8.4), W1 binding-adapter runtime declarations (`SPEC.md` §8.5),
//! and all single-file, cross-Stream, and base-vs-head PR diff rules (`W2`, `W6`, `W10`, `W15`,
//! `W21`, `W31`, `W34`, `W35`, `W36`, `W38`, `W40`, `U18`), emitting deterministic JSON or
//! sanitized text reports.

use core::fmt;
use std::fs::{self, File};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use ed25519_dalek::VerifyingKey as DalekVerifyingKey;
use serde::{Deserialize, Serialize};
use workspace_model::adapter::{
    ADAPTER_BINDING_FILENAME, ADAPTER_KEYS_FILENAME, ADAPTER_YAML_FILENAME, AdapterKeysFile,
    MAX_ADAPTER_KEYS_FILE_BYTES, validate_adapter_binding_json, validate_adapter_keys_json,
    validate_adapter_yaml_value,
};
use workspace_model::budgets::{BUDGETS_REPO_PATH, validate_budgets_value};
use workspace_model::declarations::{
    validate_installation_value, validate_stream_value, validate_tombstones_value,
};
use workspace_model::enterprise::{
    AccountApprovalKey, KERNEL_GENERATED_FILENAME, PartitionKeySpec,
    validate_enterprise_binding_value, validate_kernel_generated_value,
};
use workspace_model::error::ModelError;
use workspace_model::quantities::{is_adapter_name, is_scheduler_name, parse_k8s_minor};
use workspace_model::strict_yaml::{
    SpanMap, StrictYamlLimits, parse_strict_yaml_with_spans_and_limits,
};
use workspace_model::u18::U18Matrix;
use workspace_model::validate::{
    DeclarationSet, LoadedAdapterSlot, LoadedDoc, LoadedSchedulerSlot, StreamEntry,
    ValidationOptions, sort_findings, validate_declaration_pr,
};

pub use workspace_model::declarations::{TreeSide, ValidationFinding as CheckFinding};

use crate::cli::{CheckArgs, OutputFormat, RenderSchedulerOverlayArgs};
use crate::error::ControllerError;
use workspace_model::scheduler::{
    Layer2SchedulerKernelOverlay, SCHEDULER_YAML_FILENAME, render_scheduler_layer2_overlay,
    validate_scheduler_yaml_value,
};

/// Maximum permitted size of a single hand-authored declaration YAML file (1 MiB).
pub const MAX_DECLARATION_FILE_BYTES: u64 = 1024 * 1024;

/// Maximum permitted size of `kernel/enterprise.generated.yaml` (4 MiB).
///
/// Full multi-capability enterprise bundles with signed rule sets and Stage-3 multi-version
/// coexistence exceed 1 MiB (`nexus_v2#249` shards rendered inputs across ConfigMaps in chart
/// `0.2.2`), while hand-authored declarations remain capped at [`MAX_DECLARATION_FILE_BYTES`].
pub const MAX_KERNEL_GENERATED_FILE_BYTES: u64 = 4 * 1024 * 1024;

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

/// Validates a declaration directory offline and deterministically renders the Layer-2
/// `nexus-kernel` Helm values overlay (`installationCalls` + `installationAuthority.start[]`)
/// from `installation.core.schedulers[]` (`SPEC.md` §8.6).
///
/// Fails closed (returning `Err(findings)` wrapped in `Ok(Err(report))`) if the declaration tree
/// has any validation findings, and emits empty lists when `installation.core.schedulers[]` is
/// omitted or every scheduler has `lifecycle: disabled` (revoking prior grants).
pub fn run_render_scheduler_overlay(
    args: &RenderSchedulerOverlayArgs,
) -> Result<Result<Layer2SchedulerKernelOverlay, CheckReport>, ControllerError> {
    ensure_dir(&args.head, "head")?;
    let mut findings = Vec::new();
    let (head_set, head_files_checked) = load_tree(&args.head, TreeSide::Head, &mut findings)?;
    // Validate as a current-state snapshot (`base == head`) so valid checkouts carrying existing
    // `draining` or `detached` Streams pass while all snapshot invariants are strictly enforced.
    let cross_findings =
        validate_declaration_pr(&head_set, &head_set, &ValidationOptions::default());
    findings.extend(cross_findings);
    sort_findings(&mut findings);
    if !findings.is_empty() {
        return Ok(Err(CheckReport {
            status: CheckStatus::Failed,
            base_files_checked: 0,
            head_files_checked,
            findings,
        }));
    }
    let overlay = head_set
        .installation
        .as_ref()
        .and_then(|i| i.doc.installation.core.as_ref())
        .map(render_scheduler_layer2_overlay)
        .unwrap_or_default();
    Ok(Ok(overlay))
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
                BUDGETS_REPO_PATH => set.has_budgets_file = true,
                "enterprise" => set.has_enterprise_entries = true,
                "kernel" => set.has_kernel_entries = true,
                "adapters" => set.has_adapters_entries = true,
                "schedulers" => set.has_schedulers_entries = true,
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
            BUDGETS_REPO_PATH => {
                set.has_budgets_file = true;
                if !file_type.is_file() {
                    findings.push(CheckFinding::new(
                        "unexpected-declaration-file",
                        side,
                        BUDGETS_REPO_PATH,
                        1,
                        1,
                        "W59",
                        "`budgets.yaml` must be a regular file",
                    ));
                    continue;
                }
                if let Some((value, spans)) =
                    read_and_parse_strict(&path, BUDGETS_REPO_PATH, side, &mut checked, findings)
                {
                    let (doc, schema_findings) =
                        validate_budgets_value(&value, &spans, BUDGETS_REPO_PATH, side);
                    findings.extend(schema_findings);
                    if let Some(doc) = doc {
                        set.budgets = Some(LoadedDoc {
                            path: BUDGETS_REPO_PATH.to_owned(),
                            doc,
                            spans,
                        });
                    }
                }
            }
            "installation.yml" | "tombstones.yml" | "budgets.yml" => {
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
            "adapters" => {
                set.has_adapters_entries = true;
                if !file_type.is_dir() {
                    findings.push(CheckFinding::new(
                        "unexpected-adapters-entry",
                        side,
                        "adapters",
                        1,
                        1,
                        "W6",
                        "`adapters` must be a directory containing `<adapter>/adapter.yaml` subdirectories (`SPEC.md` §8.5)",
                    ));
                    continue;
                }
                load_adapters_dir(&path, side, &mut set, &mut checked, findings)?;
            }
            "schedulers" => {
                set.has_schedulers_entries = true;
                if !file_type.is_dir() {
                    findings.push(CheckFinding::new(
                        "unexpected-schedulers-entry",
                        side,
                        "schedulers",
                        1,
                        1,
                        "W6",
                        "`schedulers` must be a directory containing `<scheduler>/scheduler.yaml` subdirectories (`SPEC.md` §8.6)",
                    ));
                    continue;
                }
                load_schedulers_dir(&path, side, &mut set, &mut checked, findings)?;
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
                        "unexpected root entry `{name}`; declaration repository admits only `installation.yaml`, `tombstones.yaml`, optional `budgets.yaml`, `streams/`, and (when `installation.core` is present) `enterprise/`, `kernel/`, `adapters/`, and `schedulers/` (`SPEC.md` §§4.1, 8.4, 8.5, 8.6, 9.8)"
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
                let _ = verify_approval_keys_ed25519(
                    doc.accounts.iter().flat_map(|a| a.approval_keys.iter()),
                    &spans,
                    &rel,
                    side,
                    "enterprise-approval-key-weak-public",
                    findings,
                );
                let _ = verify_partition_keys_ed25519(
                    doc.all_partition_keys(),
                    &spans,
                    &rel,
                    side,
                    "enterprise-partition-key-weak-public",
                    findings,
                );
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

        if let Some((value, spans)) = read_and_parse_strict_bounded(
            &path,
            &rel,
            MAX_KERNEL_GENERATED_FILE_BYTES,
            StrictYamlLimits::KERNEL_GENERATED,
            side,
            checked,
            findings,
        ) {
            let (doc, schema_findings) =
                validate_kernel_generated_value(&value, &spans, &rel, side);
            findings.extend(schema_findings);
            if let Some(doc) = doc {
                let _ = verify_approval_keys_ed25519(
                    &doc.authority_approval_keys,
                    &spans,
                    &rel,
                    side,
                    "authority-approval-key-weak-public",
                    findings,
                );
                let _ = verify_partition_keys_ed25519(
                    doc.all_partition_keys(),
                    &spans,
                    &rel,
                    side,
                    "authority-partition-key-weak-public",
                    findings,
                );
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

/// Cryptographically verifies every decoded Ed25519 `accounts[].approval_keys[].public` entry
/// using `ed25519_dalek::VerifyingKey::from_bytes` + `!is_weak()` (`SPEC.md` §8.4, `nexus_v2#350`,
/// matching `kernel-shell/src/gate.rs::approval_keys_valid`; shared between offline `check` and
/// webhook `PrGatePipeline`).
pub fn verify_approval_keys_ed25519<'a>(
    keys: impl IntoIterator<Item = &'a AccountApprovalKey>,
    spans: &SpanMap,
    file_path: &str,
    side: TreeSide,
    code: &'static str,
    findings: &mut Vec<CheckFinding>,
) -> bool {
    let mut all_ok = true;
    for entry in keys {
        let valid = DalekVerifyingKey::from_bytes(&entry.public)
            .ok()
            .is_some_and(|vk| !vk.is_weak());
        if !valid {
            all_ok = false;
            let (line, column) = spans.value_span(&entry.pointer);
            findings.push(CheckFinding::new(
                code,
                side,
                file_path,
                line,
                column,
                "W6",
                format!(
                    "`{}` (key id `{}`) is not a valid non-weak Ed25519 verifying key (`SPEC.md` §8.4, `nexus_v2#350`)",
                    entry.pointer, entry.id
                ),
            ));
        }
    }
    all_ok
}

/// Cryptographically verifies every decoded Ed25519 partition key (`statutoryPartitions.*.cosign_keys[]`,
/// `wahlvorstand_keys[]`, and inline `roles.*.partition_keys[]`) using
/// `ed25519_dalek::VerifyingKey::from_bytes` + `!is_weak()` (`SPEC.md` §8.4, `MF-7`, `SF-8`;
/// shared between offline `check` and webhook `PrGatePipeline`).
pub fn verify_partition_keys_ed25519<'a>(
    keys: impl IntoIterator<Item = &'a PartitionKeySpec>,
    spans: &SpanMap,
    file_path: &str,
    side: TreeSide,
    code: &'static str,
    findings: &mut Vec<CheckFinding>,
) -> bool {
    let mut all_ok = true;
    for entry in keys {
        let valid = DalekVerifyingKey::from_bytes(&entry.public)
            .ok()
            .is_some_and(|vk| !vk.is_weak());
        if !valid {
            all_ok = false;
            let (line, column) = spans.value_span(&entry.pointer);
            findings.push(CheckFinding::new(
                code,
                side,
                file_path,
                line,
                column,
                "MF-7",
                format!(
                    "`{}` (partition key id `{}`) is not a valid non-weak Ed25519 verifying key (`SPEC.md` §8.4, `MF-7`)",
                    entry.pointer, entry.id
                ),
            ));
        }
    }
    all_ok
}

/// Cryptographically verifies every decoded Ed25519 public key in an adapter `keys.json` using
/// `ed25519_dalek::VerifyingKey::from_bytes` + `!is_weak()` (`SPEC.md` §8.5, shared between
/// offline `check` and webhook `PrGatePipeline`).
pub fn verify_adapter_keys_ed25519(
    keys: &AdapterKeysFile,
    file_path: &str,
    side: TreeSide,
    findings: &mut Vec<CheckFinding>,
) -> bool {
    let mut all_ok = true;
    for (idx, entry) in keys.keys.iter().enumerate() {
        let valid = DalekVerifyingKey::from_bytes(&entry.public)
            .ok()
            .is_some_and(|vk| !vk.is_weak());
        if !valid {
            all_ok = false;
            findings.push(CheckFinding::new(
                "adapter-keys-weak-public-key",
                side,
                file_path,
                1,
                1,
                "W6",
                format!(
                    "keys.json `keys[{idx}].public` is not a valid non-weak Ed25519 verifying key (`SPEC.md` §8.5)"
                ),
            ));
        }
    }
    all_ok
}

fn load_adapters_dir(
    adapters_dir: &Path,
    side: TreeSide,
    set: &mut DeclarationSet,
    checked: &mut usize,
    findings: &mut Vec<CheckFinding>,
) -> Result<(), ControllerError> {
    let entries = fs::read_dir(adapters_dir).map_err(|_| ControllerError::Io {
        context: "listing adapters declaration directory",
    })?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| ControllerError::Io {
            context: "reading adapters directory entry",
        })?;
        let file_name = entry.file_name();
        let path = entry.path();
        let file_type = entry.file_type().map_err(|_| ControllerError::Io {
            context: "reading adapters entry file type",
        })?;
        children.push((file_name, path, file_type));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));

    if children.is_empty() {
        findings.push(CheckFinding::new(
            "empty-adapters-directory",
            side,
            "adapters",
            1,
            1,
            "W6",
            "`adapters/` must not be empty; omit the directory when no binding adapters are declared (`SPEC.md` §8.5)",
        ));
        return Ok(());
    }

    for (os_name, path, file_type) in children {
        let name = os_name.to_string_lossy();
        let rel = format!("adapters/{name}");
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
                "unexpected-adapters-entry",
                side,
                rel,
                1,
                1,
                "W6",
                "dot-prefixed entries are forbidden inside `adapters/` (`SPEC.md` §8.5)",
            ));
            continue;
        }
        if !file_type.is_dir() {
            findings.push(CheckFinding::new(
                "unexpected-adapters-entry",
                side,
                rel,
                1,
                1,
                "W6",
                "`adapters/` admits only direct `<adapter>` subdirectories (`SPEC.md` §8.5)",
            ));
            continue;
        }
        if !is_adapter_name(name.as_ref()) {
            findings.push(CheckFinding::new(
                "invalid-adapter-directory-name",
                side,
                rel,
                1,
                1,
                "W2",
                format!(
                    "`adapters/{name}` must be a 1..=45 character RFC 1035 DNS label (`SPEC.md` §8.5)"
                ),
            ));
            continue;
        }

        let adapter_name = name.into_owned();
        set.present_adapter_dirs.insert(adapter_name.clone());
        let slot = load_single_adapter_dir(&path, &adapter_name, side, checked, findings)?;
        set.adapters.insert(adapter_name, slot);
    }

    Ok(())
}

fn load_schedulers_dir(
    schedulers_dir: &Path,
    side: TreeSide,
    set: &mut DeclarationSet,
    checked: &mut usize,
    findings: &mut Vec<CheckFinding>,
) -> Result<(), ControllerError> {
    let entries = fs::read_dir(schedulers_dir).map_err(|_| ControllerError::Io {
        context: "listing schedulers declaration directory",
    })?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| ControllerError::Io {
            context: "reading schedulers directory entry",
        })?;
        let file_name = entry.file_name();
        let path = entry.path();
        let file_type = entry.file_type().map_err(|_| ControllerError::Io {
            context: "reading schedulers entry file type",
        })?;
        children.push((file_name, path, file_type));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));

    if children.is_empty() {
        findings.push(CheckFinding::new(
            "empty-schedulers-directory",
            side,
            "schedulers",
            1,
            1,
            "W6",
            "`schedulers/` must not be empty; omit the directory when no dedicated schedulers are declared (`SPEC.md` §8.6)",
        ));
        return Ok(());
    }

    for (os_name, path, file_type) in children {
        let name = os_name.to_string_lossy();
        let rel = format!("schedulers/{name}");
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
                "unexpected-schedulers-entry",
                side,
                rel,
                1,
                1,
                "W6",
                "dot-prefixed entries are forbidden inside `schedulers/` (`SPEC.md` §8.6)",
            ));
            continue;
        }
        if !file_type.is_dir() {
            findings.push(CheckFinding::new(
                "unexpected-schedulers-entry",
                side,
                rel,
                1,
                1,
                "W6",
                "`schedulers/` admits only direct `<scheduler>` subdirectories (`SPEC.md` §8.6)",
            ));
            continue;
        }
        if !is_scheduler_name(name.as_ref()) {
            findings.push(CheckFinding::new(
                "invalid-scheduler-directory-name",
                side,
                rel,
                1,
                1,
                "W2",
                format!(
                    "`schedulers/{name}` must be a 1..=45 character RFC 1035 DNS label (`SPEC.md` §8.6)"
                ),
            ));
            continue;
        }

        let scheduler_name = name.into_owned();
        set.present_scheduler_dirs.insert(scheduler_name.clone());
        let slot = load_single_scheduler_dir(&path, &scheduler_name, side, checked, findings)?;
        set.schedulers.insert(scheduler_name, slot);
    }

    Ok(())
}

fn load_single_scheduler_dir(
    dir: &Path,
    scheduler_name: &str,
    side: TreeSide,
    checked: &mut usize,
    findings: &mut Vec<CheckFinding>,
) -> Result<LoadedSchedulerSlot, ControllerError> {
    let entries = fs::read_dir(dir).map_err(|_| ControllerError::Io {
        context: "listing scheduler directory",
    })?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| ControllerError::Io {
            context: "reading scheduler directory entry",
        })?;
        let file_name = entry.file_name();
        let path = entry.path();
        let file_type = entry.file_type().map_err(|_| ControllerError::Io {
            context: "reading scheduler entry file type",
        })?;
        children.push((file_name, path, file_type));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));

    let mut slot = LoadedSchedulerSlot::default();
    for (os_name, path, file_type) in children {
        let fname = os_name.to_string_lossy();
        let rel = format!("schedulers/{scheduler_name}/{fname}");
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
        if fname.starts_with('.') {
            findings.push(CheckFinding::new(
                "unexpected-scheduler-entry",
                side,
                rel,
                1,
                1,
                "W6",
                "dot-prefixed entries are forbidden inside `schedulers/<scheduler>/` (`SPEC.md` §8.6)",
            ));
            continue;
        }
        if !file_type.is_file() {
            findings.push(CheckFinding::new(
                "unexpected-scheduler-entry",
                side,
                rel,
                1,
                1,
                "W6",
                "`schedulers/<scheduler>/` admits strictly the regular file `scheduler.yaml` (`SPEC.md` §8.6)",
            ));
            continue;
        }
        if fname.as_ref() != SCHEDULER_YAML_FILENAME {
            findings.push(CheckFinding::new(
                "unexpected-scheduler-entry",
                side,
                rel,
                1,
                1,
                "W6",
                "`schedulers/<scheduler>/` admits strictly `scheduler.yaml` (`SPEC.md` §8.6)",
            ));
            continue;
        }
        slot.has_scheduler_yaml = true;
        if let Some((value, spans)) = read_and_parse_strict(&path, &rel, side, checked, findings) {
            let (doc, schema_findings) =
                validate_scheduler_yaml_value(scheduler_name, &value, &spans, &rel, side);
            findings.extend(schema_findings);
            if let Some(doc) = doc {
                slot.scheduler_yaml = Some(LoadedDoc {
                    path: rel,
                    doc,
                    spans,
                });
            }
        }
    }

    if !slot.has_scheduler_yaml {
        findings.push(CheckFinding::new(
            "scheduler-yaml-missing",
            side,
            format!("schedulers/{scheduler_name}/{SCHEDULER_YAML_FILENAME}"),
            1,
            1,
            "W38",
            format!(
                "`schedulers/{scheduler_name}/` is missing required `{SCHEDULER_YAML_FILENAME}` (`SPEC.md` §8.6)"
            ),
        ));
    }

    Ok(slot)
}

fn load_single_adapter_dir(
    dir: &Path,
    adapter_name: &str,
    side: TreeSide,
    checked: &mut usize,
    findings: &mut Vec<CheckFinding>,
) -> Result<LoadedAdapterSlot, ControllerError> {
    let entries = fs::read_dir(dir).map_err(|_| ControllerError::Io {
        context: "listing binding-adapter directory",
    })?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| ControllerError::Io {
            context: "reading binding-adapter directory entry",
        })?;
        let file_name = entry.file_name();
        let path = entry.path();
        let file_type = entry.file_type().map_err(|_| ControllerError::Io {
            context: "reading binding-adapter entry file type",
        })?;
        children.push((file_name, path, file_type));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));

    let mut slot = LoadedAdapterSlot::default();
    for (os_name, path, file_type) in children {
        let fname = os_name.to_string_lossy();
        let rel = format!("adapters/{adapter_name}/{fname}");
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
        if fname.starts_with('.') {
            findings.push(CheckFinding::new(
                "unexpected-adapter-entry",
                side,
                rel,
                1,
                1,
                "W6",
                "dot-prefixed entries are forbidden inside `adapters/<adapter>/` (`SPEC.md` §8.5)",
            ));
            continue;
        }
        if !file_type.is_file() {
            findings.push(CheckFinding::new(
                "unexpected-adapter-entry",
                side,
                rel,
                1,
                1,
                "W6",
                "`adapters/<adapter>/` admits only direct regular files (`adapter.yaml`, optional paired `binding.json` and `keys.json`), not subdirectories or special files (`SPEC.md` §8.5)",
            ));
            continue;
        }
        match fname.as_ref() {
            ADAPTER_YAML_FILENAME => {
                slot.has_adapter_yaml = true;
                if let Some((value, spans)) =
                    read_and_parse_strict(&path, &rel, side, checked, findings)
                {
                    let (doc, schema_findings) =
                        validate_adapter_yaml_value(adapter_name, &value, &spans, &rel, side);
                    findings.extend(schema_findings);
                    if let Some(doc) = doc {
                        slot.adapter_yaml = Some(LoadedDoc {
                            path: rel,
                            doc,
                            spans,
                        });
                    }
                }
            }
            ADAPTER_BINDING_FILENAME => {
                slot.has_binding_json = true;
                if let Some(raw) = read_bounded_adapter_json(
                    &path,
                    &rel,
                    MAX_DECLARATION_FILE_BYTES,
                    side,
                    checked,
                    findings,
                ) {
                    let (doc, bind_findings) =
                        validate_adapter_binding_json(adapter_name, raw.as_bytes(), &rel, side);
                    findings.extend(bind_findings);
                    slot.binding_json = doc;
                }
            }
            ADAPTER_KEYS_FILENAME => {
                slot.has_keys_json = true;
                if let Some(raw) = read_bounded_adapter_json(
                    &path,
                    &rel,
                    MAX_ADAPTER_KEYS_FILE_BYTES,
                    side,
                    checked,
                    findings,
                ) {
                    let (doc, key_findings) =
                        validate_adapter_keys_json(raw.as_bytes(), &rel, side);
                    findings.extend(key_findings);
                    if let Some(keys_doc) = doc
                        && verify_adapter_keys_ed25519(&keys_doc, &rel, side, findings)
                    {
                        slot.keys_json = Some(keys_doc);
                    }
                }
            }
            _ => {
                findings.push(CheckFinding::new(
                    "unexpected-adapter-entry",
                    side,
                    rel,
                    1,
                    1,
                    "W6",
                    "`adapters/<adapter>/` admits only `adapter.yaml`, `binding.json`, and `keys.json` (`SPEC.md` §8.5)",
                ));
            }
        }
    }

    if !slot.has_adapter_yaml {
        findings.push(CheckFinding::new(
            "missing-adapter-yaml",
            side,
            format!("adapters/{adapter_name}/{ADAPTER_YAML_FILENAME}"),
            1,
            1,
            "W6",
            format!(
                "`adapters/{adapter_name}/` is missing required `{ADAPTER_YAML_FILENAME}` (`SPEC.md` §8.5)"
            ),
        ));
    }
    if slot.has_binding_json != slot.has_keys_json {
        let missing = if slot.has_binding_json {
            ADAPTER_KEYS_FILENAME
        } else {
            ADAPTER_BINDING_FILENAME
        };
        findings.push(CheckFinding::new(
            "unpaired-adapter-bind-files",
            side,
            format!("adapters/{adapter_name}/{missing}"),
            1,
            1,
            "W6",
            format!(
                "`adapters/{adapter_name}/{ADAPTER_BINDING_FILENAME}` and `{ADAPTER_KEYS_FILENAME}` must either both be present or both be omitted (`SPEC.md` §8.5)"
            ),
        ));
    }

    Ok(slot)
}

fn read_bounded_adapter_json(
    path: &Path,
    rel: &str,
    max_bytes: u64,
    side: TreeSide,
    checked: &mut usize,
    findings: &mut Vec<CheckFinding>,
) -> Option<String> {
    match read_bounded_regular_file(path, max_bytes, true) {
        Ok(text) => {
            *checked = checked.saturating_add(1);
            Some(text)
        }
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
            None
        }
        Err(BoundedReadError::TooLarge) => {
            findings.push(CheckFinding::new(
                "declaration-too-large",
                side,
                rel,
                1,
                1,
                "W6",
                format!("declaration file exceeds maximum size of {max_bytes} bytes"),
            ));
            None
        }
        Err(
            BoundedReadError::NotRegularFile | BoundedReadError::NotFound | BoundedReadError::Io(_),
        ) => {
            findings.push(CheckFinding::new(
                "declaration-unreadable",
                side,
                rel,
                1,
                1,
                "D20",
                "failed to read UTF-8 declaration file",
            ));
            None
        }
    }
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
    read_and_parse_strict_bounded(
        path,
        rel,
        MAX_DECLARATION_FILE_BYTES,
        StrictYamlLimits::DEFAULT,
        side,
        checked,
        findings,
    )
}

fn read_and_parse_strict_bounded(
    path: &Path,
    rel: &str,
    max_bytes: u64,
    limits: StrictYamlLimits,
    side: TreeSide,
    checked: &mut usize,
    findings: &mut Vec<CheckFinding>,
) -> Option<(serde_json::Value, SpanMap)> {
    let content = match read_bounded_regular_file(path, max_bytes, true) {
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
                format!("declaration file exceeds maximum size of {max_bytes} bytes"),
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

    match parse_strict_yaml_with_spans_and_limits(&content, limits) {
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
