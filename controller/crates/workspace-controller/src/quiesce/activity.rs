//! Read-only `K4` pull-request activity gate (`SPEC.md` §§4.6, 8.1, 8.3 `K4`, 12 `W34`).
//!
//! Feature: WS8b
//!
//! Evaluates `base`-vs-`head` Stream declarations during pull-request gating:
//! - For every `usesKernel: true` Stream transitioning from `draining` to `sleeping` or
//!   `detached`, performs a read-only `stream_open(factory, stream)` query and passes ONLY when
//!   `status.factory == factory && status.stream == stream && status.quiesced && status.runs == 0
//!   && status.holds == 0 && status.timers == 0` (`B-05`, `W34`).
//! - Fails closed with explicit structured finding codes on any open run/hold/timer, unconfirmed
//!   quiesce, echoed identity mismatch, or kernel outage (`503`/timeout/malformed JSON).
//! - Guarantees ZERO kernel calls for `usesKernel: false` Streams across all transitions.
//! - Provides defense-in-depth refusals matching `WS4b` if a PR attempts to bypass `draining` by
//!   disabling `usesKernel: true -> false` while `active`/`draining`, transitioning `active ->
//!   sleeping|detached` on a kernel Stream, enabling `usesKernel` while leaving `draining`, or
//!   deleting a non-`detached` kernel Stream.

use std::collections::BTreeMap;

use opentelemetry::trace::{Span, SpanKind, Tracer};
use opentelemetry::{KeyValue, global};
use serde::{Deserialize, Serialize};
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::declarations::{StreamSpec, TreeSide, ValidationFinding};
use workspace_model::domain::{Lifecycle, StreamName};
use workspace_model::validate::{DeclarationSet, sort_findings};

use crate::quiesce::client::{
    KernelQuiesceClient, QuiesceError, StreamOpenStatus, validate_factory_name,
};

/// Finding code when `stream-open` reports `quiesced == false` (`B-05`, `W34`).
pub const FINDING_NOT_QUIESCED: &str = "kernel-stream-not-quiesced";

/// Finding code when `stream-open` reports `runs > 0` (`K4`, `W34`).
pub const FINDING_OPEN_RUNS: &str = "kernel-stream-open-runs";

/// Finding code when `stream-open` reports `holds > 0` (`K4`, `W34`).
pub const FINDING_OPEN_HOLDS: &str = "kernel-stream-open-holds";

/// Finding code when `stream-open` reports `timers > 0` (`K4`, `W34`).
pub const FINDING_OPEN_TIMERS: &str = "kernel-stream-open-timers";

/// Finding code when `stream-open` fails (`503`, timeout, transport, or malformed JSON; fail closed).
pub const FINDING_UNREACHABLE: &str = "kernel-stream-open-unreachable";

/// Finding code when `stream-open` echoes a `(factory, stream)` pair different from the request.
pub const FINDING_IDENTITY_MISMATCH: &str = "kernel-stream-open-identity-mismatch";

/// Defense-in-depth finding code matching `WS4b` when disabling `usesKernel` outside stopped states.
pub const FINDING_USES_KERNEL_DISABLE_REQUIRES_STOPPED: &str =
    "uses-kernel-disable-requires-stopped";

/// Defense-in-depth finding code matching `WS4b` when enabling `usesKernel` while leaving `draining`.
pub const FINDING_USES_KERNEL_ENABLE_DURING_DRAIN_EXIT: &str =
    "uses-kernel-enable-during-drain-exit";

/// Defense-in-depth finding code matching `WS4b` when a kernel Stream skips `draining`.
pub const FINDING_LIFECYCLE_TRANSITION_FORBIDDEN: &str = "lifecycle-transition-forbidden";

/// Defense-in-depth finding code matching `WS4b` when deleting a non-`detached` kernel Stream.
pub const FINDING_DELETE_NOT_DETACHED: &str = "stream-delete-not-detached";

/// Finding code when a PR attempts to change `installation.factory` (`SPEC.md` D10, §10.4, `W3`).
pub const FINDING_FACTORY_CHANGE_FORBIDDEN: &str = "installation-factory-change-forbidden";

/// Finding code when caller-supplied factory/stream inputs fail validation.
pub const FINDING_INVALID_INPUT: &str = "kernel-stream-invalid-input";

/// Per-Stream audit record captured during a `K4` `stream-open` pull-request gate check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamOpenCheckRecord {
    pub factory: String,
    pub stream: String,
    pub target_lifecycle: Lifecycle,
    pub passed: bool,
    pub observed: Option<StreamOpenStatus>,
}

/// Deterministic structured report emitted by [`evaluate_pr_quiesce_gate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuiesceGateReport {
    pub passed: bool,
    pub checked_streams: Vec<StreamOpenCheckRecord>,
    pub skipped_non_kernel_streams: Vec<String>,
    pub findings: Vec<ValidationFinding>,
}

impl QuiesceGateReport {
    /// Returns `true` iff every evaluated transition passed with zero findings.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.passed && self.findings.is_empty()
    }
}

/// Evaluates the read-only `K4` pull-request quiesce/activity gate over parsed `base` and `head`
/// [`StreamSpec`] maps from `workspace_model` (`WS4b`).
///
/// Guarantees:
/// - Read-only: calls ONLY `client.stream_open(factory, stream)` — never `stream_quiesce`,
///   `stream_resume`, or `Stop`.
/// - Zero kernel calls for `usesKernel: false` Streams across every lifecycle transition.
/// - Fail-closed on unconfirmed quiesce (`quiesced == false`), open runs/holds/timers, response
///   identity mismatch, invalid input, or any kernel transport/HTTP/timeout/JSON error.
pub async fn evaluate_pr_quiesce_gate<C: KernelQuiesceClient>(
    factory: &str,
    base_streams: &BTreeMap<String, StreamSpec>,
    head_streams: &BTreeMap<String, StreamSpec>,
    client: &C,
) -> QuiesceGateReport {
    let mut findings = Vec::new();
    let mut checked_streams = Vec::new();
    let mut skipped_non_kernel_streams = Vec::new();

    if validate_factory_name(factory).is_err() {
        findings.push(ValidationFinding::new(
            FINDING_INVALID_INPUT,
            TreeSide::Head,
            "installation.yaml",
            1,
            1,
            "W34",
            "installation.factory must be a valid lowercase DNS label of 1..=30 characters",
        ));
        sort_findings(&mut findings);
        return QuiesceGateReport {
            passed: false,
            checked_streams,
            skipped_non_kernel_streams,
            findings,
        };
    }

    for (stream_key, head_spec) in head_streams {
        let rel_path = stream_declaration_path(stream_key);
        if head_spec.name != *stream_key {
            findings.push(ValidationFinding::new(
                FINDING_INVALID_INPUT,
                TreeSide::Head,
                &rel_path,
                1,
                1,
                "W2",
                format!(
                    "head Stream key `{stream_key}` does not match stream.name `{}`",
                    head_spec.name
                ),
            ));
            continue;
        }

        let Some(base_spec) = base_streams.get(stream_key) else {
            // Newly added Stream: never transitions from `draining` to `sleeping`/`detached`.
            continue;
        };

        if base_spec.name != *stream_key {
            findings.push(ValidationFinding::new(
                FINDING_INVALID_INPUT,
                TreeSide::Base,
                &rel_path,
                1,
                1,
                "W2",
                format!(
                    "base Stream key `{stream_key}` does not match stream.name `{}`",
                    base_spec.name
                ),
            ));
            continue;
        }

        // Defense-in-depth #1 (`SPEC.md` §4.6, `W34`): disabling `usesKernel` is allowed only
        // when the Stream is already `sleeping` or `detached` at merge base.
        if base_spec.uses_kernel
            && !head_spec.uses_kernel
            && !matches!(
                base_spec.lifecycle,
                Lifecycle::Sleeping | Lifecycle::Detached
            )
        {
            findings.push(ValidationFinding::new(
                FINDING_USES_KERNEL_DISABLE_REQUIRES_STOPPED,
                TreeSide::Head,
                &rel_path,
                1,
                1,
                "W34",
                format!(
                    "Stream `{stream_key}` cannot disable `usesKernel` while `{}` at merge base; must reach `sleeping` or `detached` through `draining` and K4 first (`SPEC.md` §4.6)",
                    base_spec.lifecycle
                ),
            ));
        }

        // Defense-in-depth #2 (`SPEC.md` §4.6, `W34`): enabling `usesKernel` while exiting
        // `draining` to `sleeping`/`detached` in the same PR is refused.
        if !base_spec.uses_kernel
            && head_spec.uses_kernel
            && base_spec.lifecycle == Lifecycle::Draining
            && matches!(
                head_spec.lifecycle,
                Lifecycle::Sleeping | Lifecycle::Detached
            )
        {
            findings.push(ValidationFinding::new(
                FINDING_USES_KERNEL_ENABLE_DURING_DRAIN_EXIT,
                TreeSide::Head,
                &rel_path,
                1,
                1,
                "W34",
                format!(
                    "Stream `{stream_key}` cannot enable `usesKernel` while transitioning from `draining` to `{}` in the same pull request (`SPEC.md` §4.6)",
                    head_spec.lifecycle
                ),
            ));
        }

        // Defense-in-depth #3 (`SPEC.md` §4.6, `W34`): kernel Streams cannot jump directly from
        // `active` to `sleeping` or `detached` without first merging `draining`.
        if base_spec.lifecycle == Lifecycle::Active
            && matches!(
                head_spec.lifecycle,
                Lifecycle::Sleeping | Lifecycle::Detached
            )
            && (base_spec.uses_kernel || head_spec.uses_kernel)
        {
            findings.push(ValidationFinding::new(
                FINDING_LIFECYCLE_TRANSITION_FORBIDDEN,
                TreeSide::Head,
                &rel_path,
                1,
                1,
                "W34",
                format!(
                    "kernel Stream `{stream_key}` cannot transition directly from `active` to `{}` without `draining` (`SPEC.md` §4.6)",
                    head_spec.lifecycle
                ),
            ));
        }

        // Primary K4 gate: `draining -> sleeping` or `draining -> detached`.
        if base_spec.lifecycle == Lifecycle::Draining
            && matches!(
                head_spec.lifecycle,
                Lifecycle::Sleeping | Lifecycle::Detached
            )
        {
            if !base_spec.uses_kernel && !head_spec.uses_kernel {
                skipped_non_kernel_streams.push(stream_key.clone());
                tracing::debug!(
                    event = "pr_quiesce_gate_skipped_non_kernel",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    factory = factory,
                    stream = stream_key.as_str(),
                    lifecycle = head_spec.lifecycle.as_str(),
                    action = "pr_gate_skip_non_kernel",
                    uses_kernel = false,
                );
                continue;
            }

            if base_spec.uses_kernel {
                if StreamName::parse(stream_key).is_err() {
                    findings.push(ValidationFinding::new(
                        FINDING_INVALID_INPUT,
                        TreeSide::Head,
                        &rel_path,
                        1,
                        1,
                        "W2",
                        format!(
                            "Stream name `{stream_key}` is not a valid RFC 1035 Stream identifier"
                        ),
                    ));
                    continue;
                }

                let record = evaluate_single_stream_open(
                    factory,
                    stream_key,
                    &rel_path,
                    head_spec.lifecycle,
                    client,
                    &mut findings,
                )
                .await;
                checked_streams.push(record);
            }
        }
    }

    // Defense-in-depth #4 (`SPEC.md` §4.6, `W36`): deleting a `usesKernel: true` Stream that is
    // not already `detached` at merge base would bypass `draining` + K4.
    for (stream_key, base_spec) in base_streams {
        if !head_streams.contains_key(stream_key)
            && base_spec.uses_kernel
            && base_spec.lifecycle != Lifecycle::Detached
        {
            let rel_path = stream_declaration_path(stream_key);
            findings.push(ValidationFinding::new(
                FINDING_DELETE_NOT_DETACHED,
                TreeSide::Head,
                &rel_path,
                1,
                1,
                "W36",
                format!(
                    "kernel Stream `{stream_key}` cannot be deleted from lifecycle `{}`; must be `detached` at merge base (`SPEC.md` §4.6)",
                    base_spec.lifecycle
                ),
            ));
        }
    }

    sort_findings(&mut findings);
    let passed = findings.is_empty();

    QuiesceGateReport {
        passed,
        checked_streams,
        skipped_non_kernel_streams,
        findings,
    }
}

/// Convenience entry point consuming parsed [`DeclarationSet`] trees directly from `WS4b`.
///
/// Uses the merge-base `installation.factory` as the authoritative Factory currently holding open
/// runs and quiesce state (`SPEC.md` D10, §10.4), refuses any PR attempting to change
/// `installation.factory` between `base` and `head`, fails closed if `head.installation` (or a
/// non-bootstrap `base.installation`) is missing, and attaches exact YAML `(line, column)` spans
/// from `head` documents where available.
pub async fn evaluate_declaration_sets_quiesce_gate<C: KernelQuiesceClient>(
    base: &DeclarationSet,
    head: &DeclarationSet,
    client: &C,
) -> QuiesceGateReport {
    let Some(head_inst) = head.installation.as_ref() else {
        return QuiesceGateReport {
            passed: false,
            checked_streams: Vec::new(),
            skipped_non_kernel_streams: Vec::new(),
            findings: vec![ValidationFinding::new(
                FINDING_INVALID_INPUT,
                TreeSide::Head,
                "installation.yaml",
                1,
                1,
                "W34",
                "head declaration tree is missing a valid `installation.yaml`; cannot evaluate K4 quiesce gate",
            )],
        };
    };

    if !base.is_empty_bootstrap() && base.installation.is_none() {
        return QuiesceGateReport {
            passed: false,
            checked_streams: Vec::new(),
            skipped_non_kernel_streams: Vec::new(),
            findings: vec![ValidationFinding::new(
                FINDING_INVALID_INPUT,
                TreeSide::Base,
                "installation.yaml",
                1,
                1,
                "W34",
                "non-empty base declaration tree is missing a valid `installation.yaml`; cannot evaluate K4 quiesce gate",
            )],
        };
    }

    let mut prep_findings = Vec::new();
    let base_map = collect_stream_map(base, TreeSide::Base, &mut prep_findings);
    let head_map = collect_stream_map(head, TreeSide::Head, &mut prep_findings);

    if !prep_findings.is_empty() {
        sort_findings(&mut prep_findings);
        return QuiesceGateReport {
            passed: false,
            checked_streams: Vec::new(),
            skipped_non_kernel_streams: Vec::new(),
            findings: prep_findings,
        };
    }

    let mut extra_findings = Vec::new();
    let authoritative_factory = if let Some(base_inst) = base.installation.as_ref() {
        let base_factory = base_inst.doc.installation.factory.as_str();
        let head_factory = head_inst.doc.installation.factory.as_str();
        if base_factory != head_factory {
            let (line, column) = head_inst.spans.value_span("/installation/factory");
            extra_findings.push(ValidationFinding::new(
                FINDING_FACTORY_CHANGE_FORBIDDEN,
                TreeSide::Head,
                &head_inst.path,
                line,
                column,
                "W3",
                format!(
                    "installation.factory cannot change from `{base_factory}` to `{head_factory}` in place; move Streams to another installation instead (`SPEC.md` D10, §10.4)"
                ),
            ));
        }
        base_factory
    } else {
        head_inst.doc.installation.factory.as_str()
    };

    let mut report =
        evaluate_pr_quiesce_gate(authoritative_factory, &base_map, &head_map, client).await;

    // Attach exact YAML `(line, column)` coordinates from parsed head Stream documents.
    let head_spans: BTreeMap<&str, &workspace_model::strict_yaml::SpanMap> = head
        .streams
        .iter()
        .map(|entry| (entry.loaded.path.as_str(), &entry.loaded.spans))
        .collect();
    for finding in &mut report.findings {
        if finding.side == TreeSide::Head
            && let Some(spans) = head_spans.get(finding.path.as_str())
        {
            let pointer = match finding.code.as_str() {
                FINDING_USES_KERNEL_DISABLE_REQUIRES_STOPPED
                | FINDING_USES_KERNEL_ENABLE_DURING_DRAIN_EXIT => "/stream/usesKernel",
                _ => "/stream/lifecycle",
            };
            let (line, col) = spans.value_span(pointer);
            finding.line = line;
            finding.column = col;
        }
    }

    if !extra_findings.is_empty() {
        report.findings.extend(extra_findings);
        sort_findings(&mut report.findings);
        report.passed = false;
    }

    report
}

fn collect_stream_map(
    set: &DeclarationSet,
    side: TreeSide,
    findings: &mut Vec<ValidationFinding>,
) -> BTreeMap<String, StreamSpec> {
    let mut map = BTreeMap::new();
    for entry in &set.streams {
        let spec = &entry.loaded.doc.stream;
        if spec.name != entry.file_stem {
            findings.push(ValidationFinding::new(
                FINDING_INVALID_INPUT,
                side,
                &entry.loaded.path,
                1,
                1,
                "W2",
                format!(
                    "stream.name `{}` does not match file stem `{}`",
                    spec.name, entry.file_stem
                ),
            ));
            continue;
        }
        if map.insert(spec.name.clone(), spec.clone()).is_some() {
            findings.push(ValidationFinding::new(
                FINDING_INVALID_INPUT,
                side,
                &entry.loaded.path,
                1,
                1,
                "W2",
                format!("duplicate Stream declaration `{}`", spec.name),
            ));
        }
    }
    map
}

async fn evaluate_single_stream_open<C: KernelQuiesceClient>(
    factory: &str,
    stream: &str,
    rel_path: &str,
    target_lifecycle: Lifecycle,
    client: &C,
    findings: &mut Vec<ValidationFinding>,
) -> StreamOpenCheckRecord {
    let tracer = global::tracer("workspace-controller");
    let mut span = tracer
        .span_builder("quiesce.pr_activity_gate")
        .with_kind(SpanKind::Client)
        .with_attributes(vec![
            KeyValue::new("workspace.task_id", LOCAL_OPERATIONAL_TASK_LABEL),
            KeyValue::new("workspace.factory", factory.to_owned()),
            KeyValue::new("workspace.stream", stream.to_owned()),
            KeyValue::new("workspace.lifecycle", target_lifecycle.as_str().to_owned()),
            KeyValue::new("workspace.action", "stream_open"),
        ])
        .start(&tracer);

    let result = client.stream_open(factory, stream).await;

    match result {
        Ok(status) => {
            if status.factory != factory || status.stream != stream {
                span.set_attribute(KeyValue::new("workspace.quiesced", false));
                findings.push(ValidationFinding::new(
                    FINDING_IDENTITY_MISMATCH,
                    TreeSide::Head,
                    rel_path,
                    1,
                    1,
                    "W34",
                    format!(
                        "kernel `stream-open` echoed mismatched identity for Stream `{stream}` (expected `{factory}/{stream}`)"
                    ),
                ));
                tracing::warn!(
                    event = "pr_quiesce_gate_identity_mismatch",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    factory = factory,
                    stream = stream,
                    lifecycle = target_lifecycle.as_str(),
                    action = "stream_open",
                    quiesced = false,
                    runs = 0_u64,
                    holds = 0_u64,
                    timers = 0_u64,
                    finding_code = FINDING_IDENTITY_MISMATCH,
                );
                span.end();
                return StreamOpenCheckRecord {
                    factory: factory.to_owned(),
                    stream: stream.to_owned(),
                    target_lifecycle,
                    passed: false,
                    observed: None,
                };
            }

            let before_len = findings.len();
            if !status.quiesced {
                findings.push(ValidationFinding::new(
                    FINDING_NOT_QUIESCED,
                    TreeSide::Head,
                    rel_path,
                    1,
                    1,
                    "W34",
                    format!(
                        "kernel Stream `{stream}` is not yet quiesced (`quiesced == false`); wait for K5 quiesce confirmation before `{target_lifecycle}` (`SPEC.md` §4.6, B-05)"
                    ),
                ));
            }
            if status.runs > 0 {
                findings.push(ValidationFinding::new(
                    FINDING_OPEN_RUNS,
                    TreeSide::Head,
                    rel_path,
                    1,
                    1,
                    "W34",
                    format!(
                        "kernel Stream `{stream}` still has {} open run(s); cannot transition to `{target_lifecycle}` (`SPEC.md` §4.6, K4)",
                        status.runs
                    ),
                ));
            }
            if status.holds > 0 {
                findings.push(ValidationFinding::new(
                    FINDING_OPEN_HOLDS,
                    TreeSide::Head,
                    rel_path,
                    1,
                    1,
                    "W34",
                    format!(
                        "kernel Stream `{stream}` still has {} open Hold(s); answer all Holds before transitioning to `{target_lifecycle}` (`SPEC.md` §4.6, K4)",
                        status.holds
                    ),
                ));
            }
            if status.timers > 0 {
                findings.push(ValidationFinding::new(
                    FINDING_OPEN_TIMERS,
                    TreeSide::Head,
                    rel_path,
                    1,
                    1,
                    "W34",
                    format!(
                        "kernel Stream `{stream}` still has {} open Timer(s); cannot transition to `{target_lifecycle}` (`SPEC.md` §4.6, K4)",
                        status.timers
                    ),
                ));
            }

            let stream_passed = findings.len() == before_len && status.is_drained_and_quiesced();
            span.set_attribute(KeyValue::new("workspace.quiesced", status.quiesced));
            span.set_attribute(KeyValue::new(
                "workspace.runs",
                i64::try_from(status.runs).unwrap_or(i64::MAX),
            ));
            span.set_attribute(KeyValue::new(
                "workspace.holds",
                i64::try_from(status.holds).unwrap_or(i64::MAX),
            ));
            span.set_attribute(KeyValue::new(
                "workspace.timers",
                i64::try_from(status.timers).unwrap_or(i64::MAX),
            ));
            span.set_attribute(KeyValue::new("workspace.gate_passed", stream_passed));

            if stream_passed {
                tracing::info!(
                    event = "pr_quiesce_gate_passed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    factory = factory,
                    stream = stream,
                    lifecycle = target_lifecycle.as_str(),
                    action = "stream_open",
                    quiesced = status.quiesced,
                    runs = status.runs,
                    holds = status.holds,
                    timers = status.timers,
                    seq = status.seq,
                );
            } else {
                tracing::warn!(
                    event = "pr_quiesce_gate_refused",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    factory = factory,
                    stream = stream,
                    lifecycle = target_lifecycle.as_str(),
                    action = "stream_open",
                    quiesced = status.quiesced,
                    runs = status.runs,
                    holds = status.holds,
                    timers = status.timers,
                    seq = status.seq,
                );
            }
            span.end();

            StreamOpenCheckRecord {
                factory: factory.to_owned(),
                stream: stream.to_owned(),
                target_lifecycle,
                passed: stream_passed,
                observed: Some(status),
            }
        }
        Err(QuiesceError::IdentityMismatch { .. }) => {
            span.set_attribute(KeyValue::new("workspace.quiesced", false));
            findings.push(ValidationFinding::new(
                FINDING_IDENTITY_MISMATCH,
                TreeSide::Head,
                rel_path,
                1,
                1,
                "W34",
                format!(
                    "kernel `stream-open` echoed mismatched identity for Stream `{stream}` (expected `{factory}/{stream}`)"
                ),
            ));
            tracing::warn!(
                event = "pr_quiesce_gate_identity_mismatch",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                factory = factory,
                stream = stream,
                lifecycle = target_lifecycle.as_str(),
                action = "stream_open",
                quiesced = false,
                runs = 0_u64,
                holds = 0_u64,
                timers = 0_u64,
                finding_code = FINDING_IDENTITY_MISMATCH,
            );
            span.end();
            StreamOpenCheckRecord {
                factory: factory.to_owned(),
                stream: stream.to_owned(),
                target_lifecycle,
                passed: false,
                observed: None,
            }
        }
        Err(err) => {
            span.set_attribute(KeyValue::new("workspace.quiesced", false));
            span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
            findings.push(ValidationFinding::new(
                FINDING_UNREACHABLE,
                TreeSide::Head,
                rel_path,
                1,
                1,
                "W34",
                format!(
                    "kernel `stream-open` query failed for Stream `{stream}` ({}): failing closed (`SPEC.md` §4.6, K4)",
                    err.code()
                ),
            ));
            tracing::error!(
                event = "pr_quiesce_gate_kernel_error",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                factory = factory,
                stream = stream,
                lifecycle = target_lifecycle.as_str(),
                action = "stream_open",
                quiesced = false,
                runs = 0_u64,
                holds = 0_u64,
                timers = 0_u64,
                error_code = err.code(),
                error_class = err.class().as_str(),
            );
            span.end();
            StreamOpenCheckRecord {
                factory: factory.to_owned(),
                stream: stream.to_owned(),
                target_lifecycle,
                passed: false,
                observed: None,
            }
        }
    }
}

fn stream_declaration_path(stream: &str) -> String {
    format!("streams/{stream}.yaml")
}
