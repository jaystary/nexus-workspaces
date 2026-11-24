//! Feature: WS8a
//!
//! Deterministic pull-request Gate pipeline (`SPEC.md` §§4.6, 7.2, 8.1–8.3, 11, `W35`, Invariant 4).
//!
//! Flow on every authenticated webhook trigger:
//! 1. Fetch authoritative `base` and `head` commits and declaration trees directly from Git via
//!    [`GitAdapter`] (never trusting webhook body SHAs or file lists).
//! 2. Run the deterministic `WS4b` declaration validator (`workspace_model::validate`) over `base`
//!    and `head` with 1-to-1 parity to offline `workspace-controller check`.
//! 3. Publish `<git.statusContext>/check` (`success` iff 0 findings, else `failure`).
//! 4. Run pluggable read-only pre-gate live hooks (`WS7` detached-prune check on Stream deletion
//!    and `WS8b` K4 `stream-open` quiesce check on `draining -> sleeping/detached`, both failing
//!    closed when unverified or unconfigured).
//! 5. Call [`KernelGateClient::evaluate_code_gate`] (`POST /v1/gate`, `kind: "code"`) over SPIFFE
//!    X.509 mTLS ONLY when `check` and pre-gate checks pass.
//! 6. Publish `<git.statusContext>/gate` as `success` **IFF** `check_passed && detached_prune_ready
//!    && quiesce_ready && gate_response.open == true`; on any closed Gate, kernel `503`/outage,
//!    timeout, TLS error, or malformed response, publish `failure`/`error` (**strict fail-closed**).
//!
//! Zero model calls anywhere on this path (`W35`, §11).

use core::fmt;
use core::future::Future;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use opentelemetry::trace::{Span, SpanKind, Tracer};
use opentelemetry::{KeyValue, global};
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::config::ControllerConfig;
use workspace_model::declarations::{
    TreeSide, ValidationFinding, validate_installation_value, validate_stream_value,
    validate_tombstones_value,
};
use workspace_model::domain::{Lifecycle, StreamName};
use workspace_model::error::{ErrorClass, ModelError};
use workspace_model::quantities::parse_k8s_minor;
use workspace_model::strict_yaml::{SpanMap, parse_strict_yaml_with_spans};
use workspace_model::validate::{
    DeclarationSet, LoadedDoc, StreamEntry, ValidationOptions, sort_findings,
    validate_declaration_pr,
};

use crate::check::{CheckReport, CheckStatus, MAX_DECLARATION_FILE_BYTES};
use crate::gate::client::{
    CodeGateRequest, CodeGateResponse, DEFAULT_KERNEL_GATE_TIMEOUT, KernelGateClient,
    MtlsHttpKernelGateClient,
};
use crate::gate::mtls::{MtlsError, ReloadingSpiffeClientConfig, SpiffeMtlsConfig};
use crate::git::adapter::{
    CommitStatusState, CommitStatusWrite, DeclarationTreeSnapshot, FileTokenProvider, GitAdapter,
    GitError, GitSha, StatusContext, TreeEntryContent, TreeEntryKind, TreeFileEntry,
};
use crate::git::forgejo::{DEFAULT_GIT_HTTP_TIMEOUT, ForgejoConfig, ForgejoGitAdapter};
use crate::git::webhook::{
    DEFAULT_WEBHOOK_PATH, DEFAULT_WEBHOOK_SIGNATURE_HEADER, FileWebhookSecretSource,
    StaticWebhookSecretSource, WebhookDispatchOutcome, WebhookHandler, WebhookSecretSet,
    WebhookSecretSource, WebhookServer, WebhookServerConfig, WebhookTrigger,
};
use crate::lifecycle::{DetachedPruneInspector, DetachedPruneReporter, LifecycleStreamDiscovery};

/// Typed error returned by [`PrGatePipeline`] when Git itself cannot be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineError {
    GitFetch(GitError),
    GitStatusWrite {
        context: String,
        source: GitError,
    },
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    MtlsInit(MtlsError),
}

impl PipelineError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::GitFetch(err) => err.code(),
            Self::GitStatusWrite { source, .. } => source.code(),
            Self::InvalidConfig { .. } => "gate-pipeline-invalid-config",
            Self::MtlsInit(err) => err.code(),
        }
    }

    #[must_use]
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::GitFetch(err) => err.class(),
            Self::GitStatusWrite { source, .. } => source.class(),
            Self::InvalidConfig { .. } => ErrorClass::Invalid,
            Self::MtlsInit(err) => err.class(),
        }
    }
}

impl fmt::Display for PipelineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GitFetch(err) => write!(f, "failed to read pull request from Git: {err}"),
            Self::GitStatusWrite { context, source } => {
                write!(f, "failed to publish commit status `{context}`: {source}")
            }
            Self::InvalidConfig { field, reason } => {
                write!(
                    f,
                    "invalid Git/Gate runtime configuration `{field}`: {reason}"
                )
            }
            Self::MtlsInit(err) => write!(f, "failed to initialize SPIFFE mTLS config: {err}"),
        }
    }
}

impl core::error::Error for PipelineError {}

/// Live pre-gate checks required by the PR's base-vs-head declaration diff (`SPEC.md` §4.6).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PreGateTransitionRequirements {
    /// Streams removed between `base` and `head` requiring verified `detached` prune completion
    /// (`WS7` `DetachedPruneReporter`, `W36`).
    pub deleted_streams: Vec<StreamName>,
    /// `usesKernel: true` Streams leaving `draining` to `sleeping` or `detached` requiring K4
    /// `stream-open` confirmation (`quiesced == true` and zero open runs/holds/timers; `WS8b`, `W34`).
    pub quiesce_required_streams: Vec<StreamName>,
}

/// Pluggable read-only live pre-gate hook invoked before kernel `POST /v1/gate` (`SPEC.md` §4.6).
///
/// Implementations MUST fail closed (returning `Ok(false)` or `Err(...)`) whenever any required
/// Stream is not verified ready or live state cannot be queried.
pub trait PreGateHook: Send + Sync {
    /// Verifies that every Stream in `deleted_streams` is `detached` and has zero remaining
    /// cluster-scoped, cross-namespace, or external registrations (`WS7`, `W36`).
    fn check_detached_prune(
        &self,
        deleted_streams: &[StreamName],
    ) -> impl Future<Output = Result<bool, String>> + Send;

    /// Verifies that every Stream in `quiesce_required_streams` has `quiesced == true` and zero
    /// open runs, holds, and timers via kernel K4 `stream-open` (`WS8b`, `W34`).
    fn check_quiesce_ready(
        &self,
        quiesce_required_streams: &[StreamName],
    ) -> impl Future<Output = Result<bool, String>> + Send;
}

/// Default fail-closed [`PreGateHook`] used before `WS7` live prune reporting or `WS8b` K4
/// `stream-open` hooks are attached: refuses any Stream deletion or `usesKernel: true` drain exit
/// until a live verifier confirms readiness (`SPEC.md` §4.6, Invariant 4).
#[derive(Debug, Clone, Copy, Default)]
pub struct FailClosedPreGateHook;

impl PreGateHook for FailClosedPreGateHook {
    async fn check_detached_prune(&self, deleted_streams: &[StreamName]) -> Result<bool, String> {
        if deleted_streams.is_empty() {
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn check_quiesce_ready(
        &self,
        quiesce_required_streams: &[StreamName],
    ) -> Result<bool, String> {
        if quiesce_required_streams.is_empty() {
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Live [`PreGateHook`] backed by `WS7`'s read-only [`DetachedPruneReporter`] for Stream deletion
/// pull requests (`SPEC.md` §4.6, `W36`).
///
/// Fails closed on any Stream whose namespace is absent, not `detached`, carries remaining
/// objects, carries unverified checks, or encounters a Kubernetes API error. Also fails closed on
/// K4 `stream-open` transitions until `WS8b` supplies a live K4 verifier.
pub struct DetachedPruneReporterHook<D, I> {
    reporter: DetachedPruneReporter<D, I>,
}

impl<D, I> DetachedPruneReporterHook<D, I>
where
    D: LifecycleStreamDiscovery,
    I: DetachedPruneInspector,
{
    #[must_use]
    pub const fn new(reporter: DetachedPruneReporter<D, I>) -> Self {
        Self { reporter }
    }
}

impl<D, I> PreGateHook for DetachedPruneReporterHook<D, I>
where
    D: LifecycleStreamDiscovery,
    I: DetachedPruneInspector,
{
    async fn check_detached_prune(&self, deleted_streams: &[StreamName]) -> Result<bool, String> {
        for stream in deleted_streams {
            match self.reporter.report_stream(stream).await {
                Ok(Some(report)) if report.ready_for_deletion => {}
                Ok(Some(_)) => return Ok(false),
                Ok(None) => return Ok(false),
                Err(err) => return Err(err.code().to_owned()),
            }
        }
        Ok(true)
    }

    async fn check_quiesce_ready(
        &self,
        quiesce_required_streams: &[StreamName],
    ) -> Result<bool, String> {
        if quiesce_required_streams.is_empty() {
            Ok(true)
        } else {
            // shortcut: wire WS8b K4 stream-open query once nexus_v2 #139 (N51c) and WS8b merge
            Ok(false)
        }
    }
}

/// Complete deterministic outcome of evaluating one pull request through [`PrGatePipeline`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrGateOutcome {
    pub pr_number: u64,
    pub base_sha: GitSha,
    pub head_sha: GitSha,
    pub check_report: CheckReport,
    pub detached_prune_ready: bool,
    pub quiesce_ready: bool,
    pub gate_open: bool,
    pub gate_status: CommitStatusState,
    pub decision: Option<CodeGateResponse>,
    pub kernel_error_code: Option<&'static str>,
}

/// End-to-end pull-request Gate evaluation pipeline (`SPEC.md` §§4.6, 7.2, 8.1–8.3, `W35`).
pub struct PrGatePipeline<G, K, H = FailClosedPreGateHook> {
    git: G,
    kernel: K,
    pre_gate_hook: H,
    validation_options: ValidationOptions,
}

impl<G, K> PrGatePipeline<G, K, FailClosedPreGateHook>
where
    G: GitAdapter,
    K: KernelGateClient,
{
    /// Constructs a pipeline using the default fail-closed pre-gate hook and default `U18`
    /// validation options.
    #[must_use]
    pub fn new(git: G, kernel: K) -> Self {
        Self {
            git,
            kernel,
            pre_gate_hook: FailClosedPreGateHook,
            validation_options: ValidationOptions::default(),
        }
    }
}

impl<G, K, H> PrGatePipeline<G, K, H>
where
    G: GitAdapter,
    K: KernelGateClient,
    H: PreGateHook,
{
    /// Constructs a pipeline with explicit pre-gate live hooks and `WS4b` validation options.
    #[must_use]
    pub const fn with_hook_and_options(
        git: G,
        kernel: K,
        pre_gate_hook: H,
        validation_options: ValidationOptions,
    ) -> Self {
        Self {
            git,
            kernel,
            pre_gate_hook,
            validation_options,
        }
    }

    /// Borrows the configured [`GitAdapter`].
    #[must_use]
    pub const fn git(&self) -> &G {
        &self.git
    }

    /// Borrows the configured [`KernelGateClient`].
    #[must_use]
    pub const fn kernel(&self) -> &K {
        &self.kernel
    }

    /// Evaluates pull request `pr_number` end to end, publishing both `<statusContext>/check` and
    /// `<statusContext>/gate` statuses against the authoritative `head_sha` read from Git.
    pub async fn evaluate_pull_request(
        &self,
        pr_number: u64,
    ) -> Result<PrGateOutcome, PipelineError> {
        let tracer = global::tracer("workspace-controller");
        let mut span = tracer
            .span_builder("gate.evaluate_pull_request")
            .with_kind(SpanKind::Internal)
            .with_attributes(vec![
                KeyValue::new("workspace.task_id", LOCAL_OPERATIONAL_TASK_LABEL),
                KeyValue::new(
                    "workspace.pr_number",
                    i64::try_from(pr_number).unwrap_or(i64::MAX),
                ),
            ])
            .start(&tracer);
        let (trace_id, span_id) = span_ids(&span);

        // 1. Read authoritative PR metadata & base/head declaration trees directly from Git.
        let snapshot = match self.git.fetch_pull_request_snapshot(pr_number).await {
            Ok(s) => s,
            Err(err) => {
                span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
                tracing::error!(
                    event = "pr_gate_git_fetch_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    pr_number = pr_number,
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                    trace_id = %trace_id,
                    span_id = %span_id,
                );
                span.end();
                return Err(PipelineError::GitFetch(err));
            }
        };

        span.set_attribute(KeyValue::new(
            "workspace.head_sha",
            snapshot.head_sha.as_str().to_owned(),
        ));

        // 2. Run deterministic WS4b declaration validation over authoritative base & head trees.
        let (check_report, transition_reqs) = validate_declaration_trees(
            &snapshot.base_tree,
            &snapshot.head_tree,
            &self.validation_options,
        );
        let check_passed = check_report.is_ok();

        // 3. Publish `<statusContext>/check` status.
        let check_context = self.git.status_context().check_context();
        let check_write = build_check_status_write(&check_context, &check_report);
        if let Err(err) = self
            .git
            .publish_commit_status(&snapshot.head_sha, &check_write)
            .await
        {
            span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
            tracing::error!(
                event = "pr_gate_check_status_write_failed",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                pr_number = pr_number,
                head_sha = %snapshot.head_sha,
                context = %check_context,
                error_code = err.code(),
                error_class = err.class().as_str(),
                trace_id = %trace_id,
                span_id = %span_id,
            );
            span.end();
            return Err(PipelineError::GitStatusWrite {
                context: check_context,
                source: err,
            });
        }

        // 4. Evaluate pluggable live pre-gate hooks (detached prune + K4 quiesce) — strictly fail closed.
        let (detached_prune_ready, prune_block_reason) =
            if transition_reqs.deleted_streams.is_empty() {
                (true, None)
            } else if !check_passed {
                (false, Some("declaration check failed".to_owned()))
            } else {
                match self
                    .pre_gate_hook
                    .check_detached_prune(&transition_reqs.deleted_streams)
                    .await
                {
                    Ok(true) => (true, None),
                    Ok(false) => (
                        false,
                        Some("detached Stream prune verification not complete".to_owned()),
                    ),
                    Err(code) => (
                        false,
                        Some(format!("detached prune verifier unavailable ({code})")),
                    ),
                }
            };

        let (quiesce_ready, quiesce_block_reason) =
            if transition_reqs.quiesce_required_streams.is_empty() {
                (true, None)
            } else if !check_passed {
                (false, Some("declaration check failed".to_owned()))
            } else {
                match self
                    .pre_gate_hook
                    .check_quiesce_ready(&transition_reqs.quiesce_required_streams)
                    .await
                {
                    Ok(true) => (true, None),
                    Ok(false) => (
                        false,
                        Some("Stream quiesce / K4 stream-open check not ready".to_owned()),
                    ),
                    Err(code) => (
                        false,
                        Some(format!("Stream quiesce verifier unavailable ({code})")),
                    ),
                }
            };

        // 5. Call kernel Gate (kind: code) over SPIFFE mTLS ONLY when check & pre-gate checks pass,
        //    and compute fail-closed `<statusContext>/gate` status.
        let gate_context = self.git.status_context().gate_context();
        let pre_gate_ok = detached_prune_ready && quiesce_ready;

        let (gate_open, gate_status, gate_description, decision, kernel_error_code) =
            if !check_passed {
                (
                    false,
                    CommitStatusState::Failure,
                    format!(
                        "Gate closed: declaration check failed with {} finding(s)",
                        check_report.findings.len()
                    ),
                    None,
                    None,
                )
            } else if !detached_prune_ready {
                let reason = prune_block_reason
                    .as_deref()
                    .unwrap_or("detached prune check not ready");
                (
                    false,
                    CommitStatusState::Failure,
                    format!("Gate closed (fail closed): {reason}"),
                    None,
                    None,
                )
            } else if !quiesce_ready {
                let reason = quiesce_block_reason
                    .as_deref()
                    .unwrap_or("Stream quiesce check not ready");
                (
                    false,
                    CommitStatusState::Failure,
                    format!("Gate closed (fail closed): {reason}"),
                    None,
                    None,
                )
            } else {
                let request = CodeGateRequest::new(
                    snapshot.repository.clone(),
                    snapshot.pr_number,
                    snapshot.base_sha.as_str(),
                    snapshot.head_sha.as_str(),
                    check_passed,
                    detached_prune_ready,
                    quiesce_ready,
                );
                match self.kernel.evaluate_code_gate(&request).await {
                    Ok(resp) => {
                        // Defense in depth: gate can ONLY open when every precondition AND
                        // `resp.open` are all strictly true.
                        let is_open = check_passed && pre_gate_ok && resp.open;
                        if is_open {
                            let desc = format!(
                                "Gate open (decision {}, risk class {})",
                                resp.decision_id, resp.risk_class
                            );
                            (true, CommitStatusState::Success, desc, Some(resp), None)
                        } else {
                            let desc = format!(
                                "Gate closed: {} (decision {}, risk class {})",
                                resp.reason_code, resp.decision_id, resp.risk_class
                            );
                            (false, CommitStatusState::Failure, desc, Some(resp), None)
                        }
                    }
                    Err(err) => {
                        // Invariant 4 / W35: fail closed on any kernel 503, outage, timeout,
                        // TLS/SPIFFE rejection, or malformed response.
                        let code = err.code();
                        let desc = format!("Gate unavailable (fail closed): {code}");
                        (false, CommitStatusState::Error, desc, None, Some(code))
                    }
                }
            };

        let gate_write =
            CommitStatusWrite::new(&gate_context, gate_status, &gate_description, None);
        if let Err(err) = self
            .git
            .publish_commit_status(&snapshot.head_sha, &gate_write)
            .await
        {
            span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
            tracing::error!(
                event = "pr_gate_status_write_failed",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                pr_number = pr_number,
                head_sha = %snapshot.head_sha,
                context = %gate_context,
                error_code = err.code(),
                error_class = err.class().as_str(),
                trace_id = %trace_id,
                span_id = %span_id,
            );
            span.end();
            return Err(PipelineError::GitStatusWrite {
                context: gate_context,
                source: err,
            });
        }

        let decision_id_str = decision
            .as_ref()
            .map(|d| d.decision_id.as_str())
            .unwrap_or("");
        let reason_code_str = decision
            .as_ref()
            .map(|d| d.reason_code.as_str())
            .or(kernel_error_code)
            .unwrap_or(if check_passed {
                "pre_gate_blocked"
            } else {
                "check_failed"
            });

        span.set_attribute(KeyValue::new("workspace.check_passed", check_passed));
        span.set_attribute(KeyValue::new("workspace.gate_open", gate_open));
        if !decision_id_str.is_empty() {
            span.set_attribute(KeyValue::new(
                "workspace.decision_id",
                decision_id_str.to_owned(),
            ));
        }

        tracing::info!(
            event = "pr_gate_evaluated",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            pr_number = pr_number,
            base_sha = %snapshot.base_sha,
            head_sha = %snapshot.head_sha,
            check_passed = check_passed,
            findings_count = check_report.findings.len(),
            detached_prune_ready = detached_prune_ready,
            quiesce_ready = quiesce_ready,
            gate_open = gate_open,
            gate_status = gate_status.as_str(),
            decision_id = decision_id_str,
            reason_code = reason_code_str,
            trace_id = %trace_id,
            span_id = %span_id,
        );
        span.end();

        Ok(PrGateOutcome {
            pr_number,
            base_sha: snapshot.base_sha,
            head_sha: snapshot.head_sha,
            check_report,
            detached_prune_ready,
            quiesce_ready,
            gate_open,
            gate_status,
            decision,
            kernel_error_code,
        })
    }

    /// Re-evaluates all open pull requests targeting `base_branch` after a base-branch push
    /// (`SPEC.md` §7.2 `recomputeOnPushAndBaseChange: true`).
    pub async fn recompute_open_pull_requests_for_base(
        &self,
        base_branch: &str,
    ) -> Result<Vec<Result<PrGateOutcome, PipelineError>>, PipelineError> {
        let open_prs = self
            .git
            .list_open_pull_requests_for_base(base_branch)
            .await
            .map_err(PipelineError::GitFetch)?;
        let mut results = Vec::with_capacity(open_prs.len());
        for pr_number in open_prs {
            results.push(self.evaluate_pull_request(pr_number).await);
        }
        Ok(results)
    }
}

impl<G, K, H> WebhookHandler for PrGatePipeline<G, K, H>
where
    G: GitAdapter + 'static,
    K: KernelGateClient + 'static,
    H: PreGateHook + 'static,
{
    async fn handle_trigger(&self, trigger: WebhookTrigger) -> WebhookDispatchOutcome {
        match trigger {
            WebhookTrigger::PullRequest { pr_number, .. } => {
                match self.evaluate_pull_request(pr_number).await {
                    Ok(outcome) => WebhookDispatchOutcome::processed(pr_number, outcome.gate_open),
                    Err(_) => WebhookDispatchOutcome::unavailable(),
                }
            }
            WebhookTrigger::BaseBranchPush { branch, .. } => {
                match self.recompute_open_pull_requests_for_base(&branch).await {
                    Ok(_) => WebhookDispatchOutcome::processed_push(),
                    Err(_) => WebhookDispatchOutcome::unavailable(),
                }
            }
            WebhookTrigger::Ignored { .. } => WebhookDispatchOutcome::ignored(),
        }
    }
}

/// Validates authoritative `base` and `head` [`DeclarationTreeSnapshot`] trees using the exact
/// `WS4b` strict-YAML, schema, and cross-file validation rules (`workspace_model::validate`),
/// returning both the deterministic [`CheckReport`] and any live pre-gate transition requirements.
#[must_use]
pub fn validate_declaration_trees(
    base: &DeclarationTreeSnapshot,
    head: &DeclarationTreeSnapshot,
    opts: &ValidationOptions,
) -> (CheckReport, PreGateTransitionRequirements) {
    let mut findings = Vec::new();
    let (base_set, base_files_checked) = load_snapshot_tree(base, TreeSide::Base, &mut findings);
    let (head_set, head_files_checked) = load_snapshot_tree(head, TreeSide::Head, &mut findings);

    let cross_findings = validate_declaration_pr(&base_set, &head_set, opts);
    findings.extend(cross_findings);
    sort_findings(&mut findings);

    let transition_reqs = compute_transition_requirements(&base_set, &head_set);
    let status = if findings.is_empty() {
        CheckStatus::Ok
    } else {
        CheckStatus::Failed
    };

    let report = CheckReport {
        status,
        base_files_checked,
        head_files_checked,
        findings,
    };
    (report, transition_reqs)
}

fn load_snapshot_tree(
    tree: &DeclarationTreeSnapshot,
    side: TreeSide,
    findings: &mut Vec<ValidationFinding>,
) -> (DeclarationSet, usize) {
    let mut set = DeclarationSet::default();
    let mut checked = 0usize;

    let mut root_sorted: Vec<&TreeFileEntry> = tree.root_entries.iter().collect();
    root_sorted.sort_by(|a, b| a.name.cmp(&b.name));

    let mut has_valid_streams_dir = false;

    for entry in root_sorted {
        let name = entry.name.as_str();
        if name.starts_with('.') {
            continue;
        }
        if entry.kind == TreeEntryKind::Symlink {
            if name == "installation.yaml" {
                set.has_installation_file = true;
            } else if name == "tombstones.yaml" {
                set.has_tombstones_file = true;
            }
            findings.push(ValidationFinding::new(
                "declaration-symlink-forbidden",
                side,
                name,
                1,
                1,
                "D20",
                "symlinks are forbidden inside declaration trees",
            ));
            continue;
        }

        match name {
            "installation.yaml" => {
                set.has_installation_file = true;
                if entry.kind != TreeEntryKind::File {
                    findings.push(ValidationFinding::new(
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
                if let Some((value, spans)) = parse_entry_strict(
                    &entry.content,
                    "installation.yaml",
                    side,
                    &mut checked,
                    findings,
                ) {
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
                if entry.kind != TreeEntryKind::File {
                    findings.push(ValidationFinding::new(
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
                if let Some((value, spans)) = parse_entry_strict(
                    &entry.content,
                    "tombstones.yaml",
                    side,
                    &mut checked,
                    findings,
                ) {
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
                findings.push(ValidationFinding::new(
                    "unexpected-declaration-file",
                    side,
                    name,
                    1,
                    1,
                    "W1",
                    format!(
                        "`{name}` uses `.yml`; declaration files must use `.yaml` (`SPEC.md` §4.1)"
                    ),
                ));
            }
            "streams" => {
                if entry.kind != TreeEntryKind::Directory {
                    findings.push(ValidationFinding::new(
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
                has_valid_streams_dir = true;
            }
            _ => {}
        }
    }

    if has_valid_streams_dir || !tree.streams_entries.is_empty() {
        let mut streams_sorted: Vec<&TreeFileEntry> = tree.streams_entries.iter().collect();
        streams_sorted.sort_by(|a, b| a.name.cmp(&b.name));

        for entry in streams_sorted {
            let name = entry.name.as_str();
            let rel = format!("streams/{name}");
            if entry.kind == TreeEntryKind::Symlink {
                if let Some(stem) = name.strip_suffix(".yaml") {
                    set.present_stream_stems.insert(stem.to_owned());
                }
                findings.push(ValidationFinding::new(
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
                if let Some(stem) = name.strip_suffix(".yaml") {
                    set.present_stream_stems.insert(stem.to_owned());
                }
                findings.push(ValidationFinding::new(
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
            if entry.kind == TreeEntryKind::Directory {
                findings.push(ValidationFinding::new(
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
            let Some(stem) = name.strip_suffix(".yaml") else {
                findings.push(ValidationFinding::new(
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

            if let Some((value, spans)) =
                parse_entry_strict(&entry.content, &rel, side, &mut checked, findings)
            {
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
    }

    (set, checked)
}

fn parse_entry_strict(
    content: &TreeEntryContent,
    rel: &str,
    side: TreeSide,
    checked: &mut usize,
    findings: &mut Vec<ValidationFinding>,
) -> Option<(serde_json::Value, SpanMap)> {
    let text = match content {
        TreeEntryContent::Utf8(s) => {
            if s.len() as u64 > MAX_DECLARATION_FILE_BYTES {
                findings.push(ValidationFinding::new(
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
            s.as_str()
        }
        TreeEntryContent::TooLarge => {
            findings.push(ValidationFinding::new(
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
        TreeEntryContent::InvalidUtf8 | TreeEntryContent::None => {
            findings.push(ValidationFinding::new(
                "declaration-unreadable",
                side,
                rel,
                1,
                1,
                "D20",
                "failed to read UTF-8 declaration file from Git",
            ));
            return None;
        }
    };

    *checked = checked.saturating_add(1);
    match parse_strict_yaml_with_spans(text) {
        Ok(parsed) => Some(parsed),
        Err(err) => {
            let (line, column) = match &err {
                ModelError::StrictYaml { line, column, .. } => (*line, *column),
                _ => (1, 1),
            };
            findings.push(ValidationFinding::new(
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

fn compute_transition_requirements(
    base: &DeclarationSet,
    head: &DeclarationSet,
) -> PreGateTransitionRequirements {
    let head_by_name: BTreeMap<&str, &StreamEntry> = head
        .streams
        .iter()
        .map(|e| (e.loaded.doc.stream.name.as_str(), e))
        .collect();
    let head_by_stem: BTreeMap<&str, &StreamEntry> = head
        .streams
        .iter()
        .map(|e| (e.file_stem.as_str(), e))
        .collect();

    let mut deleted = BTreeSet::new();
    let mut quiesce_needed = BTreeSet::new();

    for b_entry in &base.streams {
        let bs = &b_entry.loaded.doc.stream;
        let Some(stream_name) = StreamName::parse(&bs.name).ok() else {
            continue;
        };

        if let Some(h_entry) = head_by_name.get(bs.name.as_str()) {
            let hs = &h_entry.loaded.doc.stream;
            if bs.uses_kernel
                && bs.lifecycle == Lifecycle::Draining
                && matches!(hs.lifecycle, Lifecycle::Sleeping | Lifecycle::Detached)
            {
                quiesce_needed.insert(stream_name);
            }
            continue;
        }

        if head_by_stem.contains_key(b_entry.file_stem.as_str())
            || head.present_stream_stems.contains(&b_entry.file_stem)
        {
            continue;
        }

        deleted.insert(stream_name);
    }

    PreGateTransitionRequirements {
        deleted_streams: deleted.into_iter().collect(),
        quiesce_required_streams: quiesce_needed.into_iter().collect(),
    }
}

fn build_check_status_write(context: &str, report: &CheckReport) -> CommitStatusWrite {
    if report.is_ok() {
        let desc = format!(
            "Declaration check passed ({} base, {} head files)",
            report.base_files_checked, report.head_files_checked
        );
        CommitStatusWrite::new(context, CommitStatusState::Success, &desc, None)
    } else {
        let desc = match report.findings.first() {
            Some(first) => format!(
                "Declaration check failed ({} finding(s)): [{} {}] {}: {}",
                report.findings.len(),
                first.code,
                first.rule_ref,
                first.path,
                first.message
            ),
            None => "Declaration check failed".to_owned(),
        };
        CommitStatusWrite::new(context, CommitStatusState::Failure, &desc, None)
    }
}

fn span_ids(span: &impl Span) -> (String, String) {
    let sc = span.span_context();
    if sc.is_valid() {
        (sc.trace_id().to_string(), sc.span_id().to_string())
    } else {
        (String::new(), String::new())
    }
}

/// Optional runtime configuration for wiring the `WS8a` Git webhook listener and PR Gate pipeline
/// into `workspace-controller serve` (`SPEC.md` §§4.2, 7.2, 8.1–8.3; `W7`).
#[derive(Clone)]
pub struct GitGateRuntimeConfig {
    pub webhook: WebhookServerConfig,
    pub secret_source: WebhookSecretSourceConfig,
    pub forgejo: ForgejoConfig,
    pub token_file: PathBuf,
    pub kernel_base_url: String,
    pub spiffe_mtls: SpiffeMtlsConfig,
    pub validation_options: ValidationOptions,
}

/// Configured source for inbound webhook HMAC-SHA256 verification secrets.
#[derive(Clone)]
pub enum WebhookSecretSourceConfig {
    Directory(PathBuf),
    Static(WebhookSecretSet),
}

impl GitGateRuntimeConfig {
    /// Loads optional `WS8a` Git webhook + PR Gate configuration from [`ControllerConfig`] and
    /// environment variables.
    ///
    /// Returns `Ok(None)` when `WORKSPACE_CONTROLLER_WEBHOOK_LISTEN_ADDR` is unset so minimal
    /// controller startup runs cleanly without Git/Gate configuration. When set, every required
    /// installation parameter (`W7` — zero hardcoded defaults) is validated fail-closed.
    pub fn from_controller_config_and_env<F>(
        controller: &ControllerConfig,
        env_lookup: F,
    ) -> Result<Option<Self>, PipelineError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let non_empty = |key: &str| -> Option<String> {
            env_lookup(key).and_then(|raw| {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                }
            })
        };

        let Some(raw_listen) = non_empty("WORKSPACE_CONTROLLER_WEBHOOK_LISTEN_ADDR") else {
            return Ok(None);
        };
        let listen_addr =
            raw_listen
                .parse::<SocketAddr>()
                .map_err(|_| PipelineError::InvalidConfig {
                    field: "webhookListenAddr",
                    reason: "must be a valid ip:port socket address",
                })?;

        let mut webhook = WebhookServerConfig::new(listen_addr);
        if let Some(path) = non_empty("WORKSPACE_CONTROLLER_WEBHOOK_PATH") {
            webhook = webhook
                .with_path(path)
                .map_err(|_| PipelineError::InvalidConfig {
                    field: "webhookPath",
                    reason: "must start with `/` and be 1..=256 printable bytes",
                })?;
        } else {
            webhook.path = DEFAULT_WEBHOOK_PATH.to_owned();
        }
        if let Some(header) = non_empty("WORKSPACE_CONTROLLER_WEBHOOK_SIGNATURE_HEADER") {
            webhook = webhook.with_signature_header(header).map_err(|_| {
                PipelineError::InvalidConfig {
                    field: "webhookSignatureHeader",
                    reason: "must match ^[A-Za-z][A-Za-z0-9-]{0,63}$",
                }
            })?;
        } else {
            webhook.signature_header = DEFAULT_WEBHOOK_SIGNATURE_HEADER.to_owned();
        }

        let secret_source = if let Some(dir) = non_empty("WORKSPACE_CONTROLLER_WEBHOOK_SECRET_DIR")
        {
            WebhookSecretSourceConfig::Directory(PathBuf::from(dir))
        } else {
            let current = controller
                .webhook_hmac_secret
                .as_ref()
                .map(|s| s.expose().as_bytes().to_vec())
                .ok_or(PipelineError::InvalidConfig {
                    field: "webhookHmacSecret",
                    reason: "must configure WORKSPACE_CONTROLLER_WEBHOOK_SECRET_DIR or webhookHmacSecret",
                })?;
            let previous = non_empty("WORKSPACE_CONTROLLER_WEBHOOK_HMAC_SECRET_PREVIOUS")
                .map(String::into_bytes);
            let set = WebhookSecretSet::new(current, previous).map_err(|_| {
                PipelineError::InvalidConfig {
                    field: "webhookHmacSecret",
                    reason: "webhook HMAC secret must be non-empty",
                }
            })?;
            WebhookSecretSourceConfig::Static(set)
        };

        let api_url =
            non_empty("WORKSPACE_CONTROLLER_GIT_API_URL").ok_or(PipelineError::InvalidConfig {
                field: "gitApiUrl",
                reason: "must be set when webhook listener is enabled",
            })?;
        let decl_repo = non_empty("WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO").ok_or(
            PipelineError::InvalidConfig {
                field: "gitDeclarationRepo",
                reason: "must be set when webhook listener is enabled",
            },
        )?;
        let raw_status_ctx = non_empty("WORKSPACE_CONTROLLER_GIT_STATUS_CONTEXT").ok_or(
            PipelineError::InvalidConfig {
                field: "gitStatusContext",
                reason: "must be configured via installation git.statusContext (no hardcoded default, W7)",
            },
        )?;
        let status_context =
            StatusContext::parse(&raw_status_ctx).map_err(|_| PipelineError::InvalidConfig {
                field: "gitStatusContext",
                reason: "must match git.schema.json statusContext pattern",
            })?;
        let git_ca_bundle = non_empty("WORKSPACE_CONTROLLER_GIT_CA_BUNDLE_FILE").map(PathBuf::from);

        let forgejo = ForgejoConfig::new_with_options(
            &api_url,
            &decl_repo,
            status_context,
            git_ca_bundle,
            false,
            DEFAULT_GIT_HTTP_TIMEOUT,
        )
        .map_err(|_| PipelineError::InvalidConfig {
            field: "gitApiUrl",
            reason: "invalid HTTPS Git API URL, declarationRepo, or CA bundle",
        })?;

        let token_file = PathBuf::from(
            non_empty("WORKSPACE_CONTROLLER_GIT_TOKEN_FILE").ok_or(
                PipelineError::InvalidConfig {
                    field: "gitTokenFile",
                    reason: "short-lived projected OIDC token file path is required (zero static PAT, U24)",
                },
            )?,
        );

        let kernel_base_url = non_empty("WORKSPACE_CONTROLLER_KERNEL_API_URL").ok_or(
            PipelineError::InvalidConfig {
                field: "kernelApiUrl",
                reason: "must be configured as https:// URL when PR Gate is enabled",
            },
        )?;
        let svid_cert = PathBuf::from(
            non_empty("WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE").ok_or(
                PipelineError::InvalidConfig {
                    field: "spiffeSvidCertFile",
                    reason: "must be configured when PR Gate is enabled",
                },
            )?,
        );
        let svid_key = PathBuf::from(
            non_empty("WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE").ok_or(
                PipelineError::InvalidConfig {
                    field: "spiffeSvidKeyFile",
                    reason: "must be configured when PR Gate is enabled",
                },
            )?,
        );
        let trust_bundle = PathBuf::from(
            non_empty("WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE").ok_or(
                PipelineError::InvalidConfig {
                    field: "spiffeTrustBundleFile",
                    reason: "must be configured when PR Gate is enabled",
                },
            )?,
        );
        let controller_spiffe_id = non_empty("WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID").ok_or(
            PipelineError::InvalidConfig {
                field: "controllerSpiffeId",
                reason: "must be configured via core.controllerSpiffeId (W7)",
            },
        )?;
        let kernel_spiffe_id = non_empty("WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID").ok_or(
            PipelineError::InvalidConfig {
                field: "kernelSpiffeId",
                reason: "must be configured via core.kernelSpiffeId (W7)",
            },
        )?;

        let spiffe_mtls = SpiffeMtlsConfig::new(
            svid_cert,
            svid_key,
            trust_bundle,
            controller_spiffe_id,
            kernel_spiffe_id,
        )
        .map_err(|_| PipelineError::InvalidConfig {
            field: "spiffeIds",
            reason: "controllerSpiffeId and kernelSpiffeId must be valid spiffe:// URIs",
        })?;

        let host_k8s_minor = match non_empty("WORKSPACE_CONTROLLER_HOST_K8S_MINOR") {
            Some(raw) => Some(
                parse_k8s_minor(&raw).map_err(|_| PipelineError::InvalidConfig {
                    field: "hostK8sMinor",
                    reason: "must have canonical MAJOR.MINOR format",
                })?,
            ),
            None => None,
        };

        Ok(Some(Self {
            webhook,
            secret_source,
            forgejo,
            token_file,
            kernel_base_url,
            spiffe_mtls,
            validation_options: ValidationOptions {
                host_k8s_minor,
                ..ValidationOptions::default()
            },
        }))
    }
}

/// Spawns the production `WS8a` Git webhook server wired to [`ForgejoGitAdapter`] and
/// [`MtlsHttpKernelGateClient`] (reloading SPIFFE X.509 mTLS credentials from disk without restart).
pub async fn start_git_gate_webhook_server(
    config: GitGateRuntimeConfig,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<WebhookServer, PipelineError> {
    let mtls = Arc::new(
        ReloadingSpiffeClientConfig::new(config.spiffe_mtls).map_err(PipelineError::MtlsInit)?,
    );
    let kernel_client =
        MtlsHttpKernelGateClient::new(&config.kernel_base_url, mtls, DEFAULT_KERNEL_GATE_TIMEOUT)
            .map_err(|_| PipelineError::InvalidConfig {
            field: "kernelApiUrl",
            reason: "must be a valid https:// URL without credentials",
        })?;
    let git_adapter =
        ForgejoGitAdapter::new(config.forgejo, FileTokenProvider::new(config.token_file));
    let pipeline = Arc::new(PrGatePipeline::with_hook_and_options(
        git_adapter,
        kernel_client,
        FailClosedPreGateHook,
        config.validation_options,
    ));

    match config.secret_source {
        WebhookSecretSourceConfig::Directory(dir) => {
            let source = Arc::new(FileWebhookSecretSource::new(dir));
            start_server_inner(config.webhook, source, pipeline, shutdown_rx).await
        }
        WebhookSecretSourceConfig::Static(set) => {
            let source = Arc::new(StaticWebhookSecretSource::new(set));
            start_server_inner(config.webhook, source, pipeline, shutdown_rx).await
        }
    }
}

async fn start_server_inner<S, H>(
    cfg: WebhookServerConfig,
    secrets: Arc<S>,
    handler: Arc<H>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<WebhookServer, PipelineError>
where
    S: WebhookSecretSource + 'static,
    H: WebhookHandler,
{
    WebhookServer::start(cfg, secrets, handler, shutdown_rx)
        .await
        .map_err(PipelineError::GitFetch)
}

/// Drains an optional running [`WebhookServer`] cleanly within `budget`.
pub async fn stop_webhook_server(
    server: Option<(tokio::sync::watch::Sender<bool>, WebhookServer)>,
    budget: Duration,
) {
    let Some((stop_tx, srv)) = server else {
        return;
    };
    let _ = stop_tx.send(true);
    srv.join(budget).await;
}
