//! Feature: WS8a, WS-ENT-2, WS-ENT-1, WS-COST-6
//!
//! Deterministic pull-request Gate pipeline (`SPEC.md` §§4.6, 5.6, 7.2, 8.1–8.5, 11, `W35`,
//! Invariant 4).
//!
//! Flow on every authenticated webhook trigger (and on `Application/kernel` `Synced`+`Healthy`
//! transitions in kernel-enabled installations):
//! 1. Acquire a per-PR async serialization mutex so concurrent webhooks for the same PR cannot
//!    interleave out of order.
//! 2. Fetch authoritative PR metadata (`base_sha`, `head_sha`, `base_branch`, `merge_base`)
//!    directly from Git via [`GitAdapter`] (never trusting webhook body SHAs or file lists).
//! 3. Immediately post `<git.statusContext>/gate = pending` on `head_sha` so no stale green status
//!    can survive any subsequent Git, check, kernel, or shutdown failure.
//! 4. Fail closed (`pr-branch-out-of-date`) whenever `merge_base` is absent/empty OR
//!    `merge_base != base_sha` (`SPEC.md` §8.4), preventing stale-branch bypass of cross-Stream
//!    `W38` rules and unjudged behind-base `declarations.authority` merges.
//! 5. Fetch authoritative `base` and `head` declaration trees directly from Git; on any fetch
//!    error, make a best-effort post of `<git.statusContext>/gate = error` and fail closed.
//! 6. Run the deterministic `WS4b` + `WS-ENT-2` declaration validator (`workspace_model::validate`)
//!    over `base` and `head` with 1-to-1 parity to offline `workspace-controller check`.
//! 7. Publish `<git.statusContext>/check` (`success` iff 0 findings, else `failure`).
//! 8. Run pluggable read-only pre-gate live hooks (`WS7` detached-prune check on Stream deletion
//!    and `WS8b` K4 `stream-open` quiesce check on `draining -> sleeping/detached`, both failing
//!    closed when unverified or unconfigured).
//! 9. Call [`KernelGateClient::evaluate_code_gate`] (`POST /v1/gate`, `kind: "code"`) — and when
//!    canonical `declarations.authority` changed between `base` and `head`, also call
//!    [`KernelGateClient::publish_blob`] (`POST /v1/publish`, verifying `response.digest == after`)
//!    followed by [`KernelGateClient::evaluate_authority_gate`] (`POST /v1/gate`,
//!    `kind: "authority"`, zero `author` field) — over SPIFFE X.509 mTLS ONLY when `check` and
//!    pre-gate checks pass, using a strictly monotonic fresh `time` on every evaluation.
//! 10. Before posting `<git.statusContext>/gate = success`, re-read PR metadata from Git to verify
//!     neither `base_sha` nor `head_sha` moved during evaluation; if either changed, refuse to
//!     post `success` and leave `pending`.
//! 11. Publish `<git.statusContext>/gate` as `success` **IFF** `check_passed &&
//!     detached_prune_ready && quiesce_ready && code_open && authority_open_if_changed &&
//!     shas_unchanged`; otherwise fail closed (`failure` / `error` / `pending`).
//!
//! Zero model calls anywhere on this path (`W35`, §11).

use core::fmt;
use core::future::Future;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use opentelemetry::trace::{Span, SpanKind, Tracer};
use opentelemetry::{KeyValue, global};
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::adapter::{
    ADAPTER_BINDING_FILENAME, ADAPTER_BINDING_GATE_OBJECT_KEY, ADAPTER_KEYS_FILENAME,
    ADAPTER_KEYS_GATE_OBJECT_KEY, ADAPTER_YAML_FILENAME, ADAPTER_YAML_GATE_OBJECT_KEY,
    MAX_ADAPTER_KEYS_FILE_BYTES, validate_adapter_binding_json, validate_adapter_keys_json,
    validate_adapter_yaml_value,
};
use workspace_model::budgets::{BUDGETS_REPO_PATH, validate_budgets_value};
use workspace_model::canonical::EMPTY_BOOTSTRAP_AUTHORITY_CANONICAL;
use workspace_model::config::ControllerConfig;
use workspace_model::declarations::{
    DEFAULT_BOARD_EPIC_LABEL, DEFAULT_BOARD_TASK_LABEL, InstallationSpec, TreeSide,
    ValidationFinding, validate_installation_value, validate_stream_value,
    validate_tombstones_value,
};
use workspace_model::domain::{DnsLabel, Lifecycle, StreamName};
use workspace_model::enterprise::{
    ENTERPRISE_GATE_OBJECT_KEY, KERNEL_GENERATED_FILENAME, KERNEL_GENERATED_REPO_PATH,
    validate_enterprise_binding_value, validate_kernel_generated_value,
};
use workspace_model::error::{ErrorClass, ModelError};
use workspace_model::quantities::{is_adapter_name, is_scheduler_name, parse_k8s_minor};
use workspace_model::scheduler::{
    SCHEDULER_YAML_FILENAME, SCHEDULER_YAML_GATE_OBJECT_KEY, validate_scheduler_yaml_value,
};
use workspace_model::strict_yaml::{
    SpanMap, StrictYamlLimits, parse_strict_yaml_with_spans_and_limits,
};
use workspace_model::validate::{
    DeclarationSet, LoadedAdapterSlot, LoadedDoc, LoadedSchedulerSlot, StreamEntry,
    ValidationOptions, collect_base_b3a_partitions, sort_findings,
    validate_declaration_pr_with_verified_partitions,
};

use crate::check::{
    CheckReport, CheckStatus, MAX_DECLARATION_FILE_BYTES, MAX_KERNEL_GENERATED_FILE_BYTES,
    verify_adapter_keys_ed25519, verify_approval_keys_ed25519, verify_partition_keys_ed25519,
};
use crate::gate::client::{
    AuthorityChangeBody, AuthorityGateRequest, AuthorityGenesisAttestation, CellKeyList,
    CodeChangeBody, CodeGateRequest, CodeGateResponse, DEFAULT_KERNEL_GATE_TIMEOUT,
    KernelGateClient, KernelGateError, MtlsHttpKernelGateClient, PartitionCosignAttestation,
    PublishResponse, compute_s2_policy_digest, parse_genesis_attestation_from_pr_body,
    parse_partition_cosign_attestations_from_pr_body, sha256_prefixed_hex,
    verify_partition_cosign_attestations,
};
use crate::gate::kernel_watch::{LeaderCheckFn, spawn_kernel_application_watcher_with_leader};
use crate::gate::mtls::MtlsError;
use crate::git::adapter::{
    BoardIssue, CommitStatusState, CommitStatusWrite, DeclarationTreeSnapshot, GitAdapter,
    GitError, GitSha, GitTokenFileProvider, PullRequestMetadata, StatusContext, TreeEntryContent,
    TreeEntryKind, TreeFileEntry, parse_repo_owner_and_name,
};
use crate::git::forgejo::{
    DEFAULT_GIT_HTTP_TIMEOUT, ForgejoConfig, ForgejoGitAdapter, OidcClientAssertionTokenProvider,
};
use crate::git::webhook::{
    DEFAULT_WEBHOOK_PATH, DEFAULT_WEBHOOK_SIGNATURE_HEADER, FileWebhookSecretSource,
    StaticWebhookSecretSource, WebhookDispatchOutcome, WebhookHandler, WebhookSecretSet,
    WebhookSecretSource, WebhookServer, WebhookServerConfig, WebhookTrigger,
};
use crate::kernel_transport::{KernelTransportConfig, KernelTransportError, MAX_CANONICAL_INT};
use crate::lifecycle::{
    DetachedPruneInspector, DetachedPruneReporter, IdentityPruneCheckFn,
    KubeDetachedPruneInspector, KubeLifecycleStreamDiscovery, LifecycleConfig,
    LifecycleStreamDiscovery,
};
use crate::quiesce::{
    HttpKernelQuiesceClient, KernelQuiesceClient, QuiesceAck, QuiesceConfig, QuiesceError,
    StreamOpenStatus, validate_factory_name,
};

/// Typed error returned by [`PrGatePipeline`] when Git itself cannot be read/written or runtime
/// startup fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineError {
    GitFetch(GitError),
    GitStatusWrite {
        context: String,
        source: GitError,
    },
    WebhookBindFailed,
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
            Self::WebhookBindFailed => "gate-webhook-bind-failed",
            Self::InvalidConfig { .. } => "gate-pipeline-invalid-config",
            Self::MtlsInit(err) => err.code(),
        }
    }

    #[must_use]
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::GitFetch(err) => err.class(),
            Self::GitStatusWrite { source, .. } => source.class(),
            Self::WebhookBindFailed => ErrorClass::Unavailable,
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
            Self::WebhookBindFailed => f.write_str("failed to bind Git webhook HTTP listener"),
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

/// Live pre-gate checks required by the PR's base-vs-head declaration diff (`SPEC.md` §§4.6, 8.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PreGateTransitionRequirements {
    /// Streams removed between `base` and `head` requiring verified `detached` prune completion
    /// (`WS7` `DetachedPruneReporter`, `W36`).
    pub deleted_streams: Vec<StreamName>,
    /// Binding adapters present on `base` and removed on `head` requiring verified absence of
    /// `ClusterSPIFFEID/workspace-adapter-<name>` and all pods in `adapter-<name>` (`SPEC.md` §8.5).
    pub deleted_adapters: Vec<String>,
    /// True when `base` configured `installation.core.schedulerRuntime` and `head` removes it,
    /// requiring verified absence of live `Application/scheduler-*`, `ClusterSPIFFEID/workspace-scheduler-*`,
    /// and all pods in `scheduler-*` namespaces before removing AppProject/VAP guards (`SPEC.md` §8.6).
    pub scheduler_runtime_removed: bool,
    /// `usesKernel: true` Streams leaving `draining` to `sleeping` or `detached` requiring K4
    /// `stream-open` confirmation (`quiesced == true` and zero open runs/holds/timers; `WS8b`, `W34`).
    pub quiesce_required_streams: Vec<StreamName>,
    /// True whenever `base` or `head` declares `installation.core`, `adapters/`, or any Stream
    /// sets `usesKernel: true`. Standalone controllers (without kernel Gate configured) fail closed
    /// on PRs where `requires_kernel == true`.
    pub requires_kernel: bool,
    /// Head `installation.board` with its defaults applied (`SPEC.md` §4.2); `None` when head
    /// carries no valid `installation.yaml`.
    pub board: Option<BoardTarget>,
    /// Head Stream files whose board item is read in this pull request (`SPEC.md` §4.3): every
    /// changed or new Stream file, and every Stream file when the effective board changed.
    pub board_reads: Vec<BoardRead>,
}

/// The board the reads go to, defaults applied (`SPEC.md` §4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardTarget {
    /// `owner/name` at `git.apiUrl`.
    pub repo: String,
    pub epic_label: String,
    pub task_label: String,
    /// When `true` (`installation.budgets.required == true`), non-detached Streams must reference
    /// an epic (`epic_label`), refusing `task_label` issues with `board-item-not-epic` (`W60`).
    pub budgets_required: bool,
}

/// One board read: the head Stream file, the position of its `boardItem`, and the number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardRead {
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub item: u64,
    /// The reference is new or changed (`boardItem` or the board): only then is a closed issue
    /// refused; a closed item kept by an otherwise changed Stream file is admitted (Q1).
    pub reference_changed: bool,
    /// True when the Stream's head lifecycle is `detached` (exempt from `board-item-not-epic`).
    pub detached: bool,
}

/// Pluggable read-only live pre-gate hook invoked before kernel `POST /v1/gate` (`SPEC.md` §§4.6, 8.5).
///
/// Implementations MUST fail closed (returning `Ok(false)` or `Err(...)`) whenever any required
/// Stream or binding adapter is not verified ready or live state cannot be queried.
pub trait PreGateHook: Send + Sync {
    /// Verifies that every Stream in `deleted_streams` is `detached` and has zero remaining
    /// cluster-scoped, cross-namespace, or external registrations (`WS7`, `W36`).
    fn check_detached_prune(
        &self,
        deleted_streams: &[StreamName],
    ) -> impl Future<Output = Result<bool, String>> + Send;

    /// Verifies that every binding adapter in `deleted_adapters` has zero remaining
    /// `ClusterSPIFFEID/workspace-adapter-<name>` and zero pods in `adapter-<name>` (`SPEC.md` §8.5).
    /// Defaults to failing closed whenever `deleted_adapters` is non-empty.
    fn check_adapter_prune(
        &self,
        deleted_adapters: &[String],
    ) -> impl Future<Output = Result<bool, String>> + Send {
        let empty = deleted_adapters.is_empty();
        async move { Ok(empty) }
    }

    /// Verifies that zero live `Application/scheduler-*`, `ClusterSPIFFEID/workspace-scheduler-*`,
    /// and `Pod`s in `scheduler-*` namespaces remain before removing `installation.core.schedulerRuntime`
    /// (`SPEC.md` §8.6). Defaults to failing closed.
    fn check_scheduler_prune(&self) -> impl Future<Output = Result<bool, String>> + Send {
        async move { Ok(false) }
    }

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

/// Zero-sized disabled [`KernelQuiesceClient`] marker used when [`LivePreGateHook`] is
/// instantiated without a live `WS8b` K4 `stream-open` verifier.
#[derive(Debug, Clone, Copy, Default)]
pub struct DisabledQuiesceClient;

impl KernelQuiesceClient for DisabledQuiesceClient {
    async fn stream_open(
        &self,
        _factory: &str,
        _stream: &str,
    ) -> Result<StreamOpenStatus, QuiesceError> {
        Err(QuiesceError::KernelUnavailable {
            operation: "stream-open",
            status_code: None,
        })
    }

    async fn stream_quiesce(
        &self,
        _factory: &str,
        _stream: &str,
    ) -> Result<QuiesceAck, QuiesceError> {
        Err(QuiesceError::KernelUnavailable {
            operation: "stream-quiesce",
            status_code: None,
        })
    }

    async fn stream_resume(
        &self,
        _factory: &str,
        _stream: &str,
    ) -> Result<QuiesceAck, QuiesceError> {
        Err(QuiesceError::KernelUnavailable {
            operation: "stream-resume",
            status_code: None,
        })
    }
}

/// Read-only `WS8b` K4 `stream-open` verifier invoked by [`LivePreGateHook`] before admitting
/// `draining -> sleeping|detached` on any `usesKernel: true` Stream (`SPEC.md` §§4.6, 8.3, `W34`).
pub struct QuiescePreGateVerifier<Q> {
    factory: String,
    client: Q,
}

impl<Q> QuiescePreGateVerifier<Q>
where
    Q: KernelQuiesceClient,
{
    /// Constructs a validated K4 `stream-open` verifier scoped to `factory` (`D10`, `W7`).
    pub fn new(factory: impl Into<String>, client: Q) -> Result<Self, QuiesceError> {
        let factory = factory.into();
        validate_factory_name(&factory)?;
        Ok(Self { factory, client })
    }

    /// Queries K4 `POST /v1/stream-open` for every Stream in `streams`, returning `Ok(true)` iff
    /// every response validates cleanly and confirms `quiesced == true` with empty `runs`,
    /// `holds`, and `timers` lists (`nexus_v2#139` `N51c`).
    ///
    /// Makes zero kernel calls when `streams` is empty (e.g., `usesKernel: false` Streams).
    pub async fn verify_streams_quiesced(&self, streams: &[StreamName]) -> Result<bool, String> {
        for stream in streams {
            match self
                .client
                .stream_open(&self.factory, stream.as_str())
                .await
            {
                Ok(status) => {
                    if status.validate().is_err() || !status.is_drained_and_quiesced() {
                        return Ok(false);
                    }
                }
                Err(err) => return Err(err.code().to_owned()),
            }
        }
        Ok(true)
    }
}

/// Composite live [`PreGateHook`] wiring BOTH `WS7`'s read-only [`DetachedPruneReporter`] (Stream
/// deletion readiness, `W36`) AND `WS8b`'s K4 [`QuiescePreGateVerifier`] (`stream-open` drain
/// verification, `W34`) into [`PrGatePipeline`] (`SPEC.md` §§4.6, 8.3).
///
/// Either verifier may be omitted (`None`), in which case non-empty requirements for that side
/// fail closed (`Ok(false)`) while empty requirements (such as `usesKernel: false` Streams having
/// no `quiesce_required_streams`) pass with zero external calls.
pub struct LivePreGateHook<D, I, Q = DisabledQuiesceClient> {
    prune_reporter: Option<DetachedPruneReporter<D, I>>,
    quiesce_verifier: Option<QuiescePreGateVerifier<Q>>,
}

impl<D, I, Q> LivePreGateHook<D, I, Q>
where
    D: LifecycleStreamDiscovery,
    I: DetachedPruneInspector,
    Q: KernelQuiesceClient,
{
    /// Constructs a composite live pre-gate hook with optional detached-prune and K4 quiesce
    /// verifiers (either absent side fails closed on non-empty requirements).
    #[must_use]
    pub const fn new(
        prune_reporter: Option<DetachedPruneReporter<D, I>>,
        quiesce_verifier: Option<QuiescePreGateVerifier<Q>>,
    ) -> Self {
        Self {
            prune_reporter,
            quiesce_verifier,
        }
    }

    /// Constructs a full composite hook with both `WS7` detached-prune and `WS8b` K4 quiesce
    /// verification enabled.
    #[must_use]
    pub const fn with_prune_and_quiesce(
        prune_reporter: DetachedPruneReporter<D, I>,
        quiesce_verifier: QuiescePreGateVerifier<Q>,
    ) -> Self {
        Self {
            prune_reporter: Some(prune_reporter),
            quiesce_verifier: Some(quiesce_verifier),
        }
    }
}

impl<D, I> LivePreGateHook<D, I, DisabledQuiesceClient>
where
    D: LifecycleStreamDiscovery,
    I: DetachedPruneInspector,
{
    /// Constructs a hook with live `WS7` detached-prune verification while failing closed on any
    /// `usesKernel: true` K4 quiesce requirement (used in standalone installations).
    #[must_use]
    pub const fn prune_only(prune_reporter: DetachedPruneReporter<D, I>) -> Self {
        Self {
            prune_reporter: Some(prune_reporter),
            quiesce_verifier: None,
        }
    }
}

impl<D, I, Q> PreGateHook for LivePreGateHook<D, I, Q>
where
    D: LifecycleStreamDiscovery,
    I: DetachedPruneInspector,
    Q: KernelQuiesceClient,
{
    async fn check_detached_prune(&self, deleted_streams: &[StreamName]) -> Result<bool, String> {
        if deleted_streams.is_empty() {
            return Ok(true);
        }
        let Some(ref reporter) = self.prune_reporter else {
            return Ok(false);
        };
        for stream in deleted_streams {
            match reporter.report_stream(stream).await {
                Ok(Some(report)) if report.ready_for_deletion => {}
                Ok(Some(_)) | Ok(None) => return Ok(false),
                Err(err) => return Err(err.code().to_owned()),
            }
        }
        Ok(true)
    }

    async fn check_adapter_prune(&self, deleted_adapters: &[String]) -> Result<bool, String> {
        if deleted_adapters.is_empty() {
            return Ok(true);
        }
        let Some(ref reporter) = self.prune_reporter else {
            return Ok(false);
        };
        for adapter in deleted_adapters {
            match reporter.report_adapter_deletion(adapter).await {
                Ok(report) if report.ready_for_deletion => {}
                Ok(_) => return Ok(false),
                Err(err) => return Err(err.code().to_owned()),
            }
        }
        Ok(true)
    }

    async fn check_scheduler_prune(&self) -> Result<bool, String> {
        let Some(ref reporter) = self.prune_reporter else {
            return Ok(false);
        };
        match reporter.report_scheduler_runtime_deletion().await {
            Ok(report) => Ok(report.ready_for_deletion),
            Err(err) => Err(err.code().to_owned()),
        }
    }

    async fn check_quiesce_ready(
        &self,
        quiesce_required_streams: &[StreamName],
    ) -> Result<bool, String> {
        if quiesce_required_streams.is_empty() {
            return Ok(true);
        }
        let Some(ref verifier) = self.quiesce_verifier else {
            return Ok(false);
        };
        verifier
            .verify_streams_quiesced(quiesce_required_streams)
            .await
    }
}

/// Zero-sized marker [`KernelGateClient`] used by [`PrGatePipeline::new_standalone`] when running
/// without a kernel (`installation.core` absent, all Streams `usesKernel: false`).
///
/// Standalone pipelines never call `evaluate_code_gate`; if invoked directly, it fails closed.
#[derive(Debug, Clone, Copy, Default)]
pub struct StandaloneNoKernel;

impl KernelGateClient for StandaloneNoKernel {
    async fn evaluate_code_gate(
        &self,
        _request: &CodeGateRequest,
    ) -> Result<CodeGateResponse, KernelGateError> {
        Err(KernelGateError::Transport {
            detail: "standalone mode has no kernel Gate client configured",
        })
    }

    async fn publish_blob(&self, _raw_bytes: &[u8]) -> Result<PublishResponse, KernelGateError> {
        Err(KernelGateError::Transport {
            detail: "standalone mode has no kernel publish client configured",
        })
    }

    async fn evaluate_authority_gate(
        &self,
        _request: &AuthorityGateRequest,
    ) -> Result<CodeGateResponse, KernelGateError> {
        Err(KernelGateError::Transport {
            detail: "standalone mode has no kernel authority Gate client configured",
        })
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
    pub adapter_prune_ready: bool,
    pub scheduler_prune_ready: bool,
    pub quiesce_ready: bool,
    pub gate_open: bool,
    pub gate_status: CommitStatusState,
    pub decision: Option<CodeGateResponse>,
    pub authority_decision: Option<CodeGateResponse>,
    pub published_authority_digest: Option<String>,
    pub kernel_error_code: Option<&'static str>,
}

/// End-to-end pull-request Gate evaluation pipeline (`SPEC.md` §§4.6, 7.2, 8.1–8.4, `W35`).
///
/// Serializes evaluations per PR number so concurrent triggers cannot overwrite newer decisions
/// with stale results, clears stale green statuses via `pending` before tree/check/kernel work,
/// and re-verifies PR `base_sha`/`head_sha` immediately before posting `success`.
///
/// Supports both kernel-gated installations (`kernel: Some(K)`, posting `<statusContext>/check`
/// and `<statusContext>/gate`) and standalone installations (`kernel: None`, posting
/// `<statusContext>/check` with zero kernel calls and failing closed on any declaration carrying
/// `installation.core` or `usesKernel: true`).
pub struct PrGatePipeline<G, K, H = FailClosedPreGateHook> {
    git: G,
    kernel: Option<K>,
    pre_gate_hook: H,
    validation_options: ValidationOptions,
    pr_locks: Mutex<BTreeMap<u64, Arc<tokio::sync::Mutex<()>>>>,
    last_eval_time_ms: AtomicU64,
    forgejo_revocation_hub: Option<crate::git::ForgejoRevocationTriggerHub>,
}

impl<G, K> PrGatePipeline<G, K, FailClosedPreGateHook>
where
    G: GitAdapter,
    K: KernelGateClient,
{
    /// Constructs a kernel-gated pipeline using the default fail-closed pre-gate hook and default
    /// `U18` validation options.
    #[must_use]
    pub fn new(git: G, kernel: K) -> Self {
        Self {
            git,
            kernel: Some(kernel),
            pre_gate_hook: FailClosedPreGateHook,
            validation_options: ValidationOptions::default(),
            pr_locks: Mutex::new(BTreeMap::new()),
            last_eval_time_ms: AtomicU64::new(0),
            forgejo_revocation_hub: None,
        }
    }
}

impl<G, H> PrGatePipeline<G, StandaloneNoKernel, H>
where
    G: GitAdapter,
    H: PreGateHook,
{
    /// Constructs a standalone (no-kernel) pipeline that validates declaration PRs via `WS4b` and
    /// `WS7` detached-prune checks, publishes `<statusContext>/check`, makes zero kernel calls,
    /// and fails closed if any PR declares `installation.core` or `usesKernel: true`.
    #[must_use]
    pub fn new_standalone(git: G, pre_gate_hook: H, validation_options: ValidationOptions) -> Self {
        Self {
            git,
            kernel: None,
            pre_gate_hook,
            validation_options,
            pr_locks: Mutex::new(BTreeMap::new()),
            last_eval_time_ms: AtomicU64::new(0),
            forgejo_revocation_hub: None,
        }
    }
}

impl<G, K, H> PrGatePipeline<G, K, H>
where
    G: GitAdapter,
    K: KernelGateClient,
    H: PreGateHook,
{
    /// Constructs a kernel-gated pipeline with explicit pre-gate live hooks and `WS4b` validation
    /// options.
    #[must_use]
    pub fn with_hook_and_options(
        git: G,
        kernel: K,
        pre_gate_hook: H,
        validation_options: ValidationOptions,
    ) -> Self {
        Self {
            git,
            kernel: Some(kernel),
            pre_gate_hook,
            validation_options,
            pr_locks: Mutex::new(BTreeMap::new()),
            last_eval_time_ms: AtomicU64::new(0),
            forgejo_revocation_hub: None,
        }
    }

    /// Attaches an active [`crate::git::ForgejoRevocationTriggerHub`] so authenticated
    /// declaration-repo pushes and `Application/kernel` sync completions immediately trigger a
    /// Forgejo leaver revocation pass (`SPEC.md` §7.2, `D-05`).
    #[must_use]
    pub fn with_forgejo_revocation_hub(
        mut self,
        hub: crate::git::ForgejoRevocationTriggerHub,
    ) -> Self {
        self.forgejo_revocation_hub = Some(hub);
        self
    }

    /// Returns a strictly monotonic Unix-millisecond timestamp within `0..=2^53-1` so consecutive
    /// retries (e.g. after `Application/kernel` sync recovery from `gate-authority-behind`) always
    /// compute a fresh kernel Gate request key (`SPEC.md` §8.4).
    fn next_eval_time_ms(&self) -> u64 {
        let now = u64::try_from(k8s_openapi::jiff::Timestamp::now().as_millisecond())
            .unwrap_or(0)
            .min(MAX_CANONICAL_INT);
        let mut prev = self.last_eval_time_ms.load(Ordering::Relaxed);
        loop {
            let next = now.max(prev.saturating_add(1)).min(MAX_CANONICAL_INT);
            match self.last_eval_time_ms.compare_exchange_weak(
                prev,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next,
                Err(actual) => prev = actual,
            }
        }
    }

    /// Borrows the configured [`GitAdapter`].
    #[must_use]
    pub const fn git(&self) -> &G {
        &self.git
    }

    /// Borrows the configured [`KernelGateClient`], or `None` in standalone mode.
    #[must_use]
    pub const fn kernel(&self) -> Option<&K> {
        self.kernel.as_ref()
    }

    /// Returns `true` when this pipeline runs in standalone (no-kernel) mode.
    #[must_use]
    pub const fn is_standalone(&self) -> bool {
        self.kernel.is_none()
    }

    fn lock_for_pr(&self, pr_number: u64) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = match self.pr_locks.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        // Bound the map cleanly so historical closed PRs cannot grow memory unboundedly.
        if guard.len() > 4096 {
            guard.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        Arc::clone(
            guard
                .entry(pr_number)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    async fn best_effort_post_gate_error(&self, head_sha: &GitSha, code: &str) {
        let context = if self.is_standalone() {
            self.git.status_context().check_context()
        } else {
            self.git.status_context().gate_context()
        };
        let desc = if self.is_standalone() {
            format!("Declaration check unavailable (fail closed): {code}")
        } else {
            format!("Gate unavailable (fail closed): {code}")
        };
        let status = CommitStatusWrite::new(&context, CommitStatusState::Error, &desc, None);
        let _ = self.git.publish_commit_status(head_sha, &status).await;
    }

    /// Reads every board item of `reqs.board_reads` once and returns the refusals (`W44`–`W46`);
    /// any read that fails is returned as the `board-unreachable` finding with its error.
    async fn read_board(
        &self,
        reqs: &PreGateTransitionRequirements,
    ) -> Result<Vec<ValidationFinding>, Box<(ValidationFinding, GitError)>> {
        let mut findings = Vec::new();
        for read in &reqs.board_reads {
            let finding = |code: &str, rule: &str, message: String| {
                ValidationFinding::new(
                    code,
                    TreeSide::Head,
                    &read.path,
                    read.line,
                    read.column,
                    rule,
                    message,
                )
            };
            let as_unreachable = |err: GitError| {
                let message = format!(
                    "board item {} could not be read ({}); status stays `error` until the next event",
                    read.item,
                    err.code()
                );
                Box::new((finding("board-unreachable", "W47", message), err))
            };
            let Some(board) = &reqs.board else {
                return Err(as_unreachable(GitError::InvalidConfig {
                    field: "board",
                    reason: "board repository cannot be derived from `git.declarationRepo`",
                }));
            };
            let issue = self
                .git
                .fetch_board_issue(&board.repo, read.item)
                .await
                .map_err(as_unreachable)?;
            match issue {
                None
                | Some(BoardIssue {
                    is_pull_request: true,
                    ..
                }) => findings.push(finding(
                    "board-item-not-found",
                    "W44",
                    format!(
                        "`boardItem` {} is no issue of `{}` (or the controller's account cannot read it, B7)",
                        read.item, board.repo
                    ),
                )),
                Some(issue) => {
                    let has = |label: &str| issue.labels.iter().any(|l| l == label);
                    if has(&board.epic_label) == has(&board.task_label) {
                        findings.push(finding(
                            "board-item-not-epic-or-task",
                            "W45",
                            format!(
                                "issue {} of `{}` must carry exactly one of `{}` and `{}`",
                                read.item, board.repo, board.epic_label, board.task_label
                            ),
                        ));
                    } else if board.budgets_required && !read.detached && !has(&board.epic_label) {
                        findings.push(finding(
                            "board-item-not-epic",
                            "W60",
                            format!(
                                "issue {} of `{}` carries `{}` instead of epic label `{}`; `installation.budgets.required` requires every non-detached Stream to bind to an epic (`SPEC.md` §§4.3, 9.8)",
                                read.item, board.repo, board.task_label, board.epic_label
                            ),
                        ));
                    } else if issue.closed && read.reference_changed {
                        findings.push(finding(
                            "board-item-closed",
                            "W46",
                            format!("issue {} of `{}` is closed", read.item, board.repo),
                        ));
                    }
                }
            }
        }
        Ok(findings)
    }

    /// Publishes `<statusContext>/check = error` (and `<statusContext>/gate = error` with a
    /// kernel) for an unreachable board; nothing retries (`SPEC.md` §4.3, `W47`).
    async fn publish_board_unreachable(
        &self,
        meta: &PullRequestMetadata,
        mut check_report: CheckReport,
        unreachable: Box<(ValidationFinding, GitError)>,
        span: &mut impl Span,
    ) -> Result<PrGateOutcome, PipelineError> {
        let (finding, err) = *unreachable;
        let check_context = self.git.status_context().check_context();
        let desc = format!(
            "Declaration check error ({}): {}: {}",
            finding.code,
            finding.path,
            err.code()
        );
        check_report.findings.push(finding);
        check_report.status = CheckStatus::Failed;
        span.set_attribute(KeyValue::new("workspace.error_code", "board-unreachable"));
        let (trace_id, span_id) = span_ids(&*span);
        tracing::warn!(
            event = "pr_gate_board_unreachable",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            pr_number = meta.pr_number,
            head_sha = %meta.head_sha,
            error_code = err.code(),
            error_class = err.class().as_str(),
            detail = %err,
            trace_id = %trace_id,
            span_id = %span_id,
        );
        let mut writes = vec![CommitStatusWrite::new(
            &check_context,
            CommitStatusState::Error,
            &desc,
            None,
        )];
        if !self.is_standalone() {
            writes.push(CommitStatusWrite::new(
                self.git.status_context().gate_context(),
                CommitStatusState::Error,
                "Gate unavailable (fail closed): board-unreachable",
                None,
            ));
        }
        for write in &writes {
            if let Err(source) = self.git.publish_commit_status(&meta.head_sha, write).await {
                span.end();
                return Err(PipelineError::GitStatusWrite {
                    context: write.context.clone(),
                    source,
                });
            }
        }
        span.end();
        Ok(PrGateOutcome {
            pr_number: meta.pr_number,
            base_sha: meta.base_sha.clone(),
            head_sha: meta.head_sha.clone(),
            check_report,
            detached_prune_ready: false,
            adapter_prune_ready: false,
            scheduler_prune_ready: false,
            quiesce_ready: false,
            gate_open: false,
            gate_status: CommitStatusState::Error,
            decision: None,
            authority_decision: None,
            published_authority_digest: None,
            // The kernel was never asked; the code tells a kernel-gated caller why `gate` is `error`.
            kernel_error_code: (!self.is_standalone()).then_some("board-unreachable"),
        })
    }

    /// Evaluates pull request `pr_number` end to end, serializing per PR, clearing any stale green
    /// via `pending` first, verifying `merge_base` freshness, and publishing `<statusContext>/check`
    /// (plus `<statusContext>/gate` when kernel-gated) against the authoritative `head_sha` read
    /// from Git.
    pub async fn evaluate_pull_request(
        &self,
        pr_number: u64,
    ) -> Result<PrGateOutcome, PipelineError> {
        let pr_lock = self.lock_for_pr(pr_number);
        let _pr_guard = pr_lock.lock().await;

        let standalone = self.is_standalone();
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
                KeyValue::new("workspace.standalone", standalone),
            ])
            .start(&tracer);
        let (trace_id, span_id) = span_ids(&span);

        // 1. Read authoritative PR metadata (`base_sha`, `head_sha`, optional `merge_base`).
        let meta = match self.git.fetch_pull_request_metadata(pr_number).await {
            Ok(m) => m,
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
            meta.head_sha.as_str().to_owned(),
        ));

        let check_context = self.git.status_context().check_context();
        let gate_context = self.git.status_context().gate_context();

        // 2. Immediately mark `<statusContext>/gate = pending` (or `<statusContext>/check = pending`
        //    in standalone mode) BEFORE fetching trees or evaluating so no previously green status
        //    can survive a failed or interrupted re-check (B1).
        let (pending_context, pending_desc) = if standalone {
            (
                check_context.as_str(),
                "Recomputing declaration check (standalone mode)",
            )
        } else {
            (
                gate_context.as_str(),
                "Recomputing declaration check and Gate decision",
            )
        };
        let pending_write = CommitStatusWrite::new(
            pending_context,
            CommitStatusState::Pending,
            pending_desc,
            None,
        );
        if let Err(err) = self
            .git
            .publish_commit_status(&meta.head_sha, &pending_write)
            .await
        {
            span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
            tracing::error!(
                event = "pr_gate_pending_status_write_failed",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                pr_number = pr_number,
                head_sha = %meta.head_sha,
                context = pending_context,
                error_code = err.code(),
                error_class = err.class().as_str(),
                trace_id = %trace_id,
                span_id = %span_id,
            );
            span.end();
            return Err(PipelineError::GitStatusWrite {
                context: pending_context.to_owned(),
                source: err,
            });
        }

        // 3. Fail closed whenever `merge_base` is absent/empty OR lags behind `base.sha`
        //    (`SPEC.md` §8.4, H2): eliminates fail-open races while Forgejo recomputes mergeability
        //    after a base push and prevents unjudged behind-base `declarations.authority` merges.
        if meta.merge_base.as_ref() != Some(&meta.base_sha) {
            let reason_detail = if meta.merge_base.is_none() {
                "pull request branch `merge_base` is absent or empty; waiting for up-to-date merge base (rebase/update required)"
            } else {
                "pull request branch is out of date with base branch (`merge_base` != `base.sha`); update or rebase required"
            };
            let stale_finding = ValidationFinding::new(
                "pr-branch-out-of-date",
                TreeSide::Head,
                "installation.yaml",
                1,
                1,
                "W38",
                reason_detail,
            );
            let check_report = CheckReport {
                status: CheckStatus::Failed,
                base_files_checked: 0,
                head_files_checked: 0,
                findings: vec![stale_finding],
            };
            let check_write = build_check_status_write(&check_context, &check_report);
            if standalone {
                if let Err(err) = self
                    .git
                    .publish_commit_status(&meta.head_sha, &check_write)
                    .await
                {
                    span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
                    span.end();
                    return Err(PipelineError::GitStatusWrite {
                        context: check_context,
                        source: err,
                    });
                }
            } else {
                let _ = self
                    .git
                    .publish_commit_status(&meta.head_sha, &check_write)
                    .await;
                let gate_write = CommitStatusWrite::new(
                    &gate_context,
                    CommitStatusState::Failure,
                    "Gate closed (pr-branch-out-of-date): pull request branch is out of date with base or merge_base unavailable; rebase/update required",
                    None,
                );
                if let Err(err) = self
                    .git
                    .publish_commit_status(&meta.head_sha, &gate_write)
                    .await
                {
                    span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
                    span.end();
                    return Err(PipelineError::GitStatusWrite {
                        context: gate_context,
                        source: err,
                    });
                }
            }
            tracing::info!(
                event = "pr_gate_evaluated",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                pr_number = pr_number,
                base_sha = %meta.base_sha,
                head_sha = %meta.head_sha,
                standalone = standalone,
                check_passed = false,
                findings_count = 1usize,
                detached_prune_ready = false,
                quiesce_ready = false,
                gate_open = false,
                gate_status = "failure",
                decision_id = "",
                reason_code = "pr-branch-out-of-date",
                trace_id = %trace_id,
                span_id = %span_id,
            );
            span.end();
            return Ok(PrGateOutcome {
                pr_number,
                base_sha: meta.base_sha,
                head_sha: meta.head_sha,
                check_report,
                detached_prune_ready: false,
                adapter_prune_ready: false,
                scheduler_prune_ready: false,
                quiesce_ready: false,
                gate_open: false,
                gate_status: CommitStatusState::Failure,
                decision: None,
                authority_decision: None,
                published_authority_digest: None,
                kernel_error_code: None,
            });
        }

        // 4. Fetch authoritative `base` and `head` declaration trees directly from Git.
        //    On any error, make a best-effort post of `<statusContext>/gate = error`
        //    (or `<statusContext>/check = error` in standalone mode) (B1).
        let (base_tree, head_tree) = match self
            .git
            .fetch_pull_request_trees(&meta.base_sha, &meta.head_sha)
            .await
        {
            Ok(trees) => trees,
            Err(err) => {
                self.best_effort_post_gate_error(&meta.head_sha, err.code())
                    .await;
                span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
                tracing::error!(
                    event = "pr_gate_git_tree_fetch_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    pr_number = pr_number,
                    head_sha = %meta.head_sha,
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

        // 5. Run deterministic WS4b + MF-7 declaration validation over authoritative base & head
        //    trees, cryptographically verifying any PR-body `nexus-partition-cosign-v1` attestations
        //    strictly against merge `base`'s declared `B3A` partition `cosign_keys` (`SPEC.md` §8.4).
        let eval_time_ms = self.next_eval_time_ms();
        let (mut check_report, transition_reqs, gate_ctx, evaluated_partition_cosigns) =
            validate_declaration_trees_with_context_and_cosign(
                &base_tree,
                &head_tree,
                &self.validation_options,
                meta.body.as_deref().unwrap_or(""),
                eval_time_ms,
            );

        // 5b. Board rule (`SPEC.md` §4.3): live, after the offline form passed. An unreachable
        //     board is `error`, never `success`, and stays until the next event re-evaluates.
        if check_report.is_ok() && !transition_reqs.board_reads.is_empty() {
            match self.read_board(&transition_reqs).await {
                Ok(board_findings) if board_findings.is_empty() => {}
                Ok(board_findings) => {
                    check_report.findings.extend(board_findings);
                    sort_findings(&mut check_report.findings);
                    check_report.status = CheckStatus::Failed;
                }
                Err(unreachable) => {
                    return self
                        .publish_board_unreachable(&meta, check_report, unreachable, &mut span)
                        .await;
                }
            }
        }
        let check_passed = check_report.is_ok();

        // Standalone branch: zero kernel calls; fails closed if declarations require a kernel,
        // otherwise runs WS4b + WS7 detached prune and publishes `<statusContext>/check` only.
        let Some(ref kernel) = self.kernel else {
            if transition_reqs.requires_kernel {
                let err_code = "gate-kernel-not-configured";
                let check_err = CommitStatusWrite::new(
                    &check_context,
                    CommitStatusState::Error,
                    "Standalone controller cannot evaluate kernel-enabled declarations (`installation.core` or `usesKernel: true`); configure kernel Gate",
                    None,
                );
                let _ = self
                    .git
                    .publish_commit_status(&meta.head_sha, &check_err)
                    .await;
                let gate_err = CommitStatusWrite::new(
                    &gate_context,
                    CommitStatusState::Error,
                    "Gate unavailable (fail closed): gate-kernel-not-configured",
                    None,
                );
                if let Err(err) = self
                    .git
                    .publish_commit_status(&meta.head_sha, &gate_err)
                    .await
                {
                    span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
                    span.end();
                    return Err(PipelineError::GitStatusWrite {
                        context: gate_context,
                        source: err,
                    });
                }
                span.set_attribute(KeyValue::new("workspace.check_passed", false));
                span.set_attribute(KeyValue::new("workspace.gate_open", false));
                span.set_attribute(KeyValue::new("workspace.error_code", err_code));
                tracing::warn!(
                    event = "pr_gate_evaluated",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    pr_number = pr_number,
                    base_sha = %meta.base_sha,
                    head_sha = %meta.head_sha,
                    standalone = true,
                    check_passed = check_passed,
                    findings_count = check_report.findings.len(),
                    detached_prune_ready = false,
                    quiesce_ready = false,
                    gate_open = false,
                    gate_status = "error",
                    decision_id = "",
                    reason_code = err_code,
                    trace_id = %trace_id,
                    span_id = %span_id,
                );
                span.end();
                return Ok(PrGateOutcome {
                    pr_number,
                    base_sha: meta.base_sha,
                    head_sha: meta.head_sha,
                    check_report,
                    detached_prune_ready: false,
                    adapter_prune_ready: false,
                    scheduler_prune_ready: false,
                    quiesce_ready: false,
                    gate_open: false,
                    gate_status: CommitStatusState::Error,
                    decision: None,
                    authority_decision: None,
                    published_authority_digest: None,
                    kernel_error_code: Some(err_code),
                });
            }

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
            // `requires_kernel == false` guarantees zero `usesKernel: true` Streams, so K4 quiesce
            // verification is bypassed with zero kernel calls.
            let quiesce_ready = true;

            // Standalone `check = success` without a kernel decision is ONLY reachable when:
            //   1. `transition_reqs.requires_kernel == false` (enforced above by returning early
            //      with `gate-kernel-not-configured` whenever `base` or `head` declares
            //      `installation.core` or any `usesKernel: true` Stream, even in raw YAML),
            //   2. `check_passed == true` (full WS4b validation of `base` and `head` succeeded,
            //      proving `head/installation.yaml` is valid with `core` absent), and
            //   3. `detached_prune_ready == true` (all deleted Streams passed WS7 prune checks).
            // Standalone mode NEVER publishes `<statusContext>/gate = success`.
            let (mut gate_open, mut gate_status, mut final_check_write) = if !check_passed {
                (
                    false,
                    CommitStatusState::Failure,
                    build_check_status_write(&check_context, &check_report),
                )
            } else if !detached_prune_ready {
                let reason = prune_block_reason
                    .as_deref()
                    .unwrap_or("detached prune check not ready");
                let desc = format!("Declaration check blocked (fail closed): {reason}");
                (
                    false,
                    CommitStatusState::Failure,
                    CommitStatusWrite::new(&check_context, CommitStatusState::Failure, &desc, None),
                )
            } else {
                (
                    true,
                    CommitStatusState::Success,
                    build_check_status_write(&check_context, &check_report),
                )
            };

            if gate_open {
                match self.git.fetch_pull_request_metadata(pr_number).await {
                    Ok(fresh)
                        if fresh.base_sha == meta.base_sha
                            && fresh.head_sha == meta.head_sha
                            && fresh.merge_base.as_ref() == Some(&fresh.base_sha) => {}
                    Ok(_) => {
                        gate_open = false;
                        gate_status = CommitStatusState::Pending;
                        final_check_write = CommitStatusWrite::new(
                            &check_context,
                            CommitStatusState::Pending,
                            "Pull request base, head, or merge_base changed during evaluation; re-evaluation required",
                            None,
                        );
                    }
                    Err(err) => {
                        gate_open = false;
                        gate_status = CommitStatusState::Error;
                        let desc = format!(
                            "Declaration check re-verification failed (fail closed): {}",
                            err.code()
                        );
                        final_check_write = CommitStatusWrite::new(
                            &check_context,
                            CommitStatusState::Error,
                            &desc,
                            None,
                        );
                    }
                }
            }

            if let Err(err) = self
                .git
                .publish_commit_status(&meta.head_sha, &final_check_write)
                .await
            {
                span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
                tracing::error!(
                    event = "pr_gate_check_status_write_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    pr_number = pr_number,
                    head_sha = %meta.head_sha,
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

            let reason_code_str = if gate_open {
                "standalone_check_passed"
            } else if gate_status == CommitStatusState::Pending {
                "pr_changed_during_evaluation"
            } else if !check_passed {
                "check_failed"
            } else if !detached_prune_ready {
                "pre_gate_blocked"
            } else {
                "reverification_failed"
            };
            span.set_attribute(KeyValue::new("workspace.check_passed", check_passed));
            span.set_attribute(KeyValue::new("workspace.gate_open", gate_open));
            tracing::info!(
                event = "pr_gate_evaluated",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                pr_number = pr_number,
                base_sha = %meta.base_sha,
                head_sha = %meta.head_sha,
                standalone = true,
                check_passed = check_passed,
                findings_count = check_report.findings.len(),
                detached_prune_ready = detached_prune_ready,
                quiesce_ready = quiesce_ready,
                gate_open = gate_open,
                gate_status = gate_status.as_str(),
                decision_id = "",
                reason_code = reason_code_str,
                trace_id = %trace_id,
                span_id = %span_id,
            );
            span.end();
            return Ok(PrGateOutcome {
                pr_number,
                base_sha: meta.base_sha,
                head_sha: meta.head_sha,
                check_report,
                detached_prune_ready,
                adapter_prune_ready: true,
                scheduler_prune_ready: true,
                quiesce_ready,
                gate_open,
                gate_status,
                decision: None,
                authority_decision: None,
                published_authority_digest: None,
                kernel_error_code: None,
            });
        };

        // 6. Publish `<statusContext>/check` status; on failure best-effort mark gate error.
        let check_write = build_check_status_write(&check_context, &check_report);
        if let Err(err) = self
            .git
            .publish_commit_status(&meta.head_sha, &check_write)
            .await
        {
            self.best_effort_post_gate_error(&meta.head_sha, err.code())
                .await;
            span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
            tracing::error!(
                event = "pr_gate_check_status_write_failed",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                pr_number = pr_number,
                head_sha = %meta.head_sha,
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

        // 7. Evaluate pluggable live pre-gate hooks (detached prune + adapter deletion prune + K4 quiesce) — strictly fail closed.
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

        let (adapter_prune_ready, adapter_prune_block_reason) = if transition_reqs
            .deleted_adapters
            .is_empty()
        {
            (true, None)
        } else if !check_passed {
            (false, Some("declaration check failed".to_owned()))
        } else {
            match self
                    .pre_gate_hook
                    .check_adapter_prune(&transition_reqs.deleted_adapters)
                    .await
                {
                    Ok(true) => (true, None),
                    Ok(false) => (
                        false,
                        Some(
                            "binding adapter deletion verification not complete (ClusterSPIFFEID or pods still present)"
                                .to_owned(),
                        ),
                    ),
                    Err(code) => (
                        false,
                        Some(format!(
                            "binding adapter deletion verifier unavailable ({code})"
                        )),
                    ),
                }
        };

        let (scheduler_prune_ready, scheduler_prune_block_reason) = if !transition_reqs
            .scheduler_runtime_removed
        {
            (true, None)
        } else if !check_passed {
            (false, Some("declaration check failed".to_owned()))
        } else {
            match self.pre_gate_hook.check_scheduler_prune().await {
                    Ok(true) => (true, None),
                    Ok(false) => (
                        false,
                        Some(
                            "scheduler runtime removal verification not complete (Application/scheduler-*, ClusterSPIFFEID/workspace-scheduler-*, or scheduler-* pods still present)"
                                .to_owned(),
                        ),
                    ),
                    Err(code) => (
                        false,
                        Some(format!(
                            "scheduler runtime removal verifier unavailable ({code})"
                        )),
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

        // 8. Call kernel Gate (`kind: "code"` — plus `POST /v1/publish` + `kind: "authority"`
        //    whenever canonical `declarations.authority` changed between `base` and `head`) over
        //    SPIFFE mTLS ONLY when check & pre-gate checks pass, and compute fail-closed
        //    `<statusContext>/gate` status (`SPEC.md` §§8.1–8.5).
        let pre_gate_ok =
            detached_prune_ready && adapter_prune_ready && scheduler_prune_ready && quiesce_ready;
        let mut evaluated_genesis: Option<Option<AuthorityGenesisAttestation>> = None;

        let (
            mut gate_open,
            mut gate_status,
            mut gate_description,
            decision,
            authority_decision,
            published_authority_digest,
            kernel_error_code,
        ) = if !check_passed {
            (
                false,
                CommitStatusState::Failure,
                format!(
                    "Gate closed: declaration check failed with {} finding(s)",
                    check_report.findings.len()
                ),
                None,
                None,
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
                None,
                None,
            )
        } else if !adapter_prune_ready {
            let reason = adapter_prune_block_reason
                .as_deref()
                .unwrap_or("binding adapter deletion prune check not ready");
            (
                false,
                CommitStatusState::Failure,
                format!("Gate closed (fail closed): {reason}"),
                None,
                None,
                None,
                None,
            )
        } else if !scheduler_prune_ready {
            let reason = scheduler_prune_block_reason
                .as_deref()
                .unwrap_or("scheduler runtime removal prune check not ready");
            (
                false,
                CommitStatusState::Failure,
                format!("Gate closed (fail closed): {reason}"),
                None,
                None,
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
                None,
                None,
            )
        } else if let Some(ctx) = gate_ctx {
            match CodeChangeBody::from_declaration_repo(
                &meta.repository,
                meta.pr_number,
                meta.base_sha.as_str(),
                meta.head_sha.as_str(),
            ) {
                Ok(body) => {
                    let request = CodeGateRequest::new(
                        ctx.factory.clone(),
                        ctx.stream,
                        ctx.task,
                        ctx.objects,
                        body,
                        eval_time_ms,
                    );
                    match kernel.evaluate_code_gate(&request).await {
                        Ok(code_resp) => {
                            if !code_resp.open {
                                // Fail fast when `kind: "code"` already closed: do not invoke
                                // `POST /v1/publish` or `kind: "authority"` on unapproved / closed
                                // PRs, preventing unapproved-PR blob-store and journal write
                                // amplification (`SPEC.md` §8.4, `W35`).
                                let desc = format!(
                                    "Gate closed: {} (decision {}, risk class {})",
                                    code_resp.detailed_reason(),
                                    code_resp.decision_id(),
                                    code_resp.risk_class()
                                );
                                (
                                    false,
                                    CommitStatusState::Failure,
                                    desc,
                                    Some(code_resp),
                                    None,
                                    None,
                                    None,
                                )
                            } else if let Some(auth_change) = ctx.authority_change {
                                // Authority changed and `kind: "code"` opened: parse optional
                                // signed `body.genesis` attestation block FIRST (failing closed
                                // before `POST /v1/publish` on malformed JSON, `SPEC.md` §8.4,
                                // `nexus_v2#350`), then publish canonical head authority bytes
                                // (`POST /v1/publish`), verify `digest == after` fail-closed, and
                                // evaluate `kind: "authority"` with zero `author` field.
                                match parse_genesis_attestation_from_pr_body(
                                    meta.body.as_deref().unwrap_or(""),
                                ) {
                                    Err(err) => {
                                        let code = err.code();
                                        let desc = format_kernel_error_desc(
                                            "Authority gate closed (fail closed)",
                                            &err,
                                        );
                                        (
                                            false,
                                            CommitStatusState::Failure,
                                            desc,
                                            Some(code_resp),
                                            None,
                                            None,
                                            Some(code),
                                        )
                                    }
                                    Ok(genesis_att) => {
                                        evaluated_genesis = Some(genesis_att.clone());
                                        match kernel
                                            .publish_blob(&auth_change.head_canonical_bytes)
                                            .await
                                        {
                                            Ok(pub_resp)
                                                if pub_resp.digest == auth_change.after_digest =>
                                            {
                                                let published_digest = Some(pub_resp.digest);
                                                match AuthorityChangeBody::from_declaration_repo(
                                                    auth_change.before_digest,
                                                    auth_change.after_digest,
                                                    &meta.repository,
                                                    meta.pr_number,
                                                    meta.base_sha.as_str(),
                                                    meta.head_sha.as_str(),
                                                )
                                                .and_then(|b| b.with_optional_genesis(genesis_att))
                                                {
                                                    Ok(auth_body) => {
                                                        let auth_req = AuthorityGateRequest::new(
                                                            ctx.factory,
                                                            ctx.installation_name,
                                                            LOCAL_OPERATIONAL_TASK_LABEL,
                                                            vec![
                                                                KERNEL_GENERATED_REPO_PATH
                                                                    .to_owned(),
                                                            ],
                                                            auth_body,
                                                            eval_time_ms,
                                                        );
                                                        match kernel
                                                            .evaluate_authority_gate(&auth_req)
                                                            .await
                                                        {
                                                            Ok(auth_resp) => {
                                                                let is_open = check_passed
                                                                    && pre_gate_ok
                                                                    && code_resp.open
                                                                    && auth_resp.open;
                                                                if is_open {
                                                                    let desc = format!(
                                                                        "Gate open (code {}, risk class {}; authority {}, risk class {})",
                                                                        code_resp.decision_id(),
                                                                        code_resp.risk_class(),
                                                                        auth_resp.decision_id(),
                                                                        auth_resp.risk_class()
                                                                    );
                                                                    (
                                                                        true,
                                                                        CommitStatusState::Success,
                                                                        desc,
                                                                        Some(code_resp),
                                                                        Some(auth_resp),
                                                                        published_digest,
                                                                        None,
                                                                    )
                                                                } else {
                                                                    let desc = format!(
                                                                        "Authority gate closed: {} (decision {}, risk class {})",
                                                                        auth_resp.detailed_reason(),
                                                                        auth_resp.decision_id(),
                                                                        auth_resp.risk_class()
                                                                    );
                                                                    (
                                                                        false,
                                                                        CommitStatusState::Failure,
                                                                        desc,
                                                                        Some(code_resp),
                                                                        Some(auth_resp),
                                                                        published_digest,
                                                                        None,
                                                                    )
                                                                }
                                                            }
                                                            Err(err) => {
                                                                let code = err.code();
                                                                let desc = format_kernel_error_desc(
                                                                    "Authority gate unavailable (fail closed)",
                                                                    &err,
                                                                );
                                                                (
                                                                    false,
                                                                    CommitStatusState::Error,
                                                                    desc,
                                                                    Some(code_resp),
                                                                    None,
                                                                    published_digest,
                                                                    Some(code),
                                                                )
                                                            }
                                                        }
                                                    }
                                                    Err(err) => {
                                                        let code = err.code();
                                                        let desc = format_kernel_error_desc(
                                                            "Authority gate unavailable (fail closed)",
                                                            &err,
                                                        );
                                                        (
                                                            false,
                                                            CommitStatusState::Error,
                                                            desc,
                                                            Some(code_resp),
                                                            None,
                                                            published_digest,
                                                            Some(code),
                                                        )
                                                    }
                                                }
                                            }
                                            Ok(pub_resp) => {
                                                let code = "kernel-publish-digest-mismatch";
                                                let desc = format!(
                                                    "Authority publish failed (fail closed): {code} (expected {}, got {})",
                                                    auth_change.after_digest, pub_resp.digest
                                                );
                                                (
                                                    false,
                                                    CommitStatusState::Error,
                                                    desc,
                                                    Some(code_resp),
                                                    None,
                                                    None,
                                                    Some(code),
                                                )
                                            }
                                            Err(err) => {
                                                let code = err.code();
                                                let desc = format_kernel_error_desc(
                                                    "Authority publish failed (fail closed)",
                                                    &err,
                                                );
                                                (
                                                    false,
                                                    CommitStatusState::Error,
                                                    desc,
                                                    Some(code_resp),
                                                    None,
                                                    None,
                                                    Some(code),
                                                )
                                            }
                                        }
                                    }
                                }
                            } else {
                                let is_open = check_passed && pre_gate_ok && code_resp.open;
                                if is_open {
                                    let desc = format!(
                                        "Gate open (decision {}, risk class {})",
                                        code_resp.decision_id(),
                                        code_resp.risk_class()
                                    );
                                    (
                                        true,
                                        CommitStatusState::Success,
                                        desc,
                                        Some(code_resp),
                                        None,
                                        None,
                                        None,
                                    )
                                } else {
                                    let desc = format!(
                                        "Gate closed: {} (decision {}, risk class {})",
                                        code_resp.detailed_reason(),
                                        code_resp.decision_id(),
                                        code_resp.risk_class()
                                    );
                                    (
                                        false,
                                        CommitStatusState::Failure,
                                        desc,
                                        Some(code_resp),
                                        None,
                                        None,
                                        None,
                                    )
                                }
                            }
                        }
                        Err(err) => {
                            let code = err.code();
                            let desc =
                                format_kernel_error_desc("Gate unavailable (fail closed)", &err);
                            (
                                false,
                                CommitStatusState::Error,
                                desc,
                                None,
                                None,
                                None,
                                Some(code),
                            )
                        }
                    }
                }
                Err(err) => {
                    let code = err.code();
                    let desc = format_kernel_error_desc("Gate unavailable (fail closed)", &err);
                    (
                        false,
                        CommitStatusState::Error,
                        desc,
                        None,
                        None,
                        None,
                        Some(code),
                    )
                }
            }
        } else {
            (
                false,
                CommitStatusState::Error,
                "Gate unavailable (fail closed): missing installation metadata".to_owned(),
                None,
                None,
                None,
                Some("gate-missing-installation-context"),
            )
        };

        // 9. Before publishing `success`, re-verify PR `base_sha`, `head_sha`, `merge_base`,
        //    genesis attestation, and `B3A` partition co-signatures have not moved during evaluation
        //    (closes cross-replica, base-push, and mergeability races, H1, `SPEC.md` §8.4, `MF-7`).
        if gate_open {
            match self.git.fetch_pull_request_metadata(pr_number).await {
                Ok(fresh)
                    if fresh.base_sha == meta.base_sha
                        && fresh.head_sha == meta.head_sha
                        && fresh.merge_base.as_ref() == Some(&fresh.base_sha)
                        && evaluated_genesis.as_ref().is_none_or(|expected| {
                            parse_genesis_attestation_from_pr_body(
                                fresh.body.as_deref().unwrap_or(""),
                            )
                            .ok()
                            .as_ref()
                                == Some(expected)
                        })
                        && evaluated_partition_cosigns.as_ref().is_none_or(|expected| {
                            parse_partition_cosign_attestations_from_pr_body(
                                fresh.body.as_deref().unwrap_or(""),
                            )
                            .ok()
                            .as_ref()
                                == Some(expected)
                        }) => {}
                Ok(_) => {
                    gate_open = false;
                    gate_status = CommitStatusState::Pending;
                    gate_description =
                        "Pull request base, head, merge_base, or attestation changed during evaluation; re-evaluation required"
                            .to_owned();
                }
                Err(err) => {
                    gate_open = false;
                    gate_status = CommitStatusState::Error;
                    gate_description =
                        format!("Gate re-verification failed (fail closed): {}", err.code());
                }
            }
        }

        let gate_write =
            CommitStatusWrite::new(&gate_context, gate_status, &gate_description, None);
        if let Err(err) = self
            .git
            .publish_commit_status(&meta.head_sha, &gate_write)
            .await
        {
            span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
            tracing::error!(
                event = "pr_gate_status_write_failed",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                pr_number = pr_number,
                head_sha = %meta.head_sha,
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

        let decision_id_str = decision.as_ref().map(|d| d.decision_id()).unwrap_or("");
        let authority_decision_id_str = authority_decision
            .as_ref()
            .map(|d| d.decision_id())
            .unwrap_or("");
        let reason_code_str = if !gate_open && gate_status == CommitStatusState::Pending {
            "pr_changed_during_evaluation"
        } else if let Some(ref auth) = authority_decision
            && !auth.open
        {
            auth.reason_code()
        } else {
            decision
                .as_ref()
                .map(|d| d.reason_code())
                .or(kernel_error_code)
                .unwrap_or(if check_passed {
                    "pre_gate_blocked"
                } else {
                    "check_failed"
                })
        };

        span.set_attribute(KeyValue::new("workspace.check_passed", check_passed));
        span.set_attribute(KeyValue::new("workspace.gate_open", gate_open));
        if !decision_id_str.is_empty() {
            span.set_attribute(KeyValue::new(
                "workspace.decision_id",
                decision_id_str.to_owned(),
            ));
        }
        if !authority_decision_id_str.is_empty() {
            span.set_attribute(KeyValue::new(
                "workspace.authority_decision_id",
                authority_decision_id_str.to_owned(),
            ));
        }

        tracing::info!(
            event = "pr_gate_evaluated",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            pr_number = pr_number,
            base_sha = %meta.base_sha,
            head_sha = %meta.head_sha,
            check_passed = check_passed,
            findings_count = check_report.findings.len(),
            detached_prune_ready = detached_prune_ready,
            adapter_prune_ready = adapter_prune_ready,
            scheduler_prune_ready = scheduler_prune_ready,
            quiesce_ready = quiesce_ready,
            gate_open = gate_open,
            gate_status = gate_status.as_str(),
            decision_id = decision_id_str,
            authority_decision_id = authority_decision_id_str,
            reason_code = reason_code_str,
            trace_id = %trace_id,
            span_id = %span_id,
        );
        span.end();

        Ok(PrGateOutcome {
            pr_number,
            base_sha: meta.base_sha,
            head_sha: meta.head_sha,
            check_report,
            detached_prune_ready,
            adapter_prune_ready,
            scheduler_prune_ready,
            quiesce_ready,
            gate_open,
            gate_status,
            decision,
            authority_decision,
            published_authority_digest,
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

    /// Re-evaluates all open pull requests against `git.declarationRepo` with a fresh `time`
    /// (invoked by the `Application/kernel` watcher on any transition into `Synced` + `Healthy`,
    /// `SPEC.md` §8.4).
    pub async fn recompute_all_open_pull_requests(
        &self,
    ) -> Result<Vec<Result<PrGateOutcome, PipelineError>>, PipelineError> {
        if let Some(ref hub) = self.forgejo_revocation_hub {
            hub.trigger_reconcile_now("kernel-application-synced");
        }
        let open_prs = self
            .git
            .list_all_open_pull_requests()
            .await
            .map_err(PipelineError::GitFetch)?;
        let mut results = Vec::with_capacity(open_prs.len());
        for pr_number in open_prs {
            results.push(self.evaluate_pull_request(pr_number).await);
        }
        Ok(results)
    }
}

fn format_kernel_error_desc(prefix: &str, err: &KernelGateError) -> String {
    match err.wire_code() {
        Some(wire) => format!("{prefix}: {} ({wire})", err.code()),
        None => format!("{prefix}: {}", err.code()),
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
                if let Some(ref hub) = self.forgejo_revocation_hub {
                    hub.trigger_reconcile_now("declaration-branch-push");
                }
                match self.recompute_open_pull_requests_for_base(&branch).await {
                    Ok(results) => {
                        // Return 503 if any PR re-evaluation failed so Git knows the base-push
                        // recomputation was incomplete (B1).
                        if results.iter().any(Result::is_err) {
                            WebhookDispatchOutcome::unavailable()
                        } else {
                            WebhookDispatchOutcome::processed_push()
                        }
                    }
                    Err(_) => WebhookDispatchOutcome::unavailable(),
                }
            }
            WebhookTrigger::Ignored { .. } => WebhookDispatchOutcome::ignored(),
        }
    }
}

/// Canonical `declarations.authority` diff payload triggering `POST /v1/publish` and
/// `POST /v1/gate` (`kind: "authority"`) (`SPEC.md` §8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
struct AuthorityChangeContext {
    before_digest: String,
    after_digest: String,
    head_canonical_bytes: Vec<u8>,
}

/// Deterministic `POST /v1/gate` context extracted from authoritative `base` and `head`
/// declaration trees (`factory`, `installation_name`, `stream`, `task`, changed declaration
/// `objects`, and optional canonical `declarations.authority` diff).
#[derive(Debug, Clone, PartialEq, Eq)]
struct GateChangeContext {
    factory: String,
    installation_name: String,
    stream: String,
    task: String,
    objects: Vec<String>,
    authority_change: Option<AuthorityChangeContext>,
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
    let (report, reqs, _, _) =
        validate_declaration_trees_with_context_and_cosign(base, head, opts, "", 0);
    (report, reqs)
}

fn validate_declaration_trees_with_context_and_cosign(
    base: &DeclarationTreeSnapshot,
    head: &DeclarationTreeSnapshot,
    opts: &ValidationOptions,
    pr_body: &str,
    eval_time_ms: u64,
) -> (
    CheckReport,
    PreGateTransitionRequirements,
    Option<GateChangeContext>,
    Option<Vec<PartitionCosignAttestation>>,
) {
    let mut findings = Vec::new();
    let (base_set, base_files_checked, base_raw_kernel) =
        load_snapshot_tree(base, TreeSide::Base, &mut findings);
    let (head_set, head_files_checked, head_raw_kernel) =
        load_snapshot_tree(head, TreeSide::Head, &mut findings);

    let enterprise_file_path = head_set
        .enterprise
        .as_ref()
        .or(base_set.enterprise.as_ref())
        .map_or("enterprise", |e| e.path.as_str());

    let mut verified_b3a_partitions: BTreeSet<String> = BTreeSet::new();
    let mut evaluated_cosigns: Option<Vec<PartitionCosignAttestation>> = None;
    if !pr_body.is_empty() {
        match parse_partition_cosign_attestations_from_pr_body(pr_body) {
            Err(err) => {
                findings.push(ValidationFinding::new(
                    "b3a-partition-cosign-invalid",
                    TreeSide::Head,
                    enterprise_file_path,
                    1,
                    1,
                    "MF-7",
                    format!("{err}"),
                ));
            }
            Ok(attestations) => {
                if !attestations.is_empty() {
                    let base_partitions = collect_base_b3a_partitions(&base_set);
                    let before_s2_digest = compute_s2_policy_digest(
                        base_set
                            .enterprise
                            .as_ref()
                            .map(|e| e.doc.canonical_bytes.as_slice()),
                        base_set
                            .kernel_generated
                            .as_ref()
                            .map(|k| k.doc.authority_canonical_bytes.as_slice()),
                    );
                    let after_s2_digest = compute_s2_policy_digest(
                        head_set
                            .enterprise
                            .as_ref()
                            .map(|e| e.doc.canonical_bytes.as_slice()),
                        head_set
                            .kernel_generated
                            .as_ref()
                            .map(|k| k.doc.authority_canonical_bytes.as_slice()),
                    );
                    let factory = base_set
                        .installation
                        .as_ref()
                        .or(head_set.installation.as_ref())
                        .map_or("", |i| i.doc.installation.factory.as_str());
                    let outcome = verify_partition_cosign_attestations(
                        &attestations,
                        factory,
                        &before_s2_digest,
                        &after_s2_digest,
                        &base_partitions,
                        eval_time_ms,
                        enterprise_file_path,
                    );
                    findings.extend(outcome.findings);
                    verified_b3a_partitions = outcome.verified_partitions;
                    evaluated_cosigns = Some(attestations);
                }
            }
        }
    }

    let cross_findings = validate_declaration_pr_with_verified_partitions(
        &base_set,
        &head_set,
        opts,
        &verified_b3a_partitions,
    );
    findings.extend(cross_findings);
    sort_findings(&mut findings);

    let mut transition_reqs =
        compute_transition_requirements(&base_set, &head_set, base_raw_kernel || head_raw_kernel);
    (transition_reqs.board, transition_reqs.board_reads) =
        compute_board_reads(base, head, &base_set, &head_set);
    let gate_ctx = compute_gate_change_context(base, head, &base_set, &head_set);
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
    (report, transition_reqs, gate_ctx, evaluated_cosigns)
}

/// Applies the `installation.board` defaults (`SPEC.md` §4.2): `repo` from the declaration
/// repository's own `owner/name`, the labels `kind/epic` and `kind/task`.
fn board_target(inst: &InstallationSpec) -> Option<BoardTarget> {
    let board = inst.board.clone().unwrap_or_default();
    let repo = match board.repo {
        Some(repo) => repo,
        None => {
            let (owner, name) = parse_repo_owner_and_name(&inst.git.declaration_repo).ok()?;
            format!("{owner}/{name}")
        }
    };
    Some(BoardTarget {
        repo,
        epic_label: board
            .epic_label
            .unwrap_or_else(|| DEFAULT_BOARD_EPIC_LABEL.to_owned()),
        task_label: board
            .task_label
            .unwrap_or_else(|| DEFAULT_BOARD_TASK_LABEL.to_owned()),
        budgets_required: inst.budgets.as_ref().is_some_and(|b| b.required),
    })
}

/// Every changed or new head Stream file is read; a change of the effective board (its `repo` or
/// labels, defaults applied, or `installation.budgets.required`) changes every Stream's reference
/// requirement, so then all head Stream files are read (`SPEC.md` §4.3, `W57`, `W60`).
fn compute_board_reads(
    base_tree: &DeclarationTreeSnapshot,
    head_tree: &DeclarationTreeSnapshot,
    base_set: &DeclarationSet,
    head_set: &DeclarationSet,
) -> (Option<BoardTarget>, Vec<BoardRead>) {
    let target_of = |set: &DeclarationSet| {
        set.installation
            .as_ref()
            .and_then(|i| board_target(&i.doc.installation))
    };
    let head_board = target_of(head_set);
    let base_board = target_of(base_set);
    let board_coords_changed = match (&base_board, &head_board) {
        (Some(b), Some(h)) => {
            b.repo != h.repo || b.epic_label != h.epic_label || b.task_label != h.task_label
        }
        _ => base_board != head_board,
    };
    let budgets_newly_required = head_board.as_ref().is_some_and(|h| h.budgets_required)
        && !base_board.as_ref().is_some_and(|b| b.budgets_required);
    let changed: BTreeSet<String> = compute_changed_declaration_paths(base_tree, head_tree)
        .into_iter()
        .collect();
    let base_items: BTreeMap<&str, Option<u64>> = base_set
        .streams
        .iter()
        .map(|e| (e.loaded.path.as_str(), e.loaded.doc.stream.board_item))
        .collect();
    let reads = head_set
        .streams
        .iter()
        .filter(|e| {
            board_coords_changed || budgets_newly_required || changed.contains(&e.loaded.path)
        })
        .filter_map(|e| {
            let item = e.loaded.doc.stream.board_item?;
            let (line, column) = e.loaded.spans.value_span("/stream/boardItem");
            Some(BoardRead {
                path: e.loaded.path.clone(),
                line,
                column,
                item,
                reference_changed: board_coords_changed
                    || base_items.get(e.loaded.path.as_str()) != Some(&Some(item)),
                detached: e.loaded.doc.stream.lifecycle == Lifecycle::Detached,
            })
        })
        .collect();
    (head_board, reads)
}

fn compute_gate_change_context(
    base_tree: &DeclarationTreeSnapshot,
    head_tree: &DeclarationTreeSnapshot,
    base_set: &DeclarationSet,
    head_set: &DeclarationSet,
) -> Option<GateChangeContext> {
    let inst = head_set
        .installation
        .as_ref()
        .or(base_set.installation.as_ref())?;
    let factory = inst.doc.installation.factory.clone();
    let installation_name = inst.doc.installation.name.clone();
    let objects = compute_changed_declaration_paths(base_tree, head_tree);

    let single_stream = if objects.len() == 1 {
        objects[0]
            .strip_prefix("streams/")
            .and_then(|rest| rest.strip_suffix(".yaml"))
            .and_then(|stem| StreamName::parse(stem).ok())
    } else {
        None
    };

    let (stream, task) = match single_stream {
        Some(s) => {
            let standing = s.standing_task();
            (s.as_str().to_owned(), standing)
        }
        None => (
            installation_name.clone(),
            LOCAL_OPERATIONAL_TASK_LABEL.to_owned(),
        ),
    };

    // Detect canonical `declarations.authority` change between `base` and `head` (`SPEC.md` §8.4).
    // Absent `kernel/enterprise.generated.yaml` on either side uses the chart bootstrap default
    // `{"capabilities":[],"rows":[]}`. Check whenever EITHER side has `installation.core` so a PR
    // removing `installation.core` together with `enterprise/` and `kernel/` still judges the
    // authority transition back to empty bootstrap.
    let has_core_on_base = base_set
        .installation
        .as_ref()
        .is_some_and(|i| i.doc.installation.core.is_some());
    let has_core_on_head = head_set
        .installation
        .as_ref()
        .is_some_and(|i| i.doc.installation.core.is_some());
    let authority_change = if has_core_on_base || has_core_on_head {
        let base_authority = base_set
            .kernel_generated
            .as_ref()
            .map_or(EMPTY_BOOTSTRAP_AUTHORITY_CANONICAL, |k| {
                k.doc.authority_canonical_bytes.as_slice()
            });
        let head_authority = head_set
            .kernel_generated
            .as_ref()
            .map_or(EMPTY_BOOTSTRAP_AUTHORITY_CANONICAL, |k| {
                k.doc.authority_canonical_bytes.as_slice()
            });
        if base_authority != head_authority {
            Some(AuthorityChangeContext {
                before_digest: sha256_prefixed_hex(base_authority),
                after_digest: sha256_prefixed_hex(head_authority),
                head_canonical_bytes: head_authority.to_vec(),
            })
        } else {
            None
        }
    } else {
        None
    };

    Some(GateChangeContext {
        factory,
        installation_name,
        stream,
        task,
        objects,
        authority_change,
    })
}

fn snapshot_file_map(
    tree: &DeclarationTreeSnapshot,
) -> BTreeMap<String, (&TreeEntryKind, &TreeEntryContent)> {
    let mut map = BTreeMap::new();
    for entry in &tree.root_entries {
        if matches!(
            entry.name.as_str(),
            "streams" | "enterprise" | "kernel" | "adapters" | "schedulers"
        ) && entry.kind == TreeEntryKind::Directory
        {
            continue;
        }
        map.insert(entry.name.clone(), (&entry.kind, &entry.content));
    }
    for entry in &tree.streams_entries {
        map.insert(
            format!("streams/{}", entry.name),
            (&entry.kind, &entry.content),
        );
    }
    for entry in &tree.enterprise_entries {
        map.insert(
            format!("enterprise/{}", entry.name),
            (&entry.kind, &entry.content),
        );
    }
    for entry in &tree.kernel_entries {
        map.insert(
            format!("kernel/{}", entry.name),
            (&entry.kind, &entry.content),
        );
    }
    for dir in &tree.adapters_entries {
        if dir.entry.kind != TreeEntryKind::Directory {
            map.insert(
                format!("adapters/{}", dir.entry.name),
                (&dir.entry.kind, &dir.entry.content),
            );
            continue;
        }
        for child in &dir.children {
            map.insert(
                format!("adapters/{}/{}", dir.entry.name, child.name),
                (&child.kind, &child.content),
            );
        }
    }
    for dir in &tree.schedulers_entries {
        if dir.entry.kind != TreeEntryKind::Directory {
            map.insert(
                format!("schedulers/{}", dir.entry.name),
                (&dir.entry.kind, &dir.entry.content),
            );
            continue;
        }
        for child in &dir.children {
            map.insert(
                format!("schedulers/{}/{}", dir.entry.name, child.name),
                (&child.kind, &child.content),
            );
        }
    }
    map
}

fn compute_changed_declaration_paths(
    base_tree: &DeclarationTreeSnapshot,
    head_tree: &DeclarationTreeSnapshot,
) -> Vec<String> {
    let base_map = snapshot_file_map(base_tree);
    let head_map = snapshot_file_map(head_tree);

    let mut all_paths = BTreeSet::new();
    for k in base_map.keys() {
        all_paths.insert(k.clone());
    }
    for k in head_map.keys() {
        all_paths.insert(k.clone());
    }

    let mut changed = BTreeSet::new();
    for path in all_paths {
        if base_map.get(&path) != head_map.get(&path) {
            if path.starts_with("enterprise/") {
                // SPEC.md §8.4: emit literal `"enterprise/*"` ONLY (never concrete
                // `"enterprise/<name>.yaml"`) so Gate bundles never depend on enterprise names.
                changed.insert(ENTERPRISE_GATE_OBJECT_KEY.to_owned());
            } else if let Some(rest) = path.strip_prefix("adapters/") {
                // SPEC.md §8.5: emit fixed literals `"adapters/*/adapter.yaml"`,
                // `"adapters/*/binding.json"`, and `"adapters/*/keys.json"` (never concrete
                // `<adapter>` names) so Gate bundles stay installation-agnostic.
                match rest.split_once('/') {
                    Some((name, ADAPTER_YAML_FILENAME)) if !name.is_empty() => {
                        changed.insert(ADAPTER_YAML_GATE_OBJECT_KEY.to_owned());
                    }
                    Some((name, ADAPTER_BINDING_FILENAME)) if !name.is_empty() => {
                        changed.insert(ADAPTER_BINDING_GATE_OBJECT_KEY.to_owned());
                    }
                    Some((name, ADAPTER_KEYS_FILENAME)) if !name.is_empty() => {
                        changed.insert(ADAPTER_KEYS_GATE_OBJECT_KEY.to_owned());
                    }
                    _ => {
                        changed.insert(path);
                    }
                }
            } else if let Some(rest) = path.strip_prefix("schedulers/") {
                // SPEC.md §8.6: emit fixed literal `"schedulers/*/scheduler.yaml"` (never concrete
                // `<scheduler>` names) so Gate bundles stay installation-agnostic and match
                // kernel-core exact-key Class 3 Gate classification.
                match rest.split_once('/') {
                    Some((name, SCHEDULER_YAML_FILENAME)) if !name.is_empty() => {
                        changed.insert(SCHEDULER_YAML_GATE_OBJECT_KEY.to_owned());
                    }
                    _ => {
                        changed.insert(path);
                    }
                }
            } else {
                changed.insert(path);
            }
        }
    }
    changed.into_iter().collect()
}

fn load_snapshot_tree(
    tree: &DeclarationTreeSnapshot,
    side: TreeSide,
    findings: &mut Vec<ValidationFinding>,
) -> (DeclarationSet, usize, bool) {
    let mut set = DeclarationSet::default();
    let mut checked = 0usize;
    let mut raw_mentions_kernel = false;

    let mut root_sorted: Vec<&TreeFileEntry> = tree.root_entries.iter().collect();
    root_sorted.sort_by(|a, b| a.name.cmp(&b.name));

    let mut has_valid_streams_dir = false;
    let mut has_valid_enterprise_dir = false;
    let mut has_valid_kernel_dir = false;
    let mut has_valid_adapters_dir = false;
    let mut has_valid_schedulers_dir = false;

    for entry in root_sorted {
        let name = entry.name.as_str();
        if name.starts_with('.') {
            continue;
        }
        if entry.kind == TreeEntryKind::Symlink {
            match name {
                "installation.yaml" => set.has_installation_file = true,
                "tombstones.yaml" => set.has_tombstones_file = true,
                BUDGETS_REPO_PATH => set.has_budgets_file = true,
                "enterprise" => set.has_enterprise_entries = true,
                "kernel" => set.has_kernel_entries = true,
                "adapters" => {
                    set.has_adapters_entries = true;
                    raw_mentions_kernel = true;
                }
                "schedulers" => {
                    set.has_schedulers_entries = true;
                    raw_mentions_kernel = true;
                }
                _ => set.has_unknown_root_entries = true,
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
                    if value
                        .get("installation")
                        .and_then(serde_json::Value::as_object)
                        .is_some_and(|inst| inst.contains_key("core"))
                    {
                        raw_mentions_kernel = true;
                    }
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
            BUDGETS_REPO_PATH => {
                set.has_budgets_file = true;
                if entry.kind != TreeEntryKind::File {
                    findings.push(ValidationFinding::new(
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
                if let Some((value, spans)) = parse_entry_strict(
                    &entry.content,
                    BUDGETS_REPO_PATH,
                    side,
                    &mut checked,
                    findings,
                ) {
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
                    set.has_unknown_root_entries = true;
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
            "enterprise" => {
                set.has_enterprise_entries = true;
                if entry.kind != TreeEntryKind::Directory {
                    findings.push(ValidationFinding::new(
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
                has_valid_enterprise_dir = true;
            }
            "kernel" => {
                set.has_kernel_entries = true;
                if entry.kind != TreeEntryKind::Directory {
                    findings.push(ValidationFinding::new(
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
                has_valid_kernel_dir = true;
            }
            "adapters" => {
                set.has_adapters_entries = true;
                raw_mentions_kernel = true;
                if entry.kind != TreeEntryKind::Directory {
                    findings.push(ValidationFinding::new(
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
                has_valid_adapters_dir = true;
            }
            "schedulers" => {
                set.has_schedulers_entries = true;
                raw_mentions_kernel = true;
                if entry.kind != TreeEntryKind::Directory {
                    findings.push(ValidationFinding::new(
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
                has_valid_schedulers_dir = true;
            }
            _ => {
                set.has_unknown_root_entries = true;
                findings.push(ValidationFinding::new(
                    "unexpected-root-entry",
                    side,
                    name,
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

    if !tree.enterprise_entries.is_empty() {
        set.has_enterprise_entries = true;
    }
    if !tree.kernel_entries.is_empty() {
        set.has_kernel_entries = true;
    }
    if !tree.adapters_entries.is_empty() {
        set.has_adapters_entries = true;
        raw_mentions_kernel = true;
    }
    if !tree.schedulers_entries.is_empty() {
        set.has_schedulers_entries = true;
        raw_mentions_kernel = true;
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
            if matches!(
                entry.kind,
                TreeEntryKind::Directory | TreeEntryKind::Submodule
            ) {
                findings.push(ValidationFinding::new(
                    "unexpected-stream-entry",
                    side,
                    rel,
                    1,
                    1,
                    "W2",
                    "Stream declarations must be direct regular `streams/<name>.yaml` files, not subdirectories or submodules",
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
                if value
                    .get("stream")
                    .and_then(serde_json::Value::as_object)
                    .and_then(|s| s.get("usesKernel"))
                    .and_then(serde_json::Value::as_bool)
                    == Some(true)
                {
                    raw_mentions_kernel = true;
                }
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

    if has_valid_enterprise_dir || !tree.enterprise_entries.is_empty() {
        let mut ent_sorted: Vec<&TreeFileEntry> = tree.enterprise_entries.iter().collect();
        ent_sorted.sort_by(|a, b| a.name.cmp(&b.name));

        if ent_sorted.is_empty() {
            findings.push(ValidationFinding::new(
                "empty-enterprise-directory",
                side,
                "enterprise",
                1,
                1,
                "W6",
                "`enterprise/` must not be empty; omit the directory until an `enterprise/<enterprise>.yaml` binding is declared (`SPEC.md` §8.4)",
            ));
        } else {
            let mut yaml_files_seen = 0usize;
            for entry in ent_sorted {
                let name = entry.name.as_str();
                let rel = format!("enterprise/{name}");
                if entry.kind == TreeEntryKind::Symlink {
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
                    findings.push(ValidationFinding::new(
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
                if entry.kind != TreeEntryKind::File {
                    findings.push(ValidationFinding::new(
                        "unexpected-enterprise-entry",
                        side,
                        rel,
                        1,
                        1,
                        "W6",
                        "`enterprise/` admits only a direct regular `<enterprise>.yaml` file, not subdirectories or submodules (`SPEC.md` §8.4)",
                    ));
                    continue;
                }
                let Some(stem) = name.strip_suffix(".yaml") else {
                    findings.push(ValidationFinding::new(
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
                    findings.push(ValidationFinding::new(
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
                if let Some((value, spans)) =
                    parse_entry_strict(&entry.content, &rel, side, &mut checked, findings)
                {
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
        }
    }

    if has_valid_kernel_dir || !tree.kernel_entries.is_empty() {
        let mut kern_sorted: Vec<&TreeFileEntry> = tree.kernel_entries.iter().collect();
        kern_sorted.sort_by(|a, b| a.name.cmp(&b.name));

        if kern_sorted.is_empty() {
            findings.push(ValidationFinding::new(
                "empty-kernel-directory",
                side,
                "kernel",
                1,
                1,
                "W6",
                "`kernel/` must not be empty; omit the directory until `kernel/enterprise.generated.yaml` is declared (`SPEC.md` §8.4)",
            ));
        } else {
            for entry in kern_sorted {
                let name = entry.name.as_str();
                let rel = format!("kernel/{name}");
                if entry.kind == TreeEntryKind::Symlink {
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
                    findings.push(ValidationFinding::new(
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
                if entry.kind != TreeEntryKind::File {
                    findings.push(ValidationFinding::new(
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
                if name != KERNEL_GENERATED_FILENAME {
                    let msg = if name == "values.yaml" {
                        "`kernel/values.yaml` is forbidden in the declaration repository; only `kernel/enterprise.generated.yaml` is admitted (`SPEC.md` §8.4, `W6`)"
                    } else {
                        "`kernel/` admits strictly `kernel/enterprise.generated.yaml` (`SPEC.md` §8.4, `W6`)"
                    };
                    findings.push(ValidationFinding::new(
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
                if let Some((value, spans)) = parse_entry_strict_bounded(
                    &entry.content,
                    &rel,
                    MAX_KERNEL_GENERATED_FILE_BYTES,
                    StrictYamlLimits::KERNEL_GENERATED,
                    side,
                    &mut checked,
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
        }
    }

    if has_valid_adapters_dir || !tree.adapters_entries.is_empty() {
        let mut adapters_sorted: Vec<&crate::git::adapter::AdapterDirSnapshot> =
            tree.adapters_entries.iter().collect();
        adapters_sorted.sort_by(|a, b| a.entry.name.cmp(&b.entry.name));

        if adapters_sorted.is_empty() {
            findings.push(ValidationFinding::new(
                "empty-adapters-directory",
                side,
                "adapters",
                1,
                1,
                "W6",
                "`adapters/` must not be empty; omit the directory when no binding adapters are declared (`SPEC.md` §8.5)",
            ));
        } else {
            for dir_snap in adapters_sorted {
                let name = dir_snap.entry.name.as_str();
                let rel = format!("adapters/{name}");
                if dir_snap.entry.kind == TreeEntryKind::Symlink {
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
                    findings.push(ValidationFinding::new(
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
                if dir_snap.entry.kind != TreeEntryKind::Directory {
                    findings.push(ValidationFinding::new(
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
                if !is_adapter_name(name) {
                    findings.push(ValidationFinding::new(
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

                let adapter_name = name.to_owned();
                set.present_adapter_dirs.insert(adapter_name.clone());

                let mut children_sorted: Vec<&TreeFileEntry> = dir_snap.children.iter().collect();
                children_sorted.sort_by(|a, b| a.name.cmp(&b.name));

                let mut slot = LoadedAdapterSlot::default();
                for child in children_sorted {
                    let fname = child.name.as_str();
                    let child_rel = format!("adapters/{adapter_name}/{fname}");
                    if child.kind == TreeEntryKind::Symlink {
                        findings.push(ValidationFinding::new(
                            "declaration-symlink-forbidden",
                            side,
                            child_rel,
                            1,
                            1,
                            "D20",
                            "symlinks are forbidden inside declaration trees",
                        ));
                        continue;
                    }
                    if fname.starts_with('.') {
                        findings.push(ValidationFinding::new(
                            "unexpected-adapter-entry",
                            side,
                            child_rel,
                            1,
                            1,
                            "W6",
                            "dot-prefixed entries are forbidden inside `adapters/<adapter>/` (`SPEC.md` §8.5)",
                        ));
                        continue;
                    }
                    if child.kind != TreeEntryKind::File {
                        findings.push(ValidationFinding::new(
                            "unexpected-adapter-entry",
                            side,
                            child_rel,
                            1,
                            1,
                            "W6",
                            "`adapters/<adapter>/` admits only direct regular files (`adapter.yaml`, optional paired `binding.json` and `keys.json`), not subdirectories or special files (`SPEC.md` §8.5)",
                        ));
                        continue;
                    }
                    match fname {
                        ADAPTER_YAML_FILENAME => {
                            slot.has_adapter_yaml = true;
                            if let Some((value, spans)) = parse_entry_strict(
                                &child.content,
                                &child_rel,
                                side,
                                &mut checked,
                                findings,
                            ) {
                                let (doc, schema_findings) = validate_adapter_yaml_value(
                                    &adapter_name,
                                    &value,
                                    &spans,
                                    &child_rel,
                                    side,
                                );
                                findings.extend(schema_findings);
                                if let Some(doc) = doc {
                                    slot.adapter_yaml = Some(LoadedDoc {
                                        path: child_rel,
                                        doc,
                                        spans,
                                    });
                                }
                            }
                        }
                        ADAPTER_BINDING_FILENAME => {
                            slot.has_binding_json = true;
                            if let Some(raw) = read_adapter_json_entry(
                                &child.content,
                                &child_rel,
                                MAX_DECLARATION_FILE_BYTES,
                                side,
                                &mut checked,
                                findings,
                            ) {
                                let (doc, bind_findings) = validate_adapter_binding_json(
                                    &adapter_name,
                                    raw.as_bytes(),
                                    &child_rel,
                                    side,
                                );
                                findings.extend(bind_findings);
                                slot.binding_json = doc;
                            }
                        }
                        ADAPTER_KEYS_FILENAME => {
                            slot.has_keys_json = true;
                            if let Some(raw) = read_adapter_json_entry(
                                &child.content,
                                &child_rel,
                                MAX_ADAPTER_KEYS_FILE_BYTES,
                                side,
                                &mut checked,
                                findings,
                            ) {
                                let (doc, key_findings) =
                                    validate_adapter_keys_json(raw.as_bytes(), &child_rel, side);
                                findings.extend(key_findings);
                                if let Some(keys_doc) = doc
                                    && verify_adapter_keys_ed25519(
                                        &keys_doc, &child_rel, side, findings,
                                    )
                                {
                                    slot.keys_json = Some(keys_doc);
                                }
                            }
                        }
                        _ => {
                            findings.push(ValidationFinding::new(
                                "unexpected-adapter-entry",
                                side,
                                child_rel,
                                1,
                                1,
                                "W6",
                                "`adapters/<adapter>/` admits only `adapter.yaml`, `binding.json`, and `keys.json` (`SPEC.md` §8.5)",
                            ));
                        }
                    }
                }

                if !slot.has_adapter_yaml {
                    findings.push(ValidationFinding::new(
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
                    findings.push(ValidationFinding::new(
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

                set.adapters.insert(adapter_name, slot);
            }
        }
    }

    if has_valid_schedulers_dir || !tree.schedulers_entries.is_empty() {
        let mut schedulers_sorted: Vec<&crate::git::adapter::AdapterDirSnapshot> =
            tree.schedulers_entries.iter().collect();
        schedulers_sorted.sort_by(|a, b| a.entry.name.cmp(&b.entry.name));

        if schedulers_sorted.is_empty() {
            findings.push(ValidationFinding::new(
                "empty-schedulers-directory",
                side,
                "schedulers",
                1,
                1,
                "W6",
                "`schedulers/` must not be empty; omit the directory when no dedicated schedulers are declared (`SPEC.md` §8.6)",
            ));
        } else {
            for dir_snap in schedulers_sorted {
                let name = dir_snap.entry.name.as_str();
                let rel = format!("schedulers/{name}");
                if dir_snap.entry.kind == TreeEntryKind::Symlink {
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
                    findings.push(ValidationFinding::new(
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
                if dir_snap.entry.kind != TreeEntryKind::Directory {
                    findings.push(ValidationFinding::new(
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
                if !is_scheduler_name(name) {
                    findings.push(ValidationFinding::new(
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

                let scheduler_name = name.to_owned();
                set.present_scheduler_dirs.insert(scheduler_name.clone());

                let mut children_sorted: Vec<&TreeFileEntry> = dir_snap.children.iter().collect();
                children_sorted.sort_by(|a, b| a.name.cmp(&b.name));

                let mut slot = LoadedSchedulerSlot::default();
                for child in children_sorted {
                    let fname = child.name.as_str();
                    let child_rel = format!("schedulers/{scheduler_name}/{fname}");
                    if child.kind == TreeEntryKind::Symlink {
                        findings.push(ValidationFinding::new(
                            "declaration-symlink-forbidden",
                            side,
                            child_rel,
                            1,
                            1,
                            "D20",
                            "symlinks are forbidden inside declaration trees",
                        ));
                        continue;
                    }
                    if fname.starts_with('.') {
                        findings.push(ValidationFinding::new(
                            "unexpected-scheduler-entry",
                            side,
                            child_rel,
                            1,
                            1,
                            "W6",
                            "dot-prefixed entries are forbidden inside `schedulers/<scheduler>/` (`SPEC.md` §8.6)",
                        ));
                        continue;
                    }
                    if child.kind != TreeEntryKind::File {
                        findings.push(ValidationFinding::new(
                            "unexpected-scheduler-entry",
                            side,
                            child_rel,
                            1,
                            1,
                            "W6",
                            "`schedulers/<scheduler>/` admits strictly the regular file `scheduler.yaml` (`SPEC.md` §8.6)",
                        ));
                        continue;
                    }
                    if fname != SCHEDULER_YAML_FILENAME {
                        findings.push(ValidationFinding::new(
                            "unexpected-scheduler-entry",
                            side,
                            child_rel,
                            1,
                            1,
                            "W6",
                            "`schedulers/<scheduler>/` admits strictly `scheduler.yaml` (`SPEC.md` §8.6)",
                        ));
                        continue;
                    }
                    slot.has_scheduler_yaml = true;
                    if let Some((value, spans)) =
                        parse_entry_strict(&child.content, &child_rel, side, &mut checked, findings)
                    {
                        let (doc, schema_findings) = validate_scheduler_yaml_value(
                            &scheduler_name,
                            &value,
                            &spans,
                            &child_rel,
                            side,
                        );
                        findings.extend(schema_findings);
                        if let Some(doc) = doc {
                            slot.scheduler_yaml = Some(LoadedDoc {
                                path: child_rel,
                                doc,
                                spans,
                            });
                        }
                    }
                }

                if !slot.has_scheduler_yaml {
                    findings.push(ValidationFinding::new(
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

                set.schedulers.insert(scheduler_name, slot);
            }
        }
    }

    (set, checked, raw_mentions_kernel)
}

fn read_adapter_json_entry<'a>(
    content: &'a TreeEntryContent,
    rel: &str,
    max_bytes: u64,
    side: TreeSide,
    checked: &mut usize,
    findings: &mut Vec<ValidationFinding>,
) -> Option<&'a str> {
    match content {
        TreeEntryContent::Utf8(s) => {
            if s.len() as u64 > max_bytes {
                findings.push(ValidationFinding::new(
                    "declaration-too-large",
                    side,
                    rel,
                    1,
                    1,
                    "W6",
                    format!("declaration file exceeds maximum size of {max_bytes} bytes"),
                ));
                None
            } else {
                *checked = checked.saturating_add(1);
                Some(s.as_str())
            }
        }
        TreeEntryContent::TooLarge => {
            findings.push(ValidationFinding::new(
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
        TreeEntryContent::InvalidUtf8 | TreeEntryContent::None => {
            findings.push(ValidationFinding::new(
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

fn parse_entry_strict(
    content: &TreeEntryContent,
    rel: &str,
    side: TreeSide,
    checked: &mut usize,
    findings: &mut Vec<ValidationFinding>,
) -> Option<(serde_json::Value, SpanMap)> {
    parse_entry_strict_bounded(
        content,
        rel,
        MAX_DECLARATION_FILE_BYTES,
        StrictYamlLimits::DEFAULT,
        side,
        checked,
        findings,
    )
}

fn parse_entry_strict_bounded(
    content: &TreeEntryContent,
    rel: &str,
    max_bytes: u64,
    limits: StrictYamlLimits,
    side: TreeSide,
    checked: &mut usize,
    findings: &mut Vec<ValidationFinding>,
) -> Option<(serde_json::Value, SpanMap)> {
    let text = match content {
        TreeEntryContent::Utf8(s) => {
            if s.len() as u64 > max_bytes {
                findings.push(ValidationFinding::new(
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
                format!("declaration file exceeds maximum size of {max_bytes} bytes"),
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
    match parse_strict_yaml_with_spans_and_limits(text, limits) {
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
    raw_mentions_kernel: bool,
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

    let mut deleted_adapters = BTreeSet::new();
    let base_adapter_names: BTreeSet<&str> = base
        .present_adapter_dirs
        .iter()
        .map(String::as_str)
        .chain(base.adapters.keys().map(String::as_str))
        .collect();
    for adapter in base_adapter_names {
        if !head.present_adapter_dirs.contains(adapter) && !head.adapters.contains_key(adapter) {
            deleted_adapters.insert(adapter.to_owned());
        }
    }

    let scheduler_runtime_removed = base
        .installation
        .as_ref()
        .and_then(|i| i.doc.installation.core.as_ref())
        .is_some_and(|c| c.scheduler_runtime.is_some())
        && head
            .installation
            .as_ref()
            .and_then(|i| i.doc.installation.core.as_ref())
            .is_none_or(|c| c.scheduler_runtime.is_none());

    let requires_kernel = raw_mentions_kernel
        || base.has_adapters_entries
        || head.has_adapters_entries
        || base.has_schedulers_entries
        || head.has_schedulers_entries
        || base
            .installation
            .as_ref()
            .and_then(|i| i.doc.installation.core.as_ref())
            .is_some()
        || head
            .installation
            .as_ref()
            .and_then(|i| i.doc.installation.core.as_ref())
            .is_some()
        || base.streams.iter().any(|e| e.loaded.doc.stream.uses_kernel)
        || head.streams.iter().any(|e| e.loaded.doc.stream.uses_kernel);

    PreGateTransitionRequirements {
        deleted_streams: deleted.into_iter().collect(),
        deleted_adapters: deleted_adapters.into_iter().collect(),
        scheduler_runtime_removed,
        quiesce_required_streams: quiesce_needed.into_iter().collect(),
        requires_kernel,
        ..PreGateTransitionRequirements::default()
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

/// Configured authentication mode for outbound Git API requests (`SPEC.md` §7.2, `U24`).
#[derive(Clone)]
pub enum GitTokenSourceConfig {
    /// RFC 7523 client-assertion exchange (production default per `SPEC.md` §§7.1, 7.2, `U24`).
    OidcClientAssertion {
        token_endpoint: String,
        client_id: String,
        scope: Option<String>,
        sa_token_file: PathBuf,
        ca_bundle_path: Option<PathBuf>,
    },
    /// Mounted Git API token file (`WORKSPACE_CONTROLLER_GIT_TOKEN_FILE`): accepts either a
    /// short-lived projected JWT (`exp - iat <= 900s`) or a read-only mounted Kubernetes Secret
    /// technical account token (`controller.gitTokenSecret`, `U24` Option B for stock Forgejo).
    TokenFile(PathBuf),
}

/// Optional kernel Gate (`POST /v1/gate`) transport and mandatory Cell `KeyList` settings.
///
/// Uses the shared TLS 1.3 SPIFFE X.509-SVID mTLS [`KernelTransportConfig`] (`K2`, zero
/// `Authorization` header). Whenever kernel Gate is enabled, `kernel_key_list_file` is mandatory
/// so every `200` receipt has its Ed25519 signature strictly verified and its `key` bound to the
/// canonical request key.
///
/// Omitted (`None`) in standalone installations where `installation.core` is absent and all
/// Streams declare `usesKernel: false`.
#[derive(Clone)]
pub struct KernelGateEndpointConfig {
    pub kernel_transport: KernelTransportConfig,
    pub kernel_key_list_file: PathBuf,
}

/// Optional runtime configuration for wiring the `WS8a` Git webhook listener and PR Gate pipeline
/// into `workspace-controller serve` (`SPEC.md` §§4.2, 7.2, 8.1–8.3; `W7`).
#[derive(Clone)]
pub struct GitGateRuntimeConfig {
    pub webhook: WebhookServerConfig,
    pub secret_source: WebhookSecretSourceConfig,
    pub forgejo: ForgejoConfig,
    pub token_source: GitTokenSourceConfig,
    /// `None` runs the Git webhook pipeline in standalone mode (`WS4b` + `WS7` checks posting
    /// `<statusContext>/check`, zero kernel calls); `Some` enables full kernel `POST /v1/gate`
    /// over the shared TLS 1.3 SPIFFE X.509-SVID mTLS kernel transport.
    pub kernel_gate: Option<KernelGateEndpointConfig>,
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
        // Reject retired pre-N51a Bearer/auth-mode env vars unconditionally before any early
        // Ok(None) return so direct library callers also fail closed in standalone/unset mode.
        KernelTransportConfig::reject_retired_bearer_envs(&env_lookup).map_err(|err| match err {
            KernelTransportError::AuthModeConflict => PipelineError::InvalidConfig {
                field: "kernelAuth",
                reason: "kernel Bearer token or non-SPIFFE CA bundle configuration is retired; kernel Gate requires TLS 1.3 SPIFFE X.509-SVID mTLS exclusively (K2)",
            },
            KernelTransportError::InvalidConfig { field, reason } => {
                PipelineError::InvalidConfig { field, reason }
            }
            _ => PipelineError::InvalidConfig {
                field: "kernelAuth",
                reason: "retired kernel Bearer authentication environment variable is forbidden",
            },
        })?;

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
            git_ca_bundle.clone(),
            false,
            DEFAULT_GIT_HTTP_TIMEOUT,
        )
        .map_err(|_| PipelineError::InvalidConfig {
            field: "gitApiUrl",
            reason: "invalid HTTPS Git API URL, declarationRepo, or CA bundle",
        })?;

        // U24: prefer RFC 7523 OIDC client-assertion exchange (`WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT`)
        // or a mounted Git token file (`WORKSPACE_CONTROLLER_GIT_TOKEN_FILE`, e.g. `controller.gitTokenSecret`
        // for stock Forgejo under U24 Option B, or a short-lived projected JWT). Fail closed if both
        // are configured simultaneously so outbound Git authentication is never ambiguous.
        let oidc_endpoint = non_empty("WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT");
        let git_token_file = non_empty("WORKSPACE_CONTROLLER_GIT_TOKEN_FILE");
        let token_source = match (oidc_endpoint, git_token_file) {
            (Some(_), Some(_)) => {
                return Err(PipelineError::InvalidConfig {
                    field: "gitTokenFile",
                    reason: "cannot configure both WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT and WORKSPACE_CONTROLLER_GIT_TOKEN_FILE simultaneously",
                });
            }
            (Some(token_endpoint), None) => {
                let client_id = non_empty("WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID").ok_or(
                    PipelineError::InvalidConfig {
                        field: "identityClientId",
                        reason: "must be set when WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT is configured",
                    },
                )?;
                let sa_token_file = PathBuf::from(
                    non_empty("WORKSPACE_CONTROLLER_SA_TOKEN_FILE").ok_or(
                        PipelineError::InvalidConfig {
                            field: "saTokenFile",
                            reason: "projected ServiceAccount JWT file is required for RFC 7523 client assertion",
                        },
                    )?,
                );
                let is_valid_oidc_scope = |raw: &str| -> bool {
                    if raw.is_empty()
                        || raw.len() > 256
                        || raw.starts_with(' ')
                        || raw.ends_with(' ')
                        || raw.contains("  ")
                    {
                        return false;
                    }
                    if !raw.bytes().all(|b| {
                        b == b' '
                            || b.is_ascii_alphanumeric()
                            || matches!(b, b'.' | b'_' | b':' | b'/' | b'-')
                    }) {
                        return false;
                    }
                    raw.split(' ')
                        .all(|tok| !tok.is_empty() && tok != "kc-admin-api")
                };
                let scope = match env_lookup("WORKSPACE_CONTROLLER_OIDC_SCOPE") {
                    None => None,
                    Some(raw) if raw.is_empty() => None,
                    Some(raw) => {
                        if !is_valid_oidc_scope(&raw) {
                            return Err(PipelineError::InvalidConfig {
                                field: "oidcScope",
                                reason: "WORKSPACE_CONTROLLER_OIDC_SCOPE must match ^[A-Za-z0-9._:/-]+(?: [A-Za-z0-9._:/-]+)*$ (<= 256 chars) and never include `kc-admin-api`",
                            });
                        }
                        Some(raw)
                    }
                };
                let oidc_ca = non_empty("WORKSPACE_CONTROLLER_OIDC_CA_BUNDLE_FILE")
                    .map(PathBuf::from)
                    .or(git_ca_bundle);
                GitTokenSourceConfig::OidcClientAssertion {
                    token_endpoint,
                    client_id,
                    scope,
                    sa_token_file,
                    ca_bundle_path: oidc_ca,
                }
            }
            (None, Some(token_file)) => {
                if non_empty("WORKSPACE_CONTROLLER_OIDC_CA_BUNDLE_FILE").is_some()
                    || env_lookup("WORKSPACE_CONTROLLER_OIDC_SCOPE")
                        .is_some_and(|raw| !raw.is_empty())
                {
                    return Err(PipelineError::InvalidConfig {
                        field: "gitTokenFile",
                        reason: "WORKSPACE_CONTROLLER_OIDC_CA_BUNDLE_FILE and WORKSPACE_CONTROLLER_OIDC_SCOPE cannot be set when WORKSPACE_CONTROLLER_GIT_TOKEN_FILE is configured",
                    });
                }
                GitTokenSourceConfig::TokenFile(PathBuf::from(token_file))
            }
            (None, None) => {
                return Err(PipelineError::InvalidConfig {
                    field: "oidcTokenEndpoint",
                    reason: "must configure RFC 7523 WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT or mounted WORKSPACE_CONTROLLER_GIT_TOKEN_FILE",
                });
            }
        };

        let raw_kernel_url = non_empty("WORKSPACE_CONTROLLER_KERNEL_API_URL");
        let raw_svid_cert = non_empty("WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE");
        let raw_svid_key = non_empty("WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE");
        let raw_trust_bundle = non_empty("WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE");
        let raw_controller_spiffe = non_empty("WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID");
        let raw_kernel_spiffe = non_empty("WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID");
        let raw_key_list_file = non_empty("WORKSPACE_CONTROLLER_KERNEL_KEY_LIST_FILE");

        let any_kernel_field = raw_kernel_url.is_some()
            || raw_svid_cert.is_some()
            || raw_svid_key.is_some()
            || raw_trust_bundle.is_some()
            || raw_controller_spiffe.is_some()
            || raw_kernel_spiffe.is_some()
            || raw_key_list_file.is_some();

        let kernel_gate = if any_kernel_field {
            let kernel_base_url = raw_kernel_url.ok_or(PipelineError::InvalidConfig {
                field: "kernelApiUrl",
                reason: "must be configured when kernel Gate settings are present",
            })?;
            let kernel_key_list_file = PathBuf::from(raw_key_list_file.ok_or(
                PipelineError::InvalidConfig {
                    field: "kernelKeyListFile",
                    reason: "WORKSPACE_CONTROLLER_KERNEL_KEY_LIST_FILE is mandatory whenever kernel Gate is enabled",
                },
            )?);
            let kernel_transport = KernelTransportConfig::from_env_exclusive(
                &kernel_base_url,
                DEFAULT_KERNEL_GATE_TIMEOUT,
                &env_lookup,
            )
            .map_err(|err| match err {
                KernelTransportError::AuthModeConflict => PipelineError::InvalidConfig {
                    field: "kernelAuth",
                    reason: "kernel Bearer token or non-SPIFFE CA bundle configuration is retired; kernel Gate requires TLS 1.3 SPIFFE X.509-SVID mTLS exclusively (K2)",
                },
                KernelTransportError::InvalidConfig { field, reason } => {
                    PipelineError::InvalidConfig { field, reason }
                }
                _ => PipelineError::InvalidConfig {
                    field: "kernelApiUrl",
                    reason: "invalid kernel Gate transport configuration",
                },
            })?;
            Some(KernelGateEndpointConfig {
                kernel_transport,
                kernel_key_list_file,
            })
        } else {
            None
        };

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
            token_source,
            kernel_gate,
            validation_options: ValidationOptions {
                host_k8s_minor,
                ..ValidationOptions::default()
            },
        }))
    }
}

/// Spawns the production `WS8a` Git webhook server wired to [`ForgejoGitAdapter`], optional
/// [`MtlsHttpKernelGateClient`] (lazy-loading + hot-reloading TLS 1.3 SPIFFE X.509-SVID mTLS from
/// CSI disk mounts via [`KernelTransportConfig`] with mandatory Cell `KeyList` verification;
/// omitted in standalone mode), and composite [`LivePreGateHook`] uniting `WS7` detached prune
/// verification (with optional live `WS6` [`IdentityPruneCheckFn`], failing closed when absent)
/// and `WS8b` K4 `stream-open` quiesce verification.
pub async fn start_git_gate_webhook_server(
    config: GitGateRuntimeConfig,
    kube_prune_context: Option<(kube::Client, LifecycleConfig)>,
    identity_checker: Option<IdentityPruneCheckFn>,
    quiesce_context: Option<QuiesceConfig>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<WebhookServer, PipelineError> {
    let kernel_watch_context = kube_prune_context
        .as_ref()
        .map(|(client, cfg)| (client.clone(), cfg.delivery_namespace().clone()));
    start_git_gate_webhook_server_with_kernel_watch(
        config,
        kube_prune_context,
        kernel_watch_context,
        identity_checker,
        quiesce_context,
        shutdown_rx,
    )
    .await
}

/// Spawns the production `WS8a`/`WS-ENT-2` Git webhook server together with the optional
/// `Application/kernel` watcher in `delivery.namespace` (strictly kernel-enabled installations;
/// never spawned in standalone mode, `SPEC.md` §§5.6, 8.4).
pub async fn start_git_gate_webhook_server_with_kernel_watch(
    config: GitGateRuntimeConfig,
    kube_prune_context: Option<(kube::Client, LifecycleConfig)>,
    kernel_watch_context: Option<(kube::Client, DnsLabel)>,
    identity_checker: Option<IdentityPruneCheckFn>,
    quiesce_context: Option<QuiesceConfig>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<WebhookServer, PipelineError> {
    start_git_gate_webhook_server_with_kernel_watch_and_leader(
        config,
        kube_prune_context,
        kernel_watch_context,
        None,
        identity_checker,
        quiesce_context,
        shutdown_rx,
    )
    .await
}

/// Spawns the production `WS8a`/`WS-ENT-2` Git webhook server together with a leadership-gated
/// `Application/kernel` watcher in `delivery.namespace` (strictly kernel-enabled installations;
/// never spawned in standalone mode, `SPEC.md` §§5.6, 8.4).
#[allow(
    clippy::too_many_arguments,
    reason = "public runtime entrypoint wires distinct validated optional subsystem contexts"
)]
pub async fn start_git_gate_webhook_server_with_kernel_watch_and_leader(
    config: GitGateRuntimeConfig,
    kube_prune_context: Option<(kube::Client, LifecycleConfig)>,
    kernel_watch_context: Option<(kube::Client, DnsLabel)>,
    kernel_watch_leader_check: Option<LeaderCheckFn>,
    identity_checker: Option<IdentityPruneCheckFn>,
    quiesce_context: Option<QuiesceConfig>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<WebhookServer, PipelineError> {
    start_git_gate_webhook_server_with_kernel_watch_leader_and_revocation_hub(
        config,
        kube_prune_context,
        kernel_watch_context,
        kernel_watch_leader_check,
        identity_checker,
        quiesce_context,
        None,
        shutdown_rx,
    )
    .await
}

/// Spawns the production `WS8a`/`WS-ENT-2` Git webhook server together with a leadership-gated
/// `Application/kernel` watcher and optional [`crate::git::ForgejoRevocationTriggerHub`] push
/// hook (`SPEC.md` §§5.6, 7.2, 8.4).
#[allow(
    clippy::too_many_arguments,
    reason = "public runtime entrypoint wires distinct validated optional subsystem contexts"
)]
pub async fn start_git_gate_webhook_server_with_kernel_watch_leader_and_revocation_hub(
    config: GitGateRuntimeConfig,
    kube_prune_context: Option<(kube::Client, LifecycleConfig)>,
    kernel_watch_context: Option<(kube::Client, DnsLabel)>,
    kernel_watch_leader_check: Option<LeaderCheckFn>,
    identity_checker: Option<IdentityPruneCheckFn>,
    quiesce_context: Option<QuiesceConfig>,
    forgejo_revocation_hub: Option<crate::git::ForgejoRevocationTriggerHub>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<WebhookServer, PipelineError> {
    let kernel_client = match config.kernel_gate {
        Some(kernel_cfg) => {
            let key_list =
                CellKeyList::from_file(&kernel_cfg.kernel_key_list_file).map_err(|_| {
                    PipelineError::InvalidConfig {
                        field: "kernelKeyListFile",
                        reason: "failed to load or validate mandatory Cell KeyList JSON file",
                    }
                })?;
            // Lazy SVID reload inside HttpKernelTransport avoids startup crash-loops if the SPIRE
            // CSI mount finishes shortly after container start, while failing closed on every call
            // until valid SVID + trust bundle exist.
            let client = MtlsHttpKernelGateClient::from_transport_config(
                &kernel_cfg.kernel_transport,
                Arc::new(key_list),
            )
            .map_err(|_| PipelineError::InvalidConfig {
                field: "kernelApiUrl",
                reason: "invalid kernel Gate transport configuration",
            })?;
            Some(client)
        }
        None => None,
    };

    let effective_quiesce = if kernel_client.is_some() {
        quiesce_context
    } else {
        None
    };
    let effective_kernel_watch = if kernel_client.is_some() {
        kernel_watch_context
    } else {
        None
    };

    match config.token_source {
        GitTokenSourceConfig::OidcClientAssertion {
            token_endpoint,
            client_id,
            scope,
            sa_token_file,
            ca_bundle_path,
        } => {
            let provider = OidcClientAssertionTokenProvider::new(
                &token_endpoint,
                client_id,
                scope,
                sa_token_file,
                ca_bundle_path,
                false,
            )
            .map_err(|_| PipelineError::InvalidConfig {
                field: "oidcTokenEndpoint",
                reason: "invalid RFC 7523 OIDC token endpoint configuration",
            })?;
            let git_adapter = ForgejoGitAdapter::new(config.forgejo, provider);
            start_with_hook(
                config.webhook,
                config.secret_source,
                git_adapter,
                kernel_client,
                config.validation_options,
                kube_prune_context,
                effective_kernel_watch,
                kernel_watch_leader_check,
                identity_checker,
                effective_quiesce,
                forgejo_revocation_hub,
                shutdown_rx,
            )
            .await
        }
        GitTokenSourceConfig::TokenFile(token_file) => {
            let git_adapter =
                ForgejoGitAdapter::new(config.forgejo, GitTokenFileProvider::new(token_file));
            start_with_hook(
                config.webhook,
                config.secret_source,
                git_adapter,
                kernel_client,
                config.validation_options,
                kube_prune_context,
                effective_kernel_watch,
                kernel_watch_leader_check,
                identity_checker,
                effective_quiesce,
                forgejo_revocation_hub,
                shutdown_rx,
            )
            .await
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "internal webhook server wiring forwards distinct validated runtime configs"
)]
async fn start_with_hook<G>(
    webhook_cfg: WebhookServerConfig,
    secret_source: WebhookSecretSourceConfig,
    git_adapter: G,
    kernel_client: Option<MtlsHttpKernelGateClient>,
    validation_options: ValidationOptions,
    kube_prune_context: Option<(kube::Client, LifecycleConfig)>,
    kernel_watch_context: Option<(kube::Client, DnsLabel)>,
    kernel_watch_leader_check: Option<LeaderCheckFn>,
    identity_checker: Option<IdentityPruneCheckFn>,
    quiesce_context: Option<QuiesceConfig>,
    forgejo_revocation_hub: Option<crate::git::ForgejoRevocationTriggerHub>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<WebhookServer, PipelineError>
where
    G: GitAdapter + 'static,
{
    let prune_reporter = kube_prune_context.map(|(client, lifecycle_cfg)| {
        let discovery = KubeLifecycleStreamDiscovery::new(client.clone(), lifecycle_cfg.clone());
        let mut inspector = KubeDetachedPruneInspector::new(client, lifecycle_cfg);
        if let Some(checker) = identity_checker {
            inspector = inspector.with_identity_checker(checker);
        }
        DetachedPruneReporter::new(discovery, inspector)
    });
    let quiesce_verifier = match quiesce_context {
        Some(q_cfg) => {
            let q_client = HttpKernelQuiesceClient::from_transport_config(q_cfg.kernel_transport())
                .map_err(|_| PipelineError::InvalidConfig {
                    field: "quiesceKernelUrl",
                    reason: "invalid kernel transport config for K4 stream-open pre-gate verifier",
                })?;
            let verifier = QuiescePreGateVerifier::new(q_cfg.factory_name().as_str(), q_client)
                .map_err(|_| PipelineError::InvalidConfig {
                    field: "factory",
                    reason: "invalid factory name for K4 stream-open pre-gate verifier",
                })?;
            Some(verifier)
        }
        None => None,
    };

    let hook = LivePreGateHook::new(prune_reporter, quiesce_verifier);
    match kernel_client {
        Some(client) => {
            let mut pipeline = PrGatePipeline::with_hook_and_options(
                git_adapter,
                client,
                hook,
                validation_options,
            );
            if let Some(hub) = forgejo_revocation_hub {
                pipeline = pipeline.with_forgejo_revocation_hub(hub);
            }
            let pipeline = Arc::new(pipeline);
            let mut server = start_with_secrets(
                webhook_cfg,
                secret_source,
                Arc::clone(&pipeline),
                shutdown_rx.clone(),
            )
            .await?;
            if let Some((kube_client, delivery_ns)) = kernel_watch_context {
                // Spawn `Application/kernel` watcher only after webhook listener binds cleanly
                // and attach its handle to `WebhookServer` so `stop_webhook_server` drains/aborts
                // it cleanly on shutdown (`SPEC.md` §§5.6, 8.4).
                let watcher = spawn_kernel_application_watcher_with_leader(
                    kube_client,
                    delivery_ns,
                    pipeline,
                    kernel_watch_leader_check,
                    shutdown_rx,
                );
                server = server.with_background_task(watcher);
            }
            Ok(server)
        }
        None => {
            let mut pipeline =
                PrGatePipeline::new_standalone(git_adapter, hook, validation_options);
            if let Some(hub) = forgejo_revocation_hub {
                pipeline = pipeline.with_forgejo_revocation_hub(hub);
            }
            let pipeline = Arc::new(pipeline);
            start_with_secrets(webhook_cfg, secret_source, pipeline, shutdown_rx).await
        }
    }
}

async fn start_with_secrets<H>(
    webhook_cfg: WebhookServerConfig,
    secret_source: WebhookSecretSourceConfig,
    pipeline: Arc<H>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<WebhookServer, PipelineError>
where
    H: WebhookHandler,
{
    match secret_source {
        WebhookSecretSourceConfig::Directory(dir) => {
            let source = Arc::new(FileWebhookSecretSource::new(dir));
            start_server_inner(webhook_cfg, source, pipeline, shutdown_rx).await
        }
        WebhookSecretSourceConfig::Static(set) => {
            let source = Arc::new(StaticWebhookSecretSource::new(set));
            start_server_inner(webhook_cfg, source, pipeline, shutdown_rx).await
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
        .map_err(|err| match err {
            GitError::WebhookBindFailed => PipelineError::WebhookBindFailed,
            other => PipelineError::GitFetch(other),
        })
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

#[cfg(test)]
mod scheduler_gate_key_tests {
    use super::*;
    use crate::git::{AdapterDirSnapshot, TreeEntryContent, TreeEntryKind, TreeFileEntry};

    #[test]
    fn changed_scheduler_yaml_normalizes_to_fixed_wildcard_gate_object_key() {
        let base = DeclarationTreeSnapshot {
            root_entries: Vec::new(),
            streams_entries: Vec::new(),
            enterprise_entries: Vec::new(),
            kernel_entries: Vec::new(),
            adapters_entries: Vec::new(),
            schedulers_entries: vec![AdapterDirSnapshot {
                entry: TreeFileEntry {
                    name: "tick-worker".to_owned(),
                    kind: TreeEntryKind::Directory,
                    content: TreeEntryContent::None,
                },
                children: vec![TreeFileEntry {
                    name: SCHEDULER_YAML_FILENAME.to_owned(),
                    kind: TreeEntryKind::File,
                    content: TreeEntryContent::Utf8("replicas: 1\n".to_owned()),
                }],
            }],
        };
        let mut head = base.clone();
        head.schedulers_entries[0].children[0].content =
            TreeEntryContent::Utf8("replicas: 2\n".to_owned());
        head.schedulers_entries.push(AdapterDirSnapshot {
            entry: TreeFileEntry {
                name: "other-worker".to_owned(),
                kind: TreeEntryKind::Directory,
                content: TreeEntryContent::None,
            },
            children: vec![TreeFileEntry {
                name: SCHEDULER_YAML_FILENAME.to_owned(),
                kind: TreeEntryKind::File,
                content: TreeEntryContent::Utf8("replicas: 1\n".to_owned()),
            }],
        });

        let changed = compute_changed_declaration_paths(&base, &head);
        assert_eq!(changed, vec![SCHEDULER_YAML_GATE_OBJECT_KEY.to_owned()]);
        assert!(
            changed
                .iter()
                .all(|k| !k.contains("tick-worker") && !k.contains("other-worker")),
            "concrete scheduler names must never appear in Gate objects: {changed:?}"
        );

        // empty -> first scheduler (creating root `schedulers/` dir) and last scheduler -> empty
        // (removing root `schedulers/` dir) MUST emit strictly `"schedulers/*/scheduler.yaml"`,
        // NEVER bare `"schedulers"`.
        let empty_tree = DeclarationTreeSnapshot {
            root_entries: Vec::new(),
            streams_entries: Vec::new(),
            enterprise_entries: Vec::new(),
            kernel_entries: Vec::new(),
            adapters_entries: Vec::new(),
            schedulers_entries: Vec::new(),
        };
        let mut with_root_sched_dir = base.clone();
        with_root_sched_dir.root_entries.push(TreeFileEntry {
            name: "schedulers".to_owned(),
            kind: TreeEntryKind::Directory,
            content: TreeEntryContent::None,
        });
        assert_eq!(
            compute_changed_declaration_paths(&empty_tree, &with_root_sched_dir),
            vec![SCHEDULER_YAML_GATE_OBJECT_KEY.to_owned()]
        );
        assert_eq!(
            compute_changed_declaration_paths(&with_root_sched_dir, &empty_tree),
            vec![SCHEDULER_YAML_GATE_OBJECT_KEY.to_owned()]
        );
    }
}
