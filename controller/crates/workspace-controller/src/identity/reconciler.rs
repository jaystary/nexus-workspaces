//! Virtual ServiceAccount JWKS reconciliation loop (`SPEC.md` §§4.6, 5.7, 7.1, 10.4).
//!
//! Feature: WS6
//!
//! Reconciles Stream identity registrations across all four lifecycle states:
//! - `active` / `draining`: fetches `/openid/v1/jwks` from the virtual API server via
//!   `vc-<name>-access`, validates strict public JWKS (Invariant 3), and upserts per-Stream static
//!   JWKS at the replaceable [`IdentityAdapter`] (`W16`, `W18`).
//! - `sleeping`: preserves existing registration intact for fast wake (§4.6).
//! - `detached`: removes the Stream's registration cleanly (`W16`, §4.6), matching both Stream
//!   and installation issuer so installations sharing a realm never delete each other's clients.
//!
//! Runs event-driven on wake / `vc-<name>-access` changes, retries `ErrorClass::Unavailable`
//! failures per Stream with bounded exponential backoff (so newly waking Streams converge in
//! seconds rather than waiting an hour), plus a 1-hour periodic resync (§7.1).

use core::fmt;
use core::future::Future;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use k8s_openapi::api::core::v1::{Namespace, Pod, Secret};
use kube::Api;
use kube::api::ListParams;
use opentelemetry::trace::{
    FutureExt as _, SpanKind, Status as OtelStatus, TraceContextExt, Tracer,
};
use opentelemetry::{Context, KeyValue, global};
use tokio::sync::{Mutex as AsyncMutex, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::config::ControllerConfig;
use workspace_model::domain::{Lifecycle, StreamName};
use workspace_model::error::ErrorClass;

use crate::delivery::adapter::validate_dns_subdomain;
use crate::identity::adapter::{
    DeleteOutcome, IdentityAdapter, StreamClientIdTemplate, UpsertOutcome,
};
use crate::identity::jwks::{KubeVirtualJwksFetcher, VirtualJwksFetcher};
use crate::identity::keycloak::{
    DEFAULT_SA_TOKEN_PATH, KeycloakAdapterConfig, KeycloakIdentityAdapter,
};
use crate::identity::{IdentityError, StreamSaIssuer, validate_entry_domain};
use crate::logging::{active_span_id, active_trace_id};
use crate::serve::LeaderWorker;

/// Default periodic resync interval for awake Stream `/openid/v1/jwks` (`SPEC.md` §7.1: 1 hour,
/// *(Vorschlag)*).
pub const DEFAULT_JWKS_RESYNC_INTERVAL: Duration = Duration::from_secs(3_600);

/// Initial per-Stream retry backoff after an `ErrorClass::Unavailable` failure (e.g., a waking
/// Stream whose virtual API server is still starting, *(Vorschlag)*).
pub const DEFAULT_INITIAL_RETRY_BACKOFF: Duration = Duration::from_secs(2);

/// Maximum per-Stream retry backoff for consecutive `ErrorClass::Unavailable` failures
/// (*(Vorschlag)*).
pub const DEFAULT_MAX_RETRY_BACKOFF: Duration = Duration::from_secs(60);

/// Configuration for [`IdentityReconciler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityReconcilerConfig {
    /// Installation `entry.domain` used to derive `https://sa.<stream>.<entry.domain>`.
    pub entry_domain: String,
    /// Periodic full-resync interval (`SPEC.md` §7.1 default: 1 hour).
    pub resync_interval: Duration,
    /// Initial exponential retry delay for retryable (`ErrorClass::Unavailable`) failures.
    pub initial_retry_backoff: Duration,
    /// Maximum exponential retry delay for retryable (`ErrorClass::Unavailable`) failures.
    pub max_retry_backoff: Duration,
}

impl IdentityReconcilerConfig {
    /// Creates and validates an [`IdentityReconcilerConfig`] with the default 1-hour resync period
    /// and 2 s..=60 s bounded retry backoff.
    pub fn new(entry_domain: impl Into<String>) -> Result<Self, IdentityError> {
        let entry_domain = entry_domain.into();
        validate_entry_domain(&entry_domain)?;
        Ok(Self {
            entry_domain,
            resync_interval: DEFAULT_JWKS_RESYNC_INTERVAL,
            initial_retry_backoff: DEFAULT_INITIAL_RETRY_BACKOFF,
            max_retry_backoff: DEFAULT_MAX_RETRY_BACKOFF,
        })
    }

    /// Overrides the periodic resync interval (must be non-zero).
    pub fn with_resync_interval(mut self, interval: Duration) -> Result<Self, IdentityError> {
        if interval.is_zero() {
            return Err(IdentityError::InvalidConfig {
                field: "resyncInterval",
                reason: "must be greater than zero",
            });
        }
        self.resync_interval = interval;
        Ok(self)
    }

    /// Overrides the bounded exponential retry backoff for `ErrorClass::Unavailable` errors.
    pub fn with_retry_backoff(
        mut self,
        initial: Duration,
        max: Duration,
    ) -> Result<Self, IdentityError> {
        if initial.is_zero() || max < initial {
            return Err(IdentityError::InvalidConfig {
                field: "retryBackoff",
                reason: "initial backoff must be > 0 and max backoff must be >= initial",
            });
        }
        self.initial_retry_backoff = initial;
        self.max_retry_backoff = max;
        Ok(self)
    }
}

/// Snapshot of a Stream's lifecycle state relevant to identity JWKS reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamIdentityTarget {
    pub stream: StreamName,
    pub lifecycle: Lifecycle,
    /// Optional opaque revision of `vc-<name>-access` (e.g. Secret `resourceVersion`) observed on
    /// wake or control-plane restart.
    pub access_revision: Option<String>,
}

impl StreamIdentityTarget {
    /// Constructs a target without a Secret revision token.
    #[must_use]
    pub const fn new(stream: StreamName, lifecycle: Lifecycle) -> Self {
        Self {
            stream,
            lifecycle,
            access_revision: None,
        }
    }

    /// Attaches the observed `vc-<name>-access` Secret revision.
    #[must_use]
    pub fn with_access_revision(mut self, revision: impl Into<String>) -> Self {
        self.access_revision = Some(revision.into());
        self
    }
}

/// Source of current Stream lifecycle targets on the host cluster (`SPEC.md` §§4.4, 5.6).
pub trait StreamIdentitySource: Send + Sync {
    /// Returns every declared Stream currently represented on the host cluster.
    fn list_streams(
        &self,
    ) -> impl Future<Output = Result<Vec<StreamIdentityTarget>, IdentityError>> + Send;
}

/// Production [`StreamIdentitySource`] reading Stream-labelled host `Namespace`s via the
/// controller's read-only cluster `Namespace` watch/list permission (`SPEC.md` §5.6).
#[derive(Clone)]
pub struct KubeStreamNamespaceSource {
    client: kube::Client,
    api: Api<Namespace>,
    stream_label_key: String,
    lifecycle_label_key: String,
}

impl KubeStreamNamespaceSource {
    /// Creates a namespace inventory reader using `<label_prefix>/stream` and
    /// `<label_prefix>/lifecycle` (`SPEC.md` §4.4 item 1).
    pub fn new(host_client: kube::Client, label_prefix: &str) -> Result<Self, IdentityError> {
        validate_entry_domain(label_prefix).map_err(|_| IdentityError::InvalidConfig {
            field: "labelPrefix",
            reason: "must be a valid lowercase DNS name with at least two labels",
        })?;
        Ok(Self {
            api: Api::all(host_client.clone()),
            client: host_client,
            stream_label_key: format!("{label_prefix}/stream"),
            lifecycle_label_key: format!("{label_prefix}/lifecycle"),
        })
    }
}

impl fmt::Debug for KubeStreamNamespaceSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KubeStreamNamespaceSource")
            .field("stream_label_key", &self.stream_label_key)
            .field("lifecycle_label_key", &self.lifecycle_label_key)
            .finish()
    }
}

impl KubeStreamNamespaceSource {
    /// Observes what makes a Stream's key set worth re-reading: the `resourceVersion` of
    /// `vc-<name>-access` (metadata only) and the identity and readiness of its control-plane pods,
    /// since a restarted control plane may serve a new key set while the Secret stays the same.
    /// `None` while the Secret is absent or either read fails.
    async fn access_revision(&self, stream: &StreamName) -> Option<String> {
        let namespace = stream.namespace();
        let release = stream.vcluster_release();
        let secrets: Api<Secret> = Api::namespaced(self.client.clone(), &namespace);
        let pods: Api<Pod> = Api::namespaced(self.client.clone(), &namespace);
        let control_plane =
            ListParams::default().labels(&format!("app=vcluster,release={release}"));
        let observed = match secrets.get_metadata_opt(&format!("{release}-access")).await {
            Ok(secret) => match pods.list(&control_plane).await {
                Ok(list) => Ok(access_observation(
                    secret
                        .and_then(|meta| meta.metadata.resource_version)
                        .as_deref(),
                    &list.items,
                )),
                Err(err) => Err(err),
            },
            Err(err) => Err(err),
        };
        observed.unwrap_or_else(|err| {
            tracing::warn!(
                event = "identity_access_revision_unavailable",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                stream = %stream,
                status_code = match &err {
                    kube::Error::Api(status) => status.code,
                    _ => 0,
                },
            );
            None
        })
    }
}

/// `<Secret resourceVersion>/<uid>:<ready>,...` over the control-plane pods, sorted; `None` without
/// the Secret.
fn access_observation(secret_revision: Option<&str>, control_plane: &[Pod]) -> Option<String> {
    let secret_revision = secret_revision?;
    let mut pods: Vec<String> = control_plane
        .iter()
        .map(|pod| {
            let ready = pod
                .status
                .as_ref()
                .and_then(|status| status.conditions.as_ref())
                .is_some_and(|conditions| {
                    conditions
                        .iter()
                        .any(|c| c.type_ == "Ready" && c.status == "True")
                });
            format!("{}:{ready}", pod.metadata.uid.as_deref().unwrap_or(""))
        })
        .collect();
    pods.sort();
    Some(format!("{secret_revision}/{}", pods.join(",")))
}

impl StreamIdentitySource for KubeStreamNamespaceSource {
    async fn list_streams(&self) -> Result<Vec<StreamIdentityTarget>, IdentityError> {
        let lp = ListParams::default().labels(&self.stream_label_key);
        let list = self.api.list(&lp).await.map_err(|err| {
            let status_code = match &err {
                kube::Error::Api(status) => Some(status.code),
                _ => None,
            };
            IdentityError::StreamInventoryFailed { status_code }
        })?;

        let mut targets = Vec::new();
        for ns in list.items {
            let Some(ns_name) = ns.metadata.name.as_deref() else {
                continue;
            };
            let Some(labels) = ns.metadata.labels.as_ref() else {
                continue;
            };
            let Some(raw_stream) = labels.get(&self.stream_label_key) else {
                continue;
            };
            let Ok(stream) = StreamName::parse(raw_stream) else {
                tracing::warn!(
                    event = "identity_stream_namespace_skipped",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    reason = "invalid_stream_label",
                    namespace = %ns_name,
                );
                continue;
            };
            if ns_name != stream.namespace() {
                tracing::warn!(
                    event = "identity_stream_namespace_skipped",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    reason = "namespace_name_mismatch",
                    namespace = %ns_name,
                    stream = %stream,
                );
                continue;
            }
            let Some(raw_lifecycle) = labels.get(&self.lifecycle_label_key) else {
                tracing::warn!(
                    event = "identity_stream_namespace_skipped",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    reason = "missing_lifecycle_label",
                    namespace = %ns_name,
                    stream = %stream,
                );
                continue;
            };
            let Ok(lifecycle) = raw_lifecycle.parse::<Lifecycle>() else {
                tracing::warn!(
                    event = "identity_stream_namespace_skipped",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    reason = "invalid_lifecycle_label",
                    namespace = %ns_name,
                    stream = %stream,
                );
                continue;
            };
            let access_revision = match lifecycle {
                Lifecycle::Active | Lifecycle::Draining => self.access_revision(&stream).await,
                Lifecycle::Sleeping | Lifecycle::Detached => None,
            };
            targets.push(StreamIdentityTarget {
                stream,
                lifecycle,
                access_revision,
            });
        }

        targets.sort_by(|a, b| a.stream.cmp(&b.stream));
        Ok(targets)
    }
}

/// Concrete reconciliation action taken for a single Stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconcileAction {
    Created,
    Updated,
    Unchanged,
    PreservedSleeping,
    Deleted,
    AlreadyAbsent,
}

impl ReconcileAction {
    /// Stable lowercase identifier for structured JSON logs and OTel span attributes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Updated => "updated",
            Self::Unchanged => "unchanged",
            Self::PreservedSleeping => "preserved_sleeping",
            Self::Deleted => "deleted",
            Self::AlreadyAbsent => "already_absent",
        }
    }
}

/// Result of reconciling a single Stream's identity registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileOutcome {
    pub stream: StreamName,
    pub lifecycle: Lifecycle,
    pub issuer: Option<StreamSaIssuer>,
    pub action: ReconcileAction,
    pub key_count: usize,
}

/// Aggregate counters from a full reconciliation pass across all discovered Streams.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcilePassSummary {
    pub reconciled: usize,
    pub created: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub preserved_sleeping: usize,
    pub deleted: usize,
    pub already_absent: usize,
    pub errors: usize,
}

impl ReconcilePassSummary {
    fn record_outcome(&mut self, action: ReconcileAction) {
        self.reconciled += 1;
        match action {
            ReconcileAction::Created => self.created += 1,
            ReconcileAction::Updated => self.updated += 1,
            ReconcileAction::Unchanged => self.unchanged += 1,
            ReconcileAction::PreservedSleeping => self.preserved_sleeping += 1,
            ReconcileAction::Deleted => self.deleted += 1,
            ReconcileAction::AlreadyAbsent => self.already_absent += 1,
        }
    }
}

/// Event-driven trigger sent into [`IdentityReconciler::run_loop`] on wake, `vc-<name>-access`
/// rotation, or explicit resync request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityTrigger {
    /// Reconcile a single Stream immediately (e.g., wake transition or `vc-<name>-access` change).
    Stream(StreamIdentityTarget),
    /// Reconcile every Stream reported by [`StreamIdentitySource`].
    FullResync,
}

/// Interval at which [`send_access_changes`] polls Stream lifecycles and `vc-<name>-access`
/// revisions *(Vorschlag)*.
pub const DEFAULT_ACCESS_POLL_INTERVAL: Duration = Duration::from_secs(10);

/// Sends an [`IdentityTrigger::Stream`] for every Stream whose lifecycle or access revision (the
/// `vc-<name>-access` Secret and the control-plane pods) differs from the previous poll, so a
/// changed Secret, a restarted control plane, a new Stream or a wake is re-read at once instead of
/// on the next resync (`SPEC.md` §§4.6, 7.1). The first poll sends every Stream.
/// Returns when `cancel_rx` signals `true` or the receiver is gone.
// shortcut: one Secret metadata GET and one control-plane pod list per active Stream and poll;
// replace with watches per Stream namespace when the Stream count makes that load visible on the
// host API server.
pub async fn send_access_changes<S: StreamIdentitySource>(
    source: &S,
    trigger_tx: &mpsc::Sender<IdentityTrigger>,
    poll_interval: Duration,
    cancel_rx: &mut watch::Receiver<bool>,
) {
    let mut seen = BTreeMap::new();
    let mut ticker = tokio::time::interval(poll_interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        let open = tokio::select! {
            biased;
            () = wait_for_cancel(cancel_rx) => false,
            open = async {
                ticker.tick().await;
                send_changed_streams(source, trigger_tx, &mut seen).await
            } => open,
        };
        if !open {
            return;
        }
    }
}

async fn send_changed_streams<S: StreamIdentitySource>(
    source: &S,
    trigger_tx: &mpsc::Sender<IdentityTrigger>,
    seen: &mut BTreeMap<StreamName, (Lifecycle, Option<String>)>,
) -> bool {
    let targets = match source.list_streams().await {
        Ok(targets) => targets,
        Err(err) => {
            tracing::warn!(
                event = "identity_access_poll_failed",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                error_code = err.code(),
            );
            return true;
        }
    };
    let mut next = BTreeMap::new();
    for target in targets {
        let observed = (target.lifecycle, target.access_revision.clone());
        if seen.get(&target.stream) != Some(&observed)
            && trigger_tx
                .send(IdentityTrigger::Stream(target.clone()))
                .await
                .is_err()
        {
            return false;
        }
        next.insert(target.stream, observed);
    }
    *seen = next;
    true
}

#[derive(Debug, Clone)]
struct PendingRetry {
    target: StreamIdentityTarget,
    next_at: Instant,
    backoff: Duration,
}

/// Reconciler coordinating virtual cluster `/openid/v1/jwks` fetches and per-Stream static JWKS
/// registrations at the Zentrale identity service (`SPEC.md` §§4.6, 5.7, 7.1).
pub struct IdentityReconciler<F, A> {
    config: IdentityReconcilerConfig,
    fetcher: F,
    adapter: A,
}

impl<F, A> fmt::Debug for IdentityReconciler<F, A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityReconciler")
            .field("config", &self.config)
            .finish()
    }
}

impl<F, A> IdentityReconciler<F, A>
where
    F: VirtualJwksFetcher,
    A: IdentityAdapter,
{
    /// Constructs a new [`IdentityReconciler`] from validated configuration, JWKS fetcher, and
    /// identity service adapter.
    #[must_use]
    pub const fn new(config: IdentityReconcilerConfig, fetcher: F, adapter: A) -> Self {
        Self {
            config,
            fetcher,
            adapter,
        }
    }

    /// Borrows the underlying identity adapter (useful for read-only detached-prune checks).
    #[must_use]
    pub const fn adapter(&self) -> &A {
        &self.adapter
    }

    /// Borrows the reconciler configuration.
    #[must_use]
    pub const fn config(&self) -> &IdentityReconcilerConfig {
        &self.config
    }

    /// Reconciles a single Stream according to its declared [`Lifecycle`].
    pub async fn reconcile_stream(
        &self,
        target: &StreamIdentityTarget,
    ) -> Result<ReconcileOutcome, IdentityError> {
        let tracer = global::tracer("workspace-controller");
        let span = tracer
            .span_builder("identity.reconcile_stream")
            .with_kind(SpanKind::Internal)
            .with_attributes(vec![
                KeyValue::new("workspace.task_id", LOCAL_OPERATIONAL_TASK_LABEL),
                KeyValue::new("workspace.stream", target.stream.as_str().to_owned()),
                KeyValue::new("workspace.lifecycle", target.lifecycle.as_str()),
            ])
            .start(&tracer);
        let cx = Context::current_with_span(span);

        let result = self
            .reconcile_stream_inner(target)
            .with_context(cx.clone())
            .await;

        let span_ref = cx.span();
        match &result {
            Ok(outcome) => {
                if let Some(ref issuer) = outcome.issuer {
                    span_ref.set_attribute(KeyValue::new(
                        "workspace.identity.issuer",
                        issuer.as_str().to_owned(),
                    ));
                }
                span_ref.set_attribute(KeyValue::new(
                    "workspace.identity.action",
                    outcome.action.as_str(),
                ));
                span_ref.set_attribute(KeyValue::new(
                    "workspace.identity.key_count",
                    i64::try_from(outcome.key_count).unwrap_or(i64::MAX),
                ));
                let _guard = cx.clone().attach();
                tracing::info!(
                    event = "identity_jwks_reconciled",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    stream = %outcome.stream,
                    lifecycle = %outcome.lifecycle,
                    issuer = outcome.issuer.as_ref().map_or("", StreamSaIssuer::as_str),
                    action = outcome.action.as_str(),
                    key_count = outcome.key_count,
                    trace_id = %active_trace_id(),
                    span_id = %active_span_id(),
                );
            }
            Err(err) => {
                span_ref.set_attribute(KeyValue::new("workspace.error_code", err.code()));
                span_ref.set_status(OtelStatus::error(err.code()));
                let _guard = cx.clone().attach();
                tracing::error!(
                    event = "identity_jwks_reconcile_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    stream = %target.stream,
                    lifecycle = %target.lifecycle,
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                    trace_id = %active_trace_id(),
                    span_id = %active_span_id(),
                );
            }
        }

        result
    }

    async fn reconcile_stream_inner(
        &self,
        target: &StreamIdentityTarget,
    ) -> Result<ReconcileOutcome, IdentityError> {
        let issuer = StreamSaIssuer::for_stream(&target.stream, &self.config.entry_domain)?;
        match target.lifecycle {
            Lifecycle::Active | Lifecycle::Draining => {
                let jwks = self.fetcher.fetch_stream_jwks(&target.stream).await?;
                let key_count = jwks.keys().len();
                let upsert = self
                    .adapter
                    .upsert_stream_client_jwks(&target.stream, &issuer, &jwks)
                    .await?;
                let action = match upsert {
                    UpsertOutcome::Created => ReconcileAction::Created,
                    UpsertOutcome::Updated => ReconcileAction::Updated,
                    UpsertOutcome::Unchanged => ReconcileAction::Unchanged,
                };
                Ok(ReconcileOutcome {
                    stream: target.stream.clone(),
                    lifecycle: target.lifecycle,
                    issuer: Some(issuer),
                    action,
                    key_count,
                })
            }
            Lifecycle::Sleeping => {
                // Keep existing identity registration intact for fast wake (SPEC.md §4.6).
                Ok(ReconcileOutcome {
                    stream: target.stream.clone(),
                    lifecycle: target.lifecycle,
                    issuer: None,
                    action: ReconcileAction::PreservedSleeping,
                    key_count: 0,
                })
            }
            Lifecycle::Detached => {
                let deletion = self
                    .adapter
                    .delete_stream_client_jwks(&target.stream, &issuer)
                    .await?;
                let action = match deletion {
                    DeleteOutcome::Deleted => ReconcileAction::Deleted,
                    DeleteOutcome::NotFound => ReconcileAction::AlreadyAbsent,
                };
                Ok(ReconcileOutcome {
                    stream: target.stream.clone(),
                    lifecycle: target.lifecycle,
                    issuer: Some(issuer),
                    action,
                    key_count: 0,
                })
            }
        }
    }

    /// Reconciles every Stream returned by `source`, isolating per-Stream errors so one failing
    /// Stream never blocks healthy Streams.
    pub async fn reconcile_all<S: StreamIdentitySource>(
        &self,
        source: &S,
    ) -> Result<ReconcilePassSummary, IdentityError> {
        let targets = source.list_streams().await?;
        let mut summary = ReconcilePassSummary::default();
        for target in &targets {
            match self.reconcile_stream(target).await {
                Ok(outcome) => summary.record_outcome(outcome.action),
                Err(_) => summary.errors += 1,
            }
        }
        log_pass_summary(&summary);
        Ok(summary)
    }

    /// Runs the event-driven + bounded-backoff retry + periodic resync reconciliation loop until
    /// `cancel_rx` signals `true` (on `SIGTERM` or leadership loss).
    pub async fn run_loop<S: StreamIdentitySource>(
        &self,
        source: &S,
        trigger_rx: &mut mpsc::Receiver<IdentityTrigger>,
        cancel_rx: &mut watch::Receiver<bool>,
    ) {
        if *cancel_rx.borrow() {
            return;
        }

        tracing::info!(
            event = "identity_reconcile_loop_started",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            resync_interval_secs = self.config.resync_interval.as_secs(),
        );

        let mut pending_retries = BTreeMap::<StreamName, PendingRetry>::new();

        // Initial full reconciliation immediately upon leadership acquisition (also covers moved
        // Streams waking for the first time, SPEC.md §§4.6, 10.4).
        if !self
            .run_cancellable_full_pass(source, &mut pending_retries, cancel_rx)
            .await
        {
            tracing::info!(
                event = "identity_reconcile_loop_stopped",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            );
            return;
        }

        let mut ticker = tokio::time::interval_at(
            Instant::now() + self.config.resync_interval,
            self.config.resync_interval,
        );
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let mut triggers_open = true;

        loop {
            if *cancel_rx.borrow() {
                break;
            }

            let next_retry = next_retry_deadline(&pending_retries);

            tokio::select! {
                biased;
                () = wait_for_cancel(cancel_rx) => {
                    break;
                }
                maybe_trigger = trigger_rx.recv(), if triggers_open => {
                    match maybe_trigger {
                        Some(IdentityTrigger::Stream(target)) => {
                            if !self
                                .reconcile_one_cancellable(&target, &mut pending_retries, cancel_rx)
                                .await
                            {
                                break;
                            }
                        }
                        Some(IdentityTrigger::FullResync) => {
                            if !self
                                .run_cancellable_full_pass(source, &mut pending_retries, cancel_rx)
                                .await
                            {
                                break;
                            }
                        }
                        None => {
                            triggers_open = false;
                        }
                    }
                }
                () = sleep_until_optional(next_retry), if next_retry.is_some() => {
                    let now = Instant::now();
                    let due: Vec<StreamIdentityTarget> = pending_retries
                        .values()
                        .filter(|entry| entry.next_at <= now)
                        .map(|entry| entry.target.clone())
                        .collect();
                    for target in due {
                        if !self
                            .reconcile_one_cancellable(&target, &mut pending_retries, cancel_rx)
                            .await
                        {
                            tracing::info!(
                                event = "identity_reconcile_loop_stopped",
                                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            );
                            return;
                        }
                    }
                }
                _ = ticker.tick() => {
                    if !self
                        .run_cancellable_full_pass(source, &mut pending_retries, cancel_rx)
                        .await
                    {
                        break;
                    }
                }
            }
        }

        tracing::info!(
            event = "identity_reconcile_loop_stopped",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        );
    }

    async fn reconcile_one_cancellable(
        &self,
        target: &StreamIdentityTarget,
        pending_retries: &mut BTreeMap<StreamName, PendingRetry>,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> bool {
        if *cancel_rx.borrow() {
            return false;
        }
        tokio::select! {
            biased;
            () = wait_for_cancel(cancel_rx) => false,
            res = self.reconcile_stream(target) => {
                self.update_retry_schedule(target, &res, pending_retries);
                true
            }
        }
    }

    fn update_retry_schedule(
        &self,
        target: &StreamIdentityTarget,
        result: &Result<ReconcileOutcome, IdentityError>,
        pending_retries: &mut BTreeMap<StreamName, PendingRetry>,
    ) {
        match result {
            Ok(_) => {
                pending_retries.remove(&target.stream);
            }
            Err(err) if err.class() == ErrorClass::Unavailable => {
                let next_backoff = match pending_retries.get(&target.stream) {
                    Some(prev) => prev
                        .backoff
                        .saturating_mul(2)
                        .min(self.config.max_retry_backoff),
                    None => self.config.initial_retry_backoff,
                };
                pending_retries.insert(
                    target.stream.clone(),
                    PendingRetry {
                        target: target.clone(),
                        next_at: Instant::now() + next_backoff,
                        backoff: next_backoff,
                    },
                );
            }
            Err(_) => {
                // Non-retryable contract/policy failure (e.g., PrivateKeyMaterialRejected or
                // OwnershipConflict): do not spin-retry until the next explicit change or hourly pass.
                pending_retries.remove(&target.stream);
            }
        }
    }

    async fn run_cancellable_full_pass<S: StreamIdentitySource>(
        &self,
        source: &S,
        pending_retries: &mut BTreeMap<StreamName, PendingRetry>,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> bool {
        let targets = tokio::select! {
            biased;
            () = wait_for_cancel(cancel_rx) => return false,
            res = source.list_streams() => match res {
                Ok(list) => list,
                Err(err) => {
                    tracing::error!(
                        event = "identity_stream_inventory_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                        detail = %err,
                    );
                    return true;
                }
            }
        };

        let mut summary = ReconcilePassSummary::default();
        for target in &targets {
            if *cancel_rx.borrow() {
                return false;
            }
            let outcome_opt = tokio::select! {
                biased;
                () = wait_for_cancel(cancel_rx) => None,
                res = self.reconcile_stream(target) => {
                    self.update_retry_schedule(target, &res, pending_retries);
                    Some(res)
                }
            };
            let Some(res) = outcome_opt else {
                return false;
            };
            match res {
                Ok(outcome) => summary.record_outcome(outcome.action),
                Err(_) => summary.errors += 1,
            }
        }
        log_pass_summary(&summary);
        true
    }
}

/// Resolves ONLY when `cancel_rx` holds `true` or its sender has been dropped, never returning
/// early on a spurious `false` notification.
async fn wait_for_cancel(cancel_rx: &mut watch::Receiver<bool>) {
    loop {
        if *cancel_rx.borrow() {
            return;
        }
        if cancel_rx.changed().await.is_err() {
            return;
        }
    }
}

fn next_retry_deadline(pending: &BTreeMap<StreamName, PendingRetry>) -> Option<Instant> {
    pending.values().map(|entry| entry.next_at).min()
}

async fn sleep_until_optional(deadline: Option<Instant>) {
    if let Some(at) = deadline {
        tokio::time::sleep_until(at).await;
    } else {
        core::future::pending::<()>().await;
    }
}

fn log_pass_summary(summary: &ReconcilePassSummary) {
    tracing::info!(
        event = "identity_jwks_resync_pass_completed",
        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        reconciled = summary.reconciled,
        created = summary.created,
        updated = summary.updated,
        unchanged = summary.unchanged,
        preserved_sleeping = summary.preserved_sleeping,
        deleted = summary.deleted,
        already_absent = summary.already_absent,
        errors = summary.errors,
    );
}

/// [`LeaderWorker`] adapter wiring [`IdentityReconciler::run_loop`] into `serve.rs` leader
/// election so identity reconciliation runs ONLY while this controller holds the leader Lease
/// and stops cleanly on leadership loss or `SIGTERM`.
pub struct IdentityLeaderWorker<S, F, A> {
    reconciler: Arc<IdentityReconciler<F, A>>,
    source: Arc<S>,
    trigger_rx: Arc<AsyncMutex<mpsc::Receiver<IdentityTrigger>>>,
}

impl<S, F, A> IdentityLeaderWorker<S, F, A>
where
    S: StreamIdentitySource + 'static,
    F: VirtualJwksFetcher + 'static,
    A: IdentityAdapter + 'static,
{
    /// Constructs a leader-gated worker wrapping `reconciler`, `source`, and an event trigger
    /// receiver.
    #[must_use]
    pub fn new(
        reconciler: Arc<IdentityReconciler<F, A>>,
        source: Arc<S>,
        trigger_rx: mpsc::Receiver<IdentityTrigger>,
    ) -> Self {
        Self {
            reconciler,
            source,
            trigger_rx: Arc::new(AsyncMutex::new(trigger_rx)),
        }
    }
}

impl<S, F, A> LeaderWorker for IdentityLeaderWorker<S, F, A>
where
    S: StreamIdentitySource + 'static,
    F: VirtualJwksFetcher + 'static,
    A: IdentityAdapter + 'static,
{
    fn spawn_leader_loop(&self, mut cancel_rx: watch::Receiver<bool>) -> JoinHandle<()> {
        let reconciler = Arc::clone(&self.reconciler);
        let source = Arc::clone(&self.source);
        let trigger_rx = Arc::clone(&self.trigger_rx);
        tokio::spawn(async move {
            let mut guard = trigger_rx.lock().await;
            reconciler
                .run_loop(source.as_ref(), &mut guard, &mut cancel_rx)
                .await;
        })
    }
}

/// Concrete in-cluster [`IdentityLeaderWorker`] type wired to Kubernetes namespaces,
/// `vc-<name>-access` virtual `/openid/v1/jwks`, and [`KeycloakIdentityAdapter`].
pub type InClusterIdentityWorker = IdentityLeaderWorker<
    KubeStreamNamespaceSource,
    KubeVirtualJwksFetcher,
    KeycloakIdentityAdapter,
>;

/// Production assembly helper returning a ready-to-run [`InClusterIdentityWorker`] and its trigger
/// sender over the in-cluster host `kube::Client` and validated Keycloak/reconciler configs.
pub fn build_in_cluster_identity_worker(
    host_client: kube::Client,
    label_prefix: &str,
    reconciler_config: IdentityReconcilerConfig,
    keycloak_config: KeycloakAdapterConfig,
    trigger_buffer: usize,
) -> Result<(InClusterIdentityWorker, mpsc::Sender<IdentityTrigger>), IdentityError> {
    let source = Arc::new(KubeStreamNamespaceSource::new(
        host_client.clone(),
        label_prefix,
    )?);
    let fetcher = KubeVirtualJwksFetcher::new(host_client);
    let adapter = KeycloakIdentityAdapter::new(keycloak_config)?;
    let reconciler = Arc::new(IdentityReconciler::new(reconciler_config, fetcher, adapter));
    let (tx, rx) = mpsc::channel(trigger_buffer.max(1));
    let worker = IdentityLeaderWorker::new(reconciler, source, rx);
    Ok((worker, tx))
}

/// Default bounded capacity of the identity trigger channel *(Vorschlag)*.
pub const DEFAULT_IDENTITY_TRIGGER_BUFFER: usize = 64;

/// Maximum permitted identity periodic resync interval in seconds (24 hours, *(Vorschlag)*).
pub const MAX_IDENTITY_RESYNC_SECS: u64 = 86_400;

/// Maximum permitted identity CA bundle PEM size read from disk (1 MiB, *(Vorschlag)*).
const MAX_IDENTITY_CA_PEM_BYTES: u64 = 1024 * 1024;

/// Unified runtime configuration for the leader-scoped `WS6` identity JWKS reconciler inside
/// `workspace-controller serve` (`SPEC.md` §§4.2, 5.7, 7.1, `W7`, `W16`).
///
/// Requires zero kernel configuration and works identically in standalone and kernel-connected
/// installations.
#[derive(Debug, Clone)]
pub struct IdentityRuntimeConfig {
    label_prefix: String,
    reconciler: IdentityReconcilerConfig,
    keycloak: KeycloakAdapterConfig,
    trigger_buffer: usize,
}

impl IdentityRuntimeConfig {
    /// Constructs and validates an [`IdentityRuntimeConfig`], verifying `label_prefix`,
    /// `reconciler`, and `keycloak` endpoints/CA fail-closed without performing any network I/O.
    pub fn new(
        label_prefix: impl Into<String>,
        reconciler: IdentityReconcilerConfig,
        keycloak: KeycloakAdapterConfig,
    ) -> Result<Self, IdentityError> {
        let label_prefix = label_prefix.into();
        validate_dns_subdomain(&label_prefix).map_err(|reason| IdentityError::InvalidConfig {
            field: "labelPrefix",
            reason,
        })?;
        // Fail closed on malformed URLs, empty client IDs, or unparseable CA PEMs immediately at
        // configuration load time without requiring an active Tokio runtime.
        keycloak.validate()?;
        Ok(Self {
            label_prefix,
            reconciler,
            keycloak,
            trigger_buffer: DEFAULT_IDENTITY_TRIGGER_BUFFER,
        })
    }

    /// Loads optional `WS6` identity reconciler configuration from [`ControllerConfig`] and
    /// environment variables mirroring `installation.yaml` (`SPEC.md` §4.2, `W7`).
    ///
    /// Returns `Ok(None)` when `WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL` is unset (or
    /// `WORKSPACE_CONTROLLER_IDENTITY_ENABLED=false`) so minimal startup runs without identity
    /// reconciliation. Fails closed on partial or invalid configuration.
    pub fn from_controller_config_and_env<F>(
        _controller: &ControllerConfig,
        env_lookup: F,
    ) -> Result<Option<Self>, IdentityError>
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

        let explicit_toggle = match non_empty("WORKSPACE_CONTROLLER_IDENTITY_ENABLED") {
            None => None,
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => {
                    return Err(IdentityError::InvalidConfig {
                        field: "identityEnabled",
                        reason: "must be a boolean (`true` or `false`)",
                    });
                }
            },
        };
        if explicit_toggle == Some(false) {
            return Ok(None);
        }

        let raw_admin_url = non_empty("WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL");
        if explicit_toggle.is_none() && raw_admin_url.is_none() {
            return Ok(None);
        }

        let admin_url = raw_admin_url.ok_or(IdentityError::InvalidConfig {
            field: "adminUrl",
            reason: "must be configured via WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL when identity reconciliation is enabled",
        })?;
        let label_prefix =
            non_empty("WORKSPACE_CONTROLLER_LABEL_PREFIX").ok_or(IdentityError::InvalidConfig {
                field: "labelPrefix",
                reason: "must be configured via WORKSPACE_CONTROLLER_LABEL_PREFIX when identity reconciliation is enabled",
            })?;
        let entry_domain =
            non_empty("WORKSPACE_CONTROLLER_ENTRY_DOMAIN").ok_or(IdentityError::InvalidConfig {
                field: "entryDomain",
                reason: "must be configured via WORKSPACE_CONTROLLER_ENTRY_DOMAIN when identity reconciliation is enabled",
            })?;
        let controller_client_id = non_empty("WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID").ok_or(
            IdentityError::InvalidConfig {
                field: "controllerClientId",
                reason: "must be configured via WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID when identity reconciliation is enabled",
            },
        )?;

        let mut keycloak = if let Some(token_endpoint) =
            non_empty("WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT")
        {
            KeycloakAdapterConfig::new(admin_url, token_endpoint, controller_client_id)
        } else if let Some(issuer) = non_empty("WORKSPACE_CONTROLLER_IDENTITY_ISSUER") {
            KeycloakAdapterConfig::from_installation(admin_url, &issuer, controller_client_id)
        } else {
            return Err(IdentityError::InvalidConfig {
                field: "tokenEndpoint",
                reason: "must configure WORKSPACE_CONTROLLER_IDENTITY_ISSUER or WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT when identity reconciliation is enabled",
            });
        };

        if let Some(sa_path) = non_empty("WORKSPACE_CONTROLLER_SA_TOKEN_FILE") {
            keycloak.sa_token_path = PathBuf::from(sa_path);
        } else {
            keycloak.sa_token_path = PathBuf::from(DEFAULT_SA_TOKEN_PATH);
        }

        if let Some(subject) = non_empty("WORKSPACE_CONTROLLER_IDENTITY_WORKLOAD_SUBJECT") {
            keycloak.workload_subject = subject;
        }

        if let Some(tpl_raw) = non_empty("WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID_TEMPLATE") {
            keycloak.client_id_template = StreamClientIdTemplate::parse(&tpl_raw)?;
        }

        if let Some(ca_path) = non_empty("WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE") {
            let meta = fs::metadata(&ca_path).map_err(|_| IdentityError::InvalidConfig {
                field: "caCertPem",
                reason: "identity CA bundle file could not be read",
            })?;
            if meta.len() == 0 || meta.len() > MAX_IDENTITY_CA_PEM_BYTES {
                return Err(IdentityError::InvalidConfig {
                    field: "caCertPem",
                    reason: "identity CA bundle file must be non-empty and <= 1 MiB",
                });
            }
            let bytes = fs::read(&ca_path).map_err(|_| IdentityError::InvalidConfig {
                field: "caCertPem",
                reason: "identity CA bundle file could not be read",
            })?;
            keycloak.ca_cert_pem = Some(bytes);
        }

        let mut reconciler = IdentityReconcilerConfig::new(entry_domain)?;
        if let Some(raw_secs) = non_empty("WORKSPACE_CONTROLLER_IDENTITY_RESYNC_SECS") {
            let secs = raw_secs
                .parse::<u64>()
                .map_err(|_| IdentityError::InvalidConfig {
                    field: "resyncInterval",
                    reason: "must be an integer between 1 and 86400 seconds",
                })?;
            if secs == 0 || secs > MAX_IDENTITY_RESYNC_SECS {
                return Err(IdentityError::InvalidConfig {
                    field: "resyncInterval",
                    reason: "must be an integer between 1 and 86400 seconds",
                });
            }
            reconciler = reconciler.with_resync_interval(Duration::from_secs(secs))?;
        }

        Self::new(label_prefix, reconciler, keycloak).map(Some)
    }

    /// Layer label prefix (`installation.labelPrefix`).
    #[must_use]
    pub fn label_prefix(&self) -> &str {
        &self.label_prefix
    }

    /// Validated reconciler configuration.
    #[must_use]
    pub const fn reconciler(&self) -> &IdentityReconcilerConfig {
        &self.reconciler
    }

    /// Validated Keycloak adapter configuration.
    #[must_use]
    pub const fn keycloak(&self) -> &KeycloakAdapterConfig {
        &self.keycloak
    }

    /// Event trigger channel capacity.
    #[must_use]
    pub const fn trigger_buffer(&self) -> usize {
        self.trigger_buffer
    }
}

/// Spawns the leader-scoped Kubernetes `WS6` identity JWKS reconciler task.
///
/// Exits cleanly as soon as `shutdown_rx` signals `true` or closes (on `SIGTERM` or leadership
/// step-down).
pub fn spawn_kube_identity_reconciler(
    host_client: kube::Client,
    config: IdentityRuntimeConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, IdentityError> {
    let source = KubeStreamNamespaceSource::new(host_client.clone(), config.label_prefix())?;
    let fetcher = KubeVirtualJwksFetcher::new(host_client);
    let adapter = KeycloakIdentityAdapter::new(config.keycloak().clone())?;
    let reconciler = IdentityReconciler::new(config.reconciler().clone(), fetcher, adapter);
    let (trigger_tx, mut trigger_rx) = mpsc::channel(config.trigger_buffer().max(1));
    let mut poll_cancel_rx = shutdown_rx.clone();

    tracing::info!(
        event = "identity_reconciler_started",
        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        entry_domain = %config.reconciler().entry_domain,
        resync_secs = config.reconciler().resync_interval.as_secs(),
    );

    Ok(tokio::spawn(async move {
        tokio::join!(
            send_access_changes(
                &source,
                &trigger_tx,
                DEFAULT_ACCESS_POLL_INTERVAL,
                &mut poll_cancel_rx,
            ),
            reconciler.run_loop(&source, &mut trigger_rx, &mut shutdown_rx),
        );
    }))
}

#[cfg(test)]
mod tests {
    use k8s_openapi::api::core::v1::{PodCondition, PodStatus};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    use super::*;

    fn control_plane_pod(uid: &str, ready: &str) -> Pod {
        Pod {
            metadata: ObjectMeta {
                uid: Some(uid.to_owned()),
                ..ObjectMeta::default()
            },
            status: Some(PodStatus {
                conditions: Some(vec![PodCondition {
                    type_: "Ready".to_owned(),
                    status: ready.to_owned(),
                    ..PodCondition::default()
                }]),
                ..PodStatus::default()
            }),
            ..Pod::default()
        }
    }

    #[test]
    fn access_observation_changes_on_restart_and_readiness_but_not_otherwise() {
        let before = access_observation(Some("7"), &[control_plane_pod("u1", "True")]);
        assert_eq!(before.as_deref(), Some("7/u1:true"));
        assert_eq!(
            access_observation(Some("7"), &[control_plane_pod("u1", "True")]),
            before
        );
        // A restarted control plane is a new pod, first not ready, then ready.
        let starting = access_observation(Some("7"), &[control_plane_pod("u2", "False")]);
        let restarted = access_observation(Some("7"), &[control_plane_pod("u2", "True")]);
        assert_ne!(starting, before);
        assert_ne!(restarted, starting);
        assert_ne!(
            access_observation(Some("8"), &[control_plane_pod("u2", "True")]),
            restarted
        );
        assert_eq!(
            access_observation(None, &[control_plane_pod("u2", "True")]),
            None
        );
        assert_eq!(access_observation(Some("8"), &[]).as_deref(), Some("8/"));
    }
}
