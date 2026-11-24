//! Event-driven and 10-minute periodic delivery access reconciler (`SPEC.md` §§4.6, 7.3; `W33`).
//!
//! Feature: WS5
//!
//! Reconciles each declared Stream's virtual-cluster registration at the delivery service:
//! - `active` / `draining` -> reads `vc-<name>-access` from the Stream's host namespace and
//!   idempotently creates or updates the delivery cluster Secret.
//! - `sleeping` / `detached` (or missing `vc-<name>-access` Secret or absent Stream namespace) ->
//!   deletes the owned delivery cluster Secret so delivery stops polling a stopped API server.
//! - Full resync (every 10 minutes by default, plus startup and explicit triggers) -> re-reads all
//!   active/draining Streams and sweeps orphaned owned registrations whose Stream namespace no
//!   longer exists.
//! - Emits OpenTelemetry spans and structured JSON logs with `task_id: "betrieb"`, `stream`, and
//!   `action` (`create`/`update`/`noop`/`delete`/`skip_unowned`) without ever logging credentials.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use opentelemetry::trace::{Span, SpanKind, Tracer};
use opentelemetry::{KeyValue, global};
use tokio::sync::{mpsc, watch};
use tokio::time::MissedTickBehavior;
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::domain::{Lifecycle, StreamName};

use crate::delivery::adapter::{
    DeliveryAction, DeliveryAdapter, DeliveryConfig, DeliveryError, ReconcileOutcome,
    ReconcileReport,
};
use crate::delivery::argocd::extract_cluster_access_from_secret;
use crate::delivery::kube_store::{DeliverySecretStore, StreamDiscovery};

/// Trigger event processed by [`DeliveryReconciler::run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryEvent {
    /// A Stream namespace was created, updated (e.g. lifecycle transition), or deleted.
    StreamChanged(StreamName),
    /// A Stream's exported access Secret (`vc-<name>-access`) changed or was removed.
    AccessSecretChanged(StreamName),
    /// Explicit request for a full resync across all Streams including orphan sweep.
    FullResync,
}

/// Core delivery access reconciliation engine.
pub struct DeliveryReconciler<D, S, A> {
    discovery: D,
    store: S,
    adapter: A,
    resync_interval: Duration,
}

impl<D, S, A> DeliveryReconciler<D, S, A>
where
    D: StreamDiscovery,
    S: DeliverySecretStore,
    A: DeliveryAdapter,
{
    /// Constructs a new [`DeliveryReconciler`] with the configured periodic resync interval.
    #[must_use]
    pub const fn new(discovery: D, store: S, adapter: A, resync_interval: Duration) -> Self {
        Self {
            discovery,
            store,
            adapter,
            resync_interval,
        }
    }

    /// Borrows the underlying [`DeliveryAdapter`].
    #[must_use]
    pub const fn adapter(&self) -> &A {
        &self.adapter
    }

    /// Reconciles a single Stream by name, emitting an OpenTelemetry span and structured JSON log.
    pub async fn reconcile_stream(
        &self,
        stream: &StreamName,
    ) -> Result<ReconcileOutcome, DeliveryError> {
        let tracer = global::tracer("workspace-controller");
        let mut span = tracer
            .span_builder("delivery.reconcile_stream")
            .with_kind(SpanKind::Internal)
            .with_attributes(vec![
                KeyValue::new("workspace.task_id", LOCAL_OPERATIONAL_TASK_LABEL),
                KeyValue::new("workspace.stream", stream.as_str().to_owned()),
            ])
            .start(&tracer);
        let (trace_id, span_id) = span_ids(&span);

        let result = self.reconcile_stream_inner(stream).await;
        log_stream_result(stream, &result, &mut span, &trace_id, &span_id);
        span.end();
        result.map(|action| ReconcileOutcome {
            stream: stream.clone(),
            action,
        })
    }

    async fn reconcile_stream_inner(
        &self,
        stream: &StreamName,
    ) -> Result<DeliveryAction, DeliveryError> {
        let Some(snapshot) = self.discovery.get_stream(stream).await? else {
            return self.adapter.remove_cluster_registration(stream).await;
        };

        self.reconcile_snapshot(&snapshot).await
    }

    async fn reconcile_snapshot(
        &self,
        snapshot: &crate::delivery::kube_store::StreamSnapshot,
    ) -> Result<DeliveryAction, DeliveryError> {
        match snapshot.lifecycle {
            Lifecycle::Active | Lifecycle::Draining => {
                let source_secret_name = DeliveryConfig::source_access_secret_name(&snapshot.name);
                let Some(source_secret) = self
                    .store
                    .get_source_access_secret(&snapshot.namespace, &source_secret_name)
                    .await?
                else {
                    return self
                        .adapter
                        .remove_cluster_registration(&snapshot.name)
                        .await;
                };

                let access = extract_cluster_access_from_secret(&snapshot.name, &source_secret)?;
                self.adapter.ensure_cluster_registration(&access).await
            }
            Lifecycle::Sleeping | Lifecycle::Detached => {
                self.adapter
                    .remove_cluster_registration(&snapshot.name)
                    .await
            }
        }
    }

    /// Reconciles every discovered Stream and sweeps orphaned owned registrations whose Stream
    /// namespace is no longer present.
    ///
    /// Fails closed before orphan sweeping if `StreamDiscovery::list_streams()` errors, so a
    /// transient API outage can never wipe live cluster registrations.
    pub async fn reconcile_all(&self) -> Result<ReconcileReport, DeliveryError> {
        let tracer = global::tracer("workspace-controller");
        let mut span = tracer
            .span_builder("delivery.reconcile_all")
            .with_kind(SpanKind::Internal)
            .with_attributes(vec![KeyValue::new(
                "workspace.task_id",
                LOCAL_OPERATIONAL_TASK_LABEL,
            )])
            .start(&tracer);
        let (trace_id, span_id) = span_ids(&span);

        let streams = match self.discovery.list_streams().await {
            Ok(list) => list,
            Err(err) => {
                span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
                tracing::error!(
                    event = "delivery_resync_list_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                    trace_id = %trace_id,
                    span_id = %span_id,
                );
                span.end();
                return Err(err);
            }
        };

        let mut report = ReconcileReport::default();
        let mut discovered_names = BTreeSet::new();

        for snapshot in &streams {
            discovered_names.insert(snapshot.name.clone());
            match self.reconcile_snapshot_logged(snapshot).await {
                Ok(action) => report.outcomes.push(ReconcileOutcome {
                    stream: snapshot.name.clone(),
                    action,
                }),
                Err(err) => {
                    if matches!(err, DeliveryError::OwnershipViolation { .. }) {
                        report.outcomes.push(ReconcileOutcome {
                            stream: snapshot.name.clone(),
                            action: DeliveryAction::SkippedUnowned,
                        });
                    }
                    report.errors.push((snapshot.name.clone(), err));
                }
            }
        }

        // Orphan sweep: delete owned registrations whose Stream no longer exists in discovery.
        match self.adapter.list_owned_registrations().await {
            Ok(owned_streams) => {
                for owned in owned_streams {
                    if discovered_names.contains(&owned) {
                        continue;
                    }
                    match self.remove_orphan_logged(&owned).await {
                        Ok(action) => report.orphan_outcomes.push(ReconcileOutcome {
                            stream: owned,
                            action,
                        }),
                        Err(err) => {
                            if matches!(err, DeliveryError::OwnershipViolation { .. }) {
                                report.orphan_outcomes.push(ReconcileOutcome {
                                    stream: owned.clone(),
                                    action: DeliveryAction::SkippedUnowned,
                                });
                            }
                            report.errors.push((owned, err));
                        }
                    }
                }
            }
            Err(err) => {
                tracing::error!(
                    event = "delivery_orphan_list_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                    trace_id = %trace_id,
                    span_id = %span_id,
                );
                span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
                span.end();
                return Err(err);
            }
        }

        tracing::info!(
            event = "delivery_resync_complete",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            streams_reconciled = report.outcomes.len(),
            orphans_processed = report.orphan_outcomes.len(),
            error_count = report.errors.len(),
            trace_id = %trace_id,
            span_id = %span_id,
        );
        span.end();
        Ok(report)
    }

    async fn reconcile_snapshot_logged(
        &self,
        snapshot: &crate::delivery::kube_store::StreamSnapshot,
    ) -> Result<DeliveryAction, DeliveryError> {
        let tracer = global::tracer("workspace-controller");
        let mut span = tracer
            .span_builder("delivery.reconcile_stream")
            .with_kind(SpanKind::Internal)
            .with_attributes(vec![
                KeyValue::new("workspace.task_id", LOCAL_OPERATIONAL_TASK_LABEL),
                KeyValue::new("workspace.stream", snapshot.name.as_str().to_owned()),
            ])
            .start(&tracer);
        let (trace_id, span_id) = span_ids(&span);

        let result = self.reconcile_snapshot(snapshot).await;
        log_stream_result(&snapshot.name, &result, &mut span, &trace_id, &span_id);
        span.end();
        result
    }

    async fn remove_orphan_logged(
        &self,
        stream: &StreamName,
    ) -> Result<DeliveryAction, DeliveryError> {
        let tracer = global::tracer("workspace-controller");
        let mut span = tracer
            .span_builder("delivery.sweep_orphan")
            .with_kind(SpanKind::Internal)
            .with_attributes(vec![
                KeyValue::new("workspace.task_id", LOCAL_OPERATIONAL_TASK_LABEL),
                KeyValue::new("workspace.stream", stream.as_str().to_owned()),
            ])
            .start(&tracer);
        let (trace_id, span_id) = span_ids(&span);

        let result = self.adapter.remove_cluster_registration(stream).await;
        log_stream_result(stream, &result, &mut span, &trace_id, &span_id);
        span.end();
        result
    }

    /// Runs the event-driven + periodic resync loop until `shutdown` signals `true` or closes.
    pub async fn run(
        self,
        mut events: mpsc::Receiver<DeliveryEvent>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        if *shutdown.borrow() {
            return;
        }

        // Initial full reconcile pass (cancellable on shutdown / leadership step-down).
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
            }
            _ = self.reconcile_all() => {}
        }

        let mut resync_timer = tokio::time::interval(self.resync_interval);
        resync_timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // Consume the immediate tick because the initial full reconcile just ran.
        resync_timer.tick().await;

        let mut events_open = true;

        loop {
            if *shutdown.borrow() {
                break;
            }

            tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                maybe_event = events.recv(), if events_open => {
                    match maybe_event {
                        Some(DeliveryEvent::StreamChanged(stream))
                        | Some(DeliveryEvent::AccessSecretChanged(stream)) => {
                            tokio::select! {
                                biased;
                                changed = shutdown.changed() => {
                                    if changed.is_err() || *shutdown.borrow() {
                                        break;
                                    }
                                }
                                _ = self.reconcile_stream(&stream) => {}
                            }
                        }
                        Some(DeliveryEvent::FullResync) => {
                            tokio::select! {
                                biased;
                                changed = shutdown.changed() => {
                                    if changed.is_err() || *shutdown.borrow() {
                                        break;
                                    }
                                }
                                _ = self.reconcile_all() => {}
                            }
                        }
                        None => {
                            events_open = false;
                        }
                    }
                }
                _ = resync_timer.tick() => {
                    tokio::select! {
                        biased;
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                break;
                            }
                        }
                        _ = self.reconcile_all() => {}
                    }
                }
            }
        }

        tracing::info!(
            event = "delivery_reconciler_stopped",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        );
    }
}

/// Polls Stream namespaces and `vc-<name>-access` `metadata.resourceVersion` changes to push
/// prompt [`DeliveryEvent`] notifications into [`DeliveryReconciler::run`].
///
/// shortcut: polls Namespace list and `vc-<name>-access` resourceVersion for change detection
/// until `kube` watch streaming / `futures-core` is admitted in `deps.txt`; the 10-minute
/// periodic full resync in [`DeliveryReconciler`] runs independently.
pub async fn run_change_detector<D, S>(
    discovery: D,
    store: S,
    poll_interval: Duration,
    events_tx: mpsc::Sender<DeliveryEvent>,
    mut shutdown: watch::Receiver<bool>,
) where
    D: StreamDiscovery,
    S: DeliverySecretStore,
{
    if *shutdown.borrow() {
        return;
    }

    let mut observed: BTreeMap<StreamName, (Lifecycle, Option<String>)> = BTreeMap::new();

    // Seed initial baseline without emitting duplicate StreamChanged events on the first tick,
    // since `DeliveryReconciler::run` already performs a startup full reconcile pass.
    let seed_streams = tokio::select! {
        biased;
        changed = shutdown.changed() => {
            if changed.is_err() || *shutdown.borrow() {
                return;
            }
            None
        }
        res = discovery.list_streams() => res.ok(),
    };
    if let Some(streams) = seed_streams {
        for snap in streams {
            let secret_rv = if matches!(snap.lifecycle, Lifecycle::Active | Lifecycle::Draining) {
                let secret_name = DeliveryConfig::source_access_secret_name(&snap.name);
                let read_res = tokio::select! {
                    biased;
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return;
                        }
                        continue;
                    }
                    res = store.get_source_access_secret(&snap.namespace, &secret_name) => res,
                };
                read_res
                    .ok()
                    .flatten()
                    .and_then(|s| s.metadata.resource_version)
            } else {
                None
            };
            observed.insert(snap.name, (snap.lifecycle, secret_rv));
        }
    }

    let mut ticker = tokio::time::interval(poll_interval);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // Skip immediate tick so we wait one full `poll_interval` after seeding.
    ticker.tick().await;

    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let streams = tokio::select! {
                    biased;
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = discovery.list_streams() => match res {
                        Ok(list) => list,
                        Err(err) => {
                            tracing::warn!(
                                event = "delivery_change_poll_failed",
                                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                                error_code = err.code(),
                                error_class = err.class().as_str(),
                            );
                            continue;
                        }
                    }
                };

                let mut current: BTreeMap<StreamName, (Lifecycle, Option<String>)> =
                    BTreeMap::new();

                for snap in streams {
                    let secret_rv = if matches!(snap.lifecycle, Lifecycle::Active | Lifecycle::Draining) {
                        let secret_name = DeliveryConfig::source_access_secret_name(&snap.name);
                        let read_res = tokio::select! {
                            biased;
                            changed = shutdown.changed() => {
                                if changed.is_err() || *shutdown.borrow() {
                                    return;
                                }
                                continue;
                            }
                            res = store.get_source_access_secret(&snap.namespace, &secret_name) => res,
                        };
                        match read_res {
                            Ok(opt) => opt.and_then(|s| s.metadata.resource_version),
                            Err(_) => {
                                // Retain prior observed RV on transient read error so we do not
                                // suppress a subsequent legitimate change.
                                observed
                                    .get(&snap.name)
                                    .and_then(|(_, rv)| rv.clone())
                            }
                        }
                    } else {
                        None
                    };
                    current.insert(snap.name, (snap.lifecycle, secret_rv));
                }

                // Detect removed Streams.
                for prev_stream in observed.keys() {
                    if !current.contains_key(prev_stream)
                        && events_tx
                            .send(DeliveryEvent::StreamChanged(prev_stream.clone()))
                            .await
                            .is_err()
                    {
                        return;
                    }
                }

                // Detect added Streams, lifecycle changes, or rotated `vc-<name>-access` Secrets.
                for (stream, (lifecycle, rv)) in &current {
                    match observed.get(stream) {
                        None => {
                            if events_tx
                                .send(DeliveryEvent::StreamChanged(stream.clone()))
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        Some((prev_lifecycle, prev_rv)) => {
                            if prev_lifecycle != lifecycle {
                                if events_tx
                                    .send(DeliveryEvent::StreamChanged(stream.clone()))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            } else if prev_rv != rv
                                && events_tx
                                    .send(DeliveryEvent::AccessSecretChanged(stream.clone()))
                                    .await
                                    .is_err()
                            {
                                return;
                            }
                        }
                    }
                }

                observed = current;
            }
        }
    }
}

fn span_ids<S: Span>(span: &S) -> (String, String) {
    let sc = span.span_context();
    if sc.is_valid() {
        (sc.trace_id().to_string(), sc.span_id().to_string())
    } else {
        (String::new(), String::new())
    }
}

fn log_stream_result<S: Span>(
    stream: &StreamName,
    result: &Result<DeliveryAction, DeliveryError>,
    span: &mut S,
    trace_id: &str,
    span_id: &str,
) {
    match result {
        Ok(action) => {
            span.set_attribute(KeyValue::new("workspace.delivery.action", action.as_str()));
            tracing::info!(
                event = "delivery_reconciled",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                stream = %stream,
                action = action.as_str(),
                trace_id = trace_id,
                span_id = span_id,
            );
        }
        Err(err @ DeliveryError::OwnershipViolation { .. }) => {
            span.set_attribute(KeyValue::new(
                "workspace.delivery.action",
                DeliveryAction::SkippedUnowned.as_str(),
            ));
            span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
            tracing::warn!(
                event = "delivery_reconcile_skipped_unowned",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                stream = %stream,
                action = DeliveryAction::SkippedUnowned.as_str(),
                error_code = err.code(),
                error_class = err.class().as_str(),
                detail = %err,
                trace_id = trace_id,
                span_id = span_id,
            );
        }
        Err(err) => {
            span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
            tracing::error!(
                event = "delivery_reconcile_failed",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                stream = %stream,
                error_code = err.code(),
                error_class = err.class().as_str(),
                detail = %err,
                trace_id = trace_id,
                span_id = span_id,
            );
        }
    }
}
