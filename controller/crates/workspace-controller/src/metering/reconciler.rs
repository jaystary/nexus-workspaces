//! Hourly UTC host-usage metering reconciler with startup backfill, settle delay, per-dependency
//! circuit breaking, and outage replay (`SPEC.md` §§8.1, 8.3 `K3`, 9, 10.2; `D18`, `W12`, `W14`, `W21`).
//!
//! Feature: WS8c

use opentelemetry::trace::{Span, SpanKind, Tracer};
use opentelemetry::{KeyValue, global};
use tokio::sync::watch;
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::domain::StreamName;
use workspace_model::error::ErrorClass;

use crate::metering::buffer::{
    PendingBucketBuffer, PendingBucketKey, PendingPayload, UtcHourBucket,
};
use crate::metering::client::{KernelMeteringClient, UsageAppendOutcome, UsageAppendRequest};
use crate::metering::metrics::{MetricsSource, aggregate_stream_usage};
use crate::metering::{MeteringConfig, MeteringError, MeteringStreamDiscovery};
use crate::probes::ProbeState;

/// Clock source supplying current UTC Unix epoch seconds (abstracted for deterministic tests).
pub trait Clock: Send + Sync {
    /// Returns the current UTC timestamp in whole Unix epoch seconds.
    fn now_unix_secs(&self) -> i64;
}

/// Production UTC wall clock backed by `k8s_openapi::jiff::Timestamp::now`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_secs(&self) -> i64 {
        k8s_openapi::jiff::Timestamp::now().as_second()
    }
}

/// Outcome of metering one `(Stream, UtcHourBucket)` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamMeteringOutcome {
    /// Newly appended to the kernel journal under `betrieb/<stream>`.
    Accepted { entry_count: usize },
    /// Converged via idempotent replay of an identical earlier booking.
    DuplicateIdempotent { entry_count: usize },
    /// All four host usage categories were zero; no empty payload was sent.
    SkippedEmpty,
    /// Transient telemetry, Kubernetes, or kernel outage; retained in bounded replay buffer.
    Deferred { error_code: &'static str },
    /// Non-retryable rejection or payload conflict; logged and dropped from retry buffer.
    FailedPermanent { error_code: &'static str },
}

impl StreamMeteringOutcome {
    /// Stable lowercase outcome label for structured logs and OpenTelemetry spans.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Accepted { .. } => "accepted",
            Self::DuplicateIdempotent { .. } => "duplicate_idempotent",
            Self::SkippedEmpty => "skipped_empty",
            Self::Deferred { .. } => "deferred",
            Self::FailedPermanent { .. } => "failed_permanent",
        }
    }
}

/// Per-`(Stream, UtcHourBucket)` audit entry in a [`MeteringPassReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamHourRecord {
    pub stream: StreamName,
    pub bucket: UtcHourBucket,
    pub idempotency_key: String,
    pub outcome: StreamMeteringOutcome,
}

/// Summary report emitted by a metering pass (`reconcile_startup_backfill`, `reconcile_hour`,
/// `reconcile_tick`, or `flush_pending`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MeteringPassReport {
    pub records: Vec<StreamHourRecord>,
    pub accepted: usize,
    pub duplicate_idempotent: usize,
    pub skipped_empty: usize,
    pub deferred: usize,
    pub failed_permanent: usize,
    pub auth_config_errors: usize,
    pub evicted_on_enqueue: usize,
    pub pending_remaining: usize,
}

impl MeteringPassReport {
    fn push(&mut self, record: StreamHourRecord) {
        match record.outcome {
            StreamMeteringOutcome::Accepted { .. } => {
                self.accepted = self.accepted.saturating_add(1);
            }
            StreamMeteringOutcome::DuplicateIdempotent { .. } => {
                self.duplicate_idempotent = self.duplicate_idempotent.saturating_add(1);
            }
            StreamMeteringOutcome::SkippedEmpty => {
                self.skipped_empty = self.skipped_empty.saturating_add(1);
            }
            StreamMeteringOutcome::Deferred { error_code } => {
                self.deferred = self.deferred.saturating_add(1);
                if error_code == "metering-auth-config-error" {
                    self.auth_config_errors = self.auth_config_errors.saturating_add(1);
                }
            }
            StreamMeteringOutcome::FailedPermanent { .. } => {
                self.failed_permanent = self.failed_permanent.saturating_add(1);
            }
        }
        self.records.push(record);
    }

    fn merge(&mut self, other: Self) {
        self.accepted = self.accepted.saturating_add(other.accepted);
        self.duplicate_idempotent = self
            .duplicate_idempotent
            .saturating_add(other.duplicate_idempotent);
        self.skipped_empty = self.skipped_empty.saturating_add(other.skipped_empty);
        self.deferred = self.deferred.saturating_add(other.deferred);
        self.failed_permanent = self.failed_permanent.saturating_add(other.failed_permanent);
        self.auth_config_errors = self
            .auth_config_errors
            .saturating_add(other.auth_config_errors);
        self.evicted_on_enqueue = self
            .evicted_on_enqueue
            .saturating_add(other.evicted_on_enqueue);
        self.pending_remaining = other.pending_remaining;
        self.records.extend(other.records);
    }
}

/// Per-pass circuit-breaker flags preventing repeated 10s timeouts against an unavailable backend.
#[derive(Debug, Default)]
struct PassCircuitState {
    metrics_unavailable: bool,
    kernel_unavailable: bool,
}

/// Hourly host-usage metering reconciler (`SPEC.md` §§8.1, 8.3 `K3`, 9, 10.2; `D18`, `W14`).
pub struct MeteringReconciler<D, M, K, C> {
    config: MeteringConfig,
    discovery: D,
    metrics: M,
    kernel: K,
    clock: C,
    pending: PendingBucketBuffer,
    last_enqueued_hour: Option<UtcHourBucket>,
    startup_backfill_completed: bool,
    probe_state: Option<ProbeState>,
    auth_config_error_total: u64,
    auth_config_healthy: bool,
    last_auth_config_error: Option<String>,
    invalid_response_total: u64,
}

impl<D, M, K, C> MeteringReconciler<D, M, K, C>
where
    D: MeteringStreamDiscovery,
    M: MetricsSource,
    K: KernelMeteringClient,
    C: Clock,
{
    /// Constructs a new [`MeteringReconciler`] with a bounded replay buffer from `config`.
    pub fn new(
        config: MeteringConfig,
        discovery: D,
        metrics: M,
        kernel: K,
        clock: C,
    ) -> Result<Self, MeteringError> {
        let pending = PendingBucketBuffer::new(config.max_pending_buckets())?;
        Ok(Self {
            config,
            discovery,
            metrics,
            kernel,
            clock,
            pending,
            last_enqueued_hour: None,
            startup_backfill_completed: false,
            probe_state: None,
            auth_config_error_total: 0,
            auth_config_healthy: true,
            last_auth_config_error: None,
            invalid_response_total: 0,
        })
    }

    /// Attaches the controller's shared [`ProbeState`] so persistent HTTP `401`/`403` credential
    /// or authorization refusals degrade `/readyz` to `503` and increment `/metrics` immediately
    /// while keeping completed UTC hours buffered for replay.
    ///
    /// Synchronizes local `auth_config_healthy` from `probe_state` so a newly spawned leader
    /// reconciler always clears any prior degraded probe state on its next non-auth kernel reply.
    #[must_use]
    pub fn with_probe_state(mut self, probe_state: ProbeState) -> Self {
        self.auth_config_healthy = probe_state.is_metering_auth_healthy();
        self.probe_state = Some(probe_state);
        self
    }

    /// Cumulative count of persistent HTTP `401`/`403` credential/configuration errors observed.
    #[must_use]
    pub const fn auth_config_error_total(&self) -> u64 {
        self.auth_config_error_total
    }

    /// Cumulative count of malformed HTTP `200` kernel responses buffered without stalling passes.
    #[must_use]
    pub const fn invalid_response_total(&self) -> u64 {
        self.invalid_response_total
    }

    /// Returns `true` when metering has no active persistent HTTP `401`/`403` auth config error.
    #[must_use]
    pub const fn auth_config_healthy(&self) -> bool {
        self.auth_config_healthy
    }

    /// Last persistent HTTP `401`/`403` refusal code currently degrading readiness, if any.
    #[must_use]
    pub fn last_auth_config_error(&self) -> Option<&str> {
        self.last_auth_config_error.as_deref()
    }

    fn record_auth_config_error(&mut self, refused: &str) {
        self.auth_config_error_total = self.auth_config_error_total.saturating_add(1);
        self.auth_config_healthy = false;
        self.last_auth_config_error = Some(refused.to_owned());
        if let Some(ref probes) = self.probe_state {
            probes.record_metering_auth_config_error();
        }
    }

    fn record_invalid_response(&mut self) {
        self.invalid_response_total = self.invalid_response_total.saturating_add(1);
        if let Some(ref probes) = self.probe_state {
            probes.record_metering_invalid_response();
        }
    }

    fn clear_auth_config_error(&mut self) {
        let probe_was_unhealthy = self
            .probe_state
            .as_ref()
            .is_some_and(|p| !p.is_metering_auth_healthy());
        if let Some(ref probes) = self.probe_state {
            probes.clear_metering_auth_config_error();
        }
        if !self.auth_config_healthy || probe_was_unhealthy {
            self.auth_config_healthy = true;
            self.last_auth_config_error = None;
            tracing::info!(
                event = "metering_auth_config_recovered",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                auth_config_error_total = self.auth_config_error_total,
            );
        }
    }

    /// Borrows the current bounded pending-bucket replay buffer (for diagnostics and tests).
    #[must_use]
    pub const fn pending_buffer(&self) -> &PendingBucketBuffer {
        &self.pending
    }

    /// Number of currently buffered pending `(bucket, stream)` entries awaiting retry.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Whether the initial bounded startup backfill has completed Stream discovery at least once.
    #[must_use]
    pub const fn startup_backfill_completed(&self) -> bool {
        self.startup_backfill_completed
    }

    /// Runs the bounded startup backfill window (`SPEC.md` §9 *(Vorschlag: 24h)*) across every
    /// non-deleted Stream (`usesKernel: true` and `false`, `D18`), flushing **hour-by-hour**
    /// (oldest to newest) so healthy installations with many Streams (`streams * window > buffer`)
    /// never evict backfill hours.
    ///
    /// shortcut: query a future kernel K3 read-watermark API per Stream before backfill (`nexus_v2#138` is append-only; until a read watermark exists, first write wins and deleted-node historical state relies on Prometheus/host retention)
    pub async fn reconcile_startup_backfill(
        &mut self,
    ) -> Result<MeteringPassReport, MeteringError> {
        let now = self.clock.now_unix_secs();
        let settle_secs = self.config.settle_delay().as_secs();
        let buckets = UtcHourBucket::backfill_buckets_with_settle(
            now,
            settle_secs,
            self.config.backfill_window_hours(),
        )?;
        if buckets.is_empty() {
            if let Ok(latest) = UtcHourBucket::completed_hour_at_with_settle(now, settle_secs) {
                self.last_enqueued_hour = Some(latest);
            }
            self.startup_backfill_completed = true;
            return Ok(self.flush_pending().await);
        }

        // If discovery fails transiently here, `startup_backfill_completed` stays `false` so the
        // next poll tick retries the full backfill window rather than silently dropping 23 hours.
        let streams = self.discovery.list_streams().await?;

        let mut total = MeteringPassReport::default();
        let mut circuit = PassCircuitState::default();

        // Enqueue and flush one UTC hour bucket at a time so healthy starts with >42 Streams do
        // not exceed `max_pending_buckets` before flushing (`H3`).
        for &bucket in &buckets {
            let evicted = self.enqueue_streams_for_bucket(bucket, &streams);
            total.evicted_on_enqueue = total.evicted_on_enqueue.saturating_add(evicted);
            let step = self.flush_pending_with_circuit(&mut circuit).await;
            total.merge(step);
        }

        if let Some(&latest) = buckets.last() {
            self.last_enqueued_hour = Some(latest);
        }
        self.startup_backfill_completed = true;
        total.pending_remaining = self.pending.len();
        Ok(total)
    }

    /// Meters a specific completed UTC hour across all discovered non-deleted Streams and flushes
    /// pending buckets (useful for explicit backfill and deterministic replay verification).
    pub async fn reconcile_hour(
        &mut self,
        bucket: UtcHourBucket,
    ) -> Result<MeteringPassReport, MeteringError> {
        let streams = self.discovery.list_streams().await?;
        let evicted_on_enqueue = self.enqueue_streams_for_bucket(bucket, &streams);
        let mut report = self.flush_pending().await;
        report.evicted_on_enqueue = evicted_on_enqueue;
        Ok(report)
    }

    /// Advances the reconciler by one poll tick:
    /// - Enqueues every newly settled completed UTC hour since the previous tick (bounded by
    ///   `backfill_window_hours`), flushing hour-by-hour and discovering non-deleted Streams only
    ///   when new settled hours have crossed.
    /// - Replays all buffered pending buckets (including outage backlog) in deterministic
    ///   `(bucket, stream)` order with per-dependency circuit breaking.
    pub async fn reconcile_tick(&mut self) -> Result<MeteringPassReport, MeteringError> {
        let completed = UtcHourBucket::completed_hour_at_with_settle(
            self.clock.now_unix_secs(),
            self.config.settle_delay().as_secs(),
        )?;
        let due_buckets = self.newly_completed_buckets(completed)?;

        let mut total = MeteringPassReport::default();
        let mut circuit = PassCircuitState::default();

        if !due_buckets.is_empty() {
            let streams = self.discovery.list_streams().await?;
            for &bucket in &due_buckets {
                let evicted = self.enqueue_streams_for_bucket(bucket, &streams);
                total.evicted_on_enqueue = total.evicted_on_enqueue.saturating_add(evicted);
                let step = self.flush_pending_with_circuit(&mut circuit).await;
                total.merge(step);
            }
            self.last_enqueued_hour = Some(completed);
            total.pending_remaining = self.pending.len();
            return Ok(total);
        }

        let step = self.flush_pending_with_circuit(&mut circuit).await;
        total.merge(step);
        total.pending_remaining = self.pending.len();
        Ok(total)
    }

    /// Flushes all buffered `(bucket, stream)` entries in deterministic `(bucket, stream)` order
    /// with per-dependency circuit breaking (`M6`).
    pub async fn flush_pending(&mut self) -> MeteringPassReport {
        let mut circuit = PassCircuitState::default();
        self.flush_pending_with_circuit(&mut circuit).await
    }

    async fn flush_pending_with_circuit(
        &mut self,
        circuit: &mut PassCircuitState,
    ) -> MeteringPassReport {
        let mut report = MeteringPassReport::default();
        let keys = self.pending.keys_in_order();

        for key in keys {
            let Some(entry) = self.pending.get(&key).cloned() else {
                continue;
            };
            let outcome = self
                .process_pending_entry(&key, entry.payload, circuit)
                .await;
            report.push(StreamHourRecord {
                stream: key.stream,
                bucket: key.bucket,
                idempotency_key: entry.idempotency_key,
                outcome,
            });
        }

        report.pending_remaining = self.pending.len();
        report
    }

    /// Runs the leader-scoped hourly metering loop until `shutdown_rx` signals `true` or closes.
    pub async fn run(mut self, mut shutdown_rx: watch::Receiver<bool>) {
        let poll_interval = self.config.poll_interval();

        tracing::info!(
            event = "metering_reconciler_started",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            installation = %self.config.installation_name(),
            factory = %self.config.factory_name(),
            poll_secs = poll_interval.as_secs(),
            settle_delay_secs = self.config.settle_delay().as_secs(),
            backfill_window_hours = self.config.backfill_window_hours(),
            max_pending_buckets = self.config.max_pending_buckets(),
        );

        // Initial startup backfill (cancellable on shutdown/leadership loss; retried on future
        // ticks if discovery fails transiently so the backfill window is never lost, `M2`).
        if !*shutdown_rx.borrow() {
            let backfill_res = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        tracing::info!(
                            event = "metering_reconciler_stopped",
                            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            pending_remaining = self.pending.len(),
                        );
                        return;
                    }
                    None
                }
                res = self.reconcile_startup_backfill() => Some(res),
            };
            if let Some(Err(err)) = backfill_res {
                tracing::error!(
                    event = "metering_startup_backfill_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
            }
        }

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(poll_interval) => {}
            }

            if *shutdown_rx.borrow() {
                break;
            }

            // If startup backfill has not yet succeeded, retry the full backfill window rather
            // than silently collapsing to a single hour (`M2`).
            let tick_res = if !self.startup_backfill_completed {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = self.reconcile_startup_backfill() => res,
                }
            } else {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = self.reconcile_tick() => res,
                }
            };

            if let Err(err) = tick_res {
                tracing::error!(
                    event = "metering_tick_discovery_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
                // Cancellable flush on discovery error so already-buffered outage items keep
                // replaying while still honouring prompt SIGTERM / step-down drain (`M6`).
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = self.flush_pending() => {}
                }
            }
        }

        tracing::info!(
            event = "metering_reconciler_stopped",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            pending_remaining = self.pending.len(),
        );
    }

    fn newly_completed_buckets(
        &self,
        completed: UtcHourBucket,
    ) -> Result<Vec<UtcHourBucket>, MeteringError> {
        let Some(prev) = self.last_enqueued_hour else {
            return Ok(vec![completed]);
        };
        if completed <= prev {
            return Ok(Vec::new());
        }

        let max_catchup = self.config.backfill_window_hours().max(1);
        let mut collected = Vec::new();
        let mut cursor = completed;
        for _ in 0..max_catchup {
            if cursor <= prev {
                break;
            }
            collected.push(cursor);
            match cursor.prev_hour() {
                Ok(earlier) => cursor = earlier,
                Err(_) => break,
            }
        }
        if cursor > prev {
            let skipped_hours = (cursor.start_unix_secs() - prev.start_unix_secs())
                / crate::metering::buffer::SECONDS_PER_HOUR;
            tracing::warn!(
                event = "metering_catchup_window_truncated",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                previous_hour_utc = %prev.format_utc_hour(),
                latest_hour_utc = %completed.format_utc_hour(),
                max_catchup_hours = max_catchup,
                skipped_hours,
            );
        }
        collected.reverse();
        Ok(collected)
    }

    fn enqueue_streams_for_bucket(
        &mut self,
        bucket: UtcHourBucket,
        streams: &[crate::metering::StreamMeteringTarget],
    ) -> usize {
        let factory = self.config.factory_name().as_str();
        let mut evicted_count = 0usize;
        for target in streams {
            let key = PendingBucketKey::new(bucket, target.stream.clone());
            let insert_res = self.pending.upsert(
                factory,
                key,
                PendingPayload::AwaitingMetrics {
                    target: target.clone(),
                },
            );
            if let Some(evicted_key) = insert_res.evicted {
                evicted_count = evicted_count.saturating_add(1);
                tracing::error!(
                    event = "metering_buffer_capacity_evicted",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    evicted_stream = %evicted_key.stream,
                    evicted_hour_utc = %evicted_key.bucket.format_utc_hour(),
                    evicted_idempotency_key = %evicted_key.idempotency_key(factory),
                    max_pending_buckets = self.pending.max_entries(),
                    evicted_total = self.pending.evicted_total(),
                );
            }
        }
        evicted_count
    }

    async fn process_pending_entry(
        &mut self,
        key: &PendingBucketKey,
        initial_payload: PendingPayload,
        circuit: &mut PassCircuitState,
    ) -> StreamMeteringOutcome {
        let standing_task = key.stream.standing_task();
        let hour_utc = key.bucket.format_utc_hour();
        let idempotency_key = key.idempotency_key(self.config.factory_name().as_str());

        let tracer = global::tracer("workspace-controller");
        let mut span = tracer
            .span_builder("metering.book_hour")
            .with_kind(SpanKind::Internal)
            .with_attributes(vec![
                KeyValue::new("workspace.task_id", LOCAL_OPERATIONAL_TASK_LABEL.to_owned()),
                KeyValue::new("workspace.standing_task", standing_task.clone()),
                KeyValue::new("workspace.stream", key.stream.as_str().to_owned()),
                KeyValue::new("workspace.hour_utc", hour_utc.clone()),
                KeyValue::new("workspace.idempotency_key", idempotency_key.clone()),
            ])
            .start(&tracer);
        let (trace_id, span_id) = span_ids(&span);

        let mut stage = initial_payload;

        // Stage 1: collect raw telemetry & Kubernetes PVC/Node metrics if not yet captured.
        if let PendingPayload::AwaitingMetrics { target } = stage {
            if circuit.metrics_unavailable {
                self.pending.record_deferred_attempt(key, None);
                span.set_attribute(KeyValue::new("workspace.outcome", "deferred"));
                span.set_attribute(KeyValue::new(
                    "workspace.error_code",
                    "metering-metrics-circuit-open",
                ));
                span.end();
                return StreamMeteringOutcome::Deferred {
                    error_code: "metering-metrics-circuit-open",
                };
            }
            match self
                .metrics
                .collect_stream_metrics(&target, key.bucket)
                .await
            {
                Ok(metrics) => {
                    if target.uses_kernel {
                        stage = PendingPayload::AwaitingStreamTasks { target, metrics };
                    } else {
                        match self.build_ready_request(&target, key.bucket, &metrics, None) {
                            Ok(Some(req)) => {
                                stage = PendingPayload::Ready(req);
                            }
                            Ok(None) => {
                                self.pending.remove(key);
                                span.set_attribute(KeyValue::new(
                                    "workspace.outcome",
                                    "skipped_empty",
                                ));
                                span.end();
                                tracing::info!(
                                    event = "metering_hour_skipped_empty",
                                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                                    standing_task = %standing_task,
                                    stream = %key.stream,
                                    hour_utc = %hour_utc,
                                    idempotency_key = %idempotency_key,
                                    outcome = "skipped_empty",
                                    trace_id = %trace_id,
                                    span_id = %span_id,
                                );
                                return StreamMeteringOutcome::SkippedEmpty;
                            }
                            Err(err) => {
                                return self.handle_stage_error(
                                    key,
                                    None,
                                    &err,
                                    &standing_task,
                                    &hour_utc,
                                    &idempotency_key,
                                    &trace_id,
                                    &span_id,
                                    &mut span,
                                );
                            }
                        }
                    }
                }
                Err(err) => {
                    if err.class() == ErrorClass::Unavailable {
                        circuit.metrics_unavailable = true;
                    }
                    return self.handle_stage_error(
                        key,
                        None,
                        &err,
                        &standing_task,
                        &hour_utc,
                        &idempotency_key,
                        &trace_id,
                        &span_id,
                        &mut span,
                    );
                }
            }
        }

        // Stage 2: for `usesKernel: true` Streams, consult optional task-lookup filtering.
        // `HttpKernelMeteringClient` returns `Ok(None)` with zero network calls because
        // `nexus_v2#138` provides no `/v1/stream-tasks` endpoint; when `None`, all host pod,
        // PVC, and `pool: own` node usage kinds are booked under `betrieb/<stream>`.
        if let PendingPayload::AwaitingStreamTasks { target, metrics } = stage {
            if circuit.kernel_unavailable {
                // Persist the newly captured metrics snapshot into the buffer without hammering
                // the already-unavailable kernel again in this pass (`M6`).
                self.pending.record_deferred_attempt(
                    key,
                    Some(PendingPayload::AwaitingStreamTasks { target, metrics }),
                );
                span.set_attribute(KeyValue::new("workspace.outcome", "deferred"));
                span.set_attribute(KeyValue::new(
                    "workspace.error_code",
                    "metering-kernel-circuit-open",
                ));
                span.end();
                return StreamMeteringOutcome::Deferred {
                    error_code: "metering-kernel-circuit-open",
                };
            }
            match self
                .kernel
                .optional_stream_tasks(
                    self.config.factory_name().as_str(),
                    &target.stream,
                    key.bucket,
                )
                .await
            {
                Ok(maybe_valid_tasks) => {
                    match self.build_ready_request(
                        &target,
                        key.bucket,
                        &metrics,
                        maybe_valid_tasks.as_ref(),
                    ) {
                        Ok(Some(req)) => {
                            stage = PendingPayload::Ready(req);
                        }
                        Ok(None) => {
                            self.pending.remove(key);
                            span.set_attribute(KeyValue::new("workspace.outcome", "skipped_empty"));
                            span.end();
                            tracing::info!(
                                event = "metering_hour_skipped_empty",
                                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                                standing_task = %standing_task,
                                stream = %key.stream,
                                hour_utc = %hour_utc,
                                idempotency_key = %idempotency_key,
                                outcome = "skipped_empty",
                                trace_id = %trace_id,
                                span_id = %span_id,
                            );
                            return StreamMeteringOutcome::SkippedEmpty;
                        }
                        Err(err) => {
                            return self.handle_stage_error(
                                key,
                                Some(PendingPayload::AwaitingStreamTasks { target, metrics }),
                                &err,
                                &standing_task,
                                &hour_utc,
                                &idempotency_key,
                                &trace_id,
                                &span_id,
                                &mut span,
                            );
                        }
                    }
                }
                Err(err) => {
                    if err.class() == ErrorClass::Unavailable {
                        circuit.kernel_unavailable = true;
                    }
                    // Preserve captured hour metrics while kernel is unavailable!
                    return self.handle_stage_error(
                        key,
                        Some(PendingPayload::AwaitingStreamTasks { target, metrics }),
                        &err,
                        &standing_task,
                        &hour_utc,
                        &idempotency_key,
                        &trace_id,
                        &span_id,
                        &mut span,
                    );
                }
            }
        }

        // Stage 3: append deterministic integer usage batch via K3 `usage-append`.
        if let PendingPayload::Ready(request) = stage {
            if let Err(err) = request.validate() {
                return self.handle_stage_error(
                    key,
                    None,
                    &err,
                    &standing_task,
                    &hour_utc,
                    &idempotency_key,
                    &trace_id,
                    &span_id,
                    &mut span,
                );
            }

            if circuit.kernel_unavailable {
                // Persist finalized `Ready(request)` in buffer without another kernel timeout (`M6`).
                self.pending
                    .record_deferred_attempt(key, Some(PendingPayload::Ready(request)));
                span.set_attribute(KeyValue::new("workspace.outcome", "deferred"));
                span.set_attribute(KeyValue::new(
                    "workspace.error_code",
                    "metering-kernel-circuit-open",
                ));
                span.end();
                return StreamMeteringOutcome::Deferred {
                    error_code: "metering-kernel-circuit-open",
                };
            }

            let entry_count = request.entries_len();
            match self.kernel.usage_append(&request).await {
                Ok(UsageAppendOutcome::Recorded(receipt)) => {
                    self.clear_auth_config_error();
                    self.pending.remove(key);
                    let outcome = StreamMeteringOutcome::Accepted { entry_count };
                    span.set_attribute(KeyValue::new("workspace.outcome", outcome.as_str()));
                    span.end();
                    tracing::info!(
                        event = "metering_usage_appended",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        standing_task = %standing_task,
                        stream = %key.stream,
                        hour_utc = %hour_utc,
                        idempotency_key = %idempotency_key,
                        entry_count,
                        chain = %receipt.chain,
                        chain_seq = receipt.chain_seq,
                        record_key = %receipt.key,
                        outcome = outcome.as_str(),
                        trace_id = %trace_id,
                        span_id = %span_id,
                    );
                    outcome
                }
                Err(err) => {
                    // Clear any prior 401/403 auth config degradation as soon as the kernel
                    // answers with any non-401/non-403 HTTP status (proving credentials and
                    // rights now pass auth even if another error such as 400/503 occurred).
                    let cleared_by_non_auth_http = match &err {
                        MeteringError::IdempotencyConflict { .. }
                        | MeteringError::KernelRejected { .. }
                        | MeteringError::KernelInvalidResponse { .. } => true,
                        MeteringError::KernelUnavailable {
                            status_code: Some(code),
                            ..
                        } => !matches!(code, 401 | 403),
                        _ => false,
                    };
                    if cleared_by_non_auth_http {
                        self.clear_auth_config_error();
                    }
                    // Do NOT trip the pass circuit on `KernelInvalidResponse` so one bad 200
                    // response on an older hour cannot silently block later hours in the pass.
                    if err.class() == ErrorClass::Unavailable
                        || matches!(err, MeteringError::AuthConfigError { .. })
                    {
                        circuit.kernel_unavailable = true;
                    }
                    self.handle_stage_error(
                        key,
                        Some(PendingPayload::Ready(request)),
                        &err,
                        &standing_task,
                        &hour_utc,
                        &idempotency_key,
                        &trace_id,
                        &span_id,
                        &mut span,
                    )
                }
            }
        } else {
            // Unreachable by construction; treat as permanent failure without panicking.
            self.pending.remove(key);
            span.set_attribute(KeyValue::new("workspace.outcome", "failed_permanent"));
            span.end();
            StreamMeteringOutcome::FailedPermanent {
                error_code: "metering-internal-stage-mismatch",
            }
        }
    }

    fn build_ready_request(
        &self,
        target: &crate::metering::StreamMeteringTarget,
        bucket: UtcHourBucket,
        metrics: &crate::metering::metrics::StreamHostMetrics,
        valid_stream_tasks: Option<&std::collections::BTreeSet<String>>,
    ) -> Result<Option<UsageAppendRequest>, MeteringError> {
        let aggregated = aggregate_stream_usage(
            target,
            metrics,
            self.config.usage_kinds(),
            valid_stream_tasks,
        )?;
        if aggregated.entries.is_empty() {
            return Ok(None);
        }
        let req = UsageAppendRequest::new(
            self.config.factory_name().as_str(),
            target.stream.clone(),
            bucket,
            aggregated.entries,
        )?;
        Ok(Some(req))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "structured audit logging and OTel span finalization share explicit context fields"
    )]
    fn handle_stage_error(
        &mut self,
        key: &PendingBucketKey,
        updated_payload: Option<PendingPayload>,
        err: &MeteringError,
        standing_task: &str,
        hour_utc: &str,
        idempotency_key: &str,
        trace_id: &str,
        span_id: &str,
        span: &mut opentelemetry::global::BoxedSpan,
    ) -> StreamMeteringOutcome {
        let error_code = err.code();
        if let MeteringError::AuthConfigError { refused, .. } = err {
            self.record_auth_config_error(refused);
            self.pending.record_deferred_attempt(key, updated_payload);
            let attempts = self.pending.get(key).map_or(1, |e| e.attempts);
            span.set_attribute(KeyValue::new("workspace.outcome", "deferred"));
            span.set_attribute(KeyValue::new("workspace.error_code", error_code));
            span.end();
            tracing::error!(
                event = "metering_auth_config_error",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                standing_task = %standing_task,
                stream = %key.stream,
                hour_utc = %hour_utc,
                idempotency_key = %idempotency_key,
                attempts,
                refused = %refused,
                auth_config_error_total = self.auth_config_error_total,
                error_code,
                error_class = err.class().as_str(),
                detail = %err,
                outcome = "deferred",
                trace_id = %trace_id,
                span_id = %span_id,
            );
            return StreamMeteringOutcome::Deferred { error_code };
        }
        if matches!(err, MeteringError::KernelInvalidResponse { .. }) {
            self.record_invalid_response();
            self.pending.record_deferred_attempt(key, updated_payload);
            let attempts = self.pending.get(key).map_or(1, |e| e.attempts);
            span.set_attribute(KeyValue::new("workspace.outcome", "deferred"));
            span.set_attribute(KeyValue::new("workspace.error_code", error_code));
            span.end();
            tracing::error!(
                event = "metering_kernel_invalid_response",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                standing_task = %standing_task,
                stream = %key.stream,
                hour_utc = %hour_utc,
                idempotency_key = %idempotency_key,
                attempts,
                invalid_response_total = self.invalid_response_total,
                error_code,
                error_class = err.class().as_str(),
                detail = %err,
                outcome = "deferred",
                trace_id = %trace_id,
                span_id = %span_id,
            );
            return StreamMeteringOutcome::Deferred { error_code };
        }
        if err.class() == ErrorClass::Unavailable {
            self.pending.record_deferred_attempt(key, updated_payload);
            let attempts = self.pending.get(key).map_or(1, |e| e.attempts);
            span.set_attribute(KeyValue::new("workspace.outcome", "deferred"));
            span.set_attribute(KeyValue::new("workspace.error_code", error_code));
            span.end();
            tracing::warn!(
                event = "metering_usage_deferred",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                standing_task = %standing_task,
                stream = %key.stream,
                hour_utc = %hour_utc,
                idempotency_key = %idempotency_key,
                attempts,
                error_code,
                error_class = err.class().as_str(),
                detail = %err,
                outcome = "deferred",
                trace_id = %trace_id,
                span_id = %span_id,
            );
            StreamMeteringOutcome::Deferred { error_code }
        } else {
            self.pending.remove(key);
            span.set_attribute(KeyValue::new("workspace.outcome", "failed_permanent"));
            span.set_attribute(KeyValue::new("workspace.error_code", error_code));
            span.end();
            tracing::error!(
                event = "metering_usage_rejected",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                standing_task = %standing_task,
                stream = %key.stream,
                hour_utc = %hour_utc,
                idempotency_key = %idempotency_key,
                error_code,
                error_class = err.class().as_str(),
                detail = %err,
                outcome = "failed_permanent",
                trace_id = %trace_id,
                span_id = %span_id,
            );
            StreamMeteringOutcome::FailedPermanent { error_code }
        }
    }
}

fn span_ids(span: &opentelemetry::global::BoxedSpan) -> (String, String) {
    let sc = span.span_context();
    (sc.trace_id().to_string(), sc.span_id().to_string())
}
