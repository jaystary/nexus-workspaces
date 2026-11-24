//! Hourly UTC host-usage metering reconciler with startup backfill and outage replay
//! (`SPEC.md` §§8.1, 8.3 `K3`, 9, 10.2; `D18`, `W12`, `W14`, `W21`).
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
            StreamMeteringOutcome::Deferred { .. } => {
                self.deferred = self.deferred.saturating_add(1);
            }
            StreamMeteringOutcome::FailedPermanent { .. } => {
                self.failed_permanent = self.failed_permanent.saturating_add(1);
            }
        }
        self.records.push(record);
    }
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
        })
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

    /// Runs the bounded startup backfill window (`SPEC.md` §9 *(Vorschlag: 24h)*) across every
    /// non-deleted Stream (`usesKernel: true` and `false`, `D18`) and flushes all pending entries.
    pub async fn reconcile_startup_backfill(
        &mut self,
    ) -> Result<MeteringPassReport, MeteringError> {
        let now = self.clock.now_unix_secs();
        let buckets = UtcHourBucket::backfill_buckets(now, self.config.backfill_window_hours())?;
        if buckets.is_empty() {
            if let Ok(latest) = UtcHourBucket::completed_hour_at(now) {
                self.last_enqueued_hour = Some(latest);
            }
            return Ok(self.flush_pending().await);
        }

        let streams = self.discovery.list_streams().await?;
        let mut evicted_on_enqueue = 0usize;
        for &bucket in &buckets {
            evicted_on_enqueue = evicted_on_enqueue
                .saturating_add(self.enqueue_streams_for_bucket(bucket, &streams));
        }
        if let Some(&latest) = buckets.last() {
            self.last_enqueued_hour = Some(latest);
        }

        let mut report = self.flush_pending().await;
        report.evicted_on_enqueue = evicted_on_enqueue;
        Ok(report)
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
    /// - Enqueues every newly completed UTC hour since the previous tick (bounded by
    ///   `backfill_window_hours`), discovering all non-deleted Streams only when new hours crossed.
    /// - Replays all buffered pending buckets (including outage backlog) in deterministic
    ///   `(bucket, stream)` order.
    pub async fn reconcile_tick(&mut self) -> Result<MeteringPassReport, MeteringError> {
        let completed = UtcHourBucket::completed_hour_at(self.clock.now_unix_secs())?;
        let due_buckets = self.newly_completed_buckets(completed)?;

        let mut evicted_on_enqueue = 0usize;
        if !due_buckets.is_empty() {
            let streams = self.discovery.list_streams().await?;
            for &bucket in &due_buckets {
                evicted_on_enqueue = evicted_on_enqueue
                    .saturating_add(self.enqueue_streams_for_bucket(bucket, &streams));
            }
            self.last_enqueued_hour = Some(completed);
        }

        let mut report = self.flush_pending().await;
        report.evicted_on_enqueue = evicted_on_enqueue;
        Ok(report)
    }

    /// Flushes all buffered `(bucket, stream)` entries in deterministic `(bucket, stream)` order.
    pub async fn flush_pending(&mut self) -> MeteringPassReport {
        let mut report = MeteringPassReport::default();
        let keys = self.pending.keys_in_order();

        for key in keys {
            let Some(entry) = self.pending.get(&key).cloned() else {
                continue;
            };
            let outcome = self.process_pending_entry(&key, entry.payload).await;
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
            backfill_window_hours = self.config.backfill_window_hours(),
            max_pending_buckets = self.config.max_pending_buckets(),
        );

        // Initial startup backfill (cancellable on shutdown/leadership loss).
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

            let tick_res = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = self.reconcile_tick() => res,
            };

            if let Err(err) = tick_res {
                tracing::error!(
                    event = "metering_tick_discovery_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
                // Even if Stream namespace discovery failed transiently, still try flushing
                // already-buffered outage items so kernel recovery converges promptly.
                let _ = self.flush_pending().await;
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
        collected.reverse();
        Ok(collected)
    }

    fn enqueue_streams_for_bucket(
        &mut self,
        bucket: UtcHourBucket,
        streams: &[crate::metering::StreamMeteringTarget],
    ) -> usize {
        let mut evicted_count = 0usize;
        for target in streams {
            let key = PendingBucketKey::new(bucket, target.stream.clone());
            let insert_res = self.pending.upsert(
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
                    evicted_idempotency_key = %evicted_key.idempotency_key(),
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
    ) -> StreamMeteringOutcome {
        let standing_task = key.stream.standing_task();
        let hour_utc = key.bucket.format_utc_hour();
        let idempotency_key = key.idempotency_key();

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

        // Stage 2: for `usesKernel: true` Streams, query K3 `stream-tasks` to verify valid
        // application Task IDs before filtering workload pods (`W12`, `W14`).
        if let PendingPayload::AwaitingStreamTasks { target, metrics } = stage {
            match self
                .kernel
                .stream_tasks(self.config.factory_name().as_str(), &target.stream)
                .await
            {
                Ok(valid_tasks) => {
                    match self.build_ready_request(
                        &target,
                        key.bucket,
                        &metrics,
                        Some(&valid_tasks),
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

            let entry_count = request.entries.len();
            match self.kernel.usage_append(&request).await {
                Ok(append_outcome) => {
                    self.pending.remove(key);
                    let outcome = match append_outcome {
                        UsageAppendOutcome::Accepted => {
                            StreamMeteringOutcome::Accepted { entry_count }
                        }
                        UsageAppendOutcome::DuplicateIdempotent => {
                            StreamMeteringOutcome::DuplicateIdempotent { entry_count }
                        }
                    };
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
                        outcome = outcome.as_str(),
                        trace_id = %trace_id,
                        span_id = %span_id,
                    );
                    outcome
                }
                Err(err) => self.handle_stage_error(
                    key,
                    Some(PendingPayload::Ready(request)),
                    &err,
                    &standing_task,
                    &hour_utc,
                    &idempotency_key,
                    &trace_id,
                    &span_id,
                    &mut span,
                ),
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
