//! Kernel drain, quiesce, resume, and read-only open-activity gate (`SPEC.md` §§4.6, 8.1–8.3,
//! 10.4, 12 `W34`, 14 Part 8).
//!
//! Feature: WS8b
//!
//! Connects Stream lifecycle transitions (`active <-> draining -> sleeping|detached`) to:
//! - `K4` read-only PR activity gating ([`activity::evaluate_pr_quiesce_gate`]): verifies
//!   `quiesced == true && runs.is_empty() && holds.is_empty() && timers.is_empty()` via
//!   `stream-open` before any `usesKernel: true` Stream sleeps or detaches (`B-05`, `W34`), failing
//!   closed on any open work, unconfirmed quiesce, malformed response, or kernel outage.
//! - `K5` merge/lifecycle quiesce & resume reconciliation ([`reconciler::QuiesceReconciler`]):
//!   repeatedly calls idempotent `stream-quiesce` on `draining` and `stream-resume` on `active`
//!   with bounded exponential backoff until confirmed, holds quiesce while `sleeping`/`detached`,
//!   skips `usesKernel: false` Streams with zero kernel calls, and structurally never calls
//!   `Stop` (`SPEC.md` §8.1).

pub mod activity;
pub mod client;
pub mod reconciler;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;

pub use activity::{
    FINDING_DELETE_NOT_DETACHED, FINDING_FACTORY_CHANGE_FORBIDDEN, FINDING_INVALID_INPUT,
    FINDING_LIFECYCLE_TRANSITION_FORBIDDEN, FINDING_NOT_QUIESCED, FINDING_OPEN_HOLDS,
    FINDING_OPEN_RUNS, FINDING_OPEN_TIMERS, FINDING_UNREACHABLE,
    FINDING_USES_KERNEL_DISABLE_REQUIRES_STOPPED, FINDING_USES_KERNEL_ENABLE_DURING_DRAIN_EXIT,
    QuiesceGateReport, StreamOpenCheckRecord, evaluate_declaration_sets_quiesce_gate,
    evaluate_pr_quiesce_gate,
};
pub use client::{
    DEFAULT_KERNEL_TIMEOUT_SECS, HttpKernelQuiesceClient, KernelQuiesceClient,
    MAX_KERNEL_RESPONSE_BYTES, MAX_KERNEL_TIMEOUT_SECS, MIN_KERNEL_TIMEOUT_MS, OpenHoldRef,
    OpenTimerRef, QuiesceAck, QuiesceAckOperation, QuiesceError, ROUTE_NAME_STREAM_OPEN,
    ROUTE_NAME_STREAM_QUIESCE, ROUTE_NAME_STREAM_RESUME, ROUTE_STREAM_OPEN, ROUTE_STREAM_QUIESCE,
    ROUTE_STREAM_RESUME, StreamIdentityRequest, StreamOpenStatus, StreamQuiesceRequest,
    validate_factory_and_stream, validate_factory_name,
};
pub use reconciler::{
    DEFAULT_QUIESCE_BACKOFF_SECS, DEFAULT_QUIESCE_MAX_BACKOFF_SECS, DEFAULT_QUIESCE_RESYNC_SECS,
    KubeQuiesceStreamSource, MAX_QUIESCE_BACKOFF_SECS, MAX_QUIESCE_RESYNC_SECS,
    MIN_QUIESCE_BACKOFF_MS, MIN_QUIESCE_ENV_RESYNC_SECS, MIN_QUIESCE_RESYNC_MS, QuiesceConfig,
    QuiescePassReport, QuiesceReconciler, QuiesceStreamOutcome, QuiesceStreamSnapshot,
    QuiesceStreamSource, StreamQuiesceLocks, compute_exponential_backoff,
    parse_quiesce_stream_namespace,
};

use crate::budget::BudgetStatusCache;

/// Spawns the leader-scoped Kubernetes `K5` kernel quiesce/resume reconciler task.
///
/// Exits cleanly as soon as `shutdown_rx` signals `true` or closes (on `SIGTERM` or leadership
/// step-down).
pub fn spawn_kube_quiesce_reconciler(
    client: kube::Client,
    config: QuiesceConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, QuiesceError> {
    spawn_kube_quiesce_reconciler_with_budget_gate(client, config, None, false, None, shutdown_rx)
}

/// Spawns the leader-scoped Kubernetes `K5` kernel quiesce/resume reconciler task with optional
/// budget-suspension gating and shared per-Stream serialization locks (`#148`, `SPEC.md` §9.8) so
/// `usesKernel: true` Streams whose declaration remains `lifecycle: active` (`W6`) stay quiesced
/// while suspended by [`crate::budget::BudgetReconciler`].
pub fn spawn_kube_quiesce_reconciler_with_budget_gate(
    client: kube::Client,
    config: QuiesceConfig,
    budget_status_cache: Option<BudgetStatusCache>,
    check_budget_suspend_quota: bool,
    stream_locks: Option<StreamQuiesceLocks>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, QuiesceError> {
    let kernel_client = HttpKernelQuiesceClient::from_transport_config(config.kernel_transport())?;
    let source = KubeQuiesceStreamSource::with_budget_suspension(
        client,
        config.clone(),
        budget_status_cache,
        check_budget_suspend_quota,
    );

    tracing::info!(
        event = "quiesce_reconciler_started",
        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        installation = %config.installation_name(),
        factory = %config.factory_name(),
        resync_secs = config.resync_interval().as_secs(),
        initial_backoff_ms = config.initial_backoff().as_millis(),
        max_backoff_ms = config.max_backoff().as_millis(),
        budget_suspension_gate = check_budget_suspend_quota,
    );

    let mut reconciler = QuiesceReconciler::new(config, source, kernel_client);
    if let Some(locks) = stream_locks {
        reconciler = reconciler.with_stream_locks(locks);
    }
    Ok(tokio::spawn(async move {
        reconciler.run(shutdown_rx).await;
    }))
}
