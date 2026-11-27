//! Lifecycle synced-pod cleanup and detached prune-status reporter (`SPEC.md` §§4.4, 4.6, 5.5
//! A7, 5.6; `W33`, `W36`, `W37`).
//!
//! Feature: WS7
//!
//! Removes orphaned synced workload pods (`vcluster.loft.sh/managed-by: vc-<name>`) when a Stream
//! is `sleeping` or `detached` only after zero control-plane pods remain, enforces hard `W37`
//! protection against deleting `Namespace`, `PersistentVolumeClaim`, or `PersistentVolume`, and
//! emits deterministic read-only [`DetachedPruneReport`] readiness checks before deletion.

pub mod cleanup;
pub mod prune_status;

use std::time::Instant;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;

pub use cleanup::{
    ControllerRbacSpec, DEFAULT_CONTROL_PLANE_REQUEUE_SECS, DEFAULT_LIFECYCLE_RESYNC_SECS,
    DEFAULT_POD_GRACE_PERIOD_SECS, DeletePodOutcome, HostCleanupStore, KubeHostCleanupStore,
    KubeLifecycleStreamDiscovery, LifecycleConfig, LifecycleError, LifecycleStreamDiscovery,
    LifecycleStreamSnapshot, MAX_CONTROL_PLANE_REQUEUE_SECS, MAX_LIFECYCLE_RESYNC_SECS,
    MAX_POD_GRACE_PERIOD_SECS, MIN_LIFECYCLE_RESYNC_SECS, MIN_POD_GRACE_PERIOD_SECS,
    PodCleanupOutcome, PodCleanupPassReport, PodCleanupReconciler, VCLUSTER_MANAGED_BY_LABEL_KEY,
    VCLUSTER_NAMESPACE_LABEL_KEY, effective_pod_grace_period, is_active_control_plane_pod,
    is_synced_workload_pod, parse_lifecycle_stream_namespace, spec_controller_rbac,
    verify_controller_rbac_spec_w37, verify_rbac_rules_w37,
};
pub use prune_status::{
    AdapterPruneReport, DetachedPruneInspection, DetachedPruneInspector, DetachedPruneReport,
    DetachedPruneReporter, GatewayResourceDescriptor, IdentityPruneCheckFn,
    KubeDetachedPruneInspector, ObjectRef, SchedulerRuntimePruneReport,
    UNVERIFIED_CHECK_GATEWAY_SETTINGS, UNVERIFIED_CHECK_IDENTITY_REGISTRATION,
    agentgateway_stream_resources,
};

/// Spawns the leader-scoped lifecycle pod-cleanup and detached prune-status reconciler loop.
///
/// Leaves external identity-service detached-prune verification unwired (failing closed via
/// [`UNVERIFIED_CHECK_IDENTITY_REGISTRATION`]); prefer
/// [`spawn_kube_lifecycle_reconciler_with_identity_checker`] when `WS6` identity configuration is
/// present.
#[must_use]
pub fn spawn_kube_lifecycle_reconciler(
    client: kube::Client,
    config: LifecycleConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    spawn_kube_lifecycle_reconciler_with_identity_checker(client, config, None, shutdown_rx)
}

/// Spawns the leader-scoped lifecycle pod-cleanup and detached prune-status reconciler loop with an
/// optional read-only `WS6` identity-service issuer registration checker (`SPEC.md` §§4.6, 5.7).
///
/// - Runs pod cleanup with bounded exponential backoff (`requeue_delay * 2^stall`, capped at
///   `resync_interval`) when waiting on active control-plane pods, terminating pods, or errors,
///   resetting to `requeue_delay` whenever pods are actually removed.
/// - Runs read-only detached prune reporting strictly on `resync_interval` (never on the short
///   pod-cleanup requeue timer) and logs any top-level discovery failure.
/// - Exits cleanly as soon as `shutdown_rx` signals `true` or closes.
#[must_use]
pub fn spawn_kube_lifecycle_reconciler_with_identity_checker(
    client: kube::Client,
    config: LifecycleConfig,
    identity_checker: Option<IdentityPruneCheckFn>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let discovery = KubeLifecycleStreamDiscovery::new(client.clone(), config.clone());
    let cleanup_store = KubeHostCleanupStore::new(client.clone());
    let identity_prune_check_enabled = identity_checker.is_some();
    let mut prune_inspector = KubeDetachedPruneInspector::new(client, config.clone());
    if let Some(checker) = identity_checker {
        prune_inspector = prune_inspector.with_identity_checker(checker);
    }

    let resync_interval = config.resync_interval();
    let requeue_delay = config.requeue_delay();

    tracing::info!(
        event = "lifecycle_reconciler_started",
        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        installation = %config.installation_name(),
        delivery_namespace = %config.delivery_namespace(),
        grace_period_secs = config.pod_grace_period_secs(),
        resync_secs = resync_interval.as_secs(),
        requeue_secs = requeue_delay.as_secs(),
        identity_prune_check_enabled = identity_prune_check_enabled,
    );

    let cleanup = PodCleanupReconciler::new(config, discovery.clone(), cleanup_store);
    let prune_reporter = DetachedPruneReporter::new(discovery, prune_inspector);

    tokio::spawn(async move {
        let mut last_prune_report: Option<Instant> = None;
        let mut stall_shift: u32 = 0;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            let cleanup_result = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = cleanup.reconcile_all() => res,
            };

            // Detached prune status runs only on the resync cadence (never on 5s requeue bursts).
            let prune_due = last_prune_report.is_none_or(|prev| prev.elapsed() >= resync_interval);
            if prune_due {
                let prune_result = tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = prune_reporter.report_all_detached() => res,
                };
                if let Err(err) = prune_result {
                    tracing::error!(
                        event = "detached_prune_pass_list_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                        detail = %err,
                    );
                }
                last_prune_report = Some(Instant::now());
            }

            let next_wait = match cleanup_result {
                Ok(report) if !report.needs_requeue => {
                    stall_shift = 0;
                    resync_interval
                }
                Ok(report) if report.made_progress => {
                    stall_shift = 0;
                    requeue_delay.min(resync_interval)
                }
                Ok(_) | Err(_) => {
                    let multiplier = 1u32.checked_shl(stall_shift.min(6)).unwrap_or(64);
                    stall_shift = stall_shift.saturating_add(1).min(6);
                    requeue_delay
                        .saturating_mul(multiplier)
                        .min(resync_interval)
                }
            };

            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(next_wait) => {}
            }
        }

        tracing::info!(
            event = "lifecycle_reconciler_stopped",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        );
    })
}
