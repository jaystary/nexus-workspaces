//! Lifecycle synced-pod cleanup and detached prune-status reporter (`SPEC.md` §§4.4, 4.6, 5.5
//! A7, 5.6; `W33`, `W36`, `W37`, `A-09`).
//!
//! Feature: WS7
//!
//! Removes orphaned synced workload pods (`vcluster.loft.sh/managed-by: vc-<name>`) when a Stream
//! is `sleeping` or `detached` only after zero control-plane pods remain, enforces hard `W37`
//! protection against deleting `Namespace`, `PersistentVolumeClaim`, or `PersistentVolume`, and
//! emits deterministic read-only [`DetachedPruneReport`] readiness checks before deletion.

pub mod cleanup;
pub mod prune_status;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;

pub use cleanup::{
    ControllerRbacSpec, DEFAULT_CONTROL_PLANE_REQUEUE_SECS, DEFAULT_LIFECYCLE_RESYNC_SECS,
    DEFAULT_POD_GRACE_PERIOD_SECS, HostCleanupStore, KubeHostCleanupStore,
    KubeLifecycleStreamDiscovery, LifecycleConfig, LifecycleError, LifecycleStreamDiscovery,
    LifecycleStreamSnapshot, MAX_CONTROL_PLANE_REQUEUE_SECS, MAX_LIFECYCLE_RESYNC_SECS,
    MAX_POD_GRACE_PERIOD_SECS, MIN_LIFECYCLE_RESYNC_SECS, PodCleanupOutcome, PodCleanupPassReport,
    PodCleanupReconciler, VCLUSTER_MANAGED_BY_LABEL_KEY, VCLUSTER_NAMESPACE_LABEL_KEY,
    is_active_control_plane_pod, is_synced_workload_pod, parse_lifecycle_stream_namespace,
    spec_controller_rbac, verify_controller_rbac_spec_w37, verify_rbac_rules_w37,
};
pub use prune_status::{
    DetachedPruneInspector, DetachedPruneReport, DetachedPruneReporter, GatewayResourceDescriptor,
    KubeDetachedPruneInspector, ObjectRef,
};

/// Spawns the leader-scoped lifecycle pod-cleanup and detached prune-status reconciler loop.
///
/// Requeues promptly after `config.requeue_delay()` whenever any sleeping/detached Stream is still
/// waiting for its control-plane pod to terminate, otherwise ticks every `config.resync_interval()`.
/// Exits cleanly as soon as `shutdown_rx` signals `true` or closes.
#[must_use]
pub fn spawn_kube_lifecycle_reconciler(
    client: kube::Client,
    config: LifecycleConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let discovery = KubeLifecycleStreamDiscovery::new(client.clone(), config.clone());
    let cleanup_store = KubeHostCleanupStore::new(client.clone());
    let prune_inspector = KubeDetachedPruneInspector::new(client, config.clone());

    let resync_interval = config.resync_interval();
    let requeue_delay = config.requeue_delay();

    tracing::info!(
        event = "lifecycle_reconciler_started",
        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        installation = %config.installation_name(),
        grace_period_secs = config.pod_grace_period_secs(),
        resync_secs = resync_interval.as_secs(),
        requeue_secs = requeue_delay.as_secs(),
    );

    let cleanup = PodCleanupReconciler::new(config, discovery.clone(), cleanup_store);
    let prune_reporter = DetachedPruneReporter::new(discovery, prune_inspector);

    tokio::spawn(async move {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            let pass_result = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = async {
                    let cleanup_report = cleanup.reconcile_all().await;
                    let _ = prune_reporter.report_all_detached().await;
                    cleanup_report
                } => res,
            };

            let next_wait = match pass_result {
                Ok(report) if report.needs_requeue => requeue_delay,
                Ok(_) => resync_interval,
                Err(_) => requeue_delay,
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
