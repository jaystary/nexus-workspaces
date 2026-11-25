//! Argo CD `Application/kernel` sync-completion watcher (`SPEC.md` §§5.6, 8.4).
//!
//! Feature: WS-ENT-2
//!
//! Watches `argoproj.io/v1alpha1` `Application` named `kernel` inside `installation.delivery.namespace`
//! in kernel-enabled installations (`installation.core` present). On any transition into
//! `Synced` + `Healthy` — covering both a new declaration-repository commit recorded in
//! `status.sync.revisions[0]` and recovery from `Progressing`/`Degraded`/`OutOfSync` back to
//! `Healthy` — triggers re-evaluation of all open pull requests against `git.declarationRepo` with
//! a fresh `time`, clearing transient `gate-authority-behind` refusals automatically once the
//! kernel node reloads `base`.
//!
//! Never spawned in standalone mode (`installation.core` omitted).

use core::future::{Future, poll_fn};
use core::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::Stream;
use kube::Api;
use kube::api::{
    ApiResource, DynamicObject, GroupVersionKind, ListParams, WatchEvent, WatchParams,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::domain::DnsLabel;

use crate::gate::client::KernelGateClient;
use crate::gate::pipeline::{PrGatePipeline, PreGateHook};
use crate::git::adapter::GitAdapter;

/// Predicate returning `true` when the current controller replica holds the leader Lease.
pub type LeaderCheckFn = Arc<dyn Fn() -> bool + Send + Sync>;

/// Fixed Argo CD `Application` name for the installation kernel (`SPEC.md` §8.4).
pub const KERNEL_APPLICATION_NAME: &str = "kernel";

/// Argo CD `Application` API group (`SPEC.md` §§5.6, 8.4).
const ARGOCD_GROUP: &str = "argoproj.io";
/// Argo CD `Application` API version.
const ARGOCD_VERSION: &str = "v1alpha1";
/// Argo CD `Application` kind.
const ARGOCD_APPLICATION_KIND: &str = "Application";
/// Argo CD `Application` plural resource name.
const ARGOCD_APPLICATION_PLURAL: &str = "applications";

/// Initial watch reconnect / recompute retry backoff after a transient error.
const WATCH_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
/// Maximum watch reconnect / recompute retry backoff.
const WATCH_MAX_BACKOFF: Duration = Duration::from_secs(10);
/// Minimum duration a watch stream must stay open without healthy events before clean EOF is
/// considered a normal watch timeout rather than a rapid error loop.
const RAPID_WATCH_EOF_THRESHOLD: Duration = Duration::from_secs(5);
/// Polling cadence while waiting for a standby replica to acquire Lease leadership.
const STANDBY_POLL_INTERVAL: Duration = Duration::from_millis(250);
/// Maximum bounded retry attempts per `Synced`+`Healthy` transition when PR recomputation fails
/// transiently (e.g. brief Forgejo 503 right as `Application/kernel` finishes syncing).
const MAX_RECOMPUTE_RETRIES: usize = 6;

/// Extracted readiness snapshot of `Application/kernel` (`SPEC.md` §8.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelAppObservation {
    pub synced_and_healthy: bool,
    pub declaration_revision: Option<String>,
}

/// Extracts [`KernelAppObservation`] from a raw Argo CD `Application` [`DynamicObject`].
#[must_use]
pub fn observe_kernel_application(obj: &DynamicObject) -> KernelAppObservation {
    let status = obj.data.get("status");
    let sync = status.and_then(|s| s.get("sync"));
    let health = status.and_then(|s| s.get("health"));

    let is_synced = sync
        .and_then(|s| s.get("status"))
        .and_then(serde_json::Value::as_str)
        == Some("Synced");
    let is_healthy = health
        .and_then(|h| h.get("status"))
        .and_then(serde_json::Value::as_str)
        == Some("Healthy");

    // Multi-source `Application/kernel` records Source 1 (`git.declarationRepo`) at
    // `status.sync.revisions[0]`; fall back to single-source `status.sync.revision` if absent.
    let declaration_revision = sync
        .and_then(|s| s.get("revisions"))
        .and_then(serde_json::Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            sync.and_then(|s| s.get("revision"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });

    KernelAppObservation {
        synced_and_healthy: is_synced && is_healthy,
        declaration_revision,
    }
}

/// Pure deterministic state-transition detector for `Application/kernel` (`SPEC.md` §8.4).
///
/// Fires (`true`) on any transition into `Synced` + `Healthy` after initial seeding:
/// 1. Previously absent or not `Synced`+`Healthy` (e.g., `Progressing`, `Degraded`, `OutOfSync`,
///    or deleted) -> now `Synced` + `Healthy`.
/// 2. Already `Synced` + `Healthy`, and `status.sync.revisions[0]` advanced to a new non-empty
///    declaration-repository revision (covering fast syncs where intermediate `Progressing`
///    events were coalesced by the Kubernetes watch stream or missed across a reconnect).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelAppSyncTracker {
    seeded: bool,
    last: Option<KernelAppObservation>,
}

impl KernelAppSyncTracker {
    /// Seeds or reconciles the tracker from a `list` snapshot.
    ///
    /// On the very first `list` at startup (`!self.seeded`), records the initial state without
    /// triggering a spurious PR storm. On subsequent reconnect `list`s, detects any transition
    /// into `Synced`+`Healthy` or new declaration revision that happened during the disconnect.
    pub fn reconcile_list(&mut self, current: Option<KernelAppObservation>) -> bool {
        if !self.seeded {
            self.seeded = true;
            self.last = current;
            return false;
        }
        match current {
            Some(obs) => self.observe_update(obs),
            None => {
                self.last = None;
                false
            }
        }
    }

    /// Processes a watch `Added` or `Modified` observation, returning `true` iff open PRs must be
    /// re-evaluated with a fresh `time`.
    pub fn observe_update(&mut self, current: KernelAppObservation) -> bool {
        self.seeded = true;
        let should_trigger = if current.synced_and_healthy {
            match &self.last {
                None => true,
                Some(prev) if !prev.synced_and_healthy => true,
                Some(prev) => {
                    current.declaration_revision.is_some()
                        && current.declaration_revision != prev.declaration_revision
                }
            }
        } else {
            false
        };
        self.last = Some(current);
        should_trigger
    }

    /// Records deletion of `Application/kernel` so a recreated `Synced`+`Healthy` object triggers.
    pub fn observe_deleted(&mut self) {
        self.seeded = true;
        self.last = None;
    }
}

/// Spawns the `Application/kernel` Kubernetes watcher in `delivery_namespace`, invoking
/// `pipeline.recompute_all_open_pull_requests()` with a fresh `time` on every transition into
/// `Synced` + `Healthy` until `shutdown_rx` signals `true` (`SPEC.md` §§5.6, 8.4).
#[must_use]
pub fn spawn_kernel_application_watcher<G, K, H>(
    client: kube::Client,
    delivery_namespace: DnsLabel,
    pipeline: Arc<PrGatePipeline<G, K, H>>,
    shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()>
where
    G: GitAdapter + 'static,
    K: KernelGateClient + 'static,
    H: PreGateHook + 'static,
{
    spawn_kernel_application_watcher_with_leader(
        client,
        delivery_namespace,
        pipeline,
        None,
        shutdown_rx,
    )
}

/// Spawns the `Application/kernel` Kubernetes watcher gated by an optional Lease-leadership
/// predicate (`leader_check`), preventing multi-replica thundering herds and cross-replica Git
/// status races when running `replicas > 1` (`SPEC.md` §§5.6, 8.4).
#[must_use]
pub fn spawn_kernel_application_watcher_with_leader<G, K, H>(
    client: kube::Client,
    delivery_namespace: DnsLabel,
    pipeline: Arc<PrGatePipeline<G, K, H>>,
    leader_check: Option<LeaderCheckFn>,
    shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()>
where
    G: GitAdapter + 'static,
    K: KernelGateClient + 'static,
    H: PreGateHook + 'static,
{
    spawn_kernel_application_watcher_with_callback_and_leader(
        client,
        delivery_namespace,
        move || {
            let p = Arc::clone(&pipeline);
            async move {
                match p.recompute_all_open_pull_requests().await {
                    Ok(results) => {
                        let failed = results.iter().filter(|r| r.is_err()).count();
                        tracing::info!(
                            event = "kernel_app_sync_pr_recompute_complete",
                            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            total_open_prs = results.len(),
                            failed_prs = failed,
                        );
                        failed == 0
                    }
                    Err(err) => {
                        tracing::warn!(
                            event = "kernel_app_sync_pr_recompute_failed",
                            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            error_code = err.code(),
                            error_class = err.class().as_str(),
                            detail = %err,
                        );
                        false
                    }
                }
            }
        },
        leader_check,
        shutdown_rx,
    )
}

/// Generic testable `Application/kernel` watcher invoking `on_synced_healthy` on every transition
/// into `Synced` + `Healthy` (always active, no leadership gate).
#[must_use]
pub fn spawn_kernel_application_watcher_with_callback<F, Fut>(
    client: kube::Client,
    delivery_namespace: DnsLabel,
    on_synced_healthy: F,
    shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = bool> + Send + 'static,
{
    spawn_kernel_application_watcher_with_callback_and_leader(
        client,
        delivery_namespace,
        on_synced_healthy,
        None,
        shutdown_rx,
    )
}

/// Generic testable `Application/kernel` watcher invoking `on_synced_healthy` on every transition
/// into `Synced` + `Healthy`, optionally gated by Lease leadership (`leader_check`).
#[must_use]
pub fn spawn_kernel_application_watcher_with_callback_and_leader<F, Fut>(
    client: kube::Client,
    delivery_namespace: DnsLabel,
    on_synced_healthy: F,
    leader_check: Option<LeaderCheckFn>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = bool> + Send + 'static,
{
    tokio::spawn(async move {
        let gvk = GroupVersionKind::gvk(ARGOCD_GROUP, ARGOCD_VERSION, ARGOCD_APPLICATION_KIND);
        let mut ar = ApiResource::from_gvk(&gvk);
        ar.plural = ARGOCD_APPLICATION_PLURAL.to_owned();
        let api: Api<DynamicObject> =
            Api::namespaced_with(client, delivery_namespace.as_str(), &ar);
        let field_selector = format!("metadata.name={KERNEL_APPLICATION_NAME}");

        let mut tracker = KernelAppSyncTracker::default();
        let mut backoff = WATCH_INITIAL_BACKOFF;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            if !is_currently_leader(&leader_check) {
                // Standby replica: avoid opening idle watches or issuing concurrent PR status
                // writes; re-seed cleanly if this replica later acquires Lease leadership.
                tracker = KernelAppSyncTracker::default();
                backoff = WATCH_INITIAL_BACKOFF;
                if wait_or_shutdown(&mut shutdown_rx, STANDBY_POLL_INTERVAL).await {
                    break;
                }
                continue;
            }

            let list_params = ListParams::default().fields(&field_selector);
            let list_res = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = api.list(&list_params) => res,
            };

            let list = match list_res {
                Ok(l) => l,
                Err(err) => {
                    tracing::warn!(
                        event = "kernel_app_watch_list_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        namespace = %delivery_namespace,
                        detail = %err,
                    );
                    if wait_or_shutdown(&mut shutdown_rx, backoff).await {
                        break;
                    }
                    backoff = (backoff * 2).min(WATCH_MAX_BACKOFF);
                    continue;
                }
            };

            let current_obs = list
                .items
                .iter()
                .find(|item| item.metadata.name.as_deref() == Some(KERNEL_APPLICATION_NAME))
                .map(observe_kernel_application);
            if tracker.reconcile_list(current_obs) && is_currently_leader(&leader_check) {
                tracing::info!(
                    event = "kernel_app_synced_healthy_transition",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    namespace = %delivery_namespace,
                    source = "list_reconcile",
                );
                if run_recompute_with_retry(&on_synced_healthy, &leader_check, &mut shutdown_rx)
                    .await
                {
                    break;
                }
            }

            let rv = list.metadata.resource_version.unwrap_or_default();
            let watch_params = WatchParams::default().fields(&field_selector).timeout(290);

            let watch_res = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = api.watch(&watch_params, &rv) => res,
            };

            let stream = match watch_res {
                Ok(s) => s,
                Err(err) => {
                    tracing::warn!(
                        event = "kernel_app_watch_open_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        namespace = %delivery_namespace,
                        detail = %err,
                    );
                    if wait_or_shutdown(&mut shutdown_rx, backoff).await {
                        break;
                    }
                    backoff = (backoff * 2).min(WATCH_MAX_BACKOFF);
                    continue;
                }
            };
            tokio::pin!(stream);

            let watch_opened_at = Instant::now();
            let mut saw_healthy_event = false;
            let mut needs_backoff = false;

            loop {
                if !is_currently_leader(&leader_check) {
                    break;
                }

                let next_item = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            return;
                        }
                        continue;
                    }
                    item = next_stream_item(stream.as_mut()) => item,
                };

                match next_item {
                    Some(Ok(WatchEvent::Added(obj) | WatchEvent::Modified(obj))) => {
                        saw_healthy_event = true;
                        backoff = WATCH_INITIAL_BACKOFF;
                        if obj.metadata.name.as_deref() != Some(KERNEL_APPLICATION_NAME) {
                            continue;
                        }
                        let obs = observe_kernel_application(&obj);
                        if tracker.observe_update(obs) && is_currently_leader(&leader_check) {
                            tracing::info!(
                                event = "kernel_app_synced_healthy_transition",
                                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                                namespace = %delivery_namespace,
                                source = "watch_event",
                            );
                            if run_recompute_with_retry(
                                &on_synced_healthy,
                                &leader_check,
                                &mut shutdown_rx,
                            )
                            .await
                            {
                                return;
                            }
                        }
                    }
                    Some(Ok(WatchEvent::Deleted(obj))) => {
                        saw_healthy_event = true;
                        backoff = WATCH_INITIAL_BACKOFF;
                        if obj.metadata.name.as_deref() == Some(KERNEL_APPLICATION_NAME) {
                            tracker.observe_deleted();
                        }
                    }
                    Some(Ok(WatchEvent::Bookmark(_))) => {
                        saw_healthy_event = true;
                        backoff = WATCH_INITIAL_BACKOFF;
                    }
                    Some(Ok(WatchEvent::Error(status))) => {
                        tracing::warn!(
                            event = "kernel_app_watch_error_event",
                            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            namespace = %delivery_namespace,
                            status_code = status.code,
                            reason = %status.reason,
                        );
                        needs_backoff = true;
                        break;
                    }
                    Some(Err(err)) => {
                        tracing::warn!(
                            event = "kernel_app_watch_stream_error",
                            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            namespace = %delivery_namespace,
                            detail = %err,
                        );
                        needs_backoff = true;
                        break;
                    }
                    None => {
                        if !saw_healthy_event
                            && watch_opened_at.elapsed() < RAPID_WATCH_EOF_THRESHOLD
                        {
                            needs_backoff = true;
                        } else {
                            backoff = WATCH_INITIAL_BACKOFF;
                        }
                        break;
                    }
                }
            }

            if needs_backoff {
                if wait_or_shutdown(&mut shutdown_rx, backoff).await {
                    break;
                }
                backoff = (backoff * 2).min(WATCH_MAX_BACKOFF);
            }
        }
    })
}

fn is_currently_leader(leader_check: &Option<LeaderCheckFn>) -> bool {
    leader_check.as_ref().is_none_or(|check| check())
}

/// Invokes `on_synced_healthy` inside a shutdown-cancellable `select!` and retries with bounded
/// exponential backoff if recomputation fails transiently (e.g. brief Forgejo 503 right when
/// `Application/kernel` completes sync). Returns `true` if shutdown was signaled.
async fn run_recompute_with_retry<F, Fut>(
    on_synced_healthy: &F,
    leader_check: &Option<LeaderCheckFn>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> bool
where
    F: Fn() -> Fut,
    Fut: Future<Output = bool>,
{
    let mut retry_delay = WATCH_INITIAL_BACKOFF;
    for attempt in 0..=MAX_RECOMPUTE_RETRIES {
        if *shutdown_rx.borrow() {
            return true;
        }
        if !is_currently_leader(leader_check) {
            return false;
        }
        let ok = tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    return true;
                }
                false
            }
            succeeded = on_synced_healthy() => succeeded,
        };
        if ok || attempt == MAX_RECOMPUTE_RETRIES {
            return false;
        }
        if wait_or_shutdown(shutdown_rx, retry_delay).await {
            return true;
        }
        retry_delay = (retry_delay * 2).min(WATCH_MAX_BACKOFF);
    }
    false
}

async fn next_stream_item<S>(mut stream: Pin<&mut S>) -> Option<S::Item>
where
    S: Stream + ?Sized,
{
    poll_fn(|cx| stream.as_mut().poll_next(cx)).await
}

async fn wait_or_shutdown(shutdown_rx: &mut watch::Receiver<bool>, delay: Duration) -> bool {
    tokio::select! {
        biased;
        _ = shutdown_rx.changed() => *shutdown_rx.borrow(),
        () = tokio::time::sleep(delay) => *shutdown_rx.borrow(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn mock_app(
        sync_status: &str,
        health_status: &str,
        revisions: Option<Vec<&str>>,
    ) -> DynamicObject {
        let mut sync = json!({ "status": sync_status });
        if let Some(revs) = revisions {
            sync["revisions"] = json!(revs);
        }
        serde_json::from_value(json!({
            "apiVersion": "argoproj.io/v1alpha1",
            "kind": "Application",
            "metadata": { "name": "kernel", "namespace": "argocd-sys" },
            "status": {
                "sync": sync,
                "health": { "status": health_status }
            }
        }))
        .unwrap()
    }

    #[test]
    fn tracker_fires_on_health_recovery_and_revision_advance_without_spurious_duplicates() {
        let mut tracker = KernelAppSyncTracker::default();

        // Initial steady-state Synced+Healthy at rev A -> seeded quietly without storm.
        let initial =
            observe_kernel_application(&mock_app("Synced", "Healthy", Some(vec!["aaa", "0.1.0"])));
        assert!(!tracker.reconcile_list(Some(initial.clone())));

        // Benign refresh with identical Synced+Healthy + rev A -> no re-eval.
        assert!(!tracker.observe_update(initial));

        // Transition to Progressing -> no re-eval.
        let prog = observe_kernel_application(&mock_app(
            "Synced",
            "Progressing",
            Some(vec!["bbb", "0.1.0"]),
        ));
        assert!(!tracker.observe_update(prog));

        // Recovery to Synced+Healthy at rev B -> MUST trigger!
        let rev_b =
            observe_kernel_application(&mock_app("Synced", "Healthy", Some(vec!["bbb", "0.1.0"])));
        assert!(tracker.observe_update(rev_b.clone()));

        // Duplicate rev B Synced+Healthy -> no re-eval.
        assert!(!tracker.observe_update(rev_b));

        // Fast sync directly from Synced+Healthy rev B -> Synced+Healthy rev C -> MUST trigger!
        let rev_c =
            observe_kernel_application(&mock_app("Synced", "Healthy", Some(vec!["ccc", "0.1.0"])));
        assert!(tracker.observe_update(rev_c.clone()));

        // Degraded -> Healthy at same rev C -> MUST trigger!
        let degraded =
            observe_kernel_application(&mock_app("Synced", "Degraded", Some(vec!["ccc", "0.1.0"])));
        assert!(!tracker.observe_update(degraded));
        assert!(tracker.observe_update(rev_c));

        // Reconnect list seeing new rev D after watch EOF -> MUST trigger!
        let rev_d =
            observe_kernel_application(&mock_app("Synced", "Healthy", Some(vec!["ddd", "0.1.0"])));
        assert!(tracker.reconcile_list(Some(rev_d)));
    }
}
