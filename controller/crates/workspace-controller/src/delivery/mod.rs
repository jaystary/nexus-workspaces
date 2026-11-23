//! Delivery access reconciler for virtual-cluster registrations (`SPEC.md` §§4.4, 4.6, 7.3).
//!
//! Feature: WS5
//!
//! Coordinates reading exported virtual-cluster kubeconfig Secrets (`vc-<name>-access`) from
//! active/draining Stream host namespaces, maintaining owned Argo CD cluster Secrets inside
//! `installation.delivery.namespace`, renewing them on credential rotation, and removing them
//! whenever a Stream sleeps, detaches, loses exported access, or disappears (`W6`, `W18`, `W31`,
//! `W33`).

pub mod adapter;
pub mod argocd;
pub mod kube_store;
pub mod reconciler;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;

pub use adapter::{
    ARGOCD_SECRET_TYPE_CLUSTER_VALUE, ARGOCD_SECRET_TYPE_LABEL_KEY, ClusterAccess, ClusterAuth,
    DEFAULT_DELIVERY_POLL_SECS, DEFAULT_DELIVERY_RESYNC_SECS, DEFAULT_SECRET_NAME_PREFIX,
    DeliveryAccessMode, DeliveryAction, DeliveryAdapter, DeliveryConfig, DeliveryError,
    MANAGED_BY_VALUE, MAX_DELIVERY_RESYNC_SECS, MIN_DELIVERY_RESYNC_SECS, ReconcileOutcome,
    ReconcileReport,
};
pub use argocd::{
    ArgoCdDeliveryAdapter, KUBECONFIG_SECRET_KEY, build_desired_cluster_secret,
    canonicalize_std_base64, extract_cluster_access_from_secret, owned_label_selector,
    parse_kubeconfig_yaml, verify_owned_secret,
};
pub use kube_store::{
    DeliverySecretStore, KubeDeliveryStore, KubeStreamDiscovery, StreamDiscovery, StreamSnapshot,
    parse_stream_namespace,
};
pub use reconciler::{DeliveryEvent, DeliveryReconciler, run_change_detector};

/// Bounded channel capacity for coalescing delivery reconciliation trigger events *(Vorschlag)*.
const EVENT_CHANNEL_CAPACITY: usize = 128;

/// Spawns the leader-scoped Kubernetes delivery access reconciler and its change-detector task.
///
/// Both tasks exit cleanly as soon as `shutdown_rx` signals `true` or closes (on `SIGTERM` or
/// leadership step-down).
pub fn spawn_kube_delivery_reconciler(
    client: kube::Client,
    config: DeliveryConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, DeliveryError> {
    let delivery_ns = config.delivery_namespace().clone();
    let resync_interval = config.resync_interval();
    let poll_interval = config.poll_interval();

    let discovery = KubeStreamDiscovery::new(client.clone(), config.clone());
    let store = KubeDeliveryStore::new(client, delivery_ns);
    let adapter = ArgoCdDeliveryAdapter::new(config.clone(), store.clone())?;
    let reconciler =
        DeliveryReconciler::new(discovery.clone(), store.clone(), adapter, resync_interval);

    tracing::info!(
        event = "delivery_reconciler_started",
        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        delivery_namespace = %config.delivery_namespace(),
        installation = %config.installation_name(),
        resync_secs = resync_interval.as_secs(),
    );

    let (events_tx, events_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
    let detector_shutdown = shutdown_rx.clone();

    let handle = tokio::spawn(async move {
        let detector_task = tokio::spawn(run_change_detector(
            discovery,
            store,
            poll_interval,
            events_tx,
            detector_shutdown,
        ));
        reconciler.run(events_rx, shutdown_rx).await;
        detector_task.abort();
        let _ = detector_task.await;
    });

    Ok(handle)
}
