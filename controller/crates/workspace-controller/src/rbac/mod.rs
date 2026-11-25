//! Virtual-cluster `workspace-members` RBAC reconciler and `W8` scope guard (`SPEC.md` §§4.4,
//! 4.5, 5.7; `W8`, `W15`).
//!
//! Feature: WS7
//!
//! Connects to awake (`active` / `draining`) virtual clusters via exported `vc-<name>-access`
//! kubeconfig Secrets (`U6`) and idempotently maintains `ClusterRole/workspace-members` and
//! `ClusterRoleBinding/workspace-members` — the controller's sole write inside any virtual
//! cluster (`W8`).

pub mod client_guard;
pub mod reconciler;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;

pub use client_guard::{
    CLUSTER_ROLE_BINDING_KIND, CLUSTER_ROLE_KIND, GROUP_SUBJECT_KIND, KUBECONFIG_SECRET_KEY,
    KubeVirtualClientFactory, KubeVirtualRbacStore, RBAC_API_GROUP, RbacError, ServerUrlPolicy,
    VIRTUAL_RBAC_FIELD_MANAGER, VirtualClientFactory, VirtualClusterAuth,
    VirtualClusterCredentials, VirtualClusterRbacStore, VirtualRbacGuard,
    WORKSPACE_MEMBERS_OBJECT_NAME, build_kube_config_from_credentials,
    extract_virtual_credentials_from_secret, parse_virtual_kubeconfig_yaml, validate_virtual_scope,
};
pub use reconciler::{
    DEFAULT_RBAC_ACCESS_POLL_INTERVAL, DEFAULT_RBAC_INITIAL_RETRY_BACKOFF,
    DEFAULT_RBAC_MAX_RETRY_BACKOFF, DEFAULT_RBAC_RESYNC_SECS, DEFAULT_RBAC_TRIGGER_BUFFER,
    KubeRbacStreamDiscovery, KubeSourceAccessSecretReader, MAX_GROUP_SCHEME_LEN,
    MAX_RBAC_RESYNC_SECS, MIN_RBAC_RESYNC_SECS, RbacAccessSeen, RbacObjectAction,
    RbacStreamDiscovery, RbacStreamSnapshot, RbacTrigger, SourceAccessSecretReader,
    VirtualRbacConfig, VirtualRbacOutcome, VirtualRbacPassReport, VirtualRbacReconciler,
    build_workspace_members_cluster_role, build_workspace_members_cluster_role_binding,
    parse_rbac_stream_namespace, seed_rbac_access, send_rbac_access_changes, validate_group_scheme,
    workspace_members_policy_rules, workspace_members_role_ref,
};

/// Spawns the leader-scoped Kubernetes virtual RBAC reconciler task.
///
/// Exits cleanly as soon as `shutdown_rx` signals `true` or closes (on `SIGTERM` or leadership
/// step-down).
#[must_use]
pub fn spawn_kube_virtual_rbac_reconciler(
    client: kube::Client,
    config: VirtualRbacConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let discovery = KubeRbacStreamDiscovery::new(client.clone(), config.clone());
    let secret_reader = KubeSourceAccessSecretReader::new(client);
    let factory = KubeVirtualClientFactory::new();

    tracing::info!(
        event = "rbac_reconciler_started",
        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        installation = %config.installation_name(),
        factory = %config.factory_name(),
        resync_secs = config.resync_interval().as_secs(),
        access_poll_secs = config.access_poll_interval().as_secs(),
    );

    let reconciler = VirtualRbacReconciler::new(config, discovery, secret_reader, factory);
    tokio::spawn(async move {
        reconciler.run(shutdown_rx).await;
    })
}
