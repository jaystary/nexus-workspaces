//! Feature: WS7
//!
//! Offline `C` tests, planted-fault proofs, and opt-in live Kubernetes / vCluster integration
//! tests for WS7: virtual `workspace-members` RBAC reconciliation, sleeping/detached synced-pod
//! cleanup, controller RBAC `W37` verification, and read-only detached prune-status reporting
//! (`SPEC.md` §§4.4–4.6, 5.5 A7, 5.6, 5.7, 12 `W7`/`W8`/`W15`/`W33`/`W36`/`W37`, 14 Part 7).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test crate helpers and assertions"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use k8s_openapi::ByteString;
use k8s_openapi::api::authorization::v1::{
    ResourceAttributes, SubjectAccessReview, SubjectAccessReviewSpec,
};
use k8s_openapi::api::core::v1::{
    Container, ContainerState, ContainerStateRunning, ContainerStatus, Namespace,
    PersistentVolumeClaim, PersistentVolumeClaimSpec, Pod, PodSpec, PodStatus, Secret, Service,
    ServicePort, ServiceSpec, VolumeResourceRequirements,
};
use k8s_openapi::api::flowcontrol::v1::{
    FlowDistinguisherMethod, FlowSchema, FlowSchemaSpec, PriorityLevelConfigurationReference,
};
use k8s_openapi::api::rbac::v1::{
    AggregationRule, ClusterRole, ClusterRoleBinding, PolicyRule, RoleRef, Subject,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{
    LabelSelector, ObjectMeta, OwnerReference, Time,
};
use k8s_openapi::jiff::Timestamp;
use tracing_subscriber::fmt::MakeWriter;
use workspace_controller::lifecycle::{
    DEFAULT_CONTROL_PLANE_REQUEUE_SECS, DEFAULT_LIFECYCLE_RESYNC_SECS,
    DEFAULT_POD_GRACE_PERIOD_SECS, DeletePodOutcome, DetachedPruneInspection,
    DetachedPruneInspector, DetachedPruneReporter, HostCleanupStore, KubeDetachedPruneInspector,
    KubeHostCleanupStore, KubeLifecycleStreamDiscovery, LifecycleConfig, LifecycleError,
    LifecycleStreamDiscovery, LifecycleStreamSnapshot, MAX_POD_GRACE_PERIOD_SECS,
    MIN_POD_GRACE_PERIOD_SECS, ObjectRef, PodCleanupOutcome, PodCleanupReconciler,
    UNVERIFIED_CHECK_GATEWAY_SETTINGS, UNVERIFIED_CHECK_IDENTITY_REGISTRATION,
    VCLUSTER_MANAGED_BY_LABEL_KEY, VCLUSTER_NAMESPACE_LABEL_KEY, agentgateway_stream_resources,
    is_active_control_plane_pod, is_synced_workload_pod, parse_lifecycle_stream_namespace,
    spec_controller_rbac, verify_controller_rbac_spec_w37, verify_rbac_rules_w37,
};
use workspace_controller::logging::build_json_subscriber;
use workspace_controller::rbac::{
    CLUSTER_ROLE_BINDING_KIND, CLUSTER_ROLE_KIND, DEFAULT_RBAC_RESYNC_SECS, GROUP_SUBJECT_KIND,
    KUBECONFIG_SECRET_KEY, KubeVirtualClientFactory, RBAC_API_GROUP, RbacError, RbacObjectAction,
    RbacStreamDiscovery, RbacStreamSnapshot, RbacTrigger, ServerUrlPolicy,
    SourceAccessSecretReader, VIRTUAL_RBAC_FIELD_MANAGER, VirtualClientFactory,
    VirtualClusterCredentials, VirtualClusterRbacStore, VirtualRbacConfig, VirtualRbacGuard,
    VirtualRbacOutcome, VirtualRbacReconciler, WORKSPACE_MEMBERS_OBJECT_NAME,
    build_workspace_members_cluster_role, build_workspace_members_cluster_role_binding,
    extract_virtual_credentials_from_secret, parse_rbac_stream_namespace,
    parse_virtual_kubeconfig_yaml, seed_rbac_access, send_rbac_access_changes,
    workspace_members_policy_rules, workspace_members_role_ref,
};
use workspace_model::config::{ControllerConfig, LogLevel};
use workspace_model::domain::{AccessMode, DnsLabel, Lifecycle, StreamName};
use workspace_model::error::ErrorClass;

// Synthetic RFC 4648 base64 fixtures (plain ASCII test labels, zero private-key headers).
const CA_V1_B64: &str = "U1lOVEhFVElDLUNBLUNFUlQtVjE=";
const CERT_V1_B64: &str = "U1lOVEhFVElDLUNMSUVOVC1DRVJULVYx";
const KEY_V1_B64: &str = "U1lOVEhFVElDLUNMSUVOVC1LRVktVjE=";
const TOKEN_SENTINEL: &str = "synthetic-virtual-token-987654321";

#[derive(Clone, Default)]
struct LogCapture {
    buf: Arc<Mutex<Vec<u8>>>,
}

impl LogCapture {
    fn lines(&self) -> Vec<serde_json::Value> {
        let bytes = self.buf.lock().unwrap().clone();
        let text = String::from_utf8(bytes).expect("JSON logs must be valid UTF-8");
        text.lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("every log line must be valid JSON"))
            .collect()
    }

    fn raw(&self) -> String {
        String::from_utf8(self.buf.lock().unwrap().clone()).unwrap()
    }
}

struct CaptureWriter(Arc<Mutex<Vec<u8>>>);

impl Write for CaptureWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogCapture {
    type Writer = CaptureWriter;

    fn make_writer(&'a self) -> Self::Writer {
        CaptureWriter(Arc::clone(&self.buf))
    }
}

fn make_mtls_kubeconfig(stream: &str, ca_b64: &str, cert_b64: &str, key_b64: &str) -> String {
    format!(
        r#"apiVersion: v1
kind: Config
current-context: vc-{stream}
clusters:
  - name: vc-{stream}
    cluster:
      server: https://vc-{stream}.stream-{stream}.svc:443
      certificate-authority-data: {ca_b64}
contexts:
  - name: vc-{stream}
    context:
      cluster: vc-{stream}
      user: vc-{stream}
users:
  - name: vc-{stream}
    user:
      client-certificate-data: {cert_b64}
      client-key-data: {key_b64}
"#
    )
}

fn make_access_secret(namespace: &str, stream: &str, kubeconfig_yaml: &str) -> Secret {
    Secret {
        metadata: ObjectMeta {
            name: Some(format!("vc-{stream}-access")),
            namespace: Some(namespace.to_owned()),
            resource_version: Some("1".to_owned()),
            ..ObjectMeta::default()
        },
        type_: Some("Opaque".to_owned()),
        data: Some(BTreeMap::from([(
            KUBECONFIG_SECRET_KEY.to_owned(),
            ByteString(kubeconfig_yaml.as_bytes().to_vec()),
        )])),
        ..Secret::default()
    }
}

fn make_rbac_config(
    installation: &str,
    factory: &str,
    label_prefix: &str,
    group_scheme: &str,
) -> VirtualRbacConfig {
    VirtualRbacConfig::new(
        DnsLabel::parse(installation, "installationName").unwrap(),
        DnsLabel::parse(factory, "factory").unwrap(),
        label_prefix,
        group_scheme,
        Duration::from_secs(DEFAULT_RBAC_RESYNC_SECS),
    )
    .unwrap()
}

fn make_lifecycle_config(
    installation: &str,
    label_prefix: &str,
    delivery_ns: &str,
    grace_secs: u32,
) -> LifecycleConfig {
    LifecycleConfig::new(
        DnsLabel::parse(installation, "installationName").unwrap(),
        label_prefix,
        DnsLabel::parse(delivery_ns, "deliveryNamespace").unwrap(),
        grace_secs,
        Duration::from_secs(DEFAULT_LIFECYCLE_RESYNC_SECS),
        Duration::from_secs(DEFAULT_CONTROL_PLANE_REQUEUE_SECS),
    )
    .unwrap()
}

// ---------------------------------------------------------------------------
// In-memory fakes for Virtual RBAC (`C` tests)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct FakeVirtualClusterState {
    cluster_roles: BTreeMap<String, ClusterRole>,
    cluster_role_bindings: BTreeMap<String, ClusterRoleBinding>,
    role_apply_calls: usize,
    binding_apply_calls: usize,
    clear_agg_rule_calls: usize,
    all_touched_targets: Vec<(String, String)>,
}

#[derive(Clone, Default)]
struct FakeVirtualRbacStore {
    state: Arc<Mutex<FakeVirtualClusterState>>,
}

impl FakeVirtualRbacStore {
    fn get_role_raw(&self, name: &str) -> Option<ClusterRole> {
        self.state.lock().unwrap().cluster_roles.get(name).cloned()
    }

    fn get_binding_raw(&self, name: &str) -> Option<ClusterRoleBinding> {
        self.state
            .lock()
            .unwrap()
            .cluster_role_bindings
            .get(name)
            .cloned()
    }

    fn put_role_raw(&self, role: ClusterRole) {
        let name = role.metadata.name.clone().unwrap();
        self.state.lock().unwrap().cluster_roles.insert(name, role);
    }

    fn put_binding_raw(&self, binding: ClusterRoleBinding) {
        let name = binding.metadata.name.clone().unwrap();
        self.state
            .lock()
            .unwrap()
            .cluster_role_bindings
            .insert(name, binding);
    }

    fn role_apply_calls(&self) -> usize {
        self.state.lock().unwrap().role_apply_calls
    }

    fn binding_apply_calls(&self) -> usize {
        self.state.lock().unwrap().binding_apply_calls
    }

    fn clear_agg_rule_calls(&self) -> usize {
        self.state.lock().unwrap().clear_agg_rule_calls
    }

    fn touched_targets(&self) -> Vec<(String, String)> {
        self.state.lock().unwrap().all_touched_targets.clone()
    }
}

impl VirtualClusterRbacStore for FakeVirtualRbacStore {
    async fn get_cluster_role(&self, name: &str) -> Result<Option<ClusterRole>, RbacError> {
        let mut st = self.state.lock().unwrap();
        st.all_touched_targets
            .push((CLUSTER_ROLE_KIND.to_owned(), name.to_owned()));
        Ok(st.cluster_roles.get(name).cloned())
    }

    async fn apply_cluster_role(
        &self,
        name: &str,
        role: &ClusterRole,
        clear_aggregation_rule: bool,
    ) -> Result<ClusterRole, RbacError> {
        let mut st = self.state.lock().unwrap();
        st.role_apply_calls += 1;
        if clear_aggregation_rule {
            st.clear_agg_rule_calls += 1;
        }
        st.all_touched_targets
            .push((CLUSTER_ROLE_KIND.to_owned(), name.to_owned()));
        let mut stored = role.clone();
        if clear_aggregation_rule {
            stored.aggregation_rule = None;
        }
        st.cluster_roles.insert(name.to_owned(), stored.clone());
        Ok(stored)
    }

    async fn get_cluster_role_binding(
        &self,
        name: &str,
    ) -> Result<Option<ClusterRoleBinding>, RbacError> {
        let mut st = self.state.lock().unwrap();
        st.all_touched_targets
            .push((CLUSTER_ROLE_BINDING_KIND.to_owned(), name.to_owned()));
        Ok(st.cluster_role_bindings.get(name).cloned())
    }

    async fn apply_cluster_role_binding(
        &self,
        name: &str,
        binding: &ClusterRoleBinding,
    ) -> Result<ClusterRoleBinding, RbacError> {
        let mut st = self.state.lock().unwrap();
        // Simulate real Kubernetes API server immutability of `ClusterRoleBinding.roleRef` (422).
        if let Some(existing) = st.cluster_role_bindings.get(name)
            && existing.role_ref != binding.role_ref
        {
            return Err(RbacError::StoreRejected {
                operation: "apply_virtual_cluster_role_binding",
                status_code: 422,
                reason: "Invalid: roleRef is immutable".to_owned(),
            });
        }
        st.binding_apply_calls += 1;
        st.all_touched_targets
            .push((CLUSTER_ROLE_BINDING_KIND.to_owned(), name.to_owned()));
        let mut stored = binding.clone();
        if let Some(existing) = st.cluster_role_bindings.get(name) {
            stored.metadata.uid = existing.metadata.uid.clone();
        } else if stored.metadata.uid.is_none() {
            stored.metadata.uid = Some(format!("uid-crb-{name}"));
        }
        st.cluster_role_bindings
            .insert(name.to_owned(), stored.clone());
        Ok(stored)
    }
}

type ConnectBarrier = (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);

#[derive(Clone, Default)]
struct FakeHostForRbac {
    streams: Arc<Mutex<BTreeMap<StreamName, RbacStreamSnapshot>>>,
    secrets: Arc<Mutex<BTreeMap<(String, String), Secret>>>,
    control_plane_states: Arc<Mutex<BTreeMap<StreamName, String>>>,
    observe_errors: Arc<Mutex<BTreeMap<StreamName, RbacError>>>,
    list_errors: Arc<Mutex<std::collections::VecDeque<Option<RbacError>>>>,
    secret_read_errors: Arc<Mutex<BTreeMap<StreamName, (usize, RbacError)>>>,
    connect_errors: Arc<Mutex<BTreeMap<StreamName, (usize, RbacError)>>>,
    virtual_stores: Arc<Mutex<BTreeMap<StreamName, FakeVirtualRbacStore>>>,
    list_calls: Arc<Mutex<usize>>,
    observe_calls: Arc<Mutex<usize>>,
    connect_calls: Arc<Mutex<usize>>,
    per_stream_connect_calls: Arc<Mutex<BTreeMap<StreamName, usize>>>,
    /// Optional barrier pair `(entered_tx, release_rx)` for testing mid-flight cancellation in
    /// `connect`.
    connect_barrier: Arc<Mutex<Option<ConnectBarrier>>>,
}

impl FakeHostForRbac {
    fn set_stream(&self, name: &str, lifecycle: Lifecycle, access: AccessMode) -> StreamName {
        let stream = StreamName::parse(name).unwrap();
        let snap = RbacStreamSnapshot {
            name: stream.clone(),
            namespace: stream.namespace(),
            lifecycle,
            access,
        };
        self.streams.lock().unwrap().insert(stream.clone(), snap);
        stream
    }

    fn remove_stream(&self, stream: &StreamName) {
        self.streams.lock().unwrap().remove(stream);
    }

    fn put_access_secret(&self, stream: &StreamName, yaml: &str) {
        self.put_access_secret_with_rv(stream, yaml, "1");
    }

    fn put_access_secret_with_rv(&self, stream: &StreamName, yaml: &str, rv: &str) {
        let ns = stream.namespace();
        let secret_name = VirtualRbacConfig::source_access_secret_name(stream);
        let mut secret = make_access_secret(&ns, stream.as_str(), yaml);
        secret.metadata.resource_version = Some(rv.to_owned());
        self.secrets
            .lock()
            .unwrap()
            .insert((ns, secret_name), secret);
    }

    fn set_control_plane_state(&self, stream: &StreamName, state: &str) {
        self.control_plane_states
            .lock()
            .unwrap()
            .insert(stream.clone(), state.to_owned());
    }

    fn set_observe_error(&self, stream: &StreamName, err: Option<RbacError>) {
        let mut map = self.observe_errors.lock().unwrap();
        match err {
            Some(e) => {
                map.insert(stream.clone(), e);
            }
            None => {
                map.remove(stream);
            }
        }
    }

    fn push_list_outcome(&self, err: Option<RbacError>) {
        self.list_errors.lock().unwrap().push_back(err);
    }

    fn set_secret_read_failures(&self, stream: &StreamName, count: usize, err: RbacError) {
        let mut map = self.secret_read_errors.lock().unwrap();
        if count == 0 {
            map.remove(stream);
        } else {
            map.insert(stream.clone(), (count, err));
        }
    }

    fn set_connect_failures(&self, stream: &StreamName, count: usize, err: RbacError) {
        let mut map = self.connect_errors.lock().unwrap();
        if count == 0 {
            map.remove(stream);
        } else {
            map.insert(stream.clone(), (count, err));
        }
    }

    fn set_connect_barrier(
        &self,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    ) {
        *self.connect_barrier.lock().unwrap() = Some((entered, release));
    }

    fn clear_virtual_store(&self, stream: &StreamName) {
        self.virtual_stores
            .lock()
            .unwrap()
            .insert(stream.clone(), FakeVirtualRbacStore::default());
    }

    fn virtual_store(&self, stream: &StreamName) -> FakeVirtualRbacStore {
        self.virtual_stores
            .lock()
            .unwrap()
            .entry(stream.clone())
            .or_default()
            .clone()
    }

    fn list_calls(&self) -> usize {
        *self.list_calls.lock().unwrap()
    }

    fn observe_calls(&self) -> usize {
        *self.observe_calls.lock().unwrap()
    }

    fn connect_calls(&self) -> usize {
        *self.connect_calls.lock().unwrap()
    }

    fn connect_calls_for(&self, stream: &StreamName) -> usize {
        self.per_stream_connect_calls
            .lock()
            .unwrap()
            .get(stream)
            .copied()
            .unwrap_or(0)
    }
}

impl RbacStreamDiscovery for FakeHostForRbac {
    async fn list_streams(&self) -> Result<Vec<RbacStreamSnapshot>, RbacError> {
        *self.list_calls.lock().unwrap() += 1;
        if let Some(Some(err)) = self.list_errors.lock().unwrap().pop_front() {
            return Err(err);
        }
        Ok(self.streams.lock().unwrap().values().cloned().collect())
    }

    async fn get_stream(
        &self,
        stream: &StreamName,
    ) -> Result<Option<RbacStreamSnapshot>, RbacError> {
        Ok(self.streams.lock().unwrap().get(stream).cloned())
    }

    async fn observe_access(
        &self,
        snapshots: &[RbacStreamSnapshot],
    ) -> BTreeMap<StreamName, Result<Option<String>, RbacError>> {
        *self.observe_calls.lock().unwrap() += 1;
        let secrets = self.secrets.lock().unwrap();
        let cp_states = self.control_plane_states.lock().unwrap();
        let errs = self.observe_errors.lock().unwrap();
        let mut out = BTreeMap::new();
        for snap in snapshots {
            if !matches!(snap.lifecycle, Lifecycle::Active | Lifecycle::Draining) {
                continue;
            }
            if let Some(err) = errs.get(&snap.name) {
                out.insert(snap.name.clone(), Err(err.clone()));
                continue;
            }
            let secret_name = VirtualRbacConfig::source_access_secret_name(&snap.name);
            let rev = secrets
                .get(&(snap.namespace.clone(), secret_name))
                .and_then(|s| s.metadata.resource_version.as_deref())
                .map(|rv| {
                    let cp = cp_states.get(&snap.name).map_or("", String::as_str);
                    format!("{rv}/{cp}")
                });
            out.insert(snap.name.clone(), Ok(rev));
        }
        out
    }
}

impl SourceAccessSecretReader for FakeHostForRbac {
    async fn get_source_access_secret(
        &self,
        source_namespace: &str,
        secret_name: &str,
    ) -> Result<Option<Secret>, RbacError> {
        if let Some(raw_stream) = source_namespace.strip_prefix("stream-")
            && let Ok(stream) = StreamName::parse(raw_stream)
        {
            let maybe_err = {
                let mut errs = self.secret_read_errors.lock().unwrap();
                if let Some((remaining, err)) = errs.get_mut(&stream) {
                    let err_cloned = err.clone();
                    if *remaining <= 1 {
                        errs.remove(&stream);
                    } else if *remaining != usize::MAX {
                        *remaining -= 1;
                    }
                    Some(err_cloned)
                } else {
                    None
                }
            };
            if let Some(err) = maybe_err {
                return Err(err);
            }
        }
        Ok(self
            .secrets
            .lock()
            .unwrap()
            .get(&(source_namespace.to_owned(), secret_name.to_owned()))
            .cloned())
    }
}

impl VirtualClientFactory for FakeHostForRbac {
    type Store = FakeVirtualRbacStore;

    async fn connect(
        &self,
        creds: &VirtualClusterCredentials,
    ) -> Result<VirtualRbacGuard<Self::Store>, RbacError> {
        *self.connect_calls.lock().unwrap() += 1;
        *self
            .per_stream_connect_calls
            .lock()
            .unwrap()
            .entry(creds.stream.clone())
            .or_default() += 1;
        let barrier = self.connect_barrier.lock().unwrap().clone();
        if let Some((entered, release)) = barrier {
            entered.notify_waiters();
            release.notified().await;
        }
        let maybe_err = {
            let mut errs = self.connect_errors.lock().unwrap();
            if let Some((remaining, err)) = errs.get_mut(&creds.stream) {
                let err_cloned = err.clone();
                if *remaining <= 1 {
                    errs.remove(&creds.stream);
                } else if *remaining != usize::MAX {
                    *remaining -= 1;
                }
                Some(err_cloned)
            } else {
                None
            }
        };
        if let Some(err) = maybe_err {
            return Err(err);
        }
        let store = self.virtual_store(&creds.stream);
        Ok(VirtualRbacGuard::new(store))
    }
}

// ---------------------------------------------------------------------------
// In-memory fakes for Lifecycle Pod Cleanup & Detached Prune Reporter (`C`)
// ---------------------------------------------------------------------------

type DeletedPodRecord = (String, String, u32, Option<String>);

#[derive(Clone, Default)]
struct FakeLifecycleHost {
    streams: Arc<Mutex<BTreeMap<StreamName, LifecycleStreamSnapshot>>>,
    pods: Arc<Mutex<BTreeMap<String, Vec<Pod>>>>,
    deleted_pods: Arc<Mutex<Vec<DeletedPodRecord>>>,
    /// Immutable host resources (PVCs, Services, Secrets, Namespaces) tracked to prove zero
    /// deletion or mutation during cleanup (`W37`).
    protected_objects: Arc<Mutex<BTreeSet<(String, String, String)>>>,
    /// Optional scripted per-pod error/precondition outcomes for failure-injection testing.
    delete_overrides: Arc<Mutex<BTreeMap<String, Result<DeletePodOutcome, LifecycleError>>>>,
    /// Optional hook mutating a Stream's lifecycle immediately after `list_pods` (TOCTOU wake test).
    wake_on_list_stream: Arc<Mutex<Option<StreamName>>>,
    remaining_detached_objects: Arc<Mutex<BTreeMap<StreamName, Vec<ObjectRef>>>>,
    unverified_detached_checks: Arc<Mutex<BTreeMap<StreamName, Vec<String>>>>,
    inspector_error: Arc<Mutex<Option<LifecycleError>>>,
}

impl FakeLifecycleHost {
    fn set_stream(&self, name: &str, lifecycle: Lifecycle) -> StreamName {
        let stream = StreamName::parse(name).unwrap();
        let snap = LifecycleStreamSnapshot {
            name: stream.clone(),
            namespace: stream.namespace(),
            lifecycle,
        };
        self.streams.lock().unwrap().insert(stream.clone(), snap);
        self.protected_objects.lock().unwrap().insert((
            "Namespace".to_owned(),
            String::new(),
            stream.namespace(),
        ));
        stream
    }

    fn set_pods(&self, namespace: &str, pods: Vec<Pod>) {
        self.pods.lock().unwrap().insert(namespace.to_owned(), pods);
    }

    fn set_delete_override(
        &self,
        pod_name: &str,
        outcome: Result<DeletePodOutcome, LifecycleError>,
    ) {
        self.delete_overrides
            .lock()
            .unwrap()
            .insert(pod_name.to_owned(), outcome);
    }

    fn wake_stream_on_next_list_pods(&self, stream: StreamName) {
        *self.wake_on_list_stream.lock().unwrap() = Some(stream);
    }

    fn add_protected(&self, kind: &str, namespace: &str, name: &str) {
        self.protected_objects.lock().unwrap().insert((
            kind.to_owned(),
            namespace.to_owned(),
            name.to_owned(),
        ));
    }

    fn protected_snapshot(&self) -> BTreeSet<(String, String, String)> {
        self.protected_objects.lock().unwrap().clone()
    }

    fn remaining_pod_names(&self, namespace: &str) -> Vec<String> {
        let mut names: Vec<String> = self
            .pods
            .lock()
            .unwrap()
            .get(namespace)
            .into_iter()
            .flatten()
            .filter_map(|p| p.metadata.name.clone())
            .collect();
        names.sort();
        names
    }

    fn deleted_pod_records(&self) -> Vec<DeletedPodRecord> {
        self.deleted_pods.lock().unwrap().clone()
    }

    fn set_remaining_detached(&self, stream: &StreamName, objs: Vec<ObjectRef>) {
        self.remaining_detached_objects
            .lock()
            .unwrap()
            .insert(stream.clone(), objs);
    }

    fn set_unverified_detached(&self, stream: &StreamName, checks: Vec<String>) {
        self.unverified_detached_checks
            .lock()
            .unwrap()
            .insert(stream.clone(), checks);
    }

    fn set_inspector_error(&self, err: Option<LifecycleError>) {
        *self.inspector_error.lock().unwrap() = err;
    }
}

impl LifecycleStreamDiscovery for FakeLifecycleHost {
    async fn list_streams(&self) -> Result<Vec<LifecycleStreamSnapshot>, LifecycleError> {
        Ok(self.streams.lock().unwrap().values().cloned().collect())
    }

    async fn get_stream(
        &self,
        stream: &StreamName,
    ) -> Result<Option<LifecycleStreamSnapshot>, LifecycleError> {
        Ok(self.streams.lock().unwrap().get(stream).cloned())
    }
}

impl HostCleanupStore for FakeLifecycleHost {
    async fn list_pods(&self, namespace: &str) -> Result<Vec<Pod>, LifecycleError> {
        let pods = self
            .pods
            .lock()
            .unwrap()
            .get(namespace)
            .cloned()
            .unwrap_or_default();

        // Simulate concurrent wake transition right after pods are listed (TOCTOU test).
        if let Some(stream_to_wake) = self.wake_on_list_stream.lock().unwrap().take()
            && stream_to_wake.namespace() == namespace
            && let Some(snap) = self.streams.lock().unwrap().get_mut(&stream_to_wake)
        {
            snap.lifecycle = Lifecycle::Active;
        }

        Ok(pods)
    }

    async fn delete_pod(
        &self,
        namespace: &str,
        pod_name: &str,
        grace_period_seconds: u32,
        expected_uid: Option<&str>,
    ) -> Result<DeletePodOutcome, LifecycleError> {
        if !(MIN_POD_GRACE_PERIOD_SECS..=MAX_POD_GRACE_PERIOD_SECS).contains(&grace_period_seconds)
        {
            return Err(LifecycleError::GracePeriodOutOfBounds {
                requested: grace_period_seconds,
                min: MIN_POD_GRACE_PERIOD_SECS,
                max: MAX_POD_GRACE_PERIOD_SECS,
            });
        }

        // Live safety oracle embedded directly in the store: ANY attempt to delete a pod while an
        // active control-plane pod exists in `namespace` fails immediately with a violation error!
        if let Some(raw_stream) = namespace.strip_prefix("stream-")
            && let Ok(stream) = StreamName::parse(raw_stream)
        {
            let has_active_cp = self
                .pods
                .lock()
                .unwrap()
                .get(namespace)
                .into_iter()
                .flatten()
                .any(|pod| is_active_control_plane_pod(&stream, pod));
            if has_active_cp {
                return Err(LifecycleError::ScopeViolation {
                    namespace: namespace.to_owned(),
                    reason: "refused pod deletion while active control-plane pod is running",
                });
            }
        }

        if let Some(override_res) = self.delete_overrides.lock().unwrap().remove(pod_name) {
            return override_res;
        }

        let mut pods_map = self.pods.lock().unwrap();
        let Some(ns_pods) = pods_map.get_mut(namespace) else {
            return Ok(DeletePodOutcome::NotFound);
        };

        let target_idx = ns_pods
            .iter()
            .position(|pod| pod.metadata.name.as_deref() == Some(pod_name));
        let Some(idx) = target_idx else {
            return Ok(DeletePodOutcome::NotFound);
        };

        if let Some(req_uid) = expected_uid
            && ns_pods[idx].metadata.uid.as_deref() != Some(req_uid)
        {
            return Ok(DeletePodOutcome::PreconditionMismatch);
        }

        ns_pods.remove(idx);
        self.deleted_pods.lock().unwrap().push((
            namespace.to_owned(),
            pod_name.to_owned(),
            grace_period_seconds,
            expected_uid.map(str::to_owned),
        ));
        Ok(DeletePodOutcome::Deleted)
    }
}

impl DetachedPruneInspector for FakeLifecycleHost {
    async fn inspect_stream(
        &self,
        stream: &StreamName,
    ) -> Result<DetachedPruneInspection, LifecycleError> {
        if let Some(err) = self.inspector_error.lock().unwrap().clone() {
            return Err(err);
        }
        Ok(DetachedPruneInspection {
            remaining_objects: self
                .remaining_detached_objects
                .lock()
                .unwrap()
                .get(stream)
                .cloned()
                .unwrap_or_default(),
            unverified_checks: self
                .unverified_detached_checks
                .lock()
                .unwrap()
                .get(stream)
                .cloned()
                .unwrap_or_default(),
        })
    }
}

fn make_synced_pod(
    stream: &str,
    pod_name: &str,
    uid: &str,
    terminating: bool,
    spec_grace_secs: Option<i64>,
) -> Pod {
    Pod {
        metadata: ObjectMeta {
            name: Some(pod_name.to_owned()),
            namespace: Some(format!("stream-{stream}")),
            uid: Some(uid.to_owned()),
            deletion_timestamp: terminating.then(|| Time(Timestamp::now())),
            labels: Some(BTreeMap::from([
                (
                    VCLUSTER_MANAGED_BY_LABEL_KEY.to_owned(),
                    format!("vc-{stream}"),
                ),
                (
                    VCLUSTER_NAMESPACE_LABEL_KEY.to_owned(),
                    "default".to_owned(),
                ),
            ])),
            ..ObjectMeta::default()
        },
        spec: spec_grace_secs.map(|secs| PodSpec {
            termination_grace_period_seconds: Some(secs),
            ..PodSpec::default()
        }),
        status: Some(PodStatus {
            phase: Some("Running".to_owned()),
            ..PodStatus::default()
        }),
    }
}

fn make_control_plane_pod(
    stream: &str,
    phase: &str,
    terminating: bool,
    container_running: bool,
) -> Pod {
    let container_statuses = container_running.then(|| {
        vec![ContainerStatus {
            name: "syncer".to_owned(),
            state: Some(ContainerState {
                running: Some(ContainerStateRunning::default()),
                ..ContainerState::default()
            }),
            ..ContainerStatus::default()
        }]
    });
    Pod {
        metadata: ObjectMeta {
            name: Some(format!("vc-{stream}-0")),
            namespace: Some(format!("stream-{stream}")),
            uid: Some(format!("uid-cp-{stream}-0")),
            deletion_timestamp: terminating.then(|| Time(Timestamp::now())),
            labels: Some(BTreeMap::from([
                ("app".to_owned(), "vcluster".to_owned()),
                ("release".to_owned(), format!("vc-{stream}")),
            ])),
            owner_references: Some(vec![OwnerReference {
                api_version: "apps/v1".to_owned(),
                kind: "StatefulSet".to_owned(),
                name: format!("vc-{stream}"),
                uid: format!("uid-sts-{stream}"),
                ..OwnerReference::default()
            }]),
            ..ObjectMeta::default()
        },
        status: Some(PodStatus {
            phase: Some(phase.to_owned()),
            container_statuses,
            ..PodStatus::default()
        }),
        ..Pod::default()
    }
}

// ===========================================================================
// 1. Virtual RBAC Reconciler Tests (`W8`, `W15`, `W7`)
// ===========================================================================

#[tokio::test]
async fn rbac_reconciles_gitops_view_idempotently_and_repairs_drifted_rules_and_subjects() {
    let cfg = make_rbac_config(
        "kestrel-inst",
        "kestrel-fac",
        "ws.kestrel.example",
        "/{factory}/{stream}/{role}",
    );
    let host = FakeHostForRbac::default();
    let stream = host.set_stream("harbor", Lifecycle::Active, AccessMode::Gitops);
    host.put_access_secret(
        &stream,
        &make_mtls_kubeconfig("harbor", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );

    let reconciler =
        VirtualRbacReconciler::new(cfg.clone(), host.clone(), host.clone(), host.clone());

    let first = reconciler.reconcile_stream(&stream).await.unwrap();
    assert_eq!(
        first,
        VirtualRbacOutcome::Reconciled {
            stream: stream.clone(),
            access: AccessMode::Gitops,
            role_action: RbacObjectAction::Created,
            binding_action: RbacObjectAction::Created,
        }
    );

    let vstore = host.virtual_store(&stream);
    let role = vstore.get_role_raw(WORKSPACE_MEMBERS_OBJECT_NAME).unwrap();
    assert!(role.aggregation_rule.is_none());
    assert_eq!(
        role.rules,
        Some(workspace_members_policy_rules(AccessMode::Gitops))
    );

    // Explicitly prove gitops view excludes `secrets` and all write verbs.
    for rule in role.rules.as_ref().unwrap() {
        for verb in &rule.verbs {
            assert!(matches!(verb.as_str(), "get" | "list" | "watch"));
        }
        for res in rule.resources.as_deref().unwrap_or(&[]) {
            assert_ne!(res, "secrets");
            assert_ne!(res, "*");
        }
    }

    let binding = vstore
        .get_binding_raw(WORKSPACE_MEMBERS_OBJECT_NAME)
        .unwrap();
    let original_binding_uid = binding.metadata.uid.clone().unwrap();
    assert_eq!(binding.role_ref, workspace_members_role_ref());
    assert_eq!(
        binding.subjects,
        Some(vec![Subject {
            api_group: Some(RBAC_API_GROUP.to_owned()),
            kind: GROUP_SUBJECT_KIND.to_owned(),
            name: "/kestrel-fac/harbor/gitops".to_owned(),
            namespace: None,
        }])
    );

    // Second reconcile unchanged -> zero writes (`Noop` on both).
    let second = reconciler.reconcile_stream(&stream).await.unwrap();
    assert_eq!(
        second,
        VirtualRbacOutcome::Reconciled {
            stream: stream.clone(),
            access: AccessMode::Gitops,
            role_action: RbacObjectAction::Noop,
            binding_action: RbacObjectAction::Noop,
        }
    );
    assert_eq!(vstore.role_apply_calls(), 1);
    assert_eq!(vstore.binding_apply_calls(), 1);

    // Deliberately drift ClusterRole/workspace-members: add `secrets` + `delete` verb + rogue aggregationRule.
    let mut drifted_role = role.clone();
    drifted_role.rules.as_mut().unwrap().push(PolicyRule {
        api_groups: Some(vec![String::new()]),
        resources: Some(vec!["secrets".to_owned()]),
        verbs: vec!["get".to_owned(), "delete".to_owned()],
        ..PolicyRule::default()
    });
    drifted_role.aggregation_rule = Some(AggregationRule {
        cluster_role_selectors: Some(vec![LabelSelector::default()]),
    });
    vstore.put_role_raw(drifted_role);

    let repaired_role = reconciler.reconcile_stream(&stream).await.unwrap();
    assert_eq!(
        repaired_role,
        VirtualRbacOutcome::Reconciled {
            stream: stream.clone(),
            access: AccessMode::Gitops,
            role_action: RbacObjectAction::Updated,
            binding_action: RbacObjectAction::Noop,
        }
    );
    assert_eq!(vstore.clear_agg_rule_calls(), 1);
    let restored_role = vstore.get_role_raw(WORKSPACE_MEMBERS_OBJECT_NAME).unwrap();
    assert!(restored_role.aggregation_rule.is_none());
    assert_eq!(
        restored_role.rules,
        Some(workspace_members_policy_rules(AccessMode::Gitops))
    );

    // Deliberately drift ClusterRoleBinding subjects (injecting rogue group).
    let mut drifted_binding = binding.clone();
    drifted_binding.subjects.as_mut().unwrap().push(Subject {
        api_group: Some(RBAC_API_GROUP.to_owned()),
        kind: GROUP_SUBJECT_KIND.to_owned(),
        name: "/rogue/admin".to_owned(),
        namespace: None,
    });
    vstore.put_binding_raw(drifted_binding);

    let repaired_binding = reconciler.reconcile_stream(&stream).await.unwrap();
    assert_eq!(
        repaired_binding,
        VirtualRbacOutcome::Reconciled {
            stream: stream.clone(),
            access: AccessMode::Gitops,
            role_action: RbacObjectAction::Noop,
            binding_action: RbacObjectAction::Updated,
        }
    );
    let restored_binding = vstore
        .get_binding_raw(WORKSPACE_MEMBERS_OBJECT_NAME)
        .unwrap();
    assert_eq!(
        restored_binding.metadata.uid.as_deref(),
        Some(original_binding_uid.as_str())
    );
    assert_eq!(restored_binding.role_ref, workspace_members_role_ref());
    assert_eq!(restored_binding.subjects, binding.subjects);

    // W8 proof: every touched virtual object across the entire run is ONLY workspace-members!
    for (kind, name) in vstore.touched_targets() {
        assert!(kind == CLUSTER_ROLE_KIND || kind == CLUSTER_ROLE_BINDING_KIND);
        assert_eq!(name, WORKSPACE_MEMBERS_OBJECT_NAME);
    }
}

#[tokio::test]
async fn rbac_transitions_gitops_to_admin_in_place_and_skips_sleeping_or_detached() {
    let cfg = make_rbac_config(
        "kestrel-inst",
        "kestrel-fac",
        "ws.kestrel.example",
        "/{factory}/{stream}/{role}",
    );
    let host = FakeHostForRbac::default();
    let stream = host.set_stream("harbor", Lifecycle::Active, AccessMode::Gitops);
    host.put_access_secret(
        &stream,
        &make_mtls_kubeconfig("harbor", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );
    let reconciler = VirtualRbacReconciler::new(cfg, host.clone(), host.clone(), host.clone());

    reconciler.reconcile_stream(&stream).await.unwrap();
    let vstore = host.virtual_store(&stream);
    let uid_before = vstore
        .get_binding_raw(WORKSPACE_MEMBERS_OBJECT_NAME)
        .unwrap()
        .metadata
        .uid
        .clone();

    // Transition Stream from `gitops` -> `admin` (also works while `draining`).
    host.set_stream("harbor", Lifecycle::Draining, AccessMode::Admin);
    let upgraded = reconciler.reconcile_stream(&stream).await.unwrap();
    assert_eq!(
        upgraded,
        VirtualRbacOutcome::Reconciled {
            stream: stream.clone(),
            access: AccessMode::Admin,
            role_action: RbacObjectAction::Updated,
            binding_action: RbacObjectAction::Updated,
        }
    );

    let role = vstore.get_role_raw(WORKSPACE_MEMBERS_OBJECT_NAME).unwrap();
    assert_eq!(
        role.rules,
        Some(workspace_members_policy_rules(AccessMode::Admin))
    );

    let binding = vstore
        .get_binding_raw(WORKSPACE_MEMBERS_OBJECT_NAME)
        .unwrap();
    assert_eq!(
        binding.metadata.uid, uid_before,
        "binding must update in place"
    );
    assert_eq!(
        binding.role_ref,
        workspace_members_role_ref(),
        "roleRef stays immutable"
    );
    assert_eq!(
        binding.subjects,
        Some(vec![Subject {
            api_group: Some(RBAC_API_GROUP.to_owned()),
            kind: GROUP_SUBJECT_KIND.to_owned(),
            name: "/kestrel-fac/harbor/admin".to_owned(),
            namespace: None,
        }])
    );

    // Sleeping and detached Streams never connect to the stopped virtual cluster.
    let connects_before = host.connect_calls();
    for stopped in [Lifecycle::Sleeping, Lifecycle::Detached] {
        host.set_stream("harbor", stopped, AccessMode::Admin);
        let outcome = reconciler.reconcile_stream(&stream).await.unwrap();
        assert_eq!(
            outcome,
            VirtualRbacOutcome::SkippedNotAwake {
                stream: stream.clone(),
                lifecycle: stopped,
            }
        );
    }
    assert_eq!(host.connect_calls(), connects_before);
}

#[tokio::test]
async fn rbac_fails_closed_if_existing_binding_has_immutable_roleref_drift() {
    let cfg = make_rbac_config(
        "kestrel-inst",
        "kestrel-fac",
        "ws.kestrel.example",
        "/{factory}/{stream}/{role}",
    );
    let host = FakeHostForRbac::default();
    let stream = host.set_stream("harbor", Lifecycle::Active, AccessMode::Gitops);
    host.put_access_secret(
        &stream,
        &make_mtls_kubeconfig("harbor", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );
    let vstore = host.virtual_store(&stream);
    vstore.put_binding_raw(ClusterRoleBinding {
        metadata: ObjectMeta {
            name: Some(WORKSPACE_MEMBERS_OBJECT_NAME.to_owned()),
            ..ObjectMeta::default()
        },
        role_ref: RoleRef {
            api_group: RBAC_API_GROUP.to_owned(),
            kind: CLUSTER_ROLE_KIND.to_owned(),
            name: "cluster-admin".to_owned(),
        },
        subjects: None,
    });

    let capture = LogCapture::default();
    let subscriber = build_json_subscriber(LogLevel::Info, capture.clone());
    let reconciler = VirtualRbacReconciler::new(cfg, host.clone(), host.clone(), host.clone());
    let err = {
        let _guard = tracing::subscriber::set_default(subscriber);
        reconciler.reconcile_stream(&stream).await.unwrap_err()
    };
    assert_eq!(err.code(), "rbac-immutable-roleref-drift");
    assert_eq!(err.class(), ErrorClass::Invalid);
    assert_eq!(
        vstore.binding_apply_calls(),
        0,
        "must never attempt illegal roleRef mutation"
    );
    let alert_log = capture
        .lines()
        .into_iter()
        .find(|line| {
            line.get("event").and_then(|v| v.as_str())
                == Some("virtual_rbac_immutable_roleref_drift")
        })
        .expect("immutable roleRef drift must emit alert log");
    assert_eq!(alert_log["alert"], "manual_remediation_required");
}

#[tokio::test]
async fn rbac_virtual_guard_rejects_second_object_and_foreign_kinds_w8() {
    let vstore = FakeVirtualRbacStore::default();
    let guard = VirtualRbacGuard::new(vstore.clone());

    let second_role = ClusterRole {
        metadata: ObjectMeta {
            name: Some("workspace-members-extra".to_owned()),
            ..ObjectMeta::default()
        },
        aggregation_rule: None,
        rules: Some(workspace_members_policy_rules(AccessMode::Admin)),
    };
    let err = guard
        .apply_cluster_role(&second_role, false)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "rbac-virtual-write-scope-violation");
    assert!(err.is_forbidden());
    assert_eq!(err.class(), ErrorClass::Invalid);

    let err_get = guard.get_cluster_role("cluster-admin").await.unwrap_err();
    assert_eq!(err_get.code(), "rbac-virtual-write-scope-violation");
    assert!(err_get.is_forbidden());

    let second_binding = ClusterRoleBinding {
        metadata: ObjectMeta {
            name: Some("workspace-admins".to_owned()),
            ..ObjectMeta::default()
        },
        role_ref: workspace_members_role_ref(),
        subjects: None,
    };
    assert_eq!(
        guard
            .apply_cluster_role_binding(&second_binding)
            .await
            .unwrap_err()
            .code(),
        "rbac-virtual-write-scope-violation"
    );

    let bad_roleref_binding = ClusterRoleBinding {
        metadata: ObjectMeta {
            name: Some(WORKSPACE_MEMBERS_OBJECT_NAME.to_owned()),
            ..ObjectMeta::default()
        },
        role_ref: RoleRef {
            api_group: RBAC_API_GROUP.to_owned(),
            kind: CLUSTER_ROLE_KIND.to_owned(),
            name: "cluster-admin".to_owned(),
        },
        subjects: None,
    };
    assert_eq!(
        guard
            .apply_cluster_role_binding(&bad_roleref_binding)
            .await
            .unwrap_err()
            .code(),
        "rbac-virtual-write-scope-violation"
    );

    let namespaced_role = ClusterRole {
        metadata: ObjectMeta {
            name: Some(WORKSPACE_MEMBERS_OBJECT_NAME.to_owned()),
            namespace: Some("kube-system".to_owned()),
            ..ObjectMeta::default()
        },
        aggregation_rule: None,
        rules: None,
    };
    assert_eq!(
        guard
            .apply_cluster_role(&namespaced_role, false)
            .await
            .unwrap_err()
            .code(),
        "rbac-virtual-write-scope-violation"
    );

    for (kind, name) in [
        ("Secret", "workspace-members"),
        ("Pod", "workspace-members"),
        ("Role", "workspace-members"),
        ("RoleBinding", "workspace-members"),
        ("Namespace", "kube-system"),
        ("CustomResourceDefinition", "streams.example.org"),
    ] {
        let err = guard.guard_write(kind, name).unwrap_err();
        assert_eq!(err.code(), "rbac-virtual-write-scope-violation");
        assert!(err.is_forbidden());
    }

    assert_eq!(vstore.role_apply_calls(), 0);
    assert_eq!(vstore.binding_apply_calls(), 0);
    assert!(vstore.touched_targets().is_empty());
}

#[tokio::test]
async fn rbac_disjoint_vocabularies_w7_and_secret_redaction_in_logs() {
    let cfg_a = make_rbac_config(
        "kestrel-inst",
        "kestrel-fac",
        "ws.kestrel.example",
        "/{factory}/{stream}/{role}",
    );
    let cfg_b = make_rbac_config(
        "pelican-inst",
        "pelican-fac",
        "org.pelican.example",
        "/tenant/{factory}/ws/{stream}/access/{role}",
    );

    let stream_a = StreamName::parse("harbor").unwrap();
    let stream_b = StreamName::parse("beacon").unwrap();

    let role_a = build_workspace_members_cluster_role(&cfg_a, &stream_a, AccessMode::Gitops);
    let role_b = build_workspace_members_cluster_role(&cfg_b, &stream_b, AccessMode::Gitops);
    assert_eq!(
        role_a.metadata.name.as_deref(),
        Some(WORKSPACE_MEMBERS_OBJECT_NAME)
    );
    assert_eq!(
        role_b.metadata.name.as_deref(),
        Some(WORKSPACE_MEMBERS_OBJECT_NAME)
    );
    assert_eq!(
        role_a.rules, role_b.rules,
        "policy rules are installation-independent"
    );

    let labels_a = role_a.metadata.labels.as_ref().unwrap();
    let labels_b = role_b.metadata.labels.as_ref().unwrap();
    assert_eq!(
        labels_a
            .get("ws.kestrel.example/managed-by")
            .map(String::as_str),
        Some(VIRTUAL_RBAC_FIELD_MANAGER)
    );
    assert_eq!(
        labels_a
            .get("ws.kestrel.example/installation")
            .map(String::as_str),
        Some("kestrel-inst")
    );
    assert_eq!(
        labels_b
            .get("org.pelican.example/installation")
            .map(String::as_str),
        Some("pelican-inst")
    );
    assert!(!labels_b.contains_key("ws.kestrel.example/installation"));

    let bind_a =
        build_workspace_members_cluster_role_binding(&cfg_a, &stream_a, AccessMode::Gitops);
    let bind_b = build_workspace_members_cluster_role_binding(&cfg_b, &stream_b, AccessMode::Admin);
    assert_eq!(
        bind_a
            .subjects
            .as_ref()
            .unwrap()
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>(),
        vec!["/kestrel-fac/harbor/gitops"]
    );
    assert_eq!(
        bind_b
            .subjects
            .as_ref()
            .unwrap()
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>(),
        vec!["/tenant/pelican-fac/ws/beacon/access/admin"]
    );

    // Prove invalid/tampered kubeconfig error logs never leak secret token material.
    let capture = LogCapture::default();
    let subscriber = build_json_subscriber(LogLevel::Info, capture.clone());
    let _guard = tracing::subscriber::set_default(subscriber);

    let host = FakeHostForRbac::default();
    let s = host.set_stream("beacon", Lifecycle::Active, AccessMode::Admin);
    let bad_bearer_yaml = format!(
        r#"apiVersion: v1
kind: Config
current-context: vc-beacon
clusters:
  - name: vc-beacon
    cluster:
      server: https://vc-beacon.stream-beacon.svc:443
      insecure-skip-tls-verify: true
      certificate-authority-data: {CA_V1_B64}
contexts:
  - name: vc-beacon
    context:
      cluster: vc-beacon
      user: vc-beacon
users:
  - name: vc-beacon
    user:
      token: "{TOKEN_SENTINEL}"
"#
    );
    host.put_access_secret(&s, &bad_bearer_yaml);
    let reconciler = VirtualRbacReconciler::new(cfg_b, host.clone(), host.clone(), host.clone());
    let err = reconciler.reconcile_stream(&s).await.unwrap_err();
    assert_eq!(err.code(), "rbac-insecure-tls-forbidden");

    let raw_logs = capture.raw();
    assert!(
        !raw_logs.contains(TOKEN_SENTINEL),
        "bearer token must never enter logs"
    );
    assert!(
        !raw_logs.contains(CA_V1_B64),
        "CA data must never enter logs"
    );
}

#[test]
fn rbac_namespace_parser_requires_access_label_and_fails_closed() {
    let cfg = make_rbac_config(
        "kestrel-inst",
        "kestrel-fac",
        "ws.kestrel.example",
        "/{factory}/{stream}/{role}",
    );

    // Namespace missing `<labelPrefix>/access` fails closed (never guesses admin or gitops).
    let missing_access_ns = Namespace {
        metadata: ObjectMeta {
            name: Some("stream-harbor".to_owned()),
            labels: Some(BTreeMap::from([
                (cfg.stream_label_key(), "harbor".to_owned()),
                (cfg.lifecycle_label_key(), "active".to_owned()),
            ])),
            ..ObjectMeta::default()
        },
        ..Namespace::default()
    };
    assert!(parse_rbac_stream_namespace(&cfg, &missing_access_ns).is_none());

    // Invalid `<labelPrefix>/access` label value fails closed.
    let mut invalid_access_ns = missing_access_ns.clone();
    invalid_access_ns
        .metadata
        .labels
        .as_mut()
        .unwrap()
        .insert(cfg.access_label_key(), "superuser".to_owned());
    assert!(parse_rbac_stream_namespace(&cfg, &invalid_access_ns).is_none());

    // Authoritative `<labelPrefix>/access` labels (`gitops` and `admin`) resolve cleanly.
    let mut gitops_ns = missing_access_ns.clone();
    gitops_ns
        .metadata
        .labels
        .as_mut()
        .unwrap()
        .insert(cfg.access_label_key(), "gitops".to_owned());
    assert_eq!(
        parse_rbac_stream_namespace(&cfg, &gitops_ns)
            .unwrap()
            .access,
        AccessMode::Gitops
    );

    let mut admin_ns = missing_access_ns;
    admin_ns
        .metadata
        .labels
        .as_mut()
        .unwrap()
        .insert(cfg.access_label_key(), "admin".to_owned());
    assert_eq!(
        parse_rbac_stream_namespace(&cfg, &admin_ns).unwrap().access,
        AccessMode::Admin
    );

    // Env loader disabled when WORKSPACE_CONTROLLER_GROUP_SCHEME is unset; fails closed on partial.
    let ctrl = ControllerConfig::from_yaml_and_env(
        Some("namespace: ctrl-ns\nholderIdentity: ctrl-0\ninstallationName: kestrel-inst\n"),
        |_| None,
    )
    .unwrap();
    assert_eq!(
        VirtualRbacConfig::from_controller_config_and_env(&ctrl, |_| None).unwrap(),
        None
    );
    let partial = BTreeMap::from([(
        "WORKSPACE_CONTROLLER_GROUP_SCHEME".to_owned(),
        "/{factory}/{stream}/{role}".to_owned(),
    )]);
    assert_eq!(
        VirtualRbacConfig::from_controller_config_and_env(&ctrl, |k| partial.get(k).cloned())
            .unwrap_err()
            .code(),
        "rbac-config-invalid"
    );
}

async fn wait_until_rbac<F: Fn() -> bool>(timeout: Duration, pred: F) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if pred() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    pred()
}

#[tokio::test]
async fn rbac_reconciles_new_stream_immediately_when_virtual_access_becomes_available() {
    // Planted-fault resync interval: 300 s (5 minutes). If reconciliation still waited for the
    // periodic `rbac_resync_complete` tick, this test would fail within 3 seconds.
    let cfg = make_rbac_config(
        "kestrel-inst",
        "kestrel-fac",
        "ws.kestrel.example",
        "/{factory}/{stream}/{role}",
    )
    .with_access_poll_interval(Duration::from_millis(20))
    .unwrap()
    .with_retry_backoff(Duration::from_millis(20), Duration::from_millis(80))
    .unwrap();

    let host = FakeHostForRbac::default();
    let reconciler = VirtualRbacReconciler::new(cfg, host.clone(), host.clone(), host.clone());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let loop_task = tokio::spawn(reconciler.run(shutdown_rx));

    // Synchronize deterministically on startup seed + startup full pass (`list_calls >= 2`).
    assert!(
        wait_until_rbac(Duration::from_secs(3), || host.list_calls() >= 2).await,
        "startup seed and initial full pass must complete"
    );

    // Phase 1: Stream Namespace appears while per-Stream RBAC has not synced yet (`403` on
    // `observe_access`, matching the live `identity-virtual-access-unavailable` window).
    let stream = host.set_stream("harbor", Lifecycle::Active, AccessMode::Admin);
    host.set_observe_error(
        &stream,
        Some(RbacError::StoreRejected {
            operation: "observe_source_access_secret",
            status_code: 403,
            reason: "Forbidden".to_owned(),
        }),
    );
    let obs_phase1 = host.observe_calls();
    assert!(
        wait_until_rbac(Duration::from_secs(3), || host.observe_calls()
            >= obs_phase1 + 3)
        .await
    );
    assert_eq!(host.connect_calls_for(&stream), 0);
    assert!(
        host.virtual_store(&stream)
            .get_binding_raw(WORKSPACE_MEMBERS_OBJECT_NAME)
            .is_none()
    );

    // Phase 2: Per-Stream RBAC syncs so Secret metadata is readable as absent (`Ok(None)` ->
    // `WaitingForAccessSecret`).
    host.set_observe_error(&stream, None);
    let obs_phase2 = host.observe_calls();
    assert!(
        wait_until_rbac(Duration::from_secs(3), || host.observe_calls()
            >= obs_phase2 + 2)
        .await
    );
    assert_eq!(host.connect_calls_for(&stream), 0);

    // Phase 3: `vc-harbor-access` Secret is exported while the virtual API server is still
    // starting (`StoreUnavailable`, pod NotReady).
    host.set_connect_failures(
        &stream,
        usize::MAX,
        RbacError::StoreUnavailable {
            operation: "connect",
            status_code: Some(503),
        },
    );
    host.set_control_plane_state(&stream, "uid-cp-1:false:0");
    host.put_access_secret_with_rv(
        &stream,
        &make_mtls_kubeconfig("harbor", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
        "10",
    );
    assert!(
        wait_until_rbac(Duration::from_secs(3), || {
            host.connect_calls_for(&stream) >= 1
        })
        .await,
        "reconciler must attempt connection promptly once vc-<name>-access appears"
    );
    assert!(
        host.virtual_store(&stream)
            .get_binding_raw(WORKSPACE_MEMBERS_OBJECT_NAME)
            .is_none()
    );

    // Phase 4: Control-plane pod becomes Ready and virtual API server starts serving.
    host.set_connect_failures(
        &stream,
        0,
        RbacError::StoreUnavailable {
            operation: "connect",
            status_code: None,
        },
    );
    host.set_control_plane_state(&stream, "uid-cp-1:true:0");
    let obs_after_ready = host.observe_calls();

    assert!(
        wait_until_rbac(Duration::from_secs(3), || {
            let store = host.virtual_store(&stream);
            store.get_role_raw(WORKSPACE_MEMBERS_OBJECT_NAME).is_some()
                && store
                    .get_binding_raw(WORKSPACE_MEMBERS_OBJECT_NAME)
                    .is_some()
        })
        .await,
        "virtual RBAC must be reconciled immediately when virtual access becomes ready (not waiting 300s)"
    );

    let vstore = host.virtual_store(&stream);
    let role = vstore.get_role_raw(WORKSPACE_MEMBERS_OBJECT_NAME).unwrap();
    assert_eq!(
        role.rules,
        Some(workspace_members_policy_rules(AccessMode::Admin))
    );
    let binding = vstore
        .get_binding_raw(WORKSPACE_MEMBERS_OBJECT_NAME)
        .unwrap();
    assert_eq!(binding.role_ref, workspace_members_role_ref());
    assert_eq!(
        binding.subjects,
        Some(vec![Subject {
            api_group: Some(RBAC_API_GROUP.to_owned()),
            kind: GROUP_SUBJECT_KIND.to_owned(),
            name: "/kestrel-fac/harbor/admin".to_owned(),
            namespace: None,
        }])
    );

    // Wait deterministically for 3+ post-ready polls so the poller has observed `uid-cp-1:true:0`
    // and `run_loop` has drained any queued trigger, then prove steady state incurs zero extra
    // virtual-cluster connections across 6+ further polls.
    assert!(
        wait_until_rbac(Duration::from_secs(3), || {
            host.observe_calls() >= obs_after_ready + 3
        })
        .await
    );
    let connects_settled = host.connect_calls_for(&stream);
    let obs_steady = host.observe_calls();
    assert!(
        wait_until_rbac(Duration::from_secs(3), || {
            host.observe_calls() >= obs_steady + 6
        })
        .await
    );
    assert_eq!(
        host.connect_calls_for(&stream),
        connects_settled,
        "healthy reconciled Stream must not incur extra virtual-cluster connections between resyncs"
    );

    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), loop_task)
        .await
        .expect("reconciler must shut down cleanly")
        .unwrap();
}

#[tokio::test]
async fn rbac_retries_transient_host_403_on_access_secret_and_startup_list_failure() {
    // Part A: EKS multi-apiserver RBAC propagation race.
    // `observe_access` succeeds on replica #1 and records `seen[harbor] = Some("10/u1:true:0")`,
    // then `get_source_access_secret` hits replica #2 and gets `403 Forbidden` twice. Bounded
    // retry must reconcile `harbor` within seconds (NOT 300 s), while a virtual-cluster `403`
    // (`apply_virtual_cluster_role`) remains strictly non-retryable.
    let cfg = make_rbac_config(
        "kestrel-inst",
        "kestrel-fac",
        "ws.kestrel.example",
        "/{factory}/{stream}/{role}",
    )
    .with_access_poll_interval(Duration::from_millis(20))
    .unwrap()
    .with_retry_backoff(Duration::from_millis(20), Duration::from_millis(80))
    .unwrap();

    let host = FakeHostForRbac::default();
    let harbor = host.set_stream("harbor", Lifecycle::Active, AccessMode::Admin);
    host.set_control_plane_state(&harbor, "u1:true:0");
    host.put_access_secret_with_rv(
        &harbor,
        &make_mtls_kubeconfig("harbor", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
        "10",
    );
    host.set_secret_read_failures(
        &harbor,
        2,
        RbacError::StoreRejected {
            operation: "get_source_access_secret",
            status_code: 403,
            reason: "Forbidden".to_owned(),
        },
    );

    // Second Stream whose *virtual* cluster rejects with 403 (`StoreRejected` on virtual write):
    // must NOT spin-retry.
    let v_denied = host.set_stream("vdenied", Lifecycle::Active, AccessMode::Admin);
    host.set_control_plane_state(&v_denied, "u2:true:0");
    host.put_access_secret_with_rv(
        &v_denied,
        &make_mtls_kubeconfig("vdenied", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
        "10",
    );
    host.set_connect_failures(
        &v_denied,
        usize::MAX,
        RbacError::StoreRejected {
            operation: "apply_virtual_cluster_role",
            status_code: 403,
            reason: "Forbidden".to_owned(),
        },
    );

    let reconciler =
        VirtualRbacReconciler::new(cfg.clone(), host.clone(), host.clone(), host.clone());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let loop_task = tokio::spawn(reconciler.run(shutdown_rx));

    assert!(
        wait_until_rbac(Duration::from_secs(3), || {
            host.virtual_store(&harbor)
                .get_binding_raw(WORKSPACE_MEMBERS_OBJECT_NAME)
                .is_some()
        })
        .await,
        "transient host 403 on get_source_access_secret must retry and converge well before 300 s"
    );
    let obs_after = host.observe_calls();
    assert!(
        wait_until_rbac(Duration::from_secs(3), || host.observe_calls()
            >= obs_after + 5)
        .await
    );
    assert_eq!(
        host.connect_calls_for(&v_denied),
        1,
        "virtual-cluster 403 StoreRejected must remain strictly non-retryable"
    );

    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), loop_task)
        .await
        .unwrap()
        .unwrap();

    // Part B: Startup `list_streams()` fails transiently *after* `seed_rbac_access` already
    // populated `seen` with pre-existing Streams. `pending_full_resync` must retry the full pass
    // on bounded backoff instead of stranding pre-existing Streams for 300 s.
    let host_b = FakeHostForRbac::default();
    let beacon = host_b.set_stream("beacon", Lifecycle::Active, AccessMode::Gitops);
    host_b.set_control_plane_state(&beacon, "u3:true:0");
    host_b.put_access_secret_with_rv(
        &beacon,
        &make_mtls_kubeconfig("beacon", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
        "1",
    );
    // Call 1 (`seed_rbac_access`): succeeds -> `seen` already holds `beacon`, so poller sends no trigger!
    host_b.push_list_outcome(None);
    // Call 2 & 3 (initial `run_cancellable_full_pass` + first retry): transient 503 list failures.
    host_b.push_list_outcome(Some(RbacError::StoreUnavailable {
        operation: "list_stream_namespaces",
        status_code: Some(503),
    }));
    host_b.push_list_outcome(Some(RbacError::StoreUnavailable {
        operation: "list_stream_namespaces",
        status_code: Some(503),
    }));

    let reconciler_b =
        VirtualRbacReconciler::new(cfg, host_b.clone(), host_b.clone(), host_b.clone());
    let (stop_tx_b, stop_rx_b) = tokio::sync::watch::channel(false);
    let task_b = tokio::spawn(reconciler_b.run(stop_rx_b));

    assert!(
        wait_until_rbac(Duration::from_secs(3), || {
            host_b
                .virtual_store(&beacon)
                .get_binding_raw(WORKSPACE_MEMBERS_OBJECT_NAME)
                .is_some()
        })
        .await,
        "failed startup full-pass list_streams must retry with bounded backoff rather than waiting 300 s"
    );

    stop_tx_b.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), task_b)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn rbac_reconciles_immediately_on_access_change_wake_pod_restart_and_suppresses_not_ready_flap()
 {
    let cfg = make_rbac_config(
        "kestrel-inst",
        "kestrel-fac",
        "ws.kestrel.example",
        "/{factory}/{stream}/{role}",
    )
    .with_access_poll_interval(Duration::from_millis(20))
    .unwrap()
    .with_retry_backoff(Duration::from_millis(20), Duration::from_millis(80))
    .unwrap();

    let host = FakeHostForRbac::default();
    let stream = host.set_stream("harbor", Lifecycle::Active, AccessMode::Gitops);
    host.set_control_plane_state(&stream, "uid-cp-1:true:0");
    host.put_access_secret_with_rv(
        &stream,
        &make_mtls_kubeconfig("harbor", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
        "10",
    );

    let reconciler = VirtualRbacReconciler::new(cfg, host.clone(), host.clone(), host.clone());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let loop_task = tokio::spawn(reconciler.run(shutdown_rx));

    assert!(
        wait_until_rbac(Duration::from_secs(3), || {
            host.virtual_store(&stream)
                .get_binding_raw(WORKSPACE_MEMBERS_OBJECT_NAME)
                .is_some()
        })
        .await
    );

    // 1. Access-mode upgrade `gitops -> admin` updates virtual RBAC promptly (not waiting 300 s).
    host.set_stream("harbor", Lifecycle::Active, AccessMode::Admin);
    assert!(
        wait_until_rbac(Duration::from_secs(3), || {
            host.virtual_store(&stream)
                .get_binding_raw(WORKSPACE_MEMBERS_OBJECT_NAME)
                .and_then(|b| b.subjects)
                .is_some_and(|subs| subs.iter().any(|s| s.name == "/kestrel-fac/harbor/admin"))
        })
        .await,
        "access label change must reconcile virtual RBAC immediately"
    );

    // 2. Sleep stops connections; wake with wiped virtual store and brief unavailability repairs immediately.
    host.set_stream("harbor", Lifecycle::Sleeping, AccessMode::Admin);
    let lists_sleep = host.list_calls();
    assert!(
        wait_until_rbac(Duration::from_secs(3), || host.list_calls()
            >= lists_sleep + 3)
        .await
    );
    let connects_while_sleeping = host.connect_calls_for(&stream);
    assert!(
        wait_until_rbac(Duration::from_secs(3), || host.list_calls()
            >= lists_sleep + 8)
        .await
    );
    assert_eq!(host.connect_calls_for(&stream), connects_while_sleeping);

    host.clear_virtual_store(&stream);
    host.set_connect_failures(
        &stream,
        2,
        RbacError::StoreUnavailable {
            operation: "connect",
            status_code: Some(503),
        },
    );
    host.set_stream("harbor", Lifecycle::Active, AccessMode::Admin);
    assert!(
        wait_until_rbac(Duration::from_secs(3), || {
            host.virtual_store(&stream)
                .get_binding_raw(WORKSPACE_MEMBERS_OBJECT_NAME)
                .is_some()
        })
        .await,
        "waking Stream must reconcile virtual RBAC promptly after transient API startup failures"
    );

    // 3. Control-plane pod restart while Ready (same Secret RV, incremented restarts) triggers immediate repair.
    host.clear_virtual_store(&stream);
    host.set_control_plane_state(&stream, "uid-cp-1:true:1");
    assert!(
        wait_until_rbac(Duration::from_secs(3), || {
            host.virtual_store(&stream)
                .get_binding_raw(WORKSPACE_MEMBERS_OBJECT_NAME)
                .is_some()
        })
        .await,
        "control-plane pod restart must trigger immediate virtual RBAC reconciliation"
    );

    // 4. Readiness-flapping / crash-looping `Ready=False` pod must NOT trigger doomed reconnects
    // while Secret RV stays unchanged.
    let obs_before_flap = host.observe_calls();
    assert!(
        wait_until_rbac(Duration::from_secs(3), || {
            host.observe_calls() >= obs_before_flap + 2
        })
        .await
    );
    let connects_before_flap = host.connect_calls_for(&stream);
    host.set_connect_failures(
        &stream,
        usize::MAX,
        RbacError::StoreUnavailable {
            operation: "connect",
            status_code: Some(503),
        },
    );
    for restart in 2..=6 {
        let obs_step = host.observe_calls();
        host.set_control_plane_state(&stream, &format!("uid-cp-1:false:{restart}"));
        assert!(
            wait_until_rbac(Duration::from_secs(3), || {
                host.observe_calls() >= obs_step + 2
            })
            .await
        );
    }
    assert_eq!(
        host.connect_calls_for(&stream),
        connects_before_flap,
        "Ready=True -> Ready=False and Ready=False crash-loop transitions must not trigger doomed reconnects"
    );

    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), loop_task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn rbac_clears_pending_retries_when_stream_sleeps_detaches_or_disappears() {
    let cfg = make_rbac_config(
        "kestrel-inst",
        "kestrel-fac",
        "ws.kestrel.example",
        "/{factory}/{stream}/{role}",
    )
    .with_access_poll_interval(Duration::from_millis(20))
    .unwrap()
    .with_retry_backoff(Duration::from_millis(25), Duration::from_millis(80))
    .unwrap();

    let host = FakeHostForRbac::default();
    let unavailable_err = || RbacError::StoreUnavailable {
        operation: "connect",
        status_code: Some(503),
    };

    let s_sleep = host.set_stream("sleepy", Lifecycle::Active, AccessMode::Admin);
    let s_detach = host.set_stream("detaching", Lifecycle::Active, AccessMode::Admin);
    let s_gone = host.set_stream("leaving", Lifecycle::Active, AccessMode::Admin);
    let s_invalid = host.set_stream("drifted", Lifecycle::Active, AccessMode::Gitops);
    let s_broken = host.set_stream("broken", Lifecycle::Active, AccessMode::Admin);

    for s in [&s_sleep, &s_detach, &s_gone, &s_broken] {
        host.put_access_secret_with_rv(
            s,
            &make_mtls_kubeconfig(s.as_str(), CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
            "1",
        );
        host.set_control_plane_state(s, "uid-1:true:0");
        host.set_connect_failures(s, usize::MAX, unavailable_err());
    }
    // Non-retryable `ErrorClass::Invalid` (`ImmutableRoleRefDrift`): must never spin-retry.
    host.put_access_secret_with_rv(
        &s_invalid,
        &make_mtls_kubeconfig("drifted", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
        "1",
    );
    host.set_control_plane_state(&s_invalid, "uid-1:true:0");
    host.virtual_store(&s_invalid)
        .put_binding_raw(ClusterRoleBinding {
            metadata: ObjectMeta {
                name: Some(WORKSPACE_MEMBERS_OBJECT_NAME.to_owned()),
                ..ObjectMeta::default()
            },
            role_ref: RoleRef {
                api_group: RBAC_API_GROUP.to_owned(),
                kind: CLUSTER_ROLE_KIND.to_owned(),
                name: "cluster-admin".to_owned(),
            },
            subjects: None,
        });

    let reconciler = VirtualRbacReconciler::new(cfg, host.clone(), host.clone(), host.clone());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let loop_task = tokio::spawn(reconciler.run(shutdown_rx));

    // Wait until all unavailable Streams have retried at least 3 times (backoff saturated at 80 ms).
    assert!(
        wait_until_rbac(Duration::from_secs(3), || {
            [&s_sleep, &s_detach, &s_gone, &s_broken]
                .iter()
                .all(|s| host.connect_calls_for(s) >= 3)
        })
        .await,
        "unavailable awake Streams must enter bounded retry loop"
    );

    // Transition sleepy -> Sleeping, detaching -> Detached, leaving -> removed.
    host.set_stream("sleepy", Lifecycle::Sleeping, AccessMode::Admin);
    host.set_stream("detaching", Lifecycle::Detached, AccessMode::Admin);
    host.remove_stream(&s_gone);

    // Wait deterministically for 4+ polls so triggers have fired and drained.
    let lists_after_change = host.list_calls();
    assert!(
        wait_until_rbac(Duration::from_secs(3), || {
            host.list_calls() >= lists_after_change + 4
        })
        .await
    );
    let sleep_after = host.connect_calls_for(&s_sleep);
    let detach_after = host.connect_calls_for(&s_detach);
    let gone_after = host.connect_calls_for(&s_gone);
    let broken_before = host.connect_calls_for(&s_broken);

    // Wait until `broken` completes 3 more retries (proving the retry loop is still running),
    // verifying sleeping/detached/gone/invalid incur ZERO connects while `broken` stays bounded.
    let window_start = tokio::time::Instant::now();
    assert!(
        wait_until_rbac(Duration::from_secs(3), || {
            host.connect_calls_for(&s_broken) >= broken_before + 3
        })
        .await,
        "broken awake Stream must continue bounded retries"
    );
    let elapsed = window_start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(120),
        "3 retries at 80 ms backoff cap must not busy-loop (elapsed {elapsed:?})"
    );
    assert_eq!(
        host.connect_calls_for(&s_sleep),
        sleep_after,
        "sleeping Stream must clear pending retries"
    );
    assert_eq!(
        host.connect_calls_for(&s_detach),
        detach_after,
        "detached Stream must clear pending retries"
    );
    assert_eq!(
        host.connect_calls_for(&s_gone),
        gone_after,
        "removed Stream must clear pending retries"
    );
    assert_eq!(
        host.connect_calls_for(&s_invalid),
        1,
        "non-retryable ErrorClass::Invalid failure must not spin-retry"
    );

    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), loop_task)
        .await
        .unwrap()
        .unwrap();

    // Zero post-shutdown retries.
    let broken_stopped = host.connect_calls_for(&s_broken);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(host.connect_calls_for(&s_broken), broken_stopped);
}

#[tokio::test]
async fn rbac_trigger_bypasses_long_backoff_resets_backoff_and_poller_handles_observation_errors() {
    // Part A: Explicit `RbacTrigger::Stream` runs immediately even when backoff grew large,
    // and resets backoff to `initial` (25 ms) if that trigger hits one more transient failure.
    let cfg = make_rbac_config(
        "kestrel-inst",
        "kestrel-fac",
        "ws.kestrel.example",
        "/{factory}/{stream}/{role}",
    )
    .with_retry_backoff(Duration::from_millis(25), Duration::from_secs(30))
    .unwrap();

    let host = FakeHostForRbac::default();
    let stream = host.set_stream("harbor", Lifecycle::Active, AccessMode::Admin);
    host.put_access_secret_with_rv(
        &stream,
        &make_mtls_kubeconfig("harbor", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
        "1",
    );
    host.set_connect_failures(
        &stream,
        usize::MAX,
        RbacError::StoreUnavailable {
            operation: "connect",
            status_code: Some(503),
        },
    );

    let reconciler = Arc::new(VirtualRbacReconciler::new(
        cfg,
        host.clone(),
        host.clone(),
        host.clone(),
    ));
    let (trigger_tx, mut trigger_rx) = tokio::sync::mpsc::channel(8);
    let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
    let loop_task = tokio::spawn({
        let reconciler = Arc::clone(&reconciler);
        async move { reconciler.run_loop(&mut trigger_rx, &mut cancel_rx).await }
    });

    // Wait for 7 attempts: 0 ms, +25 ms, +50 ms, +100 ms, +200 ms, +400 ms, +800 ms (~1.575 s
    // total); the 7th failure schedules the next timer retry at +1.6 s (far beyond our 900 ms
    // bound below).
    assert!(
        wait_until_rbac(Duration::from_secs(4), || {
            host.connect_calls_for(&stream) >= 7
        })
        .await
    );

    // Script 1 more transient failure before success, then fire an explicit access trigger.
    // Because the trigger bypasses the 1.6 s wait AND resets backoff to 25 ms, reconciliation
    // completes well under 900 ms (typically ~30 ms).
    host.set_connect_failures(
        &stream,
        1,
        RbacError::StoreUnavailable {
            operation: "connect",
            status_code: Some(503),
        },
    );
    let start = tokio::time::Instant::now();
    trigger_tx
        .send(RbacTrigger::Stream(stream.clone()))
        .await
        .unwrap();
    assert!(
        wait_until_rbac(Duration::from_millis(900), || {
            host.virtual_store(&stream)
                .get_binding_raw(WORKSPACE_MEMBERS_OBJECT_NAME)
                .is_some()
        })
        .await,
        "explicit RbacTrigger::Stream must run immediately and reset backoff (elapsed {:?})",
        start.elapsed()
    );

    cancel_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), loop_task)
        .await
        .unwrap()
        .unwrap();

    // Part B: Direct contract check of `seed_rbac_access` + `send_rbac_access_changes`:
    // unchanged seeded Stream emits nothing; observation error preserves prior state;
    // Ready->NotReady emits nothing; NotReady->Ready and secret rotation emit once;
    // removal emits Gone once.
    let poller_host = FakeHostForRbac::default();
    let alpha = poller_host.set_stream("alpha", Lifecycle::Active, AccessMode::Gitops);
    poller_host.put_access_secret_with_rv(
        &alpha,
        &make_mtls_kubeconfig("alpha", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
        "1",
    );
    poller_host.set_control_plane_state(&alpha, "u1:true:0");

    let seen = seed_rbac_access(&poller_host).await;
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let (p_cancel_tx, mut p_cancel_rx) = tokio::sync::watch::channel(false);
    let poller = tokio::spawn({
        let poller_host = poller_host.clone();
        async move {
            send_rbac_access_changes(
                &poller_host,
                &tx,
                Duration::from_millis(20),
                seen,
                &mut p_cancel_rx,
            )
            .await;
        }
    });

    // Unchanged seeded Stream emits nothing across 3+ polls.
    let obs0 = poller_host.observe_calls();
    assert!(
        wait_until_rbac(Duration::from_secs(2), || poller_host.observe_calls()
            >= obs0 + 3)
        .await
    );
    assert!(rx.try_recv().is_err());

    // Observation error preserves prior state and emits nothing.
    poller_host.set_observe_error(
        &alpha,
        Some(RbacError::StoreUnavailable {
            operation: "observe_source_access_secret",
            status_code: Some(503),
        }),
    );
    let obs1 = poller_host.observe_calls();
    assert!(
        wait_until_rbac(Duration::from_secs(2), || poller_host.observe_calls()
            >= obs1 + 3)
        .await
    );
    assert!(rx.try_recv().is_err());

    // Rotate secret while failing, then recover -> emits single Stream trigger.
    poller_host.put_access_secret_with_rv(
        &alpha,
        &make_mtls_kubeconfig("alpha", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
        "2",
    );
    poller_host.set_observe_error(&alpha, None);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap(),
        Some(RbacTrigger::Stream(alpha.clone()))
    );

    // Ready=True -> Ready=False emits nothing; Ready=False -> Ready=True emits once.
    let obs2 = poller_host.observe_calls();
    poller_host.set_control_plane_state(&alpha, "u1:false:0");
    assert!(
        wait_until_rbac(Duration::from_secs(2), || poller_host.observe_calls()
            >= obs2 + 3)
        .await
    );
    assert!(rx.try_recv().is_err());

    poller_host.set_control_plane_state(&alpha, "u1:true:0");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap(),
        Some(RbacTrigger::Stream(alpha.clone()))
    );

    // Removal emits `Gone` exactly once.
    poller_host.remove_stream(&alpha);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap(),
        Some(RbacTrigger::Gone(alpha))
    );
    let lists_gone = poller_host.list_calls();
    assert!(
        wait_until_rbac(Duration::from_secs(2), || {
            poller_host.list_calls() >= lists_gone + 3
        })
        .await
    );
    assert!(rx.try_recv().is_err(), "Gone must be emitted only once");

    p_cancel_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), poller)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn rbac_shutdown_cancels_inflight_work_handles_spurious_watch_full_channel_and_stepdown() {
    let cfg = make_rbac_config(
        "kestrel-inst",
        "kestrel-fac",
        "ws.kestrel.example",
        "/{factory}/{stream}/{role}",
    )
    .with_access_poll_interval(Duration::from_millis(20))
    .unwrap()
    .with_retry_backoff(Duration::from_millis(20), Duration::from_millis(80))
    .unwrap();

    // A. Mid-flight cancellation inside `connect` exits promptly with zero virtual-cluster writes.
    let host_a = FakeHostForRbac::default();
    let stream_a = host_a.set_stream("harbor", Lifecycle::Active, AccessMode::Admin);
    host_a.set_control_plane_state(&stream_a, "u1:true:0");
    host_a.put_access_secret_with_rv(
        &stream_a,
        &make_mtls_kubeconfig("harbor", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
        "1",
    );
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    host_a.set_connect_barrier(Arc::clone(&entered), Arc::clone(&release));

    let rec_a =
        VirtualRbacReconciler::new(cfg.clone(), host_a.clone(), host_a.clone(), host_a.clone());
    let (stop_tx_a, stop_rx_a) = tokio::sync::watch::channel(false);
    let entered_wait = entered.notified();
    let task_a = tokio::spawn(rec_a.run(stop_rx_a));
    tokio::time::timeout(Duration::from_secs(2), entered_wait)
        .await
        .expect("reconciler must enter connect()");

    stop_tx_a.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(1), task_a)
        .await
        .expect("mid-flight connect must cancel well within step-down budget")
        .unwrap();
    assert_eq!(
        host_a.virtual_store(&stream_a).role_apply_calls(),
        0,
        "cancelled reconcile must perform zero writes"
    );
    assert_eq!(host_a.virtual_store(&stream_a).binding_apply_calls(), 0);

    // B. Spurious `send(false)` must NOT stop the reconciler, while dropping the sender MUST stop it.
    let host_b = FakeHostForRbac::default();
    let rec_b =
        VirtualRbacReconciler::new(cfg.clone(), host_b.clone(), host_b.clone(), host_b.clone());
    let (stop_tx_b, stop_rx_b) = tokio::sync::watch::channel(false);
    let task_b = tokio::spawn(rec_b.run(stop_rx_b));

    stop_tx_b.send(false).unwrap();
    stop_tx_b.send(false).unwrap();
    let stream_b = host_b.set_stream("beacon", Lifecycle::Active, AccessMode::Admin);
    host_b.set_control_plane_state(&stream_b, "u2:true:0");
    host_b.put_access_secret_with_rv(
        &stream_b,
        &make_mtls_kubeconfig("beacon", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
        "1",
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while host_b
        .virtual_store(&stream_b)
        .get_binding_raw(WORKSPACE_MEMBERS_OBJECT_NAME)
        .is_none()
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "spurious false notification must not stop reconciliation"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    drop(stop_tx_b);
    tokio::time::timeout(Duration::from_secs(1), task_b)
        .await
        .expect("dropped shutdown sender must stop reconciler cleanly")
        .unwrap();

    // C. Full trigger channel (> 64 Streams simultaneously added while `run_loop` is blocked in
    // `connect`) must still shut down cleanly without deadlocking `tokio::join!`.
    let host_c = FakeHostForRbac::default();
    let rec_c =
        VirtualRbacReconciler::new(cfg.clone(), host_c.clone(), host_c.clone(), host_c.clone());
    let (stop_tx_c, stop_rx_c) = tokio::sync::watch::channel(false);
    let task_c = tokio::spawn(rec_c.run(stop_rx_c));

    let entered_c = Arc::new(tokio::sync::Notify::new());
    let release_c = Arc::new(tokio::sync::Notify::new());
    let entered_c_wait = entered_c.notified();
    host_c.set_connect_barrier(Arc::clone(&entered_c), Arc::clone(&release_c));

    // Seed 72 Streams (> DEFAULT_RBAC_TRIGGER_BUFFER = 64) after startup so the poller fills the
    // channel and blocks in `trigger_tx.send(...).await` while `run_loop` is blocked in `connect`.
    for i in 0..72 {
        let name = format!("s{i:02}");
        let s = host_c.set_stream(&name, Lifecycle::Active, AccessMode::Admin);
        host_c.set_control_plane_state(&s, "u:true:0");
        host_c.put_access_secret_with_rv(
            &s,
            &make_mtls_kubeconfig(&name, CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
            "1",
        );
    }
    tokio::time::timeout(Duration::from_secs(2), entered_c_wait)
        .await
        .expect("run_loop must enter connect() on first of 72 streams");
    tokio::time::sleep(Duration::from_millis(40)).await;

    stop_tx_c.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(1), task_c)
        .await
        .expect("shutdown with full trigger buffer must never deadlock")
        .unwrap();

    // D. Leader step-down -> re-acquire cycle starts cleanly and reconciles new Streams promptly.
    let host_d = FakeHostForRbac::default();
    let s1 = host_d.set_stream("harbor", Lifecycle::Active, AccessMode::Gitops);
    host_d.set_control_plane_state(&s1, "u1:true:0");
    host_d.put_access_secret_with_rv(
        &s1,
        &make_mtls_kubeconfig("harbor", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
        "1",
    );

    let (term1_tx, term1_rx) = tokio::sync::watch::channel(false);
    let term1 = tokio::spawn(
        VirtualRbacReconciler::new(cfg.clone(), host_d.clone(), host_d.clone(), host_d.clone())
            .run(term1_rx),
    );
    let deadline_d1 = tokio::time::Instant::now() + Duration::from_secs(2);
    while host_d
        .virtual_store(&s1)
        .get_binding_raw(WORKSPACE_MEMBERS_OBJECT_NAME)
        .is_none()
    {
        assert!(tokio::time::Instant::now() < deadline_d1);
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    term1_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(1), term1)
        .await
        .unwrap()
        .unwrap();

    // Term 2 acquires leadership and reconciles a newly created Stream immediately.
    let (term2_tx, term2_rx) = tokio::sync::watch::channel(false);
    let term2 = tokio::spawn(
        VirtualRbacReconciler::new(cfg, host_d.clone(), host_d.clone(), host_d.clone())
            .run(term2_rx),
    );
    let s2 = host_d.set_stream("beacon", Lifecycle::Active, AccessMode::Admin);
    host_d.set_control_plane_state(&s2, "u2:true:0");
    host_d.put_access_secret_with_rv(
        &s2,
        &make_mtls_kubeconfig("beacon", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
        "1",
    );
    let deadline_d2 = tokio::time::Instant::now() + Duration::from_secs(2);
    while host_d
        .virtual_store(&s2)
        .get_binding_raw(WORKSPACE_MEMBERS_OBJECT_NAME)
        .is_none()
    {
        assert!(tokio::time::Instant::now() < deadline_d2);
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    term2_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(1), term2)
        .await
        .unwrap()
        .unwrap();
}

// ===========================================================================
// 2. Sleeping/Detached Pod Cleanup & W37 Tests (`W33`, `W36`, `W37`, `U3`, `A7`)
// ===========================================================================

#[tokio::test]
async fn cleanup_waits_for_zero_control_plane_pods_deletes_only_vc_synced_pods_and_logs_audit() {
    let cfg = make_lifecycle_config("kestrel-inst", "ws.kestrel.example", "gitops-ns", 25);
    let host = FakeLifecycleHost::default();
    let stream = host.set_stream("harbor", Lifecycle::Active);

    host.add_protected("PersistentVolumeClaim", "stream-harbor", "data-vc-harbor-0");
    host.add_protected(
        "PersistentVolumeClaim",
        "stream-harbor",
        "app-data-x-default-x-vc-harbor",
    );
    host.add_protected("Service", "stream-harbor", "vc-harbor");
    host.add_protected("Secret", "stream-harbor", "vc-harbor-access");
    let protected_before = host.protected_snapshot();

    let bare_label_pod = Pod {
        metadata: ObjectMeta {
            name: Some("bare-label-pod".to_owned()),
            namespace: Some("stream-harbor".to_owned()),
            uid: Some("uid-bare".to_owned()),
            labels: Some(BTreeMap::from([(
                VCLUSTER_MANAGED_BY_LABEL_KEY.to_owned(),
                "harbor".to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    let coredns_pod = Pod {
        metadata: ObjectMeta {
            name: Some("coredns-7c9f8b-abcde".to_owned()),
            namespace: Some("stream-harbor".to_owned()),
            uid: Some("uid-coredns".to_owned()),
            labels: Some(BTreeMap::from([("app".to_owned(), "coredns".to_owned())])),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    let snapshot_pod = Pod {
        metadata: ObjectMeta {
            name: Some("snapshot-job-001".to_owned()),
            namespace: Some("stream-harbor".to_owned()),
            uid: Some("uid-snap".to_owned()),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };

    host.set_pods(
        "stream-harbor",
        vec![
            make_control_plane_pod("harbor", "Running", false, true),
            make_synced_pod(
                "harbor",
                "worker-a-x-app-x-vc-harbor",
                "uid-w-a",
                false,
                Some(5),
            ),
            make_synced_pod(
                "harbor",
                "worker-b-x-app-x-vc-harbor",
                "uid-w-b",
                false,
                Some(90),
            ),
            bare_label_pod.clone(),
            coredns_pod.clone(),
            snapshot_pod.clone(),
        ],
    );

    let reconciler = PodCleanupReconciler::new(cfg, host.clone(), host.clone());

    assert_eq!(
        reconciler.reconcile_stream(&stream).await.unwrap(),
        PodCleanupOutcome::SkippedAwake {
            stream: stream.clone(),
            lifecycle: Lifecycle::Active,
        }
    );
    host.set_stream("harbor", Lifecycle::Draining);
    assert_eq!(
        reconciler.reconcile_stream(&stream).await.unwrap(),
        PodCleanupOutcome::SkippedAwake {
            stream: stream.clone(),
            lifecycle: Lifecycle::Draining,
        }
    );
    assert!(host.deleted_pod_records().is_empty());

    // Move to `sleeping` while `vc-harbor-0` is Running -> MUST refuse deletion and wait!
    host.set_stream("harbor", Lifecycle::Sleeping);
    assert_eq!(
        reconciler.reconcile_stream(&stream).await.unwrap(),
        PodCleanupOutcome::WaitingForControlPlaneStop {
            stream: stream.clone(),
            lifecycle: Lifecycle::Sleeping,
            active_control_plane_pods: vec!["vc-harbor-0".to_owned()],
        }
    );
    assert!(host.deleted_pod_records().is_empty());

    // Even while `vc-harbor-0` is terminating (deletionTimestamp set) but still Running -> MUST wait!
    host.set_pods(
        "stream-harbor",
        vec![
            make_control_plane_pod("harbor", "Running", true, true),
            make_synced_pod(
                "harbor",
                "worker-a-x-app-x-vc-harbor",
                "uid-w-a",
                false,
                Some(5),
            ),
            make_synced_pod(
                "harbor",
                "worker-b-x-app-x-vc-harbor",
                "uid-w-b",
                false,
                Some(90),
            ),
            bare_label_pod.clone(),
            coredns_pod.clone(),
            snapshot_pod.clone(),
        ],
    );
    assert!(matches!(
        reconciler.reconcile_stream(&stream).await.unwrap(),
        PodCleanupOutcome::WaitingForControlPlaneStop { .. }
    ));
    assert!(host.deleted_pod_records().is_empty());

    // Control plane has scaled to 0 (`vc-harbor-0` gone) -> deletes ONLY vc-harbor synced pods!
    // Worker A has shorter spec grace period (5s) -> preserved as 5s (never inflated to 25s).
    // Worker B has longer spec grace period (90s) -> capped to 25s (<= 30s rule A7).
    host.set_pods(
        "stream-harbor",
        vec![
            make_synced_pod(
                "harbor",
                "worker-b-x-app-x-vc-harbor",
                "uid-w-b",
                false,
                Some(90),
            ),
            make_synced_pod(
                "harbor",
                "worker-a-x-app-x-vc-harbor",
                "uid-w-a",
                false,
                Some(5),
            ),
            make_synced_pod(
                "harbor",
                "worker-c-x-app-x-vc-harbor",
                "uid-w-c",
                true,
                None,
            ),
            bare_label_pod,
            coredns_pod,
            snapshot_pod,
        ],
    );

    let capture = LogCapture::default();
    let subscriber = build_json_subscriber(LogLevel::Info, capture.clone());
    let outcome = {
        let _guard = tracing::subscriber::set_default(subscriber);
        reconciler.reconcile_stream(&stream).await.unwrap()
    };

    assert_eq!(
        outcome,
        PodCleanupOutcome::Cleaned {
            stream: stream.clone(),
            lifecycle: Lifecycle::Sleeping,
            removed_pods: vec![
                "worker-a-x-app-x-vc-harbor".to_owned(),
                "worker-b-x-app-x-vc-harbor".to_owned(),
            ],
            already_terminating_pods: vec!["worker-c-x-app-x-vc-harbor".to_owned()],
            skipped_precondition_pods: Vec::new(),
        }
    );

    assert_eq!(
        host.deleted_pod_records(),
        vec![
            (
                "stream-harbor".to_owned(),
                "worker-a-x-app-x-vc-harbor".to_owned(),
                5,
                Some("uid-w-a".to_owned()),
            ),
            (
                "stream-harbor".to_owned(),
                "worker-b-x-app-x-vc-harbor".to_owned(),
                25,
                Some("uid-w-b".to_owned()),
            ),
        ]
    );

    assert_eq!(
        host.remaining_pod_names("stream-harbor"),
        vec![
            "bare-label-pod".to_owned(),
            "coredns-7c9f8b-abcde".to_owned(),
            "snapshot-job-001".to_owned(),
            "worker-c-x-app-x-vc-harbor".to_owned(),
        ]
    );
    assert_eq!(host.protected_snapshot(), protected_before);

    let cleaned_log = capture
        .lines()
        .into_iter()
        .find(|line| line.get("event").and_then(|v| v.as_str()) == Some("synced_pods_cleaned"))
        .expect("expected structured synced_pods_cleaned audit event");
    assert_eq!(cleaned_log["task_id"], "betrieb");
    assert_eq!(cleaned_log["stream"], "harbor");
    assert_eq!(cleaned_log["removed_count"], 2);
    assert_eq!(cleaned_log["max_grace_period_secs"], 25);
    let removed_list = cleaned_log["removed_pods"].as_str().unwrap();
    assert!(removed_list.contains("worker-a-x-app-x-vc-harbor"));
    assert!(removed_list.contains("worker-b-x-app-x-vc-harbor"));
}

#[tokio::test]
async fn cleanup_emits_audit_log_on_partial_failure_and_skips_precondition_mismatch() {
    let cfg = make_lifecycle_config(
        "kestrel-inst",
        "ws.kestrel.example",
        "gitops-ns",
        DEFAULT_POD_GRACE_PERIOD_SECS,
    );
    let host = FakeLifecycleHost::default();
    let stream = host.set_stream("harbor", Lifecycle::Sleeping);
    host.set_pods(
        "stream-harbor",
        vec![
            make_synced_pod(
                "harbor",
                "pod-1-x-default-x-vc-harbor",
                "uid-1",
                false,
                None,
            ),
            make_synced_pod(
                "harbor",
                "pod-2-x-default-x-vc-harbor",
                "uid-2",
                false,
                None,
            ),
            make_synced_pod(
                "harbor",
                "pod-3-x-default-x-vc-harbor",
                "uid-3",
                false,
                None,
            ),
        ],
    );
    // pod-1 deletes cleanly, pod-2 hits 409/412 UID precondition mismatch (recreated), pod-3 errors.
    host.set_delete_override(
        "pod-2-x-default-x-vc-harbor",
        Ok(DeletePodOutcome::PreconditionMismatch),
    );
    host.set_delete_override(
        "pod-3-x-default-x-vc-harbor",
        Err(LifecycleError::StoreUnavailable {
            operation: "delete_synced_pod",
            status_code: Some(503),
        }),
    );

    let capture = LogCapture::default();
    let subscriber = build_json_subscriber(LogLevel::Info, capture.clone());
    let reconciler = PodCleanupReconciler::new(cfg, host.clone(), host.clone());
    let err = {
        let _guard = tracing::subscriber::set_default(subscriber);
        reconciler.reconcile_stream(&stream).await.unwrap_err()
    };
    assert_eq!(err.code(), "lifecycle-store-unavailable");

    // Audit log MUST still report `pod-1` even though `pod-3` failed in the same pass!
    let cleaned_log = capture
        .lines()
        .into_iter()
        .find(|line| line.get("event").and_then(|v| v.as_str()) == Some("synced_pods_cleaned"))
        .expect("partial pass must still emit synced_pods_cleaned audit event");
    assert_eq!(cleaned_log["removed_count"], 1);
    assert_eq!(cleaned_log["skipped_precondition_count"], 1);
    assert!(
        cleaned_log["removed_pods"]
            .as_str()
            .unwrap()
            .contains("pod-1-x-default-x-vc-harbor")
    );
}

#[tokio::test]
async fn cleanup_aborts_on_concurrent_wake_race_toctou() {
    let cfg = make_lifecycle_config(
        "kestrel-inst",
        "ws.kestrel.example",
        "gitops-ns",
        DEFAULT_POD_GRACE_PERIOD_SECS,
    );
    let host = FakeLifecycleHost::default();
    let stream = host.set_stream("harbor", Lifecycle::Sleeping);
    host.set_pods(
        "stream-harbor",
        vec![make_synced_pod(
            "harbor",
            "api-x-default-x-vc-harbor",
            "uid-1",
            false,
            None,
        )],
    );
    // Simulate Stream waking right after `list_pods` finishes and before `delete_pod` runs.
    host.wake_stream_on_next_list_pods(stream.clone());

    let reconciler = PodCleanupReconciler::new(cfg, host.clone(), host.clone());
    let stale_snapshot = LifecycleStreamSnapshot {
        name: stream.clone(),
        namespace: stream.namespace(),
        lifecycle: Lifecycle::Sleeping,
    };
    let outcome = reconciler
        .reconcile_snapshot(&stale_snapshot)
        .await
        .unwrap();
    assert_eq!(
        outcome,
        PodCleanupOutcome::SkippedAwake {
            stream,
            lifecycle: Lifecycle::Active,
        }
    );
    assert!(
        host.deleted_pod_records().is_empty(),
        "zero pods may be deleted if the Stream woke concurrently"
    );
}

#[tokio::test]
async fn cleanup_enforces_a7_bounds_zero_force_delete_and_env_auto_enable() {
    let inst = DnsLabel::parse("kestrel-inst", "installationName").unwrap();
    let del_ns = DnsLabel::parse("gitops-ns", "deliveryNamespace").unwrap();

    // Grace period 0 (force-delete) AND 31 (> A7 max) both fail closed!
    for invalid_grace in [0, 31] {
        let err = LifecycleConfig::new(
            inst.clone(),
            "ws.kestrel.example",
            del_ns.clone(),
            invalid_grace,
            Duration::from_secs(30),
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(err.code(), "lifecycle-grace-period-out-of-bounds");
    }

    // Env loader auto-activates when delivery namespace + labelPrefix are present (W33 fail-safe),
    // and respects explicit `WORKSPACE_CONTROLLER_LIFECYCLE_ENABLED=false` opt-out.
    let ctrl = ControllerConfig::from_yaml_and_env(
        Some("namespace: ctrl-ns\nholderIdentity: ctrl-0\ninstallationName: kestrel-inst\n"),
        |_| None,
    )
    .unwrap();
    assert_eq!(
        LifecycleConfig::from_controller_config_and_env(&ctrl, |_| None).unwrap(),
        None
    );
    let enabled_env = BTreeMap::from([
        (
            "WORKSPACE_CONTROLLER_DELIVERY_NAMESPACE".to_owned(),
            "gitops-ns".to_owned(),
        ),
        (
            "WORKSPACE_CONTROLLER_LABEL_PREFIX".to_owned(),
            "ws.kestrel.example".to_owned(),
        ),
    ]);
    let auto_cfg =
        LifecycleConfig::from_controller_config_and_env(&ctrl, |k| enabled_env.get(k).cloned())
            .unwrap()
            .expect("lifecycle cleanup must auto-enable when delivery namespace is configured");
    assert_eq!(auto_cfg.delivery_namespace().as_str(), "gitops-ns");

    let mut opt_out_env = enabled_env;
    opt_out_env.insert(
        "WORKSPACE_CONTROLLER_LIFECYCLE_ENABLED".to_owned(),
        "false".to_owned(),
    );
    assert_eq!(
        LifecycleConfig::from_controller_config_and_env(&ctrl, |k| opt_out_env.get(k).cloned())
            .unwrap(),
        None
    );
}

#[test]
fn lifecycle_namespace_parser_and_pod_predicates_reject_spoofing_across_streams() {
    let cfg = make_lifecycle_config("kestrel-inst", "ws.kestrel.example", "gitops-ns", 30);
    let harbor = StreamName::parse("harbor").unwrap();
    let beacon = StreamName::parse("beacon").unwrap();

    let beacon_pod = make_synced_pod("beacon", "api-x-default-x-vc-beacon", "uid-b", false, None);
    assert!(!is_synced_workload_pod(&harbor, &beacon_pod));
    assert!(is_synced_workload_pod(&beacon, &beacon_pod));

    // A synced pod carrying `app=vcluster,release=vc-harbor` alongside `vcluster.loft.sh/managed-by: vc-harbor`
    // MUST still be treated as a synced workload pod (never able to block sleep as a fake CP pod).
    let mut spoofed_cp = make_synced_pod("harbor", "vc-harbor-99", "uid-spoof", false, None);
    spoofed_cp
        .metadata
        .labels
        .as_mut()
        .unwrap()
        .insert("app".to_owned(), "vcluster".to_owned());
    spoofed_cp
        .metadata
        .labels
        .as_mut()
        .unwrap()
        .insert("release".to_owned(), "vc-harbor".to_owned());
    assert!(is_synced_workload_pod(&harbor, &spoofed_cp));
    assert!(!is_active_control_plane_pod(&harbor, &spoofed_cp));

    let stopped_cp = make_control_plane_pod("harbor", "Succeeded", false, false);
    assert!(!is_active_control_plane_pod(&harbor, &stopped_cp));

    let foreign_ns = Namespace {
        metadata: ObjectMeta {
            name: Some("stream-harbor".to_owned()),
            labels: Some(BTreeMap::from([
                (cfg.stream_label_key(), "harbor".to_owned()),
                (cfg.lifecycle_label_key(), "sleeping".to_owned()),
                (cfg.installation_label_key(), "other-inst".to_owned()),
            ])),
            ..ObjectMeta::default()
        },
        ..Namespace::default()
    };
    assert!(parse_lifecycle_stream_namespace(&cfg, &foreign_ns).is_none());
}

// ===========================================================================
// 3. Detached Prune-Status Reporter Tests (`SPEC.md` §4.6, `W36`)
// ===========================================================================

#[tokio::test]
async fn detached_prune_reporter_fails_closed_on_remaining_objects_or_unverified_checks() {
    let host = FakeLifecycleHost::default();
    let stream = host.set_stream("harbor", Lifecycle::Sleeping);
    host.set_remaining_detached(&stream, Vec::new());
    host.set_unverified_detached(&stream, Vec::new());

    let reporter = DetachedPruneReporter::new(host.clone(), host.clone());

    // Not detached yet -> ALWAYS `ready_for_deletion: false` even with 0 remaining objects!
    let sleeping_report = reporter.report_stream(&stream).await.unwrap().unwrap();
    assert!(!sleeping_report.ready_for_deletion);
    assert_eq!(sleeping_report.lifecycle, Lifecycle::Sleeping);

    // Detached with 0 remaining objects BUT unverified gateway/identity checks -> MUST fail closed!
    host.set_stream("harbor", Lifecycle::Detached);
    host.set_unverified_detached(
        &stream,
        vec![
            UNVERIFIED_CHECK_IDENTITY_REGISTRATION.to_owned(),
            UNVERIFIED_CHECK_GATEWAY_SETTINGS.to_owned(),
        ],
    );
    let unverified_report = reporter.report_stream(&stream).await.unwrap().unwrap();
    assert!(
        !unverified_report.ready_for_deletion,
        "ready_for_deletion MUST stay false whenever any §4.6 check is unverified"
    );
    assert_eq!(
        unverified_report.unverified_checks,
        vec![
            UNVERIFIED_CHECK_GATEWAY_SETTINGS.to_owned(),
            UNVERIFIED_CHECK_IDENTITY_REGISTRATION.to_owned(),
        ]
    );

    // Clear unverified checks; test remaining objects across every §4.6 category.
    host.set_unverified_detached(&stream, Vec::new());
    let all_objects = vec![
        ObjectRef::namespaced("TLSRoute", "stream-harbor", "vc-harbor"),
        ObjectRef::cluster("NodePool", "stream-harbor"),
        ObjectRef::cluster("FlowSchema", "stream-harbor"),
        ObjectRef::cluster("ClusterRole", "vc-harbor"),
        ObjectRef::cluster("ClusterRoleBinding", "vc-harbor"),
        ObjectRef::cluster("ClusterSPIFFEID", "stream-harbor"),
        ObjectRef::namespaced("Application", "gitops-ns", "stream-harbor-root"),
        ObjectRef::namespaced("AppProject", "gitops-ns", "stream-harbor"),
        ObjectRef::cluster("IdentityIssuerRegistration", "harbor"),
    ];
    host.set_remaining_detached(&stream, all_objects.clone());

    let blocked = reporter.report_stream(&stream).await.unwrap().unwrap();
    assert!(!blocked.ready_for_deletion);
    let mut expected_sorted = all_objects.clone();
    expected_sorted.sort();
    assert_eq!(blocked.remaining_objects, expected_sorted);

    // Even a single remaining object keeps `ready_for_deletion: false`.
    for single in all_objects {
        host.set_remaining_detached(&stream, vec![single.clone()]);
        let partial = reporter.report_stream(&stream).await.unwrap().unwrap();
        assert!(
            !partial.ready_for_deletion,
            "must stay false while {single:?} remains"
        );
        assert_eq!(partial.remaining_objects, vec![single]);
    }

    // Transient API failure fails closed (`Err`, never `ready_for_deletion: true`).
    host.set_remaining_detached(&stream, Vec::new());
    host.set_inspector_error(Some(LifecycleError::StoreUnavailable {
        operation: "list_nodepools",
        status_code: Some(503),
    }));
    assert_eq!(
        reporter.report_stream(&stream).await.unwrap_err().code(),
        "lifecycle-store-unavailable"
    );
    host.set_inspector_error(None);

    // Once detached, 0 remaining objects, AND 0 unverified checks -> `ready_for_deletion: true`!
    let capture = LogCapture::default();
    let subscriber = build_json_subscriber(LogLevel::Info, capture.clone());
    let ready = {
        let _guard = tracing::subscriber::set_default(subscriber);
        reporter.report_stream(&stream).await.unwrap().unwrap()
    };
    assert!(ready.ready_for_deletion);
    assert!(ready.remaining_objects.is_empty());
    assert!(ready.unverified_checks.is_empty());

    let log_entry = capture
        .lines()
        .into_iter()
        .find(|line| line.get("event").and_then(|v| v.as_str()) == Some("detached_prune_status"))
        .expect("expected detached_prune_status JSON log");
    assert_eq!(log_entry["task_id"], "betrieb");
    assert_eq!(log_entry["stream"], "harbor");
    assert_eq!(log_entry["ready_for_deletion"], true);
    assert_eq!(log_entry["remaining_count"], 0);
    assert_eq!(log_entry["unverified_count"], 0);
}

// ===========================================================================
// 4. Planted-Fault Assertions (Issue #18 Proof Bullet 2 & W37)
// ===========================================================================

#[tokio::test]
async fn planted_fault_deleting_pods_while_control_plane_running_is_caught_by_store_oracle() {
    let cfg = make_lifecycle_config("kestrel-inst", "ws.kestrel.example", "gitops-ns", 30);
    let host = FakeLifecycleHost::default();
    let stream = host.set_stream("harbor", Lifecycle::Sleeping);
    host.set_pods(
        "stream-harbor",
        vec![
            make_control_plane_pod("harbor", "Pending", false, false),
            make_synced_pod("harbor", "api-x-default-x-vc-harbor", "uid-1", false, None),
        ],
    );

    // Planted fault: a cleaner bypassing the zero-control-plane gate and attempting `delete_pod`
    // while `vc-harbor-0` is active is caught immediately by the store's live invariant oracle!
    let planted_err = host
        .delete_pod(
            "stream-harbor",
            "api-x-default-x-vc-harbor",
            30,
            Some("uid-1"),
        )
        .await
        .unwrap_err();
    assert_eq!(planted_err.code(), "lifecycle-scope-violation");
    assert!(host.deleted_pod_records().is_empty());

    // Real PodCleanupReconciler enforces the gate cleanly without ever triggering the violation!
    let reconciler = PodCleanupReconciler::new(cfg, host.clone(), host.clone());
    let outcome = reconciler.reconcile_stream(&stream).await.unwrap();
    assert_eq!(
        outcome,
        PodCleanupOutcome::WaitingForControlPlaneStop {
            stream,
            lifecycle: Lifecycle::Sleeping,
            active_control_plane_pods: vec!["vc-harbor-0".to_owned()],
        }
    );
    assert!(host.deleted_pod_records().is_empty());
}

#[test]
fn planted_fault_w37_leaked_delete_or_escalation_verb_is_caught() {
    let stream = StreamName::parse("harbor").unwrap();
    let spec = spec_controller_rbac(&stream, "webhook-hmac");

    assert!(verify_controller_rbac_spec_w37(&spec).is_ok());

    for (api_group, resource, verb) in [
        ("", "namespaces", "delete"),
        ("", "namespaces/finalize", "delete"),
        ("", "persistentvolumeclaims", "delete"),
        ("", "persistentvolumeclaims", "deletecollection"),
        ("", "persistentvolumes", "delete"),
        ("", "persistentvolumes", "*"),
        ("", "*", "delete"),
        ("*", "namespaces", "delete"),
        ("rbac.authorization.k8s.io", "clusterrolebindings", "create"),
        ("rbac.authorization.k8s.io", "roles", "patch"),
        ("", "serviceaccounts", "impersonate"),
        ("rbac.authorization.k8s.io", "clusterroles", "escalate"),
        ("rbac.authorization.k8s.io", "clusterroles", "bind"),
    ] {
        let mut tampered = spec.clone();
        tampered.cluster_readonly_rules.push(PolicyRule {
            api_groups: Some(vec![api_group.to_owned()]),
            resources: Some(vec![resource.to_owned()]),
            verbs: vec![verb.to_owned()],
            ..PolicyRule::default()
        });
        let err = verify_controller_rbac_spec_w37(&tampered).unwrap_err();
        assert_eq!(
            err.code(),
            "lifecycle-w37-forbidden-rbac-verb",
            "planted ({api_group}, {resource}, {verb}) leak must be caught"
        );
    }

    let direct_check = vec![PolicyRule {
        api_groups: Some(vec!["*".to_owned()]),
        resources: Some(vec!["*".to_owned()]),
        verbs: vec!["*".to_owned()],
        ..PolicyRule::default()
    }];
    assert_eq!(
        verify_rbac_rules_w37(&direct_check).unwrap_err().code(),
        "lifecycle-w37-forbidden-rbac-verb"
    );
}

// ===========================================================================
// 5. Opt-in Live Real vCluster / Kubernetes Verification Tests (`--ignored`)
// ===========================================================================

#[tokio::test]
#[ignore = "requires a live vCluster kubeconfig via WS7_LIVE_VCLUSTER_KUBECONFIG"]
async fn live_real_vcluster_rbac_reconciler_proof() {
    let kubeconfig_path = std::env::var("WS7_LIVE_VCLUSTER_KUBECONFIG")
        .expect("set WS7_LIVE_VCLUSTER_KUBECONFIG to a live vCluster kubeconfig YAML path");
    let stream_raw = std::env::var("WS7_LIVE_STREAM_NAME").unwrap_or_else(|_| "ws7live".to_owned());
    let stream = StreamName::parse(&stream_raw).expect("valid StreamName");

    let kubeconfig_yaml =
        std::fs::read_to_string(&kubeconfig_path).expect("read live vCluster kubeconfig YAML");

    let parsed_doc =
        workspace_model::strict_yaml::parse_strict_yaml(&kubeconfig_yaml).expect("strict YAML");
    let server_url = parsed_doc["clusters"][0]["cluster"]["server"]
        .as_str()
        .expect("kubeconfig server URL")
        .to_owned();
    let policy = ServerUrlPolicy::ExactHttps(server_url);

    let secret = make_access_secret(&stream.namespace(), stream.as_str(), &kubeconfig_yaml);
    let creds = extract_virtual_credentials_from_secret(&stream, &secret, &policy)
        .expect("live vCluster kubeconfig must pass strict TLS + YAML validation");
    let creds_direct = parse_virtual_kubeconfig_yaml(&stream, &kubeconfig_yaml, &policy)
        .expect("direct parser parity");
    assert_eq!(creds.server, creds_direct.server);

    let factory = KubeVirtualClientFactory::new();
    let guard = factory
        .connect(&creds)
        .await
        .expect("connect to live vCluster with strict TLS CA verification");

    let cfg = make_rbac_config(
        "kestrel-inst",
        "kestrel-fac",
        "ws.kestrel.example",
        "/{factory}/{stream}/{role}",
    )
    .with_server_url_policy(policy);
    let host = FakeHostForRbac::default();
    let reconciler = VirtualRbacReconciler::new(cfg.clone(), host.clone(), host.clone(), factory);

    // 1. Reconcile `access: gitops` against the LIVE vCluster API server.
    let out_gitops = reconciler
        .reconcile_virtual_cluster(&stream, AccessMode::Gitops, &guard)
        .await
        .expect("reconcile gitops against live vCluster");
    assert!(matches!(
        out_gitops,
        VirtualRbacOutcome::Reconciled {
            access: AccessMode::Gitops,
            role_action: RbacObjectAction::Created | RbacObjectAction::Updated,
            binding_action: RbacObjectAction::Created | RbacObjectAction::Updated,
            ..
        }
    ));

    let live_role_v1 = guard
        .get_cluster_role(WORKSPACE_MEMBERS_OBJECT_NAME)
        .await
        .unwrap()
        .expect("ClusterRole/workspace-members must exist in live vCluster");
    assert_eq!(
        live_role_v1.rules,
        Some(workspace_members_policy_rules(AccessMode::Gitops))
    );
    assert!(live_role_v1.aggregation_rule.is_none());
    let rv_role_v1 = live_role_v1.metadata.resource_version.clone().unwrap();

    let live_binding_v1 = guard
        .get_cluster_role_binding(WORKSPACE_MEMBERS_OBJECT_NAME)
        .await
        .unwrap()
        .expect("ClusterRoleBinding/workspace-members must exist in live vCluster");
    let binding_uid = live_binding_v1.metadata.uid.clone().unwrap();
    let rv_binding_v1 = live_binding_v1.metadata.resource_version.clone().unwrap();
    assert_eq!(live_binding_v1.role_ref, workspace_members_role_ref());

    // 2. Repeat unchanged reconcile -> Noop on both AND live resourceVersions unchanged!
    let out_noop = reconciler
        .reconcile_virtual_cluster(&stream, AccessMode::Gitops, &guard)
        .await
        .expect("unchanged gitops reconcile");
    assert_eq!(
        out_noop,
        VirtualRbacOutcome::Reconciled {
            stream: stream.clone(),
            access: AccessMode::Gitops,
            role_action: RbacObjectAction::Noop,
            binding_action: RbacObjectAction::Noop,
        }
    );
    assert_eq!(
        guard
            .get_cluster_role(WORKSPACE_MEMBERS_OBJECT_NAME)
            .await
            .unwrap()
            .unwrap()
            .metadata
            .resource_version
            .as_deref(),
        Some(rv_role_v1.as_str())
    );
    assert_eq!(
        guard
            .get_cluster_role_binding(WORKSPACE_MEMBERS_OBJECT_NAME)
            .await
            .unwrap()
            .unwrap()
            .metadata
            .resource_version
            .as_deref(),
        Some(rv_binding_v1.as_str())
    );

    // 3. Inject targeted rogue ClusterRole + aggregationRule drift and wait deterministically for
    //    `clusterrole-aggregation-controller` to act before proving clean repair!
    let raw_kube_cfg = workspace_controller::rbac::build_kube_config_from_credentials(&creds)
        .await
        .expect("build raw kube::Config for drift injection");
    let raw_client = kube::Client::try_from(raw_kube_cfg).expect("build raw kube::Client");
    let raw_cr_api: kube::Api<ClusterRole> = kube::Api::all(raw_client.clone());

    let rogue_donor_name = "ws7-drift-donor";
    let rogue_donor = ClusterRole {
        metadata: ObjectMeta {
            name: Some(rogue_donor_name.to_owned()),
            labels: Some(BTreeMap::from([(
                "ws7-drift-test".to_owned(),
                "true".to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        aggregation_rule: None,
        rules: Some(vec![PolicyRule {
            api_groups: Some(vec![String::new()]),
            resources: Some(vec!["secrets".to_owned()]),
            verbs: vec!["get".to_owned(), "delete".to_owned()],
            ..PolicyRule::default()
        }]),
    };
    let _ = raw_cr_api
        .patch(
            rogue_donor_name,
            &kube::api::PatchParams::apply("drift-injector").force(),
            &kube::api::Patch::Apply(&rogue_donor),
        )
        .await
        .expect("create targeted drift donor ClusterRole");

    let mut drifted_cr = raw_cr_api.get(WORKSPACE_MEMBERS_OBJECT_NAME).await.unwrap();
    drifted_cr.aggregation_rule = Some(AggregationRule {
        cluster_role_selectors: Some(vec![LabelSelector {
            match_labels: Some(BTreeMap::from([(
                "ws7-drift-test".to_owned(),
                "true".to_owned(),
            )])),
            ..LabelSelector::default()
        }]),
    });
    raw_cr_api
        .replace(
            WORKSPACE_MEMBERS_OBJECT_NAME,
            &kube::api::PostParams {
                field_manager: Some("drift-injector".to_owned()),
                ..kube::api::PostParams::default()
            },
            &drifted_cr,
        )
        .await
        .expect("inject targeted aggregationRule drift");

    // Poll deterministically (up to 3s) until clusterrole-aggregation-controller overwrites rules
    // with the rogue `secrets` rule, eliminating blind sleep flakiness.
    let mut saw_aggregated_secrets = false;
    for _ in 0..60 {
        let cur = raw_cr_api.get(WORKSPACE_MEMBERS_OBJECT_NAME).await.unwrap();
        let has_secrets = cur.rules.iter().flatten().any(|r| {
            r.resources
                .as_deref()
                .is_some_and(|res| res.iter().any(|x| x == "secrets"))
        });
        if has_secrets {
            saw_aggregated_secrets = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        saw_aggregated_secrets,
        "expected kube-controller-manager to aggregate rogue secrets rule before repair"
    );

    let out_repaired = reconciler
        .reconcile_virtual_cluster(&stream, AccessMode::Gitops, &guard)
        .await
        .expect("repair drifted ClusterRole in live vCluster");
    assert_eq!(
        out_repaired,
        VirtualRbacOutcome::Reconciled {
            stream: stream.clone(),
            access: AccessMode::Gitops,
            role_action: RbacObjectAction::Updated,
            binding_action: RbacObjectAction::Noop,
        }
    );

    let _ = raw_cr_api
        .delete(rogue_donor_name, &kube::api::DeleteParams::default())
        .await;

    let live_repaired = guard
        .get_cluster_role(WORKSPACE_MEMBERS_OBJECT_NAME)
        .await
        .unwrap()
        .unwrap();
    assert!(
        live_repaired.aggregation_rule.is_none(),
        "live rogue aggregationRule must be cleared"
    );
    assert_eq!(
        live_repaired.rules,
        Some(workspace_members_policy_rules(AccessMode::Gitops)),
        "live drifted secrets/delete rule must be completely removed"
    );

    // 3b. Inject direct rogue create/delete pod rules into ClusterRole/workspace-members and prove
    //     self-healing on next reconcile!
    let mut direct_drifted = raw_cr_api.get(WORKSPACE_MEMBERS_OBJECT_NAME).await.unwrap();
    direct_drifted
        .rules
        .get_or_insert_with(Vec::new)
        .push(PolicyRule {
            api_groups: Some(vec![String::new()]),
            resources: Some(vec!["pods".to_owned()]),
            verbs: vec!["create".to_owned(), "delete".to_owned()],
            ..PolicyRule::default()
        });
    raw_cr_api
        .replace(
            WORKSPACE_MEMBERS_OBJECT_NAME,
            &kube::api::PostParams {
                field_manager: Some("drift-injector".to_owned()),
                ..kube::api::PostParams::default()
            },
            &direct_drifted,
        )
        .await
        .expect("inject direct rogue pods create/delete rule");

    let out_direct_repaired = reconciler
        .reconcile_virtual_cluster(&stream, AccessMode::Gitops, &guard)
        .await
        .expect("self-heal direct rogue rules in live vCluster");
    assert_eq!(
        out_direct_repaired,
        VirtualRbacOutcome::Reconciled {
            stream: stream.clone(),
            access: AccessMode::Gitops,
            role_action: RbacObjectAction::Updated,
            binding_action: RbacObjectAction::Noop,
        }
    );
    assert_eq!(
        guard
            .get_cluster_role(WORKSPACE_MEMBERS_OBJECT_NAME)
            .await
            .unwrap()
            .unwrap()
            .rules,
        Some(workspace_members_policy_rules(AccessMode::Gitops)),
        "direct rogue create/delete pod rules must be self-healed"
    );

    // 3c. Prove REAL Kubernetes RBAC authorizer inside live vCluster enforces gitops view!
    let sar_api: kube::Api<SubjectAccessReview> = kube::Api::all(raw_client.clone());
    let check_allowed = |group: String, verb: &str, resource: &str| {
        let sar_api = sar_api.clone();
        let verb = verb.to_owned();
        let resource = resource.to_owned();
        async move {
            let req = SubjectAccessReview {
                spec: SubjectAccessReviewSpec {
                    user: Some("member-1".to_owned()),
                    groups: Some(vec![group]),
                    resource_attributes: Some(ResourceAttributes {
                        namespace: Some("default".to_owned()),
                        verb: Some(verb),
                        resource: Some(resource),
                        ..ResourceAttributes::default()
                    }),
                    ..SubjectAccessReviewSpec::default()
                },
                ..SubjectAccessReview::default()
            };
            sar_api
                .create(&kube::api::PostParams::default(), &req)
                .await
                .expect("SubjectAccessReview call against live vCluster")
                .status
                .expect("SAR status")
                .allowed
        }
    };
    let gitops_group = format!("/kestrel-fac/{}/gitops", stream.as_str());
    assert!(check_allowed(gitops_group.clone(), "get", "pods").await);
    assert!(check_allowed(gitops_group.clone(), "list", "pods").await);
    assert!(!check_allowed(gitops_group.clone(), "create", "pods").await);
    assert!(!check_allowed(gitops_group.clone(), "delete", "pods").await);
    assert!(!check_allowed(gitops_group.clone(), "get", "secrets").await);

    // 4. Transition live Stream to `access: admin` -> ClusterRole updates in place to cluster-admin
    //    AND ClusterRoleBinding updates subjects in place with IDENTICAL UID & immutable roleRef!
    let out_admin = reconciler
        .reconcile_virtual_cluster(&stream, AccessMode::Admin, &guard)
        .await
        .expect("transition live vCluster to access: admin");
    assert_eq!(
        out_admin,
        VirtualRbacOutcome::Reconciled {
            stream: stream.clone(),
            access: AccessMode::Admin,
            role_action: RbacObjectAction::Updated,
            binding_action: RbacObjectAction::Updated,
        }
    );

    let live_admin_binding = guard
        .get_cluster_role_binding(WORKSPACE_MEMBERS_OBJECT_NAME)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        live_admin_binding.metadata.uid.as_deref(),
        Some(binding_uid.as_str())
    );
    assert_eq!(live_admin_binding.role_ref, workspace_members_role_ref());

    let admin_group = format!("/kestrel-fac/{}/admin", stream.as_str());
    assert!(check_allowed(admin_group.clone(), "get", "pods").await);
    assert!(check_allowed(admin_group.clone(), "list", "pods").await);
    assert!(check_allowed(admin_group.clone(), "create", "pods").await);
    assert!(check_allowed(admin_group.clone(), "delete", "pods").await);
    assert!(check_allowed(admin_group, "get", "secrets").await);
    assert!(!check_allowed(gitops_group, "get", "pods").await);

    // 5. Prove VirtualRbacGuard rejects writing a second RBAC object even with live client!
    let second_role = ClusterRole {
        metadata: ObjectMeta {
            name: Some("ws7-planted-second-role".to_owned()),
            ..ObjectMeta::default()
        },
        aggregation_rule: None,
        rules: Some(workspace_members_policy_rules(AccessMode::Admin)),
    };
    let guard_err = guard
        .apply_cluster_role(&second_role, false)
        .await
        .unwrap_err();
    assert_eq!(guard_err.code(), "rbac-virtual-write-scope-violation");
    assert!(
        raw_cr_api
            .get_opt("ws7-planted-second-role")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
#[ignore = "requires a live vCluster kubeconfig via WS7_LIVE_VCLUSTER_KUBECONFIG"]
async fn live_real_k8s_lifecycle_cleanup_and_detached_prune_proof() {
    let kubeconfig_path = std::env::var("WS7_LIVE_VCLUSTER_KUBECONFIG")
        .expect("set WS7_LIVE_VCLUSTER_KUBECONFIG to a live vCluster kubeconfig YAML path");
    let kubeconfig_yaml =
        std::fs::read_to_string(&kubeconfig_path).expect("read live kubeconfig YAML");

    let parsed_doc =
        workspace_model::strict_yaml::parse_strict_yaml(&kubeconfig_yaml).expect("strict YAML");
    let server_url = parsed_doc["clusters"][0]["cluster"]["server"]
        .as_str()
        .expect("kubeconfig server URL")
        .to_owned();
    let probe_stream = StreamName::parse("ws7sleep").unwrap();
    let policy = ServerUrlPolicy::ExactHttps(server_url);
    let creds = parse_virtual_kubeconfig_yaml(&probe_stream, &kubeconfig_yaml, &policy).unwrap();
    let kube_cfg = workspace_controller::rbac::build_kube_config_from_credentials(&creds)
        .await
        .unwrap();
    let client = kube::Client::try_from(kube_cfg).unwrap();

    let cfg = make_lifecycle_config("kestrel-inst", "ws.kestrel.example", "gitops-ns", 15)
        .with_allow_missing_crds(true);
    let ns_name = probe_stream.namespace(); // "stream-ws7sleep"

    let ns_api: kube::Api<Namespace> = kube::Api::all(client.clone());
    let pod_api: kube::Api<Pod> = kube::Api::namespaced(client.clone(), &ns_name);
    let pvc_api: kube::Api<PersistentVolumeClaim> = kube::Api::namespaced(client.clone(), &ns_name);
    let svc_api: kube::Api<Service> = kube::Api::namespaced(client.clone(), &ns_name);
    let sec_api: kube::Api<Secret> = kube::Api::namespaced(client.clone(), &ns_name);
    let cr_api: kube::Api<ClusterRole> = kube::Api::all(client.clone());
    let crb_api: kube::Api<ClusterRoleBinding> = kube::Api::all(client.clone());
    let fs_api: kube::Api<FlowSchema> = kube::Api::all(client.clone());

    // 1. Seed real Namespace `stream-ws7sleep` (`lifecycle: sleeping`) + PVC + Service + Secret.
    let ns_obj = Namespace {
        metadata: ObjectMeta {
            name: Some(ns_name.clone()),
            labels: Some(BTreeMap::from([
                (cfg.stream_label_key(), probe_stream.as_str().to_owned()),
                (cfg.lifecycle_label_key(), "sleeping".to_owned()),
                (cfg.installation_label_key(), "kestrel-inst".to_owned()),
            ])),
            ..ObjectMeta::default()
        },
        ..Namespace::default()
    };
    ns_api
        .patch(
            &ns_name,
            &kube::api::PatchParams::apply("ws7-live-test").force(),
            &kube::api::Patch::Apply(&ns_obj),
        )
        .await
        .expect("create live stream-ws7sleep namespace");

    let pvc = PersistentVolumeClaim {
        metadata: ObjectMeta {
            name: Some("data-vc-ws7sleep-0".to_owned()),
            namespace: Some(ns_name.clone()),
            ..ObjectMeta::default()
        },
        spec: Some(PersistentVolumeClaimSpec {
            access_modes: Some(vec!["ReadWriteOnce".to_owned()]),
            resources: Some(VolumeResourceRequirements {
                requests: Some(BTreeMap::from([(
                    "storage".to_owned(),
                    Quantity("1Gi".to_owned()),
                )])),
                ..VolumeResourceRequirements::default()
            }),
            ..PersistentVolumeClaimSpec::default()
        }),
        ..PersistentVolumeClaim::default()
    };
    let _ = pvc_api
        .create(&kube::api::PostParams::default(), &pvc)
        .await;

    let svc = Service {
        metadata: ObjectMeta {
            name: Some("vc-ws7sleep".to_owned()),
            namespace: Some(ns_name.clone()),
            ..ObjectMeta::default()
        },
        spec: Some(ServiceSpec {
            ports: Some(vec![ServicePort {
                port: 443,
                ..ServicePort::default()
            }]),
            ..ServiceSpec::default()
        }),
        ..Service::default()
    };
    let _ = svc_api
        .create(&kube::api::PostParams::default(), &svc)
        .await;

    let sec = Secret {
        metadata: ObjectMeta {
            name: Some("vc-ws7sleep-access".to_owned()),
            namespace: Some(ns_name.clone()),
            ..ObjectMeta::default()
        },
        ..Secret::default()
    };
    let _ = sec_api
        .create(&kube::api::PostParams::default(), &sec)
        .await;

    let dummy_spec = || {
        Some(PodSpec {
            termination_grace_period_seconds: Some(10),
            containers: vec![Container {
                name: "pause".to_owned(),
                image: Some("registry.invalid/pause:0.0".to_owned()),
                ..Container::default()
            }],
            ..PodSpec::default()
        })
    };

    // Seed real control-plane pod, 2 synced workload pods, bare-label pod, coredns pod, snapshot pod.
    for pod in [
        Pod {
            metadata: ObjectMeta {
                name: Some("vc-ws7sleep-0".to_owned()),
                namespace: Some(ns_name.clone()),
                labels: Some(BTreeMap::from([
                    ("app".to_owned(), "vcluster".to_owned()),
                    ("release".to_owned(), "vc-ws7sleep".to_owned()),
                ])),
                ..ObjectMeta::default()
            },
            spec: dummy_spec(),
            ..Pod::default()
        },
        Pod {
            metadata: ObjectMeta {
                name: Some("work-a-x-default-x-vc-ws7sleep".to_owned()),
                namespace: Some(ns_name.clone()),
                labels: Some(BTreeMap::from([(
                    VCLUSTER_MANAGED_BY_LABEL_KEY.to_owned(),
                    "vc-ws7sleep".to_owned(),
                )])),
                ..ObjectMeta::default()
            },
            spec: dummy_spec(),
            ..Pod::default()
        },
        Pod {
            metadata: ObjectMeta {
                name: Some("bare-label-pod".to_owned()),
                namespace: Some(ns_name.clone()),
                labels: Some(BTreeMap::from([(
                    VCLUSTER_MANAGED_BY_LABEL_KEY.to_owned(),
                    "ws7sleep".to_owned(),
                )])),
                ..ObjectMeta::default()
            },
            spec: dummy_spec(),
            ..Pod::default()
        },
        Pod {
            metadata: ObjectMeta {
                name: Some("coredns-host-0".to_owned()),
                namespace: Some(ns_name.clone()),
                labels: Some(BTreeMap::from([("app".to_owned(), "coredns".to_owned())])),
                ..ObjectMeta::default()
            },
            spec: dummy_spec(),
            ..Pod::default()
        },
        Pod {
            metadata: ObjectMeta {
                name: Some("snapshot-job-0".to_owned()),
                namespace: Some(ns_name.clone()),
                ..ObjectMeta::default()
            },
            spec: dummy_spec(),
            ..Pod::default()
        },
    ] {
        pod_api
            .create(&kube::api::PostParams::default(), &pod)
            .await
            .expect("create live test pod");
    }

    let discovery = KubeLifecycleStreamDiscovery::new(client.clone(), cfg.clone());
    let cleanup_store = KubeHostCleanupStore::new(client.clone());
    let cleanup = PodCleanupReconciler::new(cfg.clone(), discovery.clone(), cleanup_store);

    // 2. While `vc-ws7sleep-0` exists -> MUST wait and delete ZERO synced pods on real API!
    let waiting = cleanup.reconcile_stream(&probe_stream).await.unwrap();
    assert_eq!(
        waiting,
        PodCleanupOutcome::WaitingForControlPlaneStop {
            stream: probe_stream.clone(),
            lifecycle: Lifecycle::Sleeping,
            active_control_plane_pods: vec!["vc-ws7sleep-0".to_owned()],
        }
    );
    assert!(
        pod_api
            .get_opt("work-a-x-default-x-vc-ws7sleep")
            .await
            .unwrap()
            .is_some()
    );

    // 3. Stop control plane (`vc-ws7sleep-0` deleted) -> real reconciler deletes ONLY synced pod!
    pod_api
        .delete(
            "vc-ws7sleep-0",
            &kube::api::DeleteParams::default().grace_period(0),
        )
        .await
        .expect("delete live control-plane pod");

    let cleaned = cleanup.reconcile_stream(&probe_stream).await.unwrap();
    assert_eq!(
        cleaned,
        PodCleanupOutcome::Cleaned {
            stream: probe_stream.clone(),
            lifecycle: Lifecycle::Sleeping,
            removed_pods: vec!["work-a-x-default-x-vc-ws7sleep".to_owned()],
            already_terminating_pods: Vec::new(),
            skipped_precondition_pods: Vec::new(),
        }
    );

    // Real non-synced pods AND PVC, Service, Secret, Namespace ALL SURVIVE intact (W33, W37)!
    assert!(pod_api.get_opt("bare-label-pod").await.unwrap().is_some());
    assert!(pod_api.get_opt("coredns-host-0").await.unwrap().is_some());
    assert!(pod_api.get_opt("snapshot-job-0").await.unwrap().is_some());
    assert!(
        pvc_api
            .get_opt("data-vc-ws7sleep-0")
            .await
            .unwrap()
            .is_some()
    );
    assert!(svc_api.get_opt("vc-ws7sleep").await.unwrap().is_some());
    assert!(
        sec_api
            .get_opt("vc-ws7sleep-access")
            .await
            .unwrap()
            .is_some()
    );
    assert!(ns_api.get_opt(&ns_name).await.unwrap().is_some());

    // 4. Transition live Namespace to `detached` and create UNLABELLED deterministic-name objects
    //    (ClusterRole/vc-ws7sleep, ClusterRoleBinding/vc-ws7sleep, FlowSchema/stream-ws7sleep) to
    //    prove KubeDetachedPruneInspector detects them by deterministic name AND fails closed!
    let mut detached_ns = ns_obj;
    detached_ns
        .metadata
        .labels
        .as_mut()
        .unwrap()
        .insert(cfg.lifecycle_label_key(), "detached".to_owned());
    ns_api
        .patch(
            &ns_name,
            &kube::api::PatchParams::apply("ws7-live-test").force(),
            &kube::api::Patch::Apply(&detached_ns),
        )
        .await
        .unwrap();

    cr_api
        .create(
            &kube::api::PostParams::default(),
            &ClusterRole {
                metadata: ObjectMeta {
                    name: Some("vc-ws7sleep".to_owned()),
                    ..ObjectMeta::default()
                },
                ..ClusterRole::default()
            },
        )
        .await
        .unwrap();
    crb_api
        .create(
            &kube::api::PostParams::default(),
            &ClusterRoleBinding {
                metadata: ObjectMeta {
                    name: Some("vc-ws7sleep".to_owned()),
                    ..ObjectMeta::default()
                },
                role_ref: RoleRef {
                    api_group: RBAC_API_GROUP.to_owned(),
                    kind: CLUSTER_ROLE_KIND.to_owned(),
                    name: "vc-ws7sleep".to_owned(),
                },
                subjects: None,
            },
        )
        .await
        .unwrap();
    fs_api
        .create(
            &kube::api::PostParams::default(),
            &FlowSchema {
                metadata: ObjectMeta {
                    name: Some(ns_name.clone()),
                    ..ObjectMeta::default()
                },
                spec: Some(FlowSchemaSpec {
                    matching_precedence: Some(9000),
                    distinguisher_method: Some(FlowDistinguisherMethod {
                        type_: "ByUser".to_owned(),
                    }),
                    priority_level_configuration: PriorityLevelConfigurationReference {
                        name: "workload-low".to_owned(),
                    },
                    rules: None,
                }),
                ..FlowSchema::default()
            },
        )
        .await
        .unwrap();

    let inspector = KubeDetachedPruneInspector::new(client.clone(), cfg);
    let reporter = DetachedPruneReporter::new(discovery, inspector);

    let report_before = reporter
        .report_stream(&probe_stream)
        .await
        .unwrap()
        .expect("detached stream report");
    assert!(!report_before.ready_for_deletion);
    assert_eq!(
        report_before.remaining_objects,
        vec![
            ObjectRef::cluster("ClusterRole", "vc-ws7sleep"),
            ObjectRef::cluster("ClusterRoleBinding", "vc-ws7sleep"),
            ObjectRef::cluster("FlowSchema", &ns_name),
        ]
    );
    assert_eq!(
        report_before.unverified_checks,
        vec![
            UNVERIFIED_CHECK_GATEWAY_SETTINGS.to_owned(),
            UNVERIFIED_CHECK_IDENTITY_REGISTRATION.to_owned(),
        ]
    );

    // Delete those three cluster-scoped objects -> remaining_objects becomes empty, while
    // `ready_for_deletion` STILL stays `false` fail-closed because gateway + identity checks are
    // not wired yet!
    let _ = crb_api
        .delete("vc-ws7sleep", &kube::api::DeleteParams::default())
        .await;
    let _ = cr_api
        .delete("vc-ws7sleep", &kube::api::DeleteParams::default())
        .await;
    let _ = fs_api
        .delete(&ns_name, &kube::api::DeleteParams::default())
        .await;

    let report_after = reporter
        .report_stream(&probe_stream)
        .await
        .unwrap()
        .expect("detached stream report after prune");
    assert!(report_after.remaining_objects.is_empty());
    assert!(
        !report_after.ready_for_deletion,
        "must remain fail-closed while gateway/identity checks are unverified"
    );

    // Clean up live test namespace inside vCluster.
    let _ = ns_api
        .delete(&ns_name, &kube::api::DeleteParams::default())
        .await;
}

/// Live host-side `vcluster 0.37.7` synced-pod sleep cleanup & wake proof (`WS7`, Issue `#18`):
/// runs the production `PodCleanupReconciler` directly against a real running `vcluster 0.37.7`
/// (`vc-<stream>`) and its real synced workload pod (`vcluster.loft.sh/managed-by: vc-<stream>`)
/// inside a single sandbox namespace (`LIVE_K3S_NAMESPACE`, e.g. `agent2`), proving:
/// 1. While control-plane pod `vc-<stream>-0` is running (`replicas: 1`), `PodCleanupReconciler`
///    refuses to delete the real synced workload pod (`WaitingForControlPlaneStop`);
/// 2. Scaling `StatefulSet/vc-<stream>` to `replicas: 0` stops the control plane while leaving the
///    real synced workload pod orphaned (`U2`/`W33`);
/// 3. `PodCleanupReconciler` then removes ONLY the real synced workload pod with bounded grace
///    period and UID precondition (`Cleaned`), reaching 0 control-plane pods and 0 workload pods;
/// 4. The real SQLite PVC (`data-vc-<stream>-0`), Services (`vc-<stream>`, `vc-<stream>-headless`),
///    and exported access Secret (`vc-<stream>-access`) remain 100% intact (`W37`);
/// 5. Waking (`replicas: 1`) brings `vc-<stream>-0` back Ready and the vCluster syncer recreates a
///    fresh synced workload pod (with a new UID) from surviving SQLite state.
///
/// Invoke via:
/// `LIVE_K3S_NAMESPACE=agent2 WS7_LIVE_STREAM_NAME=<stream> cargo test --test lifecycle_rbac_tests live_real_host_vcluster_sleep_cleanup_and_wake_proof -- --ignored --nocapture`
#[tokio::test]
#[ignore = "requires a live vCluster running in LIVE_K3S_NAMESPACE with a synced workload Deployment"]
async fn live_real_host_vcluster_sleep_cleanup_and_wake_proof() {
    use k8s_openapi::api::apps::v1::StatefulSet;
    use kube::Api;
    use kube::api::{DeleteParams, ListParams, Patch, PatchParams, Preconditions};

    /// Test-only bridge exposing a single live sandbox namespace (`agent2`) as `stream-<stream>`
    /// for `PodCleanupReconciler` without relaxing production `stream-<name>` namespace guards.
    #[derive(Clone)]
    struct SingleNamespaceHostPodBridge {
        stream: StreamName,
        lifecycle: Arc<Mutex<Lifecycle>>,
        pod_api: Api<Pod>,
    }

    impl LifecycleStreamDiscovery for SingleNamespaceHostPodBridge {
        async fn list_streams(&self) -> Result<Vec<LifecycleStreamSnapshot>, LifecycleError> {
            Ok(vec![LifecycleStreamSnapshot {
                name: self.stream.clone(),
                namespace: self.stream.namespace(),
                lifecycle: *self.lifecycle.lock().unwrap(),
            }])
        }

        async fn get_stream(
            &self,
            stream: &StreamName,
        ) -> Result<Option<LifecycleStreamSnapshot>, LifecycleError> {
            if stream != &self.stream {
                return Ok(None);
            }
            Ok(Some(LifecycleStreamSnapshot {
                name: self.stream.clone(),
                namespace: self.stream.namespace(),
                lifecycle: *self.lifecycle.lock().unwrap(),
            }))
        }
    }

    impl HostCleanupStore for SingleNamespaceHostPodBridge {
        async fn list_pods(&self, namespace: &str) -> Result<Vec<Pod>, LifecycleError> {
            if namespace != self.stream.namespace() {
                return Err(LifecycleError::ScopeViolation {
                    namespace: namespace.to_owned(),
                    reason: "unexpected stream namespace in single-namespace sandbox bridge",
                });
            }
            let list = self
                .pod_api
                .list(&ListParams::default())
                .await
                .expect("list real pods in LIVE_K3S_NAMESPACE");
            let mapped = list
                .items
                .into_iter()
                .map(|mut pod| {
                    pod.metadata.namespace = Some(self.stream.namespace());
                    pod
                })
                .collect();
            Ok(mapped)
        }

        async fn delete_pod(
            &self,
            namespace: &str,
            pod_name: &str,
            grace_period_seconds: u32,
            expected_uid: Option<&str>,
        ) -> Result<DeletePodOutcome, LifecycleError> {
            if namespace != self.stream.namespace() {
                return Err(LifecycleError::ScopeViolation {
                    namespace: namespace.to_owned(),
                    reason: "unexpected stream namespace in single-namespace sandbox bridge",
                });
            }
            if !(MIN_POD_GRACE_PERIOD_SECS..=MAX_POD_GRACE_PERIOD_SECS)
                .contains(&grace_period_seconds)
            {
                return Err(LifecycleError::GracePeriodOutOfBounds {
                    requested: grace_period_seconds,
                    min: MIN_POD_GRACE_PERIOD_SECS,
                    max: MAX_POD_GRACE_PERIOD_SECS,
                });
            }
            let params = DeleteParams {
                grace_period_seconds: Some(grace_period_seconds),
                preconditions: expected_uid.map(|uid| Preconditions {
                    uid: Some(uid.to_owned()),
                    resource_version: None,
                }),
                ..DeleteParams::default()
            };
            match self.pod_api.delete(pod_name, &params).await {
                Ok(_) => Ok(DeletePodOutcome::Deleted),
                Err(kube::Error::Api(status)) if status.is_not_found() => {
                    Ok(DeletePodOutcome::NotFound)
                }
                Err(kube::Error::Api(status)) if status.is_conflict() || status.code == 412 => {
                    Ok(DeletePodOutcome::PreconditionMismatch)
                }
                Err(err) => Err(LifecycleError::StoreUnavailable {
                    operation: "delete_synced_pod",
                    status_code: match err {
                        kube::Error::Api(st) => Some(st.code),
                        _ => None,
                    },
                }),
            }
        }
    }

    let host_ns = std::env::var("LIVE_K3S_NAMESPACE")
        .expect("LIVE_K3S_NAMESPACE must be set for live host vCluster sleep cleanup proof");
    let stream_raw = std::env::var("WS7_LIVE_STREAM_NAME")
        .expect("WS7_LIVE_STREAM_NAME must be set to the running vCluster stream name");
    let workload_prefix =
        std::env::var("WS7_LIVE_WORKLOAD_PREFIX").unwrap_or_else(|_| "ws7-workload-".to_owned());
    let stream = StreamName::parse(&stream_raw).expect("valid WS7_LIVE_STREAM_NAME");
    let release = stream.vcluster_release();
    let cp_pod_name = format!("{release}-0");
    let pvc_name = format!("data-{release}-0");
    let headless_svc_name = format!("{release}-headless");
    let access_secret_name = format!("{release}-access");
    let synced_selector = format!("{VCLUSTER_MANAGED_BY_LABEL_KEY}={release}");

    let host_cfg = kube::Config::infer()
        .await
        .expect("infer ambient host kubeconfig");
    let host_client = kube::Client::try_from(host_cfg).expect("build host kube::Client");

    let pod_api: Api<Pod> = Api::namespaced(host_client.clone(), &host_ns);
    let sts_api: Api<StatefulSet> = Api::namespaced(host_client.clone(), &host_ns);
    let pvc_api: Api<PersistentVolumeClaim> = Api::namespaced(host_client.clone(), &host_ns);
    let svc_api: Api<Service> = Api::namespaced(host_client.clone(), &host_ns);
    let sec_api: Api<Secret> = Api::namespaced(host_client.clone(), &host_ns);

    let sts_api_cleanup = sts_api.clone();
    let release_cleanup = release.clone();

    let join_result = tokio::spawn(async move {
        // Pre-conditions: CP pod running, pinned synced workload pod exists, PVC Bound, Services + Secret present.
        let cp_before = pod_api
            .get(&cp_pod_name)
            .await
            .expect("vCluster control-plane pod must exist before sleep");
        assert_eq!(
            cp_before.status.as_ref().and_then(|s| s.phase.as_deref()),
            Some("Running")
        );
        let synced_before = pod_api
            .list(&ListParams::default().labels(&synced_selector))
            .await
            .expect("list synced pods before sleep")
            .items;
        let workload_before = synced_before
            .iter()
            .find(|pod| {
                pod.metadata
                    .name
                    .as_deref()
                    .is_some_and(|n| n.starts_with(&workload_prefix))
            })
            .expect("expected a real synced workload pod matching WS7_LIVE_WORKLOAD_PREFIX before sleep");
        let pre_sleep_pod_name = workload_before.metadata.name.clone().unwrap();
        let pre_sleep_pod_uid = workload_before.metadata.uid.clone().unwrap();

        let pvc_before = pvc_api
            .get(&pvc_name)
            .await
            .expect("SQLite PVC must exist before sleep");
        assert_eq!(
            pvc_before.status.as_ref().and_then(|s| s.phase.as_deref()),
            Some("Bound")
        );
        let pvc_uid_before = pvc_before.metadata.uid.clone().expect("PVC UID before sleep");
        let pvc_vol_before = pvc_before
            .spec
            .as_ref()
            .and_then(|s| s.volume_name.clone())
            .expect("PVC volumeName before sleep");
        let svc_uid_before = svc_api
            .get(&release)
            .await
            .expect("vCluster Service must exist before sleep")
            .metadata
            .uid
            .expect("vCluster Service UID before sleep");
        let headless_uid_before = svc_api
            .get(&headless_svc_name)
            .await
            .expect("vCluster headless Service must exist before sleep")
            .metadata
            .uid
            .expect("vCluster headless Service UID before sleep");
        let access_sec_uid_before = sec_api
            .get(&access_secret_name)
            .await
            .expect("exported access Secret must exist before sleep")
            .metadata
            .uid
            .expect("exported access Secret UID before sleep");

        let bridge = SingleNamespaceHostPodBridge {
            stream: stream.clone(),
            lifecycle: Arc::new(Mutex::new(Lifecycle::Sleeping)),
            pod_api: pod_api.clone(),
        };
        let cfg = make_lifecycle_config("ws7-live-inst", "ws.ws7live.example", &host_ns, 10);
        let reconciler = PodCleanupReconciler::new(cfg, bridge.clone(), bridge.clone());

        // 1. Control plane > 0 -> WS7 MUST refuse to delete the synced workload pod!
        let waiting = reconciler
            .reconcile_stream(&stream)
            .await
            .expect("reconcile while CP running");
        assert_eq!(
            waiting,
            PodCleanupOutcome::WaitingForControlPlaneStop {
                stream: stream.clone(),
                lifecycle: Lifecycle::Sleeping,
                active_control_plane_pods: vec![cp_pod_name.clone()],
            }
        );
        assert!(
            pod_api
                .get_opt(&pre_sleep_pod_name)
                .await
                .unwrap()
                .is_some(),
            "synced workload pod must NOT be deleted while control-plane pod is running"
        );

        // 2. Scale real vCluster StatefulSet to `replicas: 0` and wait for 0 control-plane pods.
        let scale_down = serde_json::json!({ "spec": { "replicas": 0 } });
        sts_api
            .patch(
                &release,
                &PatchParams::default(),
                &Patch::Merge(&scale_down),
            )
            .await
            .expect("scale vCluster StatefulSet to replicas=0");

        let mut cp_stopped = false;
        for _ in 0..90 {
            if pod_api.get_opt(&cp_pod_name).await.unwrap().is_none() {
                cp_stopped = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(
            cp_stopped,
            "vCluster control-plane pod {cp_pod_name} did not stop within 90s"
        );

        // Real synced workload pod still lingers in host namespace after replicas=0 (U2/W33).
        assert!(
            pod_api
                .get_opt(&pre_sleep_pod_name)
                .await
                .unwrap()
                .is_some(),
            "synced workload pod should still be present before WS7 cleanup runs"
        );

        // 3. Control plane == 0 -> WS7 deletes the real synced workload pod(s) cleanly!
        let cleaned = reconciler
            .reconcile_stream(&stream)
            .await
            .expect("reconcile sleeping cleanup after CP stopped");
        assert!(
            matches!(cleaned, PodCleanupOutcome::Cleaned { .. }),
            "expected PodCleanupOutcome::Cleaned, got {cleaned:?}"
        );
        if let PodCleanupOutcome::Cleaned {
            stream: cleaned_stream,
            lifecycle,
            removed_pods,
            ..
        } = cleaned
        {
            assert_eq!(cleaned_stream, stream);
            assert_eq!(lifecycle, Lifecycle::Sleeping);
            assert!(
                removed_pods.contains(&pre_sleep_pod_name),
                "expected {pre_sleep_pod_name} in removed_pods={removed_pods:?}"
            );
        }

        let mut synced_gone = false;
        for _ in 0..60 {
            let remaining = pod_api
                .list(&ListParams::default().labels(&synced_selector))
                .await
                .unwrap()
                .items;
            if remaining.is_empty() {
                synced_gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(
            synced_gone,
            "synced workload pods did not finish terminating within 60s after WS7 delete"
        );

        // Repeat reconcile -> Noop!
        assert_eq!(
            reconciler.reconcile_stream(&stream).await.unwrap(),
            PodCleanupOutcome::Noop {
                stream: stream.clone(),
                lifecycle: Lifecycle::Sleeping,
            }
        );

        // 4. SQLite PVC (same UID & volumeName), Services (same UIDs), and exported Secret (same UID)
        //    remain 100% intact across sleeping cleanup (W37)!
        let pvc_during_sleep = pvc_api
            .get(&pvc_name)
            .await
            .expect("SQLite PVC must survive sleeping cleanup");
        assert_eq!(
            pvc_during_sleep
                .status
                .as_ref()
                .and_then(|s| s.phase.as_deref()),
            Some("Bound")
        );
        assert_eq!(
            pvc_during_sleep.metadata.uid.as_deref(),
            Some(pvc_uid_before.as_str()),
            "SQLite PVC UID must be unchanged during sleep"
        );
        assert_eq!(
            pvc_during_sleep
                .spec
                .as_ref()
                .and_then(|s| s.volume_name.as_deref()),
            Some(pvc_vol_before.as_str()),
            "SQLite PVC volumeName must be unchanged during sleep"
        );
        assert_eq!(
            svc_api
                .get(&release)
                .await
                .expect("vCluster Service must survive sleeping cleanup")
                .metadata
                .uid
                .as_deref(),
            Some(svc_uid_before.as_str()),
            "vCluster Service UID must be unchanged during sleep"
        );
        assert_eq!(
            svc_api
                .get(&headless_svc_name)
                .await
                .expect("vCluster headless Service must survive sleeping cleanup")
                .metadata
                .uid
                .as_deref(),
            Some(headless_uid_before.as_str()),
            "vCluster headless Service UID must be unchanged during sleep"
        );
        assert_eq!(
            sec_api
                .get(&access_secret_name)
                .await
                .expect("exported access Secret must survive sleeping cleanup")
                .metadata
                .uid
                .as_deref(),
            Some(access_sec_uid_before.as_str()),
            "exported access Secret UID must be unchanged during sleep"
        );

        // 5. Wake (`replicas: 1`) -> CP becomes Ready AND pinned workload pod recreates with new UID!
        *bridge.lifecycle.lock().unwrap() = Lifecycle::Active;
        let scale_up = serde_json::json!({ "spec": { "replicas": 1 } });
        sts_api
            .patch(&release, &PatchParams::default(), &Patch::Merge(&scale_up))
            .await
            .expect("scale vCluster StatefulSet back to replicas=1");

        let mut cp_ready = false;
        for _ in 0..120 {
            if let Some(pod) = pod_api.get_opt(&cp_pod_name).await.unwrap() {
                let ready = pod
                    .status
                    .as_ref()
                    .and_then(|s| s.conditions.as_ref())
                    .is_some_and(|conds| {
                        conds
                            .iter()
                            .any(|c| c.type_ == "Ready" && c.status == "True")
                    });
                if ready {
                    cp_ready = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(
            cp_ready,
            "woken vCluster control-plane pod {cp_pod_name} did not become Ready within 120s"
        );

        let mut recreated_uid: Option<String> = None;
        for _ in 0..90 {
            let items = pod_api
                .list(&ListParams::default().labels(&synced_selector))
                .await
                .unwrap()
                .items;
            if let Some(pod) = items.iter().find(|p| {
                p.metadata
                    .name
                    .as_deref()
                    .is_some_and(|n| n.starts_with(&workload_prefix))
            }) && let Some(uid) = pod.metadata.uid.as_deref()
                && uid != pre_sleep_pod_uid
            {
                recreated_uid = Some(uid.to_owned());
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        assert!(
            recreated_uid.is_some(),
            "woken vCluster did not recreate synced workload pod matching {workload_prefix}* with a fresh UID within 90s"
        );
    })
    .await;

    if join_result.is_err() {
        let restore_up = serde_json::json!({ "spec": { "replicas": 1 } });
        let _ = sts_api_cleanup
            .patch(
                &release_cleanup,
                &PatchParams::default(),
                &Patch::Merge(&restore_up),
            )
            .await;
    }

    join_result.expect("live host vCluster WS7 sleep cleanup and wake proof failed");
}

#[test]
fn ws2c_gateway_namespace_config_descriptors_and_rbac_pass_w37() {
    let ctrl_cfg = ControllerConfig::from_yaml_and_env(
        Some("namespace: ctrl-ns\nholderIdentity: ctrl-0\ninstallationName: kestrel-inst\n"),
        |_| None,
    )
    .unwrap();
    let env_ok = |key: &str| -> Option<String> {
        match key {
            "WORKSPACE_CONTROLLER_DELIVERY_NAMESPACE" => Some("argocd-sys".to_owned()),
            "WORKSPACE_CONTROLLER_LABEL_PREFIX" => Some("ws.nordwerk.example.org".to_owned()),
            "WORKSPACE_CONTROLLER_GATEWAY_NAMESPACE" => Some("edge-gw".to_owned()),
            _ => None,
        }
    };
    let cfg = LifecycleConfig::from_controller_config_and_env(&ctrl_cfg, env_ok)
        .unwrap()
        .expect("lifecycle config active");
    assert_eq!(
        cfg.gateway_namespace().map(DnsLabel::as_str),
        Some("edge-gw")
    );

    let env_bad = |key: &str| -> Option<String> {
        match key {
            "WORKSPACE_CONTROLLER_DELIVERY_NAMESPACE" => Some("argocd-sys".to_owned()),
            "WORKSPACE_CONTROLLER_LABEL_PREFIX" => Some("ws.nordwerk.example.org".to_owned()),
            "WORKSPACE_CONTROLLER_GATEWAY_NAMESPACE" => Some("INVALID_GW!".to_owned()),
            _ => None,
        }
    };
    let err = LifecycleConfig::from_controller_config_and_env(&ctrl_cfg, env_bad).unwrap_err();
    assert_eq!(err.code(), "lifecycle-config-invalid");

    let descs = agentgateway_stream_resources("edge-gw");
    assert_eq!(descs.len(), 2);
    assert_eq!(descs[0].group, "gateway.networking.k8s.io");
    assert_eq!(descs[0].kind, "HTTPRoute");
    assert_eq!(descs[0].plural, "httproutes");
    assert_eq!(descs[0].namespace.as_deref(), Some("edge-gw"));
    assert_eq!(descs[1].group, "agentgateway.dev");
    assert_eq!(descs[1].kind, "AgentgatewayPolicy");
    assert_eq!(descs[1].plural, "agentgatewaypolicies");
    assert_eq!(descs[1].namespace.as_deref(), Some("edge-gw"));

    let stream = StreamName::parse("versand").unwrap();
    let rbac = spec_controller_rbac(&stream, "git-hook-hmac");
    verify_controller_rbac_spec_w37(&rbac).expect("WS2c gateway RBAC rules must satisfy W37");
    assert!(rbac.cluster_readonly_rules.iter().any(|r| {
        r.api_groups
            .as_deref()
            .is_some_and(|g| g.iter().any(|x| x == "gateway.networking.k8s.io"))
            && r.resources
                .as_deref()
                .is_some_and(|res| res.iter().any(|x| x == "httproutes"))
    }));
    assert!(rbac.cluster_readonly_rules.iter().any(|r| {
        r.api_groups
            .as_deref()
            .is_some_and(|g| g.iter().any(|x| x == "agentgateway.dev"))
            && r.resources
                .as_deref()
                .is_some_and(|res| res.iter().any(|x| x == "agentgatewaypolicies"))
    }));

    // M1: standalone serve config MUST reject stray WORKSPACE_CONTROLLER_GATEWAY_NAMESPACE
    // unconditionally, even when lifecycle is disabled (lifecycle == None).
    let stray_gw_err =
        workspace_controller::serve::ServeSubsystemsConfig::from_controller_config_and_env(
            &ctrl_cfg,
            |k| match k {
                "WORKSPACE_CONTROLLER_GATEWAY_NAMESPACE" => Some("edge-gw".to_owned()),
                _ => None,
            },
        )
        .err()
        .expect("stray WORKSPACE_CONTROLLER_GATEWAY_NAMESPACE in standalone mode must fail closed");
    assert_eq!(stray_gw_err.code(), "config-invalid");
}
