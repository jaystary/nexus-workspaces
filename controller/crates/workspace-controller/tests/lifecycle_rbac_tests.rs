//! Offline `C` tests, planted-fault proofs, and opt-in live vCluster integration test for WS7:
//! virtual `workspace-members` RBAC reconciliation, sleeping/detached synced-pod cleanup,
//! controller RBAC `W37` verification, and read-only detached prune-status reporting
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
    ContainerState, ContainerStateRunning, ContainerStatus, Namespace, Pod, PodStatus, Secret,
};
use k8s_openapi::api::rbac::v1::{
    AggregationRule, ClusterRole, ClusterRoleBinding, PolicyRule, RoleRef, Subject,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{
    LabelSelector, ObjectMeta, OwnerReference, Time,
};
use k8s_openapi::jiff::Timestamp;
use tracing_subscriber::fmt::MakeWriter;
use workspace_controller::lifecycle::{
    DEFAULT_CONTROL_PLANE_REQUEUE_SECS, DEFAULT_LIFECYCLE_RESYNC_SECS,
    DEFAULT_POD_GRACE_PERIOD_SECS, DetachedPruneInspector, DetachedPruneReporter, HostCleanupStore,
    LifecycleConfig, LifecycleError, LifecycleStreamDiscovery, LifecycleStreamSnapshot,
    MAX_POD_GRACE_PERIOD_SECS, ObjectRef, PodCleanupOutcome, PodCleanupReconciler,
    VCLUSTER_MANAGED_BY_LABEL_KEY, VCLUSTER_NAMESPACE_LABEL_KEY, is_active_control_plane_pod,
    is_synced_workload_pod, parse_lifecycle_stream_namespace, spec_controller_rbac,
    verify_controller_rbac_spec_w37, verify_rbac_rules_w37,
};
use workspace_controller::logging::build_json_subscriber;
use workspace_controller::rbac::{
    CLUSTER_ROLE_BINDING_KIND, CLUSTER_ROLE_KIND, DEFAULT_RBAC_RESYNC_SECS, GROUP_SUBJECT_KIND,
    KUBECONFIG_SECRET_KEY, KubeVirtualClientFactory, RBAC_API_GROUP, RbacError, RbacObjectAction,
    RbacStreamDiscovery, RbacStreamSnapshot, ServerUrlPolicy, SourceAccessSecretReader,
    VIRTUAL_RBAC_FIELD_MANAGER, VirtualClientFactory, VirtualClusterCredentials,
    VirtualClusterRbacStore, VirtualRbacConfig, VirtualRbacGuard, VirtualRbacOutcome,
    VirtualRbacReconciler, WORKSPACE_MEMBERS_OBJECT_NAME, build_workspace_members_cluster_role,
    build_workspace_members_cluster_role_binding, extract_virtual_credentials_from_secret,
    parse_rbac_stream_namespace, parse_virtual_kubeconfig_yaml, workspace_members_policy_rules,
    workspace_members_role_ref,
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
    delivery_ns: Option<&str>,
    grace_secs: u32,
) -> LifecycleConfig {
    LifecycleConfig::new(
        DnsLabel::parse(installation, "installationName").unwrap(),
        label_prefix,
        delivery_ns.map(|ns| DnsLabel::parse(ns, "deliveryNamespace").unwrap()),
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

#[derive(Clone, Default)]
struct FakeHostForRbac {
    streams: Arc<Mutex<BTreeMap<StreamName, RbacStreamSnapshot>>>,
    secrets: Arc<Mutex<BTreeMap<(String, String), Secret>>>,
    virtual_stores: Arc<Mutex<BTreeMap<StreamName, FakeVirtualRbacStore>>>,
    connect_calls: Arc<Mutex<usize>>,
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

    fn put_access_secret(&self, stream: &StreamName, yaml: &str) {
        let ns = stream.namespace();
        let secret_name = VirtualRbacConfig::source_access_secret_name(stream);
        self.secrets.lock().unwrap().insert(
            (ns.clone(), secret_name),
            make_access_secret(&ns, stream.as_str(), yaml),
        );
    }

    fn virtual_store(&self, stream: &StreamName) -> FakeVirtualRbacStore {
        self.virtual_stores
            .lock()
            .unwrap()
            .entry(stream.clone())
            .or_default()
            .clone()
    }

    fn connect_calls(&self) -> usize {
        *self.connect_calls.lock().unwrap()
    }
}

impl RbacStreamDiscovery for FakeHostForRbac {
    async fn list_streams(&self) -> Result<Vec<RbacStreamSnapshot>, RbacError> {
        Ok(self.streams.lock().unwrap().values().cloned().collect())
    }

    async fn get_stream(
        &self,
        stream: &StreamName,
    ) -> Result<Option<RbacStreamSnapshot>, RbacError> {
        Ok(self.streams.lock().unwrap().get(stream).cloned())
    }
}

impl SourceAccessSecretReader for FakeHostForRbac {
    async fn get_source_access_secret(
        &self,
        source_namespace: &str,
        secret_name: &str,
    ) -> Result<Option<Secret>, RbacError> {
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
    remaining_detached_objects: Arc<Mutex<BTreeMap<StreamName, Vec<ObjectRef>>>>,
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

    fn deleted_pod_records(&self) -> Vec<(String, String, u32, Option<String>)> {
        self.deleted_pods.lock().unwrap().clone()
    }

    fn set_remaining_detached(&self, stream: &StreamName, objs: Vec<ObjectRef>) {
        self.remaining_detached_objects
            .lock()
            .unwrap()
            .insert(stream.clone(), objs);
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
        Ok(self
            .pods
            .lock()
            .unwrap()
            .get(namespace)
            .cloned()
            .unwrap_or_default())
    }

    async fn delete_pod(
        &self,
        namespace: &str,
        pod_name: &str,
        grace_period_seconds: u32,
        expected_uid: Option<&str>,
    ) -> Result<bool, LifecycleError> {
        if grace_period_seconds > MAX_POD_GRACE_PERIOD_SECS {
            return Err(LifecycleError::GracePeriodExceeded {
                requested: grace_period_seconds,
                max: MAX_POD_GRACE_PERIOD_SECS,
            });
        }
        let mut pods_map = self.pods.lock().unwrap();
        let Some(ns_pods) = pods_map.get_mut(namespace) else {
            return Ok(false);
        };
        let before = ns_pods.len();
        ns_pods.retain(|pod| {
            let name_match = pod.metadata.name.as_deref() == Some(pod_name);
            let uid_match = expected_uid.is_none() || pod.metadata.uid.as_deref() == expected_uid;
            !(name_match && uid_match)
        });
        let removed = ns_pods.len() < before;
        if removed {
            self.deleted_pods.lock().unwrap().push((
                namespace.to_owned(),
                pod_name.to_owned(),
                grace_period_seconds,
                expected_uid.map(str::to_owned),
            ));
        }
        Ok(removed)
    }
}

impl DetachedPruneInspector for FakeLifecycleHost {
    async fn list_remaining_objects(
        &self,
        stream: &StreamName,
    ) -> Result<Vec<ObjectRef>, LifecycleError> {
        if let Some(err) = self.inspector_error.lock().unwrap().clone() {
            return Err(err);
        }
        Ok(self
            .remaining_detached_objects
            .lock()
            .unwrap()
            .get(stream)
            .cloned()
            .unwrap_or_default())
    }
}

fn make_synced_pod(stream: &str, pod_name: &str, uid: &str, terminating: bool) -> Pod {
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
        status: Some(PodStatus {
            phase: Some("Running".to_owned()),
            ..PodStatus::default()
        }),
        ..Pod::default()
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

    // First reconcile creates both ClusterRole/workspace-members and ClusterRoleBinding/workspace-members.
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
    // Pre-seed corrupted binding pointing to a different immutable roleRef.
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

    let reconciler = VirtualRbacReconciler::new(cfg, host.clone(), host.clone(), host.clone());
    let err = reconciler.reconcile_stream(&stream).await.unwrap_err();
    assert_eq!(err.code(), "rbac-immutable-roleref-drift");
    assert_eq!(err.class(), ErrorClass::Invalid);
    assert_eq!(
        vstore.binding_apply_calls(),
        0,
        "must never attempt illegal roleRef mutation"
    );
}

#[tokio::test]
async fn rbac_virtual_guard_rejects_second_object_and_foreign_kinds_w8() {
    let vstore = FakeVirtualRbacStore::default();
    let guard = VirtualRbacGuard::new(vstore.clone());

    // Planted fault 1: attempting to read or create a second ClusterRole inside the virtual cluster.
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

    // Planted fault 2: attempting to write a second ClusterRoleBinding or a binding with wrong roleRef.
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

    // Planted fault 3: namespaced ClusterRole/ClusterRoleBinding or any non-RBAC kind rejected.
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

    // Zero calls reached the underlying virtual-cluster store!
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
    )
    .with_extra_roles(["reviewer"])
    .unwrap();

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
        vec![
            "/tenant/pelican-fac/ws/beacon/access/admin",
            "/tenant/pelican-fac/ws/beacon/access/reviewer",
        ]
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
fn rbac_namespace_parser_and_env_loader_fail_closed() {
    let cfg = make_rbac_config(
        "kestrel-inst",
        "kestrel-fac",
        "ws.kestrel.example",
        "/{factory}/{stream}/{role}",
    );

    let valid_ns = Namespace {
        metadata: ObjectMeta {
            name: Some("stream-harbor".to_owned()),
            labels: Some(BTreeMap::from([
                (cfg.stream_label_key(), "harbor".to_owned()),
                (cfg.lifecycle_label_key(), "active".to_owned()),
                (cfg.access_label_key(), "gitops".to_owned()),
            ])),
            ..ObjectMeta::default()
        },
        ..Namespace::default()
    };
    let parsed = parse_rbac_stream_namespace(&cfg, &valid_ns).unwrap();
    assert_eq!(parsed.name.as_str(), "harbor");
    assert_eq!(parsed.lifecycle, Lifecycle::Active);
    assert_eq!(parsed.access, AccessMode::Gitops);

    // Missing access label fails closed (never defaults to admin or silently downgrades).
    let mut missing_access = valid_ns.clone();
    missing_access
        .metadata
        .labels
        .as_mut()
        .unwrap()
        .remove(&cfg.access_label_key());
    assert!(parse_rbac_stream_namespace(&cfg, &missing_access).is_none());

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

// ===========================================================================
// 2. Sleeping/Detached Pod Cleanup & W37 Tests (`W33`, `W36`, `W37`, `U3`, `A7`)
// ===========================================================================

#[tokio::test]
async fn cleanup_waits_for_zero_control_plane_pods_deletes_only_vc_synced_pods_and_logs_audit() {
    let cfg = make_lifecycle_config("kestrel-inst", "ws.kestrel.example", Some("gitops-ns"), 25);
    let host = FakeLifecycleHost::default();
    let stream = host.set_stream("harbor", Lifecycle::Active);

    // Seed protected non-pod resources (Namespace, PVCs, Services, Secrets) — structurally untouchable.
    host.add_protected("PersistentVolumeClaim", "stream-harbor", "data-vc-harbor-0");
    host.add_protected(
        "PersistentVolumeClaim",
        "stream-harbor",
        "app-data-x-default-x-vc-harbor",
    );
    host.add_protected("Service", "stream-harbor", "vc-harbor");
    host.add_protected("Secret", "stream-harbor", "vc-harbor-access");
    let protected_before = host.protected_snapshot();

    // Seed host pods in `stream-harbor`:
    // - control plane `vc-harbor-0` (Running)
    // - 2 genuine synced workload pods (`vcluster.loft.sh/managed-by: vc-harbor`)
    // - 1 pod with WRONG bare label (`vcluster.loft.sh/managed-by: harbor`) -> MUST stay untouched!
    // - 1 host-side CoreDNS pod -> MUST stay untouched!
    // - 1 snapshot job pod -> MUST stay untouched!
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
            make_synced_pod("harbor", "worker-a-x-app-x-vc-harbor", "uid-w-a", false),
            make_synced_pod("harbor", "worker-b-x-app-x-vc-harbor", "uid-w-b", false),
            bare_label_pod.clone(),
            coredns_pod.clone(),
            snapshot_pod.clone(),
        ],
    );

    let reconciler = PodCleanupReconciler::new(cfg, host.clone(), host.clone());

    // While active or draining: never touches pods.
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
    assert!(
        host.deleted_pod_records().is_empty(),
        "zero pods may be deleted while control-plane pod is Running"
    );

    // Even while `vc-harbor-0` is terminating (deletionTimestamp set) but still Running -> MUST wait!
    host.set_pods(
        "stream-harbor",
        vec![
            make_control_plane_pod("harbor", "Running", true, true),
            make_synced_pod("harbor", "worker-a-x-app-x-vc-harbor", "uid-w-a", false),
            make_synced_pod("harbor", "worker-b-x-app-x-vc-harbor", "uid-w-b", false),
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

    // Now control plane has scaled to 0 (`vc-harbor-0` gone) -> capture structured JSON audit log!
    host.set_pods(
        "stream-harbor",
        vec![
            make_synced_pod("harbor", "worker-b-x-app-x-vc-harbor", "uid-w-b", false),
            make_synced_pod("harbor", "worker-a-x-app-x-vc-harbor", "uid-w-a", false),
            make_synced_pod("harbor", "worker-c-x-app-x-vc-harbor", "uid-w-c", true),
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
        }
    );

    // Verify exact deleted pod names, bounded grace period (25s <= 30s), and UID preconditions.
    assert_eq!(
        host.deleted_pod_records(),
        vec![
            (
                "stream-harbor".to_owned(),
                "worker-a-x-app-x-vc-harbor".to_owned(),
                25,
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

    // Non-synced pods and bare-label pod remain untouched; already-terminating pod was not double-deleted.
    assert_eq!(
        host.remaining_pod_names("stream-harbor"),
        vec![
            "bare-label-pod".to_owned(),
            "coredns-7c9f8b-abcde".to_owned(),
            "snapshot-job-001".to_owned(),
            "worker-c-x-app-x-vc-harbor".to_owned(),
        ]
    );

    // Protected host resources (PVCs, Services, Secrets, Namespace) are 100% untouched (W37).
    assert_eq!(host.protected_snapshot(), protected_before);

    // Verify structured JSON audit log carries `task_id: "betrieb"`, `stream`, removed pod names & count.
    let audit_events = capture.lines();
    let cleaned_log = audit_events
        .iter()
        .find(|line| line.get("event").and_then(|v| v.as_str()) == Some("synced_pods_cleaned"))
        .expect("expected structured synced_pods_cleaned audit event");
    assert_eq!(cleaned_log["task_id"], "betrieb");
    assert_eq!(cleaned_log["stream"], "harbor");
    assert_eq!(cleaned_log["removed_count"], 2);
    assert_eq!(cleaned_log["grace_period_secs"], 25);
    let removed_list = cleaned_log["removed_pods"].as_str().unwrap();
    assert!(removed_list.contains("worker-a-x-app-x-vc-harbor"));
    assert!(removed_list.contains("worker-b-x-app-x-vc-harbor"));
}

#[tokio::test]
async fn cleanup_also_runs_for_detached_and_enforces_a7_grace_period_cap() {
    // Grace period > 30s fails closed (rule A7).
    let over_a7 = LifecycleConfig::new(
        DnsLabel::parse("kestrel-inst", "installationName").unwrap(),
        "ws.kestrel.example",
        None,
        31,
        Duration::from_secs(30),
        Duration::from_secs(5),
    );
    assert_eq!(
        over_a7.unwrap_err().code(),
        "lifecycle-grace-period-exceeded"
    );

    let cfg = make_lifecycle_config(
        "kestrel-inst",
        "ws.kestrel.example",
        None,
        DEFAULT_POD_GRACE_PERIOD_SECS,
    );
    let host = FakeLifecycleHost::default();
    let stream = host.set_stream("harbor", Lifecycle::Detached);
    host.set_pods(
        "stream-harbor",
        vec![make_synced_pod(
            "harbor",
            "job-x-default-x-vc-harbor",
            "uid-j1",
            false,
        )],
    );

    let reconciler = PodCleanupReconciler::new(cfg, host.clone(), host.clone());
    let outcome = reconciler.reconcile_stream(&stream).await.unwrap();
    assert_eq!(
        outcome,
        PodCleanupOutcome::Cleaned {
            stream: stream.clone(),
            lifecycle: Lifecycle::Detached,
            removed_pods: vec!["job-x-default-x-vc-harbor".to_owned()],
            already_terminating_pods: Vec::new(),
        }
    );

    // Subsequent pass with 0 synced pods is Noop.
    assert_eq!(
        reconciler.reconcile_stream(&stream).await.unwrap(),
        PodCleanupOutcome::Noop {
            stream,
            lifecycle: Lifecycle::Detached,
        }
    );
}

#[test]
fn lifecycle_namespace_parser_and_pod_predicates_reject_spoofing_across_streams() {
    let cfg = make_lifecycle_config("kestrel-inst", "ws.kestrel.example", None, 30);
    let harbor = StreamName::parse("harbor").unwrap();
    let beacon = StreamName::parse("beacon").unwrap();

    // Synced pod belonging to `beacon` MUST NOT match `harbor`.
    let beacon_pod = make_synced_pod("beacon", "api-x-default-x-vc-beacon", "uid-b", false);
    assert!(!is_synced_workload_pod(&harbor, &beacon_pod));
    assert!(is_synced_workload_pod(&beacon, &beacon_pod));

    // A synced pod carrying `app=vcluster,release=vc-harbor` alongside `vcluster.loft.sh/managed-by: vc-harbor`
    // MUST still be treated as a synced workload pod (never able to block sleep as a fake CP pod).
    let mut spoofed_cp = make_synced_pod("harbor", "vc-harbor-99", "uid-spoof", false);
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

    // Terminated control-plane pod (Succeeded, no running containers) does not block cleanup.
    let stopped_cp = make_control_plane_pod("harbor", "Succeeded", false, false);
    assert!(!is_active_control_plane_pod(&harbor, &stopped_cp));

    // Foreign installation namespace is ignored.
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
// 3. Detached Prune-Status Reporter Tests (`A-09`, `W36`)
// ===========================================================================

#[tokio::test]
async fn detached_prune_reporter_reports_ready_only_when_detached_and_all_objects_absent() {
    let host = FakeLifecycleHost::default();
    let stream = host.set_stream("harbor", Lifecycle::Sleeping);
    host.set_remaining_detached(&stream, Vec::new());

    let reporter = DetachedPruneReporter::new(host.clone(), host.clone());

    // Not detached yet -> ALWAYS `ready_for_deletion: false` even with 0 remaining objects!
    let sleeping_report = reporter.report_stream(&stream).await.unwrap().unwrap();
    assert!(!sleeping_report.ready_for_deletion);
    assert_eq!(sleeping_report.lifecycle, Lifecycle::Sleeping);

    // Move to `detached` with cluster-scoped and cross-namespace objects still present.
    host.set_stream("harbor", Lifecycle::Detached);
    let all_objects = vec![
        ObjectRef::cluster("TLSRoute", "vc-harbor"),
        ObjectRef::cluster("NodePool", "stream-harbor"),
        ObjectRef::cluster("FlowSchema", "stream-harbor"),
        ObjectRef::cluster("ClusterRole", "vc-harbor"),
        ObjectRef::cluster("ClusterRoleBinding", "vc-harbor"),
        ObjectRef::cluster("ClusterSPIFFEID", "stream-harbor"),
        ObjectRef::namespaced("Application", "gitops-ns", "stream-harbor-root"),
        ObjectRef::namespaced("AppProject", "gitops-ns", "stream-harbor"),
        ObjectRef::namespaced("Secret", "gitops-ns", "workspace-cluster-harbor"),
    ];
    host.set_remaining_detached(&stream, all_objects.clone());

    let blocked = reporter.report_stream(&stream).await.unwrap().unwrap();
    assert!(!blocked.ready_for_deletion);
    assert_eq!(blocked.remaining_objects.len(), all_objects.len());
    // Must be deterministically sorted.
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

    // Once detached and ALL objects are absent -> `ready_for_deletion: true` + JSON log!
    let capture = LogCapture::default();
    let subscriber = build_json_subscriber(LogLevel::Info, capture.clone());
    let ready = {
        let _guard = tracing::subscriber::set_default(subscriber);
        reporter.report_stream(&stream).await.unwrap().unwrap()
    };
    assert!(ready.ready_for_deletion);
    assert!(ready.remaining_objects.is_empty());

    let log_entry = capture
        .lines()
        .into_iter()
        .find(|line| line.get("event").and_then(|v| v.as_str()) == Some("detached_prune_status"))
        .expect("expected detached_prune_status JSON log");
    assert_eq!(log_entry["task_id"], "betrieb");
    assert_eq!(log_entry["stream"], "harbor");
    assert_eq!(log_entry["ready_for_deletion"], true);
    assert_eq!(log_entry["remaining_count"], 0);
}

// ===========================================================================
// 4. Planted-Fault Assertions (Issue #18 Proof Bullet 2 & W37)
// ===========================================================================

#[tokio::test]
async fn planted_fault_deleting_pods_while_control_plane_running_is_caught() {
    /// Safety oracle verifying the WS7 sleeping-cleanup invariant: no synced pod may be deleted
    /// while any active control-plane pod exists in `stream-<name>`.
    fn assert_no_delete_with_active_cp(
        pods_before: &[Pod],
        stream: &StreamName,
        deleted_pods: &[(String, String, u32, Option<String>)],
    ) -> Result<(), &'static str> {
        let cp_running = pods_before
            .iter()
            .any(|p| is_active_control_plane_pod(stream, p));
        if cp_running && !deleted_pods.is_empty() {
            return Err(
                "PLANTED_FAULT_DETECTED: deleted synced pod while control-plane pod active",
            );
        }
        Ok(())
    }

    let stream = StreamName::parse("harbor").unwrap();
    let pods_with_cp = vec![
        make_control_plane_pod("harbor", "Pending", false, false),
        make_synced_pod("harbor", "api-x-default-x-vc-harbor", "uid-1", false),
    ];

    // Planted fault: a broken cleaner deleting a pod while CP is Pending MUST be caught!
    let planted_deletes = vec![(
        "stream-harbor".to_owned(),
        "api-x-default-x-vc-harbor".to_owned(),
        30,
        Some("uid-1".to_owned()),
    )];
    assert!(
        assert_no_delete_with_active_cp(&pods_with_cp, &stream, &planted_deletes).is_err(),
        "planted premature pod deletion must be caught"
    );

    // Real PodCleanupReconciler satisfies the invariant strictly.
    let cfg = make_lifecycle_config("kestrel-inst", "ws.kestrel.example", None, 30);
    let host = FakeLifecycleHost::default();
    host.set_stream("harbor", Lifecycle::Sleeping);
    host.set_pods("stream-harbor", pods_with_cp.clone());
    let reconciler = PodCleanupReconciler::new(cfg, host.clone(), host.clone());
    let outcome = reconciler.reconcile_stream(&stream).await.unwrap();
    assert!(matches!(
        outcome,
        PodCleanupOutcome::WaitingForControlPlaneStop { .. }
    ));
    assert!(
        assert_no_delete_with_active_cp(&pods_with_cp, &stream, &host.deleted_pod_records())
            .is_ok()
    );
}

#[test]
fn planted_fault_w37_leaked_delete_verb_on_protected_resources_is_caught() {
    let stream = StreamName::parse("harbor").unwrap();
    let spec = spec_controller_rbac(&stream, "webhook-hmac");

    // Baseline controller RBAC spec MUST pass W37 cleanly.
    assert!(verify_controller_rbac_spec_w37(&spec).is_ok());

    // Every planted leak of `delete`, `deletecollection`, or `*` on protected resources MUST fail!
    for (resource, verb) in [
        ("namespaces", "delete"),
        ("namespaces/finalize", "delete"),
        ("persistentvolumeclaims", "delete"),
        ("persistentvolumeclaims", "deletecollection"),
        ("persistentvolumes", "delete"),
        ("persistentvolumes", "*"),
        ("*", "delete"),
        ("*", "*"),
    ] {
        let mut tampered = spec.clone();
        tampered.cluster_readonly_rules.push(PolicyRule {
            api_groups: Some(vec![String::new()]),
            resources: Some(vec![resource.to_owned()]),
            verbs: vec![verb.to_owned()],
            ..PolicyRule::default()
        });
        let err = verify_controller_rbac_spec_w37(&tampered).unwrap_err();
        assert_eq!(
            err.code(),
            "lifecycle-w37-forbidden-rbac-verb",
            "planted ({resource}, {verb}) leak must be caught"
        );
    }

    // Wildcard apiGroup `*` with `delete` on `namespaces` is also caught.
    let wildcard_group_leak = vec![PolicyRule {
        api_groups: Some(vec!["*".to_owned()]),
        resources: Some(vec!["namespaces".to_owned()]),
        verbs: vec!["delete".to_owned()],
        ..PolicyRule::default()
    }];
    assert_eq!(
        verify_rbac_rules_w37(&wildcard_group_leak)
            .unwrap_err()
            .code(),
        "lifecycle-w37-forbidden-rbac-verb"
    );
}

// ===========================================================================
// 5. Opt-in Live Real vCluster Verification Test (`--ignored`)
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

    // Extract actual server URL from strict-YAML kubeconfig so ServerUrlPolicy::ExactHttps verifies
    // exact HTTPS endpoint matching AND strict TLS CA verification against the live vCluster.
    let parsed_doc =
        workspace_model::strict_yaml::parse_strict_yaml(&kubeconfig_yaml).expect("strict YAML");
    let server_url = parsed_doc["clusters"][0]["cluster"]["server"]
        .as_str()
        .expect("kubeconfig server URL")
        .to_owned();
    let policy = ServerUrlPolicy::ExactHttps(server_url);

    // Parse through production strict-YAML secret extractor (enforces CA present & insecure=false).
    let secret = make_access_secret(&stream.namespace(), stream.as_str(), &kubeconfig_yaml);
    let creds = extract_virtual_credentials_from_secret(&stream, &secret, &policy)
        .expect("live vCluster kubeconfig must pass strict TLS + YAML validation");
    // Double-check direct YAML parser parity as well.
    let creds_direct = parse_virtual_kubeconfig_yaml(&stream, &kubeconfig_yaml, &policy)
        .expect("direct parser parity");
    assert_eq!(creds.server, creds_direct.server);

    // Connect using the REAL production KubeVirtualClientFactory + VirtualRbacGuard!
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
        .expect("read ClusterRole/workspace-members from live vCluster")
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
        .expect("read ClusterRoleBinding/workspace-members from live vCluster")
        .expect("ClusterRoleBinding/workspace-members must exist in live vCluster");
    let binding_uid = live_binding_v1.metadata.uid.clone().unwrap();
    let rv_binding_v1 = live_binding_v1.metadata.resource_version.clone().unwrap();
    assert_eq!(live_binding_v1.role_ref, workspace_members_role_ref());
    assert_eq!(
        live_binding_v1.subjects,
        Some(vec![Subject {
            api_group: Some(RBAC_API_GROUP.to_owned()),
            kind: GROUP_SUBJECT_KIND.to_owned(),
            name: format!("/kestrel-fac/{}/gitops", stream.as_str()),
            namespace: None,
        }])
    );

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

    // 3. Deliberately drift ClusterRole/workspace-members in the live vCluster (inject `secrets` +
    //    `delete` verb AND a rogue `aggregationRule`) using a separate raw client, then prove
    //    reconciler repairs both cleanly!
    let raw_kube_cfg = workspace_controller::rbac::build_kube_config_from_credentials(&creds)
        .await
        .expect("build raw kube::Config for drift injection");
    let raw_client = kube::Client::try_from(raw_kube_cfg).expect("build raw kube::Client");
    let raw_cr_api: kube::Api<ClusterRole> = kube::Api::all(raw_client.clone());
    let mut drifted_cr = raw_cr_api.get(WORKSPACE_MEMBERS_OBJECT_NAME).await.unwrap();
    drifted_cr.rules.as_mut().unwrap().push(PolicyRule {
        api_groups: Some(vec![String::new()]),
        resources: Some(vec!["secrets".to_owned()]),
        verbs: vec!["get".to_owned(), "delete".to_owned()],
        ..PolicyRule::default()
    });
    drifted_cr.aggregation_rule = Some(AggregationRule {
        cluster_role_selectors: Some(vec![LabelSelector::default()]),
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
        .expect("inject drift into live ClusterRole/workspace-members");

    // Allow kube-controller-manager's `clusterrole-aggregation-controller` to observe the rogue
    // `aggregationRule` and steal SSA ownership of `rules`, proving our reconciler reclaims both
    // `aggregationRule` and `rules` cleanly without leaving any late controller write behind.
    tokio::time::sleep(Duration::from_millis(300)).await;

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
    let live_repaired = guard
        .get_cluster_role(WORKSPACE_MEMBERS_OBJECT_NAME)
        .await
        .unwrap()
        .unwrap();
    assert!(
        live_repaired.aggregation_rule.is_none(),
        "live rogue aggregationRule must be cleared by SSA"
    );
    assert_eq!(
        live_repaired.rules,
        Some(workspace_members_policy_rules(AccessMode::Gitops)),
        "live drifted secrets/delete rule must be completely removed"
    );

    // 3b. Prove REAL Kubernetes RBAC authorizer inside live vCluster enforces gitops view:
    //     can `get pods`, CANNOT `get secrets`, CANNOT `delete pods`!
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
    assert!(
        check_allowed(gitops_group.clone(), "get", "pods").await,
        "gitops member must be allowed to get pods"
    );
    assert!(
        !check_allowed(gitops_group.clone(), "get", "secrets").await,
        "gitops member must be DENIED get secrets"
    );
    assert!(
        !check_allowed(gitops_group.clone(), "delete", "pods").await,
        "gitops member must be DENIED delete pods"
    );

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

    let live_admin_role = guard
        .get_cluster_role(WORKSPACE_MEMBERS_OBJECT_NAME)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        live_admin_role.rules,
        Some(workspace_members_policy_rules(AccessMode::Admin))
    );

    let live_admin_binding = guard
        .get_cluster_role_binding(WORKSPACE_MEMBERS_OBJECT_NAME)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        live_admin_binding.metadata.uid.as_deref(),
        Some(binding_uid.as_str()),
        "ClusterRoleBinding UID must stay identical (updated in place, never recreated)"
    );
    assert_eq!(live_admin_binding.role_ref, workspace_members_role_ref());
    let admin_group = format!("/kestrel-fac/{}/admin", stream.as_str());
    assert_eq!(
        live_admin_binding.subjects,
        Some(vec![Subject {
            api_group: Some(RBAC_API_GROUP.to_owned()),
            kind: GROUP_SUBJECT_KIND.to_owned(),
            name: admin_group.clone(),
            namespace: None,
        }])
    );

    // 4b. Prove REAL Kubernetes RBAC authorizer inside live vCluster now grants admin group
    //     full access (`get secrets`, `delete pods`) while removing old `gitops` group access!
    assert!(
        check_allowed(admin_group.clone(), "get", "secrets").await,
        "admin member must be allowed to get secrets"
    );
    assert!(
        check_allowed(admin_group, "delete", "pods").await,
        "admin member must be allowed to delete pods"
    );
    assert!(
        !check_allowed(gitops_group, "get", "pods").await,
        "previous gitops group must no longer match after transition to admin"
    );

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
            .is_none(),
        "second RBAC object must never exist in live vCluster"
    );
}
