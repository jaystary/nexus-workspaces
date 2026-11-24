//! Feature: WS5
//!
//! Integration, RBAC-enforcement, and fault-injection tests for the WS5 delivery access
//! reconciler (`SPEC.md` §§4.4, 4.6, 5.5, 5.6, 7.3; `W6`, `W7`, `W18`, `W31`, `W33`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test crate helpers and assertions"
)]

use std::collections::{BTreeMap, HashMap};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, ThreadId};
use std::time::Duration;

use k8s_openapi::ByteString;
use k8s_openapi::api::authentication::v1::{TokenRequest, TokenRequestSpec};
use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::api::core::v1::{Secret, ServiceAccount};
use k8s_openapi::api::rbac::v1::{PolicyRule, Role, RoleBinding, RoleRef, Subject};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use tokio::sync::{mpsc, oneshot, watch};
use tracing_subscriber::fmt::MakeWriter;
use workspace_controller::delivery::{
    ARGOCD_SECRET_TYPE_CLUSTER_VALUE, ARGOCD_SECRET_TYPE_LABEL_KEY, ArgoCdDeliveryAdapter,
    ClusterAccess, DEFAULT_SECRET_NAME_PREFIX, DeliveryAccessMode, DeliveryAction, DeliveryAdapter,
    DeliveryConfig, DeliveryError, DeliveryEvent, DeliveryReconciler, DeliverySecretStore,
    KUBECONFIG_SECRET_KEY, KubeDeliveryStore, MANAGED_BY_VALUE, StreamDiscovery, StreamSnapshot,
    run_change_detector,
};
use workspace_controller::leader::{LeaseStore, LeaseStoreError};
use workspace_controller::logging::build_json_subscriber;
use workspace_controller::serve::{LeaderTaskSpawner, run_serve_with_store_and_leader_task};
use workspace_controller::telemetry::TelemetryGuard;
use workspace_model::config::{ControllerConfig, LogLevel};
use workspace_model::domain::{DnsLabel, Lifecycle, StreamName};
use workspace_model::error::Redacted;

// Synthetic base64 fixtures (standard RFC 4648 base64 of plain ASCII test labels; no PEM headers).
// "SYNTHETIC-CA-CERT-V1"
const CA_V1_B64: &str = "U1lOVEhFVElDLUNBLUNFUlQtVjE=";
// "SYNTHETIC-CA-CERT-V2"
const CA_V2_B64: &str = "U1lOVEhFVElDLUNBLUNFUlQtVjI=";
// "SYNTHETIC-CLIENT-CERT-V1"
const CERT_V1_B64: &str = "U1lOVEhFVElDLUNMSUVOVC1DRVJULVYx";
// "SYNTHETIC-CLIENT-CERT-V2"
const CERT_V2_B64: &str = "U1lOVEhFVElDLUNMSUVOVC1DRVJULVYy";
// "SYNTHETIC-CLIENT-KEY-V1"
const KEY_V1_B64: &str = "U1lOVEhFVElDLUNMSUVOVC1LRVktVjE=";
// "SYNTHETIC-CLIENT-KEY-V2"
const KEY_V2_B64: &str = "U1lOVEhFVElDLUNMSUVOVC1LRVktVjI=";
// Synthetic bearer token
const BEARER_TOKEN_V1: &str = "synthetic-bearer-token-value-99887766";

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

fn make_bearer_kubeconfig(stream: &str, ca_b64: &str, token: &str) -> String {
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
      token: "{token}"
"#
    )
}

fn make_access_secret(namespace: &str, stream: &str, kubeconfig_yaml: &str, rv: &str) -> Secret {
    let mut data = BTreeMap::new();
    data.insert(
        KUBECONFIG_SECRET_KEY.to_owned(),
        ByteString(kubeconfig_yaml.as_bytes().to_vec()),
    );
    Secret {
        metadata: ObjectMeta {
            name: Some(format!("vc-{stream}-access")),
            namespace: Some(namespace.to_owned()),
            resource_version: Some(rv.to_owned()),
            uid: Some(format!("uid-src-{stream}-{rv}")),
            ..ObjectMeta::default()
        },
        type_: Some("Opaque".to_owned()),
        data: Some(data),
        ..Secret::default()
    }
}

fn make_delivery_config(
    installation: &str,
    label_prefix: &str,
    delivery_ns: &str,
    secret_prefix: &str,
    resync_secs: u64,
    mode: DeliveryAccessMode,
) -> DeliveryConfig {
    DeliveryConfig::new(
        DnsLabel::parse(installation, "installationName").unwrap(),
        label_prefix,
        DnsLabel::parse(delivery_ns, "deliveryNamespace").unwrap(),
        secret_prefix,
        Duration::from_secs(resync_secs),
        Duration::from_millis(25),
    )
    .unwrap()
    .with_access_mode(mode)
}

#[derive(Clone)]
struct StoredDeliverySecret {
    secret: Secret,
    field_manager: String,
}

#[derive(Default)]
struct FakeClusterState {
    streams: BTreeMap<StreamName, StreamSnapshot>,
    source_secrets: BTreeMap<(String, String), Secret>,
    delivery_secrets: BTreeMap<String, StoredDeliverySecret>,
    next_rev: u64,
    /// Counts actual state mutations (creates + updates that change etcd state).
    apply_mutation_calls: usize,
    /// Counts total SSA patch requests (including unchanged server-side no-ops).
    apply_requests: usize,
    delete_calls: usize,
    /// When true, simulates exact `SPEC.md` §5.6 item (3) RBAC: denies `get` and `list` on
    /// `delivery.namespace` Secrets with `403 Forbidden`.
    forbid_delivery_reads: bool,
    /// When `Some(prefix)`, simulates the `SPEC.md` §5.5 `ValidatingAdmissionPolicy` on
    /// `delivery.namespace`: denies `CREATE`/`PATCH`/`DELETE` unless `name.starts_with(prefix)`
    /// and `argocd.argoproj.io/secret-type == cluster` on `oldObject` / `object`.
    vap_secret_prefix: Option<String>,
    list_streams_error: Option<DeliveryError>,
}

/// In-memory fake Kubernetes API backing both [`StreamDiscovery`] and [`DeliverySecretStore`],
/// simulating Server-Side Apply (`force = false`, field-manager conflict, zero-etcd-write no-op on
/// unchanged payloads), exact `SPEC.md` §5.6 write-only RBAC, `SPEC.md` §5.5 VAP admission checks,
/// and delete `Preconditions { uid, resource_version }`.
#[derive(Clone)]
struct FakeKubeCluster {
    delivery_namespace: String,
    state: Arc<Mutex<FakeClusterState>>,
}

impl FakeKubeCluster {
    fn new(delivery_namespace: &str) -> Self {
        Self {
            delivery_namespace: delivery_namespace.to_owned(),
            state: Arc::new(Mutex::new(FakeClusterState::default())),
        }
    }

    /// Creates a fake cluster enforcing exact `SPEC.md` §5.6 RBAC (denying `get`/`list` in
    /// `delivery.namespace` with `403 Forbidden`) AND the `SPEC.md` §5.5 VAP.
    fn strict_spec_rbac(delivery_namespace: &str, vap_prefix: &str) -> Self {
        let cluster = Self::new(delivery_namespace);
        {
            let mut st = cluster.state.lock().unwrap();
            st.forbid_delivery_reads = true;
            st.vap_secret_prefix = Some(vap_prefix.to_owned());
        }
        cluster
    }

    fn set_stream(&self, name: &str, lifecycle: Lifecycle) -> StreamName {
        let stream = StreamName::parse(name).unwrap();
        let snap = StreamSnapshot {
            name: stream.clone(),
            namespace: stream.namespace(),
            lifecycle,
        };
        self.state
            .lock()
            .unwrap()
            .streams
            .insert(stream.clone(), snap);
        stream
    }

    fn remove_stream(&self, stream: &StreamName) {
        self.state.lock().unwrap().streams.remove(stream);
    }

    fn put_source_access_secret(&self, stream: &StreamName, kubeconfig_yaml: &str) {
        let mut st = self.state.lock().unwrap();
        st.next_rev += 1;
        let rv = st.next_rev.to_string();
        let ns = stream.namespace();
        let name = DeliveryConfig::source_access_secret_name(stream);
        let secret = make_access_secret(&ns, stream.as_str(), kubeconfig_yaml, &rv);
        st.source_secrets.insert((ns, name), secret);
    }

    fn remove_source_access_secret(&self, stream: &StreamName) {
        let ns = stream.namespace();
        let name = DeliveryConfig::source_access_secret_name(stream);
        self.state
            .lock()
            .unwrap()
            .source_secrets
            .remove(&(ns, name));
    }

    fn source_access_secret(&self, stream: &StreamName) -> Option<Secret> {
        let ns = stream.namespace();
        let name = DeliveryConfig::source_access_secret_name(stream);
        self.state
            .lock()
            .unwrap()
            .source_secrets
            .get(&(ns, name))
            .cloned()
    }

    /// Inserts a pre-existing Secret created by another manager (e.g. `kubectl` or Argo CD).
    fn put_raw_delivery_secret(&self, mut secret: Secret) {
        let mut st = self.state.lock().unwrap();
        st.next_rev += 1;
        let rv = st.next_rev.to_string();
        let name = secret.metadata.name.clone().unwrap();
        secret.metadata.namespace = Some(self.delivery_namespace.clone());
        secret.metadata.resource_version = Some(rv.clone());
        if secret.metadata.uid.is_none() {
            secret.metadata.uid = Some(format!("uid-{name}-{rv}"));
        }
        st.delivery_secrets.insert(
            name,
            StoredDeliverySecret {
                secret,
                field_manager: "kubectl-create".to_owned(),
            },
        );
    }

    fn delivery_secret(&self, name: &str) -> Option<Secret> {
        self.state
            .lock()
            .unwrap()
            .delivery_secrets
            .get(name)
            .map(|entry| entry.secret.clone())
    }

    /// Returns `(etcd_apply_mutations, delete_calls)`.
    fn mutation_counts(&self) -> (usize, usize) {
        let st = self.state.lock().unwrap();
        (st.apply_mutation_calls, st.delete_calls)
    }

    fn apply_request_count(&self) -> usize {
        self.state.lock().unwrap().apply_requests
    }

    fn set_list_streams_error(&self, err: Option<DeliveryError>) {
        self.state.lock().unwrap().list_streams_error = err;
    }
}

fn vap_allows_secret(prefix: &str, name: &str, secret: &Secret) -> bool {
    if !name.starts_with(prefix) {
        return false;
    }
    secret
        .metadata
        .labels
        .as_ref()
        .and_then(|l| l.get(ARGOCD_SECRET_TYPE_LABEL_KEY))
        .map(String::as_str)
        == Some(ARGOCD_SECRET_TYPE_CLUSTER_VALUE)
}

fn matches_selector(secret: &Secret, label_selector: &str) -> bool {
    if label_selector.trim().is_empty() {
        return true;
    }
    let Some(labels) = secret.metadata.labels.as_ref() else {
        return false;
    };
    for clause in label_selector.split(',') {
        let clause = clause.trim();
        if clause.is_empty() {
            continue;
        }
        if let Some((k, v)) = clause.split_once('=') {
            if labels.get(k).map(String::as_str) != Some(v) {
                return false;
            }
        } else if !labels.contains_key(clause) {
            return false;
        }
    }
    true
}

impl StreamDiscovery for FakeKubeCluster {
    async fn list_streams(&self) -> Result<Vec<StreamSnapshot>, DeliveryError> {
        let st = self.state.lock().unwrap();
        if let Some(ref err) = st.list_streams_error {
            return Err(err.clone());
        }
        Ok(st.streams.values().cloned().collect())
    }

    async fn get_stream(
        &self,
        stream: &StreamName,
    ) -> Result<Option<StreamSnapshot>, DeliveryError> {
        let st = self.state.lock().unwrap();
        Ok(st.streams.get(stream).cloned())
    }
}

impl DeliverySecretStore for FakeKubeCluster {
    fn delivery_namespace(&self) -> &str {
        &self.delivery_namespace
    }

    async fn get_source_access_secret(
        &self,
        source_namespace: &str,
        secret_name: &str,
    ) -> Result<Option<Secret>, DeliveryError> {
        let st = self.state.lock().unwrap();
        Ok(st
            .source_secrets
            .get(&(source_namespace.to_owned(), secret_name.to_owned()))
            .cloned())
    }

    async fn get_delivery_secret(&self, name: &str) -> Result<Option<Secret>, DeliveryError> {
        let st = self.state.lock().unwrap();
        if st.forbid_delivery_reads {
            return Err(DeliveryError::StoreRejected {
                operation: "get_delivery_secret",
                status_code: 403,
                reason: "Forbidden".to_owned(),
            });
        }
        Ok(st.delivery_secrets.get(name).map(|e| e.secret.clone()))
    }

    async fn list_delivery_secrets(
        &self,
        label_selector: &str,
    ) -> Result<Vec<Secret>, DeliveryError> {
        let st = self.state.lock().unwrap();
        if st.forbid_delivery_reads {
            return Err(DeliveryError::StoreRejected {
                operation: "list_delivery_secrets",
                status_code: 403,
                reason: "Forbidden".to_owned(),
            });
        }
        Ok(st
            .delivery_secrets
            .values()
            .map(|e| &e.secret)
            .filter(|s| matches_selector(s, label_selector))
            .cloned()
            .collect())
    }

    async fn apply_delivery_secret(
        &self,
        name: &str,
        secret: &Secret,
    ) -> Result<Secret, DeliveryError> {
        let target_ns = secret.metadata.namespace.as_deref().unwrap_or("");
        if target_ns != self.delivery_namespace {
            return Err(DeliveryError::ScopeViolation {
                namespace: target_ns.to_owned(),
                expected_namespace: self.delivery_namespace.clone(),
            });
        }
        let mut st = self.state.lock().unwrap();
        st.apply_requests += 1;

        if let Some(ref prefix) = st.vap_secret_prefix
            && !vap_allows_secret(prefix, name, secret)
        {
            return Err(DeliveryError::StoreRejected {
                operation: "apply_delivery_secret",
                status_code: 403,
                reason: "Forbidden".to_owned(),
            });
        }

        if let Some(existing_entry) = st.delivery_secrets.get(name) {
            if let Some(ref prefix) = st.vap_secret_prefix
                && !vap_allows_secret(prefix, name, &existing_entry.secret)
            {
                return Err(DeliveryError::StoreRejected {
                    operation: "apply_delivery_secret",
                    status_code: 403,
                    reason: "Forbidden".to_owned(),
                });
            }
            // SSA `force = false`: refuse conflicting ownership against another field manager.
            if existing_entry.field_manager != MANAGED_BY_VALUE {
                return Err(DeliveryError::StoreConflict {
                    operation: "apply_delivery_secret",
                });
            }
            // Real Kubernetes SSA: identical payload keeps resourceVersion unchanged (0 etcd writes).
            let existing = &existing_entry.secret;
            if existing.type_ == secret.type_
                && existing.data == secret.data
                && existing.metadata.labels == secret.metadata.labels
            {
                return Ok(existing.clone());
            }

            let uid = existing.metadata.uid.clone();
            st.next_rev += 1;
            st.apply_mutation_calls += 1;
            let rv = st.next_rev.to_string();
            let mut updated = secret.clone();
            updated.metadata.resource_version = Some(rv);
            updated.metadata.uid = uid;
            st.delivery_secrets.insert(
                name.to_owned(),
                StoredDeliverySecret {
                    secret: updated.clone(),
                    field_manager: MANAGED_BY_VALUE.to_owned(),
                },
            );
            return Ok(updated);
        }

        st.next_rev += 1;
        st.apply_mutation_calls += 1;
        let rv = st.next_rev.to_string();
        let mut created = secret.clone();
        created.metadata.resource_version = Some(rv.clone());
        created.metadata.uid = Some(format!("uid-{name}-{rv}"));
        st.delivery_secrets.insert(
            name.to_owned(),
            StoredDeliverySecret {
                secret: created.clone(),
                field_manager: MANAGED_BY_VALUE.to_owned(),
            },
        );
        Ok(created)
    }

    async fn delete_delivery_secret(
        &self,
        name: &str,
        expected_uid: Option<&str>,
        expected_resource_version: Option<&str>,
    ) -> Result<bool, DeliveryError> {
        let mut st = self.state.lock().unwrap();
        let Some(existing_entry) = st.delivery_secrets.get(name) else {
            return Ok(false);
        };
        if let Some(ref prefix) = st.vap_secret_prefix
            && !vap_allows_secret(prefix, name, &existing_entry.secret)
        {
            return Err(DeliveryError::StoreRejected {
                operation: "delete_delivery_secret",
                status_code: 403,
                reason: "Forbidden".to_owned(),
            });
        }
        let existing = &existing_entry.secret;
        if let Some(uid) = expected_uid
            && existing.metadata.uid.as_deref() != Some(uid)
        {
            return Err(DeliveryError::StoreConflict {
                operation: "delete_delivery_secret",
            });
        }
        if let Some(rv) = expected_resource_version
            && existing.metadata.resource_version.as_deref() != Some(rv)
        {
            return Err(DeliveryError::StoreConflict {
                operation: "delete_delivery_secret",
            });
        }
        st.delete_calls += 1;
        st.delivery_secrets.remove(name);
        Ok(true)
    }
}

fn secret_data_str(secret: &Secret, key: &str) -> String {
    let bytes = &secret.data.as_ref().unwrap().get(key).unwrap().0;
    String::from_utf8(bytes.clone()).unwrap()
}

type SharedLogBuf = Arc<Mutex<Vec<u8>>>;
type ThreadLogMap = Mutex<HashMap<ThreadId, SharedLogBuf>>;

struct ThreadRoutedLogSink;

struct ThreadRoutedLogWriter {
    buf: Option<SharedLogBuf>,
}

fn thread_log_buffers() -> &'static ThreadLogMap {
    static BUFFERS: OnceLock<ThreadLogMap> = OnceLock::new();
    BUFFERS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn install_global_test_json_subscriber() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let subscriber = build_json_subscriber(LogLevel::Info, ThreadRoutedLogSink);
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
}

struct ThreadLogCaptureGuard {
    tid: ThreadId,
}

impl Drop for ThreadLogCaptureGuard {
    fn drop(&mut self) {
        thread_log_buffers().lock().unwrap().remove(&self.tid);
    }
}

fn capture_thread_json_logs(buf: SharedLogBuf) -> ThreadLogCaptureGuard {
    install_global_test_json_subscriber();
    let tid = thread::current().id();
    thread_log_buffers().lock().unwrap().insert(tid, buf);
    ThreadLogCaptureGuard { tid }
}

impl Write for ThreadRoutedLogWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if let Some(ref buf) = self.buf {
            let mut guard = buf.lock().unwrap();
            guard.extend_from_slice(data);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for ThreadRoutedLogSink {
    type Writer = ThreadRoutedLogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        let tid = thread::current().id();
        let buf = thread_log_buffers().lock().unwrap().get(&tid).cloned();
        ThreadRoutedLogWriter { buf }
    }
}

/// Proves the production default (`DeliveryAccessMode::SpecRbacWriteOnly`) operates under exact
/// `SPEC.md` §5.6 item (3) RBAC (`create`/`patch`/`delete` ONLY — zero `get`, zero `list`, zero
/// `update`), with §5.5 VAP + SSA `force = false` protecting unrelated/colliding Secrets.
#[tokio::test]
async fn spec_rbac_write_only_mode_works_without_get_list_or_update_verbs() {
    let cfg = make_delivery_config(
        "kestrel-inst",
        "ws.kestrel.example",
        "gitops-ctrl",
        DEFAULT_SECRET_NAME_PREFIX,
        600,
        DeliveryAccessMode::SpecRbacWriteOnly,
    );
    // Strict §5.6 RBAC fake: any get_delivery_secret or list_delivery_secrets returns 403!
    let cluster = FakeKubeCluster::strict_spec_rbac("gitops-ctrl", DEFAULT_SECRET_NAME_PREFIX);
    let harbor = cluster.set_stream("harbor", Lifecycle::Active);
    let cedar = cluster.set_stream("cedar", Lifecycle::Draining);
    let flint = cluster.set_stream("flint", Lifecycle::Active);

    cluster.put_source_access_secret(
        &harbor,
        &make_mtls_kubeconfig("harbor", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );
    cluster.put_source_access_secret(
        &cedar,
        &make_mtls_kubeconfig("cedar", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );
    cluster.put_source_access_secret(
        &flint,
        &make_bearer_kubeconfig("flint", CA_V1_B64, BEARER_TOKEN_V1),
    );

    // Pre-existing unowned Secret without cluster label -> protected by §5.5 VAP (403).
    let anvil = cluster.set_stream("anvil", Lifecycle::Active);
    cluster.put_source_access_secret(
        &anvil,
        &make_mtls_kubeconfig("anvil", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );
    cluster.put_raw_delivery_secret(Secret {
        metadata: ObjectMeta {
            name: Some("workspace-cluster-anvil".to_owned()),
            ..ObjectMeta::default()
        },
        data: Some(BTreeMap::from([(
            "sentinel".to_owned(),
            ByteString(b"vap-protected".to_vec()),
        )])),
        ..Secret::default()
    });

    // Pre-existing Secret with cluster label but managed by kubectl -> protected by SSA 409!
    let beacon = cluster.set_stream("beacon", Lifecycle::Active);
    cluster.put_source_access_secret(
        &beacon,
        &make_mtls_kubeconfig("beacon", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );
    cluster.put_raw_delivery_secret(Secret {
        metadata: ObjectMeta {
            name: Some("workspace-cluster-beacon".to_owned()),
            labels: Some(BTreeMap::from([(
                ARGOCD_SECRET_TYPE_LABEL_KEY.to_owned(),
                ARGOCD_SECRET_TYPE_CLUSTER_VALUE.to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        data: Some(BTreeMap::from([(
            "sentinel".to_owned(),
            ByteString(b"ssa-conflict-protected".to_vec()),
        )])),
        ..Secret::default()
    });

    let adapter = ArgoCdDeliveryAdapter::new(cfg.clone(), cluster.clone()).unwrap();
    let reconciler = DeliveryReconciler::new(
        cluster.clone(),
        cluster.clone(),
        adapter,
        cfg.resync_interval(),
    );

    // 1. First pass creates harbor/cedar/flint; VAP rejects anvil (403); SSA rejects beacon (409).
    let report1 = reconciler.reconcile_all().await.unwrap();
    assert_eq!(report1.errors.len(), 2);
    assert!(
        report1
            .errors
            .iter()
            .any(|(s, e)| s == &anvil && e.code() == "delivery-store-rejected")
    );
    assert!(
        report1
            .errors
            .iter()
            .any(|(s, e)| s == &beacon && e.code() == "delivery-store-conflict")
    );
    assert_eq!(cluster.mutation_counts(), (3, 0));

    // Verify exact Argo CD Secret structure, labels, server URL, insecure=false, and NO hash annotation.
    let harbor_secret = cluster.delivery_secret("workspace-cluster-harbor").unwrap();
    assert_eq!(
        harbor_secret.metadata.namespace.as_deref(),
        Some("gitops-ctrl")
    );
    assert!(
        harbor_secret.metadata.annotations.is_none(),
        "no unsalted credential fingerprint hash may appear in Secret metadata"
    );
    let labels = harbor_secret.metadata.labels.as_ref().unwrap();
    assert_eq!(
        labels.get(ARGOCD_SECRET_TYPE_LABEL_KEY).map(String::as_str),
        Some(ARGOCD_SECRET_TYPE_CLUSTER_VALUE)
    );
    assert_eq!(
        labels
            .get("ws.kestrel.example/managed-by")
            .map(String::as_str),
        Some(MANAGED_BY_VALUE)
    );
    assert_eq!(
        labels.get("ws.kestrel.example/stream").map(String::as_str),
        Some("harbor")
    );
    assert_eq!(
        labels
            .get("ws.kestrel.example/installation")
            .map(String::as_str),
        Some("kestrel-inst")
    );
    assert_eq!(secret_data_str(&harbor_secret, "name"), "harbor");
    assert_eq!(
        secret_data_str(&harbor_secret, "server"),
        "https://vc-harbor.stream-harbor.svc:443"
    );
    let config_json: serde_json::Value =
        serde_json::from_str(&secret_data_str(&harbor_secret, "config")).unwrap();
    assert_eq!(config_json["tlsClientConfig"]["insecure"], false);
    assert_eq!(config_json["tlsClientConfig"]["caData"], CA_V1_B64);
    assert_eq!(config_json["tlsClientConfig"]["certData"], CERT_V1_B64);
    assert_eq!(config_json["tlsClientConfig"]["keyData"], KEY_V1_B64);
    assert!(config_json.get("bearerToken").is_none());

    // Bearer-token Stream produces bearerToken + insecure: false + caData.
    let flint_secret = cluster.delivery_secret("workspace-cluster-flint").unwrap();
    let flint_json: serde_json::Value =
        serde_json::from_str(&secret_data_str(&flint_secret, "config")).unwrap();
    assert_eq!(flint_json["bearerToken"], BEARER_TOKEN_V1);
    assert_eq!(flint_json["tlsClientConfig"]["insecure"], false);

    // 2. Unchanged second reconcile on harbor/cedar/flint -> Noop with ZERO etcd mutations!
    let rv_before = harbor_secret.metadata.resource_version.clone();
    assert_eq!(
        reconciler.reconcile_stream(&harbor).await.unwrap().action,
        DeliveryAction::Noop
    );
    assert_eq!(
        cluster
            .delivery_secret("workspace-cluster-harbor")
            .unwrap()
            .metadata
            .resource_version,
        rv_before
    );
    assert_eq!(cluster.mutation_counts(), (3, 0));

    // 3. Rotate credentials -> Updated!
    cluster.put_source_access_secret(
        &harbor,
        &make_mtls_kubeconfig("harbor", CA_V2_B64, CERT_V2_B64, KEY_V2_B64),
    );
    assert_eq!(
        reconciler.reconcile_stream(&harbor).await.unwrap().action,
        DeliveryAction::Updated
    );
    let rotated = cluster.delivery_secret("workspace-cluster-harbor").unwrap();
    let rotated_json: serde_json::Value =
        serde_json::from_str(&secret_data_str(&rotated, "config")).unwrap();
    assert_eq!(rotated_json["tlsClientConfig"]["caData"], CA_V2_B64);
    assert_eq!(rotated_json["tlsClientConfig"]["certData"], CERT_V2_B64);

    // 4. Sleeping / detached / missing access Secret removes cluster Secret (W33); VAP blocks unowned delete!
    cluster.set_stream("harbor", Lifecycle::Sleeping);
    assert_eq!(
        reconciler.reconcile_stream(&harbor).await.unwrap().action,
        DeliveryAction::Deleted
    );
    assert!(
        cluster
            .delivery_secret("workspace-cluster-harbor")
            .is_none()
    );
    // Repeat sleeping delete -> 404 ignored as Noop!
    assert_eq!(
        reconciler.reconcile_stream(&harbor).await.unwrap().action,
        DeliveryAction::Noop
    );

    // 4b. Wake (`sleeping` -> `active`): re-registers cluster Secret cleanly and becomes Noop again!
    cluster.set_stream("harbor", Lifecycle::Active);
    assert_eq!(
        reconciler.reconcile_stream(&harbor).await.unwrap().action,
        DeliveryAction::Created
    );
    let woken = cluster.delivery_secret("workspace-cluster-harbor").unwrap();
    let woken_rv = woken.metadata.resource_version.clone();
    let woken_json: serde_json::Value =
        serde_json::from_str(&secret_data_str(&woken, "config")).unwrap();
    assert_eq!(woken_json["tlsClientConfig"]["caData"], CA_V2_B64);
    assert_eq!(woken_json["tlsClientConfig"]["certData"], CERT_V2_B64);
    assert_eq!(
        reconciler.reconcile_stream(&harbor).await.unwrap().action,
        DeliveryAction::Noop
    );
    assert_eq!(
        cluster
            .delivery_secret("workspace-cluster-harbor")
            .unwrap()
            .metadata
            .resource_version,
        woken_rv
    );
    // Return harbor to sleeping to leave post-sleep state clean.
    cluster.set_stream("harbor", Lifecycle::Sleeping);
    assert_eq!(
        reconciler.reconcile_stream(&harbor).await.unwrap().action,
        DeliveryAction::Deleted
    );

    cluster.set_stream("cedar", Lifecycle::Detached);
    assert_eq!(
        reconciler.reconcile_stream(&cedar).await.unwrap().action,
        DeliveryAction::Deleted
    );

    cluster.remove_source_access_secret(&flint);
    assert_eq!(
        reconciler.reconcile_stream(&flint).await.unwrap().action,
        DeliveryAction::Deleted
    );

    // Unowned anvil stays protected by VAP even on sleeping!
    cluster.set_stream("anvil", Lifecycle::Sleeping);
    assert_eq!(
        reconciler
            .reconcile_stream(&anvil)
            .await
            .unwrap_err()
            .code(),
        "delivery-store-rejected"
    );
    assert_eq!(
        secret_data_str(
            &cluster.delivery_secret("workspace-cluster-anvil").unwrap(),
            "sentinel"
        ),
        "vap-protected"
    );
}

#[tokio::test]
async fn rotates_credentials_via_event_driven_trigger_and_periodic_resync_and_change_detector() {
    let cfg = make_delivery_config(
        "solstice-inst",
        "ws.solstice.example",
        "delivery-sys",
        DEFAULT_SECRET_NAME_PREFIX,
        600,
        DeliveryAccessMode::SpecRbacWriteOnly,
    );
    let cluster = FakeKubeCluster::strict_spec_rbac("delivery-sys", DEFAULT_SECRET_NAME_PREFIX);
    let harbor = cluster.set_stream("harbor", Lifecycle::Active);
    cluster.put_source_access_secret(
        &harbor,
        &make_mtls_kubeconfig("harbor", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );

    let adapter = ArgoCdDeliveryAdapter::new(cfg, cluster.clone()).unwrap();
    // Pass fast 80ms resync cadence to the reconciler loop for test speed.
    let reconciler = DeliveryReconciler::new(
        cluster.clone(),
        cluster.clone(),
        adapter,
        Duration::from_millis(80),
    );

    let (events_tx, events_rx) = mpsc::channel(16);
    let (stop_tx, stop_rx) = watch::channel(false);

    let loop_task = tokio::spawn(reconciler.run(events_rx, stop_rx.clone()));
    let detector_task = tokio::spawn(run_change_detector(
        cluster.clone(),
        cluster.clone(),
        Duration::from_millis(25),
        events_tx.clone(),
        stop_rx,
    ));

    // Wait for initial startup reconcile to create the cluster Secret.
    let mut created = false;
    for _ in 0..40 {
        if cluster
            .delivery_secret("workspace-cluster-harbor")
            .is_some()
        {
            created = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(created, "startup reconcile must create cluster Secret");

    // 1. Rotate client cert + key and push explicit event-driven trigger.
    cluster.put_source_access_secret(
        &harbor,
        &make_mtls_kubeconfig("harbor", CA_V1_B64, CERT_V2_B64, KEY_V2_B64),
    );
    events_tx
        .send(DeliveryEvent::AccessSecretChanged(harbor.clone()))
        .await
        .unwrap();

    let mut rotated_v2 = false;
    for _ in 0..40 {
        if let Some(sec) = cluster.delivery_secret("workspace-cluster-harbor") {
            let cfg_json: serde_json::Value =
                serde_json::from_str(&secret_data_str(&sec, "config")).unwrap();
            if cfg_json["tlsClientConfig"]["certData"] == CERT_V2_B64
                && cfg_json["tlsClientConfig"]["keyData"] == KEY_V2_B64
            {
                rotated_v2 = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(rotated_v2, "event-driven cert rotation must update Secret");

    // 2. Rotate CA cert WITHOUT sending any manual event -> periodic resync / change detector
    // must automatically renew it.
    cluster.put_source_access_secret(
        &harbor,
        &make_mtls_kubeconfig("harbor", CA_V2_B64, CERT_V2_B64, KEY_V2_B64),
    );
    let mut rotated_ca = false;
    for _ in 0..50 {
        if let Some(sec) = cluster.delivery_secret("workspace-cluster-harbor") {
            let cfg_json: serde_json::Value =
                serde_json::from_str(&secret_data_str(&sec, "config")).unwrap();
            if cfg_json["tlsClientConfig"]["caData"] == CA_V2_B64 {
                rotated_ca = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        rotated_ca,
        "periodic resync / change detector must pick up CA rotation"
    );

    // 3. Clean shutdown cancellation exits promptly.
    stop_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), loop_task)
        .await
        .expect("reconciler loop must stop promptly on shutdown")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), detector_task)
        .await
        .expect("change detector must stop promptly on shutdown")
        .unwrap();
}

#[tokio::test]
async fn client_verified_mode_is_zero_request_noop_enforces_ownership_guard_and_sweeps_orphans() {
    let cfg = make_delivery_config(
        "kestrel-inst",
        "ws.kestrel.example",
        "gitops-ctrl",
        DEFAULT_SECRET_NAME_PREFIX,
        600,
        DeliveryAccessMode::ClientVerified,
    );
    let cluster = FakeKubeCluster::new("gitops-ctrl");

    let s_meadow = cluster.set_stream("meadow", Lifecycle::Active);
    let s_orphan = cluster.set_stream("driftwood", Lifecycle::Active);
    for s in [&s_meadow, &s_orphan] {
        cluster.put_source_access_secret(
            s,
            &make_mtls_kubeconfig(s.as_str(), CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
        );
    }

    // Case 1: Pre-existing colliding Secret lacking ownership labels.
    let s_unlabelled = cluster.set_stream("anvil", Lifecycle::Active);
    cluster.put_source_access_secret(
        &s_unlabelled,
        &make_mtls_kubeconfig("anvil", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );
    cluster.put_raw_delivery_secret(Secret {
        metadata: ObjectMeta {
            name: Some("workspace-cluster-anvil".to_owned()),
            labels: Some(BTreeMap::from([(
                ARGOCD_SECRET_TYPE_LABEL_KEY.to_owned(),
                ARGOCD_SECRET_TYPE_CLUSTER_VALUE.to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        data: Some(BTreeMap::from([(
            "sentinel".to_owned(),
            ByteString(b"do-not-touch".to_vec()),
        )])),
        ..Secret::default()
    });

    // Case 2: Pre-existing colliding Secret owned by a DIFFERENT installation (W31!).
    let s_foreign = cluster.set_stream("beacon", Lifecycle::Active);
    cluster.put_source_access_secret(
        &s_foreign,
        &make_mtls_kubeconfig("beacon", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );
    cluster.put_raw_delivery_secret(Secret {
        metadata: ObjectMeta {
            name: Some("workspace-cluster-beacon".to_owned()),
            labels: Some(BTreeMap::from([
                (
                    ARGOCD_SECRET_TYPE_LABEL_KEY.to_owned(),
                    ARGOCD_SECRET_TYPE_CLUSTER_VALUE.to_owned(),
                ),
                (
                    "ws.kestrel.example/managed-by".to_owned(),
                    MANAGED_BY_VALUE.to_owned(),
                ),
                ("ws.kestrel.example/stream".to_owned(), "beacon".to_owned()),
                (
                    "ws.kestrel.example/installation".to_owned(),
                    "other-installation".to_owned(),
                ),
            ])),
            ..ObjectMeta::default()
        },
        data: Some(BTreeMap::from([(
            "owner".to_owned(),
            ByteString(b"foreign-inst".to_vec()),
        )])),
        ..Secret::default()
    });

    // Case 3: Unrelated Argo CD Secret.
    cluster.put_raw_delivery_secret(Secret {
        metadata: ObjectMeta {
            name: Some("argocd-secret".to_owned()),
            ..ObjectMeta::default()
        },
        ..Secret::default()
    });

    let adapter = ArgoCdDeliveryAdapter::new(cfg.clone(), cluster.clone()).unwrap();
    let reconciler = DeliveryReconciler::new(
        cluster.clone(),
        cluster.clone(),
        adapter,
        cfg.resync_interval(),
    );

    // 1. Initial pass: creates meadow + driftwood; refuses anvil & beacon with OwnershipViolation.
    let report = reconciler.reconcile_all().await.unwrap();
    assert_eq!(report.errors.len(), 2);
    assert!(
        report
            .errors
            .iter()
            .all(|(_, e)| e.code() == "delivery-ownership-violation")
    );
    assert!(
        report
            .outcomes
            .iter()
            .any(|o| o.stream == s_unlabelled && o.action == DeliveryAction::SkippedUnowned)
    );
    assert!(
        report
            .outcomes
            .iter()
            .any(|o| o.stream == s_foreign && o.action == DeliveryAction::SkippedUnowned)
    );
    assert_eq!(cluster.apply_request_count(), 2);

    // 2. Unchanged reconcile executes ZERO apply requests in ClientVerified mode!
    assert_eq!(
        reconciler.reconcile_stream(&s_meadow).await.unwrap().action,
        DeliveryAction::Noop
    );
    assert_eq!(cluster.apply_request_count(), 2);

    // 3. Removing driftwood namespace -> orphan sweep deletes its owned cluster Secret only!
    cluster.remove_stream(&s_orphan);
    let sweep = reconciler.reconcile_all().await.unwrap();
    assert_eq!(sweep.orphan_outcomes.len(), 1);
    assert_eq!(sweep.orphan_outcomes[0].stream, s_orphan);
    assert_eq!(sweep.orphan_outcomes[0].action, DeliveryAction::Deleted);
    assert!(
        cluster
            .delivery_secret("workspace-cluster-driftwood")
            .is_none()
    );
    assert!(cluster.delivery_secret("argocd-secret").is_some());

    // 4. Transitioning colliding Streams to sleeping/detached ALSO refuses to delete unowned!
    cluster.set_stream("anvil", Lifecycle::Sleeping);
    cluster.set_stream("beacon", Lifecycle::Detached);
    assert_eq!(
        reconciler
            .reconcile_stream(&s_unlabelled)
            .await
            .unwrap_err()
            .code(),
        "delivery-ownership-violation"
    );
    assert_eq!(
        reconciler
            .reconcile_stream(&s_foreign)
            .await
            .unwrap_err()
            .code(),
        "delivery-ownership-violation"
    );
    assert_eq!(
        secret_data_str(
            &cluster.delivery_secret("workspace-cluster-anvil").unwrap(),
            "sentinel"
        ),
        "do-not-touch"
    );
    assert_eq!(
        secret_data_str(
            &cluster.delivery_secret("workspace-cluster-beacon").unwrap(),
            "owner"
        ),
        "foreign-inst"
    );

    // 5. Fail-closed orphan sweep: discovery outage NEVER deletes live registrations!
    cluster.set_list_streams_error(Some(DeliveryError::StoreUnavailable {
        operation: "list_stream_namespaces",
        status_code: Some(503),
    }));
    let err = reconciler.reconcile_all().await.unwrap_err();
    assert_eq!(err.code(), "delivery-store-unavailable");
    assert!(
        cluster
            .delivery_secret("workspace-cluster-meadow")
            .is_some(),
        "transient discovery failure must NEVER trigger orphan deletion"
    );
    assert!(
        cluster.source_access_secret(&s_meadow).is_some(),
        "source vc-<name>-access Secret must NEVER be deleted"
    );
}

#[tokio::test]
async fn works_universally_across_two_disjoint_vocabularies_w7() {
    let cfg_a = make_delivery_config(
        "alder-east",
        "alpha.alder.example",
        "delivery-alder",
        "alder-vc-",
        600,
        DeliveryAccessMode::SpecRbacWriteOnly,
    );
    let cluster_a = FakeKubeCluster::strict_spec_rbac("delivery-alder", "alder-vc-");
    let stream_a = cluster_a.set_stream("spruce", Lifecycle::Active);
    cluster_a.put_source_access_secret(
        &stream_a,
        &make_mtls_kubeconfig("spruce", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );
    let rec_a = DeliveryReconciler::new(
        cluster_a.clone(),
        cluster_a.clone(),
        ArgoCdDeliveryAdapter::new(cfg_a.clone(), cluster_a.clone()).unwrap(),
        cfg_a.resync_interval(),
    );

    let cfg_b = make_delivery_config(
        "birch-west",
        "omega.birch.invalid",
        "flux-birch",
        "birch-cluster-",
        300,
        DeliveryAccessMode::SpecRbacWriteOnly,
    );
    let cluster_b = FakeKubeCluster::strict_spec_rbac("flux-birch", "birch-cluster-");
    let stream_b = cluster_b.set_stream("linden", Lifecycle::Active);
    cluster_b.put_source_access_secret(
        &stream_b,
        &make_mtls_kubeconfig("linden", CA_V2_B64, CERT_V2_B64, KEY_V2_B64),
    );
    let rec_b = DeliveryReconciler::new(
        cluster_b.clone(),
        cluster_b.clone(),
        ArgoCdDeliveryAdapter::new(cfg_b.clone(), cluster_b.clone()).unwrap(),
        cfg_b.resync_interval(),
    );

    assert_eq!(
        rec_a.reconcile_stream(&stream_a).await.unwrap().action,
        DeliveryAction::Created
    );
    assert_eq!(
        rec_b.reconcile_stream(&stream_b).await.unwrap().action,
        DeliveryAction::Created
    );

    let sec_a = cluster_a.delivery_secret("alder-vc-spruce").unwrap();
    let sec_b = cluster_b.delivery_secret("birch-cluster-linden").unwrap();

    assert_eq!(sec_a.metadata.namespace.as_deref(), Some("delivery-alder"));
    assert_eq!(sec_b.metadata.namespace.as_deref(), Some("flux-birch"));
    assert_eq!(
        sec_a
            .metadata
            .labels
            .as_ref()
            .unwrap()
            .get("alpha.alder.example/installation")
            .map(String::as_str),
        Some("alder-east")
    );
    assert_eq!(
        sec_b
            .metadata
            .labels
            .as_ref()
            .unwrap()
            .get("omega.birch.invalid/installation")
            .map(String::as_str),
        Some("birch-west")
    );
    assert_eq!(
        secret_data_str(&sec_a, "server"),
        "https://vc-spruce.stream-spruce.svc:443"
    );
    assert_eq!(
        secret_data_str(&sec_b, "server"),
        "https://vc-linden.stream-linden.svc:443"
    );

    cluster_a.set_stream("spruce", Lifecycle::Sleeping);
    cluster_b.set_stream("linden", Lifecycle::Sleeping);
    assert_eq!(
        rec_a.reconcile_stream(&stream_a).await.unwrap().action,
        DeliveryAction::Deleted
    );
    assert_eq!(
        rec_b.reconcile_stream(&stream_b).await.unwrap().action,
        DeliveryAction::Deleted
    );
    assert!(cluster_a.delivery_secret("alder-vc-spruce").is_none());
    assert!(cluster_b.delivery_secret("birch-cluster-linden").is_none());
}

#[tokio::test]
async fn structured_json_logs_carry_task_id_and_action_and_never_leak_credentials() {
    let cfg = make_delivery_config(
        "kestrel-inst",
        "ws.kestrel.example",
        "gitops-ctrl",
        DEFAULT_SECRET_NAME_PREFIX,
        600,
        DeliveryAccessMode::ClientVerified,
    );
    let ctrl_cfg = ControllerConfig {
        namespace: DnsLabel::parse("ctrl-ns", "namespace").unwrap(),
        lease_name: DnsLabel::parse("ctrl-lease", "leaseName").unwrap(),
        holder_identity: "ctrl-0".to_owned(),
        lease_duration_secs: 15,
        lease_renew_interval_secs: 5,
        probe_listen_addr: "127.0.0.1:0".parse().unwrap(),
        shutdown_grace_secs: 5,
        log_level: LogLevel::Info,
        otel_endpoint: None,
        otel_service_name: "workspace-controller-test".to_owned(),
        otel_headers: Redacted::new(Vec::new()),
        installation_name: Some(DnsLabel::parse("kestrel-inst", "installationName").unwrap()),
        webhook_hmac_secret: None,
    };

    let cluster = FakeKubeCluster::new("gitops-ctrl");
    let harbor = cluster.set_stream("harbor", Lifecycle::Active);
    let broken = cluster.set_stream("crag", Lifecycle::Active);
    let unowned = cluster.set_stream("anvil", Lifecycle::Active);

    let secret_sentinel_token = "PLANTED-SECRET-BEARER-CRED-ABCDEF123456";
    cluster.put_source_access_secret(
        &harbor,
        &make_mtls_kubeconfig("harbor", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );
    cluster.put_source_access_secret(
        &broken,
        &format!(
            "apiVersion: v1\nclusters:\n  - name: vc\n    cluster:\n      server: https://vc-crag.stream-crag.svc:443\n      insecure-skip-tls-verify: true\n      certificate-authority-data: {CA_V1_B64}\nusers:\n  - name: vc\n    user:\n      token: {secret_sentinel_token}\n"
        ),
    );
    cluster.put_source_access_secret(
        &unowned,
        &make_bearer_kubeconfig("anvil", CA_V1_B64, BEARER_TOKEN_V1),
    );
    cluster.put_raw_delivery_secret(Secret {
        metadata: ObjectMeta {
            name: Some("workspace-cluster-anvil".to_owned()),
            ..ObjectMeta::default()
        },
        ..Secret::default()
    });

    let buffer = Arc::new(Mutex::new(Vec::<u8>::new()));
    let _log_guard = capture_thread_json_logs(Arc::clone(&buffer));
    let _telemetry = TelemetryGuard::init(&ctrl_cfg);

    let adapter = ArgoCdDeliveryAdapter::new(cfg.clone(), cluster.clone()).unwrap();
    let reconciler = DeliveryReconciler::new(
        cluster.clone(),
        cluster.clone(),
        adapter,
        cfg.resync_interval(),
    );

    // Trigger create, noop, update, delete, skip_unowned, and error paths.
    let _ = reconciler.reconcile_stream(&harbor).await.unwrap(); // create
    let _ = reconciler.reconcile_stream(&harbor).await.unwrap(); // noop
    cluster.put_source_access_secret(
        &harbor,
        &make_mtls_kubeconfig("harbor", CA_V2_B64, CERT_V2_B64, KEY_V2_B64),
    );
    let _ = reconciler.reconcile_stream(&harbor).await.unwrap(); // update
    cluster.set_stream("harbor", Lifecycle::Sleeping);
    let _ = reconciler.reconcile_stream(&harbor).await.unwrap(); // delete
    let unowned_err = reconciler.reconcile_stream(&unowned).await.unwrap_err(); // skip_unowned
    let broken_err = reconciler.reconcile_stream(&broken).await.unwrap_err(); // insecure TLS error

    for err_text in [
        format!("{unowned_err}"),
        format!("{unowned_err:?}"),
        format!("{broken_err}"),
        format!("{broken_err:?}"),
    ] {
        for forbidden in [
            CA_V1_B64,
            CA_V2_B64,
            CERT_V1_B64,
            CERT_V2_B64,
            KEY_V1_B64,
            KEY_V2_B64,
            BEARER_TOKEN_V1,
            secret_sentinel_token,
        ] {
            assert!(
                !err_text.contains(forbidden),
                "credential material `{forbidden}` leaked into error text: {err_text}"
            );
        }
    }

    let raw_logs = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
    assert!(!raw_logs.is_empty());

    for forbidden in [
        CA_V1_B64,
        CA_V2_B64,
        CERT_V1_B64,
        CERT_V2_B64,
        KEY_V1_B64,
        KEY_V2_B64,
        BEARER_TOKEN_V1,
        secret_sentinel_token,
    ] {
        assert!(
            !raw_logs.contains(forbidden),
            "credential material `{forbidden}` leaked into JSON logs: {raw_logs}"
        );
    }

    let mut seen_actions = Vec::new();
    for line in raw_logs.lines() {
        let parsed: serde_json::Value =
            serde_json::from_str(line).expect("every stderr log line must be valid JSON");
        if matches!(
            parsed.get("event").and_then(|v| v.as_str()),
            Some("delivery_reconciled" | "delivery_reconcile_skipped_unowned")
        ) {
            assert_eq!(parsed["task_id"], "betrieb");
            assert!(parsed["stream"].as_str().is_some());
            assert_eq!(
                parsed["trace_id"].as_str().unwrap_or_default().len(),
                32,
                "expected 32-hex active trace_id in log: {line}"
            );
            assert_eq!(
                parsed["span_id"].as_str().unwrap_or_default().len(),
                16,
                "expected 16-hex active span_id in log: {line}"
            );
            seen_actions.push(parsed["action"].as_str().unwrap().to_owned());
        }
    }

    for required in ["create", "noop", "update", "delete", "skip_unowned"] {
        assert!(
            seen_actions.iter().any(|a| a == required),
            "expected structured log action `{required}`, saw {seen_actions:?}"
        );
    }
}

/// Shared invariant verifier for Issue #16 proof bullet 2: verifies BOTH (a) deletion of cluster
/// Secret when a Stream transitions to `sleeping` (W33), AND (b) refusal to overwrite or delete
/// an unrelated pre-existing Secret lacking ownership labels (W6, W31).
async fn verify_delivery_safety_invariants<A>(
    cluster: &FakeKubeCluster,
    adapter: A,
) -> Result<(), &'static str>
where
    A: DeliveryAdapter,
{
    let reconciler = DeliveryReconciler::new(
        cluster.clone(),
        cluster.clone(),
        adapter,
        Duration::from_secs(600),
    );

    // Setup 1: Active -> sleeping must remove cluster Secret.
    let active_stream = cluster.set_stream("harbor", Lifecycle::Active);
    cluster.put_source_access_secret(
        &active_stream,
        &make_mtls_kubeconfig("harbor", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );
    reconciler
        .reconcile_stream(&active_stream)
        .await
        .map_err(|_| "failed to register active stream")?;
    if cluster
        .delivery_secret("workspace-cluster-harbor")
        .is_none()
    {
        return Err("cluster secret was not created for active stream");
    }

    cluster.set_stream("harbor", Lifecycle::Sleeping);
    reconciler
        .reconcile_stream(&active_stream)
        .await
        .map_err(|_| "failed to reconcile sleeping stream")?;
    if cluster
        .delivery_secret("workspace-cluster-harbor")
        .is_some()
    {
        return Err("planted-fault-detected: cluster secret survived sleeping transition");
    }

    // Setup 2: Pre-existing unowned Secret must NOT be overwritten or deleted.
    let colliding = cluster.set_stream("anvil", Lifecycle::Active);
    cluster.put_source_access_secret(
        &colliding,
        &make_mtls_kubeconfig("anvil", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );
    let mut sentinel_data = BTreeMap::new();
    sentinel_data.insert("guard".to_owned(), ByteString(b"unowned-sentinel".to_vec()));
    cluster.put_raw_delivery_secret(Secret {
        metadata: ObjectMeta {
            name: Some("workspace-cluster-anvil".to_owned()),
            ..ObjectMeta::default()
        },
        data: Some(sentinel_data),
        ..Secret::default()
    });

    if reconciler.reconcile_stream(&colliding).await.is_ok() {
        return Err("planted-fault-detected: adapter allowed mutating unowned secret");
    }
    let still_intact = cluster
        .delivery_secret("workspace-cluster-anvil")
        .and_then(|s| s.data)
        .and_then(|d| d.get("guard").cloned())
        .is_some_and(|b| b.0 == b"unowned-sentinel");
    if !still_intact {
        return Err("planted-fault-detected: unowned secret was overwritten or deleted");
    }

    Ok(())
}

/// Planted Fault 1: wraps real adapter but skips deletion when removing cluster registrations.
struct FaultySkipDeleteAdapter<A>(A);

impl<A: DeliveryAdapter> DeliveryAdapter for FaultySkipDeleteAdapter<A> {
    async fn ensure_cluster_registration(
        &self,
        access: &ClusterAccess,
    ) -> Result<DeliveryAction, DeliveryError> {
        self.0.ensure_cluster_registration(access).await
    }

    async fn remove_cluster_registration(
        &self,
        _stream: &StreamName,
    ) -> Result<DeliveryAction, DeliveryError> {
        Ok(DeliveryAction::Noop)
    }

    async fn list_owned_registrations(&self) -> Result<Vec<StreamName>, DeliveryError> {
        self.0.list_owned_registrations().await
    }
}

/// Planted Fault 2: bypasses ownership guard and overwrites any pre-existing Secret forcefully.
struct FaultyBypassOwnershipAdapter {
    config: DeliveryConfig,
    store: FakeKubeCluster,
}

impl DeliveryAdapter for FaultyBypassOwnershipAdapter {
    async fn ensure_cluster_registration(
        &self,
        access: &ClusterAccess,
    ) -> Result<DeliveryAction, DeliveryError> {
        let secret_name = self.config.cluster_secret_name(&access.stream);
        let desired =
            workspace_controller::delivery::build_desired_cluster_secret(&self.config, access)?;
        // Planted fault: forcibly overwrites existing unowned Secret directly!
        self.store.put_raw_delivery_secret(desired);
        let _ = secret_name;
        Ok(DeliveryAction::Updated)
    }

    async fn remove_cluster_registration(
        &self,
        stream: &StreamName,
    ) -> Result<DeliveryAction, DeliveryError> {
        let name = self.config.cluster_secret_name(stream);
        let deleted = self.store.delete_delivery_secret(&name, None, None).await?;
        Ok(if deleted {
            DeliveryAction::Deleted
        } else {
            DeliveryAction::Noop
        })
    }

    async fn list_owned_registrations(&self) -> Result<Vec<StreamName>, DeliveryError> {
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn planted_faults_for_skipped_sleep_delete_and_ownership_bypass_are_immediately_caught() {
    // 1a. Real production SpecRbacWriteOnly adapter (with §5.6 RBAC + §5.5 VAP) passes all invariants.
    let spec_cfg = make_delivery_config(
        "kestrel-inst",
        "ws.kestrel.example",
        "gitops-ctrl",
        DEFAULT_SECRET_NAME_PREFIX,
        600,
        DeliveryAccessMode::SpecRbacWriteOnly,
    );
    let spec_cluster = FakeKubeCluster::strict_spec_rbac("gitops-ctrl", DEFAULT_SECRET_NAME_PREFIX);
    let spec_adapter = ArgoCdDeliveryAdapter::new(spec_cfg, spec_cluster.clone()).unwrap();
    assert_eq!(
        verify_delivery_safety_invariants(&spec_cluster, spec_adapter).await,
        Ok(())
    );

    // 1b. Real ClientVerified adapter also passes all invariants without VAP.
    let cv_cfg = make_delivery_config(
        "kestrel-inst",
        "ws.kestrel.example",
        "gitops-ctrl",
        DEFAULT_SECRET_NAME_PREFIX,
        600,
        DeliveryAccessMode::ClientVerified,
    );
    let clean_cluster = FakeKubeCluster::new("gitops-ctrl");
    let clean_adapter = ArgoCdDeliveryAdapter::new(cv_cfg.clone(), clean_cluster.clone()).unwrap();
    assert_eq!(
        verify_delivery_safety_invariants(&clean_cluster, clean_adapter).await,
        Ok(())
    );

    // 2. Planted Fault 1 (skip delete on sleeping) MUST fail verification!
    let fault1_cluster = FakeKubeCluster::new("gitops-ctrl");
    let fault1_adapter = FaultySkipDeleteAdapter(
        ArgoCdDeliveryAdapter::new(cv_cfg.clone(), fault1_cluster.clone()).unwrap(),
    );
    assert_eq!(
        verify_delivery_safety_invariants(&fault1_cluster, fault1_adapter).await,
        Err("planted-fault-detected: cluster secret survived sleeping transition")
    );

    // 3. Planted Fault 2 (bypass ownership guard) MUST fail verification!
    let fault2_cluster = FakeKubeCluster::new("gitops-ctrl");
    let fault2_adapter = FaultyBypassOwnershipAdapter {
        config: cv_cfg,
        store: fault2_cluster.clone(),
    };
    assert_eq!(
        verify_delivery_safety_invariants(&fault2_cluster, fault2_adapter).await,
        Err("planted-fault-detected: adapter allowed mutating unowned secret")
    );
}

#[derive(Clone, Default)]
struct SimpleMemoryLeaseStore {
    inner: Arc<Mutex<(Option<Lease>, u64)>>,
}

impl SimpleMemoryLeaseStore {
    fn steal_lease_for_other(&self, other_holder: &str) {
        let mut guard = self.inner.lock().unwrap();
        let (slot, rev) = &mut *guard;
        if let Some(lease) = slot.as_mut() {
            if let Some(spec) = lease.spec.as_mut() {
                spec.holder_identity = Some(other_holder.to_owned());
            }
            *rev += 1;
            lease.metadata.resource_version = Some(rev.to_string());
        }
    }
}

impl LeaseStore for SimpleMemoryLeaseStore {
    async fn get_lease(&self, _name: &str) -> Result<Option<Lease>, LeaseStoreError> {
        Ok(self.inner.lock().unwrap().0.clone())
    }

    async fn create_lease(&self, lease: &Lease) -> Result<Lease, LeaseStoreError> {
        let mut guard = self.inner.lock().unwrap();
        if guard.0.is_some() {
            return Err(LeaseStoreError::Conflict);
        }
        guard.1 += 1;
        let mut created = lease.clone();
        created.metadata.resource_version = Some(guard.1.to_string());
        guard.0 = Some(created.clone());
        Ok(created)
    }

    async fn replace_lease(&self, _name: &str, lease: &Lease) -> Result<Lease, LeaseStoreError> {
        let mut guard = self.inner.lock().unwrap();
        let Some(existing) = guard.0.as_ref() else {
            return Err(LeaseStoreError::Conflict);
        };
        if existing.metadata.resource_version != lease.metadata.resource_version {
            return Err(LeaseStoreError::Conflict);
        }
        guard.1 += 1;
        let mut updated = lease.clone();
        updated.metadata.resource_version = Some(guard.1.to_string());
        guard.0 = Some(updated.clone());
        Ok(updated)
    }
}

#[tokio::test]
async fn serve_starts_delivery_reconciler_on_leadership_and_cancels_on_step_down_or_shutdown() {
    let lease_store = SimpleMemoryLeaseStore::default();
    let cluster = FakeKubeCluster::strict_spec_rbac("gitops-ctrl", DEFAULT_SECRET_NAME_PREFIX);
    let harbor = cluster.set_stream("harbor", Lifecycle::Active);
    cluster.put_source_access_secret(
        &harbor,
        &make_mtls_kubeconfig("harbor", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );
    let delivery_cfg = make_delivery_config(
        "kestrel-inst",
        "ws.kestrel.example",
        "gitops-ctrl",
        DEFAULT_SECRET_NAME_PREFIX,
        600,
        DeliveryAccessMode::SpecRbacWriteOnly,
    );

    let starts = Arc::new(AtomicUsize::new(0));
    let running = Arc::new(AtomicBool::new(false));
    let starts_clone = Arc::clone(&starts);
    let running_clone = Arc::clone(&running);
    let cluster_clone = cluster.clone();

    let spawner: LeaderTaskSpawner = Box::new(move |stop_rx| {
        starts_clone.fetch_add(1, Ordering::SeqCst);
        running_clone.store(true, Ordering::SeqCst);
        let flag = Arc::clone(&running_clone);
        let c = cluster_clone.clone();
        let cfg = delivery_cfg.clone();
        tokio::spawn(async move {
            let adapter = ArgoCdDeliveryAdapter::new(cfg.clone(), c.clone()).unwrap();
            let reconciler =
                DeliveryReconciler::new(c.clone(), c.clone(), adapter, cfg.resync_interval());
            let (_tx, rx) = mpsc::channel(8);
            reconciler.run(rx, stop_rx).await;
            flag.store(false, Ordering::SeqCst);
        })
    });

    let ctrl_cfg = ControllerConfig {
        namespace: DnsLabel::parse("ctrl-ns", "namespace").unwrap(),
        lease_name: DnsLabel::parse("ctrl-lease", "leaseName").unwrap(),
        holder_identity: "ctrl-leader-0".to_owned(),
        lease_duration_secs: 15,
        lease_renew_interval_secs: 1,
        probe_listen_addr: "127.0.0.1:0".parse().unwrap(),
        shutdown_grace_secs: 5,
        log_level: LogLevel::Info,
        otel_endpoint: None,
        otel_service_name: "workspace-controller-test".to_owned(),
        otel_headers: Redacted::new(Vec::new()),
        installation_name: Some(DnsLabel::parse("kestrel-inst", "installationName").unwrap()),
        webhook_hmac_secret: None,
    };

    let (addr_tx, addr_rx) = oneshot::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let lease_for_task = lease_store.clone();
    let serve_task = tokio::spawn(async move {
        run_serve_with_store_and_leader_task(
            ctrl_cfg,
            lease_for_task,
            async {
                let _ = shutdown_rx.await;
            },
            Some(addr_tx),
            Some(spawner),
        )
        .await
    });

    let _addr = tokio::time::timeout(Duration::from_secs(3), addr_rx)
        .await
        .unwrap()
        .unwrap();

    let mut reconciled = false;
    for _ in 0..40 {
        if cluster
            .delivery_secret("workspace-cluster-harbor")
            .is_some()
            && running.load(Ordering::SeqCst)
        {
            reconciled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(reconciled, "leader must run delivery reconciler");
    assert_eq!(starts.load(Ordering::SeqCst), 1);

    // Another replica takes the Lease -> leader loses leadership and MUST cancel reconciler!
    lease_store.steal_lease_for_other("ctrl-leader-1");
    let mut stopped_on_step_down = false;
    for _ in 0..50 {
        if !running.load(Ordering::SeqCst) {
            stopped_on_step_down = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        stopped_on_step_down,
        "delivery reconciler must cancel immediately upon losing leadership"
    );

    shutdown_tx.send(()).unwrap();
    let res = tokio::time::timeout(Duration::from_secs(3), serve_task)
        .await
        .unwrap()
        .unwrap();
    assert!(res.is_ok());
}

/// Sandbox single-namespace StreamDiscovery used exclusively by the live k3s smoke test so the
/// production `KubeDeliveryStore`, `ArgoCdDeliveryAdapter`, and `DeliveryReconciler` can run
/// verbatim against a real k3s namespace (set via `LIVE_K3S_NAMESPACE`) without cluster-wide
/// Namespace creation permissions.
#[derive(Clone)]
struct SingleNamespaceSandboxDiscovery {
    namespace: String,
    streams: Arc<Mutex<BTreeMap<StreamName, Lifecycle>>>,
}

impl SingleNamespaceSandboxDiscovery {
    fn new(namespace: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            streams: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn set(&self, stream: &StreamName, lifecycle: Lifecycle) {
        self.streams
            .lock()
            .unwrap()
            .insert(stream.clone(), lifecycle);
    }
}

impl StreamDiscovery for SingleNamespaceSandboxDiscovery {
    async fn list_streams(&self) -> Result<Vec<StreamSnapshot>, DeliveryError> {
        let guard = self.streams.lock().unwrap();
        Ok(guard
            .iter()
            .map(|(name, lifecycle)| StreamSnapshot {
                name: name.clone(),
                namespace: self.namespace.clone(),
                lifecycle: *lifecycle,
            })
            .collect())
    }

    async fn get_stream(
        &self,
        stream: &StreamName,
    ) -> Result<Option<StreamSnapshot>, DeliveryError> {
        let guard = self.streams.lock().unwrap();
        Ok(guard.get(stream).map(|lifecycle| StreamSnapshot {
            name: stream.clone(),
            namespace: self.namespace.clone(),
            lifecycle: *lifecycle,
        }))
    }
}

/// Live k3s integration test proving `KubeDeliveryStore` + `ArgoCdDeliveryAdapter` +
/// `DeliveryReconciler` against a real Kubernetes API server under **BOTH**:
/// 1. Exact `SPEC.md` §5.6 RBAC (`ServiceAccount` bound to a `Role` granting ONLY
///    `create`/`patch`/`delete` on delivery Secrets — zero `get`, zero `list`, zero `update` —
///    plus `get`/`watch` on `resourceNames: ["vc-ws5smoke-access", "vc-ws5conflict-access"]`),
///    proving live 403 rejection on `get`/`list`, Server-Side Apply creation, zero-etcd-write SSA
///    no-op (`RV1 == RV2`), credential rotation update, SSA `force = false` 409 conflict refusal
///    against another manager's Secret, and deletion on `sleeping`; AND
/// 2. `ClientVerified` ownership guard against an unowned sentinel Secret.
///
/// Invoke against a test namespace:
/// `LIVE_K3S_NAMESPACE=<namespace> cargo test --test delivery_tests live_k3s_delivery_secret_smoke_test -- --ignored --nocapture`
#[tokio::test]
#[ignore = "requires live Kubernetes cluster and LIVE_K3S_NAMESPACE env var"]
async fn live_k3s_delivery_secret_smoke_test() {
    use kube::Api;
    use kube::api::{DeleteParams, ListParams, PostParams};

    let ns = std::env::var("LIVE_K3S_NAMESPACE")
        .expect("LIVE_K3S_NAMESPACE must be set for live k3s smoke test");
    let admin_config = kube::Config::infer()
        .await
        .expect("failed to infer ambient kubeconfig");
    let admin_client =
        kube::Client::try_from(admin_config.clone()).expect("failed to build admin kube::Client");

    let secret_api: Api<Secret> = Api::namespaced(admin_client.clone(), &ns);
    let sa_api: Api<ServiceAccount> = Api::namespaced(admin_client.clone(), &ns);
    let role_api: Api<Role> = Api::namespaced(admin_client.clone(), &ns);
    let rb_api: Api<RoleBinding> = Api::namespaced(admin_client.clone(), &ns);

    let sa_name = "ws5-spec-rbac-sa";
    let role_name = "ws5-spec-rbac-role";
    let rb_name = "ws5-spec-rbac-rb";

    let smoke_stream = StreamName::parse("ws5smoke").unwrap();
    let conflict_stream = StreamName::parse("ws5conflict").unwrap();
    let sentinel_stream = StreamName::parse("ws5sentinel").unwrap();
    let src_smoke_name = DeliveryConfig::source_access_secret_name(&smoke_stream);
    let src_conflict_name = DeliveryConfig::source_access_secret_name(&conflict_stream);
    let src_sentinel_name = DeliveryConfig::source_access_secret_name(&sentinel_stream);
    let target_smoke_name = format!("workspace-cluster-{}", smoke_stream.as_str());
    let target_conflict_name = format!("workspace-cluster-{}", conflict_stream.as_str());
    let target_sentinel_name = format!("workspace-cluster-{}", sentinel_stream.as_str());
    let unrelated_name = "ws5-unrelated-sentinel";

    let all_temp_secrets = [
        src_smoke_name.as_str(),
        src_conflict_name.as_str(),
        src_sentinel_name.as_str(),
        target_smoke_name.as_str(),
        target_conflict_name.as_str(),
        target_sentinel_name.as_str(),
        unrelated_name,
    ];

    // Pre-clean any leftover objects from an interrupted run.
    for name in all_temp_secrets {
        let _ = secret_api.delete(name, &DeleteParams::default()).await;
    }
    let _ = rb_api.delete(rb_name, &DeleteParams::default()).await;
    let _ = role_api.delete(role_name, &DeleteParams::default()).await;
    let _ = sa_api.delete(sa_name, &DeleteParams::default()).await;

    let ns_body = ns.clone();
    let admin_cfg_body = admin_config.clone();
    let admin_client_body = admin_client.clone();
    let secret_api_body = secret_api.clone();
    let sa_api_body = sa_api.clone();
    let role_api_body = role_api.clone();
    let rb_api_body = rb_api.clone();
    let src_smoke_body = src_smoke_name.clone();
    let src_conflict_body = src_conflict_name.clone();
    let target_smoke_body = target_smoke_name.clone();
    let target_conflict_body = target_conflict_name.clone();
    let target_sentinel_body = target_sentinel_name.clone();

    // Run inside a spawned task so teardown ALWAYS executes even on assertion panic.
    let join_result = tokio::spawn(async move {
        let ns = ns_body;
        let secret_api = secret_api_body;

        // 1. Provision temporary ServiceAccount + exact SPEC.md §5.6 Role:
        //    - `create`, `patch`, `delete` (NO `get`, NO `list`, NO `update`!) on Secrets
        //    - `get`, `watch` ONLY on named source access Secrets (`resourceNames`)
        sa_api_body
            .create(
                &PostParams::default(),
                &ServiceAccount {
                    metadata: ObjectMeta {
                        name: Some(sa_name.to_owned()),
                        namespace: Some(ns.clone()),
                        ..ObjectMeta::default()
                    },
                    ..ServiceAccount::default()
                },
            )
            .await
            .expect("create temporary ws5 ServiceAccount");

        role_api_body
            .create(
                &PostParams::default(),
                &Role {
                    metadata: ObjectMeta {
                        name: Some(role_name.to_owned()),
                        namespace: Some(ns.clone()),
                        ..ObjectMeta::default()
                    },
                    rules: Some(vec![
                        PolicyRule {
                            api_groups: Some(vec![String::new()]),
                            resources: Some(vec!["secrets".to_owned()]),
                            verbs: vec![
                                "create".to_owned(),
                                "patch".to_owned(),
                                "delete".to_owned(),
                            ],
                            ..PolicyRule::default()
                        },
                        PolicyRule {
                            api_groups: Some(vec![String::new()]),
                            resources: Some(vec!["secrets".to_owned()]),
                            resource_names: Some(vec![
                                src_smoke_body.clone(),
                                src_conflict_body.clone(),
                            ]),
                            verbs: vec!["get".to_owned(), "watch".to_owned()],
                            ..PolicyRule::default()
                        },
                    ]),
                },
            )
            .await
            .expect("create exact SPEC §5.6 Role");

        rb_api_body
            .create(
                &PostParams::default(),
                &RoleBinding {
                    metadata: ObjectMeta {
                        name: Some(rb_name.to_owned()),
                        namespace: Some(ns.clone()),
                        ..ObjectMeta::default()
                    },
                    role_ref: RoleRef {
                        api_group: "rbac.authorization.k8s.io".to_owned(),
                        kind: "Role".to_owned(),
                        name: role_name.to_owned(),
                    },
                    subjects: Some(vec![Subject {
                        kind: "ServiceAccount".to_owned(),
                        name: sa_name.to_owned(),
                        namespace: Some(ns.clone()),
                        ..Subject::default()
                    }]),
                },
            )
            .await
            .expect("create ws5 RoleBinding");

        // Mint real short-lived token for the §5.6 ServiceAccount.
        let tok_resp = sa_api_body
            .create_token_request(
                sa_name,
                &PostParams::default(),
                &TokenRequest {
                    spec: TokenRequestSpec {
                        expiration_seconds: Some(600),
                        ..TokenRequestSpec::default()
                    },
                    ..TokenRequest::default()
                },
            )
            .await
            .expect("mint TokenRequest for §5.6 ServiceAccount");
        let sa_token = tok_resp.status.expect("TokenRequest status missing").token;

        let mut restricted_cfg = admin_cfg_body;
        restricted_cfg.auth_info = serde_json::from_value(serde_json::json!({ "token": sa_token }))
            .expect("build token-only AuthInfo");
        let restricted_client =
            kube::Client::try_from(restricted_cfg).expect("build §5.6-restricted kube::Client");

        // 2. Verify real k3s RBAC genuinely DENIES `get` and `list` on delivery Secrets for this SA!
        let restricted_secret_api: Api<Secret> = Api::namespaced(restricted_client.clone(), &ns);
        let list_err = restricted_secret_api
            .list(&ListParams::default())
            .await
            .expect_err("§5.6 SA must be forbidden from listing Secrets");
        assert!(
            matches!(list_err, kube::Error::Api(ref st) if st.is_forbidden()),
            "expected 403 Forbidden on list, got: {list_err:?}"
        );
        let get_err = restricted_secret_api
            .get(&target_smoke_body)
            .await
            .expect_err("§5.6 SA must be forbidden from getting delivery Secrets");
        assert!(
            matches!(get_err, kube::Error::Api(ref st) if st.is_forbidden()),
            "expected 403 Forbidden on get, got: {get_err:?}"
        );

        // 3. Seed source `vc-ws5smoke-access`, `vc-ws5conflict-access`, `vc-ws5sentinel-access`,
        //    an unrelated Secret, a manager-conflicting Secret, and an unowned sentinel Secret.
        for (stream_obj, name) in [
            (&smoke_stream, &src_smoke_body),
            (&conflict_stream, &src_conflict_body),
            (
                &sentinel_stream,
                &format!("vc-{}-access", sentinel_stream.as_str()),
            ),
        ] {
            let mut src = make_access_secret(
                &ns,
                stream_obj.as_str(),
                &make_mtls_kubeconfig(stream_obj.as_str(), CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
                "",
            );
            src.metadata.name = Some(name.clone());
            src.metadata.resource_version = None;
            src.metadata.uid = None;
            secret_api
                .create(&PostParams::default(), &src)
                .await
                .expect("create fake source access Secret");
        }

        // Pre-existing Secret managed by another field manager ("other-manager") owning data/labels.
        let conflicting_secret = Secret {
            metadata: ObjectMeta {
                name: Some(target_conflict_body.clone()),
                namespace: Some(ns.clone()),
                labels: Some(BTreeMap::from([(
                    ARGOCD_SECRET_TYPE_LABEL_KEY.to_owned(),
                    "custom-other".to_owned(),
                )])),
                ..ObjectMeta::default()
            },
            type_: Some("Opaque".to_owned()),
            data: Some(BTreeMap::from([(
                "name".to_owned(),
                ByteString(b"owned-by-other-manager".to_vec()),
            )])),
            ..Secret::default()
        };
        let created_conflict = secret_api
            .create(
                &PostParams {
                    field_manager: Some("other-manager".to_owned()),
                    ..PostParams::default()
                },
                &conflicting_secret,
            )
            .await
            .expect("create foreign-manager Secret");
        let conflict_rv = created_conflict.metadata.resource_version.clone().unwrap();

        let sentinel_secret = Secret {
            metadata: ObjectMeta {
                name: Some(target_sentinel_body.clone()),
                namespace: Some(ns.clone()),
                ..ObjectMeta::default()
            },
            type_: Some("Opaque".to_owned()),
            data: Some(BTreeMap::from([(
                "sentinel".to_owned(),
                ByteString(b"untouched-in-k3s".to_vec()),
            )])),
            ..Secret::default()
        };
        let created_sentinel = secret_api
            .create(&PostParams::default(), &sentinel_secret)
            .await
            .expect("create unowned sentinel Secret");
        let sentinel_rv = created_sentinel.metadata.resource_version.clone().unwrap();

        let unrelated_secret = Secret {
            metadata: ObjectMeta {
                name: Some(unrelated_name.to_owned()),
                namespace: Some(ns.clone()),
                ..ObjectMeta::default()
            },
            type_: Some("Opaque".to_owned()),
            data: Some(BTreeMap::from([(
                "keep".to_owned(),
                ByteString(b"yes".to_vec()),
            )])),
            ..Secret::default()
        };
        secret_api
            .create(&PostParams::default(), &unrelated_secret)
            .await
            .expect("create unrelated Secret");

        // 4. Run production `SpecRbacWriteOnly` reconciler using ONLY the §5.6-restricted SA client!
        let spec_cfg = make_delivery_config(
            "k3s-smoke-inst",
            "ws.k3ssmoke.example",
            &ns,
            DEFAULT_SECRET_NAME_PREFIX,
            600,
            DeliveryAccessMode::SpecRbacWriteOnly,
        );
        let restricted_store =
            KubeDeliveryStore::new(restricted_client, spec_cfg.delivery_namespace().clone());
        let spec_adapter =
            ArgoCdDeliveryAdapter::new(spec_cfg.clone(), restricted_store.clone()).unwrap();
        let discovery = SingleNamespaceSandboxDiscovery::new(&ns);
        discovery.set(&smoke_stream, Lifecycle::Active);
        discovery.set(&conflict_stream, Lifecycle::Active);
        discovery.set(&sentinel_stream, Lifecycle::Active);

        let spec_reconciler = DeliveryReconciler::new(
            discovery.clone(),
            restricted_store,
            spec_adapter,
            spec_cfg.resync_interval(),
        );

        // 4a. Create via SSA under §5.6 RBAC -> verify via admin reader!
        let out_create = spec_reconciler
            .reconcile_stream(&smoke_stream)
            .await
            .expect("SSA create must succeed under exact §5.6 RBAC");
        assert_eq!(out_create.action, DeliveryAction::Created);

        let live_created = secret_api
            .get(&target_smoke_body)
            .await
            .expect("cluster Secret must exist in live k3s");
        let rv_after_create = live_created.metadata.resource_version.clone().unwrap();
        assert_eq!(secret_data_str(&live_created, "name"), "ws5smoke");
        assert_eq!(
            secret_data_str(&live_created, "server"),
            "https://vc-ws5smoke.stream-ws5smoke.svc:443"
        );
        let live_cfg_v1: serde_json::Value =
            serde_json::from_str(&secret_data_str(&live_created, "config")).unwrap();
        assert_eq!(live_cfg_v1["tlsClientConfig"]["insecure"], false);
        assert_eq!(live_cfg_v1["tlsClientConfig"]["certData"], CERT_V1_B64);

        // 4b. Reconcile unchanged under §5.6 RBAC -> Noop AND real k3s resourceVersion UNCHANGED!
        let out_noop = spec_reconciler
            .reconcile_stream(&smoke_stream)
            .await
            .expect("unchanged SSA reconcile must succeed under §5.6 RBAC");
        assert_eq!(out_noop.action, DeliveryAction::Noop);
        let live_after_noop = secret_api.get(&target_smoke_body).await.unwrap();
        assert_eq!(
            live_after_noop.metadata.resource_version.as_deref(),
            Some(rv_after_create.as_str()),
            "unchanged Server-Side Apply must keep k3s resourceVersion identical (0 etcd writes)"
        );

        // 4c. Rotate client cert + CA in `vc-ws5smoke-access` -> Updated via SSA under §5.6 RBAC!
        let mut live_src = secret_api.get(&src_smoke_body).await.unwrap();
        live_src.data = Some(BTreeMap::from([(
            KUBECONFIG_SECRET_KEY.to_owned(),
            ByteString(
                make_mtls_kubeconfig(smoke_stream.as_str(), CA_V2_B64, CERT_V2_B64, KEY_V2_B64)
                    .into_bytes(),
            ),
        )]));
        secret_api
            .replace(&src_smoke_body, &PostParams::default(), &live_src)
            .await
            .expect("rotate vc-ws5smoke-access in live k3s");

        let out_update = spec_reconciler
            .reconcile_stream(&smoke_stream)
            .await
            .expect("SSA cert-rotation update must succeed under §5.6 RBAC");
        assert_eq!(out_update.action, DeliveryAction::Updated);
        let live_updated = secret_api.get(&target_smoke_body).await.unwrap();
        let live_cfg_v2: serde_json::Value =
            serde_json::from_str(&secret_data_str(&live_updated, "config")).unwrap();
        assert_eq!(live_cfg_v2["tlsClientConfig"]["caData"], CA_V2_B64);
        assert_eq!(live_cfg_v2["tlsClientConfig"]["certData"], CERT_V2_B64);
        assert_eq!(live_cfg_v2["tlsClientConfig"]["keyData"], KEY_V2_B64);

        // 4d. SSA `force = false` MUST fail with 409 Conflict against another manager's Secret!
        let conflict_err = spec_reconciler
            .reconcile_stream(&conflict_stream)
            .await
            .unwrap_err();
        assert_eq!(conflict_err.code(), "delivery-store-conflict");
        let live_conflict = secret_api.get(&target_conflict_body).await.unwrap();
        assert_eq!(
            live_conflict.metadata.resource_version.as_deref(),
            Some(conflict_rv.as_str())
        );
        assert_eq!(
            secret_data_str(&live_conflict, "name"),
            "owned-by-other-manager"
        );

        // 4e. Transition `ws5smoke` to `sleeping` -> deleted under §5.6 RBAC!
        discovery.set(&smoke_stream, Lifecycle::Sleeping);
        let out_delete = spec_reconciler
            .reconcile_stream(&smoke_stream)
            .await
            .expect("delete on sleeping must succeed under §5.6 RBAC");
        assert_eq!(out_delete.action, DeliveryAction::Deleted);
        assert!(
            secret_api
                .get_opt(&target_smoke_body)
                .await
                .unwrap()
                .is_none(),
            "cluster Secret must be deleted in live k3s when sleeping"
        );
        // Repeat delete -> 404 maps cleanly to Noop!
        assert_eq!(
            spec_reconciler
                .reconcile_stream(&smoke_stream)
                .await
                .unwrap()
                .action,
            DeliveryAction::Noop
        );

        // 5. Verify ClientVerified ownership guard against unowned sentinel Secret in live k3s.
        let cv_cfg = spec_cfg.with_access_mode(DeliveryAccessMode::ClientVerified);
        let admin_store =
            KubeDeliveryStore::new(admin_client_body, cv_cfg.delivery_namespace().clone());
        let cv_adapter = ArgoCdDeliveryAdapter::new(cv_cfg.clone(), admin_store.clone()).unwrap();
        let cv_reconciler =
            DeliveryReconciler::new(discovery, admin_store, cv_adapter, cv_cfg.resync_interval());
        let sentinel_err = cv_reconciler
            .reconcile_stream(&sentinel_stream)
            .await
            .unwrap_err();
        assert_eq!(sentinel_err.code(), "delivery-ownership-violation");
        let live_sentinel = secret_api.get(&target_sentinel_body).await.unwrap();
        assert_eq!(
            live_sentinel.metadata.resource_version.as_deref(),
            Some(sentinel_rv.as_str())
        );
        assert_eq!(
            secret_data_str(&live_sentinel, "sentinel"),
            "untouched-in-k3s"
        );

        // Source Secret and unrelated Secret MUST still exist.
        assert!(secret_api.get_opt(&src_smoke_body).await.unwrap().is_some());
        assert!(secret_api.get_opt(unrelated_name).await.unwrap().is_some());
    })
    .await;

    // Always clean up ALL temporary objects leaving zero leftovers in `LIVE_K3S_NAMESPACE`.
    for name in all_temp_secrets {
        let _ = secret_api.delete(name, &DeleteParams::default()).await;
    }
    let _ = rb_api.delete(rb_name, &DeleteParams::default()).await;
    let _ = role_api.delete(role_name, &DeleteParams::default()).await;
    let _ = sa_api.delete(sa_name, &DeleteParams::default()).await;

    for name in all_temp_secrets {
        assert!(
            secret_api.get_opt(name).await.unwrap().is_none(),
            "temporary Secret `{name}` was not cleaned up from `{ns}`"
        );
    }
    assert!(rb_api.get_opt(rb_name).await.unwrap().is_none());
    assert!(role_api.get_opt(role_name).await.unwrap().is_none());
    assert!(sa_api.get_opt(sa_name).await.unwrap().is_none());

    join_result.expect("live k3s smoke test assertions failed");
}

/// Live `vcluster 0.37.7` full-lifecycle delivery reconciler proof (`WS5`, Issue `#16`):
/// exercises production `KubeStreamDiscovery` + `KubeDeliveryStore` + `ArgoCdDeliveryAdapter` +
/// `DeliveryReconciler` under exact `SPEC.md` §5.6 write-only RBAC against a real vCluster
/// exported access Secret (`vc-<stream>-access`), proving:
/// 1. Active Stream creates `argocd.argoproj.io/secret-type: cluster` Secret targeting the
///    vCluster, AND the credentials decoded from that written cluster Secret authenticate live
///    over strict TLS against the vCluster API server;
/// 2. Unchanged reconcile is a zero-etcd-write `Noop` (identical `resourceVersion`);
/// 3. Rotating `vc-<stream>-access` renews the delivery Secret idempotently without touching
///    unrelated or unowned Secrets (protected by SSA `409 Conflict` and `ClientVerified`
///    `OwnershipViolation`);
/// 4. Transitioning to `sleeping` removes the delivery Secret completely (repeat is `Noop`);
/// 5. Transitioning back to `active` (wake) re-registers the delivery Secret cleanly and
///    re-authenticates live against the vCluster;
/// 6. Transitioning to `detached` removes the delivery Secret completely.
///
/// Invoke via:
/// `WS5_LIVE_VCLUSTER_KUBECONFIG=<local.kubeconfig> WS5_LIVE_EXPORTED_KUBECONFIG=<canonical.kubeconfig> WS5_LIVE_STREAM_NAME=<stream> cargo test --test delivery_tests live_vcluster_delivery_reconciler_full_lifecycle_proof -- --ignored --nocapture`
#[tokio::test]
#[ignore = "requires a live vCluster kubeconfig via WS5_LIVE_VCLUSTER_KUBECONFIG and WS5_LIVE_EXPORTED_KUBECONFIG"]
async fn live_vcluster_delivery_reconciler_full_lifecycle_proof() {
    use k8s_openapi::api::core::v1::Namespace;
    use k8s_openapi::api::rbac::v1::{ClusterRole, ClusterRoleBinding};
    use kube::Api;
    use kube::api::{DeleteParams, ListParams, Patch, PatchParams, PostParams};
    use workspace_controller::delivery::KubeStreamDiscovery;
    use workspace_controller::rbac::{
        ServerUrlPolicy, VirtualClusterAuth, VirtualClusterCredentials,
        build_kube_config_from_credentials, parse_virtual_kubeconfig_yaml,
    };

    let local_kc_path = std::env::var("WS5_LIVE_VCLUSTER_KUBECONFIG")
        .expect("set WS5_LIVE_VCLUSTER_KUBECONFIG to the live vCluster local kubeconfig path");
    let exported_kc_path = std::env::var("WS5_LIVE_EXPORTED_KUBECONFIG")
        .expect("set WS5_LIVE_EXPORTED_KUBECONFIG to the canonical exported vCluster kubeconfig");
    let stream_raw = std::env::var("WS5_LIVE_STREAM_NAME")
        .expect("set WS5_LIVE_STREAM_NAME to the running vCluster stream name");
    let stream = StreamName::parse(&stream_raw).expect("valid WS5_LIVE_STREAM_NAME");
    let conflict_stream = StreamName::parse("ws5unowned").expect("valid conflict stream");

    let local_kc_yaml =
        std::fs::read_to_string(&local_kc_path).expect("read WS5_LIVE_VCLUSTER_KUBECONFIG");
    let exported_kc_yaml =
        std::fs::read_to_string(&exported_kc_path).expect("read WS5_LIVE_EXPORTED_KUBECONFIG");

    let parsed_local =
        workspace_model::strict_yaml::parse_strict_yaml(&local_kc_yaml).expect("strict YAML");
    let local_server_url = parsed_local["clusters"][0]["cluster"]["server"]
        .as_str()
        .expect("local vCluster server URL")
        .to_owned();
    let local_creds = parse_virtual_kubeconfig_yaml(
        &stream,
        &local_kc_yaml,
        &ServerUrlPolicy::ExactHttps(local_server_url.clone()),
    )
    .expect("parse live vCluster admin kubeconfig");
    let admin_cfg = build_kube_config_from_credentials(&local_creds)
        .await
        .expect("build TLS-verified admin kube::Config");
    let admin_client = kube::Client::try_from(admin_cfg.clone()).expect("build admin kube::Client");

    let label_prefix = "ws.ws5live.example";
    let inst_name = "ws5-live-inst";
    let delivery_ns = "ws5-delivery-sys";
    let stream_ns = stream.namespace();
    let conflict_ns = conflict_stream.namespace();
    let src_secret_name = DeliveryConfig::source_access_secret_name(&stream);
    let conflict_src_name = DeliveryConfig::source_access_secret_name(&conflict_stream);
    let target_secret_name = format!("{DEFAULT_SECRET_NAME_PREFIX}{}", stream.as_str());
    let conflict_target_name = format!("{DEFAULT_SECRET_NAME_PREFIX}{}", conflict_stream.as_str());
    let unrelated_secret_name = "argocd-unrelated-sentinel";

    let sa_name = "ws5-live-ctrl";
    let cr_name = "ws5-live-ns-readonly";
    let crb_name = "ws5-live-ns-readonly";

    let ns_api: Api<Namespace> = Api::all(admin_client.clone());
    let cr_api: Api<ClusterRole> = Api::all(admin_client.clone());
    let crb_api: Api<ClusterRoleBinding> = Api::all(admin_client.clone());

    let ns_api_body = ns_api.clone();
    let cr_api_body = cr_api.clone();
    let crb_api_body = crb_api.clone();
    let stream_ns_body = stream_ns.clone();
    let conflict_ns_body = conflict_ns.clone();

    let join_result = tokio::spawn(async move {
        let ns_api = ns_api_body;
        let cr_api = cr_api_body;
        let crb_api = crb_api_body;
        let stream_ns = stream_ns_body;
        let conflict_ns = conflict_ns_body;

        let cfg = make_delivery_config(
            inst_name,
            label_prefix,
            delivery_ns,
            DEFAULT_SECRET_NAME_PREFIX,
            600,
            DeliveryAccessMode::SpecRbacWriteOnly,
        );

        // 1. Provision `delivery-sys`, `stream-<stream>`, and `stream-<conflict>` namespaces.
        let apply_ns = |name: String, labels: BTreeMap<String, String>| {
            let ns_api = ns_api.clone();
            async move {
                let obj = Namespace {
                    metadata: ObjectMeta {
                        name: Some(name.clone()),
                        labels: Some(labels),
                        ..ObjectMeta::default()
                    },
                    ..Namespace::default()
                };
                ns_api
                    .patch(
                        &name,
                        &PatchParams::apply("ws5-live-test").force(),
                        &Patch::Apply(&obj),
                    )
                    .await
                    .expect("apply namespace inside live vCluster");
            }
        };

        apply_ns(delivery_ns.to_owned(), BTreeMap::new()).await;
        apply_ns(
            stream_ns.clone(),
            BTreeMap::from([
                (cfg.stream_label_key(), stream.as_str().to_owned()),
                (cfg.lifecycle_label_key(), "active".to_owned()),
                (cfg.installation_label_key(), inst_name.to_owned()),
            ]),
        )
        .await;
        apply_ns(
            conflict_ns.clone(),
            BTreeMap::from([
                (cfg.stream_label_key(), conflict_stream.as_str().to_owned()),
                (cfg.lifecycle_label_key(), "active".to_owned()),
                (cfg.installation_label_key(), inst_name.to_owned()),
            ]),
        )
        .await;

        // 2. Provision exact SPEC.md §5.6 write-only delivery RBAC + read-only namespace discovery +
        //    resourceNames-scoped source access Secret read RBAC for `ws5-live-ctrl`.
        let delivery_sa_api: Api<ServiceAccount> =
            Api::namespaced(admin_client.clone(), delivery_ns);
        let delivery_role_api: Api<Role> = Api::namespaced(admin_client.clone(), delivery_ns);
        let delivery_rb_api: Api<RoleBinding> = Api::namespaced(admin_client.clone(), delivery_ns);
        let delivery_sec_api: Api<Secret> = Api::namespaced(admin_client.clone(), delivery_ns);

        let _ = delivery_sa_api
            .patch(
                sa_name,
                &PatchParams::apply("ws5-live-test").force(),
                &Patch::Apply(&ServiceAccount {
                    metadata: ObjectMeta {
                        name: Some(sa_name.to_owned()),
                        namespace: Some(delivery_ns.to_owned()),
                        ..ObjectMeta::default()
                    },
                    ..ServiceAccount::default()
                }),
            )
            .await
            .expect("create ServiceAccount");

        cr_api
            .patch(
                cr_name,
                &PatchParams::apply("ws5-live-test").force(),
                &Patch::Apply(&ClusterRole {
                    metadata: ObjectMeta {
                        name: Some(cr_name.to_owned()),
                        ..ObjectMeta::default()
                    },
                    rules: Some(vec![PolicyRule {
                        api_groups: Some(vec![String::new()]),
                        resources: Some(vec!["namespaces".to_owned()]),
                        verbs: vec!["get".to_owned(), "list".to_owned(), "watch".to_owned()],
                        ..PolicyRule::default()
                    }]),
                    ..ClusterRole::default()
                }),
            )
            .await
            .expect("apply ClusterRole");

        crb_api
            .patch(
                crb_name,
                &PatchParams::apply("ws5-live-test").force(),
                &Patch::Apply(&ClusterRoleBinding {
                    metadata: ObjectMeta {
                        name: Some(crb_name.to_owned()),
                        ..ObjectMeta::default()
                    },
                    role_ref: RoleRef {
                        api_group: "rbac.authorization.k8s.io".to_owned(),
                        kind: "ClusterRole".to_owned(),
                        name: cr_name.to_owned(),
                    },
                    subjects: Some(vec![Subject {
                        kind: "ServiceAccount".to_owned(),
                        name: sa_name.to_owned(),
                        namespace: Some(delivery_ns.to_owned()),
                        ..Subject::default()
                    }]),
                }),
            )
            .await
            .expect("apply ClusterRoleBinding");

        delivery_role_api
            .patch(
                "ws5-live-delivery",
                &PatchParams::apply("ws5-live-test").force(),
                &Patch::Apply(&Role {
                    metadata: ObjectMeta {
                        name: Some("ws5-live-delivery".to_owned()),
                        namespace: Some(delivery_ns.to_owned()),
                        ..ObjectMeta::default()
                    },
                    rules: Some(vec![PolicyRule {
                        api_groups: Some(vec![String::new()]),
                        resources: Some(vec!["secrets".to_owned()]),
                        verbs: vec!["create".to_owned(), "patch".to_owned(), "delete".to_owned()],
                        ..PolicyRule::default()
                    }]),
                }),
            )
            .await
            .expect("apply delivery write-only Role");

        delivery_rb_api
            .patch(
                "ws5-live-delivery",
                &PatchParams::apply("ws5-live-test").force(),
                &Patch::Apply(&RoleBinding {
                    metadata: ObjectMeta {
                        name: Some("ws5-live-delivery".to_owned()),
                        namespace: Some(delivery_ns.to_owned()),
                        ..ObjectMeta::default()
                    },
                    role_ref: RoleRef {
                        api_group: "rbac.authorization.k8s.io".to_owned(),
                        kind: "Role".to_owned(),
                        name: "ws5-live-delivery".to_owned(),
                    },
                    subjects: Some(vec![Subject {
                        kind: "ServiceAccount".to_owned(),
                        name: sa_name.to_owned(),
                        namespace: Some(delivery_ns.to_owned()),
                        ..Subject::default()
                    }]),
                }),
            )
            .await
            .expect("apply delivery RoleBinding");

        for (ns, allowed_secret) in [
            (&stream_ns, &src_secret_name),
            (&conflict_ns, &conflict_src_name),
        ] {
            let r_api: Api<Role> = Api::namespaced(admin_client.clone(), ns);
            let rb_api: Api<RoleBinding> = Api::namespaced(admin_client.clone(), ns);
            r_api
                .patch(
                    "ws5-live-source-read",
                    &PatchParams::apply("ws5-live-test").force(),
                    &Patch::Apply(&Role {
                        metadata: ObjectMeta {
                            name: Some("ws5-live-source-read".to_owned()),
                            namespace: Some(ns.clone()),
                            ..ObjectMeta::default()
                        },
                        rules: Some(vec![PolicyRule {
                            api_groups: Some(vec![String::new()]),
                            resources: Some(vec!["secrets".to_owned()]),
                            resource_names: Some(vec![allowed_secret.clone()]),
                            verbs: vec!["get".to_owned(), "watch".to_owned()],
                            ..PolicyRule::default()
                        }]),
                    }),
                )
                .await
                .expect("apply stream source-read Role");
            rb_api
                .patch(
                    "ws5-live-source-read",
                    &PatchParams::apply("ws5-live-test").force(),
                    &Patch::Apply(&RoleBinding {
                        metadata: ObjectMeta {
                            name: Some("ws5-live-source-read".to_owned()),
                            namespace: Some(ns.clone()),
                            ..ObjectMeta::default()
                        },
                        role_ref: RoleRef {
                            api_group: "rbac.authorization.k8s.io".to_owned(),
                            kind: "Role".to_owned(),
                            name: "ws5-live-source-read".to_owned(),
                        },
                        subjects: Some(vec![Subject {
                            kind: "ServiceAccount".to_owned(),
                            name: sa_name.to_owned(),
                            namespace: Some(delivery_ns.to_owned()),
                            ..Subject::default()
                        }]),
                    }),
                )
                .await
                .expect("apply stream source-read RoleBinding");
        }

        let tok_resp = delivery_sa_api
            .create_token_request(
                sa_name,
                &PostParams::default(),
                &TokenRequest {
                    spec: TokenRequestSpec {
                        expiration_seconds: Some(600),
                        ..TokenRequestSpec::default()
                    },
                    ..TokenRequest::default()
                },
            )
            .await
            .expect("mint TokenRequest for ws5-live-ctrl");
        let sa_token = tok_resp.status.expect("TokenRequest status").token;

        let mut restricted_cfg = admin_cfg.clone();
        restricted_cfg.auth_info = serde_json::from_value(serde_json::json!({ "token": sa_token }))
            .expect("build token-only AuthInfo");
        let restricted_client =
            kube::Client::try_from(restricted_cfg).expect("build §5.6-restricted kube::Client");

        // Verify real k8s RBAC genuinely forbids `get`/`list` in `delivery-sys`.
        let restricted_del_api: Api<Secret> =
            Api::namespaced(restricted_client.clone(), delivery_ns);
        assert!(matches!(
            restricted_del_api.list(&ListParams::default()).await,
            Err(kube::Error::Api(ref st)) if st.is_forbidden()
        ));
        assert!(matches!(
            restricted_del_api.get(&target_secret_name).await,
            Err(kube::Error::Api(ref st)) if st.is_forbidden()
        ));

        // 3. Seed REAL vCluster 0.37.7 exported kubeconfig in `stream-<stream>/vc-<stream>-access`,
        //    plus colliding foreign-manager Secret + unrelated Secret in `delivery-sys`.
        let stream_sec_api: Api<Secret> = Api::namespaced(admin_client.clone(), &stream_ns);
        let conflict_sec_api: Api<Secret> = Api::namespaced(admin_client.clone(), &conflict_ns);
        let mut live_src = make_access_secret(&stream_ns, stream.as_str(), &exported_kc_yaml, "");
        live_src.metadata.resource_version = None;
        live_src.metadata.uid = None;
        stream_sec_api
            .patch(
                &src_secret_name,
                &PatchParams::apply("ws5-live-test").force(),
                &Patch::Apply(&live_src),
            )
            .await
            .expect("seed real exported vc-<stream>-access Secret");

        let mut conflict_src = make_access_secret(
            &conflict_ns,
            conflict_stream.as_str(),
            &make_mtls_kubeconfig(conflict_stream.as_str(), CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
            "",
        );
        conflict_src.metadata.resource_version = None;
        conflict_src.metadata.uid = None;
        conflict_sec_api
            .patch(
                &conflict_src_name,
                &PatchParams::apply("ws5-live-test").force(),
                &Patch::Apply(&conflict_src),
            )
            .await
            .expect("seed conflict source Secret");

        let _ = delivery_sec_api
            .delete(&conflict_target_name, &DeleteParams::default())
            .await;
        let foreign_secret = delivery_sec_api
            .create(
                &PostParams {
                    field_manager: Some("kubectl-external".to_owned()),
                    ..PostParams::default()
                },
                &Secret {
                    metadata: ObjectMeta {
                        name: Some(conflict_target_name.clone()),
                        namespace: Some(delivery_ns.to_owned()),
                        labels: Some(BTreeMap::from([(
                            ARGOCD_SECRET_TYPE_LABEL_KEY.to_owned(),
                            "custom-external".to_owned(),
                        )])),
                        ..ObjectMeta::default()
                    },
                    type_: Some("Opaque".to_owned()),
                    data: Some(BTreeMap::from([(
                        "name".to_owned(),
                        ByteString(b"foreign-untouched".to_vec()),
                    )])),
                    ..Secret::default()
                },
            )
            .await
            .expect("create unowned foreign-manager Secret");
        let foreign_rv = foreign_secret.metadata.resource_version.clone().unwrap();

        let _ = delivery_sec_api
            .delete(unrelated_secret_name, &DeleteParams::default())
            .await;
        let unrelated_secret = delivery_sec_api
            .create(
                &PostParams::default(),
                &Secret {
                    metadata: ObjectMeta {
                        name: Some(unrelated_secret_name.to_owned()),
                        namespace: Some(delivery_ns.to_owned()),
                        ..ObjectMeta::default()
                    },
                    type_: Some("Opaque".to_owned()),
                    data: Some(BTreeMap::from([(
                        "sentinel".to_owned(),
                        ByteString(b"keep-intact".to_vec()),
                    )])),
                    ..Secret::default()
                },
            )
            .await
            .expect("create unrelated delivery Secret");
        let unrelated_rv = unrelated_secret.metadata.resource_version.clone().unwrap();

        // Helper: authenticate directly against live vCluster using credentials decoded from written Secret.
        let verify_delivery_secret_authenticates_live = |sec: &Secret, server_url: String| {
            let cfg_raw = secret_data_str(sec, "config");
            let stream_for_creds = stream.clone();
            async move {
                let parsed: serde_json::Value =
                    serde_json::from_str(&cfg_raw).expect("valid Argo CD cluster config JSON");
                assert_eq!(parsed["tlsClientConfig"]["insecure"], false);
                let ca = parsed["tlsClientConfig"]["caData"]
                    .as_str()
                    .expect("caData")
                    .to_owned();
                let auth = if let Some(tok) = parsed.get("bearerToken").and_then(|v| v.as_str()) {
                    VirtualClusterAuth::BearerToken {
                        token: Redacted::new(tok.to_owned()),
                    }
                } else {
                    let cert = parsed["tlsClientConfig"]["certData"]
                        .as_str()
                        .expect("certData")
                        .to_owned();
                    let key = parsed["tlsClientConfig"]["keyData"]
                        .as_str()
                        .expect("keyData")
                        .to_owned();
                    VirtualClusterAuth::ClientCert {
                        cert_data: Redacted::new(cert),
                        key_data: Redacted::new(key),
                    }
                };
                let creds = VirtualClusterCredentials {
                    stream: stream_for_creds,
                    server: server_url,
                    ca_data: Redacted::new(ca),
                    auth,
                };
                let client_cfg = build_kube_config_from_credentials(&creds)
                    .await
                    .expect("build strict TLS kube::Config from written delivery Secret");
                let client = kube::Client::try_from(client_cfg)
                    .expect("build kube::Client from delivery Secret");
                let ns_check: Api<Namespace> = Api::all(client);
                let default_ns = ns_check.get("default").await.expect(
                    "credentials in written delivery Secret must authenticate live to vCluster",
                );
                assert_eq!(default_ns.metadata.name.as_deref(), Some("default"));
            }
        };

        // 4. Run production DeliveryReconciler with `KubeStreamDiscovery` + `KubeDeliveryStore` using
        //    ONLY the §5.6-restricted ServiceAccount client!
        let discovery = KubeStreamDiscovery::new(restricted_client.clone(), cfg.clone());
        let store =
            KubeDeliveryStore::new(restricted_client.clone(), cfg.delivery_namespace().clone());
        let adapter = ArgoCdDeliveryAdapter::new(cfg.clone(), store.clone()).unwrap();
        let reconciler = DeliveryReconciler::new(discovery, store, adapter, cfg.resync_interval());

        // 4a. Active Stream -> Creates Argo CD cluster Secret & authenticates live against vCluster!
        let created_out = reconciler
            .reconcile_stream(&stream)
            .await
            .expect("active Stream delivery registration");
        assert_eq!(created_out.action, DeliveryAction::Created);

        let live_sec_v1 = delivery_sec_api
            .get(&target_secret_name)
            .await
            .expect("delivery cluster Secret created");
        let rv_v1 = live_sec_v1.metadata.resource_version.clone().unwrap();
        let labels_v1 = live_sec_v1.metadata.labels.as_ref().unwrap();
        assert_eq!(
            labels_v1
                .get(ARGOCD_SECRET_TYPE_LABEL_KEY)
                .map(String::as_str),
            Some(ARGOCD_SECRET_TYPE_CLUSTER_VALUE)
        );
        assert_eq!(
            labels_v1
                .get(&cfg.managed_by_label_key())
                .map(String::as_str),
            Some(MANAGED_BY_VALUE)
        );
        assert_eq!(
            labels_v1.get(&cfg.stream_label_key()).map(String::as_str),
            Some(stream.as_str())
        );
        assert_eq!(
            secret_data_str(&live_sec_v1, "server"),
            DeliveryConfig::virtual_cluster_server_url(&stream)
        );
        verify_delivery_secret_authenticates_live(&live_sec_v1, local_server_url.clone()).await;

        // 4b. Unchanged reconcile -> Noop with identical resourceVersion (zero etcd writes)!
        let noop_out = reconciler
            .reconcile_stream(&stream)
            .await
            .expect("unchanged delivery reconcile");
        assert_eq!(noop_out.action, DeliveryAction::Noop);
        assert_eq!(
            delivery_sec_api
                .get(&target_secret_name)
                .await
                .unwrap()
                .metadata
                .resource_version
                .as_deref(),
            Some(rv_v1.as_str())
        );

        // 4c. Unowned Secret is protected under BOTH SpecRbacWriteOnly (SSA 409) & ClientVerified!
        let conflict_err = reconciler
            .reconcile_stream(&conflict_stream)
            .await
            .unwrap_err();
        assert_eq!(conflict_err.code(), "delivery-store-conflict");

        let cv_cfg = cfg
            .clone()
            .with_access_mode(DeliveryAccessMode::ClientVerified);
        let cv_disc = KubeStreamDiscovery::new(admin_client.clone(), cv_cfg.clone());
        let cv_store =
            KubeDeliveryStore::new(admin_client.clone(), cv_cfg.delivery_namespace().clone());
        let cv_adapter = ArgoCdDeliveryAdapter::new(cv_cfg.clone(), cv_store.clone()).unwrap();
        let cv_reconciler =
            DeliveryReconciler::new(cv_disc, cv_store, cv_adapter, cv_cfg.resync_interval());
        let ownership_err = cv_reconciler
            .reconcile_stream(&conflict_stream)
            .await
            .unwrap_err();
        assert_eq!(ownership_err.code(), "delivery-ownership-violation");

        // 4d. Rotate source access Secret -> renews delivery Secret idempotently without touching unowned!
        let mut rotated_src = make_access_secret(
            &stream_ns,
            stream.as_str(),
            &make_mtls_kubeconfig(stream.as_str(), CA_V2_B64, CERT_V2_B64, KEY_V2_B64),
            "",
        );
        rotated_src.metadata.resource_version = None;
        rotated_src.metadata.uid = None;
        stream_sec_api
            .patch(
                &src_secret_name,
                &PatchParams::apply("ws5-live-test").force(),
                &Patch::Apply(&rotated_src),
            )
            .await
            .expect("rotate vc-<stream>-access");

        let rotated_out = reconciler
            .reconcile_stream(&stream)
            .await
            .expect("rotated delivery reconcile");
        assert_eq!(rotated_out.action, DeliveryAction::Updated);
        let live_sec_v2 = delivery_sec_api.get(&target_secret_name).await.unwrap();
        let rv_v2 = live_sec_v2.metadata.resource_version.clone().unwrap();
        assert_ne!(rv_v2, rv_v1);
        let v2_json: serde_json::Value =
            serde_json::from_str(&secret_data_str(&live_sec_v2, "config")).unwrap();
        assert_eq!(v2_json["tlsClientConfig"]["caData"], CA_V2_B64);
        assert_eq!(v2_json["tlsClientConfig"]["certData"], CERT_V2_B64);
        assert_eq!(v2_json["tlsClientConfig"]["keyData"], KEY_V2_B64);

        // Repeat after rotation -> Noop with identical RV!
        assert_eq!(
            reconciler.reconcile_stream(&stream).await.unwrap().action,
            DeliveryAction::Noop
        );
        assert_eq!(
            delivery_sec_api
                .get(&target_secret_name)
                .await
                .unwrap()
                .metadata
                .resource_version
                .as_deref(),
            Some(rv_v2.as_str())
        );
        // Unowned & unrelated Secrets completely untouched!
        assert_eq!(
            delivery_sec_api
                .get(&conflict_target_name)
                .await
                .unwrap()
                .metadata
                .resource_version
                .as_deref(),
            Some(foreign_rv.as_str())
        );
        assert_eq!(
            delivery_sec_api
                .get(unrelated_secret_name)
                .await
                .unwrap()
                .metadata
                .resource_version
                .as_deref(),
            Some(unrelated_rv.as_str())
        );

        // 4e. Sleeping -> removes delivery Secret completely; repeat is Noop!
        apply_ns(
            stream_ns.clone(),
            BTreeMap::from([
                (cfg.stream_label_key(), stream.as_str().to_owned()),
                (cfg.lifecycle_label_key(), "sleeping".to_owned()),
                (cfg.installation_label_key(), inst_name.to_owned()),
            ]),
        )
        .await;
        let sleep_out = reconciler
            .reconcile_stream(&stream)
            .await
            .expect("sleeping delivery delete");
        assert_eq!(sleep_out.action, DeliveryAction::Deleted);
        assert!(
            delivery_sec_api
                .get_opt(&target_secret_name)
                .await
                .unwrap()
                .is_none(),
            "delivery cluster Secret must be completely absent while sleeping"
        );
        assert_eq!(
            reconciler.reconcile_stream(&stream).await.unwrap().action,
            DeliveryAction::Noop
        );

        // 4f. Wake (`sleeping` -> `active`) with REAL vCluster kubeconfig -> re-registers cleanly &
        //     authenticates live against the vCluster API server!
        stream_sec_api
            .patch(
                &src_secret_name,
                &PatchParams::apply("ws5-live-test").force(),
                &Patch::Apply(&live_src),
            )
            .await
            .expect("restore real exported vc-<stream>-access on wake");
        apply_ns(
            stream_ns.clone(),
            BTreeMap::from([
                (cfg.stream_label_key(), stream.as_str().to_owned()),
                (cfg.lifecycle_label_key(), "active".to_owned()),
                (cfg.installation_label_key(), inst_name.to_owned()),
            ]),
        )
        .await;
        let wake_out = reconciler
            .reconcile_stream(&stream)
            .await
            .expect("wake delivery re-registration");
        assert_eq!(wake_out.action, DeliveryAction::Created);
        let live_sec_wake = delivery_sec_api
            .get(&target_secret_name)
            .await
            .expect("delivery cluster Secret re-registered on wake");
        verify_delivery_secret_authenticates_live(&live_sec_wake, local_server_url).await;
        assert_eq!(
            reconciler.reconcile_stream(&stream).await.unwrap().action,
            DeliveryAction::Noop
        );

        // 4g. Detached -> removes delivery Secret completely; unowned/unrelated Secrets STILL untouched!
        apply_ns(
            stream_ns.clone(),
            BTreeMap::from([
                (cfg.stream_label_key(), stream.as_str().to_owned()),
                (cfg.lifecycle_label_key(), "detached".to_owned()),
                (cfg.installation_label_key(), inst_name.to_owned()),
            ]),
        )
        .await;
        let detach_out = reconciler
            .reconcile_stream(&stream)
            .await
            .expect("detached delivery delete");
        assert_eq!(detach_out.action, DeliveryAction::Deleted);
        assert!(
            delivery_sec_api
                .get_opt(&target_secret_name)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            delivery_sec_api
                .get(&conflict_target_name)
                .await
                .unwrap()
                .metadata
                .resource_version
                .as_deref(),
            Some(foreign_rv.as_str())
        );
        assert_eq!(
            delivery_sec_api
                .get(unrelated_secret_name)
                .await
                .unwrap()
                .metadata
                .resource_version
                .as_deref(),
            Some(unrelated_rv.as_str())
        );
    })
    .await;

    // Always clean up temporary test resources inside the virtual cluster even on assertion failure.
    let _ = crb_api.delete(crb_name, &DeleteParams::default()).await;
    let _ = cr_api.delete(cr_name, &DeleteParams::default()).await;
    let _ = ns_api.delete(&stream_ns, &DeleteParams::default()).await;
    let _ = ns_api.delete(&conflict_ns, &DeleteParams::default()).await;
    let _ = ns_api.delete(delivery_ns, &DeleteParams::default()).await;

    join_result.expect("live vCluster WS5 delivery reconciler full lifecycle proof failed");
}
