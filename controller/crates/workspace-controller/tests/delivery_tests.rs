//! Integration and fault-injection tests for the WS5 delivery access reconciler (`SPEC.md`
//! §§4.4, 4.6, 5.5, 5.6, 7.3; `W6`, `W7`, `W18`, `W31`, `W33`).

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
use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use tokio::sync::{mpsc, oneshot, watch};
use tracing_subscriber::fmt::MakeWriter;
use workspace_controller::delivery::{
    ARGOCD_SECRET_TYPE_CLUSTER_VALUE, ARGOCD_SECRET_TYPE_LABEL_KEY, ArgoCdDeliveryAdapter,
    ClusterAccess, DEFAULT_SECRET_NAME_PREFIX, DeliveryAction, DeliveryAdapter, DeliveryConfig,
    DeliveryError, DeliveryEvent, DeliveryReconciler, DeliverySecretStore, KUBECONFIG_SECRET_KEY,
    KubeDeliveryStore, MANAGED_BY_VALUE, StreamDiscovery, StreamSnapshot, run_change_detector,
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
    resync_interval: Duration,
) -> DeliveryConfig {
    DeliveryConfig::new(
        DnsLabel::parse(installation, "installationName").unwrap(),
        label_prefix,
        DnsLabel::parse(delivery_ns, "deliveryNamespace").unwrap(),
        secret_prefix,
        resync_interval,
        Duration::from_millis(25),
    )
    .unwrap()
}

#[derive(Default)]
struct FakeClusterState {
    streams: BTreeMap<StreamName, StreamSnapshot>,
    source_secrets: BTreeMap<(String, String), Secret>,
    delivery_secrets: BTreeMap<String, Secret>,
    next_rev: u64,
    create_calls: usize,
    replace_calls: usize,
    delete_calls: usize,
    list_streams_error: Option<DeliveryError>,
}

/// In-memory fake Kubernetes API backing both [`StreamDiscovery`] and [`DeliverySecretStore`],
/// enforcing optimistic concurrency (`resourceVersion`), delete preconditions (`uid`/`rv`),
/// label-selector matching, and exact write-count instrumentation.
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
        st.delivery_secrets.insert(name, secret);
    }

    fn delivery_secret(&self, name: &str) -> Option<Secret> {
        self.state
            .lock()
            .unwrap()
            .delivery_secrets
            .get(name)
            .cloned()
    }

    fn write_counts(&self) -> (usize, usize, usize) {
        let st = self.state.lock().unwrap();
        (st.create_calls, st.replace_calls, st.delete_calls)
    }

    fn set_list_streams_error(&self, err: Option<DeliveryError>) {
        self.state.lock().unwrap().list_streams_error = err;
    }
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
        Ok(st.delivery_secrets.get(name).cloned())
    }

    async fn list_delivery_secrets(
        &self,
        label_selector: &str,
    ) -> Result<Vec<Secret>, DeliveryError> {
        let st = self.state.lock().unwrap();
        Ok(st
            .delivery_secrets
            .values()
            .filter(|s| matches_selector(s, label_selector))
            .cloned()
            .collect())
    }

    async fn create_delivery_secret(&self, secret: &Secret) -> Result<Secret, DeliveryError> {
        let target_ns = secret.metadata.namespace.as_deref().unwrap_or("");
        if target_ns != self.delivery_namespace {
            return Err(DeliveryError::ScopeViolation {
                namespace: target_ns.to_owned(),
                expected_namespace: self.delivery_namespace.clone(),
            });
        }
        let mut st = self.state.lock().unwrap();
        let name = secret.metadata.name.clone().unwrap();
        if st.delivery_secrets.contains_key(&name) {
            return Err(DeliveryError::StoreConflict {
                operation: "create_delivery_secret",
            });
        }
        st.next_rev += 1;
        st.create_calls += 1;
        let rv = st.next_rev.to_string();
        let mut created = secret.clone();
        created.metadata.resource_version = Some(rv.clone());
        created.metadata.uid = Some(format!("uid-{name}-{rv}"));
        st.delivery_secrets.insert(name, created.clone());
        Ok(created)
    }

    async fn replace_delivery_secret(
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
        let Some(existing) = st.delivery_secrets.get(name) else {
            return Err(DeliveryError::StoreConflict {
                operation: "replace_delivery_secret",
            });
        };
        if existing.metadata.resource_version != secret.metadata.resource_version {
            return Err(DeliveryError::StoreConflict {
                operation: "replace_delivery_secret",
            });
        }
        let existing_uid = existing.metadata.uid.clone();
        st.next_rev += 1;
        st.replace_calls += 1;
        let rv = st.next_rev.to_string();
        let mut updated = secret.clone();
        updated.metadata.resource_version = Some(rv);
        updated.metadata.uid = existing_uid;
        st.delivery_secrets.insert(name.to_owned(), updated.clone());
        Ok(updated)
    }

    async fn delete_delivery_secret(
        &self,
        name: &str,
        expected_uid: Option<&str>,
        expected_resource_version: Option<&str>,
    ) -> Result<bool, DeliveryError> {
        let mut st = self.state.lock().unwrap();
        let Some(existing) = st.delivery_secrets.get(name) else {
            return Ok(false);
        };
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

fn capture_thread_json_logs(buf: Arc<Mutex<Vec<u8>>>) -> ThreadLogCaptureGuard {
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

#[tokio::test]
async fn creates_for_active_and_draining_is_zero_write_noop_when_unchanged_and_supports_bearer() {
    let cfg = make_delivery_config(
        "kestrel-inst",
        "ws.kestrel.example",
        "gitops-ctrl",
        DEFAULT_SECRET_NAME_PREFIX,
        Duration::from_secs(600),
    );
    let cluster = FakeKubeCluster::new("gitops-ctrl");
    let alpha = cluster.set_stream("harbor", Lifecycle::Active);
    let beta = cluster.set_stream("cedar", Lifecycle::Draining);
    let gamma = cluster.set_stream("flint", Lifecycle::Active);

    cluster.put_source_access_secret(
        &alpha,
        &make_mtls_kubeconfig("harbor", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );
    cluster.put_source_access_secret(
        &beta,
        &make_mtls_kubeconfig("cedar", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );
    cluster.put_source_access_secret(
        &gamma,
        &make_bearer_kubeconfig("flint", CA_V1_B64, BEARER_TOKEN_V1),
    );

    let adapter = ArgoCdDeliveryAdapter::new(cfg.clone(), cluster.clone()).unwrap();
    let reconciler = DeliveryReconciler::new(
        cluster.clone(),
        cluster.clone(),
        adapter,
        cfg.resync_interval(),
    );

    // First pass creates all three cluster Secrets.
    let report1 = reconciler.reconcile_all().await.unwrap();
    assert!(report1.errors.is_empty());
    assert_eq!(report1.outcomes.len(), 3);
    assert!(
        report1
            .outcomes
            .iter()
            .all(|o| o.action == DeliveryAction::Created)
    );
    assert_eq!(cluster.write_counts(), (3, 0, 0));

    // Verify exact Argo CD Secret structure, labels, server URL, and insecure=false.
    let harbor_secret = cluster.delivery_secret("workspace-cluster-harbor").unwrap();
    assert_eq!(
        harbor_secret.metadata.namespace.as_deref(),
        Some("gitops-ctrl")
    );
    assert_eq!(harbor_secret.type_.as_deref(), Some("Opaque"));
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
    let fp = harbor_secret
        .metadata
        .annotations
        .as_ref()
        .unwrap()
        .get("ws.kestrel.example/config-fingerprint")
        .unwrap();
    assert!(fp.starts_with("sha256:") && fp.len() == 71);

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

    // Draining Stream is also registered (SPEC.md §4.6: draining renders like active).
    let cedar_secret = cluster.delivery_secret("workspace-cluster-cedar").unwrap();
    assert_eq!(
        secret_data_str(&cedar_secret, "server"),
        "https://vc-cedar.stream-cedar.svc:443"
    );

    // Bearer-token Stream produces bearerToken + insecure: false + caData.
    let flint_secret = cluster.delivery_secret("workspace-cluster-flint").unwrap();
    let flint_json: serde_json::Value =
        serde_json::from_str(&secret_data_str(&flint_secret, "config")).unwrap();
    assert_eq!(flint_json["bearerToken"], BEARER_TOKEN_V1);
    assert_eq!(flint_json["tlsClientConfig"]["insecure"], false);
    assert_eq!(flint_json["tlsClientConfig"]["caData"], CA_V1_B64);
    assert!(flint_json["tlsClientConfig"].get("certData").is_none());

    // Second and third passes MUST be true idempotent no-ops with ZERO API writes!
    let report2 = reconciler.reconcile_all().await.unwrap();
    assert!(report2.errors.is_empty());
    assert!(
        report2
            .outcomes
            .iter()
            .all(|o| o.action == DeliveryAction::Noop)
    );
    assert_eq!(
        cluster.write_counts(),
        (3, 0, 0),
        "unchanged resync must execute zero create/replace/delete writes"
    );

    // Source vc-<name>-access Secrets must remain untouched.
    assert!(cluster.source_access_secret(&alpha).is_some());
    assert!(cluster.source_access_secret(&beta).is_some());
    assert!(cluster.source_access_secret(&gamma).is_some());
}

#[tokio::test]
async fn rotates_credentials_via_event_driven_trigger_and_periodic_resync_and_change_detector() {
    let cfg = make_delivery_config(
        "solstice-inst",
        "ws.solstice.example",
        "delivery-sys",
        DEFAULT_SECRET_NAME_PREFIX,
        Duration::from_millis(80),
    );
    let cluster = FakeKubeCluster::new("delivery-sys");
    let harbor = cluster.set_stream("harbor", Lifecycle::Active);
    cluster.put_source_access_secret(
        &harbor,
        &make_mtls_kubeconfig("harbor", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );

    let adapter = ArgoCdDeliveryAdapter::new(cfg.clone(), cluster.clone()).unwrap();
    let reconciler = DeliveryReconciler::new(
        cluster.clone(),
        cluster.clone(),
        adapter,
        cfg.resync_interval(),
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
    let initial_fp = cluster
        .delivery_secret("workspace-cluster-harbor")
        .unwrap()
        .metadata
        .annotations
        .unwrap()
        .get("ws.solstice.example/config-fingerprint")
        .unwrap()
        .clone();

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
                let new_fp = sec
                    .metadata
                    .annotations
                    .unwrap()
                    .get("ws.solstice.example/config-fingerprint")
                    .unwrap()
                    .clone();
                assert_ne!(new_fp, initial_fp);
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
async fn removes_cluster_secret_on_sleeping_detached_missing_access_and_orphan_sweep() {
    let cfg = make_delivery_config(
        "kestrel-inst",
        "ws.kestrel.example",
        "gitops-ctrl",
        DEFAULT_SECRET_NAME_PREFIX,
        Duration::from_secs(600),
    );
    let cluster = FakeKubeCluster::new("gitops-ctrl");
    let s_sleep = cluster.set_stream("meadow", Lifecycle::Active);
    let s_detach = cluster.set_stream("quarry", Lifecycle::Active);
    let s_missing_src = cluster.set_stream("orchard", Lifecycle::Active);
    let s_orphan = cluster.set_stream("driftwood", Lifecycle::Active);

    for s in [&s_sleep, &s_detach, &s_missing_src, &s_orphan] {
        cluster.put_source_access_secret(
            s,
            &make_mtls_kubeconfig(s.as_str(), CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
        );
    }

    // Place an unrelated Secret in delivery.namespace to verify orphan sweep never touches it.
    cluster.put_raw_delivery_secret(Secret {
        metadata: ObjectMeta {
            name: Some("argocd-secret".to_owned()),
            namespace: Some("gitops-ctrl".to_owned()),
            ..ObjectMeta::default()
        },
        type_: Some("Opaque".to_owned()),
        ..Secret::default()
    });

    let adapter = ArgoCdDeliveryAdapter::new(cfg.clone(), cluster.clone()).unwrap();
    let reconciler = DeliveryReconciler::new(
        cluster.clone(),
        cluster.clone(),
        adapter,
        cfg.resync_interval(),
    );

    // Initially all four are created.
    reconciler.reconcile_all().await.unwrap();
    assert_eq!(cluster.write_counts(), (4, 0, 0));

    // 1. Transition `meadow` -> sleeping => cluster Secret deleted (W33); source Secret preserved!
    cluster.set_stream("meadow", Lifecycle::Sleeping);
    let out_sleep = reconciler.reconcile_stream(&s_sleep).await.unwrap();
    assert_eq!(out_sleep.action, DeliveryAction::Deleted);
    assert!(
        cluster
            .delivery_secret("workspace-cluster-meadow")
            .is_none()
    );
    assert!(
        cluster.source_access_secret(&s_sleep).is_some(),
        "source vc-<name>-access Secret must NEVER be deleted by controller"
    );

    // Repeating sleep reconcile is a zero-delete Noop (ignores 404).
    let out_sleep_again = reconciler.reconcile_stream(&s_sleep).await.unwrap();
    assert_eq!(out_sleep_again.action, DeliveryAction::Noop);

    // 2. Transition `quarry` -> detached => cluster Secret deleted.
    cluster.set_stream("quarry", Lifecycle::Detached);
    let out_detach = reconciler.reconcile_stream(&s_detach).await.unwrap();
    assert_eq!(out_detach.action, DeliveryAction::Deleted);
    assert!(
        cluster
            .delivery_secret("workspace-cluster-quarry")
            .is_none()
    );

    // 3. Remove `vc-orchard-access` while `orchard` is still `active` => cluster Secret deleted.
    cluster.remove_source_access_secret(&s_missing_src);
    let out_missing = reconciler.reconcile_stream(&s_missing_src).await.unwrap();
    assert_eq!(out_missing.action, DeliveryAction::Deleted);
    assert!(
        cluster
            .delivery_secret("workspace-cluster-orchard")
            .is_none()
    );

    // 4. Remove `driftwood` namespace completely => orphan sweep deletes its owned cluster Secret.
    cluster.remove_stream(&s_orphan);
    let resync = reconciler.reconcile_all().await.unwrap();
    assert!(resync.errors.is_empty());
    assert_eq!(resync.orphan_outcomes.len(), 1);
    assert_eq!(resync.orphan_outcomes[0].stream, s_orphan);
    assert_eq!(resync.orphan_outcomes[0].action, DeliveryAction::Deleted);
    assert!(
        cluster
            .delivery_secret("workspace-cluster-driftwood")
            .is_none()
    );

    // Unrelated `argocd-secret` must remain completely untouched.
    assert!(cluster.delivery_secret("argocd-secret").is_some());

    // 5. Fail-closed check: if `list_streams` errors, orphan sweep MUST NOT run or delete live
    // registrations!
    cluster.set_stream("meadow", Lifecycle::Active);
    reconciler.reconcile_stream(&s_sleep).await.unwrap();
    assert!(
        cluster
            .delivery_secret("workspace-cluster-meadow")
            .is_some()
    );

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
}

#[tokio::test]
async fn ownership_guard_refuses_to_overwrite_or_delete_unowned_or_foreign_installation_secrets() {
    let cfg = make_delivery_config(
        "kestrel-inst",
        "ws.kestrel.example",
        "gitops-ctrl",
        DEFAULT_SECRET_NAME_PREFIX,
        Duration::from_secs(600),
    );
    let cluster = FakeKubeCluster::new("gitops-ctrl");

    // Case 1: Pre-existing colliding Secret with NO ownership labels (e.g. hand-created).
    let s_unlabelled = cluster.set_stream("anvil", Lifecycle::Active);
    cluster.put_source_access_secret(
        &s_unlabelled,
        &make_mtls_kubeconfig("anvil", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );
    let mut unlabelled_data = BTreeMap::new();
    unlabelled_data.insert("sentinel".to_owned(), ByteString(b"do-not-touch".to_vec()));
    cluster.put_raw_delivery_secret(Secret {
        metadata: ObjectMeta {
            name: Some("workspace-cluster-anvil".to_owned()),
            labels: Some(BTreeMap::from([(
                ARGOCD_SECRET_TYPE_LABEL_KEY.to_owned(),
                ARGOCD_SECRET_TYPE_CLUSTER_VALUE.to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        data: Some(unlabelled_data),
        ..Secret::default()
    });

    // Case 2: Pre-existing colliding Secret owned by a DIFFERENT installation (W31!).
    let s_foreign = cluster.set_stream("beacon", Lifecycle::Active);
    cluster.put_source_access_secret(
        &s_foreign,
        &make_mtls_kubeconfig("beacon", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );
    let mut foreign_data = BTreeMap::new();
    foreign_data.insert("owner".to_owned(), ByteString(b"foreign-inst".to_vec()));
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
        data: Some(foreign_data),
        ..Secret::default()
    });

    // Case 3: Healthy sibling Stream must still be reconciled despite colliding Streams.
    let s_healthy = cluster.set_stream("lantern", Lifecycle::Active);
    cluster.put_source_access_secret(
        &s_healthy,
        &make_mtls_kubeconfig("lantern", CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
    );

    let adapter = ArgoCdDeliveryAdapter::new(cfg.clone(), cluster.clone()).unwrap();
    let reconciler = DeliveryReconciler::new(
        cluster.clone(),
        cluster.clone(),
        adapter,
        cfg.resync_interval(),
    );

    // Active reconcile must REFUSE to overwrite unlabelled & foreign Secrets, while creating lantern.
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
    assert!(
        report
            .outcomes
            .iter()
            .any(|o| o.stream == s_healthy && o.action == DeliveryAction::Created)
    );
    assert_eq!(cluster.write_counts(), (1, 0, 0));

    // Verify sentinel data of both unowned Secrets is 100% preserved.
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

    // Transitioning colliding Streams to `sleeping` must ALSO refuse to delete unowned Secrets!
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
    assert_eq!(cluster.write_counts(), (1, 0, 0));
    assert!(cluster.delivery_secret("workspace-cluster-anvil").is_some());
    assert!(
        cluster
            .delivery_secret("workspace-cluster-beacon")
            .is_some()
    );
}

#[tokio::test]
async fn works_universally_across_two_disjoint_vocabularies_w7() {
    // Vocabulary A
    let cfg_a = make_delivery_config(
        "alder-east",
        "alpha.alder.example",
        "delivery-alder",
        "alder-vc-",
        Duration::from_secs(600),
    );
    let cluster_a = FakeKubeCluster::new("delivery-alder");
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

    // Vocabulary B (completely disjoint installation, labelPrefix, namespace, prefix, stream)
    let cfg_b = make_delivery_config(
        "birch-west",
        "omega.birch.invalid",
        "flux-birch",
        "birch-cluster-",
        Duration::from_secs(300),
    );
    let cluster_b = FakeKubeCluster::new("flux-birch");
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

    // Sleep both -> both removed cleanly.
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
        Duration::from_secs(600),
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
    // Malformed kubeconfig containing a planted secret token (must NOT leak in error or log!).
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

    // Error Display/Debug strings must NEVER leak credentials.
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

    // ZERO credential bytes anywhere in structured JSON logs!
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
        // Planted fault: silently skips deleting cluster Secret on sleeping/detached!
        Ok(DeliveryAction::Noop)
    }

    async fn list_owned_registrations(&self) -> Result<Vec<StreamName>, DeliveryError> {
        self.0.list_owned_registrations().await
    }
}

/// Planted Fault 2: bypasses the ownership guard and overwrites any pre-existing Secret.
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
        let mut desired =
            workspace_controller::delivery::build_desired_cluster_secret(&self.config, access)?;
        if let Some(existing) = self.store.get_delivery_secret(&secret_name).await? {
            // Planted fault: overwrites existing Secret WITHOUT checking ownership labels!
            desired.metadata.resource_version = existing.metadata.resource_version;
            self.store
                .replace_delivery_secret(&secret_name, &desired)
                .await?;
            Ok(DeliveryAction::Updated)
        } else {
            self.store.create_delivery_secret(&desired).await?;
            Ok(DeliveryAction::Created)
        }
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
    let cfg = make_delivery_config(
        "kestrel-inst",
        "ws.kestrel.example",
        "gitops-ctrl",
        DEFAULT_SECRET_NAME_PREFIX,
        Duration::from_secs(600),
    );

    // 1. Real production adapter passes every invariant.
    let clean_cluster = FakeKubeCluster::new("gitops-ctrl");
    let clean_adapter = ArgoCdDeliveryAdapter::new(cfg.clone(), clean_cluster.clone()).unwrap();
    assert_eq!(
        verify_delivery_safety_invariants(&clean_cluster, clean_adapter).await,
        Ok(())
    );

    // 2. Planted Fault 1 (skip delete on sleeping) MUST fail verification!
    let fault1_cluster = FakeKubeCluster::new("gitops-ctrl");
    let fault1_adapter = FaultySkipDeleteAdapter(
        ArgoCdDeliveryAdapter::new(cfg.clone(), fault1_cluster.clone()).unwrap(),
    );
    assert_eq!(
        verify_delivery_safety_invariants(&fault1_cluster, fault1_adapter).await,
        Err("planted-fault-detected: cluster secret survived sleeping transition")
    );

    // 3. Planted Fault 2 (bypass ownership guard) MUST fail verification!
    let fault2_cluster = FakeKubeCluster::new("gitops-ctrl");
    let fault2_adapter = FaultyBypassOwnershipAdapter {
        config: cfg,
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
    let cluster = FakeKubeCluster::new("gitops-ctrl");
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
        Duration::from_secs(600),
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

    // Wait for leader acquisition + initial delivery reconciliation.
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

    // Shutdown cleanly.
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

/// Live k3s integration smoke test verifying `KubeDeliveryStore` + `ArgoCdDeliveryAdapter` +
/// `DeliveryReconciler` against a real Kubernetes API server inside a single sandbox namespace.
///
/// Invoke against a test namespace:
/// `LIVE_K3S_NAMESPACE=<namespace> cargo test --test delivery_tests live_k3s_delivery_secret_smoke_test -- --ignored --nocapture`
#[tokio::test]
#[ignore = "requires live Kubernetes cluster and LIVE_K3S_NAMESPACE env var"]
async fn live_k3s_delivery_secret_smoke_test() {
    use kube::Api;
    use kube::api::{DeleteParams, PostParams};

    let ns = std::env::var("LIVE_K3S_NAMESPACE")
        .expect("LIVE_K3S_NAMESPACE must be set for live k3s smoke test");
    let client = kube::Client::try_default()
        .await
        .expect("failed to build kube::Client from ambient kubeconfig");
    let raw_api: Api<Secret> = Api::namespaced(client.clone(), &ns);

    let smoke_stream = StreamName::parse("ws5smoke").unwrap();
    let sentinel_stream = StreamName::parse("ws5sentinel").unwrap();
    let src_smoke_name = DeliveryConfig::source_access_secret_name(&smoke_stream);
    let src_sentinel_name = DeliveryConfig::source_access_secret_name(&sentinel_stream);
    let target_smoke_name = format!("workspace-cluster-{}", smoke_stream.as_str());
    let target_sentinel_name = format!("workspace-cluster-{}", sentinel_stream.as_str());
    let unrelated_name = "ws5-unrelated-sentinel";

    let all_temp_names = [
        src_smoke_name.as_str(),
        src_sentinel_name.as_str(),
        target_smoke_name.as_str(),
        target_sentinel_name.as_str(),
        unrelated_name,
    ];

    // Pre-clean any leftover objects from an interrupted run.
    for name in all_temp_names {
        let _ = raw_api.delete(name, &DeleteParams::default()).await;
    }

    let ns_body = ns.clone();
    let client_body = client.clone();
    let raw_api_body = raw_api.clone();
    let src_smoke_name_body = src_smoke_name.clone();
    let target_smoke_name_body = target_smoke_name.clone();
    let target_sentinel_name_body = target_sentinel_name.clone();

    // Run assertions in a spawned task so teardown ALWAYS runs even if an assertion panics.
    let join_result = tokio::spawn(async move {
        let ns = ns_body;
        let client = client_body;
        let raw_api = raw_api_body;
        let src_smoke_name = src_smoke_name_body;
        let target_smoke_name = target_smoke_name_body;
        let target_sentinel_name = target_sentinel_name_body;

        // 1. Seed source `vc-ws5smoke-access`, unowned colliding sentinel, and unrelated Secret.
        let src_v1 = make_access_secret(
            &ns,
            smoke_stream.as_str(),
            &make_mtls_kubeconfig(smoke_stream.as_str(), CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
            "",
        );
        let mut src_v1_clean = src_v1;
        src_v1_clean.metadata.resource_version = None;
        src_v1_clean.metadata.uid = None;
        raw_api
            .create(&PostParams::default(), &src_v1_clean)
            .await
            .expect("create fake vc-ws5smoke-access");

        let mut src_sentinel = make_access_secret(
            &ns,
            sentinel_stream.as_str(),
            &make_mtls_kubeconfig(sentinel_stream.as_str(), CA_V1_B64, CERT_V1_B64, KEY_V1_B64),
            "",
        );
        src_sentinel.metadata.resource_version = None;
        src_sentinel.metadata.uid = None;
        raw_api
            .create(&PostParams::default(), &src_sentinel)
            .await
            .expect("create fake vc-ws5sentinel-access");

        let sentinel_secret = Secret {
            metadata: ObjectMeta {
                name: Some(target_sentinel_name.clone()),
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
        let created_sentinel = raw_api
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
        raw_api
            .create(&PostParams::default(), &unrelated_secret)
            .await
            .expect("create unrelated Secret");

        // 2. Wire real KubeDeliveryStore + ArgoCdDeliveryAdapter + DeliveryReconciler.
        let cfg = make_delivery_config(
            "k3s-smoke-inst",
            "ws.k3ssmoke.example",
            &ns,
            DEFAULT_SECRET_NAME_PREFIX,
            Duration::from_secs(600),
        );
        let store = KubeDeliveryStore::new(client.clone(), cfg.delivery_namespace().clone());
        let adapter = ArgoCdDeliveryAdapter::new(cfg.clone(), store.clone()).unwrap();
        let discovery = SingleNamespaceSandboxDiscovery::new(&ns);
        discovery.set(&smoke_stream, Lifecycle::Active);
        discovery.set(&sentinel_stream, Lifecycle::Active);

        let reconciler =
            DeliveryReconciler::new(discovery.clone(), store, adapter, cfg.resync_interval());

        // 3. Create on active -> verify real k3s Secret contents and labels.
        let out_create = reconciler
            .reconcile_stream(&smoke_stream)
            .await
            .expect("reconcile active stream against live k3s");
        assert_eq!(out_create.action, DeliveryAction::Created);

        let live_created = raw_api
            .get(&target_smoke_name)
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

        // 4. Reconcile again unchanged -> Noop AND real k3s resourceVersion MUST NOT advance!
        let out_noop = reconciler
            .reconcile_stream(&smoke_stream)
            .await
            .expect("unchanged reconcile against live k3s");
        assert_eq!(out_noop.action, DeliveryAction::Noop);
        let live_after_noop = raw_api.get(&target_smoke_name).await.unwrap();
        assert_eq!(
            live_after_noop.metadata.resource_version.as_deref(),
            Some(rv_after_create.as_str()),
            "Noop reconcile must perform zero writes against live k3s"
        );

        // 5. Rotate client cert + CA in live k3s `vc-ws5smoke-access` -> Updated!
        let mut live_src = raw_api.get(&src_smoke_name).await.unwrap();
        live_src.data = Some(BTreeMap::from([(
            KUBECONFIG_SECRET_KEY.to_owned(),
            ByteString(
                make_mtls_kubeconfig(smoke_stream.as_str(), CA_V2_B64, CERT_V2_B64, KEY_V2_B64)
                    .into_bytes(),
            ),
        )]));
        raw_api
            .replace(&src_smoke_name, &PostParams::default(), &live_src)
            .await
            .expect("rotate vc-ws5smoke-access in live k3s");

        let out_update = reconciler
            .reconcile_stream(&smoke_stream)
            .await
            .expect("reconcile rotated creds against live k3s");
        assert_eq!(out_update.action, DeliveryAction::Updated);
        let live_updated = raw_api.get(&target_smoke_name).await.unwrap();
        let live_cfg_v2: serde_json::Value =
            serde_json::from_str(&secret_data_str(&live_updated, "config")).unwrap();
        assert_eq!(live_cfg_v2["tlsClientConfig"]["caData"], CA_V2_B64);
        assert_eq!(live_cfg_v2["tlsClientConfig"]["certData"], CERT_V2_B64);
        assert_eq!(live_cfg_v2["tlsClientConfig"]["keyData"], KEY_V2_B64);

        // 6. Unowned sentinel Secret MUST be refused and completely untouched in live k3s!
        let sentinel_err = reconciler
            .reconcile_stream(&sentinel_stream)
            .await
            .unwrap_err();
        assert_eq!(sentinel_err.code(), "delivery-ownership-violation");
        let live_sentinel = raw_api.get(&target_sentinel_name).await.unwrap();
        assert_eq!(
            live_sentinel.metadata.resource_version.as_deref(),
            Some(sentinel_rv.as_str())
        );
        assert_eq!(
            secret_data_str(&live_sentinel, "sentinel"),
            "untouched-in-k3s"
        );

        // 7. Transition `ws5smoke` to `sleeping` -> real k3s cluster Secret deleted with preconditions!
        discovery.set(&smoke_stream, Lifecycle::Sleeping);
        let out_delete = reconciler
            .reconcile_stream(&smoke_stream)
            .await
            .expect("reconcile sleeping stream against live k3s");
        assert_eq!(out_delete.action, DeliveryAction::Deleted);
        assert!(
            raw_api.get_opt(&target_smoke_name).await.unwrap().is_none(),
            "cluster Secret must be deleted in live k3s when sleeping"
        );
        // Source Secret and unrelated Secret MUST still exist.
        assert!(raw_api.get_opt(&src_smoke_name).await.unwrap().is_some());
        assert!(raw_api.get_opt(unrelated_name).await.unwrap().is_some());
    })
    .await;

    // Always clean up ALL temporary Secrets leaving zero leftovers in `LIVE_K3S_NAMESPACE`.
    for name in all_temp_names {
        let _ = raw_api.delete(name, &DeleteParams::default()).await;
    }

    // Verify clean namespace teardown.
    for name in all_temp_names {
        assert!(
            raw_api.get_opt(name).await.unwrap().is_none(),
            "temporary Secret `{name}` was not cleaned up from `{ns}`"
        );
    }

    join_result.expect("live k3s smoke test assertions failed");
}
