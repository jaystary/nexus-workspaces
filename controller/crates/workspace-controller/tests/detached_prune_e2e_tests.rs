//! Feature: WS6, WS7, WS8a
//!
//! End-to-end integration tests proving detached Stream prune verification and Stream deletion
//! (tombstone PR) readiness across:
//! 1. `KubeDetachedPruneInspector` excluding ONLY the ApplicationSet-managed parent
//!    `Application/stream-<name>` while catching `Application/stream-<name>-root` (labeled and
//!    unlabeled), stray Stream-labeled `Application`s, and `AppProject/stream-<name>`.
//! 2. `build_keycloak_identity_prune_checker` verifying all three owned Keycloak registrations
//!    (`stream-<name>` IdP, `stream-<name>` workload client, `stream-<name>-login` PKCE client),
//!    cross-installation realm sharing (`SPEC.md` §10.4), and fail-closed error mapping with zero
//!    secret leakage.
//! 3. Full detach -> tombstone PR webhook flows through the real production
//!    `start_git_gate_webhook_server` in BOTH standalone (`usesKernel: false`) and kernel-integrated
//!    (`usesKernel: true`, TLS 1.3 SPIFFE mTLS K4 `stream-open` + `POST /v1/gate`) modes.
//! 4. Production lifecycle reconciler wiring (`spawn_kube_lifecycle_reconciler_with_identity_checker`
//!    and fail-closed unwired `spawn_kube_lifecycle_reconciler`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test harness helpers and assertions"
)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing_subscriber::fmt::MakeWriter;
use workspace_controller::gate::{
    AsyncTlsServerStream, CellKeyList, CodeGateRequest, CodeGateResponse, GateRuleResult,
    GitGateRuntimeConfig, GitTokenSourceConfig, KernelGateEndpointConfig, SpiffeMtlsConfig,
    WebhookSecretSourceConfig, start_git_gate_webhook_server, verify_exact_spiffe_uri_san,
};
use workspace_controller::git::{
    DEFAULT_WEBHOOK_SIGNATURE_HEADER, ForgejoConfig, StatusContext, WebhookSecretSet,
    WebhookServerConfig, compute_webhook_hmac_header,
};
use workspace_controller::identity::keycloak::{
    ATTR_WORKSPACE_ISSUER, ATTR_WORKSPACE_MANAGED_BY, ATTR_WORKSPACE_STREAM, IDP_PROVIDER_ID,
    WORKSPACE_CONTROLLER_OWNER,
};
use workspace_controller::identity::{
    ATTR_WORKSPACE_CLIENT_ROLE, CLIENT_ROLE_HUMAN_LOGIN, CLIENT_ROLE_KERNEL_EXCHANGE,
    IdentityReconcilerConfig, IdentityRuntimeConfig, KeycloakAdapterConfig,
    build_keycloak_identity_prune_checker,
};
use workspace_controller::kernel_transport::{KernelTransportConfig, encode_lowercase_hex};
use workspace_controller::lifecycle::{
    DetachedPruneReporter, KubeDetachedPruneInspector, KubeLifecycleStreamDiscovery,
    LifecycleConfig, LifecycleError, ObjectRef, UNVERIFIED_CHECK_IDENTITY_REGISTRATION,
    spawn_kube_lifecycle_reconciler, spawn_kube_lifecycle_reconciler_with_identity_checker,
};
use workspace_controller::logging::build_json_subscriber;
use workspace_controller::quiesce::{QuiesceConfig, StreamOpenStatus};
use workspace_controller::serve::{
    ServeSubsystemsConfig, build_in_cluster_leader_spawner_with_probes,
};
use workspace_model::config::LogLevel;
use workspace_model::domain::{DnsLabel, Lifecycle, StreamName};
use workspace_model::error::ErrorClass;
use workspace_model::validate::ValidationOptions;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn load_fixture_commit_files(fixture_name: &str) -> BTreeMap<String, String> {
    let dir = repo_root().join("fixtures").join(fixture_name);
    let mut files = BTreeMap::new();
    files.insert(
        "installation.yaml".to_owned(),
        fs::read_to_string(dir.join("installation.yaml")).unwrap(),
    );
    files.insert(
        "tombstones.yaml".to_owned(),
        fs::read_to_string(dir.join("tombstones.yaml")).unwrap(),
    );
    for entry in fs::read_dir(dir.join("streams")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("yaml") {
            let name = path.file_name().unwrap().to_str().unwrap();
            files.insert(
                format!("streams/{name}"),
                fs::read_to_string(&path).unwrap(),
            );
        }
    }
    files
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("{prefix}-{}-{nanos}-{seq}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn base64url_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = usize::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            usize::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            usize::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[(triple >> 18) & 0x3f]));
        out.push(char::from(TABLE[(triple >> 12) & 0x3f]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[(triple >> 6) & 0x3f]));
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[triple & 0x3f]));
        }
    }
    out
}

fn base64_std_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = usize::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            usize::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            usize::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[(triple >> 18) & 0x3f]));
        out.push(char::from(TABLE[(triple >> 12) & 0x3f]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[(triple >> 6) & 0x3f]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[triple & 0x3f]));
        } else {
            out.push('=');
        }
    }
    out
}

fn make_synthetic_jwt(sub: &str, tag: &str) -> String {
    let hdr = base64url_encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let payload = base64url_encode(
        format!(r#"{{"sub":"{sub}","iat":1760000000,"exp":1760000600,"jti":"{tag}"}}"#).as_bytes(),
    );
    let sig = base64url_encode(format!("synthetic-sig-{tag}").as_bytes());
    format!("{hdr}.{payload}.{sig}")
}

fn sha1_like_hex(input: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, input);
    let mut out = String::with_capacity(40);
    for &b in &d.as_ref()[..20] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = core::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn read_plain_http_request(
    stream: &mut TcpStream,
) -> io::Result<(String, Vec<(String, String)>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let header_str = String::from_utf8(buf[..header_end].to_vec()).unwrap();
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next().unwrap_or("").to_owned();
    let mut headers = Vec::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim().to_owned();
            let vt = v.trim().to_owned();
            if kt.eq_ignore_ascii_case("content-length") {
                content_len = vt.parse::<usize>().unwrap_or(0);
            }
            headers.push((kt, vt));
        }
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    Ok((req_line, headers, body))
}

async fn post_signed_webhook(addr: SocketAddr, secret: &[u8], body: &[u8]) -> (u16, String) {
    let sig = compute_webhook_hmac_header(secret, body);
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST /webhooks/git HTTP/1.1\r\n\
         Host: 127.0.0.1\r\n\
         Content-Type: application/json\r\n\
         X-Gitea-Event: pull_request\r\n\
         {DEFAULT_WEBHOOK_SIGNATURE_HEADER}: {sig}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    tcp.write_all(body).await.unwrap();
    tcp.flush().await.unwrap();
    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).unwrap();
    let (hdr, bdy) = text.split_once("\r\n\r\n").unwrap();
    let status = hdr
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (status, bdy.to_owned())
}

// ===========================================================================
// 1. Minimal Loopback Mock Kubernetes API Server
// ===========================================================================

#[derive(Debug, Clone)]
struct MockK8sObject {
    /// API prefix, e.g. `/api/v1` or `/apis/argoproj.io/v1alpha1`.
    api_prefix: String,
    api_version: String,
    kind: String,
    plural: String,
    namespace: Option<String>,
    name: String,
    labels: BTreeMap<String, String>,
    finalizers: Vec<String>,
    spec: Option<Value>,
}

impl MockK8sObject {
    fn to_json(&self) -> Value {
        let mut meta = serde_json::Map::new();
        meta.insert("name".to_owned(), Value::String(self.name.clone()));
        if let Some(ref ns) = self.namespace {
            meta.insert("namespace".to_owned(), Value::String(ns.clone()));
        }
        if !self.labels.is_empty() {
            let lbls: serde_json::Map<String, Value> = self
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), Value::String(v.clone())))
                .collect();
            meta.insert("labels".to_owned(), Value::Object(lbls));
        }
        if !self.finalizers.is_empty() {
            meta.insert(
                "finalizers".to_owned(),
                Value::Array(
                    self.finalizers
                        .iter()
                        .map(|f| Value::String(f.clone()))
                        .collect(),
                ),
            );
        }
        let mut root = serde_json::Map::new();
        root.insert(
            "apiVersion".to_owned(),
            Value::String(self.api_version.clone()),
        );
        root.insert("kind".to_owned(), Value::String(self.kind.clone()));
        root.insert("metadata".to_owned(), Value::Object(meta));
        if let Some(ref spec) = self.spec {
            root.insert("spec".to_owned(), spec.clone());
        }
        Value::Object(root)
    }
}

struct MockK8sServer {
    addr: SocketAddr,
    objects: Arc<Mutex<Vec<MockK8sObject>>>,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MockK8sServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let objects = Arc::new(Mutex::new(Vec::<MockK8sObject>::new()));
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let obj_clone = Arc::clone(&objects);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut tcp, _)) = accepted else { continue; };
                        let objs = Arc::clone(&obj_clone);
                        tokio::spawn(async move {
                            let Ok((req_line, _headers, _body)) = read_plain_http_request(&mut tcp).await else {
                                return;
                            };
                            let (status_line, resp_body) = handle_mock_k8s_request(&objs, &req_line);
                            let wire = format!(
                                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                                resp_body.len()
                            );
                            let _ = tcp.write_all(wire.as_bytes()).await;
                            let _ = tcp.shutdown().await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            objects,
            stop_tx,
            task,
        }
    }

    fn kube_client(&self) -> kube::Client {
        let uri: http::Uri = format!("http://127.0.0.1:{}", self.addr.port())
            .parse()
            .unwrap();
        kube::Client::try_from(kube::Config::new(uri)).unwrap()
    }

    fn upsert(&self, obj: MockK8sObject) {
        let mut guard = self.objects.lock().unwrap();
        guard.retain(|existing| {
            !(existing.api_prefix == obj.api_prefix
                && existing.plural == obj.plural
                && existing.namespace == obj.namespace
                && existing.name == obj.name)
        });
        guard.push(obj);
    }

    fn remove(&self, api_prefix: &str, plural: &str, namespace: Option<&str>, name: &str) {
        let mut guard = self.objects.lock().unwrap();
        guard.retain(|existing| {
            !(existing.api_prefix == api_prefix
                && existing.plural == plural
                && existing.namespace.as_deref() == namespace
                && existing.name == name)
        });
    }

    fn upsert_stream_namespace(&self, cfg: &LifecycleConfig, stream: &str, lifecycle: Lifecycle) {
        let mut labels = BTreeMap::new();
        labels.insert(cfg.stream_label_key(), stream.to_owned());
        labels.insert(
            cfg.installation_label_key(),
            cfg.installation_name().as_str().to_owned(),
        );
        labels.insert(cfg.lifecycle_label_key(), lifecycle.as_str().to_owned());
        self.upsert(MockK8sObject {
            api_prefix: "/api/v1".to_owned(),
            api_version: "v1".to_owned(),
            kind: "Namespace".to_owned(),
            plural: "namespaces".to_owned(),
            namespace: None,
            name: format!("stream-{stream}"),
            labels,
            finalizers: Vec::new(),
            spec: None,
        });
    }

    fn upsert_applicationset_parent_app(&self, cfg: &LifecycleConfig, stream: &str) {
        let stream_ns = format!("stream-{stream}");
        let labels = BTreeMap::from([
            (cfg.stream_label_key(), stream.to_owned()),
            (
                cfg.installation_label_key(),
                cfg.installation_name().as_str().to_owned(),
            ),
        ]);
        self.upsert(MockK8sObject {
            api_prefix: "/apis/argoproj.io/v1alpha1".to_owned(),
            api_version: "argoproj.io/v1alpha1".to_owned(),
            kind: "Application".to_owned(),
            plural: "applications".to_owned(),
            namespace: Some(cfg.delivery_namespace().as_str().to_owned()),
            name: stream_ns.clone(),
            labels,
            finalizers: Vec::new(),
            spec: Some(json!({
                "project": "workspace-host",
                "destination": {
                    "server": "https://kubernetes.default.svc",
                    "namespace": stream_ns
                }
            })),
        });
    }

    fn upsert_delivery_application_full(
        &self,
        delivery_ns: &str,
        name: &str,
        labels: BTreeMap<String, String>,
        finalizers: Vec<String>,
        spec: Option<Value>,
    ) {
        self.upsert(MockK8sObject {
            api_prefix: "/apis/argoproj.io/v1alpha1".to_owned(),
            api_version: "argoproj.io/v1alpha1".to_owned(),
            kind: "Application".to_owned(),
            plural: "applications".to_owned(),
            namespace: Some(delivery_ns.to_owned()),
            name: name.to_owned(),
            labels,
            finalizers,
            spec,
        });
    }

    fn upsert_delivery_application(
        &self,
        delivery_ns: &str,
        name: &str,
        labels: BTreeMap<String, String>,
    ) {
        self.upsert_delivery_application_full(delivery_ns, name, labels, Vec::new(), None);
    }

    fn upsert_delivery_appproject(
        &self,
        delivery_ns: &str,
        name: &str,
        labels: BTreeMap<String, String>,
    ) {
        self.upsert(MockK8sObject {
            api_prefix: "/apis/argoproj.io/v1alpha1".to_owned(),
            api_version: "argoproj.io/v1alpha1".to_owned(),
            kind: "AppProject".to_owned(),
            plural: "appprojects".to_owned(),
            namespace: Some(delivery_ns.to_owned()),
            name: name.to_owned(),
            labels,
            finalizers: Vec::new(),
            spec: None,
        });
    }

    fn upsert_gateway_httproute(&self, gw_ns: &str, name: &str, labels: BTreeMap<String, String>) {
        self.upsert(MockK8sObject {
            api_prefix: "/apis/gateway.networking.k8s.io/v1".to_owned(),
            api_version: "gateway.networking.k8s.io/v1".to_owned(),
            kind: "HTTPRoute".to_owned(),
            plural: "httproutes".to_owned(),
            namespace: Some(gw_ns.to_owned()),
            name: name.to_owned(),
            labels,
            finalizers: Vec::new(),
            spec: None,
        });
    }

    async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

fn matches_label_selector(labels: &BTreeMap<String, String>, selector: &str) -> bool {
    if selector.trim().is_empty() {
        return true;
    }
    for term in selector.split(',') {
        let term = term.trim();
        if term.is_empty() {
            continue;
        }
        if let Some((k, v)) = term.split_once('=') {
            if labels.get(k.trim()).map(String::as_str) != Some(v.trim()) {
                return false;
            }
        } else if !labels.contains_key(term) {
            return false;
        }
    }
    true
}

fn handle_mock_k8s_request(
    objects: &Arc<Mutex<Vec<MockK8sObject>>>,
    req_line: &str,
) -> (&'static str, String) {
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if method != "GET" {
        return (
            "405 Method Not Allowed",
            json!({
                "kind": "Status",
                "apiVersion": "v1",
                "status": "Failure",
                "message": "read-only mock k8s server",
                "reason": "MethodNotAllowed",
                "code": 405
            })
            .to_string(),
        );
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let label_selector = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("labelSelector="))
        .map(percent_decode)
        .unwrap_or_default();

    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let (api_prefix, rest) = match segs.as_slice() {
        ["api", ver, tail @ ..] => (format!("/api/{ver}"), tail),
        ["apis", grp, ver, tail @ ..] => (format!("/apis/{grp}/{ver}"), tail),
        _ => {
            return (
                "404 Not Found",
                json!({
                    "kind": "Status",
                    "apiVersion": "v1",
                    "status": "Failure",
                    "reason": "NotFound",
                    "code": 404
                })
                .to_string(),
            );
        }
    };

    let (namespace, plural, name_opt): (Option<&str>, &str, Option<&str>) = match rest {
        ["namespaces", ns, plural] => (Some(*ns), *plural, None),
        ["namespaces", ns, plural, name] => (Some(*ns), *plural, Some(*name)),
        [plural] => (None, *plural, None),
        [plural, name] => (None, *plural, Some(*name)),
        _ => {
            return (
                "404 Not Found",
                json!({
                    "kind": "Status",
                    "apiVersion": "v1",
                    "status": "Failure",
                    "reason": "NotFound",
                    "code": 404
                })
                .to_string(),
            );
        }
    };

    let guard = objects.lock().unwrap();
    if let Some(name) = name_opt {
        if let Some(found) = guard.iter().find(|o| {
            o.api_prefix == api_prefix
                && o.plural == plural
                && o.namespace.as_deref() == namespace
                && o.name == name
        }) {
            ("200 OK", found.to_json().to_string())
        } else {
            (
                "404 Not Found",
                json!({
                    "kind": "Status",
                    "apiVersion": "v1",
                    "status": "Failure",
                    "message": format!("{plural} \"{name}\" not found"),
                    "reason": "NotFound",
                    "code": 404
                })
                .to_string(),
            )
        }
    } else {
        let items: Vec<Value> = guard
            .iter()
            .filter(|o| {
                o.api_prefix == api_prefix
                    && o.plural == plural
                    && o.namespace.as_deref() == namespace
                    && matches_label_selector(&o.labels, &label_selector)
            })
            .map(MockK8sObject::to_json)
            .collect();
        let api_version = api_prefix
            .strip_prefix("/apis/")
            .or_else(|| api_prefix.strip_prefix("/api/"))
            .unwrap_or("v1");
        let list = json!({
            "apiVersion": api_version,
            "kind": "List",
            "metadata": { "resourceVersion": "1" },
            "items": items
        });
        ("200 OK", list.to_string())
    }
}

// ===========================================================================
// 2. Minimal Loopback Mock Keycloak Admin + Token Server
// ===========================================================================

#[derive(Default)]
struct MockKeycloakState {
    realm: String,
    issued_bearer: String,
    token_exchange_count: usize,
    /// alias -> IdP JSON object
    idps: BTreeMap<String, Value>,
    /// clientId -> Client JSON object
    clients: BTreeMap<String, Value>,
    token_fault_status: Option<u16>,
    admin_fault_status: Option<u16>,
}

struct MockKeycloakServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockKeycloakState>>,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MockKeycloakServer {
    async fn start(realm: &str, issued_bearer: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockKeycloakState {
            realm: realm.to_owned(),
            issued_bearer: issued_bearer.to_owned(),
            ..MockKeycloakState::default()
        }));
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let st_clone = Arc::clone(&state);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut tcp, _)) = accepted else { continue; };
                        let st = Arc::clone(&st_clone);
                        tokio::spawn(async move {
                            let Ok((req_line, headers, _body)) = read_plain_http_request(&mut tcp).await else {
                                return;
                            };
                            let (status_line, resp_body) =
                                handle_mock_keycloak_request(&st, &req_line, &headers);
                            let wire = format!(
                                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                                resp_body.len()
                            );
                            let _ = tcp.write_all(wire.as_bytes()).await;
                            let _ = tcp.shutdown().await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            state,
            stop_tx,
            task,
        }
    }

    fn admin_url(&self) -> String {
        let realm = self.state.lock().unwrap().realm.clone();
        format!("http://127.0.0.1:{}/admin/realms/{realm}", self.addr.port())
    }

    fn token_endpoint(&self) -> String {
        let realm = self.state.lock().unwrap().realm.clone();
        format!(
            "http://127.0.0.1:{}/realms/{realm}/protocol/openid-connect/token",
            self.addr.port()
        )
    }

    fn insert_owned_idp(&self, stream: &str, issuer: &str) {
        let alias = format!("stream-{stream}");
        self.state.lock().unwrap().idps.insert(
            alias.clone(),
            json!({
                "alias": alias,
                "providerId": IDP_PROVIDER_ID,
                "enabled": true,
                "hideOnLogin": true,
                "config": {
                    "issuer": issuer,
                    ATTR_WORKSPACE_STREAM: stream,
                    ATTR_WORKSPACE_MANAGED_BY: WORKSPACE_CONTROLLER_OWNER
                }
            }),
        );
    }

    fn insert_owned_workload_client(&self, stream: &str, issuer: &str) {
        let client_id = format!("stream-{stream}");
        self.state.lock().unwrap().clients.insert(
            client_id.clone(),
            json!({
                "id": format!("kc-wl-{stream}"),
                "clientId": client_id,
                "enabled": true,
                "attributes": {
                    ATTR_WORKSPACE_STREAM: stream,
                    ATTR_WORKSPACE_ISSUER: issuer,
                    ATTR_WORKSPACE_MANAGED_BY: WORKSPACE_CONTROLLER_OWNER
                }
            }),
        );
    }

    fn insert_owned_login_client(&self, stream: &str, issuer: &str) {
        let client_id = format!("stream-{stream}-login");
        self.state.lock().unwrap().clients.insert(
            client_id.clone(),
            json!({
                "id": format!("kc-login-{stream}"),
                "clientId": client_id,
                "enabled": true,
                "publicClient": true,
                "attributes": {
                    ATTR_WORKSPACE_STREAM: stream,
                    ATTR_WORKSPACE_ISSUER: issuer,
                    ATTR_WORKSPACE_MANAGED_BY: WORKSPACE_CONTROLLER_OWNER,
                    ATTR_WORKSPACE_CLIENT_ROLE: CLIENT_ROLE_HUMAN_LOGIN
                }
            }),
        );
    }

    fn insert_owned_kernel_exchange_client(&self, stream: &str, issuer: &str) {
        let client_id = format!("stream-{stream}-kernel");
        self.state.lock().unwrap().clients.insert(
            client_id.clone(),
            json!({
                "id": format!("kc-kernel-{stream}"),
                "clientId": client_id,
                "enabled": true,
                "publicClient": false,
                "attributes": {
                    ATTR_WORKSPACE_STREAM: stream,
                    ATTR_WORKSPACE_ISSUER: issuer,
                    ATTR_WORKSPACE_MANAGED_BY: WORKSPACE_CONTROLLER_OWNER,
                    ATTR_WORKSPACE_CLIENT_ROLE: CLIENT_ROLE_KERNEL_EXCHANGE
                }
            }),
        );
    }

    fn insert_drifted_kernel_exchange_client(&self, stream: &str, issuer: &str) {
        let client_id = format!("stream-{stream}-kernel");
        self.state.lock().unwrap().clients.insert(
            client_id.clone(),
            json!({
                "id": format!("kc-kernel-drift-{stream}"),
                "clientId": client_id,
                "enabled": true,
                "publicClient": false,
                "attributes": {
                    ATTR_WORKSPACE_STREAM: stream,
                    ATTR_WORKSPACE_ISSUER: issuer,
                    ATTR_WORKSPACE_MANAGED_BY: WORKSPACE_CONTROLLER_OWNER
                    // `workspace.client-role` stripped
                }
            }),
        );
    }

    fn insert_drifted_idp(&self, stream: &str, issuer: &str) {
        let alias = format!("stream-{stream}");
        self.state.lock().unwrap().idps.insert(
            alias.clone(),
            json!({
                "alias": alias,
                "providerId": IDP_PROVIDER_ID,
                "enabled": true,
                "hideOnLogin": true,
                "config": {
                    "issuer": issuer,
                    ATTR_WORKSPACE_STREAM: stream
                    // `workspace.managed-by` stripped (drifted ownership on OUR live issuer)
                }
            }),
        );
    }

    fn insert_drifted_workload_client(&self, stream: &str, issuer: &str) {
        let client_id = format!("stream-{stream}");
        self.state.lock().unwrap().clients.insert(
            client_id.clone(),
            json!({
                "id": format!("kc-wl-drift-{stream}"),
                "clientId": client_id,
                "enabled": true,
                "attributes": {
                    ATTR_WORKSPACE_STREAM: stream,
                    ATTR_WORKSPACE_ISSUER: issuer
                    // `workspace.managed-by` stripped
                }
            }),
        );
    }

    fn insert_drifted_login_client(&self, stream: &str, issuer: &str) {
        let client_id = format!("stream-{stream}-login");
        self.state.lock().unwrap().clients.insert(
            client_id.clone(),
            json!({
                "id": format!("kc-login-drift-{stream}"),
                "clientId": client_id,
                "enabled": true,
                "publicClient": true,
                "attributes": {
                    ATTR_WORKSPACE_STREAM: stream,
                    ATTR_WORKSPACE_ISSUER: issuer,
                    ATTR_WORKSPACE_MANAGED_BY: WORKSPACE_CONTROLLER_OWNER
                    // `workspace.client-role` stripped
                }
            }),
        );
    }

    fn rotate_issued_bearer(&self, new_bearer: &str) {
        self.state.lock().unwrap().issued_bearer = new_bearer.to_owned();
    }

    fn token_exchange_count(&self) -> usize {
        self.state.lock().unwrap().token_exchange_count
    }

    fn clear_registrations(&self) {
        let mut guard = self.state.lock().unwrap();
        guard.idps.clear();
        guard.clients.clear();
    }

    fn set_token_fault(&self, status: Option<u16>) {
        self.state.lock().unwrap().token_fault_status = status;
    }

    fn set_admin_fault(&self, status: Option<u16>) {
        self.state.lock().unwrap().admin_fault_status = status;
    }

    async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

fn status_line_for_code(code: u16) -> &'static str {
    match code {
        401 => "401 Unauthorized",
        403 => "403 Forbidden",
        500 => "500 Internal Server Error",
        503 => "503 Service Unavailable",
        _ => "500 Internal Server Error",
    }
}

fn handle_mock_keycloak_request(
    state: &Arc<Mutex<MockKeycloakState>>,
    req_line: &str,
    headers: &[(String, String)],
) -> (&'static str, String) {
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    let mut guard = state.lock().unwrap();
    let token_path = format!("/realms/{}/protocol/openid-connect/token", guard.realm);
    if method == "POST" && path == token_path {
        guard.token_exchange_count += 1;
        if let Some(code) = guard.token_fault_status {
            return (
                status_line_for_code(code),
                json!({"error": "injected_token_fault"}).to_string(),
            );
        }
        return (
            "200 OK",
            json!({
                "access_token": guard.issued_bearer,
                "token_type": "Bearer",
                "expires_in": 300
            })
            .to_string(),
        );
    }

    let expected_auth = format!("Bearer {}", guard.issued_bearer);
    let auth_ok = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("authorization") && v.as_str() == expected_auth.as_str()
    });
    if !auth_ok {
        return (
            "401 Unauthorized",
            json!({"error": "unauthorized"}).to_string(),
        );
    }
    if let Some(code) = guard.admin_fault_status {
        return (
            status_line_for_code(code),
            json!({"error": "injected_admin_fault"}).to_string(),
        );
    }

    let idp_prefix = format!("/admin/realms/{}/identity-provider/instances/", guard.realm);
    if method == "GET"
        && let Some(raw_alias) = path.strip_prefix(&idp_prefix)
    {
        let alias = percent_decode(raw_alias);
        return match guard.idps.get(&alias) {
            Some(obj) => ("200 OK", obj.to_string()),
            None => ("404 Not Found", json!({"error": "not_found"}).to_string()),
        };
    }

    let clients_path = format!("/admin/realms/{}/clients", guard.realm);
    if method == "GET" && path == clients_path {
        let client_id = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("clientId="))
            .map(percent_decode)
            .unwrap_or_default();
        let items: Vec<Value> = guard.clients.get(&client_id).cloned().into_iter().collect();
        return ("200 OK", Value::Array(items).to_string());
    }

    ("404 Not Found", "{}".to_owned())
}

// ===========================================================================
// 3. Minimal Loopback Mock Forgejo Git Server
// ===========================================================================

#[derive(Debug, Clone)]
struct RecordedCommitStatus {
    sha: String,
    context: String,
    state: String,
    description: String,
}

#[derive(Debug, Clone)]
struct MockPrRecord {
    number: u64,
    base_branch: String,
    base_sha: String,
    head_sha: String,
}

#[derive(Debug, Clone)]
struct MockTreeEntry {
    path: String,
    mode: String,
    entry_type: String,
    sha: String,
    size: u64,
}

#[derive(Default)]
struct MockForgejoState {
    expected_bearer: String,
    prs: BTreeMap<u64, MockPrRecord>,
    trees: BTreeMap<String, Vec<MockTreeEntry>>,
    raw_files: BTreeMap<String, BTreeMap<String, String>>,
    statuses: Vec<RecordedCommitStatus>,
}

struct MockForgejoServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockForgejoState>>,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MockForgejoServer {
    async fn start(expected_bearer: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockForgejoState {
            expected_bearer: expected_bearer.to_owned(),
            ..MockForgejoState::default()
        }));
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let st_clone = Arc::clone(&state);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut tcp, _)) = accepted else { continue; };
                        let st = Arc::clone(&st_clone);
                        tokio::spawn(async move {
                            let Ok((req_line, headers, body)) = read_plain_http_request(&mut tcp).await else {
                                return;
                            };
                            let (status_line, resp_body) =
                                handle_mock_forgejo(&st, &req_line, &headers, &body);
                            let wire = format!(
                                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                                resp_body.len()
                            );
                            let _ = tcp.write_all(wire.as_bytes()).await;
                            let _ = tcp.shutdown().await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            state,
            stop_tx,
            task,
        }
    }

    fn api_url(&self) -> String {
        format!("http://127.0.0.1:{}/api/v1", self.addr.port())
    }

    fn declaration_repo_url(&self, owner: &str, repo: &str) -> String {
        format!("http://127.0.0.1:{}/{owner}/{repo}.git", self.addr.port())
    }

    fn insert_commit_tree(&self, sha: &str, files: BTreeMap<String, String>) {
        let mut root_entries = Vec::new();
        let mut stream_entries = Vec::new();
        let mut stream_hash_input = Vec::new();

        for (fpath, content) in &files {
            let blob_sha = sha1_like_hex(content.as_bytes());
            if let Some(child) = fpath.strip_prefix("streams/") {
                stream_hash_input.extend_from_slice(child.as_bytes());
                stream_hash_input.extend_from_slice(blob_sha.as_bytes());
                stream_entries.push(MockTreeEntry {
                    path: child.to_owned(),
                    mode: "100644".to_owned(),
                    entry_type: "blob".to_owned(),
                    sha: blob_sha,
                    size: content.len() as u64,
                });
            } else {
                root_entries.push(MockTreeEntry {
                    path: fpath.clone(),
                    mode: "100644".to_owned(),
                    entry_type: "blob".to_owned(),
                    sha: blob_sha,
                    size: content.len() as u64,
                });
            }
        }

        let mut guard = self.state.lock().unwrap();
        if !stream_entries.is_empty() {
            let streams_tree_sha = sha1_like_hex(&stream_hash_input);
            root_entries.push(MockTreeEntry {
                path: "streams".to_owned(),
                mode: "040000".to_owned(),
                entry_type: "tree".to_owned(),
                sha: streams_tree_sha.clone(),
                size: 0,
            });
            guard.trees.insert(streams_tree_sha, stream_entries);
        }
        guard.trees.insert(sha.to_owned(), root_entries);
        guard.raw_files.insert(sha.to_owned(), files);
    }

    fn insert_pr(&self, number: u64, base_branch: &str, base_sha: &str, head_sha: &str) {
        self.state.lock().unwrap().prs.insert(
            number,
            MockPrRecord {
                number,
                base_branch: base_branch.to_owned(),
                base_sha: base_sha.to_owned(),
                head_sha: head_sha.to_owned(),
            },
        );
    }

    fn latest_status_for(&self, sha: &str, context: &str) -> Option<RecordedCommitStatus> {
        self.state
            .lock()
            .unwrap()
            .statuses
            .iter()
            .rev()
            .find(|s| s.sha == sha && s.context == context)
            .cloned()
    }

    async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

fn handle_mock_forgejo(
    state: &Arc<Mutex<MockForgejoState>>,
    req_line: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> (&'static str, String) {
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    let mut guard = state.lock().unwrap();
    let expected_auth = format!("Bearer {}", guard.expected_bearer);
    let auth_ok = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v.as_str() == expected_auth);
    if !auth_ok {
        return (
            "401 Unauthorized",
            "{\"message\":\"unauthorized\"}".to_owned(),
        );
    }

    let Some(after_repos) = path.strip_prefix("/api/v1/repos/") else {
        return ("404 Not Found", "{}".to_owned());
    };
    let segs: Vec<&str> = after_repos.split('/').collect();
    if segs.len() < 3 {
        return ("404 Not Found", "{}".to_owned());
    }
    let rest = &segs[2..];

    match (method, rest) {
        // Board rule (SPEC.md §4.3): every board item is an open task here.
        ("GET", ["issues", _]) => (
            "200 OK",
            r#"{"state":"open","labels":[{"name":"kind/task"}],"pull_request":null}"#.to_owned(),
        ),
        ("GET", ["pulls", num_str]) => {
            let Ok(num) = num_str.parse::<u64>() else {
                return ("400 Bad Request", "{}".to_owned());
            };
            let Some(pr) = guard.prs.get(&num) else {
                return ("404 Not Found", "{}".to_owned());
            };
            (
                "200 OK",
                json!({
                    "number": pr.number,
                    "base": { "ref": pr.base_branch, "sha": pr.base_sha },
                    "head": { "ref": format!("pr-{}", pr.number), "sha": pr.head_sha },
                    "merge_base": pr.base_sha
                })
                .to_string(),
            )
        }
        ("GET", ["git", "trees", sha]) => {
            let Some(entries) = guard.trees.get(*sha) else {
                return ("404 Not Found", "{}".to_owned());
            };
            let tree: Vec<Value> = entries
                .iter()
                .map(|e| {
                    json!({
                        "path": e.path,
                        "mode": e.mode,
                        "type": e.entry_type,
                        "sha": e.sha,
                        "size": e.size
                    })
                })
                .collect();
            (
                "200 OK",
                json!({ "tree": tree, "truncated": false }).to_string(),
            )
        }
        ("GET", ["raw", file_segs @ ..]) => {
            let repo_path = file_segs.join("/");
            let ref_sha = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("ref="))
                .unwrap_or("");
            let Some(content) = guard
                .raw_files
                .get(ref_sha)
                .and_then(|files| files.get(&repo_path))
            else {
                return ("404 Not Found", "{}".to_owned());
            };
            ("200 OK", content.clone())
        }
        ("POST", ["statuses", sha]) => {
            let Ok(val) = serde_json::from_slice::<Value>(body) else {
                return ("400 Bad Request", "{}".to_owned());
            };
            guard.statuses.push(RecordedCommitStatus {
                sha: (*sha).to_owned(),
                context: val["context"].as_str().unwrap_or("").to_owned(),
                state: val["state"].as_str().unwrap_or("").to_owned(),
                description: val["description"].as_str().unwrap_or("").to_owned(),
            });
            ("201 Created", "{\"ok\":true}".to_owned())
        }
        _ => ("404 Not Found", "{}".to_owned()),
    }
}

// ===========================================================================
// 4. Minimal Loopback TLS 1.3 SPIFFE mTLS Mock Kernel Server (Gate + K4 stream-open)
// ===========================================================================

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 5);
    out.push(tag);
    let len = value.len();
    if len < 128 {
        out.push(u8::try_from(len).unwrap());
    } else if len <= 0xff {
        out.push(0x81);
        out.push(u8::try_from(len).unwrap());
    } else {
        out.push(0x82);
        out.push(u8::try_from(len >> 8).unwrap());
        out.push(u8::try_from(len & 0xff).unwrap());
    }
    out.extend_from_slice(value);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut inner = Vec::new();
    for p in parts {
        inner.extend_from_slice(p);
    }
    der_tlv(0x30, &inner)
}

fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_bytes)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(bytes.len() + 1);
    v.push(0x00);
    v.extend_from_slice(bytes);
    der_tlv(0x03, &v)
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    let attr = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0C, cn.as_bytes())]);
    der_seq(&[der_tlv(0x31, &attr)])
}

fn der_extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut parts = vec![der_oid(oid)];
    if critical {
        parts.push(der_tlv(0x01, &[0xFF]));
    }
    parts.push(der_tlv(0x04, value));
    der_seq(&parts)
}

fn sign_x509_v3_ed25519(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    subject_pubkey: &[u8],
    extensions: &[Vec<u8>],
    signer: &Ed25519KeyPair,
) -> Vec<u8> {
    let alg = der_seq(&[der_oid(&[0x2B, 0x65, 0x70])]);
    let validity = der_seq(&[
        der_tlv(0x17, concat!("200101", "000000Z").as_bytes()),
        der_tlv(0x17, concat!("350101", "000000Z").as_bytes()),
    ]);
    let tbs = der_seq(&[
        der_tlv(0xA0, &der_tlv(0x02, &[2])),
        der_tlv(0x02, &[serial]),
        alg.clone(),
        der_cn_name(issuer_cn),
        validity,
        der_cn_name(subject_cn),
        der_seq(&[alg.clone(), der_bit_string(subject_pubkey)]),
        der_tlv(0xA3, &der_seq(extensions)),
    ]);
    let sig = signer.sign(&tbs);
    der_seq(&[tbs, alg, der_bit_string(sig.as_ref())])
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64_std_encode(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(core::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

struct TestSpiffePki {
    ca_cert_pem: String,
    server_cert_pem: String,
    server_key_pem: String,
    client_cert_pem: String,
    client_key_pem: String,
}

impl TestSpiffePki {
    fn generate(ca_cn: &str, server_spiffe_id: &str, client_spiffe_id: &str) -> Self {
        let rng = SystemRandom::new();
        let ca_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ca_kp = Ed25519KeyPair::from_pkcs8(ca_pkcs8.as_ref()).unwrap();

        let ca_bc = der_extension(
            &[0x55, 0x1D, 0x13],
            true,
            &der_seq(&[der_tlv(0x01, &[0xFF])]),
        );
        let ca_ku = der_extension(&[0x55, 0x1D, 0x0F], true, &[0x03, 0x02, 0x01, 0x06]);
        let ca_der = sign_x509_v3_ed25519(
            1,
            ca_cn,
            ca_cn,
            ca_kp.public_key().as_ref(),
            &[ca_bc, ca_ku],
            &ca_kp,
        );

        let issue = |serial: u8, cn: &str, spiffe_id: &str, is_server: bool| {
            let leaf_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            let leaf_kp = Ed25519KeyPair::from_pkcs8(leaf_pkcs8.as_ref()).unwrap();
            let bc = der_extension(&[0x55, 0x1D, 0x13], true, &der_seq(&[]));
            let ku = der_extension(&[0x55, 0x1D, 0x0F], true, &[0x03, 0x02, 0x07, 0x80]);
            let eku_oid = if is_server {
                vec![0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]
            } else {
                vec![0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]
            };
            let eku = der_extension(&[0x55, 0x1D, 0x25], false, &der_seq(&[der_oid(&eku_oid)]));
            let san = der_extension(
                &[0x55, 0x1D, 0x11],
                false,
                &der_seq(&[der_tlv(0x86, spiffe_id.as_bytes())]),
            );
            let cert_der = sign_x509_v3_ed25519(
                serial,
                ca_cn,
                cn,
                leaf_kp.public_key().as_ref(),
                &[bc, ku, eku, san],
                &ca_kp,
            );
            (cert_der, leaf_pkcs8.as_ref().to_vec())
        };

        let (server_cert_der, server_key_pkcs8) = issue(2, "kernel-server", server_spiffe_id, true);
        let (client_cert_der, client_key_pkcs8) =
            issue(3, "workspace-controller", client_spiffe_id, false);
        let key_label = ["PRI", "VATE", " KEY"].concat();

        Self {
            ca_cert_pem: encode_pem("CERTIFICATE", &ca_der),
            server_cert_pem: encode_pem("CERTIFICATE", &server_cert_der),
            server_key_pem: encode_pem(&key_label, &server_key_pkcs8),
            client_cert_pem: encode_pem("CERTIFICATE", &client_cert_der),
            client_key_pem: encode_pem(&key_label, &client_key_pkcs8),
        }
    }

    fn write_client_files(&self, dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let svid_cert = dir.join("svid.pem");
        let svid_key = dir.join("svid.key");
        let bundle = dir.join("bundle.pem");
        fs::write(&svid_cert, &self.client_cert_pem).unwrap();
        fs::write(&svid_key, &self.client_key_pem).unwrap();
        fs::write(&bundle, &self.ca_cert_pem).unwrap();
        (svid_cert, svid_key, bundle)
    }

    fn build_server_config(&self) -> Arc<ServerConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let ca_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(self.ca_cert_pem.as_bytes())
                .map(Result::unwrap)
                .collect();
        let mut roots = RootCertStore::empty();
        let (added, _) = roots.add_parsable_certificates(ca_certs);
        assert_eq!(added, 1);

        let client_verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .unwrap();
        let server_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(self.server_cert_pem.as_bytes())
                .map(Result::unwrap)
                .collect();
        let server_key = PrivateKeyDer::from_pem_slice(self.server_key_pem.as_bytes()).unwrap();

        let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(server_certs, server_key)
            .unwrap();
        Arc::new(cfg)
    }
}

async fn read_http_req_over_tls(tls: &mut AsyncTlsServerStream) -> io::Result<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = tls.read_plaintext(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let header_str = String::from_utf8(buf[..header_end].to_vec()).unwrap();
    let content_len = header_str
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = tls.read_plaintext(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    Ok((header_str, body))
}

struct MockKernelServer {
    addr: SocketAddr,
    key_list_json: String,
    gate_requests: Arc<Mutex<Vec<CodeGateRequest>>>,
    stream_open_calls: Arc<Mutex<usize>>,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MockKernelServer {
    async fn start(server_config: Arc<ServerConfig>, expected_client_spiffe_id: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let rng = SystemRandom::new();
        let pkcs8 = Arc::new(
            Ed25519KeyPair::generate_pkcs8(&rng)
                .unwrap()
                .as_ref()
                .to_vec(),
        );
        let kp_init = Ed25519KeyPair::from_pkcs8(&pkcs8).unwrap();
        let pub_arr: [u8; 32] = kp_init.public_key().as_ref().try_into().unwrap();
        let pub_hex = encode_lowercase_hex(&pub_arr);
        let key_list_json = json!({
            "keys": [
                {
                    "id": "mock-gate-1",
                    "scheme": "ed25519",
                    "public": pub_hex,
                    "kinds": ["gate"],
                    "from": "2020-01-01T00:00:00Z"
                }
            ]
        })
        .to_string();
        let _ = CellKeyList::from_json_bytes(key_list_json.as_bytes()).unwrap();

        let gate_requests = Arc::new(Mutex::new(Vec::<CodeGateRequest>::new()));
        let stream_open_calls = Arc::new(Mutex::new(0usize));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let scfg_rw = Arc::new(RwLock::new(server_config));
        let exp_id = Arc::new(expected_client_spiffe_id.to_owned());
        let gate_req_clone = Arc::clone(&gate_requests);
        let open_clone = Arc::clone(&stream_open_calls);
        let key_bytes_clone = Arc::clone(&pkcs8);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { continue; };
                        let scfg = Arc::clone(&scfg_rw.read().unwrap());
                        let expected_spiffe = Arc::clone(&exp_id);
                        let gate_rec = Arc::clone(&gate_req_clone);
                        let open_cnt = Arc::clone(&open_clone);
                        let key_bytes = Arc::clone(&key_bytes_clone);
                        tokio::spawn(async move {
                            let Ok(mut tls) = AsyncTlsServerStream::accept(tcp, scfg).await else {
                                return;
                            };
                            let client_ok = tls
                                .peer_certificates()
                                .and_then(|certs| certs.first())
                                .is_some_and(|leaf| {
                                    verify_exact_spiffe_uri_san(leaf.as_ref(), &expected_spiffe)
                                        .is_ok()
                                });
                            if !client_ok {
                                let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                                let _ = tls.write_all_plaintext(resp.as_bytes()).await;
                                tls.shutdown().await;
                                return;
                            }

                            let Ok((headers_raw, body)) = read_http_req_over_tls(&mut tls).await else {
                                return;
                            };
                            let req_line = headers_raw.lines().next().unwrap_or("");
                            let path = req_line.split_whitespace().nth(1).unwrap_or("");

                            let (status, resp_body) = if path == "/v1/stream-open" {
                                *open_cnt.lock().unwrap() += 1;
                                (
                                    "200 OK",
                                    serde_json::to_string(&StreamOpenStatus {
                                        quiesced: true,
                                        runs: Vec::new(),
                                        holds: Vec::new(),
                                        timers: Vec::new(),
                                        seq: 7,
                                    })
                                    .unwrap(),
                                )
                            } else if path == "/v1/gate" {
                                let req: CodeGateRequest = serde_json::from_slice(&body).unwrap();
                                let seq = {
                                    let mut guard = gate_rec.lock().unwrap();
                                    guard.push(req.clone());
                                    guard.len() as u64
                                };
                                let key = req.canonical_request_key(&expected_spiffe).unwrap();
                                let d = digest::digest(
                                    &digest::SHA256,
                                    format!("mock-gate-open:{key}:{seq}").as_bytes(),
                                );
                                let kp = Ed25519KeyPair::from_pkcs8(&key_bytes).unwrap();
                                let sig = kp.sign(d.as_ref());
                                (
                                    "200 OK",
                                    serde_json::to_string(&CodeGateResponse {
                                        open: true,
                                        class: 3,
                                        results: vec![GateRuleResult {
                                            rule: "code".to_owned(),
                                            outcome: "erfuellt".to_owned(),
                                            message: String::new(),
                                        }],
                                        chain: "evidenz/mock".to_owned(),
                                        chain_seq: seq,
                                        key,
                                        digest: format!(
                                            "sha256:{}",
                                            encode_lowercase_hex(d.as_ref())
                                        ),
                                        sig: encode_lowercase_hex(sig.as_ref()),
                                    })
                                    .unwrap(),
                                )
                            } else {
                                ("404 Not Found", "{}".to_owned())
                            };

                            let wire = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                                resp_body.len()
                            );
                            let _ = tls.write_all_plaintext(wire.as_bytes()).await;
                            tls.shutdown().await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            key_list_json,
            gate_requests,
            stream_open_calls,
            stop_tx,
            task,
        }
    }

    fn base_url(&self) -> String {
        format!("https://127.0.0.1:{}", self.addr.port())
    }

    fn write_key_list_file(&self, dir: &Path) -> PathBuf {
        let p = dir.join("key-list.json");
        fs::write(&p, &self.key_list_json).unwrap();
        p
    }

    fn gate_request_count(&self) -> usize {
        self.gate_requests.lock().unwrap().len()
    }

    fn stream_open_call_count(&self) -> usize {
        *self.stream_open_calls.lock().unwrap()
    }

    async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

// ===========================================================================
// 5. Thread-routed JSON log capture for lifecycle reconciler verification
// ===========================================================================

type SharedLogBuf = Arc<Mutex<Vec<u8>>>;

fn global_log_sink() -> &'static Mutex<Option<SharedLogBuf>> {
    static SINK: OnceLock<Mutex<Option<SharedLogBuf>>> = OnceLock::new();
    SINK.get_or_init(|| Mutex::new(None))
}

struct CaptureSink;

struct CaptureWriter {
    buf: Option<SharedLogBuf>,
}

impl Write for CaptureWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if let Some(ref b) = self.buf {
            b.lock().unwrap().extend_from_slice(data);
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for CaptureSink {
    type Writer = CaptureWriter;

    fn make_writer(&'a self) -> Self::Writer {
        let buf = global_log_sink().lock().unwrap().clone();
        CaptureWriter { buf }
    }
}

fn install_test_json_subscriber() {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        let subscriber = build_json_subscriber(LogLevel::Info, CaptureSink);
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
}

fn build_test_identity_runtime_config(
    label_prefix: &str,
    entry_domain: &str,
    kc: &MockKeycloakServer,
    sa_token_path: PathBuf,
    controller_client_id: &str,
) -> IdentityRuntimeConfig {
    let mut kc_cfg =
        KeycloakAdapterConfig::new(kc.admin_url(), kc.token_endpoint(), controller_client_id)
            .allow_loopback_http_for_tests();
    kc_cfg.sa_token_path = sa_token_path;
    let rec_cfg = IdentityReconcilerConfig::new(entry_domain).unwrap();
    IdentityRuntimeConfig::new(label_prefix, rec_cfg, kc_cfg).unwrap()
}

fn make_standalone_lifecycle_config() -> LifecycleConfig {
    LifecycleConfig::new(
        DnsLabel::parse("meridian-local", "installationName").unwrap(),
        "ws.meridian.example.org",
        DnsLabel::parse("delivery-local", "deliveryNamespace").unwrap(),
        10,
        Duration::from_secs(5),
        Duration::from_secs(1),
    )
    .unwrap()
    .with_spire_enabled(false)
}

fn make_kernel_lifecycle_config() -> LifecycleConfig {
    LifecycleConfig::new(
        DnsLabel::parse("nordwerk-eu", "installationName").unwrap(),
        "ws.nordwerk.example.org",
        DnsLabel::parse("argocd-sys", "deliveryNamespace").unwrap(),
        10,
        Duration::from_secs(5),
        Duration::from_secs(1),
    )
    .unwrap()
    .with_gateway_namespace(Some(
        DnsLabel::parse("edge-gw", "gatewayNamespace").unwrap(),
    ))
}

// ===========================================================================
// Test 1: KubeDetachedPruneInspector parent Application exclusion & detections
// ===========================================================================

#[tokio::test]
async fn kube_detached_prune_inspector_excludes_parent_app_only_and_catches_root_stray_and_appproject()
 {
    let k8s = MockK8sServer::start().await;
    let cfg = make_standalone_lifecycle_config();
    let stream = StreamName::parse("atelier").unwrap();
    let stream_ns = stream.namespace();
    let delivery_ns = cfg.delivery_namespace().as_str();
    let stream_labels = BTreeMap::from([(cfg.stream_label_key(), stream.as_str().to_owned())]);

    k8s.upsert_stream_namespace(&cfg, stream.as_str(), Lifecycle::Detached);

    // Parent ApplicationSet-managed `Application/stream-atelier` carrying this installation's
    // labels, host destination (`https://kubernetes.default.svc` / `stream-atelier`), host
    // AppProject (`workspace-host`), and zero cascading finalizer MUST remain present while
    // `streams/atelier.yaml` still exists and MUST NOT block deletion!
    k8s.upsert_applicationset_parent_app(&cfg, stream.as_str());

    let client = k8s.kube_client();
    let discovery = KubeLifecycleStreamDiscovery::new(client.clone(), cfg.clone());

    // Without identity checker: `remaining_objects` is empty, while `unverified_checks` stays
    // fail-closed (`["identity-issuer-registration"]`).
    let unwired_inspector = KubeDetachedPruneInspector::new(client.clone(), cfg.clone());
    let unwired_report = DetachedPruneReporter::new(discovery.clone(), unwired_inspector)
        .report_stream(&stream)
        .await
        .unwrap()
        .unwrap();
    assert!(
        unwired_report.remaining_objects.is_empty(),
        "parent Application/stream-<name> must NOT be reported in remaining_objects: {:?}",
        unwired_report.remaining_objects
    );
    assert_eq!(
        unwired_report.unverified_checks,
        vec![UNVERIFIED_CHECK_IDENTITY_REGISTRATION.to_owned()]
    );
    assert!(!unwired_report.ready_for_deletion);

    // With a clean identity checker attached: `ready_for_deletion` becomes `true` even though
    // `Application/stream-atelier` is still alive in `delivery-local`!
    let clean_identity_checker: workspace_controller::lifecycle::IdentityPruneCheckFn =
        Arc::new(|_s| Box::pin(async { Ok(None) }));
    let wired_inspector = KubeDetachedPruneInspector::new(client.clone(), cfg.clone())
        .with_identity_checker(clean_identity_checker);
    let wired_reporter = DetachedPruneReporter::new(discovery, wired_inspector);

    let ready_report = wired_reporter
        .report_stream(&stream)
        .await
        .unwrap()
        .unwrap();
    assert!(ready_report.remaining_objects.is_empty());
    assert!(ready_report.unverified_checks.is_empty());
    assert!(ready_report.ready_for_deletion);

    // 1. Labeled delivery root Application (`stream-atelier-root`) MUST be detected and block deletion.
    k8s.upsert_delivery_application(delivery_ns, "stream-atelier-root", stream_labels.clone());
    let root_labeled = wired_reporter
        .report_stream(&stream)
        .await
        .unwrap()
        .unwrap();
    assert!(!root_labeled.ready_for_deletion);
    assert_eq!(
        root_labeled.remaining_objects,
        vec![ObjectRef::namespaced(
            "Application",
            delivery_ns,
            "stream-atelier-root"
        )]
    );

    // 2. Unlabeled delivery root Application (`stream-atelier-root`) MUST STILL be detected by
    //    deterministic candidate name!
    k8s.upsert_delivery_application(delivery_ns, "stream-atelier-root", BTreeMap::new());
    let root_unlabeled = wired_reporter
        .report_stream(&stream)
        .await
        .unwrap()
        .unwrap();
    assert!(!root_unlabeled.ready_for_deletion);
    assert_eq!(
        root_unlabeled.remaining_objects,
        vec![ObjectRef::namespaced(
            "Application",
            delivery_ns,
            "stream-atelier-root"
        )]
    );
    k8s.remove(
        "/apis/argoproj.io/v1alpha1",
        "applications",
        Some(delivery_ns),
        "stream-atelier-root",
    );

    // 3. Any stray Stream-labeled Application (e.g. `stream-atelier-extra`) MUST be detected!
    k8s.upsert_delivery_application(delivery_ns, "stream-atelier-extra", stream_labels.clone());
    let stray_app = wired_reporter
        .report_stream(&stream)
        .await
        .unwrap()
        .unwrap();
    assert!(!stray_app.ready_for_deletion);
    assert_eq!(
        stray_app.remaining_objects,
        vec![ObjectRef::namespaced(
            "Application",
            delivery_ns,
            "stream-atelier-extra"
        )]
    );
    k8s.remove(
        "/apis/argoproj.io/v1alpha1",
        "applications",
        Some(delivery_ns),
        "stream-atelier-extra",
    );

    // 4. `AppProject/stream-atelier` (both labeled and unlabeled) MUST STILL be detected!
    k8s.upsert_delivery_appproject(delivery_ns, &stream_ns, stream_labels.clone());
    let proj_labeled = wired_reporter
        .report_stream(&stream)
        .await
        .unwrap()
        .unwrap();
    assert!(!proj_labeled.ready_for_deletion);
    assert_eq!(
        proj_labeled.remaining_objects,
        vec![ObjectRef::namespaced("AppProject", delivery_ns, &stream_ns)]
    );

    k8s.upsert_delivery_appproject(delivery_ns, &stream_ns, BTreeMap::new());
    let proj_unlabeled = wired_reporter
        .report_stream(&stream)
        .await
        .unwrap()
        .unwrap();
    assert!(!proj_unlabeled.ready_for_deletion);
    assert_eq!(
        proj_unlabeled.remaining_objects,
        vec![ObjectRef::namespaced("AppProject", delivery_ns, &stream_ns)]
    );
    k8s.remove(
        "/apis/argoproj.io/v1alpha1",
        "appprojects",
        Some(delivery_ns),
        &stream_ns,
    );

    // 5. Defense-in-depth (M2): a parent `Application/stream-atelier` that carries Argo CD's
    //    cascading deletion finalizer (`W37`), targets the virtual cluster / Stream AppProject, or
    //    carries a foreign installation label MUST NOT be excluded (fails closed!).
    let parent_labels = BTreeMap::from([
        (cfg.stream_label_key(), stream.as_str().to_owned()),
        (
            cfg.installation_label_key(),
            cfg.installation_name().as_str().to_owned(),
        ),
    ]);
    k8s.upsert_delivery_application_full(
        delivery_ns,
        &stream_ns,
        parent_labels.clone(),
        vec!["resources-finalizer.argocd.argoproj.io".to_owned()],
        Some(json!({
            "project": "workspace-host",
            "destination": {
                "server": "https://kubernetes.default.svc",
                "namespace": stream_ns
            }
        })),
    );
    let with_finalizer = wired_reporter
        .report_stream(&stream)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !with_finalizer.ready_for_deletion,
        "parent Application with cascading deletion finalizer must block deletion (W37)"
    );
    assert_eq!(
        with_finalizer.remaining_objects,
        vec![ObjectRef::namespaced(
            "Application",
            delivery_ns,
            &stream_ns
        )]
    );

    k8s.upsert_delivery_application_full(
        delivery_ns,
        &stream_ns,
        parent_labels,
        Vec::new(),
        Some(json!({
            "project": stream_ns,
            "destination": {
                "server": "https://vc-atelier.stream-atelier.svc:443",
                "namespace": "default"
            }
        })),
    );
    let targeting_vcluster = wired_reporter
        .report_stream(&stream)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !targeting_vcluster.ready_for_deletion,
        "Application targeting virtual cluster must not be excluded as parent Application"
    );
    assert_eq!(
        targeting_vcluster.remaining_objects,
        vec![ObjectRef::namespaced(
            "Application",
            delivery_ns,
            &stream_ns
        )]
    );

    k8s.upsert_delivery_application_full(
        delivery_ns,
        &stream_ns,
        BTreeMap::from([
            (cfg.stream_label_key(), stream.as_str().to_owned()),
            (cfg.installation_label_key(), "foreign-install".to_owned()),
        ]),
        Vec::new(),
        Some(json!({
            "project": "workspace-host",
            "destination": {
                "server": "https://kubernetes.default.svc",
                "namespace": stream_ns
            }
        })),
    );
    // Restore valid stream parent app and verify M7/M8 gateway parent `Application/gateway-stream-<name>`:
    // - In standalone mode (`wired_reporter`, no gateway namespace), it is refused fail-closed.
    // - In kernel-integrated mode (`gw_reporter`, `gateway_namespace = gw-local`), a valid
    //   `Application/gateway-stream-<name>` (`project: workspace-gateway`, dest `gw-local`, zero
    //   cascading finalizer) is accepted while detached, whereas carrying a cascading finalizer
    //   fails closed!
    let gw_ns = "gw-local";
    let gw_cfg = cfg
        .clone()
        .with_gateway_namespace(Some(DnsLabel::parse(gw_ns, "gatewayNamespace").unwrap()));
    let gw_clean_id: workspace_controller::lifecycle::IdentityPruneCheckFn =
        Arc::new(|_s| Box::pin(async { Ok(None) }));
    let gw_reporter = DetachedPruneReporter::new(
        KubeLifecycleStreamDiscovery::new(client.clone(), gw_cfg.clone()),
        KubeDetachedPruneInspector::new(client.clone(), gw_cfg).with_identity_checker(gw_clean_id),
    );
    let gw_app_name = format!("gateway-stream-{}", stream.as_str());
    let gw_parent_labels = BTreeMap::from([
        (cfg.stream_label_key(), stream.as_str().to_owned()),
        (
            cfg.installation_label_key(),
            cfg.installation_name().as_str().to_owned(),
        ),
    ]);
    k8s.upsert_applicationset_parent_app(&cfg, stream.as_str());
    k8s.upsert_delivery_application_full(
        delivery_ns,
        &gw_app_name,
        gw_parent_labels.clone(),
        Vec::new(),
        Some(json!({
            "project": "workspace-gateway",
            "destination": {
                "server": "https://kubernetes.default.svc",
                "namespace": gw_ns
            }
        })),
    );
    let standalone_rejects_gw = wired_reporter
        .report_stream(&stream)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !standalone_rejects_gw.ready_for_deletion,
        "standalone mode without gateway_resources must not skip gateway-stream-<name>"
    );
    let with_gw_parent = gw_reporter.report_stream(&stream).await.unwrap().unwrap();
    assert!(
        with_gw_parent.ready_for_deletion,
        "valid gateway parent Application/gateway-stream-<name> must NOT block detached deletion (M7): {:?}",
        with_gw_parent.remaining_objects
    );

    k8s.upsert_delivery_application_full(
        delivery_ns,
        &gw_app_name,
        gw_parent_labels.clone(),
        vec!["resources-finalizer.argocd.argoproj.io".to_owned()],
        Some(json!({
            "project": "workspace-gateway",
            "destination": {
                "server": "https://kubernetes.default.svc",
                "namespace": gw_ns
            }
        })),
    );
    let gw_parent_finalizer = gw_reporter.report_stream(&stream).await.unwrap().unwrap();
    assert!(
        !gw_parent_finalizer.ready_for_deletion,
        "gateway parent Application carrying cascading finalizer must block deletion"
    );
    k8s.remove(
        "/apis/argoproj.io/v1alpha1",
        "applications",
        Some(delivery_ns),
        &gw_app_name,
    );
    // Re-insert foreign-install stream parent app expected by the assertion immediately below.
    k8s.upsert_delivery_application_full(
        delivery_ns,
        &stream_ns,
        BTreeMap::from([
            (cfg.stream_label_key(), stream.as_str().to_owned()),
            (cfg.installation_label_key(), "foreign-install".to_owned()),
        ]),
        Vec::new(),
        Some(json!({
            "project": "workspace-host",
            "destination": {
                "server": "https://kubernetes.default.svc",
                "namespace": stream_ns
            }
        })),
    );
    let foreign_inst = wired_reporter
        .report_stream(&stream)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !foreign_inst.ready_for_deletion,
        "Application with foreign installation label must not be excluded"
    );
    assert_eq!(
        foreign_inst.remaining_objects,
        vec![ObjectRef::namespaced(
            "Application",
            delivery_ns,
            &stream_ns
        )]
    );

    k8s.shutdown().await;
}

// ===========================================================================
// Test 2: build_keycloak_identity_prune_checker (all 3 objects, §10.4, faults)
// ===========================================================================

#[tokio::test]
async fn keycloak_identity_prune_checker_checks_all_three_registrations_cross_install_and_fails_closed()
 {
    let tmp = TempDirGuard::new("ws6-prune-checker");
    let sa_jwt_secret = make_synthetic_jwt("system:serviceaccount:ws-ctrl:ws-controller", "sa-1");
    let sa_token_path = tmp.path().join("controller-jwt");
    fs::write(&sa_token_path, &sa_jwt_secret).unwrap();

    let bearer_secret = "synthetic-kc-admin-bearer-secret-998877";
    let kc = MockKeycloakServer::start("meridian", bearer_secret).await;
    let id_cfg = build_test_identity_runtime_config(
        "ws.meridian.example.org",
        "streams.meridian.example.org",
        &kc,
        sa_token_path,
        "meridian-ws-controller",
    );
    let checker = build_keycloak_identity_prune_checker(&id_cfg).unwrap();

    let k8s = MockK8sServer::start().await;
    let lc_cfg = make_standalone_lifecycle_config();
    let stream = StreamName::parse("atelier").unwrap();
    let own_issuer = "https://sa.atelier.streams.meridian.example.org";
    k8s.upsert_stream_namespace(&lc_cfg, "atelier", Lifecycle::Detached);
    k8s.upsert_applicationset_parent_app(&lc_cfg, "atelier");

    let inspector = KubeDetachedPruneInspector::new(k8s.kube_client(), lc_cfg.clone())
        .with_identity_checker(Arc::clone(&checker));
    let reporter = DetachedPruneReporter::new(
        KubeLifecycleStreamDiscovery::new(k8s.kube_client(), lc_cfg),
        inspector,
    );

    // 1. Only IdP exists -> blocks deletion.
    kc.clear_registrations();
    kc.insert_owned_idp("atelier", own_issuer);
    assert_eq!(
        checker(stream.clone()).await.unwrap(),
        Some(ObjectRef::cluster("IdentityRegistration", "stream-atelier"))
    );
    let rep_idp = reporter.report_stream(&stream).await.unwrap().unwrap();
    assert!(!rep_idp.ready_for_deletion);
    assert!(rep_idp.unverified_checks.is_empty());
    assert_eq!(
        rep_idp.remaining_objects,
        vec![ObjectRef::cluster("IdentityRegistration", "stream-atelier")]
    );

    // 2. Only workload client exists -> blocks deletion.
    kc.clear_registrations();
    kc.insert_owned_workload_client("atelier", own_issuer);
    assert_eq!(
        checker(stream.clone()).await.unwrap(),
        Some(ObjectRef::cluster("IdentityRegistration", "stream-atelier"))
    );
    assert!(
        !reporter
            .report_stream(&stream)
            .await
            .unwrap()
            .unwrap()
            .ready_for_deletion
    );

    // 3. Only `-login` PKCE client exists -> blocks deletion with distinct `-login` identifier (L2).
    kc.clear_registrations();
    kc.insert_owned_login_client("atelier", own_issuer);
    assert_eq!(
        checker(stream.clone()).await.unwrap(),
        Some(ObjectRef::cluster(
            "IdentityRegistration",
            "stream-atelier-login"
        ))
    );
    let rep_login = reporter.report_stream(&stream).await.unwrap().unwrap();
    assert!(!rep_login.ready_for_deletion);
    assert_eq!(
        rep_login.remaining_objects,
        vec![ObjectRef::cluster(
            "IdentityRegistration",
            "stream-atelier-login"
        )]
    );

    // 3a. Only `-kernel` RFC 8693 token-exchange client exists (W5) -> blocks deletion with
    //     distinct `-kernel` identifier!
    kc.clear_registrations();
    kc.insert_owned_kernel_exchange_client("atelier", own_issuer);
    assert_eq!(
        checker(stream.clone()).await.unwrap(),
        Some(ObjectRef::cluster(
            "IdentityRegistration",
            "stream-atelier-kernel"
        ))
    );
    let rep_kernel = reporter.report_stream(&stream).await.unwrap().unwrap();
    assert!(!rep_kernel.ready_for_deletion);
    assert_eq!(
        rep_kernel.remaining_objects,
        vec![ObjectRef::cluster(
            "IdentityRegistration",
            "stream-atelier-kernel"
        )]
    );

    // 3b. Drifted/tampered ownership markers on THIS installation's live issuer (M1) MUST fail
    //     closed with `ErrorClass::Invalid` (`identity-ownership-conflict`), NEVER return `Ok(None)`!
    kc.clear_registrations();
    kc.insert_drifted_idp("atelier", own_issuer);
    let drift_idp_err = checker(stream.clone()).await.unwrap_err();
    assert_eq!(drift_idp_err.code(), "lifecycle-identity-check-failed");
    assert_eq!(drift_idp_err.class(), ErrorClass::Invalid);
    assert!(
        drift_idp_err
            .to_string()
            .contains("identity-ownership-conflict")
    );
    assert!(reporter.report_stream(&stream).await.is_err());

    kc.clear_registrations();
    kc.insert_drifted_workload_client("atelier", own_issuer);
    let drift_wl_err = checker(stream.clone()).await.unwrap_err();
    assert_eq!(drift_wl_err.class(), ErrorClass::Invalid);
    assert!(
        drift_wl_err
            .to_string()
            .contains("identity-ownership-conflict")
    );

    kc.clear_registrations();
    kc.insert_drifted_login_client("atelier", own_issuer);
    let drift_login_err = checker(stream.clone()).await.unwrap_err();
    assert_eq!(drift_login_err.class(), ErrorClass::Invalid);
    assert!(
        drift_login_err
            .to_string()
            .contains("identity-ownership-conflict")
    );

    kc.clear_registrations();
    kc.insert_drifted_kernel_exchange_client("atelier", own_issuer);
    let drift_kernel_err = checker(stream.clone()).await.unwrap_err();
    assert_eq!(drift_kernel_err.class(), ErrorClass::Invalid);
    assert!(
        drift_kernel_err
            .to_string()
            .contains("identity-ownership-conflict")
    );

    // 4. Cross-installation realm sharing (SPEC.md §10.4): another installation's issuer owns all 4
    //    same-named objects in the shared realm -> MUST return Ok(None) and ready_for_deletion: true!
    kc.clear_registrations();
    let foreign_issuer = "https://sa.atelier.streams.other-install.example.org";
    kc.insert_owned_idp("atelier", foreign_issuer);
    kc.insert_owned_workload_client("atelier", foreign_issuer);
    kc.insert_owned_login_client("atelier", foreign_issuer);
    kc.insert_owned_kernel_exchange_client("atelier", foreign_issuer);
    assert_eq!(checker(stream.clone()).await.unwrap(), None);
    let rep_foreign = reporter.report_stream(&stream).await.unwrap().unwrap();
    assert!(rep_foreign.ready_for_deletion);
    assert!(rep_foreign.remaining_objects.is_empty());
    assert!(rep_foreign.unverified_checks.is_empty());

    // 5. All 3 completely absent -> Ok(None) and ready_for_deletion: true.
    kc.clear_registrations();
    assert_eq!(checker(stream.clone()).await.unwrap(), None);
    let rep_clean = reporter.report_stream(&stream).await.unwrap().unwrap();
    assert!(rep_clean.ready_for_deletion);
    assert!(rep_clean.remaining_objects.is_empty());
    assert!(rep_clean.unverified_checks.is_empty());

    // 6. Keycloak Admin API returns 500 -> fails closed with ErrorClass::Unavailable, zero secrets.
    kc.set_admin_fault(Some(500));
    let err_500 = checker(stream.clone()).await.unwrap_err();
    assert_eq!(err_500.code(), "lifecycle-identity-check-failed");
    assert_eq!(err_500.class(), ErrorClass::Unavailable);
    assert!(matches!(
        err_500,
        LifecycleError::IdentityCheckFailed {
            status_code: Some(500),
            ..
        }
    ));
    let err_500_text = err_500.to_string();
    assert!(!err_500_text.contains(bearer_secret));
    assert!(!err_500_text.contains(&sa_jwt_secret));
    assert!(reporter.report_stream(&stream).await.is_err());

    // 7. Keycloak Admin API returns 403 -> fails closed with ErrorClass::Invalid, zero secrets.
    kc.set_admin_fault(Some(403));
    let err_403 = checker(stream.clone()).await.unwrap_err();
    assert_eq!(err_403.code(), "lifecycle-identity-check-failed");
    assert_eq!(err_403.class(), ErrorClass::Invalid);
    assert!(matches!(
        err_403,
        LifecycleError::IdentityCheckFailed {
            status_code: Some(403),
            ..
        }
    ));
    assert!(!err_403.to_string().contains(bearer_secret));
    kc.set_admin_fault(None);

    // 8. Token endpoint returns 401 on fresh checker -> fails closed with ErrorClass::Invalid.
    kc.set_token_fault(Some(401));
    let fresh_checker = build_keycloak_identity_prune_checker(&id_cfg).unwrap();
    let err_401 = fresh_checker(stream.clone()).await.unwrap_err();
    assert_eq!(err_401.code(), "lifecycle-identity-check-failed");
    assert_eq!(err_401.class(), ErrorClass::Invalid);
    assert!(matches!(
        err_401,
        LifecycleError::IdentityCheckFailed {
            status_code: Some(401),
            ..
        }
    ));
    let err_401_text = err_401.to_string();
    assert!(!err_401_text.contains(&sa_jwt_secret));
    assert!(!err_401_text.contains(bearer_secret));
    kc.set_token_fault(None);

    // 8b. Admin API 401 on rotated/expired cached bearer token triggers single refresh and succeeds;
    //     persistent 401 fails closed with ErrorClass::Invalid (L1/L3).
    let rotated_bearer = "synthetic-kc-admin-bearer-rotated-445566";
    let exchanges_before = kc.token_exchange_count();
    kc.rotate_issued_bearer(rotated_bearer);
    assert_eq!(checker(stream.clone()).await.unwrap(), None);
    assert_eq!(
        kc.token_exchange_count(),
        exchanges_before + 1,
        "401 on stale cached bearer token must refresh once and succeed"
    );
    kc.set_admin_fault(Some(401));
    let err_double_401 = checker(stream.clone()).await.unwrap_err();
    assert_eq!(err_double_401.code(), "lifecycle-identity-check-failed");
    assert_eq!(err_double_401.class(), ErrorClass::Invalid);
    assert!(!err_double_401.to_string().contains(rotated_bearer));
    kc.set_admin_fault(None);

    // 8c. Missing projected SA token file fails closed with ErrorClass::Unavailable (L3).
    let missing_sa_cfg = build_test_identity_runtime_config(
        "ws.meridian.example.org",
        "streams.meridian.example.org",
        &kc,
        tmp.path().join("nonexistent-controller-jwt"),
        "meridian-ws-controller",
    );
    let missing_sa_checker = build_keycloak_identity_prune_checker(&missing_sa_cfg).unwrap();
    let err_missing_sa = missing_sa_checker(stream.clone()).await.unwrap_err();
    assert_eq!(err_missing_sa.code(), "lifecycle-identity-check-failed");
    assert_eq!(err_missing_sa.class(), ErrorClass::Unavailable);
    assert!(
        err_missing_sa
            .to_string()
            .contains("identity-projected-token-unavailable")
    );

    // 8d. Eager startup validation rejects plain `http://` identity endpoints without test opt-in.
    let insecure_kc = KeycloakAdapterConfig::new(
        kc.admin_url(),
        kc.token_endpoint(),
        "meridian-ws-controller",
    );
    assert!(
        IdentityRuntimeConfig::new(
            "ws.meridian.example.org",
            IdentityReconcilerConfig::new("streams.meridian.example.org").unwrap(),
            insecure_kc,
        )
        .is_err(),
        "plain http:// identity endpoint must fail closed at configuration time"
    );

    // 9. Keycloak unreachable -> fails closed with ErrorClass::Unavailable.
    kc.shutdown().await;
    let err_down = checker(stream.clone()).await.unwrap_err();
    assert_eq!(err_down.code(), "lifecycle-identity-check-failed");
    assert_eq!(err_down.class(), ErrorClass::Unavailable);
    assert!(!err_down.to_string().contains(bearer_secret));
    assert!(!err_down.to_string().contains(rotated_bearer));
    assert!(!err_down.to_string().contains(&sa_jwt_secret));

    k8s.shutdown().await;
}

// ===========================================================================
// Test 3: Full E2E Standalone Detach -> Tombstone via REAL start_git_gate_webhook_server
// ===========================================================================

#[tokio::test]
async fn e2e_standalone_detach_to_tombstone_through_real_webhook_server_and_live_inspectors() {
    let tmp = TempDirGuard::new("e2e-standalone-tombstone");
    let git_token = "synthetic-standalone-forgejo-token-1234";
    let git_token_file = tmp.path().join("git-token");
    fs::write(&git_token_file, git_token).unwrap();

    let sa_jwt = make_synthetic_jwt("system:serviceaccount:ws-ctrl-local:ws-controller-sa", "s1");
    let sa_token_path = tmp.path().join("controller-jwt");
    fs::write(&sa_token_path, &sa_jwt).unwrap();

    let webhook_secret = b"synthetic-standalone-webhook-hmac-secret".to_vec();

    let git_srv = MockForgejoServer::start(git_token).await;
    let k8s = MockK8sServer::start().await;
    let kc = MockKeycloakServer::start("meridian", "synthetic-kc-admin-bearer-standalone").await;

    let lc_cfg = make_standalone_lifecycle_config();
    let id_cfg = build_test_identity_runtime_config(
        "ws.meridian.example.org",
        "streams.meridian.example.org",
        &kc,
        sa_token_path,
        "meridian-ws-controller",
    );
    let identity_checker = build_keycloak_identity_prune_checker(&id_cfg).unwrap();

    // Seed cluster state: `atelier` starts `active`, with parent App + root App + AppProject + Keycloak.
    let stream_labels = BTreeMap::from([(lc_cfg.stream_label_key(), "atelier".to_owned())]);
    let own_issuer = "https://sa.atelier.streams.meridian.example.org";
    k8s.upsert_stream_namespace(&lc_cfg, "atelier", Lifecycle::Active);
    k8s.upsert_applicationset_parent_app(&lc_cfg, "atelier");
    k8s.upsert_delivery_application(
        "delivery-local",
        "stream-atelier-root",
        stream_labels.clone(),
    );
    k8s.upsert_delivery_appproject("delivery-local", "stream-atelier", stream_labels.clone());
    kc.insert_owned_idp("atelier", own_issuer);
    kc.insert_owned_workload_client("atelier", own_issuer);
    kc.insert_owned_login_client("atelier", own_issuer);

    // Build declaration commit trees for standalone `fixtures/standalone` (`atelier`: active -> detached -> tombstoned).
    let base_active = load_fixture_commit_files("standalone");
    let mut detached_tree = base_active.clone();
    let atelier_detached = detached_tree.get("streams/atelier.yaml").unwrap().replacen(
        "lifecycle: active",
        "lifecycle: detached",
        1,
    );
    detached_tree.insert("streams/atelier.yaml".to_owned(), atelier_detached);

    let mut tombstoned_tree = detached_tree.clone();
    tombstoned_tree.remove("streams/atelier.yaml");
    tombstoned_tree.insert(
        "tombstones.yaml".to_owned(),
        "schema: workspaces/v1\ntombstones:\n  - atelier\n".to_owned(),
    );

    let sha_active = "1111111111111111111111111111111111111111";
    let sha_detached = "2222222222222222222222222222222222222222";
    let sha_tombstone_1 = "3333333333333333333333333333333333333333";
    let sha_tombstone_2 = "4444444444444444444444444444444444444444";
    let sha_tombstone_3 = "5555555555555555555555555555555555555555";

    git_srv.insert_commit_tree(sha_active, base_active);
    git_srv.insert_commit_tree(sha_detached, detached_tree);
    git_srv.insert_commit_tree(sha_tombstone_1, tombstoned_tree.clone());
    git_srv.insert_commit_tree(sha_tombstone_2, tombstoned_tree.clone());
    git_srv.insert_commit_tree(sha_tombstone_3, tombstoned_tree);

    let forgejo_cfg = ForgejoConfig::new_with_options(
        &git_srv.api_url(),
        &git_srv.declaration_repo_url("meridian", "declarations"),
        StatusContext::parse("workspace").unwrap(),
        None,
        true,
        Duration::from_secs(5),
    )
    .unwrap();
    let gate_runtime_cfg = GitGateRuntimeConfig {
        webhook: WebhookServerConfig::new("127.0.0.1:0".parse().unwrap()),
        secret_source: WebhookSecretSourceConfig::Static(
            WebhookSecretSet::new(webhook_secret.clone(), None).unwrap(),
        ),
        forgejo: forgejo_cfg.clone(),
        token_source: GitTokenSourceConfig::TokenFile(git_token_file.clone()),
        kernel_gate: None,
        validation_options: ValidationOptions::default(),
    };

    let (stop_tx, stop_rx) = watch::channel(false);
    let server = start_git_gate_webhook_server(
        gate_runtime_cfg,
        Some((k8s.kube_client(), lc_cfg.clone())),
        Some(identity_checker),
        None,
        stop_rx,
    )
    .await
    .unwrap();
    let wh_addr = server.local_addr();

    // Step 1: Detach PR (`active -> detached`) -> `workspace/check = success`.
    git_srv.insert_pr(10, "main", sha_active, sha_detached);
    let (code, body) = post_signed_webhook(
        wh_addr,
        &webhook_secret,
        br#"{"event":"pull_request","deliveryId":"sa-1","pullRequestNumber":10}"#,
    )
    .await;
    assert_eq!(code, 200, "detach webhook response: {body}");
    let status_detach = git_srv
        .latest_status_for(sha_detached, "workspace/check")
        .expect("workspace/check status for detach PR");
    assert_eq!(status_detach.state, "success");

    // Step 2: Cluster transitions to `detached`; delivery prunes `AppProject` and
    // `Application/stream-atelier-root`, while parent `Application/stream-atelier` REMAINS in
    // `delivery-local` AND Keycloak registration STILL exists -> Tombstone PR MUST fail!
    k8s.upsert_stream_namespace(&lc_cfg, "atelier", Lifecycle::Detached);
    k8s.remove(
        "/apis/argoproj.io/v1alpha1",
        "applications",
        Some("delivery-local"),
        "stream-atelier-root",
    );
    k8s.remove(
        "/apis/argoproj.io/v1alpha1",
        "appprojects",
        Some("delivery-local"),
        "stream-atelier",
    );

    git_srv.insert_pr(11, "main", sha_detached, sha_tombstone_1);
    let (code, body) = post_signed_webhook(
        wh_addr,
        &webhook_secret,
        br#"{"event":"pull_request","deliveryId":"sa-2","pullRequestNumber":11}"#,
    )
    .await;
    assert_eq!(code, 200, "tombstone blocked response: {body}");
    let status_blocked = git_srv
        .latest_status_for(sha_tombstone_1, "workspace/check")
        .expect("workspace/check status for blocked tombstone PR");
    assert_eq!(status_blocked.state, "failure");
    assert!(
        status_blocked
            .description
            .contains("detached Stream prune verification not complete"),
        "unexpected description: {}",
        status_blocked.description
    );

    // Step 3: Keycloak registration is removed while parent `Application/stream-atelier` STILL
    // exists in `delivery-local` -> Tombstone PR MUST PASS with `workspace/check = success`!
    kc.clear_registrations();
    git_srv.insert_pr(11, "main", sha_detached, sha_tombstone_2);
    let (code, body) = post_signed_webhook(
        wh_addr,
        &webhook_secret,
        br#"{"event":"pull_request","deliveryId":"sa-3","pullRequestNumber":11}"#,
    )
    .await;
    assert_eq!(code, 200, "tombstone passing response: {body}");
    let resp_val: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(resp_val["gate_open"], true);
    let status_pass = git_srv
        .latest_status_for(sha_tombstone_2, "workspace/check")
        .expect("workspace/check status for passing tombstone PR");
    assert_eq!(status_pass.state, "success");

    // Step 4: If `Application/stream-atelier-root` reappears (even unlabeled!) with Keycloak clean,
    // Tombstone PR MUST be refused (`workspace/check = failure`)!
    k8s.upsert_delivery_application("delivery-local", "stream-atelier-root", BTreeMap::new());
    git_srv.insert_pr(11, "main", sha_detached, sha_tombstone_3);
    let (code, body) = post_signed_webhook(
        wh_addr,
        &webhook_secret,
        br#"{"event":"pull_request","deliveryId":"sa-4","pullRequestNumber":11}"#,
    )
    .await;
    assert_eq!(code, 200, "tombstone re-blocked response: {body}");
    let status_reblocked = git_srv
        .latest_status_for(sha_tombstone_3, "workspace/check")
        .expect("workspace/check status when root app reappears");
    assert_eq!(status_reblocked.state, "failure");
    assert!(
        status_reblocked
            .description
            .contains("detached Stream prune verification not complete"),
        "unexpected description: {}",
        status_reblocked.description
    );

    // Step 4b: Remove `stream-atelier-root` and inject Keycloak 500 -> Tombstone PR MUST fail
    // closed with `lifecycle-identity-check-failed` and ZERO secret leakage in status description!
    k8s.remove(
        "/apis/argoproj.io/v1alpha1",
        "applications",
        Some("delivery-local"),
        "stream-atelier-root",
    );
    kc.set_admin_fault(Some(500));
    let sha_tombstone_kc_500 = "7777777777777777777777777777777777777777";
    let kc_fault_tree_files = git_srv
        .state
        .lock()
        .unwrap()
        .raw_files
        .get(sha_tombstone_2)
        .unwrap()
        .clone();
    git_srv.insert_commit_tree(sha_tombstone_kc_500, kc_fault_tree_files);
    git_srv.insert_pr(11, "main", sha_detached, sha_tombstone_kc_500);
    let (code, _) = post_signed_webhook(
        wh_addr,
        &webhook_secret,
        br#"{"event":"pull_request","deliveryId":"sa-4b","pullRequestNumber":11}"#,
    )
    .await;
    assert_eq!(code, 200);
    let status_kc_500 = git_srv
        .latest_status_for(sha_tombstone_kc_500, "workspace/check")
        .expect("workspace/check status on Keycloak 500");
    assert_eq!(status_kc_500.state, "failure");
    assert!(
        status_kc_500
            .description
            .contains("lifecycle-identity-check-failed"),
        "unexpected description: {}",
        status_kc_500.description
    );
    assert!(
        !status_kc_500
            .description
            .contains("synthetic-kc-admin-bearer-standalone")
    );
    assert!(!status_kc_500.description.contains(&sa_jwt));
    kc.set_admin_fault(None);

    // Step 5: Start a server with `identity_checker: None` (simulating `subsystems.identity == None`)
    // -> MUST still fail closed!
    let (stop_tx2, stop_rx2) = watch::channel(false);
    let unwired_server = start_git_gate_webhook_server(
        GitGateRuntimeConfig {
            webhook: WebhookServerConfig::new("127.0.0.1:0".parse().unwrap()),
            secret_source: WebhookSecretSourceConfig::Static(
                WebhookSecretSet::new(webhook_secret.clone(), None).unwrap(),
            ),
            forgejo: forgejo_cfg,
            token_source: GitTokenSourceConfig::TokenFile(git_token_file),
            kernel_gate: None,
            validation_options: ValidationOptions::default(),
        },
        Some((k8s.kube_client(), lc_cfg)),
        None,
        None,
        stop_rx2,
    )
    .await
    .unwrap();
    let sha_tombstone_unwired = "6666666666666666666666666666666666666666";
    let unwired_tree_files = git_srv
        .state
        .lock()
        .unwrap()
        .raw_files
        .get(sha_tombstone_2)
        .unwrap()
        .clone();
    git_srv.insert_commit_tree(sha_tombstone_unwired, unwired_tree_files);
    git_srv.insert_pr(12, "main", sha_detached, sha_tombstone_unwired);
    let (code, _) = post_signed_webhook(
        unwired_server.local_addr(),
        &webhook_secret,
        br#"{"event":"pull_request","deliveryId":"sa-5","pullRequestNumber":12}"#,
    )
    .await;
    assert_eq!(code, 200);
    let status_unwired = git_srv
        .latest_status_for(sha_tombstone_unwired, "workspace/check")
        .expect("workspace/check status for unwired identity checker");
    assert_eq!(
        status_unwired.state, "failure",
        "when subsystems.identity is None, tombstone PR must remain fail-closed"
    );

    let _ = stop_tx2.send(true);
    unwired_server.join(Duration::from_secs(2)).await;
    let _ = stop_tx.send(true);
    server.join(Duration::from_secs(2)).await;
    kc.shutdown().await;
    k8s.shutdown().await;
    git_srv.shutdown().await;
}

// ===========================================================================
// Test 4: Full E2E Kernel-Integrated Detach -> Tombstone via REAL start_git_gate_webhook_server
// ===========================================================================

#[tokio::test]
async fn e2e_kernel_integrated_detach_to_tombstone_through_real_webhook_server_and_live_inspectors()
{
    let tmp = TempDirGuard::new("e2e-kernel-tombstone");
    let ctrl_spiffe = "spiffe://trust.nordwerk.example.org/core/workspace-controller";
    let kern_spiffe = "spiffe://trust.nordwerk.example.org/core/kernel";

    let pki = TestSpiffePki::generate("nordwerk-spiffe-ca-e2e", kern_spiffe, ctrl_spiffe);
    let (svid_cert, svid_key, trust_bundle) = pki.write_client_files(tmp.path());

    let kernel = MockKernelServer::start(pki.build_server_config(), ctrl_spiffe).await;
    let key_list_file = kernel.write_key_list_file(tmp.path());

    let git_token = "synthetic-kernel-forgejo-token-5678";
    let git_token_file = tmp.path().join("git-token");
    fs::write(&git_token_file, git_token).unwrap();

    let sa_jwt = make_synthetic_jwt("system:serviceaccount:ws-ctrl:ws-controller-sa", "k1");
    let sa_token_path = tmp.path().join("controller-jwt");
    fs::write(&sa_token_path, &sa_jwt).unwrap();

    let webhook_secret = b"synthetic-kernel-webhook-hmac-secret".to_vec();

    let git_srv = MockForgejoServer::start(git_token).await;
    let k8s = MockK8sServer::start().await;
    let kc = MockKeycloakServer::start("nordwerk", "synthetic-kc-admin-bearer-kernel").await;

    let lc_cfg = make_kernel_lifecycle_config();
    let id_cfg = build_test_identity_runtime_config(
        "ws.nordwerk.example.org",
        "streams.nordwerk.example.org",
        &kc,
        sa_token_path,
        "nordwerk-ws-controller",
    );
    let identity_checker = build_keycloak_identity_prune_checker(&id_cfg).unwrap();

    let stream_labels = BTreeMap::from([(lc_cfg.stream_label_key(), "abrechnung".to_owned())]);
    let own_issuer = "https://sa.abrechnung.streams.nordwerk.example.org";
    k8s.upsert_stream_namespace(&lc_cfg, "abrechnung", Lifecycle::Draining);
    k8s.upsert_applicationset_parent_app(&lc_cfg, "abrechnung");
    k8s.upsert_delivery_application(
        "argocd-sys",
        "stream-abrechnung-root",
        stream_labels.clone(),
    );
    k8s.upsert_delivery_appproject("argocd-sys", "stream-abrechnung", stream_labels.clone());
    k8s.upsert_gateway_httproute(
        "edge-gw",
        "workspace-stream-abrechnung-models",
        stream_labels.clone(),
    );
    kc.insert_owned_idp("abrechnung", own_issuer);
    kc.insert_owned_workload_client("abrechnung", own_issuer);
    kc.insert_owned_login_client("abrechnung", own_issuer);
    kc.insert_owned_kernel_exchange_client("abrechnung", own_issuer);

    // `fixtures/nordwerk/streams/abrechnung.yaml` starts in `draining` (`usesKernel: true`, no incoming reaches).
    let base_draining = load_fixture_commit_files("nordwerk");
    let mut detached_tree = base_draining.clone();
    let abr_detached = detached_tree
        .get("streams/abrechnung.yaml")
        .unwrap()
        .replacen("lifecycle: draining", "lifecycle: detached", 1);
    detached_tree.insert("streams/abrechnung.yaml".to_owned(), abr_detached);

    let mut tombstoned_tree = detached_tree.clone();
    tombstoned_tree.remove("streams/abrechnung.yaml");
    let updated_tombstones = format!(
        "{}\n  - abrechnung\n",
        tombstoned_tree.get("tombstones.yaml").unwrap().trim_end()
    );
    tombstoned_tree.insert("tombstones.yaml".to_owned(), updated_tombstones);

    let sha_draining = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let sha_detached = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let sha_tomb_kc_present = "cccccccccccccccccccccccccccccccccccccccc";
    let sha_tomb_ready = "dddddddddddddddddddddddddddddddddddddddd";
    let sha_tomb_root_back = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let sha_tomb_gw_back = "ffffffffffffffffffffffffffffffffffffffff";

    git_srv.insert_commit_tree(sha_draining, base_draining);
    git_srv.insert_commit_tree(sha_detached, detached_tree);
    git_srv.insert_commit_tree(sha_tomb_kc_present, tombstoned_tree.clone());
    git_srv.insert_commit_tree(sha_tomb_ready, tombstoned_tree.clone());
    git_srv.insert_commit_tree(sha_tomb_root_back, tombstoned_tree.clone());
    git_srv.insert_commit_tree(sha_tomb_gw_back, tombstoned_tree);

    let spiffe_cfg =
        SpiffeMtlsConfig::new(svid_cert, svid_key, trust_bundle, ctrl_spiffe, kern_spiffe).unwrap();
    let kernel_transport =
        KernelTransportConfig::spiffe_mtls(kernel.base_url(), spiffe_cfg, Duration::from_secs(5))
            .unwrap();
    let quiesce_cfg = QuiesceConfig::new(
        DnsLabel::parse("nordwerk-eu", "installationName").unwrap(),
        DnsLabel::parse("nordwerk", "factory").unwrap(),
        "ws.nordwerk.example.org",
        kernel_transport.clone(),
        Duration::from_secs(10),
        Duration::from_secs(1),
        Duration::from_secs(5),
    )
    .unwrap();

    let forgejo_cfg = ForgejoConfig::new_with_options(
        &git_srv.api_url(),
        &git_srv.declaration_repo_url("nordwerk", "declarations"),
        StatusContext::parse("workspace").unwrap(),
        None,
        true,
        Duration::from_secs(5),
    )
    .unwrap();
    let gate_runtime_cfg = GitGateRuntimeConfig {
        webhook: WebhookServerConfig::new("127.0.0.1:0".parse().unwrap()),
        secret_source: WebhookSecretSourceConfig::Static(
            WebhookSecretSet::new(webhook_secret.clone(), None).unwrap(),
        ),
        forgejo: forgejo_cfg,
        token_source: GitTokenSourceConfig::TokenFile(git_token_file),
        kernel_gate: Some(KernelGateEndpointConfig {
            kernel_transport,
            kernel_key_list_file: key_list_file,
        }),
        validation_options: ValidationOptions::default(),
    };

    let (stop_tx, stop_rx) = watch::channel(false);
    let server = start_git_gate_webhook_server(
        gate_runtime_cfg,
        Some((k8s.kube_client(), lc_cfg.clone())),
        Some(identity_checker),
        Some(quiesce_cfg),
        stop_rx,
    )
    .await
    .unwrap();
    let wh_addr = server.local_addr();

    // Step 1: Detach PR (`draining -> detached` on `usesKernel: true`) calls K4 `stream-open` +
    // kernel Gate and posts `workspace/check = success` AND `workspace/gate = success`.
    git_srv.insert_pr(20, "main", sha_draining, sha_detached);
    let (code, body) = post_signed_webhook(
        wh_addr,
        &webhook_secret,
        br#"{"event":"pull_request","deliveryId":"kern-1","pullRequestNumber":20}"#,
    )
    .await;
    assert_eq!(code, 200, "kernel detach webhook response: {body}");
    assert_eq!(kernel.stream_open_call_count(), 1);
    assert_eq!(kernel.gate_request_count(), 1);
    assert_eq!(
        git_srv
            .latest_status_for(sha_detached, "workspace/check")
            .unwrap()
            .state,
        "success"
    );
    assert_eq!(
        git_srv
            .latest_status_for(sha_detached, "workspace/gate")
            .unwrap()
            .state,
        "success"
    );

    // Step 2: Cluster transitions to `detached`; delivery prunes root App, AppProject, and gateway
    // HTTPRoute, while parent `Application/stream-abrechnung` stays in `argocd-sys` AND Keycloak
    // registration still exists -> Tombstone PR MUST fail closed BEFORE calling kernel Gate!
    k8s.upsert_stream_namespace(&lc_cfg, "abrechnung", Lifecycle::Detached);
    k8s.remove(
        "/apis/argoproj.io/v1alpha1",
        "applications",
        Some("argocd-sys"),
        "stream-abrechnung-root",
    );
    k8s.remove(
        "/apis/argoproj.io/v1alpha1",
        "appprojects",
        Some("argocd-sys"),
        "stream-abrechnung",
    );
    k8s.remove(
        "/apis/gateway.networking.k8s.io/v1",
        "httproutes",
        Some("edge-gw"),
        "workspace-stream-abrechnung-models",
    );

    git_srv.insert_pr(21, "main", sha_detached, sha_tomb_kc_present);
    let (code, body) = post_signed_webhook(
        wh_addr,
        &webhook_secret,
        br#"{"event":"pull_request","deliveryId":"kern-2","pullRequestNumber":21}"#,
    )
    .await;
    assert_eq!(code, 200, "kernel tombstone blocked response: {body}");
    assert_eq!(
        kernel.gate_request_count(),
        1,
        "kernel Gate must NOT be called while Keycloak registration remains"
    );
    let gate_blocked = git_srv
        .latest_status_for(sha_tomb_kc_present, "workspace/gate")
        .unwrap();
    assert_eq!(gate_blocked.state, "failure");
    assert!(
        gate_blocked
            .description
            .contains("detached Stream prune verification not complete"),
        "unexpected description: {}",
        gate_blocked.description
    );

    // Step 2b (W5): Remove IdP, workload client, and login client while leaving ONLY the
    // `stream-abrechnung-kernel` token-exchange client -> Tombstone PR MUST STILL fail closed
    // BEFORE calling kernel Gate!
    kc.clear_registrations();
    kc.insert_owned_kernel_exchange_client("abrechnung", own_issuer);
    let sha_tomb_kc_kernel_only = "abababababababababababababababababababab";
    let kern_only_tree = git_srv
        .state
        .lock()
        .unwrap()
        .raw_files
        .get(sha_tomb_ready)
        .unwrap()
        .clone();
    git_srv.insert_commit_tree(sha_tomb_kc_kernel_only, kern_only_tree);
    git_srv.insert_pr(21, "main", sha_detached, sha_tomb_kc_kernel_only);
    let (code, body) = post_signed_webhook(
        wh_addr,
        &webhook_secret,
        br#"{"event":"pull_request","deliveryId":"kern-2b","pullRequestNumber":21}"#,
    )
    .await;
    assert_eq!(
        code, 200,
        "kernel-client-only tombstone blocked response: {body}"
    );
    assert_eq!(
        kernel.gate_request_count(),
        1,
        "kernel Gate must NOT be called while stream-abrechnung-kernel remains"
    );
    let gate_blocked_kernel_client = git_srv
        .latest_status_for(sha_tomb_kc_kernel_only, "workspace/gate")
        .unwrap();
    assert_eq!(gate_blocked_kernel_client.state, "failure");
    assert!(
        gate_blocked_kernel_client
            .description
            .contains("detached Stream prune verification not complete"),
        "unexpected description: {}",
        gate_blocked_kernel_client.description
    );

    // Step 3: Keycloak registration is removed while `Application/stream-abrechnung` STILL exists
    // in `argocd-sys` -> Tombstone PR passes detached prune (0 remaining, 0 unverified), calls
    // kernel Gate over SPIFFE mTLS, and posts `workspace/gate = success`!
    kc.clear_registrations();
    git_srv.insert_pr(21, "main", sha_detached, sha_tomb_ready);
    let (code, body) = post_signed_webhook(
        wh_addr,
        &webhook_secret,
        br#"{"event":"pull_request","deliveryId":"kern-3","pullRequestNumber":21}"#,
    )
    .await;
    assert_eq!(code, 200, "kernel tombstone passing response: {body}");
    assert_eq!(
        kernel.gate_request_count(),
        2,
        "kernel Gate MUST be invoked once detached prune is verified ready"
    );
    assert_eq!(
        git_srv
            .latest_status_for(sha_tomb_ready, "workspace/gate")
            .unwrap()
            .state,
        "success"
    );

    // Step 4: `Application/stream-abrechnung-root` reappears -> refused BEFORE kernel Gate!
    k8s.upsert_delivery_application("argocd-sys", "stream-abrechnung-root", BTreeMap::new());
    git_srv.insert_pr(21, "main", sha_detached, sha_tomb_root_back);
    let (code, _) = post_signed_webhook(
        wh_addr,
        &webhook_secret,
        br#"{"event":"pull_request","deliveryId":"kern-4","pullRequestNumber":21}"#,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(kernel.gate_request_count(), 2);
    assert_eq!(
        git_srv
            .latest_status_for(sha_tomb_root_back, "workspace/gate")
            .unwrap()
            .state,
        "failure"
    );
    k8s.remove(
        "/apis/argoproj.io/v1alpha1",
        "applications",
        Some("argocd-sys"),
        "stream-abrechnung-root",
    );

    // Step 5: Leftover gateway `HTTPRoute` in `edge-gw` reappears -> refused BEFORE kernel Gate!
    k8s.upsert_gateway_httproute(
        "edge-gw",
        "workspace-stream-abrechnung-models",
        stream_labels,
    );
    git_srv.insert_pr(21, "main", sha_detached, sha_tomb_gw_back);
    let (code, _) = post_signed_webhook(
        wh_addr,
        &webhook_secret,
        br#"{"event":"pull_request","deliveryId":"kern-5","pullRequestNumber":21}"#,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(kernel.gate_request_count(), 2);
    assert_eq!(
        git_srv
            .latest_status_for(sha_tomb_gw_back, "workspace/gate")
            .unwrap()
            .state,
        "failure"
    );

    // Step 6: Remove gateway HTTPRoute and inject Keycloak 500 -> refused BEFORE kernel Gate with
    // `lifecycle-identity-check-failed` and zero secret leakage!
    k8s.remove(
        "/apis/gateway.networking.k8s.io/v1",
        "httproutes",
        Some("edge-gw"),
        "workspace-stream-abrechnung-models",
    );
    kc.set_admin_fault(Some(500));
    let sha_tomb_kc_500 = "9999999999999999999999999999999999999999";
    let kern_kc_500_files = git_srv
        .state
        .lock()
        .unwrap()
        .raw_files
        .get(sha_tomb_ready)
        .unwrap()
        .clone();
    git_srv.insert_commit_tree(sha_tomb_kc_500, kern_kc_500_files);
    git_srv.insert_pr(21, "main", sha_detached, sha_tomb_kc_500);
    let (code, _) = post_signed_webhook(
        wh_addr,
        &webhook_secret,
        br#"{"event":"pull_request","deliveryId":"kern-6","pullRequestNumber":21}"#,
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(
        kernel.gate_request_count(),
        2,
        "kernel Gate must NOT be called when Keycloak prune verification returns 500"
    );
    let gate_kc_500 = git_srv
        .latest_status_for(sha_tomb_kc_500, "workspace/gate")
        .unwrap();
    assert_eq!(gate_kc_500.state, "failure");
    assert!(
        gate_kc_500
            .description
            .contains("lifecycle-identity-check-failed"),
        "unexpected description: {}",
        gate_kc_500.description
    );
    assert!(
        !gate_kc_500
            .description
            .contains("synthetic-kc-admin-bearer-kernel")
    );
    assert!(!gate_kc_500.description.contains(&sa_jwt));
    kc.set_admin_fault(None);

    let _ = stop_tx.send(true);
    server.join(Duration::from_secs(2)).await;
    kernel.shutdown().await;
    kc.shutdown().await;
    k8s.shutdown().await;
    git_srv.shutdown().await;
}

// ===========================================================================
// Test 5: Periodic lifecycle reconciler matches Gate live truth (wired vs unwired)
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_reconciler_wired_with_identity_checker_and_unwired_fail_closed() {
    struct GlobalLogSinkGuard;
    impl Drop for GlobalLogSinkGuard {
        fn drop(&mut self) {
            *global_log_sink().lock().unwrap() = None;
        }
    }

    install_test_json_subscriber();
    let log_buf: SharedLogBuf = Arc::new(Mutex::new(Vec::new()));
    *global_log_sink().lock().unwrap() = Some(Arc::clone(&log_buf));
    let _log_guard = GlobalLogSinkGuard;

    let tmp = TempDirGuard::new("ws7-reconciler-wire");
    let sa_jwt = make_synthetic_jwt("system:serviceaccount:ws-ctrl-local:ws-controller-sa", "r1");
    let sa_token_path = tmp.path().join("controller-jwt");
    fs::write(&sa_token_path, &sa_jwt).unwrap();

    let k8s = MockK8sServer::start().await;
    let kc = MockKeycloakServer::start("meridian", "synthetic-kc-admin-bearer-rec").await;
    let lc_cfg = make_standalone_lifecycle_config();
    let id_cfg = build_test_identity_runtime_config(
        "ws.meridian.example.org",
        "streams.meridian.example.org",
        &kc,
        sa_token_path,
        "meridian-ws-controller",
    );
    let identity_checker = build_keycloak_identity_prune_checker(&id_cfg).unwrap();

    // Detached stream with a test-exclusive name (`solaris`) so concurrent tests never cross-match
    // log lines; parent `Application/stream-solaris` is present.
    k8s.upsert_stream_namespace(&lc_cfg, "solaris", Lifecycle::Detached);
    k8s.upsert_applicationset_parent_app(&lc_cfg, "solaris");

    let wait_for_log_line = |buf: &SharedLogBuf, stream_needle: &str| {
        let buf = Arc::clone(buf);
        let stream_needle = stream_needle.to_owned();
        async move {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                let text = String::from_utf8_lossy(&buf.lock().unwrap()).into_owned();
                if let Some(line) = text.lines().find(|l| {
                    l.contains("\"event\":\"detached_prune_status\"") && l.contains(&stream_needle)
                }) {
                    return Some(line.to_owned());
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            None
        }
    };

    // 0. Wired lifecycle reconciler detects a remaining live Keycloak registration and reports
    //    `ready_for_deletion: false, remaining_count: 1, unverified_count: 0`.
    kc.insert_owned_login_client("solaris", "https://sa.solaris.streams.meridian.example.org");
    let (stop_tx0, stop_rx0) = watch::channel(false);
    let handle0 = spawn_kube_lifecycle_reconciler_with_identity_checker(
        k8s.kube_client(),
        lc_cfg.clone(),
        Some(Arc::clone(&identity_checker)),
        stop_rx0,
    );
    let kc_present_line = wait_for_log_line(&log_buf, "\"stream\":\"solaris\"")
        .await
        .expect("wired lifecycle reconciler must emit detached_prune_status log when KC present");
    let _ = stop_tx0.send(true);
    tokio::time::timeout(Duration::from_secs(2), handle0)
        .await
        .expect("reconciler must drain cleanly")
        .unwrap();

    let kc_present_json: Value = serde_json::from_str(&kc_present_line).unwrap();
    assert_eq!(kc_present_json["stream"], "solaris");
    assert_eq!(kc_present_json["ready_for_deletion"], false);
    assert_eq!(kc_present_json["remaining_count"], 1);
    assert_eq!(kc_present_json["unverified_count"], 0);
    assert!(
        kc_present_json["remaining_objects"]
            .as_str()
            .unwrap()
            .contains("stream-solaris-login")
    );
    kc.clear_registrations();

    // 1. Wired lifecycle reconciler emits `ready_for_deletion: true`, `remaining_count: 0`,
    //    `unverified_count: 0` once Keycloak is clean while parent `Application/stream-solaris` remains.
    log_buf.lock().unwrap().clear();
    let (stop_tx, stop_rx) = watch::channel(false);
    let handle = spawn_kube_lifecycle_reconciler_with_identity_checker(
        k8s.kube_client(),
        lc_cfg.clone(),
        Some(identity_checker),
        stop_rx,
    );
    let wired_line = wait_for_log_line(&log_buf, "\"stream\":\"solaris\"")
        .await
        .expect("wired lifecycle reconciler must emit detached_prune_status log");
    let _ = stop_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("wired reconciler must drain cleanly")
        .unwrap();

    let wired_json: Value = serde_json::from_str(&wired_line).unwrap();
    assert_eq!(wired_json["stream"], "solaris");
    assert_eq!(wired_json["ready_for_deletion"], true);
    assert_eq!(wired_json["remaining_count"], 0);
    assert_eq!(wired_json["unverified_count"], 0);
    assert_eq!(wired_json["remaining_objects"], "[]");
    assert_eq!(wired_json["unverified_checks"], "[]");

    // 2. Unwired lifecycle reconciler (`identity_checker: None`) keeps fail-closed
    //    `unverified_checks: ["identity-issuer-registration"]` and `ready_for_deletion: false`.
    log_buf.lock().unwrap().clear();
    let (stop_tx2, stop_rx2) = watch::channel(false);
    let handle2 = spawn_kube_lifecycle_reconciler(k8s.kube_client(), lc_cfg.clone(), stop_rx2);
    let unwired_line = wait_for_log_line(&log_buf, "\"stream\":\"solaris\"")
        .await
        .expect("unwired lifecycle reconciler must emit detached_prune_status log");
    let _ = stop_tx2.send(true);
    tokio::time::timeout(Duration::from_secs(2), handle2)
        .await
        .expect("unwired reconciler must drain cleanly")
        .unwrap();

    let unwired_json: Value = serde_json::from_str(&unwired_line).unwrap();
    assert_eq!(unwired_json["stream"], "solaris");
    assert_eq!(unwired_json["ready_for_deletion"], false);
    assert_eq!(unwired_json["remaining_count"], 0);
    assert_eq!(unwired_json["unverified_count"], 1);
    assert_eq!(
        unwired_json["unverified_checks"],
        "[\"identity-issuer-registration\"]"
    );

    // 3. Production `build_in_cluster_leader_spawner_with_probes` wires `subsystems.identity`
    //    into the lifecycle reconciler so periodic logs report `ready_for_deletion: true`, AND
    //    leaves it unwired (fail closed) when `subsystems.identity` is `None`.
    log_buf.lock().unwrap().clear();
    let wired_subsystems = ServeSubsystemsConfig {
        delivery: None,
        identity: Some(id_cfg),
        rbac: None,
        lifecycle: Some(lc_cfg.clone()),
        git_gate: None,
        quiesce: None,
        metering: None,
        connect: None,
        budget: None,
        forgejo_revocation: None,
    };
    let (wired_spawner, wired_loops) =
        build_in_cluster_leader_spawner_with_probes(k8s.kube_client(), &wired_subsystems, None);
    assert_eq!(wired_loops, vec!["identity", "lifecycle"]);
    let (stop_tx3, stop_rx3) = watch::channel(false);
    let handle3 = wired_spawner.unwrap()(stop_rx3);
    let spawner_wired_line = wait_for_log_line(&log_buf, "\"stream\":\"solaris\"")
        .await
        .expect("leader spawner with identity must emit detached_prune_status log");
    let _ = stop_tx3.send(true);
    tokio::time::timeout(Duration::from_secs(2), handle3)
        .await
        .expect("wired leader spawner must drain cleanly")
        .unwrap();

    let spawner_wired_json: Value = serde_json::from_str(&spawner_wired_line).unwrap();
    assert_eq!(spawner_wired_json["stream"], "solaris");
    assert_eq!(spawner_wired_json["ready_for_deletion"], true);
    assert_eq!(spawner_wired_json["remaining_count"], 0);
    assert_eq!(spawner_wired_json["unverified_count"], 0);

    log_buf.lock().unwrap().clear();
    let unwired_subsystems = ServeSubsystemsConfig {
        delivery: None,
        identity: None,
        rbac: None,
        lifecycle: Some(lc_cfg),
        git_gate: None,
        quiesce: None,
        metering: None,
        connect: None,
        budget: None,
        forgejo_revocation: None,
    };
    let (unwired_spawner, unwired_loops) =
        build_in_cluster_leader_spawner_with_probes(k8s.kube_client(), &unwired_subsystems, None);
    assert_eq!(unwired_loops, vec!["lifecycle"]);
    let (stop_tx4, stop_rx4) = watch::channel(false);
    let handle4 = unwired_spawner.unwrap()(stop_rx4);
    let spawner_unwired_line = wait_for_log_line(&log_buf, "\"stream\":\"solaris\"")
        .await
        .expect("leader spawner without identity must emit detached_prune_status log");
    let _ = stop_tx4.send(true);
    tokio::time::timeout(Duration::from_secs(2), handle4)
        .await
        .expect("unwired leader spawner must drain cleanly")
        .unwrap();

    let spawner_unwired_json: Value = serde_json::from_str(&spawner_unwired_line).unwrap();
    assert_eq!(spawner_unwired_json["stream"], "solaris");
    assert_eq!(spawner_unwired_json["ready_for_deletion"], false);
    assert_eq!(spawner_unwired_json["unverified_count"], 1);
    assert_eq!(
        spawner_unwired_json["unverified_checks"],
        "[\"identity-issuer-registration\"]"
    );

    kc.shutdown().await;
    k8s.shutdown().await;
}
