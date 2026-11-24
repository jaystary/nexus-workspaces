//! Feature: WS8c
//!
//! Comprehensive `C` integration tests and planted-fault proofs for `WS8c`: hourly host usage
//! metering under each Stream's standing kernel Task `betrieb/<stream>` (`SPEC.md` §§3.1 D14/D18,
//! 4.2, 8.1, 8.3 `K3`, 9, 10.2, 12 `W7`/`W12`/`W14`/`W21`, 14 Part 8).
//!
//! Spins up a real local TLS 1.3 SPIFFE X.509-SVID mTLS mock `kernel-node` implementing the merged
//! `nexus_v2#138` wire (`POST /v1/usage-append`, zero `Idempotency-Key` HTTP header, zero
//! `Authorization` header, zero `/v1/stream-tasks` calls) and mock Prometheus (`/api/v1/query`
//! supporting CPU `increase`, fixed-step 60s memory byte-seconds integration, and historical
//! `kube_pod_labels`) servers over `127.0.0.1:0` to verify wire serialization, idempotent UTC-hour
//! keys, optional Task-label spoofing closure, terminated-pod attribution, PVC lifetime overlap,
//! outage buffering & circuit breaking, settle delay, disjoint `usageKinds` vocabularies (`W7`),
//! zero-price payloads (`W21`), and planted-fault detection.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test crate helpers and assertions"
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{EphemeralSpiffePki, TempDirGuard, read_tls_http1_request, write_tls_http1_response};
use k8s_openapi::api::core::v1::{
    Node, PersistentVolumeClaim, PersistentVolumeClaimSpec, PersistentVolumeClaimStatus, Pod,
    VolumeResourceRequirements,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time};
use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing_subscriber::fmt::MakeWriter;
use workspace_controller::gate::{
    AsyncTlsServerStream, SpiffeMtlsConfig, verify_exact_spiffe_uri_san,
};
use workspace_controller::kernel_transport::{
    HttpKernelTransport, KernelTransport, KernelTransportConfig, KernelWireRequest,
};
use workspace_controller::lifecycle::VCLUSTER_MANAGED_BY_LABEL_KEY;
use workspace_controller::logging::build_json_subscriber;
use workspace_controller::metering::{
    Clock, DEFAULT_MAX_PENDING_BUCKETS, HostClusterMetricsReader, HttpKernelMeteringClient,
    KernelMeteringClient, MeteringConfig, MeteringError, MeteringReconciler,
    MeteringStreamDiscovery, MetricsSource, OwnPoolNodeSample, PodMetricSample, PodOwnership,
    PrometheusKubeMetricsSource, PvcStorageSample, StreamHostMetrics, StreamMeteringOutcome,
    StreamMeteringTarget, UsageAppendOutcome, UsageAppendReceipt, UsageAppendRequest, UsageEntry,
    UtcHourBucket,
};
use workspace_model::config::LogLevel;
use workspace_model::declarations::{UsageKindSpec, UsageKindsSpec};
use workspace_model::domain::{DnsLabel, Lifecycle, PoolKind, StreamName};
use workspace_model::error::ErrorClass;

const MOCK_KERNEL_SPIFFE_ID: &str = "spiffe://trust.metering.invalid/core/kernel";
const MOCK_CONTROLLER_SPIFFE_ID: &str = "spiffe://trust.metering.invalid/core/workspace-controller";

// ---------------------------------------------------------------------------
// Structured JSON log capture helper
// ---------------------------------------------------------------------------

/// Fallback global subscriber returning `Interest::sometimes()` so parallel test threads without a
/// thread-local subscriber never poison `tracing`'s global callsite interest cache with `never()`.
struct ParallelTestFallbackSubscriber;

impl tracing::Subscriber for ParallelTestFallbackSubscriber {
    fn register_callsite(
        &self,
        _metadata: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::sometimes()
    }

    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        false
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, _event: &tracing::Event<'_>) {}

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

fn ensure_parallel_safe_tracing() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = tracing::subscriber::set_global_default(ParallelTestFallbackSubscriber);
        tracing::callsite::rebuild_interest_cache();
    });
}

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

// ---------------------------------------------------------------------------
// Deterministic test clock & in-memory discovery / Kubernetes state
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct TestClock {
    now_secs: Arc<AtomicI64>,
}

impl TestClock {
    fn at_iso(iso: &str) -> Self {
        let ts: k8s_openapi::jiff::Timestamp = iso.parse().unwrap();
        Self {
            now_secs: Arc::new(AtomicI64::new(ts.as_second())),
        }
    }

    fn set_iso(&self, iso: &str) {
        let ts: k8s_openapi::jiff::Timestamp = iso.parse().unwrap();
        self.now_secs.store(ts.as_second(), Ordering::Release);
    }
}

impl Clock for TestClock {
    fn now_unix_secs(&self) -> i64 {
        self.now_secs.load(Ordering::Acquire)
    }
}

#[derive(Clone, Default)]
struct FakeDiscovery {
    streams: Arc<Mutex<Vec<StreamMeteringTarget>>>,
    unavailable: Arc<AtomicBool>,
}

impl FakeDiscovery {
    fn new(streams: Vec<StreamMeteringTarget>) -> Self {
        Self {
            streams: Arc::new(Mutex::new(streams)),
            unavailable: Arc::new(AtomicBool::new(false)),
        }
    }

    fn set_unavailable(&self, down: bool) {
        self.unavailable.store(down, Ordering::Release);
    }
}

impl MeteringStreamDiscovery for FakeDiscovery {
    async fn list_streams(&self) -> Result<Vec<StreamMeteringTarget>, MeteringError> {
        if self.unavailable.load(Ordering::Acquire) {
            return Err(MeteringError::StoreUnavailable {
                operation: "list_stream_namespaces",
                status_code: Some(503),
            });
        }
        let mut list = self.streams.lock().unwrap().clone();
        list.sort_by(|a, b| a.stream.cmp(&b.stream));
        Ok(list)
    }
}

#[derive(Clone, Default)]
struct FakeClusterState {
    pods_by_ns: BTreeMap<String, Vec<Pod>>,
    pvcs_by_ns: BTreeMap<String, Vec<PersistentVolumeClaim>>,
    nodes: Vec<Node>,
}

#[derive(Clone, Default)]
struct FakeClusterReader {
    state: Arc<Mutex<FakeClusterState>>,
}

impl FakeClusterReader {
    fn add_pod(&self, ns: &str, pod: Pod) {
        self.state
            .lock()
            .unwrap()
            .pods_by_ns
            .entry(ns.to_owned())
            .or_default()
            .push(pod);
    }

    fn add_pvc(&self, ns: &str, pvc: PersistentVolumeClaim) {
        self.state
            .lock()
            .unwrap()
            .pvcs_by_ns
            .entry(ns.to_owned())
            .or_default()
            .push(pvc);
    }

    fn add_node(&self, node: Node) {
        self.state.lock().unwrap().nodes.push(node);
    }
}

impl HostClusterMetricsReader for FakeClusterReader {
    async fn list_stream_pods(&self, namespace: &str) -> Result<Vec<Pod>, MeteringError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .pods_by_ns
            .get(namespace)
            .cloned()
            .unwrap_or_default())
    }

    async fn list_stream_pvcs(
        &self,
        namespace: &str,
    ) -> Result<Vec<PersistentVolumeClaim>, MeteringError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .pvcs_by_ns
            .get(namespace)
            .cloned()
            .unwrap_or_default())
    }

    async fn list_own_pool_nodes(&self, label_selector: &str) -> Result<Vec<Node>, MeteringError> {
        let Some((key, val)) = label_selector.split_once('=') else {
            return Ok(Vec::new());
        };
        let nodes = self.state.lock().unwrap().nodes.clone();
        Ok(nodes
            .into_iter()
            .filter(|n| {
                n.metadata
                    .labels
                    .as_ref()
                    .and_then(|m| m.get(key))
                    .is_some_and(|v| v == val)
            })
            .collect())
    }
}

#[derive(Clone, Default)]
struct StaticMetricsSource {
    by_stream_hour: Arc<Mutex<BTreeMap<(String, String), StreamHostMetrics>>>,
    default_metrics: Arc<Mutex<Option<StreamHostMetrics>>>,
    unavailable: Arc<AtomicBool>,
}

impl StaticMetricsSource {
    fn set(&self, stream: &str, hour_utc: &str, metrics: StreamHostMetrics) {
        self.by_stream_hour
            .lock()
            .unwrap()
            .insert((stream.to_owned(), hour_utc.to_owned()), metrics);
    }

    fn set_default(&self, metrics: StreamHostMetrics) {
        *self.default_metrics.lock().unwrap() = Some(metrics);
    }
}

impl MetricsSource for StaticMetricsSource {
    async fn collect_stream_metrics(
        &self,
        target: &StreamMeteringTarget,
        bucket: UtcHourBucket,
    ) -> Result<StreamHostMetrics, MeteringError> {
        if self.unavailable.load(Ordering::Acquire) {
            return Err(MeteringError::MetricsUnavailable {
                source: "static-mock",
                status_code: Some(503),
            });
        }
        if let Some(m) = self
            .by_stream_hour
            .lock()
            .unwrap()
            .get(&(target.stream.as_str().to_owned(), bucket.format_utc_hour()))
            .cloned()
        {
            return Ok(m);
        }
        Ok(self
            .default_metrics
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_default())
    }
}

// ---------------------------------------------------------------------------
// Minimal HTTP/1.1 test server framing reader
// ---------------------------------------------------------------------------

struct IncomingHttpRequest {
    target: String,
}

async fn read_http_request(stream: &mut TcpStream) -> Option<IncomingHttpRequest> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0_u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };

    let header_text = core::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = header_text.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let _method = parts.next()?;
    let target = parts.next()?.to_owned();

    Some(IncomingHttpRequest { target })
}

async fn write_json_response(stream: &mut TcpStream, status: &str, body: &str) {
    let raw = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(raw.as_bytes()).await;
    let _ = stream.shutdown().await;
}

// ---------------------------------------------------------------------------
// Real local TLS 1.3 SPIFFE mTLS stateful mock `kernel-node` (`nexus_v2#138` wire)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MockKernelState {
    /// Any unexpected HTTP calls to nonexistent `/v1/stream-tasks`.
    unexpected_stream_tasks_calls: usize,
    /// Observed `Idempotency-Key` HTTP headers (MUST remain 0 per `#138`).
    observed_idempotency_headers: usize,
    /// Journal records keyed by `key` -> `(chain_seq, UsageAppendRequest)`.
    journal_by_key: BTreeMap<String, (u64, UsageAppendRequest)>,
    /// Next 1-based journal sequence number.
    next_seq: u64,
    /// Ordered log of every raw accepted/replayed HTTP body received on `/v1/usage-append`.
    raw_append_bodies: Vec<String>,
    /// Running kernel balance `kern.verbrauch_saldo` keyed by `(task, kind)`.
    balances: BTreeMap<(String, String), u64>,
    /// Total HTTP calls received on `/v1/usage-append` (including retries & outages).
    append_http_calls: usize,
    /// Optional forced HTTP response override on `/v1/usage-append`.
    forced_append_response: Option<(String, String)>,
}

struct MockKernelServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockKernelState>>,
    outage: Arc<AtomicBool>,
    spiffe_config: SpiffeMtlsConfig,
    _pki_dir: Arc<TempDirGuard>,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MockKernelServer {
    async fn start() -> Self {
        let pki = EphemeralSpiffePki::generate(
            "metering-test-ca",
            MOCK_KERNEL_SPIFFE_ID,
            MOCK_CONTROLLER_SPIFFE_ID,
        );
        let pki_dir = Arc::new(TempDirGuard::new("ws-metering-mtls"));
        let spiffe_config = pki.client_spiffe_config(
            pki_dir.path(),
            MOCK_CONTROLLER_SPIFFE_ID,
            MOCK_KERNEL_SPIFFE_ID,
        );
        let server_cfg = pki.build_tls13_mtls_server_config();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockKernelState::default()));
        let outage = Arc::new(AtomicBool::new(false));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let st = Arc::clone(&state);
        let out = Arc::clone(&outage);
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
                        if let Ok((stream, _)) = accepted {
                            let st_c = Arc::clone(&st);
                            let out_c = Arc::clone(&out);
                            let scfg = Arc::clone(&server_cfg);
                            tokio::spawn(async move {
                                handle_kernel_conn(stream, scfg, &st_c, &out_c).await;
                            });
                        }
                    }
                }
            }
        });

        Self {
            addr,
            state,
            outage,
            spiffe_config,
            _pki_dir: pki_dir,
            stop_tx,
            task,
        }
    }

    fn base_url(&self) -> String {
        format!("https://{}", self.addr)
    }

    fn spiffe_config(&self) -> SpiffeMtlsConfig {
        self.spiffe_config.clone()
    }

    fn transport_config(&self) -> KernelTransportConfig {
        KernelTransportConfig::spiffe_mtls(
            self.base_url(),
            self.spiffe_config(),
            Duration::from_secs(5),
        )
        .unwrap()
    }

    fn client(&self) -> HttpKernelMeteringClient {
        HttpKernelMeteringClient::from_transport_config(&self.transport_config()).unwrap()
    }

    fn set_forced_append_response(&self, resp: Option<(&str, &str)>) {
        self.state.lock().unwrap().forced_append_response =
            resp.map(|(s, b)| (s.to_owned(), b.to_owned()));
    }

    fn set_outage(&self, down: bool) {
        self.outage.store(down, Ordering::Release);
    }

    fn journal(&self) -> BTreeMap<String, UsageAppendRequest> {
        self.state
            .lock()
            .unwrap()
            .journal_by_key
            .iter()
            .map(|(k, (_, req))| (k.clone(), req.clone()))
            .collect()
    }

    fn balances(&self) -> BTreeMap<(String, String), u64> {
        self.state.lock().unwrap().balances.clone()
    }

    fn unexpected_stream_tasks_calls(&self) -> usize {
        self.state.lock().unwrap().unexpected_stream_tasks_calls
    }

    fn observed_idempotency_headers(&self) -> usize {
        self.state.lock().unwrap().observed_idempotency_headers
    }

    fn raw_append_bodies(&self) -> Vec<String> {
        self.state.lock().unwrap().raw_append_bodies.clone()
    }

    fn append_http_calls(&self) -> usize {
        self.state.lock().unwrap().append_http_calls
    }

    async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

type StreamTaskMap = BTreeMap<(String, String), BTreeSet<String>>;
type HourTaskMap = BTreeMap<(String, String, String), BTreeSet<String>>;

/// Optional test-only wrapper supplying `optional_stream_tasks` overrides while delegating
/// `usage_append` to the real [`HttpKernelMeteringClient`] over HTTP.
#[derive(Clone)]
struct TaskLookupKernelClient {
    inner: HttpKernelMeteringClient,
    tasks_by_stream: Arc<Mutex<StreamTaskMap>>,
    tasks_by_hour: Arc<Mutex<HourTaskMap>>,
}

impl TaskLookupKernelClient {
    fn new(inner: HttpKernelMeteringClient) -> Self {
        Self {
            inner,
            tasks_by_stream: Arc::new(Mutex::new(BTreeMap::new())),
            tasks_by_hour: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn set_stream_tasks(&self, factory: &str, stream: &str, tasks: &[&str]) {
        let set: BTreeSet<String> = tasks.iter().map(|t| (*t).to_owned()).collect();
        self.tasks_by_stream
            .lock()
            .unwrap()
            .insert((factory.to_owned(), stream.to_owned()), set);
    }

    fn set_stream_tasks_for_hour(
        &self,
        factory: &str,
        stream: &str,
        hour_utc: &str,
        tasks: &[&str],
    ) {
        let set: BTreeSet<String> = tasks.iter().map(|t| (*t).to_owned()).collect();
        self.tasks_by_hour.lock().unwrap().insert(
            (factory.to_owned(), stream.to_owned(), hour_utc.to_owned()),
            set,
        );
    }
}

impl KernelMeteringClient for TaskLookupKernelClient {
    async fn optional_stream_tasks(
        &self,
        factory: &str,
        stream: &StreamName,
        bucket: UtcHourBucket,
    ) -> Result<Option<BTreeSet<String>>, MeteringError> {
        let hour = bucket.format_utc_hour();
        if let Some(set) = self
            .tasks_by_hour
            .lock()
            .unwrap()
            .get(&(factory.to_owned(), stream.as_str().to_owned(), hour))
            .cloned()
        {
            return Ok(Some(set));
        }
        Ok(self
            .tasks_by_stream
            .lock()
            .unwrap()
            .get(&(factory.to_owned(), stream.as_str().to_owned()))
            .cloned()
            .or_else(|| Some(BTreeSet::new())))
    }

    async fn usage_append(
        &self,
        request: &UsageAppendRequest,
    ) -> Result<UsageAppendOutcome, MeteringError> {
        self.inner.usage_append(request).await
    }
}

async fn handle_kernel_conn(
    stream: TcpStream,
    server_cfg: Arc<ServerConfig>,
    state: &Arc<Mutex<MockKernelState>>,
    outage: &Arc<AtomicBool>,
) {
    let Ok(mut tls) = AsyncTlsServerStream::accept(stream, server_cfg).await else {
        return;
    };
    let spiffe_ok = tls
        .peer_certificates()
        .and_then(|certs| certs.first())
        .is_some_and(|leaf| {
            verify_exact_spiffe_uri_san(leaf.as_ref(), MOCK_CONTROLLER_SPIFFE_ID).is_ok()
        });
    if !spiffe_ok {
        write_tls_http1_response(
            &mut tls,
            "403 Forbidden",
            br#"{"refused":"mtls-subject-invalid"}"#,
            false,
        )
        .await;
        return;
    }

    let Ok((method, target, headers, body)) = read_tls_http1_request(&mut tls).await else {
        return;
    };
    assert!(
        !headers.contains_key("authorization"),
        "SPIFFE mTLS transport must never send an Authorization header"
    );

    if target == "/v1/stream-tasks" {
        state.lock().unwrap().unexpected_stream_tasks_calls += 1;
        write_tls_http1_response(
            &mut tls,
            "404 Not Found",
            br#"{"code":"not-found","class":"invalid"}"#,
            false,
        )
        .await;
        return;
    }

    if method == "POST" && target == "/v1/usage-append" {
        let forced = {
            let mut guard = state.lock().unwrap();
            guard.append_http_calls += 1;
            if headers.contains_key("idempotency-key") {
                guard.observed_idempotency_headers += 1;
            }
            guard.forced_append_response.clone()
        };
        if let Some((status, resp_body)) = forced {
            write_tls_http1_response(&mut tls, &status, resp_body.as_bytes(), false).await;
            return;
        }
        if outage.load(Ordering::Acquire) {
            write_tls_http1_response(
                &mut tls,
                "503 Service Unavailable",
                br#"{"code":"unavailable","class":"unavailable"}"#,
                false,
            )
            .await;
            return;
        }

        let raw_str = String::from_utf8_lossy(&body).into_owned();
        let Ok(parsed) = serde_json::from_slice::<UsageAppendRequest>(&body) else {
            write_tls_http1_response(
                &mut tls,
                "400 Bad Request",
                br#"{"code":"node-request-invalid","class":"invalid"}"#,
                false,
            )
            .await;
            return;
        };
        if parsed.from > parsed.to || parsed.used.is_empty() {
            write_tls_http1_response(
                &mut tls,
                "400 Bad Request",
                br#"{"code":"node-request-invalid","class":"invalid"}"#,
                false,
            )
            .await;
            return;
        }

        let (status, resp_body) = {
            let mut guard = state.lock().unwrap();
            guard.raw_append_bodies.push(raw_str);
            if let Some((existing_seq, existing)) = guard.journal_by_key.get(&parsed.key) {
                if existing == &parsed {
                    let receipt = UsageAppendReceipt {
                        chain: format!("verbrauch/{}/{}", parsed.factory, parsed.task),
                        chain_seq: *existing_seq,
                        key: parsed.key.clone(),
                    };
                    ("200 OK", serde_json::to_string(&receipt).unwrap())
                } else {
                    (
                        "400 Bad Request",
                        r#"{"code":"journal-key-conflict-digest","class":"invalid"}"#.to_owned(),
                    )
                }
            } else {
                guard.next_seq += 1;
                let seq = guard.next_seq;
                for (kind, qty) in &parsed.used {
                    let bal = guard
                        .balances
                        .entry((parsed.task.clone(), kind.clone()))
                        .or_insert(0);
                    *bal = bal.checked_add(*qty).unwrap();
                }
                let receipt = UsageAppendReceipt {
                    chain: format!("verbrauch/{}/{}", parsed.factory, parsed.task),
                    chain_seq: seq,
                    key: parsed.key.clone(),
                };
                guard
                    .journal_by_key
                    .insert(parsed.key.clone(), (seq, parsed));
                ("200 OK", serde_json::to_string(&receipt).unwrap())
            }
        };
        write_tls_http1_response(&mut tls, status, resp_body.as_bytes(), false).await;
        return;
    }

    write_tls_http1_response(
        &mut tls,
        "404 Not Found",
        br#"{"reason":"not found"}"#,
        false,
    )
    .await;
}

// ---------------------------------------------------------------------------
// Real local loopback HTTP mock Prometheus server (`/api/v1/query`)
// ---------------------------------------------------------------------------

type PromSeriesMap = BTreeMap<(String, i64), Vec<(String, BTreeMap<String, String>, String)>>;

#[derive(Default)]
struct MockPromState {
    /// Keyed by `(namespace, eval_time_unix_secs)` -> list of `(pod_name, labels, cpu_sec_str)`.
    cpu_vectors: PromSeriesMap,
    /// Keyed by `(namespace, eval_time_unix_secs)` -> list of `(pod_name, labels, mem_byte_secs_str)`.
    mem_vectors: PromSeriesMap,
    /// Historical `kube_pod_labels` keyed by `(namespace, eval_time_unix_secs)`.
    pod_label_vectors: PromSeriesMap,
}

struct MockPromServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockPromState>>,
    outage: Arc<AtomicBool>,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MockPromServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockPromState::default()));
        let outage = Arc::new(AtomicBool::new(false));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let st = Arc::clone(&state);
        let out = Arc::clone(&outage);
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
                        if let Ok((mut stream, _)) = accepted {
                            let st_c = Arc::clone(&st);
                            let out_c = Arc::clone(&out);
                            tokio::spawn(async move {
                                handle_prom_conn(&mut stream, &st_c, &out_c).await;
                            });
                        }
                    }
                }
            }
        });

        Self {
            addr,
            state,
            outage,
            stop_tx,
            task,
        }
    }

    fn query_url(&self) -> String {
        format!("http://{}/api/v1/query", self.addr)
    }

    fn set_outage(&self, down: bool) {
        self.outage.store(down, Ordering::Release);
    }

    /// Adds CPU seconds and integrated memory byte-seconds series for `pod` in `bucket`.
    /// Note: cAdvisor `sum by (pod)` series carry ONLY the `pod` label (matching real Prometheus!).
    fn add_pod_series(
        &self,
        ns: &str,
        bucket: UtcHourBucket,
        pod: &str,
        cpu_seconds_str: &str,
        mem_byte_seconds_str: &str,
    ) {
        let eval_time = bucket.end_unix_secs();
        let mut guard = self.state.lock().unwrap();
        guard
            .cpu_vectors
            .entry((ns.to_owned(), eval_time))
            .or_default()
            .push((pod.to_owned(), BTreeMap::new(), cpu_seconds_str.to_owned()));
        guard
            .mem_vectors
            .entry((ns.to_owned(), eval_time))
            .or_default()
            .push((
                pod.to_owned(),
                BTreeMap::new(),
                mem_byte_seconds_str.to_owned(),
            ));
    }

    /// Adds historical `kube_pod_labels` series (retaining labels even for terminated pods!).
    fn add_kube_pod_labels(
        &self,
        ns: &str,
        bucket: UtcHourBucket,
        pod: &str,
        k8s_labels: BTreeMap<String, String>,
    ) {
        let eval_time = bucket.end_unix_secs();
        let mut prom_labels = BTreeMap::new();
        for (k, v) in k8s_labels {
            let sanitized: String = k
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            prom_labels.insert(format!("label_{sanitized}"), v);
        }
        self.state
            .lock()
            .unwrap()
            .pod_label_vectors
            .entry((ns.to_owned(), eval_time))
            .or_default()
            .push((pod.to_owned(), prom_labels, "1".to_owned()));
    }

    async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

async fn handle_prom_conn(
    stream: &mut TcpStream,
    state: &Arc<Mutex<MockPromState>>,
    outage: &Arc<AtomicBool>,
) {
    let Some(req) = read_http_request(stream).await else {
        return;
    };
    if outage.load(Ordering::Acquire) {
        write_json_response(
            stream,
            "503 Service Unavailable",
            r#"{"status":"error","error":"outage"}"#,
        )
        .await;
        return;
    }

    let Some((path, query_str)) = req.target.split_once('?') else {
        write_json_response(stream, "400 Bad Request", r#"{"status":"error"}"#).await;
        return;
    };
    if path != "/api/v1/query" {
        write_json_response(stream, "404 Not Found", r#"{"status":"error"}"#).await;
        return;
    }

    let mut query_expr = String::new();
    let mut eval_time: i64 = 0;
    for pair in query_str.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "query" {
                query_expr = percent_decode(v);
            } else if k == "time" {
                eval_time = v.parse::<i64>().unwrap_or(0);
            }
        }
    }

    let ns = extract_promql_namespace(&query_expr).unwrap_or_default();
    let is_cpu = query_expr.contains("container_cpu_usage_seconds_total");
    let is_mem = query_expr.contains("container_memory_working_set_bytes");
    let is_pod_labels = query_expr.contains("kube_pod_labels");

    let series = {
        let guard = state.lock().unwrap();
        if is_cpu {
            guard
                .cpu_vectors
                .get(&(ns, eval_time))
                .cloned()
                .unwrap_or_default()
        } else if is_mem {
            guard
                .mem_vectors
                .get(&(ns, eval_time))
                .cloned()
                .unwrap_or_default()
        } else if is_pod_labels {
            guard
                .pod_label_vectors
                .get(&(ns, eval_time))
                .cloned()
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    };

    let result_json: Vec<serde_json::Value> = series
        .into_iter()
        .map(|(pod, mut labels, val)| {
            labels.insert("pod".to_owned(), pod);
            serde_json::json!({
                "metric": labels,
                "value": [eval_time, val],
            })
        })
        .collect();

    let body = serde_json::json!({
        "status": "success",
        "data": {
            "resultType": "vector",
            "result": result_json,
        }
    })
    .to_string();
    write_json_response(stream, "200 OK", &body).await;
}

fn extract_promql_namespace(promql: &str) -> Option<String> {
    let after = promql.split("namespace=\"").nth(1)?;
    let ns = after.split('"').next()?;
    Some(ns.to_owned())
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------
// Fixture builders
// ---------------------------------------------------------------------------

fn nordwerk_usage_kinds() -> UsageKindsSpec {
    UsageKindsSpec {
        cpu: UsageKindSpec {
            name: "host_cpu_mcpu_h".to_owned(),
            unit: "mcpu-hour".to_owned(),
        },
        memory: UsageKindSpec {
            name: "host_mem_mib_h".to_owned(),
            unit: "mib-hour".to_owned(),
        },
        storage: UsageKindSpec {
            name: "host_vol_gib_h".to_owned(),
            unit: "gib-hour".to_owned(),
        },
        own_node: UsageKindSpec {
            name: "host_node_h".to_owned(),
            unit: "node-hour".to_owned(),
        },
    }
}

fn suedlicht_usage_kinds() -> UsageKindsSpec {
    UsageKindsSpec {
        cpu: UsageKindSpec {
            name: "compute_core_sec".to_owned(),
            unit: "millicore-second".to_owned(),
        },
        memory: UsageKindSpec {
            name: "ram_mb_sec".to_owned(),
            unit: "megabyte-second".to_owned(),
        },
        storage: UsageKindSpec {
            name: "disk_gb_day".to_owned(),
            unit: "gigabyte-day".to_owned(),
        },
        own_node: UsageKindSpec {
            name: "dedicated_host_min".to_owned(),
            unit: "host-minute".to_owned(),
        },
    }
}

/// Helper converting `mib_seconds` to exact integer byte-seconds string (`mib_s * 1_048_576`).
fn byte_secs_for_mib_secs(mib_secs: u64) -> String {
    (u128::from(mib_secs) * (1_u128 << 20)).to_string()
}

#[allow(
    clippy::too_many_arguments,
    reason = "concise test fixture helper mirroring MeteringConfig::new"
)]
fn make_config(
    inst: &str,
    factory: &str,
    label_prefix: &str,
    transport: KernelTransportConfig,
    metrics_url: &str,
    usage_kinds: UsageKindsSpec,
    backfill_hours: u32,
    max_pending: usize,
) -> MeteringConfig {
    ensure_parallel_safe_tracing();
    MeteringConfig::new(
        DnsLabel::parse(inst, "installationName").unwrap(),
        DnsLabel::parse(factory, "factory").unwrap(),
        label_prefix,
        transport,
        metrics_url,
        usage_kinds,
        Duration::from_secs(1),
        backfill_hours,
        max_pending,
    )
    .unwrap()
    .with_settle_delay(Duration::from_secs(0))
    .unwrap()
}

fn make_kernel_client(cfg: &MeteringConfig) -> HttpKernelMeteringClient {
    HttpKernelMeteringClient::from_transport_config(cfg.kernel_transport()).unwrap()
}

fn dummy_spiffe_transport(url: &str) -> KernelTransportConfig {
    let spiffe = SpiffeMtlsConfig::new(
        PathBuf::from("svid.pem"),
        PathBuf::from("svid.key"),
        PathBuf::from("bundle.pem"),
        MOCK_CONTROLLER_SPIFFE_ID,
        MOCK_KERNEL_SPIFFE_ID,
    )
    .unwrap();
    KernelTransportConfig::spiffe_mtls(url, spiffe, Duration::from_secs(5)).unwrap()
}

fn make_stream_target(
    name: &str,
    lifecycle: Lifecycle,
    pool: PoolKind,
    uses_kernel: bool,
) -> StreamMeteringTarget {
    let stream = StreamName::parse(name).unwrap();
    StreamMeteringTarget {
        namespace: stream.namespace(),
        stream,
        lifecycle,
        pool,
        uses_kernel,
    }
}

fn make_k8s_pod(
    name: &str,
    ns: &str,
    label_prefix: &str,
    task_label: Option<&str>,
    managed_by: Option<&str>,
) -> Pod {
    let mut labels = BTreeMap::new();
    if let Some(t) = task_label {
        labels.insert(format!("{label_prefix}/task"), t.to_owned());
    }
    if let Some(m) = managed_by {
        labels.insert(VCLUSTER_MANAGED_BY_LABEL_KEY.to_owned(), m.to_owned());
    }
    Pod {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            namespace: Some(ns.to_owned()),
            labels: Some(labels),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    }
}

fn make_k8s_pvc(
    name: &str,
    ns: &str,
    capacity_str: &str,
    created_unix_secs: Option<i64>,
) -> PersistentVolumeClaim {
    PersistentVolumeClaim {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            namespace: Some(ns.to_owned()),
            creation_timestamp: created_unix_secs
                .map(|s| Time(k8s_openapi::jiff::Timestamp::from_second(s).unwrap())),
            ..ObjectMeta::default()
        },
        spec: Some(PersistentVolumeClaimSpec {
            resources: Some(VolumeResourceRequirements {
                requests: Some(BTreeMap::from([(
                    "storage".to_owned(),
                    Quantity(capacity_str.to_owned()),
                )])),
                ..VolumeResourceRequirements::default()
            }),
            ..PersistentVolumeClaimSpec::default()
        }),
        status: Some(PersistentVolumeClaimStatus {
            capacity: Some(BTreeMap::from([(
                "storage".to_owned(),
                Quantity(capacity_str.to_owned()),
            )])),
            ..PersistentVolumeClaimStatus::default()
        }),
    }
}

fn make_k8s_own_node(
    name: &str,
    label_prefix: &str,
    stream: &str,
    created_unix_secs: i64,
    deleted_unix_secs: Option<i64>,
) -> Node {
    let mut labels = BTreeMap::new();
    labels.insert(format!("{label_prefix}/stream"), stream.to_owned());
    labels.insert(format!("{label_prefix}/pool"), "own".to_owned());
    Node {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            labels: Some(labels),
            creation_timestamp: Some(Time(
                k8s_openapi::jiff::Timestamp::from_second(created_unix_secs).unwrap(),
            )),
            deletion_timestamp: deleted_unix_secs
                .map(|s| Time(k8s_openapi::jiff::Timestamp::from_second(s).unwrap())),
            ..ObjectMeta::default()
        },
        ..Node::default()
    }
}

/// Checks `W21` recursively across any JSON value: zero price, cost, rate, currency, or billing
/// fields may ever enter the kernel journal.
fn assert_no_price_or_currency_fields(val: &serde_json::Value) {
    const FORBIDDEN_KEYS: [&str; 12] = [
        "price",
        "cost",
        "currency",
        "rate",
        "unit_price",
        "unitPrice",
        "usd",
        "eur",
        "amount",
        "bill",
        "billing",
        "budget",
    ];
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                for forbidden in FORBIDDEN_KEYS {
                    assert!(
                        !lower.contains(&forbidden.to_ascii_lowercase()),
                        "W21 violation: serialized kernel payload contains forbidden key `{k}`"
                    );
                }
                assert_no_price_or_currency_fields(v);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                assert_no_price_or_currency_fields(item);
            }
        }
        _ => {}
    }
}

/// Shared `C` journal invariant checker used by both positive and planted-fault tests:
/// 1. Every `(stream, hour_utc)` has AT MOST ONE journal entry (no duplicate keys / retries).
/// 2. Every entry's `key` equals canonical `host-usage.<factory>.<stream>.<hour_utc>`.
/// 3. The booked standing-Task CPU total matches the expected non-application CPU sum exactly.
fn verify_standing_task_journal_invariant(
    journal: &BTreeMap<String, UsageAppendRequest>,
    stream: &str,
    hour_utc: &str,
    cpu_kind: &str,
    expected_cpu: u64,
) -> Result<(), String> {
    let matching: Vec<&UsageAppendRequest> = journal
        .values()
        .filter(|r| r.stream.as_str() == stream && r.key.contains(hour_utc))
        .collect();
    if matching.len() != 1 {
        return Err(format!(
            "expected exactly 1 journal record for ({stream}, {hour_utc}), found {}",
            matching.len()
        ));
    }
    let rec = matching[0];
    let expected_key = format!("host-usage.{}.{stream}.{hour_utc}", rec.factory);
    if rec.key != expected_key {
        return Err(format!(
            "non-deterministic key `{}` != `{expected_key}`",
            rec.key
        ));
    }
    let observed_cpu = rec.used.get(cpu_kind).copied().unwrap_or(0);
    if observed_cpu != expected_cpu {
        return Err(format!(
            "standing Task CPU mismatch for ({stream}, {hour_utc}): observed {observed_cpu} != expected {expected_cpu}"
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Test 1: Hourly usage appends once under `betrieb/<stream>` for BOTH
// `usesKernel: true` AND `usesKernel: false` Streams (`D18`, full HTTP stack)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_hourly_metering_appends_once_for_both_uses_kernel_true_and_false_streams() {
    let kernel_srv = MockKernelServer::start().await;
    let prom_srv = MockPromServer::start().await;
    let cluster = FakeClusterReader::default();

    let label_prefix = "ws.nordwerk.example.org";
    let kinds = nordwerk_usage_kinds();
    let bucket = UtcHourBucket::new(2026, 11, 23, 14).unwrap();

    // Stream 1: `kern` (`usesKernel: true`, `pool: own`)
    let kern_ns = "stream-kern";
    cluster.add_pod(
        kern_ns,
        make_k8s_pod("vc-kern-0", kern_ns, label_prefix, Some("betrieb"), None),
    );
    cluster.add_pod(
        kern_ns,
        make_k8s_pod("coredns-abc", kern_ns, label_prefix, Some("betrieb"), None),
    );
    cluster.add_pod(
        kern_ns,
        make_k8s_pod("snap-job-1", kern_ns, label_prefix, Some("betrieb"), None),
    );
    cluster.add_pvc(
        kern_ns,
        make_k8s_pvc(
            "vc-kern-data",
            kern_ns,
            "5Gi",
            Some(bucket.start_unix_secs() - 600),
        ),
    );
    cluster.add_node(make_k8s_own_node(
        "node-kern-1",
        label_prefix,
        "kern",
        bucket.start_unix_secs() - 600,
        None,
    ));
    // Also add a Node WITHOUT `<labelPrefix>/pool=own` to prove it is NOT counted (`Nit #4`).
    cluster.add_node(Node {
        metadata: ObjectMeta {
            name: Some("node-unlabelled-pool".to_owned()),
            labels: Some(BTreeMap::from([(
                format!("{label_prefix}/stream"),
                "kern".to_owned(),
            )])),
            creation_timestamp: Some(Time(
                k8s_openapi::jiff::Timestamp::from_second(bucket.start_unix_secs() - 600).unwrap(),
            )),
            ..ObjectMeta::default()
        },
        ..Node::default()
    });
    prom_srv.add_pod_series(
        kern_ns,
        bucket,
        "vc-kern-0",
        "10.5",
        &byte_secs_for_mib_secs(7_200),
    );
    prom_srv.add_pod_series(
        kern_ns,
        bucket,
        "coredns-abc",
        "1.25",
        &byte_secs_for_mib_secs(3_600),
    );
    prom_srv.add_pod_series(
        kern_ns,
        bucket,
        "snap-job-1",
        "0.5",
        &byte_secs_for_mib_secs(1_800),
    );

    // Stream 2: `werkstatt` (`usesKernel: false`, `pool: shared`)
    let ws_ns = "stream-werkstatt";
    cluster.add_pod(
        ws_ns,
        make_k8s_pod("vc-werkstatt-0", ws_ns, label_prefix, Some("betrieb"), None),
    );
    cluster.add_pod(
        ws_ns,
        make_k8s_pod("app-pod-0", ws_ns, label_prefix, None, Some("vc-werkstatt")),
    );
    cluster.add_pvc(
        ws_ns,
        make_k8s_pvc(
            "data-0",
            ws_ns,
            "10Gi",
            Some(bucket.start_unix_secs() - 300),
        ),
    );
    prom_srv.add_pod_series(
        ws_ns,
        bucket,
        "vc-werkstatt-0",
        "4",
        &byte_secs_for_mib_secs(3_600),
    );
    prom_srv.add_pod_series(
        ws_ns,
        bucket,
        "app-pod-0",
        "6",
        &byte_secs_for_mib_secs(10_800),
    );

    let cfg = make_config(
        "nordwerk-eu",
        "nordwerk",
        label_prefix,
        kernel_srv.transport_config(),
        &prom_srv.query_url(),
        kinds.clone(),
        24,
        1024,
    );
    let discovery = FakeDiscovery::new(vec![
        make_stream_target("kern", Lifecycle::Active, PoolKind::Own, true),
        make_stream_target("werkstatt", Lifecycle::Active, PoolKind::Shared, false),
    ]);
    let metrics = PrometheusKubeMetricsSource::from_config(&cfg, cluster).unwrap();
    let kernel_client = make_kernel_client(&cfg);
    let clock = TestClock::at_iso("2026-11-23T15:05:00Z");

    let mut reconciler =
        MeteringReconciler::new(cfg, discovery, metrics, kernel_client, clock).unwrap();
    let report = reconciler.reconcile_hour(bucket).await.unwrap();

    assert_eq!(report.accepted, 2);
    assert_eq!(report.duplicate_idempotent, 0);
    assert_eq!(report.deferred, 0);
    assert_eq!(report.failed_permanent, 0);
    assert_eq!(reconciler.pending_len(), 0);

    // `#138`: zero calls to nonexistent `/v1/stream-tasks` and zero `Idempotency-Key` headers.
    assert_eq!(kernel_srv.unexpected_stream_tasks_calls(), 0);
    assert_eq!(kernel_srv.observed_idempotency_headers(), 0);

    let journal = kernel_srv.journal();
    assert_eq!(journal.len(), 2);

    let kern_rec = journal
        .get("host-usage.nordwerk.kern.2026-11-23T14Z")
        .unwrap();
    assert_eq!(kern_rec.factory, "nordwerk");
    assert_eq!(kern_rec.task, "betrieb/kern");
    assert_eq!(
        kern_rec.from,
        u64::try_from(bucket.start_unix_secs()).unwrap() * 1_000
    );
    assert_eq!(
        kern_rec.to,
        u64::try_from(bucket.end_unix_secs()).unwrap() * 1_000
    );

    let balances = kernel_srv.balances();
    assert_eq!(
        balances.get(&("betrieb/kern".to_owned(), kinds.cpu.name.clone())),
        Some(&12_250)
    );
    assert_eq!(
        balances.get(&("betrieb/kern".to_owned(), kinds.memory.name.clone())),
        Some(&12_600)
    );
    assert_eq!(
        balances.get(&("betrieb/kern".to_owned(), kinds.storage.name.clone())),
        Some(&5)
    );
    // Only the explicit `pool=own` node counted (`3600`), never `node-unlabelled-pool`.
    assert_eq!(
        balances.get(&("betrieb/kern".to_owned(), kinds.own_node.name.clone())),
        Some(&3_600)
    );

    let ws_rec = journal
        .get("host-usage.nordwerk.werkstatt.2026-11-23T14Z")
        .unwrap();
    assert_eq!(ws_rec.task, "betrieb/werkstatt");
    assert_eq!(
        balances.get(&("betrieb/werkstatt".to_owned(), kinds.cpu.name.clone())),
        Some(&10_000)
    );
    assert_eq!(
        balances.get(&("betrieb/werkstatt".to_owned(), kinds.memory.name.clone())),
        Some(&14_400)
    );
    assert_eq!(
        balances.get(&("betrieb/werkstatt".to_owned(), kinds.storage.name.clone())),
        Some(&10)
    );
    assert_eq!(
        balances.get(&("betrieb/werkstatt".to_owned(), kinds.own_node.name.clone())),
        None
    );

    prom_srv.shutdown().await;
    kernel_srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 2: Replaying the exact same UTC hour is strictly idempotent (`A-12`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_replaying_same_utc_hour_is_idempotent_with_exact_deterministic_key() {
    let kernel_srv = MockKernelServer::start().await;
    let kinds = nordwerk_usage_kinds();
    let bucket = UtcHourBucket::new(2026, 11, 23, 14).unwrap();

    let metrics = StaticMetricsSource::default();
    metrics.set(
        "kern",
        "2026-11-23T14Z",
        StreamHostMetrics {
            pods: vec![PodMetricSample {
                pod_name: "vc-kern-0".to_owned(),
                task_label: Some("betrieb".to_owned()),
                ownership: PodOwnership::LayerOwned,
                cpu_millicore_seconds: 5_000,
                memory_mib_seconds: 7_200,
            }],
            pvcs: vec![PvcStorageSample {
                pvc_name: "vc-kern-data".to_owned(),
                storage_gib_hours: 5,
            }],
            own_pool_nodes: Vec::new(),
        },
    );
    let cfg = make_config(
        "nordwerk-eu",
        "nordwerk",
        "ws.nordwerk.example.org",
        kernel_srv.transport_config(),
        "http://127.0.0.1:9090/api/v1/query",
        kinds.clone(),
        24,
        1024,
    );
    let discovery = FakeDiscovery::new(vec![make_stream_target(
        "kern",
        Lifecycle::Active,
        PoolKind::Shared,
        true,
    )]);
    let client = make_kernel_client(&cfg);
    let clock = TestClock::at_iso("2026-11-23T15:01:00Z");

    let mut reconciler = MeteringReconciler::new(cfg, discovery, metrics, client, clock).unwrap();

    let pass1 = reconciler.reconcile_hour(bucket).await.unwrap();
    assert_eq!(pass1.accepted, 1);

    // `#138` returns identical `200 {chain, chain_seq, key}` on idempotent replay; journal stays
    // at 1 entry and balances are NEVER double-booked.
    let pass2 = reconciler.reconcile_hour(bucket).await.unwrap();
    assert_eq!(pass2.accepted, 1);
    assert_eq!(
        pass2.records[0].idempotency_key,
        "host-usage.nordwerk.kern.2026-11-23T14Z"
    );
    assert_eq!(kernel_srv.unexpected_stream_tasks_calls(), 0);
    assert_eq!(kernel_srv.observed_idempotency_headers(), 0);

    assert_eq!(kernel_srv.append_http_calls(), 2);
    assert_eq!(kernel_srv.journal().len(), 1);
    assert_eq!(
        kernel_srv
            .balances()
            .get(&("betrieb/kern".to_owned(), kinds.cpu.name.clone())),
        Some(&5_000),
        "idempotent replay must NEVER double-book kernel usage balances"
    );
    verify_standing_task_journal_invariant(
        &kernel_srv.journal(),
        "kern",
        "2026-11-23T14Z",
        &kinds.cpu.name,
        5_000,
    )
    .unwrap();

    kernel_srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 3: `usesKernel: true` excludes ONLY verified active `stream-tasks` pods
// (`W14`) and closes the `SPEC.md` v3 spoofed/unknown/unlabelled/betrieb loophole
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_uses_kernel_true_excludes_only_verified_stream_tasks_and_catches_spoofing() {
    let kernel_srv = MockKernelServer::start().await;
    let prom_srv = MockPromServer::start().await;
    let cluster = FakeClusterReader::default();

    let label_prefix = "ws.nordwerk.example.org";
    let kinds = nordwerk_usage_kinds();
    let bucket = UtcHourBucket::new(2026, 11, 23, 14).unwrap();
    let ns = "stream-lagerplanung";

    // Hour-scoped active application Task for `lagerplanung` at 14Z: ONLY `c-planner-7`!
    // Foreign stream `versand` owns `c-versand-99`, and `c-finished-old` was active only at 10Z.
    let task_client = TaskLookupKernelClient::new(kernel_srv.client());
    task_client.set_stream_tasks_for_hour(
        "nordwerk",
        "lagerplanung",
        "2026-11-23T14Z",
        &["c-planner-7"],
    );
    task_client.set_stream_tasks_for_hour(
        "nordwerk",
        "lagerplanung",
        "2026-11-23T10Z",
        &["c-finished-old"],
    );
    task_client.set_stream_tasks("nordwerk", "versand", &["c-versand-99"]);

    // 1. Layer-owned control plane (`task = betrieb`, no syncer marker) -> INCLUDED (1000 ms)
    cluster.add_pod(
        ns,
        make_k8s_pod("vc-lagerplanung-0", ns, label_prefix, Some("betrieb"), None),
    );
    prom_srv.add_pod_series(
        ns,
        bucket,
        "vc-lagerplanung-0",
        "1",
        &byte_secs_for_mib_secs(3_600),
    );

    // 2. Valid active application-Task workload pod (`c-planner-7`, synced) -> EXCLUDED! (9000 ms)
    cluster.add_pod(
        ns,
        make_k8s_pod(
            "worker-valid",
            ns,
            label_prefix,
            Some("c-planner-7"),
            Some("vc-lagerplanung"),
        ),
    );
    prom_srv.add_pod_series(
        ns,
        bucket,
        "worker-valid",
        "9",
        &byte_secs_for_mib_secs(18_000),
    );

    // 3. Unlabelled workload pod (`task = None`, synced) -> INCLUDED + warning (2000 ms)
    cluster.add_pod(
        ns,
        make_k8s_pod(
            "worker-unlabelled",
            ns,
            label_prefix,
            None,
            Some("vc-lagerplanung"),
        ),
    );
    prom_srv.add_pod_series(
        ns,
        bucket,
        "worker-unlabelled",
        "2",
        &byte_secs_for_mib_secs(3_600),
    );

    // 4. `betrieb`-labelled workload pod (rule A5 defense-in-depth, synced) -> INCLUDED + warning (3000 ms)
    cluster.add_pod(
        ns,
        make_k8s_pod(
            "worker-betrieb",
            ns,
            label_prefix,
            Some("betrieb"),
            Some("vc-lagerplanung"),
        ),
    );
    prom_srv.add_pod_series(
        ns,
        bucket,
        "worker-betrieb",
        "3",
        &byte_secs_for_mib_secs(3_600),
    );

    // 5. Spoofed / foreign-Stream Task workload pod (`c-versand-99`, synced) -> INCLUDED + warning (4000 ms)
    cluster.add_pod(
        ns,
        make_k8s_pod(
            "worker-spoofed",
            ns,
            label_prefix,
            Some("c-versand-99"),
            Some("vc-lagerplanung"),
        ),
    );
    prom_srv.add_pod_series(
        ns,
        bucket,
        "worker-spoofed",
        "4",
        &byte_secs_for_mib_secs(3_600),
    );

    // 6. Stale/finished Task from an earlier hour (`c-finished-old`, NOT active in 14Z) -> INCLUDED + warning (500 ms)
    cluster.add_pod(
        ns,
        make_k8s_pod(
            "worker-stale-task",
            ns,
            label_prefix,
            Some("c-finished-old"),
            Some("vc-lagerplanung"),
        ),
    );
    prom_srv.add_pod_series(
        ns,
        bucket,
        "worker-stale-task",
        "0.5",
        &byte_secs_for_mib_secs(3_600),
    );

    let cfg = make_config(
        "nordwerk-eu",
        "nordwerk",
        label_prefix,
        kernel_srv.transport_config(),
        &prom_srv.query_url(),
        kinds.clone(),
        24,
        1024,
    );
    let discovery = FakeDiscovery::new(vec![make_stream_target(
        "lagerplanung",
        Lifecycle::Active,
        PoolKind::Shared,
        true,
    )]);
    let metrics = PrometheusKubeMetricsSource::from_config(&cfg, cluster).unwrap();
    let clock = TestClock::at_iso("2026-11-23T15:00:00Z");

    ensure_parallel_safe_tracing();
    let capture = LogCapture::default();
    let subscriber = build_json_subscriber(LogLevel::Info, capture.clone());
    let _guard = tracing::subscriber::set_default(subscriber);

    let mut reconciler =
        MeteringReconciler::new(cfg, discovery, metrics, task_client, clock).unwrap();
    let report = reconciler.reconcile_hour(bucket).await.unwrap();
    assert_eq!(report.accepted, 1);

    // Expected CPU = 1000 (CP) + 2000 (unlabelled) + 3000 (betrieb) + 4000 (foreign) + 500 (stale) = 10_500 ms!
    // Valid active application pod `c-planner-7` (9000 ms) is strictly EXCLUDED!
    verify_standing_task_journal_invariant(
        &kernel_srv.journal(),
        "lagerplanung",
        "2026-11-23T14Z",
        &kinds.cpu.name,
        10_500,
    )
    .unwrap();

    // Expected memory = 5 included pods * 3600 = 18_000 MiB-s (valid app pod's 18_000 excluded).
    assert_eq!(
        kernel_srv
            .balances()
            .get(&("betrieb/lagerplanung".to_owned(), kinds.memory.name.clone())),
        Some(&18_000)
    );

    let log_lines = capture.lines();
    let events: Vec<&str> = log_lines
        .iter()
        .filter_map(|v| v.get("event").and_then(|e| e.as_str()))
        .collect();
    assert!(
        events.contains(&"metering_unverified_task_label_booked_to_standing_task"),
        "expected spoofed/foreign/stale Task warning in logs, got {events:?}"
    );
    assert!(
        events.contains(&"metering_missing_task_label_booked_to_standing_task"),
        "expected missing Task warning in logs, got {events:?}"
    );
    assert!(
        events.contains(&"metering_standing_task_label_on_workload_pod"),
        "expected betrieb-on-workload warning in logs, got {events:?}"
    );
    let appended_log = log_lines
        .iter()
        .find(|v| v.get("event").and_then(|e| e.as_str()) == Some("metering_usage_appended"))
        .unwrap();
    assert_eq!(
        appended_log.get("task_id").and_then(|v| v.as_str()),
        Some("betrieb")
    );
    assert_eq!(
        appended_log.get("stream").and_then(|v| v.as_str()),
        Some("lagerplanung")
    );
    assert_eq!(
        appended_log.get("hour_utc").and_then(|v| v.as_str()),
        Some("2026-11-23T14Z")
    );
    assert_eq!(
        appended_log.get("idempotency_key").and_then(|v| v.as_str()),
        Some("host-usage.nordwerk.lagerplanung.2026-11-23T14Z")
    );
    assert_eq!(
        appended_log.get("outcome").and_then(|v| v.as_str()),
        Some("accepted")
    );
    assert_no_price_or_currency_fields(appended_log);

    prom_srv.shutdown().await;
    kernel_srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 4: `usesKernel: false` includes EVERY pod even when carrying a Task label
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_uses_kernel_false_includes_all_pods_even_with_task_label() {
    let kernel_srv = MockKernelServer::start().await;
    let kinds = nordwerk_usage_kinds();
    let bucket = UtcHourBucket::new(2026, 11, 23, 14).unwrap();

    let metrics = StaticMetricsSource::default();
    metrics.set(
        "sandbox",
        "2026-11-23T14Z",
        StreamHostMetrics {
            pods: vec![
                PodMetricSample {
                    pod_name: "vc-sandbox-0".to_owned(),
                    task_label: Some("betrieb".to_owned()),
                    ownership: PodOwnership::LayerOwned,
                    cpu_millicore_seconds: 1_500,
                    memory_mib_seconds: 3_600,
                },
                PodMetricSample {
                    pod_name: "tenant-worker-1".to_owned(),
                    task_label: Some("app-task-99".to_owned()),
                    ownership: PodOwnership::SyncedWorkload,
                    cpu_millicore_seconds: 8_500,
                    memory_mib_seconds: 7_200,
                },
            ],
            pvcs: Vec::new(),
            own_pool_nodes: Vec::new(),
        },
    );

    let cfg = make_config(
        "nordwerk-eu",
        "nordwerk",
        "ws.nordwerk.example.org",
        kernel_srv.transport_config(),
        "http://127.0.0.1:9090/api/v1/query",
        kinds.clone(),
        24,
        1024,
    );
    let discovery = FakeDiscovery::new(vec![make_stream_target(
        "sandbox",
        Lifecycle::Active,
        PoolKind::Shared,
        false,
    )]);
    let client = make_kernel_client(&cfg);
    let clock = TestClock::at_iso("2026-11-23T15:00:00Z");

    let mut reconciler = MeteringReconciler::new(cfg, discovery, metrics, client, clock).unwrap();
    let report = reconciler.reconcile_hour(bucket).await.unwrap();
    assert_eq!(report.accepted, 1);

    assert_eq!(kernel_srv.unexpected_stream_tasks_calls(), 0);

    verify_standing_task_journal_invariant(
        &kernel_srv.journal(),
        "sandbox",
        "2026-11-23T14Z",
        &kinds.cpu.name,
        10_000,
    )
    .unwrap();
    assert_eq!(
        kernel_srv
            .balances()
            .get(&("betrieb/sandbox".to_owned(), kinds.memory.name.clone())),
        Some(&10_800)
    );

    kernel_srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 5: Kernel outage resilience (`SPEC.md` §10.2) — buffers 2 hours cleanly
// and replays with EXACT original deterministic keys upon recovery
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_kernel_outage_buffers_two_hours_and_replays_exact_deterministic_keys_on_recovery() {
    let kernel_srv = MockKernelServer::start().await;
    let kinds = nordwerk_usage_kinds();
    let task_client = TaskLookupKernelClient::new(kernel_srv.client());
    task_client.set_stream_tasks("nordwerk", "kern", &["c-job-1"]);

    let metrics = StaticMetricsSource::default();
    metrics.set(
        "kern",
        "2026-11-23T14Z",
        StreamHostMetrics {
            pods: vec![
                PodMetricSample {
                    pod_name: "vc-kern-0".to_owned(),
                    task_label: Some("betrieb".to_owned()),
                    ownership: PodOwnership::LayerOwned,
                    cpu_millicore_seconds: 1_100,
                    memory_mib_seconds: 2_000,
                },
                PodMetricSample {
                    pod_name: "app-job".to_owned(),
                    task_label: Some("c-job-1".to_owned()),
                    ownership: PodOwnership::SyncedWorkload,
                    cpu_millicore_seconds: 9_900,
                    memory_mib_seconds: 8_000,
                },
            ],
            pvcs: Vec::new(),
            own_pool_nodes: Vec::new(),
        },
    );
    metrics.set(
        "plain",
        "2026-11-23T14Z",
        StreamHostMetrics {
            pods: vec![PodMetricSample {
                pod_name: "vc-plain-0".to_owned(),
                task_label: Some("betrieb".to_owned()),
                ownership: PodOwnership::LayerOwned,
                cpu_millicore_seconds: 2_200,
                memory_mib_seconds: 3_000,
            }],
            pvcs: Vec::new(),
            own_pool_nodes: Vec::new(),
        },
    );
    metrics.set(
        "kern",
        "2026-11-23T15Z",
        StreamHostMetrics {
            pods: vec![PodMetricSample {
                pod_name: "vc-kern-0".to_owned(),
                task_label: Some("betrieb".to_owned()),
                ownership: PodOwnership::LayerOwned,
                cpu_millicore_seconds: 1_500,
                memory_mib_seconds: 2_500,
            }],
            pvcs: Vec::new(),
            own_pool_nodes: Vec::new(),
        },
    );
    metrics.set(
        "plain",
        "2026-11-23T15Z",
        StreamHostMetrics {
            pods: vec![PodMetricSample {
                pod_name: "vc-plain-0".to_owned(),
                task_label: Some("betrieb".to_owned()),
                ownership: PodOwnership::LayerOwned,
                cpu_millicore_seconds: 2_600,
                memory_mib_seconds: 3_500,
            }],
            pvcs: Vec::new(),
            own_pool_nodes: Vec::new(),
        },
    );

    let cfg = make_config(
        "nordwerk-eu",
        "nordwerk",
        "ws.nordwerk.example.org",
        kernel_srv.transport_config(),
        "http://127.0.0.1:9090/api/v1/query",
        kinds.clone(),
        24,
        1024,
    );
    let discovery = FakeDiscovery::new(vec![
        make_stream_target("kern", Lifecycle::Active, PoolKind::Shared, true),
        make_stream_target("plain", Lifecycle::Active, PoolKind::Shared, false),
    ]);
    let clock = TestClock::at_iso("2026-11-23T15:02:00Z");

    let mut reconciler =
        MeteringReconciler::new(cfg, discovery, metrics, task_client, clock.clone()).unwrap();

    kernel_srv.set_outage(true);

    // Tick 1 at 15:02Z (completed hour 14Z): both Streams deferred cleanly.
    let t1 = reconciler.reconcile_tick().await.unwrap();
    assert_eq!(t1.accepted, 0);
    assert_eq!(t1.deferred, 2);
    assert_eq!(reconciler.pending_len(), 2);

    // Tick 2 at 16:02Z (completed hour 15Z): both new buckets added, all 4 deferred cleanly.
    clock.set_iso("2026-11-23T16:02:00Z");
    let t2 = reconciler.reconcile_tick().await.unwrap();
    assert_eq!(t2.accepted, 0);
    assert_eq!(t2.deferred, 4);
    assert_eq!(reconciler.pending_len(), 4);
    assert!(kernel_srv.journal().is_empty());

    let buffered_keys: Vec<String> = reconciler
        .pending_buffer()
        .keys_in_order()
        .iter()
        .map(|k| k.idempotency_key("nordwerk"))
        .collect();
    assert_eq!(
        buffered_keys,
        vec![
            "host-usage.nordwerk.kern.2026-11-23T14Z",
            "host-usage.nordwerk.plain.2026-11-23T14Z",
            "host-usage.nordwerk.kern.2026-11-23T15Z",
            "host-usage.nordwerk.plain.2026-11-23T15Z",
        ]
    );

    // Kernel recovers! Next tick at 16:05Z replays all 4 buffered buckets cleanly.
    kernel_srv.set_outage(false);
    clock.set_iso("2026-11-23T16:05:00Z");
    let t3 = reconciler.reconcile_tick().await.unwrap();
    assert_eq!(t3.accepted, 4);
    assert_eq!(t3.deferred, 0);
    assert_eq!(reconciler.pending_len(), 0);

    let journal = kernel_srv.journal();
    assert_eq!(journal.len(), 4);
    verify_standing_task_journal_invariant(
        &journal,
        "kern",
        "2026-11-23T14Z",
        &kinds.cpu.name,
        1_100,
    )
    .unwrap();
    verify_standing_task_journal_invariant(
        &journal,
        "plain",
        "2026-11-23T14Z",
        &kinds.cpu.name,
        2_200,
    )
    .unwrap();
    verify_standing_task_journal_invariant(
        &journal,
        "kern",
        "2026-11-23T15Z",
        &kinds.cpu.name,
        1_500,
    )
    .unwrap();
    verify_standing_task_journal_invariant(
        &journal,
        "plain",
        "2026-11-23T15Z",
        &kinds.cpu.name,
        2_600,
    )
    .unwrap();

    assert_eq!(
        kernel_srv
            .balances()
            .get(&("betrieb/kern".to_owned(), kinds.cpu.name.clone())),
        Some(&(1_100 + 1_500))
    );
    assert_eq!(
        kernel_srv
            .balances()
            .get(&("betrieb/plain".to_owned(), kinds.cpu.name.clone())),
        Some(&(2_200 + 2_600))
    );

    kernel_srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 6: Sleeping Stream books retained PVC storage; completely empty Stream skips
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_sleeping_stream_books_retained_pvc_and_empty_stream_skips_cleanly() {
    let kernel_srv = MockKernelServer::start().await;
    let kinds = nordwerk_usage_kinds();
    let bucket = UtcHourBucket::new(2026, 11, 23, 14).unwrap();

    let metrics = StaticMetricsSource::default();
    metrics.set(
        "asleep",
        "2026-11-23T14Z",
        StreamHostMetrics {
            pods: Vec::new(),
            pvcs: vec![PvcStorageSample {
                pvc_name: "vc-asleep-sqlite".to_owned(),
                storage_gib_hours: 5,
            }],
            own_pool_nodes: Vec::new(),
        },
    );
    metrics.set(
        "empty-detached",
        "2026-11-23T14Z",
        StreamHostMetrics::default(),
    );

    let cfg = make_config(
        "nordwerk-eu",
        "nordwerk",
        "ws.nordwerk.example.org",
        kernel_srv.transport_config(),
        "http://127.0.0.1:9090/api/v1/query",
        kinds.clone(),
        24,
        1024,
    );
    let discovery = FakeDiscovery::new(vec![
        make_stream_target("asleep", Lifecycle::Sleeping, PoolKind::Own, false),
        make_stream_target(
            "empty-detached",
            Lifecycle::Detached,
            PoolKind::Shared,
            false,
        ),
    ]);
    let client = make_kernel_client(&cfg);
    let clock = TestClock::at_iso("2026-11-23T15:00:00Z");

    let mut reconciler = MeteringReconciler::new(cfg, discovery, metrics, client, clock).unwrap();
    let report = reconciler.reconcile_hour(bucket).await.unwrap();

    assert_eq!(report.accepted, 1);
    assert_eq!(report.skipped_empty, 1);
    assert_eq!(kernel_srv.journal().len(), 1);
    let rec = kernel_srv
        .journal()
        .get("host-usage.nordwerk.asleep.2026-11-23T14Z")
        .unwrap()
        .clone();
    assert_eq!(rec.used, BTreeMap::from([(kinds.storage.name, 5)]));

    kernel_srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 7: Startup backfill window & bounded buffer eviction without panicking
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_startup_backfill_and_bounded_buffer_eviction() {
    let kernel_srv = MockKernelServer::start().await;
    let kinds = nordwerk_usage_kinds();
    let metrics = StaticMetricsSource::default();
    for h in ["2026-11-23T12Z", "2026-11-23T13Z", "2026-11-23T14Z"] {
        metrics.set(
            "alpha",
            h,
            StreamHostMetrics {
                pods: vec![PodMetricSample {
                    pod_name: "vc-alpha-0".to_owned(),
                    task_label: Some("betrieb".to_owned()),
                    ownership: PodOwnership::LayerOwned,
                    cpu_millicore_seconds: 1_000,
                    memory_mib_seconds: 500,
                }],
                pvcs: Vec::new(),
                own_pool_nodes: Vec::new(),
            },
        );
    }

    let cfg = make_config(
        "nordwerk-eu",
        "nordwerk",
        "ws.nordwerk.example.org",
        kernel_srv.transport_config(),
        "http://127.0.0.1:9090/api/v1/query",
        kinds.clone(),
        3,
        1024,
    );
    let discovery = FakeDiscovery::new(vec![make_stream_target(
        "alpha",
        Lifecycle::Active,
        PoolKind::Shared,
        false,
    )]);
    let client = make_kernel_client(&cfg);
    let clock = TestClock::at_iso("2026-11-23T15:10:00Z");

    let mut r1 = MeteringReconciler::new(
        cfg.clone(),
        discovery.clone(),
        metrics.clone(),
        client.clone(),
        clock.clone(),
    )
    .unwrap();
    let rep1 = r1.reconcile_startup_backfill().await.unwrap();
    assert_eq!(rep1.accepted, 3);
    assert!(r1.startup_backfill_completed());
    assert_eq!(kernel_srv.journal().len(), 3);

    // Simulated controller restart runs startup backfill again -> all 3 idempotently replayed
    // (`#138` returns identical `200 {chain, chain_seq, key}` without double-booking journal!).
    let mut r2 = MeteringReconciler::new(
        cfg,
        discovery.clone(),
        metrics.clone(),
        client.clone(),
        clock.clone(),
    )
    .unwrap();
    let rep2 = r2.reconcile_startup_backfill().await.unwrap();
    assert_eq!(rep2.accepted, 3);
    assert_eq!(kernel_srv.journal().len(), 3);
    assert_eq!(
        kernel_srv
            .balances()
            .get(&("betrieb/alpha".to_owned(), kinds.cpu.name.clone())),
        Some(&3_000),
        "restart backfill replay must NEVER double-book kernel balances"
    );

    // Part B: buffer cap = 2 during outage evicts oldest deterministically without panicking.
    kernel_srv.set_outage(true);
    let small_cfg = make_config(
        "nordwerk-eu",
        "nordwerk",
        "ws.nordwerk.example.org",
        kernel_srv.transport_config(),
        "http://127.0.0.1:9090/api/v1/query",
        kinds,
        3,
        2,
    );
    let mut r_bounded =
        MeteringReconciler::new(small_cfg, discovery, metrics, client, clock).unwrap();
    let rep_evict = r_bounded.reconcile_startup_backfill().await.unwrap();
    assert_eq!(rep_evict.evicted_on_enqueue, 1);
    assert_eq!(r_bounded.pending_len(), 2);
    assert_eq!(r_bounded.pending_buffer().evicted_total(), 1);
    let kept: Vec<String> = r_bounded
        .pending_buffer()
        .keys_in_order()
        .iter()
        .map(|k| k.bucket.format_utc_hour())
        .collect();
    assert_eq!(kept, vec!["2026-11-23T13Z", "2026-11-23T14Z"]);

    kernel_srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 8: Disjoint `usageKinds` vocabularies (`W7` — zero hardcoded kind names)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_disjoint_usage_kinds_vocabularies_w7_zero_hardcoded_names() {
    let kernel_a = MockKernelServer::start().await;
    let kernel_b = MockKernelServer::start().await;
    let bucket = UtcHourBucket::new(2026, 11, 23, 14).unwrap();

    let raw_metrics = StreamHostMetrics {
        pods: vec![PodMetricSample {
            pod_name: "cp-0".to_owned(),
            task_label: Some("betrieb".to_owned()),
            ownership: PodOwnership::LayerOwned,
            cpu_millicore_seconds: 12_345,
            memory_mib_seconds: 67_890,
        }],
        pvcs: vec![PvcStorageSample {
            pvc_name: "pvc-0".to_owned(),
            storage_gib_hours: 15,
        }],
        own_pool_nodes: vec![OwnPoolNodeSample {
            node_name: "node-0".to_owned(),
            node_seconds: 3_600,
        }],
    };

    let kinds_a = nordwerk_usage_kinds();
    let metrics_a = StaticMetricsSource::default();
    metrics_a.set("versand", "2026-11-23T14Z", raw_metrics.clone());
    let cfg_a = make_config(
        "nordwerk-eu",
        "nordwerk",
        "ws.nordwerk.example.org",
        kernel_a.transport_config(),
        "http://127.0.0.1:9090/api/v1/query",
        kinds_a.clone(),
        24,
        1024,
    );
    let mut rec_a = MeteringReconciler::new(
        cfg_a.clone(),
        FakeDiscovery::new(vec![make_stream_target(
            "versand",
            Lifecycle::Active,
            PoolKind::Own,
            false,
        )]),
        metrics_a,
        make_kernel_client(&cfg_a),
        TestClock::at_iso("2026-11-23T15:00:00Z"),
    )
    .unwrap();
    rec_a.reconcile_hour(bucket).await.unwrap();

    let kinds_b = suedlicht_usage_kinds();
    let metrics_b = StaticMetricsSource::default();
    metrics_b.set("harbor-ops", "2026-11-23T14Z", raw_metrics);
    let cfg_b = make_config(
        "suedlicht-ap",
        "suedlicht",
        "mesh.suedlicht.example.net",
        kernel_b.transport_config(),
        "http://127.0.0.1:9090/api/v1/query",
        kinds_b.clone(),
        24,
        1024,
    );
    let mut rec_b = MeteringReconciler::new(
        cfg_b.clone(),
        FakeDiscovery::new(vec![make_stream_target(
            "harbor-ops",
            Lifecycle::Active,
            PoolKind::Own,
            false,
        )]),
        metrics_b,
        make_kernel_client(&cfg_b),
        TestClock::at_iso("2026-11-23T15:00:00Z"),
    )
    .unwrap();
    rec_b.reconcile_hour(bucket).await.unwrap();

    let rec_a_entry = kernel_a
        .journal()
        .get("host-usage.nordwerk.versand.2026-11-23T14Z")
        .unwrap()
        .clone();
    let rec_b_entry = kernel_b
        .journal()
        .get("host-usage.suedlicht.harbor-ops.2026-11-23T14Z")
        .unwrap()
        .clone();

    let kinds_set_a: BTreeSet<&str> = rec_a_entry.used.keys().map(String::as_str).collect();
    let kinds_set_b: BTreeSet<&str> = rec_b_entry.used.keys().map(String::as_str).collect();
    assert!(
        kinds_set_a.is_disjoint(&kinds_set_b),
        "W7: disjoint usageKinds vocabularies must share zero kind names"
    );

    assert_eq!(
        rec_a_entry.used.get(kinds_a.cpu.name.as_str()),
        Some(&12_345)
    );
    assert_eq!(
        rec_a_entry.used.get(kinds_a.memory.name.as_str()),
        Some(&67_890)
    );
    assert_eq!(
        rec_a_entry.used.get(kinds_a.storage.name.as_str()),
        Some(&15)
    );
    assert_eq!(
        rec_a_entry.used.get(kinds_a.own_node.name.as_str()),
        Some(&3_600)
    );

    assert_eq!(
        rec_b_entry.used.get(kinds_b.cpu.name.as_str()),
        Some(&12_345)
    );
    assert_eq!(
        rec_b_entry.used.get(kinds_b.memory.name.as_str()),
        Some(&67_890)
    );
    assert_eq!(
        rec_b_entry.used.get(kinds_b.storage.name.as_str()),
        Some(&15)
    );
    assert_eq!(
        rec_b_entry.used.get(kinds_b.own_node.name.as_str()),
        Some(&3_600)
    );

    kernel_a.shutdown().await;
    kernel_b.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 9: Zero-price invariant (`W21`) on actual HTTP wire JSON payloads
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_zero_price_or_currency_fields_on_serialized_wire_payload_w21() {
    let kernel_srv = MockKernelServer::start().await;
    let kinds = nordwerk_usage_kinds();
    let bucket = UtcHourBucket::new(2026, 11, 23, 14).unwrap();

    let metrics = StaticMetricsSource::default();
    metrics.set(
        "abrechnung",
        "2026-11-23T14Z",
        StreamHostMetrics {
            pods: vec![PodMetricSample {
                pod_name: "vc-abrechnung-0".to_owned(),
                task_label: Some("betrieb".to_owned()),
                ownership: PodOwnership::LayerOwned,
                cpu_millicore_seconds: 4_000,
                memory_mib_seconds: 8_000,
            }],
            pvcs: vec![PvcStorageSample {
                pvc_name: "vc-abrechnung-db".to_owned(),
                storage_gib_hours: 10,
            }],
            own_pool_nodes: vec![OwnPoolNodeSample {
                node_name: "node-a".to_owned(),
                node_seconds: 3_600,
            }],
        },
    );

    let cfg = make_config(
        "nordwerk-eu",
        "nordwerk",
        "ws.nordwerk.example.org",
        kernel_srv.transport_config(),
        "http://127.0.0.1:9090/api/v1/query",
        kinds,
        24,
        1024,
    );
    let mut reconciler = MeteringReconciler::new(
        cfg.clone(),
        FakeDiscovery::new(vec![make_stream_target(
            "abrechnung",
            Lifecycle::Active,
            PoolKind::Own,
            false,
        )]),
        metrics,
        make_kernel_client(&cfg),
        TestClock::at_iso("2026-11-23T15:00:00Z"),
    )
    .unwrap();
    reconciler.reconcile_hour(bucket).await.unwrap();

    let raw_bodies = kernel_srv.raw_append_bodies();
    assert_eq!(raw_bodies.len(), 1);
    let wire_json: serde_json::Value = serde_json::from_str(&raw_bodies[0]).unwrap();
    assert_no_price_or_currency_fields(&wire_json);
    assert_eq!(kernel_srv.observed_idempotency_headers(), 0);

    let poisoned = r#"{
        "factory": "nordwerk",
        "stream": "abrechnung",
        "task": "betrieb/abrechnung",
        "key": "host-usage.nordwerk.abrechnung.2026-11-23T14Z",
        "from": 1795442400000,
        "to": 1795446000000,
        "currency": "EUR",
        "used": {"host_cpu_mcpu_h": 4000}
    }"#;
    assert!(serde_json::from_str::<UsageAppendRequest>(poisoned).is_err());

    kernel_srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 10: Planted fault (a) — including a valid application-Task pod in
// `betrieb/<stream>` sums FAILS the `C` invariant check!
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_planted_fault_including_valid_application_task_pod_fails_c_invariant() {
    let kernel_srv = MockKernelServer::start().await;
    let kinds = nordwerk_usage_kinds();
    let bucket = UtcHourBucket::new(2026, 11, 23, 14).unwrap();

    let pods = vec![
        PodMetricSample {
            pod_name: "vc-kern-0".to_owned(),
            task_label: Some("betrieb".to_owned()),
            ownership: PodOwnership::LayerOwned,
            cpu_millicore_seconds: 1_000,
            memory_mib_seconds: 2_000,
        },
        PodMetricSample {
            pod_name: "app-worker-1".to_owned(),
            task_label: Some("c-verified-app".to_owned()),
            ownership: PodOwnership::SyncedWorkload,
            cpu_millicore_seconds: 7_500,
            memory_mib_seconds: 9_000,
        },
    ];
    let expected_standing_cpu = 1_000_u64;

    // Planted fault: naively sums ALL pods (double-booking `c-verified-app` into `betrieb/kern`!).
    let faulty_cpu_sum: u64 = pods.iter().map(|p| p.cpu_millicore_seconds).sum();
    let faulty_req = UsageAppendRequest::new(
        "nordwerk",
        StreamName::parse("kern").unwrap(),
        bucket,
        vec![UsageEntry {
            kind: kinds.cpu.name.clone(),
            quantity: faulty_cpu_sum,
        }],
    )
    .unwrap();
    let client = kernel_srv.client();
    let outcome = client.usage_append(&faulty_req).await.unwrap();
    assert!(matches!(outcome, UsageAppendOutcome::Recorded(_)));

    let fault_check = verify_standing_task_journal_invariant(
        &kernel_srv.journal(),
        "kern",
        "2026-11-23T14Z",
        &kinds.cpu.name,
        expected_standing_cpu,
    );
    assert!(
        fault_check.is_err(),
        "planted fault double-booking application-Task pod MUST fail C invariant"
    );

    // Control proof: running the real MeteringReconciler with optional task-lookup hook PASSES!
    let clean_kernel = MockKernelServer::start().await;
    let metrics = StaticMetricsSource::default();
    metrics.set(
        "kern",
        "2026-11-23T14Z",
        StreamHostMetrics {
            pods,
            pvcs: Vec::new(),
            own_pool_nodes: Vec::new(),
        },
    );
    let cfg = make_config(
        "nordwerk-eu",
        "nordwerk",
        "ws.nordwerk.example.org",
        clean_kernel.transport_config(),
        "http://127.0.0.1:9090/api/v1/query",
        kinds.clone(),
        24,
        1024,
    );
    let task_client = TaskLookupKernelClient::new(make_kernel_client(&cfg));
    task_client.set_stream_tasks("nordwerk", "kern", &["c-verified-app"]);
    let mut reconciler = MeteringReconciler::new(
        cfg,
        FakeDiscovery::new(vec![make_stream_target(
            "kern",
            Lifecycle::Active,
            PoolKind::Shared,
            true,
        )]),
        metrics,
        task_client,
        TestClock::at_iso("2026-11-23T15:00:00Z"),
    )
    .unwrap();
    reconciler.reconcile_hour(bucket).await.unwrap();
    verify_standing_task_journal_invariant(
        &clean_kernel.journal(),
        "kern",
        "2026-11-23T14Z",
        &kinds.cpu.name,
        expected_standing_cpu,
    )
    .unwrap();

    clean_kernel.shutdown().await;
    kernel_srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 11: Planted fault (b) — random/non-deterministic key on retry FAILS both
// `HttpKernelMeteringClient` validation AND the `C` journal uniqueness invariant!
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_planted_fault_random_non_deterministic_key_on_retry_fails_c_tests() {
    let kernel_srv = MockKernelServer::start().await;
    let kinds = nordwerk_usage_kinds();
    let stream = StreamName::parse("kern").unwrap();
    let bucket = UtcHourBucket::new(2026, 11, 23, 14).unwrap();
    let client = kernel_srv.client();

    let random_key_req = UsageAppendRequest {
        factory: "nordwerk".to_owned(),
        stream,
        task: "betrieb/kern".to_owned(),
        key: "host-usage.kern.550e8400-e29b-41d4-a716-446655440000".to_owned(),
        from: u64::try_from(bucket.start_unix_secs()).unwrap() * 1_000,
        to: u64::try_from(bucket.end_unix_secs()).unwrap() * 1_000,
        used: BTreeMap::from([(kinds.cpu.name.clone(), 1_000)]),
    };
    let err = client.usage_append(&random_key_req).await.unwrap_err();
    assert_eq!(err.code(), "metering-invalid-request");
    assert_eq!(err.class(), ErrorClass::Invalid);
    assert_eq!(
        kernel_srv.append_http_calls(),
        0,
        "client must refuse non-deterministic key before touching wire"
    );

    let raw_transport = HttpKernelTransport::from_config(&kernel_srv.transport_config()).unwrap();
    for key in [
        "host-usage.kern.2026-11-23T14Z-rand-1",
        "host-usage.kern.2026-11-23T14Z-rand-2",
    ] {
        let body = serde_json::to_vec(&serde_json::json!({
            "factory": "nordwerk",
            "stream": "kern",
            "task": "betrieb/kern",
            "key": key,
            "from": u64::try_from(bucket.start_unix_secs()).unwrap() * 1_000,
            "to": u64::try_from(bucket.end_unix_secs()).unwrap() * 1_000,
            "used": { &kinds.cpu.name: 1000 }
        }))
        .unwrap();
        let resp = raw_transport
            .post_v1(KernelWireRequest::new("usage-append", body).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status, 200,
            "planted random-key POST over TLS 1.3 mTLS must reach mock kernel and record 200"
        );
    }

    assert_eq!(
        kernel_srv.journal().len(),
        2,
        "both planted random-key entries must be recorded in mock kernel journal"
    );
    let fault_err = verify_standing_task_journal_invariant(
        &kernel_srv.journal(),
        "kern",
        "2026-11-23T14Z",
        &kinds.cpu.name,
        1_000,
    )
    .expect_err("planted random-key retry fault MUST fail C uniqueness invariant");
    assert!(
        fault_err.contains("found 2"),
        "C uniqueness invariant must fail specifically due to duplicate records (found 2), got: {fault_err}"
    );

    kernel_srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 12: `400 journal-key-conflict-digest` (and `409 Conflict`) fails
// permanently as `IdempotencyConflict`, NEVER misclassified as converged (`#138`, `H5`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_409_conflict_including_already_exists_fails_permanently_never_converged() {
    let kernel_srv = MockKernelServer::start().await;
    let kinds = nordwerk_usage_kinds();
    let stream = StreamName::parse("kern").unwrap();
    let bucket = UtcHourBucket::new(2026, 11, 23, 14).unwrap();
    let client = kernel_srv.client();

    // First booking accepted (`200 {chain, chain_seq, key}`).
    let first = UsageAppendRequest::new(
        "nordwerk",
        stream.clone(),
        bucket,
        vec![UsageEntry {
            kind: kinds.cpu.name.clone(),
            quantity: 1_000,
        }],
    )
    .unwrap();
    assert!(matches!(
        client.usage_append(&first).await.unwrap(),
        UsageAppendOutcome::Recorded(r) if r.key == first.key && r.chain_seq == 1
    ));

    // Payload mismatch returns `400 journal-key-conflict-digest` -> IdempotencyConflict (`Invalid`).
    let conflicting = UsageAppendRequest::new(
        "nordwerk",
        stream.clone(),
        bucket,
        vec![UsageEntry {
            kind: kinds.cpu.name.clone(),
            quantity: 9_999,
        }],
    )
    .unwrap();
    let err = client.usage_append(&conflicting).await.unwrap_err();
    assert!(matches!(err, MeteringError::IdempotencyConflict { .. }));
    assert_eq!(err.class(), ErrorClass::Invalid);

    // `409 {"code":"journal-key-conflict-digest","class":"invalid"}` (same key under another
    // Factory/Stream per `#138` review) maps to `IdempotencyConflict` (`Invalid`), NEVER converged.
    kernel_srv.set_forced_append_response(Some((
        "409 Conflict",
        r#"{"code":"journal-key-conflict-digest","class":"invalid"}"#,
    )));
    let err_409_conflict = client.usage_append(&first).await.unwrap_err();
    assert!(matches!(
        err_409_conflict,
        MeteringError::IdempotencyConflict { .. }
    ));
    assert_eq!(err_409_conflict.class(), ErrorClass::Invalid);

    // Unknown opaque `409` (e.g., proxy or non-kernel body `{"code":"already_exists"}`) MUST
    // NEVER guess converged (`H5`) and MUST keep the hour buffered (`KernelUnavailable`).
    kernel_srv.set_forced_append_response(Some((
        "409 Conflict",
        r#"{"code":"already_exists","reason":"key already exists"}"#,
    )));
    let err_opaque_409 = client.usage_append(&first).await.unwrap_err();
    assert!(matches!(
        err_opaque_409,
        MeteringError::KernelUnavailable {
            status_code: Some(409),
            ..
        }
    ));

    // `403 {"refused":"usage-denied"}` surfaces `AuthConfigError` (keeps buffered + operator alert),
    // while `400 {"code":"usage-kind-unknown","class":"invalid"}` fails permanently as `KernelRejected`.
    kernel_srv.set_forced_append_response(Some(("403 Forbidden", r#"{"refused":"usage-denied"}"#)));
    assert!(matches!(
        client.usage_append(&first).await.unwrap_err(),
        MeteringError::AuthConfigError {
            status_code: 403,
            refused,
            ..
        } if refused == "usage-denied"
    ));
    kernel_srv.set_forced_append_response(Some((
        "400 Bad Request",
        r#"{"code":"usage-kind-unknown","class":"invalid"}"#,
    )));
    assert!(matches!(
        client.usage_append(&first).await.unwrap_err(),
        MeteringError::KernelRejected {
            status_code: 400,
            ..
        }
    ));
    kernel_srv.set_forced_append_response(None);

    // Reconciler drops permanent 409 conflict without wedging buffer.
    let metrics = StaticMetricsSource::default();
    metrics.set(
        "kern",
        "2026-11-23T14Z",
        StreamHostMetrics {
            pods: vec![PodMetricSample {
                pod_name: "vc-kern-0".to_owned(),
                task_label: Some("betrieb".to_owned()),
                ownership: PodOwnership::LayerOwned,
                cpu_millicore_seconds: 9_999,
                memory_mib_seconds: 0,
            }],
            pvcs: Vec::new(),
            own_pool_nodes: Vec::new(),
        },
    );
    let cfg = make_config(
        "nordwerk-eu",
        "nordwerk",
        "ws.nordwerk.example.org",
        kernel_srv.transport_config(),
        "http://127.0.0.1:9090/api/v1/query",
        kinds,
        24,
        1024,
    );
    let mut reconciler = MeteringReconciler::new(
        cfg,
        FakeDiscovery::new(vec![make_stream_target(
            "kern",
            Lifecycle::Active,
            PoolKind::Shared,
            false,
        )]),
        metrics,
        client,
        TestClock::at_iso("2026-11-23T15:00:00Z"),
    )
    .unwrap();
    let report = reconciler.reconcile_hour(bucket).await.unwrap();
    assert_eq!(report.failed_permanent, 1);
    assert_eq!(
        report.records[0].outcome,
        StreamMeteringOutcome::FailedPermanent {
            error_code: "metering-idempotency-conflict"
        }
    );
    assert_eq!(reconciler.pending_len(), 0);

    kernel_srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 13: Prometheus telemetry outage (`503`) buffers `AwaitingMetrics` and
// re-queries historical UTC hour cleanly on recovery (`SPEC.md` §10.2)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_prometheus_outage_buffers_awaiting_metrics_and_recovers_with_same_key() {
    let kernel_srv = MockKernelServer::start().await;
    let prom_srv = MockPromServer::start().await;
    let cluster = FakeClusterReader::default();

    let label_prefix = "ws.nordwerk.example.org";
    let kinds = nordwerk_usage_kinds();
    let bucket = UtcHourBucket::new(2026, 11, 23, 14).unwrap();
    let ns = "stream-tele";

    cluster.add_pod(
        ns,
        make_k8s_pod("vc-tele-0", ns, label_prefix, Some("betrieb"), None),
    );
    prom_srv.add_pod_series(
        ns,
        bucket,
        "vc-tele-0",
        "3.5",
        &byte_secs_for_mib_secs(3_600),
    );

    let cfg = make_config(
        "nordwerk-eu",
        "nordwerk",
        label_prefix,
        kernel_srv.transport_config(),
        &prom_srv.query_url(),
        kinds.clone(),
        24,
        1024,
    );
    let discovery = FakeDiscovery::new(vec![make_stream_target(
        "tele",
        Lifecycle::Active,
        PoolKind::Shared,
        false,
    )]);
    let metrics = PrometheusKubeMetricsSource::from_config(&cfg, cluster).unwrap();
    let client = make_kernel_client(&cfg);
    let clock = TestClock::at_iso("2026-11-23T15:01:00Z");

    let mut reconciler = MeteringReconciler::new(cfg, discovery, metrics, client, clock).unwrap();

    prom_srv.set_outage(true);
    let rep_down = reconciler.reconcile_tick().await.unwrap();
    assert_eq!(rep_down.deferred, 1);
    assert_eq!(reconciler.pending_len(), 1);
    assert!(kernel_srv.journal().is_empty());

    prom_srv.set_outage(false);
    let rep_up = reconciler.reconcile_tick().await.unwrap();
    assert_eq!(rep_up.accepted, 1);
    assert_eq!(reconciler.pending_len(), 0);
    verify_standing_task_journal_invariant(
        &kernel_srv.journal(),
        "tele",
        "2026-11-23T14Z",
        &kinds.cpu.name,
        3_500,
    )
    .unwrap();

    prom_srv.shutdown().await;
    kernel_srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 14 (B1 regression): Terminated short-lived pods absent from live K8s API
// resolve labels from historical `kube_pod_labels` (never misclassified as
// layer-owned!), and pods with truly missing metadata emit an explicit warning
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_terminated_short_lived_pods_resolve_from_kube_pod_labels_and_unknown_warns() {
    let kernel_srv = MockKernelServer::start().await;
    let prom_srv = MockPromServer::start().await;
    // Empty live K8s pod list — ALL pods ran 14:10-14:40 and already terminated before 15:02!
    let cluster = FakeClusterReader::default();

    let label_prefix = "ws.nordwerk.example.org";
    let kinds = nordwerk_usage_kinds();
    let bucket = UtcHourBucket::new(2026, 11, 23, 14).unwrap();
    let ns = "stream-kern";

    let task_client = TaskLookupKernelClient::new(kernel_srv.client());
    task_client.set_stream_tasks("nordwerk", "kern", &["c-short-run-1"]);

    // 1. Terminated verified app-Task pod -> present in `kube_pod_labels` -> MUST BE EXCLUDED!
    prom_srv.add_pod_series(
        ns,
        bucket,
        "run-pod-verified",
        "8",
        &byte_secs_for_mib_secs(600),
    );
    prom_srv.add_kube_pod_labels(
        ns,
        bucket,
        "run-pod-verified",
        BTreeMap::from([
            (format!("{label_prefix}/task"), "c-short-run-1".to_owned()),
            (
                VCLUSTER_MANAGED_BY_LABEL_KEY.to_owned(),
                "vc-kern".to_owned(),
            ),
        ]),
    );

    // 2. Terminated spoofed-Task pod -> present in `kube_pod_labels` -> MUST BE INCLUDED!
    prom_srv.add_pod_series(
        ns,
        bucket,
        "run-pod-spoofed",
        "2",
        &byte_secs_for_mib_secs(600),
    );
    prom_srv.add_kube_pod_labels(
        ns,
        bucket,
        "run-pod-spoofed",
        BTreeMap::from([
            (format!("{label_prefix}/task"), "fake-task".to_owned()),
            (
                VCLUSTER_MANAGED_BY_LABEL_KEY.to_owned(),
                "vc-kern".to_owned(),
            ),
        ]),
    );

    // 3. Terminated pod absent from BOTH live K8s AND `kube_pod_labels` -> fails closed to
    //    `betrieb/kern` WITH explicit `metering_unknown_pod_metadata_booked_to_standing_task` warning!
    prom_srv.add_pod_series(
        ns,
        bucket,
        "mystery-pod-gone",
        "1.5",
        &byte_secs_for_mib_secs(300),
    );

    let cfg = make_config(
        "nordwerk-eu",
        "nordwerk",
        label_prefix,
        kernel_srv.transport_config(),
        &prom_srv.query_url(),
        kinds.clone(),
        24,
        1024,
    );
    let discovery = FakeDiscovery::new(vec![make_stream_target(
        "kern",
        Lifecycle::Active,
        PoolKind::Shared,
        true,
    )]);
    let metrics = PrometheusKubeMetricsSource::from_config(&cfg, cluster).unwrap();
    let clock = TestClock::at_iso("2026-11-23T15:02:00Z");

    ensure_parallel_safe_tracing();
    let capture = LogCapture::default();
    let subscriber = build_json_subscriber(LogLevel::Info, capture.clone());
    let _guard = tracing::subscriber::set_default(subscriber);

    let mut reconciler =
        MeteringReconciler::new(cfg, discovery, metrics, task_client, clock).unwrap();
    let report = reconciler.reconcile_hour(bucket).await.unwrap();
    assert_eq!(report.accepted, 1);

    // Expected CPU = 2000 (spoofed) + 1500 (unknown) = 3500 ms (`run-pod-verified` 8000 ms EXCLUDED!).
    verify_standing_task_journal_invariant(
        &kernel_srv.journal(),
        "kern",
        "2026-11-23T14Z",
        &kinds.cpu.name,
        3_500,
    )
    .unwrap();
    // Expected Memory = 600 + 300 = 900 MiB-s (partial-hour accurate; verified pod excluded!).
    assert_eq!(
        kernel_srv
            .balances()
            .get(&("betrieb/kern".to_owned(), kinds.memory.name.clone())),
        Some(&900)
    );

    let events: Vec<String> = capture
        .lines()
        .iter()
        .filter_map(|v| v.get("event").and_then(|e| e.as_str()).map(str::to_owned))
        .collect();
    assert!(
        events
            .iter()
            .any(|e| e == "metering_unknown_pod_metadata_booked_to_standing_task"),
        "expected explicit unknown-pod-metadata warning, got {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e == "metering_unverified_task_label_booked_to_standing_task"),
        "expected spoofed task warning for terminated pod, got {events:?}"
    );

    prom_srv.shutdown().await;
    kernel_srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 15 (H1 + H2 regression): Partial-hour memory integration (10 min = 600
// MiB-s) and PVC `creationTimestamp` overlap during startup backfill
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_partial_hour_memory_and_pvc_creation_overlap_during_backfill() {
    let kernel_srv = MockKernelServer::start().await;
    let prom_srv = MockPromServer::start().await;
    let cluster = FakeClusterReader::default();

    let label_prefix = "ws.nordwerk.example.org";
    let kinds = nordwerk_usage_kinds();
    let h12 = UtcHourBucket::new(2026, 11, 23, 12).unwrap();
    let h13 = UtcHourBucket::new(2026, 11, 23, 13).unwrap();
    let h14 = UtcHourBucket::new(2026, 11, 23, 14).unwrap();
    let ns = "stream-partial";

    // PVC created at 13:30:00Z (halfway through 13Z):
    // - 12Z overlap = 0s -> 0 GiB-h (NOT billed for hour before it existed!)
    // - 13Z overlap = 1800s -> 10 GiB * 0.5h = 5 GiB-h
    // - 14Z overlap = 3600s -> 10 GiB * 1.0h = 10 GiB-h
    cluster.add_pvc(
        ns,
        make_k8s_pvc("pvc-new", ns, "10Gi", Some(h13.start_unix_secs() + 1800)),
    );

    // Partial-hour pod in 14Z: ran 10 minutes (600s) at 1 MiB -> 600 MiB-seconds (NOT 3600!).
    cluster.add_pod(
        ns,
        make_k8s_pod("vc-partial-0", ns, label_prefix, Some("betrieb"), None),
    );
    prom_srv.add_pod_series(ns, h14, "vc-partial-0", "1", &byte_secs_for_mib_secs(600));

    let cfg = make_config(
        "nordwerk-eu",
        "nordwerk",
        label_prefix,
        kernel_srv.transport_config(),
        &prom_srv.query_url(),
        kinds.clone(),
        3,
        1024,
    );
    let discovery = FakeDiscovery::new(vec![make_stream_target(
        "partial",
        Lifecycle::Active,
        PoolKind::Shared,
        false,
    )]);
    let metrics = PrometheusKubeMetricsSource::from_config(&cfg, cluster).unwrap();
    let client = make_kernel_client(&cfg);
    let clock = TestClock::at_iso("2026-11-23T15:05:00Z");

    let mut reconciler = MeteringReconciler::new(cfg, discovery, metrics, client, clock).unwrap();
    let report = reconciler.reconcile_startup_backfill().await.unwrap();

    // 12Z has 0 pods + 0 PVC overlap -> SkippedEmpty; 13Z -> Accepted (5 GiB-h); 14Z -> Accepted!
    assert_eq!(report.skipped_empty, 1);
    assert_eq!(report.accepted, 2);

    let journal = kernel_srv.journal();
    assert!(
        !journal
            .contains_key(&h12.idempotency_key("nordwerk", &StreamName::parse("partial").unwrap()))
    );

    let rec_13 = journal
        .get("host-usage.nordwerk.partial.2026-11-23T13Z")
        .unwrap();
    assert_eq!(
        rec_13.used,
        BTreeMap::from([(kinds.storage.name.clone(), 5)])
    );

    let rec_14 = journal
        .get("host-usage.nordwerk.partial.2026-11-23T14Z")
        .unwrap();
    assert_eq!(rec_14.used.get(kinds.memory.name.as_str()), Some(&600));
    assert_eq!(rec_14.used.get(kinds.storage.name.as_str()), Some(&10));

    prom_srv.shutdown().await;
    kernel_srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 16 (H3 regression): Healthy startup backfill of 60 Streams x 24 hours
// (1,440 stream-hours > default 1,024 buffer cap) completes with ZERO evictions
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_healthy_startup_backfill_exceeding_buffer_cap_evicts_zero_buckets() {
    let kernel_srv = MockKernelServer::start().await;
    let kinds = nordwerk_usage_kinds();

    let streams: Vec<StreamMeteringTarget> = (0..60)
        .map(|i| {
            make_stream_target(
                &format!("s{i:02}"),
                Lifecycle::Active,
                PoolKind::Shared,
                false,
            )
        })
        .collect();
    let metrics = StaticMetricsSource::default();
    metrics.set_default(StreamHostMetrics {
        pods: vec![PodMetricSample {
            pod_name: "cp-0".to_owned(),
            task_label: Some("betrieb".to_owned()),
            ownership: PodOwnership::LayerOwned,
            cpu_millicore_seconds: 100,
            memory_mib_seconds: 100,
        }],
        pvcs: Vec::new(),
        own_pool_nodes: Vec::new(),
    });

    let cfg = make_config(
        "nordwerk-eu",
        "nordwerk",
        "ws.nordwerk.example.org",
        kernel_srv.transport_config(),
        "http://127.0.0.1:9090/api/v1/query",
        kinds,
        24,
        DEFAULT_MAX_PENDING_BUCKETS,
    );
    let discovery = FakeDiscovery::new(streams);
    let client = make_kernel_client(&cfg);
    let clock = TestClock::at_iso("2026-11-23T15:05:00Z");

    let mut reconciler = MeteringReconciler::new(cfg, discovery, metrics, client, clock).unwrap();
    let report = reconciler.reconcile_startup_backfill().await.unwrap();

    assert_eq!(report.accepted, 60 * 24);
    assert_eq!(report.evicted_on_enqueue, 0);
    assert_eq!(reconciler.pending_buffer().evicted_total(), 0);
    assert_eq!(reconciler.pending_len(), 0);
    assert_eq!(kernel_srv.journal().len(), 60 * 24);

    kernel_srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 17 (M1 + M2 + M5 + M6 regressions): fail-fast https, startup backfill
// recovery after discovery failure, settle delay, and kernel circuit breaker
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_fail_fast_https_backfill_retry_settle_delay_and_circuit_breaker() {
    let kernel_srv = MockKernelServer::start().await;
    let kinds = nordwerk_usage_kinds();

    // M1: Plain `http://` (even on loopback) fails fast at startup for SPIFFE mTLS kernel
    // transport; `https://` Prometheus URLs are accepted (TLS via rustls + aws-lc-rs) and
    // non-HTTP schemes fail fast at `MeteringConfig::new`.
    assert!(
        KernelTransportConfig::spiffe_mtls(
            "http://127.0.0.1:8443",
            kernel_srv.spiffe_config(),
            Duration::from_secs(5),
        )
        .is_err()
    );
    let mtls_transport = kernel_srv.transport_config();
    let https_cfg = MeteringConfig::new(
        DnsLabel::parse("nordwerk-eu", "installationName").unwrap(),
        DnsLabel::parse("nordwerk", "factory").unwrap(),
        "ws.nordwerk.example.org",
        mtls_transport.clone(),
        "https://prometheus.internal:9090/api/v1/query",
        kinds.clone(),
        Duration::from_secs(1),
        24,
        1024,
    )
    .unwrap();
    assert_eq!(
        https_cfg.metrics_query_url(),
        "https://prometheus.internal:9090/api/v1/query"
    );

    let grpc_err = MeteringConfig::new(
        DnsLabel::parse("nordwerk-eu", "installationName").unwrap(),
        DnsLabel::parse("nordwerk", "factory").unwrap(),
        "ws.nordwerk.example.org",
        mtls_transport.clone(),
        "grpc://prometheus.internal:9090/api/v1/query",
        kinds.clone(),
        Duration::from_secs(1),
        24,
        1024,
    )
    .unwrap_err();
    assert!(matches!(
        grpc_err,
        MeteringError::UnsupportedTransport {
            field: "metricsQuery",
            scheme: "grpc",
            ..
        }
    ));

    // M2 + M5: Startup backfill with 120s settle delay and transient discovery outage.
    let discovery = FakeDiscovery::new(vec![
        make_stream_target("s1", Lifecycle::Active, PoolKind::Shared, false),
        make_stream_target("s2", Lifecycle::Active, PoolKind::Shared, false),
        make_stream_target("s3", Lifecycle::Active, PoolKind::Shared, false),
        make_stream_target("s4", Lifecycle::Active, PoolKind::Shared, false),
        make_stream_target("s5", Lifecycle::Active, PoolKind::Shared, false),
    ]);
    let metrics = StaticMetricsSource::default();
    metrics.set_default(StreamHostMetrics {
        pods: vec![PodMetricSample {
            pod_name: "cp-0".to_owned(),
            task_label: Some("betrieb".to_owned()),
            ownership: PodOwnership::LayerOwned,
            cpu_millicore_seconds: 500,
            memory_mib_seconds: 500,
        }],
        pvcs: Vec::new(),
        own_pool_nodes: Vec::new(),
    });

    // Configure 120-second settle delay (`M5`) and 3-hour backfill window.
    let cfg = MeteringConfig::new(
        DnsLabel::parse("nordwerk-eu", "installationName").unwrap(),
        DnsLabel::parse("nordwerk", "factory").unwrap(),
        "ws.nordwerk.example.org",
        mtls_transport,
        "http://127.0.0.1:9090/api/v1/query",
        kinds,
        Duration::from_secs(1),
        3,
        1024,
    )
    .unwrap()
    .with_settle_delay(Duration::from_secs(120))
    .unwrap();
    let client = make_kernel_client(&cfg);
    // At 15:01:00Z with 120s settle delay, 14Z is NOT yet settled; latest settled is 13Z!
    let clock = TestClock::at_iso("2026-11-23T15:01:00Z");

    let mut reconciler =
        MeteringReconciler::new(cfg, discovery.clone(), metrics, client, clock.clone()).unwrap();

    // M2: Initial discovery outage leaves `startup_backfill_completed == false`.
    discovery.set_unavailable(true);
    assert!(reconciler.reconcile_startup_backfill().await.is_err());
    assert!(!reconciler.startup_backfill_completed());

    // Discovery recovers: retrying `reconcile_startup_backfill` books all 3 settled hours
    // (11Z, 12Z, 13Z) for 5 Streams = 15 records, and does NOT book unsettled 14Z yet!
    discovery.set_unavailable(false);
    let rep_bf = reconciler.reconcile_startup_backfill().await.unwrap();
    assert!(reconciler.startup_backfill_completed());
    assert_eq!(rep_bf.accepted, 15);
    assert!(
        !kernel_srv
            .journal()
            .contains_key("host-usage.nordwerk.s1.2026-11-23T14Z")
    );

    // M5 + M6: Advance clock to 15:02:00Z (14Z is now settled!) while kernel is DOWN (503).
    // With 5 Streams queued, per-pass circuit breaker must make ONLY 1 HTTP call to kernel
    // instead of hammering it 5 times!
    let calls_before_outage = kernel_srv.append_http_calls();
    kernel_srv.set_outage(true);
    clock.set_iso("2026-11-23T15:02:00Z");
    let rep_circuit = reconciler.reconcile_tick().await.unwrap();
    assert_eq!(rep_circuit.deferred, 5);
    assert_eq!(reconciler.pending_len(), 5);
    assert_eq!(
        kernel_srv.append_http_calls() - calls_before_outage,
        1,
        "M6 circuit breaker must stop calling dead kernel after first 503 in a pass"
    );

    // Kernel recovers -> all 5 Streams for 14Z converge cleanly!
    kernel_srv.set_outage(false);
    let rep_recover = reconciler.reconcile_tick().await.unwrap();
    assert_eq!(rep_recover.accepted, 5);
    assert_eq!(reconciler.pending_len(), 0);
    assert!(
        kernel_srv
            .journal()
            .contains_key("host-usage.nordwerk.s1.2026-11-23T14Z")
    );

    kernel_srv.shutdown().await;
}

#[tokio::test]
async fn test_401_workload_chain_keeps_hour_buffered_and_replays_after_recovery() {
    let kernel_srv = MockKernelServer::start().await;
    let kinds = nordwerk_usage_kinds();
    let bucket = UtcHourBucket::new(2026, 11, 23, 14).unwrap();

    let metrics = StaticMetricsSource::default();
    metrics.set(
        "kern",
        "2026-11-23T14Z",
        StreamHostMetrics {
            pods: vec![PodMetricSample {
                pod_name: "vc-kern-0".to_owned(),
                task_label: Some("betrieb".to_owned()),
                ownership: PodOwnership::LayerOwned,
                cpu_millicore_seconds: 2_500,
                memory_mib_seconds: 1_200,
            }],
            pvcs: Vec::new(),
            own_pool_nodes: Vec::new(),
        },
    );

    let cfg = make_config(
        "nordwerk-eu",
        "nordwerk",
        "ws.nordwerk.example.org",
        kernel_srv.transport_config(),
        "http://127.0.0.1:9090/api/v1/query",
        kinds.clone(),
        24,
        1024,
    );
    let discovery = FakeDiscovery::new(vec![make_stream_target(
        "kern",
        Lifecycle::Active,
        PoolKind::Shared,
        true,
    )]);
    let client = make_kernel_client(&cfg);
    let clock = TestClock::at_iso("2026-11-23T15:02:00Z");

    let cfg_for_respawn = cfg.clone();
    let discovery_for_respawn = discovery.clone();
    let metrics_for_respawn = metrics.clone();
    let client_for_respawn = client.clone();
    let clock_for_respawn = TestClock::at_iso("2026-11-23T16:02:00Z");

    let mut reconciler =
        MeteringReconciler::new(cfg, discovery, metrics.clone(), client, clock).unwrap();

    // Wire a live ProbeServer + ProbeState so we verify both Prometheus `/metrics` and `/readyz`!
    let probe_state = workspace_controller::probes::ProbeState::new();
    probe_state.set_ready(true, true);
    reconciler = reconciler.with_probe_state(probe_state.clone());
    let (probe_stop_tx, probe_stop_rx) = watch::channel(false);
    let probe_srv = workspace_controller::probes::ProbeServer::start(
        "127.0.0.1:0".parse().unwrap(),
        probe_state.clone(),
        probe_stop_rx,
    )
    .await
    .unwrap();
    let probe_addr = probe_srv.local_addr();

    let http_get = |path: &'static str| async move {
        let mut s = tokio::net::TcpStream::connect(probe_addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8(out).unwrap()
    };

    // 1. Transient 401 rotation/clock-skew codes (`token-expired`, `workload-early`):
    //    MUST keep bucket buffered AND leave `/readyz` 200 OK with auth_config_error_total == 0!
    for transient in ["token-expired", "workload-early"] {
        let body = format!(r#"{{"refused":"{transient}"}}"#);
        kernel_srv.set_forced_append_response(Some(("401 Unauthorized", &body)));
        let rep = reconciler.reconcile_hour(bucket).await.unwrap();
        assert_eq!(rep.deferred, 1);
        assert_eq!(rep.failed_permanent, 0);
        assert_eq!(rep.auth_config_errors, 0);
        assert_eq!(reconciler.pending_len(), 1);
        assert!(reconciler.auth_config_healthy());
        assert_eq!(reconciler.auth_config_error_total(), 0);
        let readyz = http_get("/readyz").await;
        assert!(
            readyz.starts_with("HTTP/1.1 200 OK"),
            "transient 401 `{transient}` must not degrade /readyz: {readyz}"
        );
        let prom = http_get("/metrics").await;
        assert!(prom.contains("workspace_metering_auth_config_error_total 0\n"));
        assert!(prom.contains("workspace_metering_auth_config_healthy 1\n"));
    }

    // 2. Persistent 401 credential/configuration codes (`token-audience`, `workload-chain`) AND
    //    403 missing-right refusals (`usage-denied`, `stream-denied`):
    //    MUST keep bucket buffered (zero dropped hours) AND immediately surface an operator-visible
    //    configuration error on BOTH `/metrics` AND `/readyz` (503 metering-auth-config-error)!
    for (http_status, config_err) in [
        ("401 Unauthorized", "token-audience"),
        ("401 Unauthorized", "workload-chain"),
        ("403 Forbidden", "usage-denied"),
        ("403 Forbidden", "stream-denied"),
    ] {
        let body = format!(r#"{{"refused":"{config_err}"}}"#);
        kernel_srv.set_forced_append_response(Some((http_status, &body)));
        let rep_cfg = reconciler.flush_pending().await;
        assert_eq!(rep_cfg.deferred, 1);
        assert_eq!(rep_cfg.failed_permanent, 0);
        assert_eq!(rep_cfg.auth_config_errors, 1);
        assert_eq!(reconciler.pending_len(), 1);
        assert!(!reconciler.auth_config_healthy());
        assert_eq!(reconciler.last_auth_config_error(), Some(config_err));
        assert!(kernel_srv.journal().is_empty());

        let readyz = http_get("/readyz").await;
        assert!(
            readyz.starts_with("HTTP/1.1 503 Service Unavailable"),
            "persistent {http_status} `{config_err}` must degrade /readyz to 503: {readyz}"
        );
        assert!(readyz.contains("metering-auth-config-error"));
        let prom = http_get("/metrics").await;
        assert!(prom.contains("workspace_metering_auth_config_healthy 0\n"));
    }
    assert_eq!(reconciler.auth_config_error_total(), 4);
    let prom_degraded = http_get("/metrics").await;
    assert!(prom_degraded.contains("workspace_metering_auth_config_error_total 4\n"));

    // 2b. Item 4: ANY non-401/non-403 HTTP answer from the kernel (e.g., `400 node-call-unknown`
    //     or `503 journal-unavailable`) immediately clears `/readyz` back to 200 OK while keeping
    //     the hour buffered — readiness must not remain stuck red once credentials/rights pass!
    kernel_srv.set_forced_append_response(Some((
        "400 Bad Request",
        r#"{"code":"node-call-unknown","class":"invalid"}"#,
    )));
    let rep_non_auth = reconciler.flush_pending().await;
    assert_eq!(rep_non_auth.deferred, 1);
    assert_eq!(rep_non_auth.failed_permanent, 0);
    assert_eq!(reconciler.pending_len(), 1);
    assert!(reconciler.auth_config_healthy());
    assert!(http_get("/readyz").await.starts_with("HTTP/1.1 200 OK"));
    assert!(
        http_get("/metrics")
            .await
            .contains("workspace_metering_auth_config_healthy 1\n")
    );

    // Re-degrade with 401 so step 3 also proves 200 recovery clears `/readyz`.
    kernel_srv.set_forced_append_response(Some((
        "401 Unauthorized",
        r#"{"refused":"workload-chain"}"#,
    )));
    let _ = reconciler.flush_pending().await;
    assert!(!reconciler.auth_config_healthy());
    assert!(
        http_get("/readyz")
            .await
            .starts_with("HTTP/1.1 503 Service Unavailable")
    );

    // 3. Once credentials recover, flushing pending books the exact original UTC hour AND
    //    restores `/readyz` to 200 OK + `workspace_metering_auth_config_healthy 1`!
    kernel_srv.set_forced_append_response(None);
    let rep_recovered = reconciler.flush_pending().await;
    assert_eq!(rep_recovered.accepted, 1);
    assert_eq!(reconciler.pending_len(), 0);
    assert!(reconciler.auth_config_healthy());
    assert_eq!(reconciler.last_auth_config_error(), None);
    let readyz_ok = http_get("/readyz").await;
    assert!(readyz_ok.starts_with("HTTP/1.1 200 OK"));
    let prom_ok = http_get("/metrics").await;
    assert!(prom_ok.contains("workspace_metering_auth_config_error_total 5\n"));
    assert!(prom_ok.contains("workspace_metering_auth_config_healthy 1\n"));
    verify_standing_task_journal_invariant(
        &kernel_srv.journal(),
        "kern",
        "2026-11-23T14Z",
        &kinds.cpu.name,
        2_500,
    )
    .unwrap();

    // 4. Leader respawn recovery: if a prior reconciler leaves shared `ProbeState` degraded
    //    (`503`), a freshly constructed reconciler sharing that `ProbeState` initializes from it
    //    and restores `/readyz` to `200 OK` on its first successful flush!
    let bucket_respawn = UtcHourBucket::new(2026, 11, 23, 15).unwrap();
    metrics.set(
        "kern",
        "2026-11-23T15Z",
        StreamHostMetrics {
            pods: vec![PodMetricSample {
                pod_name: "vc-kern-0".to_owned(),
                task_label: Some("betrieb".to_owned()),
                ownership: PodOwnership::LayerOwned,
                cpu_millicore_seconds: 1_100,
                memory_mib_seconds: 500,
            }],
            pvcs: Vec::new(),
            own_pool_nodes: Vec::new(),
        },
    );
    kernel_srv.set_forced_append_response(Some((
        "401 Unauthorized",
        r#"{"refused":"workload-chain"}"#,
    )));
    let _ = reconciler.reconcile_hour(bucket_respawn).await.unwrap();
    assert!(!probe_state.is_metering_auth_healthy());
    assert!(
        http_get("/readyz")
            .await
            .starts_with("HTTP/1.1 503 Service Unavailable")
    );

    let mut respawned = MeteringReconciler::new(
        cfg_for_respawn,
        discovery_for_respawn,
        metrics_for_respawn,
        client_for_respawn,
        clock_for_respawn,
    )
    .unwrap()
    .with_probe_state(probe_state.clone());
    assert!(!respawned.auth_config_healthy());

    kernel_srv.set_forced_append_response(None);
    let rep_respawned = respawned.reconcile_hour(bucket_respawn).await.unwrap();
    assert_eq!(rep_respawned.accepted, 1);
    assert!(respawned.auth_config_healthy());
    assert!(probe_state.is_metering_auth_healthy());
    assert!(http_get("/readyz").await.starts_with("HTTP/1.1 200 OK"));
    let prom_respawned = http_get("/metrics").await;
    assert!(prom_respawned.contains("workspace_metering_auth_config_error_total 6\n"));
    assert!(prom_respawned.contains("workspace_metering_auth_config_healthy 1\n"));

    let _ = probe_stop_tx.send(true);
    probe_srv.join(Duration::from_secs(1)).await;
    kernel_srv.shutdown().await;
}

#[tokio::test]
async fn test_unknown_400_404_and_307_keep_hour_buffered_while_known_rejections_drop() {
    let kernel_srv = MockKernelServer::start().await;
    let kinds = nordwerk_usage_kinds();
    let bucket = UtcHourBucket::new(2026, 11, 23, 14).unwrap();

    let metrics = StaticMetricsSource::default();
    metrics.set(
        "kern",
        "2026-11-23T14Z",
        StreamHostMetrics {
            pods: vec![PodMetricSample {
                pod_name: "vc-kern-0".to_owned(),
                task_label: Some("betrieb".to_owned()),
                ownership: PodOwnership::LayerOwned,
                cpu_millicore_seconds: 1_800,
                memory_mib_seconds: 900,
            }],
            pvcs: Vec::new(),
            own_pool_nodes: Vec::new(),
        },
    );

    let cfg = make_config(
        "nordwerk-eu",
        "nordwerk",
        "ws.nordwerk.example.org",
        kernel_srv.transport_config(),
        "http://127.0.0.1:9090/api/v1/query",
        kinds.clone(),
        24,
        1024,
    );
    let discovery = FakeDiscovery::new(vec![make_stream_target(
        "kern",
        Lifecycle::Active,
        PoolKind::Shared,
        true,
    )]);
    let client = make_kernel_client(&cfg);
    let clock = TestClock::at_iso("2026-11-23T15:02:00Z");
    let mut reconciler = MeteringReconciler::new(cfg, discovery, metrics, client, clock).unwrap();

    // Point 2: `400 node-call-unknown` (live `9bc016e` before `#138` merges), `400 journal-stale`,
    // `400 usage-overflow`, proxy `404`, redirect `307`, malformed `200 OK` proxy HTML, and
    // `200 OK` receipt-key mismatch MUST ALL keep the completed UTC hour buffered!
    let buffered_cases = [
        (
            "400 Bad Request",
            r#"{"code":"node-call-unknown","class":"invalid"}"#,
        ),
        (
            "400 Bad Request",
            r#"{"code":"journal-stale","class":"invalid"}"#,
        ),
        (
            "400 Bad Request",
            r#"{"code":"usage-overflow","class":"invalid"}"#,
        ),
        ("404 Not Found", "not found"),
        ("307 Temporary Redirect", ""),
        ("200 OK", "<html>proxy captive page</html>"),
        (
            "200 OK",
            r#"{"chain":"betrieb/kern","chain_seq":1,"key":"wrong-receipt-key"}"#,
        ),
    ];
    for (idx, (status, body)) in buffered_cases.iter().enumerate() {
        kernel_srv.set_forced_append_response(Some((status, body)));
        let rep = if idx == 0 {
            reconciler.reconcile_hour(bucket).await.unwrap()
        } else {
            reconciler.flush_pending().await
        };
        assert_eq!(rep.deferred, 1, "{status} {body} must defer");
        assert_eq!(rep.failed_permanent, 0, "{status} {body} must NOT drop");
        assert_eq!(
            reconciler.pending_len(),
            1,
            "{status} {body} must remain buffered"
        );
    }

    // Recovery delivers the exact buffered UTC hour intact.
    kernel_srv.set_forced_append_response(None);
    let rep_ok = reconciler.flush_pending().await;
    assert_eq!(rep_ok.accepted, 1);
    assert_eq!(reconciler.pending_len(), 0);
    verify_standing_task_journal_invariant(
        &kernel_srv.journal(),
        "kern",
        "2026-11-23T14Z",
        &kinds.cpu.name,
        1_800,
    )
    .unwrap();

    // Explicit permanent contract rejections (`400 usage-kind-unknown`, `400 node-request-invalid`)
    // drop the bucket cleanly; `403 usage-denied` stays buffered as `AuthConfigError`.
    let metrics2 = StaticMetricsSource::default();
    for h in [15_u8, 16, 17] {
        metrics2.set(
            "kern",
            &format!("2026-11-23T{h:02}Z"),
            StreamHostMetrics {
                pods: vec![PodMetricSample {
                    pod_name: "vc-kern-0".to_owned(),
                    task_label: Some("betrieb".to_owned()),
                    ownership: PodOwnership::LayerOwned,
                    cpu_millicore_seconds: 500,
                    memory_mib_seconds: 500,
                }],
                pvcs: Vec::new(),
                own_pool_nodes: Vec::new(),
            },
        );
    }
    let cfg2 = make_config(
        "nordwerk-eu",
        "nordwerk",
        "ws.nordwerk.example.org",
        kernel_srv.transport_config(),
        "http://127.0.0.1:9090/api/v1/query",
        kinds.clone(),
        24,
        1024,
    );
    let client2 = make_kernel_client(&cfg2);
    let mut rec2 = MeteringReconciler::new(
        cfg2,
        FakeDiscovery::new(vec![make_stream_target(
            "kern",
            Lifecycle::Active,
            PoolKind::Shared,
            true,
        )]),
        metrics2,
        client2,
        TestClock::at_iso("2026-11-23T18:05:00Z"),
    )
    .unwrap();
    for (b, status, body) in [
        (
            UtcHourBucket::new(2026, 11, 23, 15).unwrap(),
            "400 Bad Request",
            r#"{"code":"usage-kind-unknown","class":"invalid"}"#,
        ),
        (
            UtcHourBucket::new(2026, 11, 23, 16).unwrap(),
            "400 Bad Request",
            r#"{"code":"node-request-invalid","class":"invalid"}"#,
        ),
    ] {
        kernel_srv.set_forced_append_response(Some((status, body)));
        let rep = rec2.reconcile_hour(b).await.unwrap();
        assert_eq!(
            rep.failed_permanent, 1,
            "{status} {body} must reject permanently"
        );
        assert_eq!(rec2.pending_len(), 0, "{status} {body} must drop bucket");
    }

    // `403 usage-denied` MUST keep the bucket buffered and report `AuthConfigError`.
    kernel_srv.set_forced_append_response(Some(("403 Forbidden", r#"{"refused":"usage-denied"}"#)));
    let rep_403 = rec2
        .reconcile_hour(UtcHourBucket::new(2026, 11, 23, 17).unwrap())
        .await
        .unwrap();
    assert_eq!(rep_403.deferred, 1);
    assert_eq!(rep_403.failed_permanent, 0);
    assert_eq!(rep_403.auth_config_errors, 1);
    assert_eq!(rec2.pending_len(), 1);
    assert!(!rec2.auth_config_healthy());

    kernel_srv.shutdown().await;
}

/// Proves Item 3: a malformed `200` response (`KernelInvalidResponse`) on an older hour keeps that
/// hour buffered AND increments `workspace_metering_invalid_response_total` WITHOUT tripping the
/// pass circuit breaker, so later hours flush cleanly in the same pass!
#[tokio::test]
async fn test_kernel_invalid_200_does_not_stall_later_hours_and_increments_metric() {
    #[derive(Clone)]
    struct OneBadBucketKernel {
        bad_key: String,
        accepted: Arc<Mutex<Vec<String>>>,
    }

    impl KernelMeteringClient for OneBadBucketKernel {
        async fn usage_append(
            &self,
            request: &UsageAppendRequest,
        ) -> Result<UsageAppendOutcome, MeteringError> {
            if request.key == self.bad_key {
                return Err(MeteringError::KernelInvalidResponse {
                    operation: "usage_append",
                    reason: "simulated malformed 200 proxy payload",
                });
            }
            self.accepted.lock().unwrap().push(request.key.clone());
            Ok(UsageAppendOutcome::Recorded(
                workspace_controller::metering::UsageAppendReceipt {
                    chain: format!("verbrauch/nordwerk/{}", request.task),
                    chain_seq: 1,
                    key: request.key.clone(),
                },
            ))
        }
    }

    let kinds = nordwerk_usage_kinds();
    let b1 = UtcHourBucket::new(2026, 11, 23, 14).unwrap();
    let b2 = UtcHourBucket::new(2026, 11, 23, 15).unwrap();
    let metrics = StaticMetricsSource::default();
    for h in ["2026-11-23T14Z", "2026-11-23T15Z"] {
        metrics.set(
            "kern",
            h,
            StreamHostMetrics {
                pods: vec![PodMetricSample {
                    pod_name: "vc-kern-0".to_owned(),
                    task_label: Some("betrieb".to_owned()),
                    ownership: PodOwnership::LayerOwned,
                    cpu_millicore_seconds: 1_000,
                    memory_mib_seconds: 500,
                }],
                pvcs: Vec::new(),
                own_pool_nodes: Vec::new(),
            },
        );
    }

    let cfg = make_config(
        "nordwerk-eu",
        "nordwerk",
        "ws.nordwerk.example.org",
        dummy_spiffe_transport("https://127.0.0.1:18443"),
        "http://127.0.0.1:9090/api/v1/query",
        kinds,
        24,
        1024,
    );
    let accepted = Arc::new(Mutex::new(Vec::new()));
    let kernel = OneBadBucketKernel {
        bad_key: "host-usage.nordwerk.kern.2026-11-23T14Z".to_owned(),
        accepted: Arc::clone(&accepted),
    };
    let probe_state = workspace_controller::probes::ProbeState::new();
    probe_state.set_ready(true, true);
    let mut reconciler = MeteringReconciler::new(
        cfg,
        FakeDiscovery::new(vec![make_stream_target(
            "kern",
            Lifecycle::Active,
            PoolKind::Shared,
            true,
        )]),
        metrics,
        kernel,
        TestClock::at_iso("2026-11-23T16:05:00Z"),
    )
    .unwrap()
    .with_probe_state(probe_state.clone());

    // First hour hits KernelInvalidResponse -> stays buffered, metric increments to 1.
    let rep1 = reconciler.reconcile_hour(b1).await.unwrap();
    assert_eq!(rep1.deferred, 1);
    assert_eq!(rep1.failed_permanent, 0);
    assert_eq!(reconciler.pending_len(), 1);
    assert_eq!(reconciler.invalid_response_total(), 1);

    // Enqueue second hour and run a single flush pass: b1 fails with KernelInvalidResponse again,
    // yet b2 MUST NOT be blocked by a tripped circuit and MUST flush and be accepted in this pass!
    let rep2 = reconciler.reconcile_hour(b2).await.unwrap();
    assert_eq!(rep2.deferred, 1, "b1 stays deferred");
    assert_eq!(
        rep2.accepted, 1,
        "b2 must flush without being stalled by b1"
    );
    assert_eq!(rep2.failed_permanent, 0);
    assert_eq!(reconciler.pending_len(), 1, "only b1 remains buffered");
    assert_eq!(reconciler.invalid_response_total(), 2);
    assert_eq!(
        accepted.lock().unwrap().as_slice(),
        &["host-usage.nordwerk.kern.2026-11-23T15Z"]
    );
    let prom = probe_state.render_prometheus_metrics();
    assert!(prom.contains("workspace_metering_invalid_response_total 2\n"));
}
