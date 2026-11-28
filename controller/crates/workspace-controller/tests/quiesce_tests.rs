//! Feature: WS8b
//!
//! Offline `C` tests and planted-fault proofs for `WS8b`: kernel `K4` read-only PR activity gate
//! (`stream-open`) and `K5` merge/lifecycle quiesce & resume reconciler (`stream-quiesce`,
//! `stream-resume`) (`SPEC.md` §§4.6, 8.1–8.3, 10.4, 12 `W34`, 14 Part 8).
//!
//! Spins up a real local TLS 1.3 SPIFFE X.509-SVID mTLS stateful mock `kernel-node` implementing
//! the merged `nexus_v2#139` (`N51c`) wire (`POST /v1/stream-quiesce`, `POST /v1/stream-resume`,
//! `POST /v1/stream-open`, plus mock `POST /v1/begin` enforcing quiesce refusal) via the shared
//! [`workspace_controller::kernel_transport::HttpKernelTransport`].

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test crate helpers and assertions"
)]

mod common;

use std::collections::{BTreeMap, HashMap};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant};

use common::{EphemeralSpiffePki, TempDirGuard, read_tls_http1_request, write_tls_http1_response};
use rustls::ServerConfig;
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing_subscriber::fmt::MakeWriter;
use workspace_controller::gate::{
    AsyncTlsServerStream, ReloadingSpiffeClientConfig, SpiffeMtlsConfig,
    verify_exact_spiffe_uri_san,
};
use workspace_controller::kernel_transport::{
    HttpKernelTransport, KernelTransport, KernelTransportConfig, KernelWireRequest,
};
use workspace_controller::logging::build_json_subscriber;
use workspace_controller::quiesce::{
    FINDING_DELETE_NOT_DETACHED, FINDING_FACTORY_CHANGE_FORBIDDEN,
    FINDING_LIFECYCLE_TRANSITION_FORBIDDEN, FINDING_NOT_QUIESCED, FINDING_OPEN_HOLDS,
    FINDING_OPEN_RUNS, FINDING_OPEN_TIMERS, FINDING_UNREACHABLE,
    FINDING_USES_KERNEL_DISABLE_REQUIRES_STOPPED, FINDING_USES_KERNEL_ENABLE_DURING_DRAIN_EXIT,
    HttpKernelQuiesceClient, KernelQuiesceClient, OpenHoldRef, OpenTimerRef, QuiesceAck,
    QuiesceConfig, QuiesceError, QuiesceGateReport, QuiesceReconciler, QuiesceStreamOutcome,
    QuiesceStreamSnapshot, QuiesceStreamSource, ROUTE_STREAM_OPEN, ROUTE_STREAM_QUIESCE,
    ROUTE_STREAM_RESUME, StreamIdentityRequest, StreamOpenStatus, StreamQuiesceRequest,
    evaluate_declaration_sets_quiesce_gate, evaluate_pr_quiesce_gate,
};
use workspace_model::config::LogLevel;
use workspace_model::declarations::{
    StreamFile, StreamSpec, TreeSide, ValidationFinding, validate_installation_value,
    validate_stream_value,
};
use workspace_model::domain::{AccessMode, DnsLabel, Lifecycle, PoolKind, RuntimeKind, StreamName};
use workspace_model::strict_yaml::parse_strict_yaml_with_spans;
use workspace_model::validate::{DeclarationSet, LoadedDoc, StreamEntry};

const MOCK_KERNEL_SPIFFE_ID: &str = "spiffe://trust.quiesce.invalid/core/kernel";
const MOCK_CONTROLLER_SPIFFE_ID: &str = "spiffe://trust.quiesce.invalid/core/workspace-controller";

// ===========================================================================
// Loopback Stateful Mock `kernel-node` (`N51c` + `Begin`)
// ===========================================================================

#[derive(Debug, Clone, Default)]
struct KernelStreamState {
    quiesced: bool,
    runs: u64,
    holds: u64,
    timers: u64,
    seq: u64,
}

#[derive(Debug, Clone)]
enum FaultMode {
    None,
    /// Return HTTP `503 Service Unavailable` for the next `remaining` calls (`None` = forever).
    ServiceUnavailable {
        remaining: Option<usize>,
    },
    /// Stall response past client timeout.
    Delay(Duration),
    /// Return HTTP 200 with malformed JSON.
    MalformedJson,
    /// Return HTTP 403 `{"refused":"<reason>"}` (`#139` denial).
    Forbidden(String),
    /// Return HTTP 200 with `Transfer-Encoding: chunked` framing.
    ChunkedResponse,
    /// Return HTTP 200 with `chain_seq == 0` on quiesce/resume ack (malformed for quiesce, valid
    /// idempotent no-op for resume on an un-quiesced Stream).
    ZeroChainSeqAck,
    /// Return HTTP 200 with an empty `chain` on quiesce/resume ack.
    EmptyAckChain,
    /// Return HTTP 200 with an invalid empty run chain entry in `stream-open`.
    EmptyRunChain,
}

#[derive(Debug, Default)]
struct MockKernelInner {
    streams: BTreeMap<(String, String), KernelStreamState>,
    calls_stream_open: usize,
    calls_stream_quiesce: usize,
    calls_stream_resume: usize,
    calls_begin: usize,
    unexpected_routes: Vec<String>,
    fault: Option<FaultMode>,
}

#[derive(Clone)]
struct MockKernelServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockKernelInner>>,
    spiffe_config: SpiffeMtlsConfig,
    _pki_dir: Arc<TempDirGuard>,
    shutdown_tx: watch::Sender<bool>,
    task: Arc<Mutex<Option<JoinHandle<()>>>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BeginResponse {
    admitted: bool,
    factory: String,
    stream: String,
    runs: u64,
}

impl MockKernelServer {
    async fn start() -> Self {
        let pki = EphemeralSpiffePki::generate(
            "quiesce-test-ca",
            MOCK_KERNEL_SPIFFE_ID,
            MOCK_CONTROLLER_SPIFFE_ID,
        );
        let pki_dir = Arc::new(TempDirGuard::new("ws-quiesce-mtls"));
        let spiffe_config = pki.client_spiffe_config(
            pki_dir.path(),
            MOCK_CONTROLLER_SPIFFE_ID,
            MOCK_KERNEL_SPIFFE_ID,
        );
        let server_cfg = pki.build_tls13_mtls_server_config();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockKernelInner::default()));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let state_loop = Arc::clone(&state);
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((socket, _)) = accepted else {
                            continue;
                        };
                        let st = Arc::clone(&state_loop);
                        let scfg = Arc::clone(&server_cfg);
                        tokio::spawn(async move {
                            handle_mock_kernel_connection(socket, scfg, st).await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            state,
            spiffe_config,
            _pki_dir: pki_dir,
            shutdown_tx,
            task: Arc::new(Mutex::new(Some(handle))),
        }
    }

    fn base_url(&self) -> String {
        format!("https://{}", self.addr)
    }

    fn spiffe_config(&self) -> SpiffeMtlsConfig {
        self.spiffe_config.clone()
    }

    fn transport_config(&self, timeout: Duration) -> KernelTransportConfig {
        KernelTransportConfig::spiffe_mtls(self.base_url(), self.spiffe_config(), timeout).unwrap()
    }

    fn client(&self, timeout: Duration) -> HttpKernelQuiesceClient {
        HttpKernelQuiesceClient::from_transport_config(&self.transport_config(timeout)).unwrap()
    }

    fn set_fault(&self, fault: FaultMode) {
        self.state.lock().unwrap().fault = Some(fault);
    }

    fn clear_fault(&self) {
        self.state.lock().unwrap().fault = Some(FaultMode::None);
    }

    fn set_stream_state(
        &self,
        factory: &str,
        stream: &str,
        quiesced: bool,
        runs: u64,
        holds: u64,
        timers: u64,
    ) {
        let mut guard = self.state.lock().unwrap();
        let entry = guard
            .streams
            .entry((factory.to_owned(), stream.to_owned()))
            .or_default();
        entry.quiesced = quiesced;
        entry.runs = runs;
        entry.holds = holds;
        entry.timers = timers;
        entry.seq += 1;
    }

    fn stream_state(&self, factory: &str, stream: &str) -> KernelStreamState {
        self.state
            .lock()
            .unwrap()
            .streams
            .get(&(factory.to_owned(), stream.to_owned()))
            .cloned()
            .unwrap_or_default()
    }

    fn call_counts(&self) -> (usize, usize, usize, usize) {
        let g = self.state.lock().unwrap();
        (
            g.calls_stream_open,
            g.calls_stream_quiesce,
            g.calls_stream_resume,
            g.calls_begin,
        )
    }

    fn unexpected_routes(&self) -> Vec<String> {
        self.state.lock().unwrap().unexpected_routes.clone()
    }

    /// Issues `POST /v1/begin` over real TLS 1.3 SPIFFE mTLS to verify the kernel refuses new runs
    /// once quiesced and admits them again once resumed.
    async fn call_begin(&self, factory: &str, stream: &str) -> (u16, BeginResponse) {
        let req_body = serde_json::to_vec(&StreamIdentityRequest {
            factory: factory.to_owned(),
            stream: stream.to_owned(),
        })
        .unwrap();
        let transport =
            HttpKernelTransport::from_config(&self.transport_config(Duration::from_secs(2)))
                .unwrap();
        let resp = transport
            .post_v1(KernelWireRequest::new("begin", req_body).unwrap())
            .await
            .unwrap();
        let parsed: BeginResponse = serde_json::from_slice(&resp.body).unwrap();
        (resp.status, parsed)
    }

    async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let handle = self.task.lock().unwrap().take();
        if let Some(h) = handle {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
    }
}

async fn handle_mock_kernel_connection(
    socket: TcpStream,
    server_cfg: Arc<ServerConfig>,
    state: Arc<Mutex<MockKernelInner>>,
) {
    let Ok(mut tls) = AsyncTlsServerStream::accept(socket, server_cfg).await else {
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
            b"{\"refused\":\"mtls-subject-invalid\"}",
            false,
        )
        .await;
        return;
    }

    let Ok((method, path, headers, body)) = read_tls_http1_request(&mut tls).await else {
        return;
    };
    assert!(
        !headers.contains_key("authorization"),
        "SPIFFE mTLS transport must never send an Authorization header"
    );

    // Determine active fault mode before updating counts/state for K4/K5 calls.
    let active_fault = if path != "/v1/begin" {
        let mut g = state.lock().unwrap();
        match g.fault.clone() {
            Some(FaultMode::ServiceUnavailable { remaining: None }) => {
                Some(FaultMode::ServiceUnavailable { remaining: None })
            }
            Some(FaultMode::ServiceUnavailable {
                remaining: Some(rem),
            }) if rem > 0 => {
                g.fault = if rem == 1 {
                    Some(FaultMode::None)
                } else {
                    Some(FaultMode::ServiceUnavailable {
                        remaining: Some(rem - 1),
                    })
                };
                Some(FaultMode::ServiceUnavailable {
                    remaining: Some(rem),
                })
            }
            other => other,
        }
    } else {
        None
    };

    if let Some(FaultMode::Delay(dur)) = active_fault {
        tokio::time::sleep(dur).await;
    }

    if let Some(FaultMode::ServiceUnavailable { .. }) = active_fault {
        // Count the attempted call even when returning 503.
        {
            let mut g = state.lock().unwrap();
            match path.as_str() {
                ROUTE_STREAM_OPEN => g.calls_stream_open += 1,
                ROUTE_STREAM_QUIESCE => g.calls_stream_quiesce += 1,
                ROUTE_STREAM_RESUME => g.calls_stream_resume += 1,
                _ => g.unexpected_routes.push(format!("{method} {path}")),
            }
        }
        write_tls_http1_response(
            &mut tls,
            "503 Service Unavailable",
            b"{\"error\":\"kernel-unavailable\"}",
            false,
        )
        .await;
        return;
    }

    if let Some(FaultMode::MalformedJson) = active_fault {
        {
            let mut g = state.lock().unwrap();
            match path.as_str() {
                ROUTE_STREAM_OPEN => g.calls_stream_open += 1,
                ROUTE_STREAM_QUIESCE => g.calls_stream_quiesce += 1,
                ROUTE_STREAM_RESUME => g.calls_stream_resume += 1,
                _ => g.unexpected_routes.push(format!("{method} {path}")),
            }
        }
        write_tls_http1_response(&mut tls, "200 OK", b"{\"quiesced\":true,\"runs\":", false).await;
        return;
    }

    if let Some(FaultMode::Forbidden(refused)) = active_fault {
        {
            let mut g = state.lock().unwrap();
            match path.as_str() {
                ROUTE_STREAM_OPEN => g.calls_stream_open += 1,
                ROUTE_STREAM_QUIESCE => g.calls_stream_quiesce += 1,
                ROUTE_STREAM_RESUME => g.calls_stream_resume += 1,
                _ => g.unexpected_routes.push(format!("{method} {path}")),
            }
        }
        let payload = format!("{{\"refused\":\"{refused}\"}}");
        write_tls_http1_response(&mut tls, "403 Forbidden", payload.as_bytes(), false).await;
        return;
    }

    let chunked = matches!(active_fault, Some(FaultMode::ChunkedResponse));

    if method != "POST" {
        state
            .lock()
            .unwrap()
            .unexpected_routes
            .push(format!("{method} {path}"));
        write_tls_http1_response(
            &mut tls,
            "405 Method Not Allowed",
            b"{\"code\":\"method-not-allowed\",\"class\":\"invalid\"}",
            false,
        )
        .await;
        return;
    }

    let (status_line, resp_body) = match path.as_str() {
        ROUTE_STREAM_OPEN => {
            let Ok(req) = serde_json::from_slice::<StreamIdentityRequest>(&body) else {
                write_tls_http1_response(
                    &mut tls,
                    "400 Bad Request",
                    b"{\"code\":\"node-request-invalid\",\"class\":\"invalid\"}",
                    false,
                )
                .await;
                return;
            };
            let mut g = state.lock().unwrap();
            g.calls_stream_open += 1;
            let key = (req.factory.clone(), req.stream.clone());
            let st = g.streams.get(&key).cloned().unwrap_or_default();
            let runs: Vec<String> = if matches!(active_fault, Some(FaultMode::EmptyRunChain)) {
                vec![String::new()]
            } else {
                (0..st.runs)
                    .map(|idx| format!("ausfuehrung/{}/{}/cap/r-{idx}", req.factory, req.stream))
                    .collect()
            };
            let holds: Vec<OpenHoldRef> = (0..st.holds)
                .map(|idx| OpenHoldRef {
                    hold: format!("hold-{idx}"),
                    run: format!("ausfuehrung/{}/{}/cap/r-{idx}", req.factory, req.stream),
                })
                .collect();
            let timers: Vec<OpenTimerRef> = (0..st.timers)
                .map(|idx| OpenTimerRef {
                    run: format!("ausfuehrung/{}/{}/cap/r-{idx}", req.factory, req.stream),
                    due: 1_795_500_000_000 + idx,
                })
                .collect();
            let resp = StreamOpenStatus {
                quiesced: st.quiesced,
                runs,
                holds,
                timers,
                seq: st.seq,
            };
            ("200 OK", serde_json::to_vec(&resp).unwrap())
        }
        ROUTE_STREAM_QUIESCE => {
            let Ok(req) = serde_json::from_slice::<StreamQuiesceRequest>(&body) else {
                write_tls_http1_response(
                    &mut tls,
                    "400 Bad Request",
                    b"{\"code\":\"node-request-invalid\",\"class\":\"invalid\"}",
                    false,
                )
                .await;
                return;
            };
            if req.task != format!("betrieb/{}", req.stream) {
                write_tls_http1_response(
                    &mut tls,
                    "400 Bad Request",
                    b"{\"code\":\"node-request-invalid\",\"class\":\"invalid\"}",
                    false,
                )
                .await;
                return;
            }
            let mut g = state.lock().unwrap();
            g.calls_stream_quiesce += 1;
            let key = (req.factory.clone(), req.stream.clone());
            let st = g.streams.entry(key).or_default();
            if !st.quiesced {
                st.quiesced = true;
                st.seq += 1;
            }
            let chain_seq = match &active_fault {
                Some(FaultMode::ZeroChainSeqAck) => 0,
                _ => st.seq.max(1),
            };
            let ack = QuiesceAck {
                chain: match &active_fault {
                    Some(FaultMode::EmptyAckChain) => String::new(),
                    _ => format!("ruhe/{}/{}", req.factory, req.stream),
                },
                chain_seq,
            };
            ("200 OK", serde_json::to_vec(&ack).unwrap())
        }
        ROUTE_STREAM_RESUME => {
            let Ok(req) = serde_json::from_slice::<StreamQuiesceRequest>(&body) else {
                write_tls_http1_response(
                    &mut tls,
                    "400 Bad Request",
                    b"{\"code\":\"node-request-invalid\",\"class\":\"invalid\"}",
                    false,
                )
                .await;
                return;
            };
            if req.task != format!("betrieb/{}", req.stream) {
                write_tls_http1_response(
                    &mut tls,
                    "400 Bad Request",
                    b"{\"code\":\"node-request-invalid\",\"class\":\"invalid\"}",
                    false,
                )
                .await;
                return;
            }
            let mut g = state.lock().unwrap();
            g.calls_stream_resume += 1;
            let key = (req.factory.clone(), req.stream.clone());
            let st = g.streams.entry(key).or_default();
            if st.quiesced {
                st.quiesced = false;
                st.seq += 1;
            }
            let chain_seq = match &active_fault {
                Some(FaultMode::ZeroChainSeqAck) => 0,
                _ => st.seq,
            };
            let ack = QuiesceAck {
                chain: match &active_fault {
                    Some(FaultMode::EmptyAckChain) => String::new(),
                    _ => format!("ruhe/{}/{}", req.factory, req.stream),
                },
                chain_seq,
            };
            ("200 OK", serde_json::to_vec(&ack).unwrap())
        }
        "/v1/begin" => {
            let Ok(req) = serde_json::from_slice::<StreamIdentityRequest>(&body) else {
                write_tls_http1_response(
                    &mut tls,
                    "400 Bad Request",
                    b"{\"code\":\"node-request-invalid\",\"class\":\"invalid\"}",
                    false,
                )
                .await;
                return;
            };
            let mut g = state.lock().unwrap();
            g.calls_begin += 1;
            let key = (req.factory.clone(), req.stream.clone());
            let st = g.streams.entry(key).or_default();
            if st.quiesced {
                let resp = BeginResponse {
                    admitted: false,
                    factory: req.factory,
                    stream: req.stream,
                    runs: st.runs,
                };
                ("409 Conflict", serde_json::to_vec(&resp).unwrap())
            } else {
                st.runs += 1;
                st.seq += 1;
                let resp = BeginResponse {
                    admitted: true,
                    factory: req.factory,
                    stream: req.stream,
                    runs: st.runs,
                };
                ("200 OK", serde_json::to_vec(&resp).unwrap())
            }
        }
        _ => {
            state
                .lock()
                .unwrap()
                .unexpected_routes
                .push(format!("{method} {path}"));
            ("404 Not Found", b"{\"error\":\"not-found\"}".to_vec())
        }
    };

    write_tls_http1_response(&mut tls, status_line, &resp_body, chunked).await;
}

// ===========================================================================
// Fake Stream Source & Test Helpers
// ===========================================================================

#[derive(Clone, Default)]
struct FakeStreamSource {
    streams: Arc<Mutex<BTreeMap<StreamName, QuiesceStreamSnapshot>>>,
    budget_suspended: Arc<Mutex<std::collections::BTreeSet<StreamName>>>,
    budget_check_error: Arc<Mutex<Option<QuiesceError>>>,
}

impl FakeStreamSource {
    fn set(&self, name: &str, lifecycle: Lifecycle, uses_kernel: bool) -> StreamName {
        let stream = StreamName::parse(name).unwrap();
        let snap = QuiesceStreamSnapshot {
            name: stream.clone(),
            namespace: stream.namespace(),
            lifecycle,
            uses_kernel,
        };
        self.streams.lock().unwrap().insert(stream.clone(), snap);
        stream
    }

    fn set_budget_suspended(&self, stream: &StreamName, suspended: bool) {
        let mut guard = self.budget_suspended.lock().unwrap();
        if suspended {
            guard.insert(stream.clone());
        } else {
            guard.remove(stream);
        }
    }

    fn set_budget_check_error(&self, err: Option<QuiesceError>) {
        *self.budget_check_error.lock().unwrap() = err;
    }
}

impl QuiesceStreamSource for FakeStreamSource {
    async fn list_streams(&self) -> Result<Vec<QuiesceStreamSnapshot>, QuiesceError> {
        Ok(self.streams.lock().unwrap().values().cloned().collect())
    }

    async fn get_stream(
        &self,
        stream: &StreamName,
    ) -> Result<Option<QuiesceStreamSnapshot>, QuiesceError> {
        Ok(self.streams.lock().unwrap().get(stream).cloned())
    }

    async fn is_budget_suspended(&self, stream: &StreamName) -> Result<bool, QuiesceError> {
        if let Some(err) = self.budget_check_error.lock().unwrap().clone() {
            return Err(err);
        }
        Ok(self.budget_suspended.lock().unwrap().contains(stream))
    }
}

fn make_stream_spec(name: &str, lifecycle: Lifecycle, uses_kernel: bool) -> StreamSpec {
    StreamSpec {
        name: name.to_owned(),
        lifecycle,
        size: "small".to_owned(),
        pool: PoolKind::Shared,
        runtime: RuntimeKind::Default,
        access: AccessMode::Gitops,
        uses_kernel,
        data_class: "normal".to_owned(),
        model_tokens_per_day: 1_000,
        delivery: None,
        offers: Vec::new(),
        reaches: Vec::new(),
        applications: Vec::new(),
        application_roles: Vec::new(),
        isolated_confirmation_origin: false,
        mcp: None,
        terminal: None,
        ring: 1,
        board_item: Some(1),
        push_broker: None,
    }
}

fn stream_map(entries: &[(&str, Lifecycle, bool)]) -> BTreeMap<String, StreamSpec> {
    entries
        .iter()
        .map(|(name, lc, uk)| ((*name).to_owned(), make_stream_spec(name, *lc, *uk)))
        .collect()
}

fn make_quiesce_config(
    installation: &str,
    factory: &str,
    label_prefix: &str,
    kernel: &MockKernelServer,
) -> QuiesceConfig {
    let transport = kernel.transport_config(Duration::from_secs(2));
    QuiesceConfig::new(
        DnsLabel::parse(installation, "installationName").unwrap(),
        DnsLabel::parse(factory, "factory").unwrap(),
        label_prefix,
        transport,
        Duration::from_millis(50),
        Duration::from_millis(10),
        Duration::from_millis(80),
    )
    .unwrap()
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
        let subscriber = build_json_subscriber(LogLevel::Debug, ThreadRoutedLogSink);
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

#[derive(Clone, Default)]
struct LogCapture {
    buf: SharedLogBuf,
}

impl LogCapture {
    fn capture_current_thread(&self) -> ThreadLogCaptureGuard {
        install_global_test_json_subscriber();
        let tid = thread::current().id();
        thread_log_buffers()
            .lock()
            .unwrap()
            .insert(tid, Arc::clone(&self.buf));
        ThreadLogCaptureGuard { tid }
    }

    fn lines(&self) -> Vec<serde_json::Value> {
        let bytes = self.buf.lock().unwrap().clone();
        let text = String::from_utf8(bytes).expect("JSON logs must be valid UTF-8");
        text.lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("every log line must be valid JSON"))
            .collect()
    }
}

impl Write for ThreadRoutedLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(ref target) = self.buf {
            target.lock().unwrap().extend_from_slice(buf);
        }
        Ok(buf.len())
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

// ===========================================================================
// Scenario 1 & 4: Merging `draining` quiesces & refuses `Begin`; merging
// `active` from `draining`, `sleeping`, or `detached` resumes & allows `Begin`
// ===========================================================================

#[tokio::test]
async fn draining_quiesces_refuses_begin_and_active_resumes_from_all_states() {
    let kernel = MockKernelServer::start().await;
    let source = FakeStreamSource::default();
    let cfg = make_quiesce_config("alder-inst", "alder-fac", "ws.alder.example", &kernel);
    let reconciler =
        QuiesceReconciler::new(cfg, source.clone(), kernel.client(Duration::from_secs(2)));

    // Initially active (cold un-quiesced Stream): idempotent resume returns chain_seq == 0; Begin succeeds.
    source.set("harbor", Lifecycle::Active, true);
    let pass = reconciler.reconcile_all().await.unwrap();
    assert!(!pass.needs_retry);
    assert!(matches!(
        pass.outcomes.as_slice(),
        [QuiesceStreamOutcome::Resumed { ack, .. }] if ack.chain_seq == 0 && !ack.chain.is_empty()
    ));
    let (status, begin_ok) = kernel.call_begin("alder-fac", "harbor").await;
    assert_eq!(status, 200);
    assert!(begin_ok.admitted);
    assert_eq!(begin_ok.runs, 1);

    // 1. Merge `draining` -> reconciler calls `stream_quiesce` -> subsequent `Begin` is REFUSED!
    source.set("harbor", Lifecycle::Draining, true);
    let pass = reconciler.reconcile_all().await.unwrap();
    assert!(!pass.needs_retry);
    assert!(matches!(
        pass.outcomes.as_slice(),
        [QuiesceStreamOutcome::Quiesced { ack, .. }] if ack.chain_seq >= 1 && !ack.chain.is_empty()
    ));
    assert!(kernel.stream_state("alder-fac", "harbor").quiesced);

    let (status, begin_refused) = kernel.call_begin("alder-fac", "harbor").await;
    assert_eq!(status, 409);
    assert!(!begin_refused.admitted);
    assert_eq!(begin_refused.runs, 1);

    // 4a. Merge `active` directly from `draining` -> lifts quiesce (chain_seq >= 1), `Begin` succeeds again.
    source.set("harbor", Lifecycle::Active, true);
    let pass = reconciler.reconcile_all().await.unwrap();
    assert!(!pass.needs_retry);
    assert!(matches!(
        pass.outcomes.as_slice(),
        [QuiesceStreamOutcome::Resumed { ack, .. }] if ack.chain_seq >= 1 && !ack.chain.is_empty()
    ));
    assert!(!kernel.stream_state("alder-fac", "harbor").quiesced);
    let (status, begin_resumed) = kernel.call_begin("alder-fac", "harbor").await;
    assert_eq!(status, 200);
    assert!(begin_resumed.admitted);
    assert_eq!(begin_resumed.runs, 2);

    // 4b. Drain -> sleep: while `sleeping`, reconciler keeps quiesced held (never calls resume)
    //     and `Begin` stays refused; waking (`sleeping -> active`) resumes & admits `Begin`.
    source.set("harbor", Lifecycle::Draining, true);
    reconciler.reconcile_all().await.unwrap();
    kernel.set_stream_state("alder-fac", "harbor", true, 0, 0, 0);

    let (_, _, resumes_before_sleep, _) = kernel.call_counts();
    source.set("harbor", Lifecycle::Sleeping, true);
    let pass = reconciler.reconcile_all().await.unwrap();
    assert!(!pass.needs_retry);
    assert!(matches!(
        pass.outcomes.as_slice(),
        [QuiesceStreamOutcome::QuiesceHeld { lifecycle: Lifecycle::Sleeping, status, .. }] if status.quiesced
    ));
    let (_, _, resumes_after_sleep, _) = kernel.call_counts();
    assert_eq!(resumes_before_sleep, resumes_after_sleep);
    let (status, begin_refused_sleep) = kernel.call_begin("alder-fac", "harbor").await;
    assert_eq!(status, 409);
    assert!(!begin_refused_sleep.admitted);

    source.set("harbor", Lifecycle::Active, true);
    reconciler.reconcile_all().await.unwrap();
    let (status, begin_woke) = kernel.call_begin("alder-fac", "harbor").await;
    assert_eq!(status, 200);
    assert!(begin_woke.admitted);

    // 4c. Drain -> detach -> attach (`detached -> active`): while `detached`, even if quiesce was
    //     unexpectedly dropped on the kernel, reconciler re-asserts quiesce (never resumes / never
    //     calls Stop); attaching (`detached -> active`) resumes & admits `Begin`.
    source.set("harbor", Lifecycle::Detached, true);
    kernel.set_stream_state("alder-fac", "harbor", false, 0, 0, 0);
    let pass = reconciler.reconcile_all().await.unwrap();
    assert!(!pass.needs_retry);
    assert!(matches!(
        pass.outcomes.as_slice(),
        [QuiesceStreamOutcome::Quiesced { lifecycle: Lifecycle::Detached, ack, .. }] if ack.chain_seq >= 1
    ));
    let (status, begin_refused_detach) = kernel.call_begin("alder-fac", "harbor").await;
    assert_eq!(status, 409);
    assert!(!begin_refused_detach.admitted);

    source.set("harbor", Lifecycle::Active, true);
    reconciler.reconcile_all().await.unwrap();
    let (status, begin_attached) = kernel.call_begin("alder-fac", "harbor").await;
    assert_eq!(status, 200);
    assert!(begin_attached.admitted);

    // Zero unexpected routes (structurally zero `/v1/stop` calls).
    assert!(kernel.unexpected_routes().is_empty());
    kernel.shutdown().await;
}

// ===========================================================================
// Scenario 2 & 3: PR `draining -> sleeping` & `draining -> detached` gate
// refuses open runs/holds/timers, `quiesced == false` (B-05), kernel 503,
// unreachable, timeout, malformed JSON, and identity mismatch; passes once
// quiesced == true && 0/0/0 (including full Hold-blocking cycle W34)
// ===========================================================================

#[tokio::test]
async fn pr_gate_refuses_every_blocking_condition_and_passes_once_drained_and_quiesced() {
    let kernel = MockKernelServer::start().await;
    let client = kernel.client(Duration::from_millis(250));

    let base = stream_map(&[("harbor", Lifecycle::Draining, true)]);
    let targets = [Lifecycle::Sleeping, Lifecycle::Detached];

    for target in targets {
        let head = stream_map(&[("harbor", target, true)]);

        // 2a. Open run blocks sleep/detach.
        kernel.clear_fault();
        kernel.set_stream_state("alder-fac", "harbor", true, 2, 0, 0);
        let rep = evaluate_pr_quiesce_gate("alder-fac", &base, &head, &client).await;
        assert!(!rep.is_ok());
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].code, FINDING_OPEN_RUNS);
        assert_eq!(rep.findings[0].rule_ref, "W34");

        // 2b. Open Hold blocks sleep/detach (`W34`).
        kernel.set_stream_state("alder-fac", "harbor", true, 0, 1, 0);
        let rep = evaluate_pr_quiesce_gate("alder-fac", &base, &head, &client).await;
        assert!(!rep.is_ok());
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].code, FINDING_OPEN_HOLDS);

        // 2c. Open Timer blocks sleep/detach.
        kernel.set_stream_state("alder-fac", "harbor", true, 0, 0, 3);
        let rep = evaluate_pr_quiesce_gate("alder-fac", &base, &head, &client).await;
        assert!(!rep.is_ok());
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].code, FINDING_OPEN_TIMERS);

        // 2d. `quiesced == false` EVEN WITH `0/0/0` blocks sleep/detach (`B-05` race).
        kernel.set_stream_state("alder-fac", "harbor", false, 0, 0, 0);
        let rep = evaluate_pr_quiesce_gate("alder-fac", &base, &head, &client).await;
        assert!(!rep.is_ok());
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].code, FINDING_NOT_QUIESCED);

        // 2e. Simultaneous unquiesced + runs + holds + timers emits all 4 structured codes.
        kernel.set_stream_state("alder-fac", "harbor", false, 1, 2, 3);
        let rep = evaluate_pr_quiesce_gate("alder-fac", &base, &head, &client).await;
        assert!(!rep.is_ok());
        let codes: Vec<&str> = rep.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(codes.contains(&FINDING_NOT_QUIESCED));
        assert!(codes.contains(&FINDING_OPEN_RUNS));
        assert!(codes.contains(&FINDING_OPEN_HOLDS));
        assert!(codes.contains(&FINDING_OPEN_TIMERS));

        // 2f. Kernel 503 fails closed with `kernel-stream-open-unreachable`.
        kernel.set_fault(FaultMode::ServiceUnavailable { remaining: None });
        let rep = evaluate_pr_quiesce_gate("alder-fac", &base, &head, &client).await;
        assert!(!rep.is_ok());
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].code, FINDING_UNREACHABLE);

        // 2g. Kernel timeout fails closed with `kernel-stream-open-unreachable`.
        kernel.set_fault(FaultMode::Delay(Duration::from_millis(600)));
        let rep = evaluate_pr_quiesce_gate("alder-fac", &base, &head, &client).await;
        assert!(!rep.is_ok());
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].code, FINDING_UNREACHABLE);

        // 2h. Malformed JSON fails closed with `kernel-stream-open-unreachable`.
        kernel.set_fault(FaultMode::MalformedJson);
        let rep = evaluate_pr_quiesce_gate("alder-fac", &base, &head, &client).await;
        assert!(!rep.is_ok());
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].code, FINDING_UNREACHABLE);

        // 2i. `403 stream-open-denied` and invalid empty run chain both fail closed (`FINDING_UNREACHABLE`).
        kernel.set_stream_state("alder-fac", "harbor", true, 0, 0, 0);
        kernel.set_fault(FaultMode::Forbidden("stream-open-denied".to_owned()));
        let rep = evaluate_pr_quiesce_gate("alder-fac", &base, &head, &client).await;
        assert!(!rep.is_ok());
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].code, FINDING_UNREACHABLE);

        kernel.set_fault(FaultMode::EmptyRunChain);
        let rep = evaluate_pr_quiesce_gate("alder-fac", &base, &head, &client).await;
        assert!(!rep.is_ok());
        assert_eq!(rep.findings.len(), 1);
        assert_eq!(rep.findings[0].code, FINDING_UNREACHABLE);

        // 3. Once `quiesced == true && runs == 0 && holds == 0 && timers == 0`, gate PASSES!
        //    Also prove `Transfer-Encoding: chunked` wire framing decodes cleanly.
        kernel.set_fault(FaultMode::ChunkedResponse);
        kernel.set_stream_state("alder-fac", "harbor", true, 0, 0, 0);
        let rep = evaluate_pr_quiesce_gate("alder-fac", &base, &head, &client).await;
        assert!(
            rep.is_ok(),
            "expected pass, got findings: {:?}",
            rep.findings
        );
        assert_eq!(rep.checked_streams.len(), 1);
        assert!(rep.checked_streams[0].passed);
        assert_eq!(rep.checked_streams[0].target_lifecycle, target);
    }

    // Also prove unreachable closed port fails closed immediately.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    let dead_mtls = Arc::new(ReloadingSpiffeClientConfig::new_lazy(
        kernel.spiffe_config(),
    ));
    let dead_client = HttpKernelQuiesceClient::new_spiffe_mtls(
        format!("https://{closed_addr}"),
        dead_mtls,
        Duration::from_millis(250),
    )
    .unwrap();
    let head_sleep = stream_map(&[("harbor", Lifecycle::Sleeping, true)]);
    let rep = evaluate_pr_quiesce_gate("alder-fac", &base, &head_sleep, &dead_client).await;
    assert!(!rep.is_ok());
    assert_eq!(rep.findings[0].code, FINDING_UNREACHABLE);

    // Verify PR gate never called quiesce or resume (strictly read-only `stream_open`).
    let (opens, quiesces, resumes, _) = kernel.call_counts();
    assert!(opens >= 20);
    assert_eq!(quiesces, 0);
    assert_eq!(resumes, 0);
    assert!(kernel.unexpected_routes().is_empty());

    kernel.shutdown().await;
}

/// Simulates the full `W34` lifecycle cycle: `active` -> open run + Hold -> merge `draining` ->
/// `Begin` refused -> PR `draining -> sleeping` blocked by Hold -> Hold answered & run ends ->
/// PR `draining -> sleeping` passes -> `sleeping` holds quiesce -> merge `active` resumes & `Begin`
/// succeeds again.
#[tokio::test]
async fn full_w34_cycle_with_open_hold_blocking_sleep_until_answered() {
    let kernel = MockKernelServer::start().await;
    let source = FakeStreamSource::default();
    let cfg = make_quiesce_config("kestrel-inst", "kestrel-fac", "ws.kestrel.example", &kernel);
    let client = kernel.client(Duration::from_secs(2));
    let reconciler = QuiesceReconciler::new(cfg, source.clone(), client.clone());

    // Active stream starts a run that opens a Hold.
    source.set("forge", Lifecycle::Active, true);
    reconciler.reconcile_all().await.unwrap();
    let (st, begin_res) = kernel.call_begin("kestrel-fac", "forge").await;
    assert_eq!(st, 200);
    assert!(begin_res.admitted);
    kernel.set_stream_state("kestrel-fac", "forge", false, 1, 1, 0);

    // Operator merges `draining`; reconciler quiesces the Stream -> new `Begin` refused.
    source.set("forge", Lifecycle::Draining, true);
    reconciler.reconcile_all().await.unwrap();
    let (st, begin_refused) = kernel.call_begin("kestrel-fac", "forge").await;
    assert_eq!(st, 409);
    assert!(!begin_refused.admitted);

    // PR `draining -> sleeping` is blocked while run + Hold remain open.
    let base = stream_map(&[("forge", Lifecycle::Draining, true)]);
    let head = stream_map(&[("forge", Lifecycle::Sleeping, true)]);
    let rep_blocked = evaluate_pr_quiesce_gate("kestrel-fac", &base, &head, &client).await;
    assert!(!rep_blocked.is_ok());
    assert!(
        rep_blocked
            .findings
            .iter()
            .any(|f| f.code == FINDING_OPEN_RUNS)
    );
    assert!(
        rep_blocked
            .findings
            .iter()
            .any(|f| f.code == FINDING_OPEN_HOLDS)
    );

    // Run ends, but Hold is still open -> STILL blocked!
    kernel.set_stream_state("kestrel-fac", "forge", true, 0, 1, 0);
    let rep_hold_only = evaluate_pr_quiesce_gate("kestrel-fac", &base, &head, &client).await;
    assert!(!rep_hold_only.is_ok());
    assert_eq!(rep_hold_only.findings.len(), 1);
    assert_eq!(rep_hold_only.findings[0].code, FINDING_OPEN_HOLDS);

    // Human answers Hold -> `holds == 0`, `runs == 0`, `timers == 0`, `quiesced == true` -> PASS!
    kernel.set_stream_state("kestrel-fac", "forge", true, 0, 0, 0);
    let rep_pass = evaluate_pr_quiesce_gate("kestrel-fac", &base, &head, &client).await;
    assert!(rep_pass.is_ok());

    // Stream merges `sleeping`, quiesce stays held, then wakes back to `active` -> `Begin` works!
    source.set("forge", Lifecycle::Sleeping, true);
    reconciler.reconcile_all().await.unwrap();
    assert_eq!(kernel.call_begin("kestrel-fac", "forge").await.0, 409);

    source.set("forge", Lifecycle::Active, true);
    reconciler.reconcile_all().await.unwrap();
    assert_eq!(kernel.call_begin("kestrel-fac", "forge").await.0, 200);

    kernel.shutdown().await;
}

// ===========================================================================
// Scenario 5: Idempotent retries across transient 503 outages, simulated
// controller restarts, and clean SIGTERM / step-down cancellation
// ===========================================================================

#[tokio::test]
async fn retries_converge_across_503_outages_controller_restarts_and_cancel_cleanly() {
    let kernel = MockKernelServer::start().await;
    let source = FakeStreamSource::default();
    source.set("harbor", Lifecycle::Draining, true);

    // Inject 3 consecutive `503 Service Unavailable` responses before kernel recovers.
    kernel.set_fault(FaultMode::ServiceUnavailable { remaining: Some(3) });

    let cfg = make_quiesce_config("alder-inst", "alder-fac", "ws.alder.example", &kernel);
    let reconciler = QuiesceReconciler::new(
        cfg.clone(),
        source.clone(),
        kernel.client(Duration::from_secs(2)),
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (trigger_tx, trigger_rx) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        reconciler.run_with_triggers(trigger_rx, shutdown_rx).await;
    });

    // Wait for exponential backoff retries to converge once the 3 transient 503s clear.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if kernel.stream_state("alder-fac", "harbor").quiesced {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "reconciler failed to converge quiesce after transient 503 outage"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let (_, quiesce_calls_after_first, _, _) = kernel.call_counts();
    assert!(
        quiesce_calls_after_first >= 4,
        "expected >= 4 calls (3x 503 + >= 1 success), saw {quiesce_calls_after_first}"
    );
    let seq_after_quiesce = kernel.stream_state("alder-fac", "harbor").seq;

    // Clean cancellation on shutdown / leadership step-down must return quickly.
    drop(trigger_tx);
    let stop_started = Instant::now();
    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("reconciler must cancel promptly on shutdown")
        .unwrap();
    assert!(stop_started.elapsed() < Duration::from_millis(500));

    // Simulate controller restart (brand-new `QuiesceReconciler` instance with empty memory):
    // repeating `stream_quiesce` is 100% idempotent (seq unchanged, quiesced still true).
    let restarted =
        QuiesceReconciler::new(cfg, source.clone(), kernel.client(Duration::from_secs(2)));
    let pass1 = restarted.reconcile_all().await.unwrap();
    let pass2 = restarted.reconcile_all().await.unwrap();
    assert!(!pass1.needs_retry && !pass2.needs_retry);
    let state_after_restarts = kernel.stream_state("alder-fac", "harbor");
    assert!(state_after_restarts.quiesced);
    assert_eq!(state_after_restarts.seq, seq_after_quiesce);

    // Same idempotency proof for `stream_resume` across 503 outage and repeated calls.
    source.set("harbor", Lifecycle::Active, true);
    kernel.set_fault(FaultMode::ServiceUnavailable { remaining: Some(2) });
    assert!(restarted.reconcile_all().await.unwrap().needs_retry);
    assert!(restarted.reconcile_all().await.unwrap().needs_retry);
    let ok_resume = restarted.reconcile_all().await.unwrap();
    assert!(!ok_resume.needs_retry);
    let seq_after_resume = kernel.stream_state("alder-fac", "harbor").seq;
    assert!(!kernel.stream_state("alder-fac", "harbor").quiesced);

    // Repeating resume is idempotent (seq unchanged).
    restarted.reconcile_all().await.unwrap();
    assert_eq!(
        kernel.stream_state("alder-fac", "harbor").seq,
        seq_after_resume
    );

    kernel.shutdown().await;
}

// ===========================================================================
// Scenario 6: `usesKernel: false` Streams make ZERO kernel calls across ALL
// transitions in both `evaluate_pr_quiesce_gate` and `QuiesceReconciler`
// ===========================================================================

#[tokio::test]
async fn non_kernel_streams_make_zero_kernel_calls_across_all_transitions() {
    let kernel = MockKernelServer::start().await;
    let client = kernel.client(Duration::from_secs(2));
    let source = FakeStreamSource::default();
    let cfg = make_quiesce_config("alder-inst", "alder-fac", "ws.alder.example", &kernel);
    let reconciler = QuiesceReconciler::new(cfg, source.clone(), client.clone());

    // Even while the kernel is completely down (`503`), `usesKernel: false` Streams pass PR gating
    // and reconcile cleanly with ZERO calls!
    kernel.set_fault(FaultMode::ServiceUnavailable { remaining: None });

    let all_transitions = [
        (Lifecycle::Active, Lifecycle::Draining),
        (Lifecycle::Draining, Lifecycle::Sleeping),
        (Lifecycle::Draining, Lifecycle::Detached),
        (Lifecycle::Active, Lifecycle::Sleeping),
        (Lifecycle::Active, Lifecycle::Detached),
        (Lifecycle::Sleeping, Lifecycle::Active),
        (Lifecycle::Sleeping, Lifecycle::Detached),
        (Lifecycle::Detached, Lifecycle::Active),
    ];

    for (from, to) in all_transitions {
        let base = stream_map(&[("meadow", from, false)]);
        let head = stream_map(&[("meadow", to, false)]);
        let rep = evaluate_pr_quiesce_gate("alder-fac", &base, &head, &client).await;
        assert!(
            rep.is_ok(),
            "non-kernel transition {from} -> {to} must pass with zero kernel calls, got: {:?}",
            rep.findings
        );
        if from == Lifecycle::Draining && matches!(to, Lifecycle::Sleeping | Lifecycle::Detached) {
            assert_eq!(rep.skipped_non_kernel_streams, vec!["meadow".to_owned()]);
        }
    }

    for lc in [
        Lifecycle::Active,
        Lifecycle::Draining,
        Lifecycle::Sleeping,
        Lifecycle::Detached,
    ] {
        source.set("meadow", lc, false);
        let pass = reconciler.reconcile_all().await.unwrap();
        assert!(!pass.needs_retry);
        assert_eq!(
            pass.outcomes,
            vec![QuiesceStreamOutcome::SkippedNonKernel {
                stream: StreamName::parse("meadow").unwrap(),
                lifecycle: lc,
            }]
        );
    }

    assert_eq!(kernel.call_counts(), (0, 0, 0, 0));
    kernel.shutdown().await;
}

// ===========================================================================
// Scenario 7: Disjoint-vocabulary universality test (`W7`)
// ===========================================================================

#[tokio::test]
async fn disjoint_vocabularies_are_completely_isolated_w7() {
    let kernel = MockKernelServer::start().await;
    let client = kernel.client(Duration::from_secs(2));

    let src_a = FakeStreamSource::default();
    src_a.set("cedar", Lifecycle::Draining, true);
    let cfg_a = make_quiesce_config("alder-inst", "alder-fac", "ws.alder.example", &kernel);
    let rec_a = QuiesceReconciler::new(cfg_a, src_a, client.clone());

    let src_b = FakeStreamSource::default();
    src_b.set("berth", Lifecycle::Active, true);
    let cfg_b = make_quiesce_config("marina-inst", "marina-fac", "ops.marina.invalid", &kernel);
    let rec_b = QuiesceReconciler::new(cfg_b, src_b, client.clone());

    rec_a.reconcile_all().await.unwrap();
    rec_b.reconcile_all().await.unwrap();

    // Vocabulary A (`alder-fac/cedar`) is quiesced; vocabulary B (`marina-fac/berth`) is active.
    assert!(kernel.stream_state("alder-fac", "cedar").quiesced);
    assert!(!kernel.stream_state("marina-fac", "berth").quiesced);
    assert_eq!(kernel.call_begin("alder-fac", "cedar").await.0, 409);
    assert_eq!(kernel.call_begin("marina-fac", "berth").await.0, 200);

    // PR gate for A passes; PR gate for B (still unquiesced) fails closed independently.
    let rep_a = evaluate_pr_quiesce_gate(
        "alder-fac",
        &stream_map(&[("cedar", Lifecycle::Draining, true)]),
        &stream_map(&[("cedar", Lifecycle::Sleeping, true)]),
        &client,
    )
    .await;
    assert!(rep_a.is_ok());

    let rep_b = evaluate_pr_quiesce_gate(
        "marina-fac",
        &stream_map(&[("berth", Lifecycle::Draining, true)]),
        &stream_map(&[("berth", Lifecycle::Sleeping, true)]),
        &client,
    )
    .await;
    assert!(!rep_b.is_ok());
    assert!(
        rep_b
            .findings
            .iter()
            .any(|f| f.code == FINDING_NOT_QUIESCED)
    );

    kernel.shutdown().await;
}

// ===========================================================================
// Scenario 8: Planted-Fault Tests (Issue #20 Proof Bullet 2) + Defense-in-Depth
// ===========================================================================

/// Invariant oracle proving a `K4` gate implementation enforces BOTH:
/// 1. `quiesced == true` (`B-05`) even when `runs == 0 && holds == 0 && timers == 0`, and
/// 2. fail-closed refusal on kernel `503 Service Unavailable`.
fn verify_k4_invariant_oracle(
    report_when_unquiesced_zero_counts: &QuiesceGateReport,
    report_when_kernel_503: &QuiesceGateReport,
) -> Result<(), &'static str> {
    if report_when_unquiesced_zero_counts.is_ok()
        || !report_when_unquiesced_zero_counts
            .findings
            .iter()
            .any(|f| f.code == FINDING_NOT_QUIESCED)
    {
        return Err("planted-fault caught: gate omitted `quiesced == true` check (B-05)");
    }
    if report_when_kernel_503.is_ok()
        || !report_when_kernel_503
            .findings
            .iter()
            .any(|f| f.code == FINDING_UNREACHABLE)
    {
        return Err("planted-fault caught: gate failed open on kernel HTTP 503");
    }
    Ok(())
}

/// Faulty gate evaluator omitting the `quiesced == true` check (Planted Fault #1).
async fn planted_fault_omitting_quiesced_check<C: KernelQuiesceClient>(
    factory: &str,
    stream: &str,
    client: &C,
) -> QuiesceGateReport {
    let mut findings = Vec::new();
    match client.stream_open(factory, stream).await {
        Ok(status) => {
            // PLANTED FAULT: ignores `status.quiesced`!
            if status.runs_count() > 0 {
                findings.push(ValidationFinding::new(
                    FINDING_OPEN_RUNS,
                    TreeSide::Head,
                    format!("streams/{stream}.yaml"),
                    1,
                    1,
                    "W34",
                    "open runs",
                ));
            }
            if status.holds_count() > 0 {
                findings.push(ValidationFinding::new(
                    FINDING_OPEN_HOLDS,
                    TreeSide::Head,
                    format!("streams/{stream}.yaml"),
                    1,
                    1,
                    "W34",
                    "open holds",
                ));
            }
            if status.timers_count() > 0 {
                findings.push(ValidationFinding::new(
                    FINDING_OPEN_TIMERS,
                    TreeSide::Head,
                    format!("streams/{stream}.yaml"),
                    1,
                    1,
                    "W34",
                    "open timers",
                ));
            }
        }
        Err(_) => {
            findings.push(ValidationFinding::new(
                FINDING_UNREACHABLE,
                TreeSide::Head,
                format!("streams/{stream}.yaml"),
                1,
                1,
                "W34",
                "unreachable",
            ));
        }
    }
    QuiesceGateReport {
        passed: findings.is_empty(),
        checked_streams: Vec::new(),
        skipped_non_kernel_streams: Vec::new(),
        findings,
    }
}

/// Faulty gate evaluator failing open on kernel `503` (Planted Fault #2).
async fn planted_fault_allowing_kernel_503<C: KernelQuiesceClient>(
    factory: &str,
    stream: &str,
    client: &C,
) -> QuiesceGateReport {
    let mut findings = Vec::new();
    match client.stream_open(factory, stream).await {
        Ok(status) => {
            if !status.quiesced {
                findings.push(ValidationFinding::new(
                    FINDING_NOT_QUIESCED,
                    TreeSide::Head,
                    format!("streams/{stream}.yaml"),
                    1,
                    1,
                    "W34",
                    "not quiesced",
                ));
            }
        }
        Err(QuiesceError::KernelUnavailable {
            status_code: Some(503),
            ..
        }) => {
            // PLANTED FAULT: treats HTTP 503 as pass!
        }
        Err(_) => {
            findings.push(ValidationFinding::new(
                FINDING_UNREACHABLE,
                TreeSide::Head,
                format!("streams/{stream}.yaml"),
                1,
                1,
                "W34",
                "unreachable",
            ));
        }
    }
    QuiesceGateReport {
        passed: findings.is_empty(),
        checked_streams: Vec::new(),
        skipped_non_kernel_streams: Vec::new(),
        findings,
    }
}

#[tokio::test]
async fn planted_faults_omitting_quiesced_or_allowing_503_are_caught_immediately() {
    let kernel = MockKernelServer::start().await;
    let client = kernel.client(Duration::from_secs(2));
    let base = stream_map(&[("harbor", Lifecycle::Draining, true)]);
    let head = stream_map(&[("harbor", Lifecycle::Sleeping, true)]);

    // Real production gate satisfies the invariant oracle.
    kernel.clear_fault();
    kernel.set_stream_state("alder-fac", "harbor", false, 0, 0, 0);
    let real_unquiesced = evaluate_pr_quiesce_gate("alder-fac", &base, &head, &client).await;

    kernel.set_fault(FaultMode::ServiceUnavailable { remaining: None });
    let real_503 = evaluate_pr_quiesce_gate("alder-fac", &base, &head, &client).await;

    assert!(verify_k4_invariant_oracle(&real_unquiesced, &real_503).is_ok());

    // Planted fault #1 (omitting `quiesced == true`) is caught immediately by the oracle!
    kernel.clear_fault();
    kernel.set_stream_state("alder-fac", "harbor", false, 0, 0, 0);
    let faulty_no_quiesce =
        planted_fault_omitting_quiesced_check("alder-fac", "harbor", &client).await;
    let err1 = verify_k4_invariant_oracle(&faulty_no_quiesce, &real_503).unwrap_err();
    assert!(err1.contains("quiesced == true"));

    // Planted fault #2 (treating kernel `503` as pass) is caught immediately by the oracle!
    kernel.set_fault(FaultMode::ServiceUnavailable { remaining: None });
    let faulty_503_pass = planted_fault_allowing_kernel_503("alder-fac", "harbor", &client).await;
    let err2 = verify_k4_invariant_oracle(&real_unquiesced, &faulty_503_pass).unwrap_err();
    assert!(err2.contains("503"));

    kernel.shutdown().await;
}

#[tokio::test]
async fn defense_in_depth_refuses_uses_kernel_bypass_direct_sleep_and_active_delete() {
    let kernel = MockKernelServer::start().await;
    let client = kernel.client(Duration::from_secs(2));
    kernel.set_stream_state("alder-fac", "harbor", true, 0, 0, 0);

    // 1. Disabling `usesKernel: true -> false` while `active` is refused.
    let rep = evaluate_pr_quiesce_gate(
        "alder-fac",
        &stream_map(&[("harbor", Lifecycle::Active, true)]),
        &stream_map(&[("harbor", Lifecycle::Active, false)]),
        &client,
    )
    .await;
    assert!(!rep.is_ok());
    assert!(
        rep.findings
            .iter()
            .any(|f| f.code == FINDING_USES_KERNEL_DISABLE_REQUIRES_STOPPED)
    );

    // 2. Disabling `usesKernel: true -> false` while `draining` (even with `draining -> sleeping`)
    //    is refused AND still checks K4 rather than skipping it.
    kernel.set_stream_state("alder-fac", "harbor", false, 1, 0, 0);
    let rep = evaluate_pr_quiesce_gate(
        "alder-fac",
        &stream_map(&[("harbor", Lifecycle::Draining, true)]),
        &stream_map(&[("harbor", Lifecycle::Sleeping, false)]),
        &client,
    )
    .await;
    assert!(!rep.is_ok());
    assert!(
        rep.findings
            .iter()
            .any(|f| f.code == FINDING_USES_KERNEL_DISABLE_REQUIRES_STOPPED)
    );
    assert!(rep.findings.iter().any(|f| f.code == FINDING_NOT_QUIESCED));
    assert!(rep.findings.iter().any(|f| f.code == FINDING_OPEN_RUNS));

    // 3. Disabling `usesKernel: true -> false` when already `sleeping` or `detached` at base IS allowed.
    let rep_ok = evaluate_pr_quiesce_gate(
        "alder-fac",
        &stream_map(&[("harbor", Lifecycle::Sleeping, true)]),
        &stream_map(&[("harbor", Lifecycle::Sleeping, false)]),
        &client,
    )
    .await;
    assert!(rep_ok.is_ok());

    // 4. Enabling `usesKernel: false -> true` while leaving `draining` to `sleeping` is refused.
    let rep = evaluate_pr_quiesce_gate(
        "alder-fac",
        &stream_map(&[("harbor", Lifecycle::Draining, false)]),
        &stream_map(&[("harbor", Lifecycle::Sleeping, true)]),
        &client,
    )
    .await;
    assert!(!rep.is_ok());
    assert!(
        rep.findings
            .iter()
            .any(|f| f.code == FINDING_USES_KERNEL_ENABLE_DURING_DRAIN_EXIT)
    );

    // 5. Direct `active -> sleeping` on a kernel Stream is refused.
    let rep = evaluate_pr_quiesce_gate(
        "alder-fac",
        &stream_map(&[("harbor", Lifecycle::Active, true)]),
        &stream_map(&[("harbor", Lifecycle::Sleeping, true)]),
        &client,
    )
    .await;
    assert!(!rep.is_ok());
    assert!(
        rep.findings
            .iter()
            .any(|f| f.code == FINDING_LIFECYCLE_TRANSITION_FORBIDDEN)
    );

    // 6. Deleting a non-`detached` kernel Stream is refused.
    let rep = evaluate_pr_quiesce_gate(
        "alder-fac",
        &stream_map(&[("harbor", Lifecycle::Draining, true)]),
        &BTreeMap::new(),
        &client,
    )
    .await;
    assert!(!rep.is_ok());
    assert!(
        rep.findings
            .iter()
            .any(|f| f.code == FINDING_DELETE_NOT_DETACHED)
    );

    kernel.shutdown().await;
}

// ===========================================================================
// Malformed Ack & 403 Refusal Rejection + Structured Logs
// + WS4b DeclarationSet Integration
// ===========================================================================

struct MalformedStatusKernelClient;

impl KernelQuiesceClient for MalformedStatusKernelClient {
    async fn stream_open(
        &self,
        _factory: &str,
        _stream: &str,
    ) -> Result<StreamOpenStatus, QuiesceError> {
        // Deliberately returns an invalid empty run chain to prove activity.rs validates
        // StreamOpenStatus even on non-HTTP implementations.
        Ok(StreamOpenStatus {
            quiesced: true,
            runs: vec![String::new()],
            holds: Vec::new(),
            timers: Vec::new(),
            seq: 99,
        })
    }

    async fn stream_quiesce(
        &self,
        factory: &str,
        stream: &str,
    ) -> Result<QuiesceAck, QuiesceError> {
        Ok(QuiesceAck {
            chain: format!("ruhe/{factory}/{stream}"),
            chain_seq: 1,
        })
    }

    async fn stream_resume(&self, factory: &str, stream: &str) -> Result<QuiesceAck, QuiesceError> {
        Ok(QuiesceAck {
            chain: format!("ruhe/{factory}/{stream}"),
            chain_seq: 2,
        })
    }
}

#[tokio::test]
async fn activity_gate_catches_malformed_status_and_http_client_rejects_bad_ack_and_403() {
    let base = stream_map(&[("harbor", Lifecycle::Draining, true)]);
    let head = stream_map(&[("harbor", Lifecycle::Sleeping, true)]);
    let rep =
        evaluate_pr_quiesce_gate("alder-fac", &base, &head, &MalformedStatusKernelClient).await;
    assert!(!rep.is_ok());
    assert_eq!(rep.findings.len(), 1);
    assert_eq!(rep.findings[0].code, FINDING_UNREACHABLE);

    // Cold un-quiesced Stream naturally returns `chain_seq == 0` on idempotent `stream_resume`
    // (real nexus_v2 no-op on empty Stream journal chain).
    let kernel = MockKernelServer::start().await;
    let client = kernel.client(Duration::from_secs(2));
    let cold_resume = client
        .stream_resume("alder-fac", "cold")
        .await
        .expect("idempotent stream_resume on an un-quiesced Stream may return chain_seq == 0");
    assert_eq!(cold_resume.chain_seq, 0);

    // Reconciler fails closed if a previously quiesced Stream receives `chain_seq == 0` on resume.
    let source = FakeStreamSource::default();
    source.set("harbor", Lifecycle::Draining, true);
    let reconciler = QuiesceReconciler::new(
        make_quiesce_config("alder-inst", "alder-fac", "ws.alder.example", &kernel),
        source.clone(),
        kernel.client(Duration::from_secs(2)),
    );
    let drain_pass = reconciler.reconcile_all().await.unwrap();
    assert_eq!(drain_pass.outcomes.len(), 1);
    assert!(drain_pass.errors.is_empty());
    source.set("harbor", Lifecycle::Active, true);
    kernel.set_fault(FaultMode::ZeroChainSeqAck);
    let corrupted_resume_pass = reconciler.reconcile_all().await.unwrap();
    assert_eq!(
        corrupted_resume_pass.errors.len(),
        1,
        "lifting confirmed quiesce with chain_seq == 0 must fail closed"
    );
    assert_eq!(
        corrupted_resume_pass.errors[0].1.code(),
        "quiesce-kernel-malformed-response"
    );

    // HTTP client rejects zero `chain_seq` on quiesce (writes a journal entry), rejects empty
    // `chain` on both quiesce & resume, and maps `403 stream-quiesce-denied` / `stream-resume-denied`.
    assert_eq!(
        client
            .stream_quiesce("alder-fac", "harbor")
            .await
            .unwrap_err()
            .code(),
        "quiesce-kernel-malformed-response"
    );

    kernel.set_fault(FaultMode::EmptyAckChain);
    assert_eq!(
        client
            .stream_quiesce("alder-fac", "harbor")
            .await
            .unwrap_err()
            .code(),
        "quiesce-kernel-malformed-response"
    );
    assert_eq!(
        client
            .stream_resume("alder-fac", "harbor")
            .await
            .unwrap_err()
            .code(),
        "quiesce-kernel-malformed-response"
    );

    kernel.set_fault(FaultMode::Forbidden("stream-quiesce-denied".to_owned()));
    assert_eq!(
        client
            .stream_quiesce("alder-fac", "harbor")
            .await
            .unwrap_err()
            .code(),
        "quiesce-kernel-rejected"
    );
    kernel.set_fault(FaultMode::Forbidden("stream-resume-denied".to_owned()));
    assert_eq!(
        client
            .stream_resume("alder-fac", "harbor")
            .await
            .unwrap_err()
            .code(),
        "quiesce-kernel-rejected"
    );
    kernel.shutdown().await;
}

#[tokio::test]
async fn structured_json_logs_carry_required_fields_and_declaration_set_entry_works() {
    let kernel = MockKernelServer::start().await;
    kernel.set_stream_state("alder-fac", "harbor", true, 0, 0, 0);
    let client = kernel.client(Duration::from_secs(2));

    let capture = LogCapture::default();

    let inst_yaml = r#"
schema: workspaces/v1
installation:
  name: alder-inst
  factory: alder-fac
  modelTokensPerDay: 100000
  capacity:
    cpu: "16"
    memory: 32Gi
  identity:
    issuer: https://id.alder.example/realms/main
    port: 443
    egressCidrs:
      - 10.20.0.0/24
    adminUrl: https://id.alder.example/admin
    tokenProxyPath: /oauth/token
    groupClaim: groups
    groupScheme: "/{factory}/{stream}/{role}"
  git:
    declarationRepo: https://git.alder.example/org/decls.git
    apiUrl: https://git.alder.example/api/v1
    provider: forgejo
    statusContext: workspace-layer
  delivery:
    namespace: gitops-system
    podSelector:
      app.kubernetes.io/part-of: delivery
    catalogSources:
      - https://git.alder.example/org/catalog.git
  controller:
    namespace: workspace-controller
    podSelector:
      app.kubernetes.io/name: workspace-controller
    serviceAccount: workspace-controller
    identityClientId: workspace-controller
    webhookSecretName: webhook-hmac
  registry:
    url: https://registry.alder.example/mirror
  core:
    kernel:
      service: core-ns/kernel-node
      port: 8443
      podSelector:
        app: kernel-node
    gateway:
      service: core-ns/gateway
      port: 8443
      podSelector:
        app: gateway
      gatewayName: model-gateway
      hostedBackend: hosted-models
      selfHostedBackend: self-hosted-models
      identityBackend: identity-token
      tokenLimitService:
        name: token-rls
        port: 8081
        domain: alder-tokens
    telemetry:
      service: core-ns/otel-collector
      port: 4318
      podSelector:
        app: otel-collector
    kernelAudience: kernel-api
    trustDomain: alder.example
    kernelSpiffeId: spiffe://alder.example/kernel-node
    controllerSpiffeId: spiffe://alder.example/workspace-controller
    spiffeTrustBundleConfigMap: core-ns/spiffe-bundle
    metricsQuery: http://metrics.core-ns.svc:9090
    usageKinds:
      cpu:
        name: host-cpu
        unit: mcpu-s
      memory:
        name: host-mem
        unit: mib-s
      storage:
        name: host-storage
        unit: gib-h
      ownNode:
        name: host-own-node
        unit: node-s
  entry:
    gateway: ingress-ns/shared-gw
    dataPlaneNamespace: ingress-ns
    podSelector:
      app: entry-dp
    domain: ws.alder.example
  host:
    apiServerEgress: cniEntity
    cniPolicyKind: CiliumNetworkPolicy
    dns:
      namespace: kube-system
      podSelector:
        k8s-app: kube-dns
      port: 53
  storage:
    controlPlaneClass: gp3-zonal
    volumeSnapshotClass: csi-ebs-snap
  rings:
    "0":
      vclusterChart: oci://registry.alder.example/mirror/vcluster:0.38.0@sha256:1111111111111111111111111111111111111111111111111111111111111111
      boundaryChart: oci://registry.alder.example/mirror/boundary:0.1.0@sha256:2222222222222222222222222222222222222222222222222222222222222222
      kubernetesVersion: 1.35.10
      images:
        vcluster: registry.alder.example/mirror/vcluster@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        kubernetes: registry.alder.example/mirror/k8s:v1.35.10@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
        coredns: registry.alder.example/mirror/coredns@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
  sizes:
    small:
      controlPlane:
        cpu: 500m
        memory: 1Gi
        storage: 10Gi
        ephemeralStorage: 2Gi
      workloads:
        cpu: "2"
        memory: 4Gi
        storage: 20Gi
        ephemeralStorage: 4Gi
        pods: 20
        claims: 10
        objects: 200
  pools:
    controlPlane:
      nodeSelector:
        pool: cp
    shared:
      nodeSelector:
        pool: shared
    own:
      provisioner: karpenter
      nodeClass: default-nc
      sandboxedNodeClass: sandbox-nc
  runtimes:
    allowed:
      - runc
      - kata
    sandboxed: kata
  dataClasses:
    - normal
    - confidential
  hostedModelClearance: normal
  snapshots:
    everyHours: 6
    keep: 4
  labelPrefix: ws.alder.example
"#;

    let parse_stream = |lc: &str| -> StreamEntry {
        let yaml = format!(
            "schema: workspaces/v1\nstream:\n  name: harbor\n  lifecycle: {lc}\n  size: small\n  pool: shared\n  runtime: default\n  access: gitops\n  usesKernel: true\n  dataClass: normal\n  modelTokensPerDay: 1000\n  offers: []\n  reaches: []\n  ring: 0\n  boardItem: 1\n"
        );
        let (val, spans) = parse_strict_yaml_with_spans(&yaml).unwrap();
        let (doc, findings) =
            validate_stream_value(&val, &spans, "streams/harbor.yaml", TreeSide::Head);
        assert!(findings.is_empty(), "stream findings: {findings:?}");
        StreamEntry {
            file_stem: "harbor".to_owned(),
            loaded: LoadedDoc::<StreamFile> {
                path: "streams/harbor.yaml".to_owned(),
                doc: doc.unwrap(),
                spans,
            },
        }
    };

    let (inst_val, inst_spans) = parse_strict_yaml_with_spans(inst_yaml).unwrap();
    let (inst_doc, inst_findings) =
        validate_installation_value(&inst_val, &inst_spans, "installation.yaml", TreeSide::Head);
    assert!(inst_findings.is_empty(), "inst findings: {inst_findings:?}");

    let base_set = DeclarationSet {
        has_installation_file: true,
        installation: Some(LoadedDoc {
            path: "installation.yaml".to_owned(),
            doc: inst_doc.clone().unwrap(),
            spans: inst_spans.clone(),
        }),
        streams: vec![parse_stream("draining")],
        ..DeclarationSet::default()
    };
    let head_set = DeclarationSet {
        has_installation_file: true,
        installation: Some(LoadedDoc {
            path: "installation.yaml".to_owned(),
            doc: inst_doc.unwrap(),
            spans: inst_spans,
        }),
        streams: vec![parse_stream("sleeping")],
        ..DeclarationSet::default()
    };

    let _guard = capture.capture_current_thread();
    let rep = evaluate_declaration_sets_quiesce_gate(&base_set, &head_set, &client).await;
    assert!(rep.is_ok());

    let source = FakeStreamSource::default();
    let cfg = make_quiesce_config("alder-inst", "alder-fac", "ws.alder.example", &kernel);
    let reconciler = QuiesceReconciler::new(cfg, source.clone(), client);
    source.set("harbor", Lifecycle::Draining, true);
    reconciler.reconcile_all().await.unwrap();
    source.set("harbor", Lifecycle::Sleeping, true);
    reconciler.reconcile_all().await.unwrap();
    source.set("harbor", Lifecycle::Active, true);
    reconciler.reconcile_all().await.unwrap();

    let lines = capture.lines();
    let gate_log = lines
        .iter()
        .find(|line| line["event"] == "pr_quiesce_gate_passed")
        .expect("expected structured pr_quiesce_gate_passed JSON log entry");
    assert_eq!(gate_log["task_id"], "betrieb");
    assert_eq!(gate_log["factory"], "alder-fac");
    assert_eq!(gate_log["stream"], "harbor");
    assert_eq!(gate_log["lifecycle"], "sleeping");
    assert_eq!(gate_log["action"], "stream_open");
    assert_eq!(gate_log["quiesced"], true);
    assert_eq!(gate_log["runs"], 0);
    assert_eq!(gate_log["holds"], 0);
    assert_eq!(gate_log["timers"], 0);

    let quiesce_log = lines
        .iter()
        .find(|line| line["event"] == "quiesce_stream_quiesced")
        .expect("expected structured quiesce_stream_quiesced JSON log entry");
    assert_eq!(quiesce_log["task_id"], "betrieb");
    assert_eq!(quiesce_log["factory"], "alder-fac");
    assert_eq!(quiesce_log["stream"], "harbor");
    assert_eq!(quiesce_log["lifecycle"], "draining");
    assert_eq!(quiesce_log["action"], "stream_quiesce");
    assert_eq!(quiesce_log["quiesced"], true);

    let held_log = lines
        .iter()
        .find(|line| line["event"] == "quiesce_stream_held")
        .expect("expected structured quiesce_stream_held JSON log entry");
    assert_eq!(held_log["task_id"], "betrieb");
    assert_eq!(held_log["factory"], "alder-fac");
    assert_eq!(held_log["stream"], "harbor");
    assert_eq!(held_log["lifecycle"], "sleeping");
    assert_eq!(held_log["action"], "observe_quiesced");
    assert_eq!(held_log["quiesced"], true);
    assert_eq!(held_log["runs"], 0);
    assert_eq!(held_log["holds"], 0);
    assert_eq!(held_log["timers"], 0);

    let resume_log = lines
        .iter()
        .find(|line| line["event"] == "quiesce_stream_resumed")
        .expect("expected structured quiesce_stream_resumed JSON log entry");
    assert_eq!(resume_log["task_id"], "betrieb");
    assert_eq!(resume_log["factory"], "alder-fac");
    assert_eq!(resume_log["stream"], "harbor");
    assert_eq!(resume_log["lifecycle"], "active");
    assert_eq!(resume_log["action"], "stream_resume");
    assert_eq!(resume_log["quiesced"], false);

    // Verify changing `installation.factory` between base and head fails closed (M4, D10, §10.4)
    // while querying K4 against the authoritative merge-base Factory.
    let changed_factory_yaml = inst_yaml.replace("factory: alder-fac", "factory: renamed-fac");
    let (bad_inst_val, bad_inst_spans) =
        parse_strict_yaml_with_spans(&changed_factory_yaml).unwrap();
    let (bad_inst_doc, bad_inst_findings) = validate_installation_value(
        &bad_inst_val,
        &bad_inst_spans,
        "installation.yaml",
        TreeSide::Head,
    );
    assert!(bad_inst_findings.is_empty());
    let head_changed_factory = DeclarationSet {
        has_installation_file: true,
        installation: Some(LoadedDoc {
            path: "installation.yaml".to_owned(),
            doc: bad_inst_doc.unwrap(),
            spans: bad_inst_spans,
        }),
        streams: vec![parse_stream("sleeping")],
        ..DeclarationSet::default()
    };
    kernel.set_stream_state("alder-fac", "harbor", true, 0, 0, 0);
    let rep_factory_change = evaluate_declaration_sets_quiesce_gate(
        &base_set,
        &head_changed_factory,
        &kernel.client(Duration::from_secs(2)),
    )
    .await;
    assert!(!rep_factory_change.is_ok());
    let fac_finding = rep_factory_change
        .findings
        .iter()
        .find(|f| f.code == FINDING_FACTORY_CHANGE_FORBIDDEN)
        .expect("changing installation.factory must emit installation-factory-change-forbidden");
    assert_eq!(fac_finding.rule_ref, "W3");
    assert!(fac_finding.line > 1, "must carry real YAML line coordinate");
    assert_eq!(rep_factory_change.checked_streams.len(), 1);
    assert_eq!(
        rep_factory_change.checked_streams[0].factory, "alder-fac",
        "K4 must query authoritative merge-base factory"
    );

    kernel.shutdown().await;
}

/// Regression proof (M1): dropping all trigger senders in `run_with_triggers` must NOT busy-loop
/// on `trigger_rx.recv() == None`; periodic resync timer continues cleanly until shutdown.
#[tokio::test]
async fn dropped_trigger_sender_does_not_busy_loop() {
    let kernel = MockKernelServer::start().await;
    let source = FakeStreamSource::default();
    source.set("harbor", Lifecycle::Draining, true);

    let transport = kernel.transport_config(Duration::from_secs(2));
    let cfg = QuiesceConfig::new(
        DnsLabel::parse("alder-inst", "installationName").unwrap(),
        DnsLabel::parse("alder-fac", "factory").unwrap(),
        "ws.alder.example",
        transport,
        Duration::from_millis(120),
        Duration::from_millis(10),
        Duration::from_millis(80),
    )
    .unwrap();
    let reconciler = QuiesceReconciler::new(cfg, source, kernel.client(Duration::from_secs(2)));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (trigger_tx, trigger_rx) = mpsc::channel(4);
    // Drop the sender immediately before spawning so `trigger_rx.recv()` yields `None`.
    drop(trigger_tx);

    let handle = tokio::spawn(async move {
        reconciler.run_with_triggers(trigger_rx, shutdown_rx).await;
    });

    tokio::time::sleep(Duration::from_millis(180)).await;
    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(1), handle)
        .await
        .expect("reconciler must exit cleanly on shutdown")
        .unwrap();

    let (opens, quiesces, resumes, _) = kernel.call_counts();
    let total_calls = opens + quiesces + resumes;
    assert!(
        total_calls <= 4,
        "dropped trigger sender caused busy-loop: observed {total_calls} kernel calls in 180ms (opens={opens}, quiesces={quiesces}, resumes={resumes})"
    );
    assert_eq!(quiesces, 1, "only initial quiesce write should occur");

    kernel.shutdown().await;
}

/// Regression proof (M2): steady-state periodic resyncs observe read-only `stream_open` without
/// redundant `stream_quiesce`/`stream_resume` journal writes, and immediately self-heal if kernel
/// state drifts across a simulated kernel restart.
#[tokio::test]
async fn steady_state_resync_avoids_redundant_writes_and_heals_kernel_drift() {
    let kernel = MockKernelServer::start().await;
    let source = FakeStreamSource::default();
    let cfg = make_quiesce_config("alder-inst", "alder-fac", "ws.alder.example", &kernel);
    let reconciler =
        QuiesceReconciler::new(cfg, source.clone(), kernel.client(Duration::from_secs(2)));

    // 1. Draining: first pass calls `stream_quiesce`; subsequent steady-state passes use read-only
    //    `stream_open` with ZERO additional `stream_quiesce` writes.
    source.set("harbor", Lifecycle::Draining, true);
    let p1 = reconciler.reconcile_all().await.unwrap();
    assert!(matches!(
        p1.outcomes.as_slice(),
        [QuiesceStreamOutcome::Quiesced { .. }]
    ));
    let p2 = reconciler.reconcile_all().await.unwrap();
    let p3 = reconciler.reconcile_all().await.unwrap();
    assert!(matches!(
        p2.outcomes.as_slice(),
        [QuiesceStreamOutcome::QuiesceHeld {
            lifecycle: Lifecycle::Draining,
            ..
        }]
    ));
    assert!(matches!(
        p3.outcomes.as_slice(),
        [QuiesceStreamOutcome::QuiesceHeld {
            lifecycle: Lifecycle::Draining,
            ..
        }]
    ));
    let (opens, quiesces, resumes, _) = kernel.call_counts();
    assert_eq!(quiesces, 1);
    assert_eq!(opens, 2);
    assert_eq!(resumes, 0);

    // 2. Simulate kernel state loss while `draining` -> next resync detects `quiesced == false`
    //    via `stream_open` and immediately re-asserts `stream_quiesce`!
    kernel.set_stream_state("alder-fac", "harbor", false, 0, 0, 0);
    let healed = reconciler.reconcile_all().await.unwrap();
    assert!(matches!(
        healed.outcomes.as_slice(),
        [QuiesceStreamOutcome::Quiesced { .. }]
    ));
    assert!(kernel.stream_state("alder-fac", "harbor").quiesced);
    assert_eq!(kernel.call_counts().1, 2);

    // 3. Active: first pass calls `stream_resume`; steady-state passes observe `ResumeHeld` with
    //    ZERO redundant `stream_resume` writes, and self-heal if quiesce drifts back to `true`.
    source.set("harbor", Lifecycle::Active, true);
    let r1 = reconciler.reconcile_all().await.unwrap();
    assert!(matches!(
        r1.outcomes.as_slice(),
        [QuiesceStreamOutcome::Resumed { .. }]
    ));
    let r2 = reconciler.reconcile_all().await.unwrap();
    assert!(matches!(
        r2.outcomes.as_slice(),
        [QuiesceStreamOutcome::ResumeHeld {
            lifecycle: Lifecycle::Active,
            ..
        }]
    ));
    assert_eq!(kernel.call_counts().2, 1);

    kernel.set_stream_state("alder-fac", "harbor", true, 0, 0, 0);
    let r_heal = reconciler.reconcile_all().await.unwrap();
    assert!(matches!(
        r_heal.outcomes.as_slice(),
        [QuiesceStreamOutcome::Resumed { .. }]
    ));
    assert!(!kernel.stream_state("alder-fac", "harbor").quiesced);
    assert_eq!(kernel.call_counts().2, 2);

    kernel.shutdown().await;
}

/// Regression proof (`#148`): while `BudgetReconciler` suspension is active for a `usesKernel: true`
/// Stream whose declaration stays `lifecycle: active` (`W6`), `QuiesceReconciler` MUST suppress
/// automatic `stream_resume` across periodic ticks (and across fresh reconciler restarts/failovers,
/// plus fail-closed when suspension status cannot be read), then resume cleanly once budget
/// suspension lifts.
#[tokio::test]
async fn budget_suspended_active_stream_stays_quiesced_across_ticks_until_lifted() {
    let kernel = MockKernelServer::start().await;
    let source = FakeStreamSource::default();
    let cfg = make_quiesce_config("alder-inst", "alder-fac", "ws.alder.example", &kernel);
    let reconciler = QuiesceReconciler::new(
        cfg.clone(),
        source.clone(),
        kernel.client(Duration::from_secs(2)),
    );

    // 1. Active `usesKernel: true` Stream starts healthy and converges to steady-state Resumed.
    let harbor = source.set("harbor", Lifecycle::Active, true);
    let init = reconciler.reconcile_all().await.unwrap();
    assert!(matches!(
        init.outcomes.as_slice(),
        [QuiesceStreamOutcome::Resumed { .. }]
    ));
    assert!(!kernel.stream_state("alder-fac", "harbor").quiesced);
    assert_eq!(kernel.call_counts().2, 1);

    let steady = reconciler.reconcile_all().await.unwrap();
    assert!(matches!(
        steady.outcomes.as_slice(),
        [QuiesceStreamOutcome::ResumeHeld { .. }]
    ));
    assert_eq!(kernel.call_counts().2, 1);

    // 2. BudgetReconciler suspends `harbor` while its declaration stays `lifecycle: active`:
    //    `ResourceQuota/workspace-budget-suspend` is applied and `stream_quiesce` runs on kernel.
    source.set_budget_suspended(&harbor, true);
    let budget_client = kernel.client(Duration::from_secs(2));
    budget_client
        .stream_quiesce("alder-fac", "harbor")
        .await
        .unwrap();
    assert!(kernel.stream_state("alder-fac", "harbor").quiesced);
    let (status_q, begin_q) = kernel.call_begin("alder-fac", "harbor").await;
    assert_eq!(status_q, 409);
    assert!(
        !begin_q.admitted,
        "quiesced stream must reject new Begin while budget-suspended"
    );

    // 3. Multiple periodic `QuiesceReconciler` ticks MUST NOT call `stream_resume`.
    let resumes_before = kernel.call_counts().2;
    for _ in 0..3 {
        let pass = reconciler.reconcile_all().await.unwrap();
        assert!(!pass.needs_retry);
        assert!(matches!(
            pass.outcomes.as_slice(),
            [QuiesceStreamOutcome::SkippedBudgetSuspended {
                lifecycle: Lifecycle::Active,
                ..
            }]
        ));
        assert!(kernel.stream_state("alder-fac", "harbor").quiesced);
    }
    assert_eq!(
        kernel.call_counts().2,
        resumes_before,
        "QuiesceReconciler must emit zero stream_resume calls while budget suspension is active"
    );

    // 4. Fresh `QuiesceReconciler` (simulating controller restart / leader failover before any
    //    in-memory cache warms) still honors cluster budget suspension and never resumes.
    let failover_reconciler =
        QuiesceReconciler::new(cfg, source.clone(), kernel.client(Duration::from_secs(2)));
    let failover_pass = failover_reconciler.reconcile_all().await.unwrap();
    assert!(matches!(
        failover_pass.outcomes.as_slice(),
        [QuiesceStreamOutcome::SkippedBudgetSuspended { .. }]
    ));
    assert!(kernel.stream_state("alder-fac", "harbor").quiesced);
    assert_eq!(kernel.call_counts().2, resumes_before);

    // 5. Transient suspension-discovery error fails closed (needs_retry, zero stream_resume).
    source.set_budget_check_error(Some(QuiesceError::DiscoveryUnavailable {
        operation: "get_budget_suspend_quota",
        status_code: Some(503),
    }));
    let err_pass = reconciler.reconcile_all().await.unwrap();
    assert!(err_pass.needs_retry);
    assert_eq!(err_pass.errors.len(), 1);
    assert!(kernel.stream_state("alder-fac", "harbor").quiesced);
    assert_eq!(kernel.call_counts().2, resumes_before);
    source.set_budget_check_error(None);

    // 6. Once budget suspension lifts, the next tick resumes `harbor` cleanly and re-admits Begin.
    source.set_budget_suspended(&harbor, false);
    let lifted = reconciler.reconcile_all().await.unwrap();
    assert!(!lifted.needs_retry);
    assert!(matches!(
        lifted.outcomes.as_slice(),
        [QuiesceStreamOutcome::Resumed {
            lifecycle: Lifecycle::Active,
            ..
        }]
    ));
    assert!(!kernel.stream_state("alder-fac", "harbor").quiesced);
    assert_eq!(kernel.call_counts().2, resumes_before + 1);
    let (status_r, begin_r) = kernel.call_begin("alder-fac", "harbor").await;
    assert_eq!(status_r, 200);
    assert!(begin_r.admitted);

    // Subsequent steady-state tick observes `ResumeHeld` with zero extra `stream_resume` writes.
    let post_lift = reconciler.reconcile_all().await.unwrap();
    assert!(matches!(
        post_lift.outcomes.as_slice(),
        [QuiesceStreamOutcome::ResumeHeld { .. }]
    ));
    assert_eq!(kernel.call_counts().2, resumes_before + 1);

    kernel.shutdown().await;
}

/// Regression proof (`#148` M2): when `check_budget_suspend_quota == true`,
/// `KubeQuiesceStreamSource::is_budget_suspended` checks durable
/// `ResourceQuota/workspace-budget-suspend` directly rather than short-circuiting indefinitely on
/// a stale positive `BudgetStatusCache` entry, and fails closed on K8s API errors.
#[tokio::test]
async fn kube_quiesce_stream_source_checks_durable_quota_authoritatively_over_stale_cache() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use workspace_controller::budget::{BudgetStatusCache, StreamBudgetCard};
    use workspace_controller::quiesce::KubeQuiesceStreamSource;
    use workspace_model::budgets::{BudgetCurrency, BudgetState};

    let mode = Arc::new(Mutex::new(200_u16));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mode_srv = Arc::clone(&mode);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let status_code = *mode_srv.lock().unwrap();
            tokio::spawn(async move {
                let mut req_buf = Vec::new();
                let mut tmp = [0_u8; 1024];
                loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let (status_line, body) = match status_code {
                    200 => (
                        "200 OK",
                        r#"{"apiVersion":"v1","kind":"ResourceQuota","metadata":{"name":"workspace-budget-suspend","namespace":"stream-harbor"}}"#,
                    ),
                    404 => (
                        "404 Not Found",
                        r#"{"apiVersion":"v1","kind":"Status","status":"Failure","reason":"NotFound","code":404}"#,
                    ),
                    403 => (
                        "403 Forbidden",
                        r#"{"apiVersion":"v1","kind":"Status","status":"Failure","reason":"Forbidden","code":403}"#,
                    ),
                    _ => (
                        "500 Internal Server Error",
                        r#"{"apiVersion":"v1","kind":"Status","status":"Failure","reason":"InternalError","code":500}"#,
                    ),
                };
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let kernel = MockKernelServer::start().await;
    let cfg = make_quiesce_config("alder-inst", "alder-fac", "ws.alder.example", &kernel);
    let kube_cfg = kube::Config::new(format!("http://{addr}").parse().unwrap());
    let kube_client = kube::Client::try_from(kube_cfg).unwrap();

    // Seed a stale positive `Suspended` card in `BudgetStatusCache`.
    let harbor = StreamName::parse("harbor").unwrap();
    let stale_cache = BudgetStatusCache::new();
    stale_cache.insert(
        harbor.clone(),
        StreamBudgetCard {
            board_item: 17,
            allocation_key: "ALLOC-17".to_owned(),
            currency: Some(BudgetCurrency::Eur),
            month: "2026-11".to_owned(),
            monthly_budget_cents: Some(100_000),
            spent_cents: Some(100_000),
            provisional: true,
            state: BudgetState::Suspended,
        },
    );

    let source =
        KubeQuiesceStreamSource::with_budget_suspension(kube_client, cfg, Some(stale_cache), true);

    // 1. Quota present (200) -> suspended.
    let res1 = tokio::time::timeout(Duration::from_secs(5), source.is_budget_suspended(&harbor))
        .await
        .expect("step 1 (200) timed out")
        .unwrap();
    assert!(res1);

    // 2. Quota deleted (404) -> NOT suspended even though cache still holds stale `Suspended`!
    *mode.lock().unwrap() = 404;
    let res2 = tokio::time::timeout(Duration::from_secs(5), source.is_budget_suspended(&harbor))
        .await
        .expect("step 2 (404) timed out")
        .unwrap();
    assert!(
        !res2,
        "authoritative quota check must not get stuck on a stale positive BudgetStatusCache entry"
    );

    // 3. API errors (500 unavailable / 403 rejected) -> fail closed with Err.
    *mode.lock().unwrap() = 500;
    let res3 = tokio::time::timeout(Duration::from_secs(5), source.is_budget_suspended(&harbor))
        .await
        .expect("step 3 (500) timed out");
    assert!(matches!(
        res3,
        Err(QuiesceError::DiscoveryUnavailable { .. })
    ));

    *mode.lock().unwrap() = 403;
    let res4 = tokio::time::timeout(Duration::from_secs(5), source.is_budget_suspended(&harbor))
        .await
        .expect("step 4 (403) timed out");
    assert!(matches!(res4, Err(QuiesceError::DiscoveryRejected { .. })));

    server.abort();
    kernel.shutdown().await;
}
