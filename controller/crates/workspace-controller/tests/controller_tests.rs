//! Feature: WS4a
//!
//! Integration tests for `workspace-controller` and `workspace-model` (`WS4a`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test crate helpers and assertions"
)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use k8s_openapi::api::coordination::v1::{Lease, LeaseSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta};
use k8s_openapi::jiff::Timestamp;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tracing_subscriber::fmt::MakeWriter;
use workspace_controller::check::{CheckReport, CheckStatus, run_check, write_report};
use workspace_controller::cli::{CheckArgs, OutputFormat};
use workspace_controller::leader::{LeaseStore, LeaseStoreError};
use workspace_controller::logging::{active_span_id, active_trace_id, build_json_subscriber};
use workspace_controller::serve::run_serve_with_store;
use workspace_controller::telemetry::TelemetryGuard;
use workspace_model::config::{ControllerConfig, LogLevel};
use workspace_model::domain::DnsLabel;
use workspace_model::error::Redacted;

fn workspace_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is controller/crates/workspace-controller
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn make_temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct SharedLogBuffer {
    buf: Arc<Mutex<Vec<u8>>>,
}

struct SharedLogWriter {
    buf: Arc<Mutex<Vec<u8>>>,
}

impl Write for SharedLogWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut guard = self.buf.lock().unwrap();
        guard.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for SharedLogBuffer {
    type Writer = SharedLogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        SharedLogWriter {
            buf: Arc::clone(&self.buf),
        }
    }
}

#[derive(Clone, Default)]
struct MemoryLeaseStore {
    inner: Arc<Mutex<(Option<Lease>, u64)>>,
}

impl MemoryLeaseStore {
    fn with_existing(lease: Lease) -> Self {
        let mut with_rv = lease;
        with_rv.metadata.resource_version = Some("1".to_owned());
        Self {
            inner: Arc::new(Mutex::new((Some(with_rv), 1))),
        }
    }

    fn clear_holder(&self) {
        let mut guard = self.inner.lock().unwrap();
        let (lease_slot, rev) = &mut *guard;
        if let Some(lease) = lease_slot.as_mut() {
            if let Some(spec) = lease.spec.as_mut() {
                spec.holder_identity = None;
            }
            *rev += 1;
            lease.metadata.resource_version = Some(rev.to_string());
        }
    }

    fn current_holder(&self) -> Option<String> {
        let guard = self.inner.lock().unwrap();
        guard
            .0
            .as_ref()
            .and_then(|l| l.spec.as_ref())
            .and_then(|s| s.holder_identity.clone())
    }
}

impl LeaseStore for MemoryLeaseStore {
    async fn get_lease(&self, _name: &str) -> Result<Option<Lease>, LeaseStoreError> {
        let guard = self.inner.lock().unwrap();
        Ok(guard.0.clone())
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

/// LeaseStore whose operations never resolve, simulating a partitioned Kubernetes API server.
#[derive(Clone, Default)]
struct HangingLeaseStore;

impl LeaseStore for HangingLeaseStore {
    async fn get_lease(&self, _name: &str) -> Result<Option<Lease>, LeaseStoreError> {
        core::future::pending().await
    }

    async fn create_lease(&self, _lease: &Lease) -> Result<Lease, LeaseStoreError> {
        core::future::pending().await
    }

    async fn replace_lease(&self, _name: &str, _lease: &Lease) -> Result<Lease, LeaseStoreError> {
        core::future::pending().await
    }
}

async fn http_request(addr: SocketAddr, request: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8(resp).unwrap();
    let status_code = text
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    (status_code, body)
}

fn sample_test_config(otel_endpoint: Option<String>) -> ControllerConfig {
    ControllerConfig {
        namespace: DnsLabel::parse("controller-test-ns", "namespace").unwrap(),
        lease_name: DnsLabel::parse("controller-test-lease", "leaseName").unwrap(),
        holder_identity: "controller-replica-0".to_owned(),
        lease_duration_secs: 15,
        lease_renew_interval_secs: 1,
        probe_listen_addr: "127.0.0.1:0".parse().unwrap(),
        shutdown_grace_secs: 5,
        log_level: LogLevel::Info,
        otel_endpoint,
        otel_service_name: "workspace-controller-test".to_owned(),
        otel_headers: Redacted::new(vec![(
            "authorization".to_owned(),
            "Bearer planted-otel-header-secret-778899".to_owned(),
        )]),
        installation_name: Some(
            DnsLabel::parse("sample-installation", "installationName").unwrap(),
        ),
        webhook_hmac_secret: Some(Redacted::new(
            "planted-webhook-secret-value-aabbcc".to_owned(),
        )),
    }
}

#[test]
fn workspace_model_has_zero_kube_or_network_dependencies_direct_or_transitive() {
    let root = workspace_root();
    let manifest_text = fs::read_to_string(root.join("crates/workspace-model/Cargo.toml")).unwrap();
    let lock_text = fs::read_to_string(root.join("Cargo.lock")).unwrap();

    let forbidden = [
        "kube",
        "kube-client",
        "kube-core",
        "kube-runtime",
        "k8s-openapi",
        "tokio",
        "reqwest",
        "hyper",
        "hyper-util",
        "rustls",
        "ring",
        "aws-lc-rs",
        "aws-lc-sys",
        "ed25519-dalek",
        "tonic",
        "h2",
        "mio",
        "socket2",
        "tracing",
        "opentelemetry",
        "opentelemetry_sdk",
        "opentelemetry-otlp",
    ];

    for banned in forbidden {
        assert!(
            !manifest_text.lines().any(|line| {
                let trimmed = line.trim_start();
                trimmed.starts_with(&format!("{banned} "))
                    || trimmed.starts_with(&format!("{banned}="))
                    || trimmed.starts_with(&format!("{banned}."))
            }),
            "workspace-model/Cargo.toml must not depend on `{banned}`"
        );
    }

    // Parse [[package]] blocks from Cargo.lock and walk the full transitive closure of
    // `workspace-model`.
    let mut deps_by_pkg: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current_name: Option<String> = None;
    let mut in_deps = false;

    for raw_line in lock_text.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            current_name = None;
            in_deps = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = \"")
            && let Some(name) = rest.strip_suffix('"')
        {
            current_name = Some(name.to_owned());
            deps_by_pkg.entry(name.to_owned()).or_default();
            continue;
        }
        if line == "dependencies = [" {
            in_deps = true;
            continue;
        }
        if in_deps {
            if line == "]" {
                in_deps = false;
                continue;
            }
            if let Some(quoted) = line.trim_end_matches(',').strip_prefix('"')
                && let Some(entry) = quoted.strip_suffix('"')
                && let Some(dep_name) = entry.split_whitespace().next()
                && let Some(ref pkg) = current_name
            {
                deps_by_pkg
                    .entry(pkg.clone())
                    .or_default()
                    .push(dep_name.to_owned());
            }
        }
    }

    assert!(
        deps_by_pkg.contains_key("workspace-model"),
        "Cargo.lock must contain workspace-model"
    );

    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::from(["workspace-model".to_owned()]);
    while let Some(pkg) = queue.pop_front() {
        if !visited.insert(pkg.clone()) {
            continue;
        }
        if let Some(children) = deps_by_pkg.get(&pkg) {
            for child in children {
                queue.push_back(child.clone());
            }
        }
    }

    for banned in forbidden {
        assert!(
            !visited.contains(banned),
            "workspace-model transitive dependency graph in Cargo.lock must not include `{banned}`; closure: {visited:?}"
        );
    }
}

#[test]
fn json_logs_are_structured_carry_trace_context_and_never_leak_secrets() {
    let planted_webhook = "planted-webhook-secret-value-aabbcc";
    let planted_otel = "planted-otel-header-secret-778899";
    let config = sample_test_config(None);

    let buffer = Arc::new(Mutex::new(Vec::<u8>::new()));
    let subscriber = build_json_subscriber(
        LogLevel::Info,
        SharedLogBuffer {
            buf: Arc::clone(&buffer),
        },
    );

    tracing::subscriber::with_default(subscriber, || {
        let telemetry = TelemetryGuard::init(&config);
        telemetry.in_operation_span(
            "test.reconcile",
            Some("betrieb/alpha"),
            Some("alpha"),
            |_cx| {
                tracing::info!(
                    event = "config_loaded",
                    config = ?config,
                    trace_id = %active_trace_id(),
                    span_id = %active_span_id(),
                    task_id = "betrieb/alpha",
                    stream = "alpha",
                );
            },
        );
    });

    let raw = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
    assert!(!raw.is_empty(), "expected JSON log lines");
    assert!(
        !raw.contains(planted_webhook),
        "planted webhook secret leaked into JSON logs: {raw}"
    );
    assert!(
        !raw.contains(planted_otel),
        "planted OTLP header secret leaked into JSON logs: {raw}"
    );

    let mut saw_config_loaded = false;
    for line in raw.lines() {
        let parsed: serde_json::Value =
            serde_json::from_str(line).expect("every stderr log line must be valid JSON");
        assert!(parsed.get("level").is_some(), "missing level field: {line}");
        assert!(
            parsed.get("target").is_some(),
            "missing target field: {line}"
        );
        if parsed.get("event").and_then(|v| v.as_str()) == Some("config_loaded") {
            saw_config_loaded = true;
            let trace_id = parsed["trace_id"].as_str().unwrap_or_default();
            let span_id = parsed["span_id"].as_str().unwrap_or_default();
            assert_eq!(trace_id.len(), 32, "expected 32-hex active trace_id");
            assert_eq!(span_id.len(), 16, "expected 16-hex active span_id");
            assert!(
                parsed["config"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("[REDACTED]")
            );
        }
    }
    assert!(saw_config_loaded, "expected `config_loaded` JSON event");
}

#[test]
fn serve_config_error_stderr_json_never_echoes_planted_secret_value() {
    let tmp = make_temp_dir("ws4a-secret-cfg-test");
    let cfg_path = tmp.join("bad-config.yaml");
    let planted_numeric_secret = "0099887766554433";
    fs::write(
        &cfg_path,
        format!(
            "namespace: ctrl-ns\nholderIdentity: h-0\nwebhookHmacSecret: {planted_numeric_secret}\n"
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_workspace-controller");
    let out = Command::new(bin)
        .args(["serve", "--config", cfg_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());

    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(!stderr.trim().is_empty(), "expected JSON error on stderr");
    assert!(
        !stderr.contains(planted_numeric_secret),
        "planted secret value leaked through config error log: {stderr}"
    );
    for line in stderr.lines() {
        let parsed: serde_json::Value =
            serde_json::from_str(line).expect("stderr config error must be JSON");
        assert_eq!(parsed["event"], "config_invalid");
        assert_eq!(parsed["error_code"], "yaml-ambiguous-scalar");
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn serve_reports_standby_ready_transitions_to_leader_and_releases_on_shutdown() {
    let held_by_peer = Lease {
        metadata: ObjectMeta {
            name: Some("controller-test-lease".to_owned()),
            namespace: Some("controller-test-ns".to_owned()),
            ..ObjectMeta::default()
        },
        spec: Some(LeaseSpec {
            holder_identity: Some("other-replica".to_owned()),
            lease_duration_seconds: Some(60),
            acquire_time: Some(MicroTime(Timestamp::now())),
            renew_time: Some(MicroTime(Timestamp::now())),
            lease_transitions: Some(0),
            ..LeaseSpec::default()
        }),
    };
    let store = MemoryLeaseStore::with_existing(held_by_peer);
    let config = sample_test_config(None);

    let (addr_tx, addr_rx) = oneshot::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let store_for_task = store.clone();
    let serve_task = tokio::spawn(async move {
        run_serve_with_store(
            config,
            store_for_task,
            async {
                let _ = shutdown_rx.await;
            },
            Some(addr_tx),
        )
        .await
    });

    let addr = tokio::time::timeout(Duration::from_secs(5), addr_rx)
        .await
        .unwrap()
        .unwrap();

    // Healthy standby connected to the API server: /healthz 200, /readyz 200 with leader=false.
    let (hz_status, hz_body) =
        http_request(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(hz_status, 200);
    assert!(hz_body.contains("\"ok\""));

    let mut standby_ready = false;
    for _ in 0..30 {
        let (rz_status, rz_body) =
            http_request(addr, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        if rz_status == 200 && rz_body.contains("\"leader\":false") {
            standby_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        standby_ready,
        "healthy standby must report /readyz 200 with leader=false so RollingUpdate does not deadlock"
    );

    let (nf_status, _) =
        http_request(addr, "GET /unknown HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(nf_status, 404);

    let (na_status, _) =
        http_request(addr, "POST /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(na_status, 405);

    // Oversized header without terminator is rejected with 431 instead of being routed.
    let oversized = format!("GET /healthz HTTP/1.1\r\nX-Pad: {}", "a".repeat(5000));
    let (big_status, _) = http_request(addr, &oversized).await;
    assert_eq!(big_status, 431);

    // Peer releases Lease -> this instance acquires leadership and /readyz flips leader=true.
    store.clear_holder();
    let mut became_leader = false;
    for _ in 0..30 {
        let (status, body) =
            http_request(addr, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        if status == 200 && body.contains("\"leader\":true") {
            became_leader = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        became_leader,
        "controller never acquired leadership and flipped /readyz leader=true"
    );
    assert_eq!(
        store.current_holder().as_deref(),
        Some("controller-replica-0")
    );

    // Trigger shutdown -> clean exit Ok(()) and Lease released immediately.
    shutdown_tx.send(()).unwrap();
    let serve_result = tokio::time::timeout(Duration::from_secs(5), serve_task)
        .await
        .unwrap()
        .unwrap();
    assert!(
        serve_result.is_ok(),
        "serve failed on shutdown: {serve_result:?}"
    );
    assert_eq!(
        store.current_holder(),
        None,
        "graceful shutdown must release the leader Lease"
    );
}

#[tokio::test]
async fn serve_drains_promptly_when_lease_store_hangs_forever() {
    let config = sample_test_config(None);
    let (addr_tx, addr_rx) = oneshot::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let serve_task = tokio::spawn(async move {
        run_serve_with_store(
            config,
            HangingLeaseStore,
            async {
                let _ = shutdown_rx.await;
            },
            Some(addr_tx),
        )
        .await
    });

    let addr = tokio::time::timeout(Duration::from_secs(3), addr_rx)
        .await
        .unwrap()
        .unwrap();

    // While the first Lease call is hung: /healthz is 200, /readyz is 503.
    let (hz_status, _) =
        http_request(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(hz_status, 200);
    let (rz_status, _) =
        http_request(addr, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(rz_status, 503);

    // Shutdown fires while get_lease() is pending -> must abort cleanly well within grace period.
    let start = Instant::now();
    shutdown_tx.send(()).unwrap();
    let serve_result = tokio::time::timeout(Duration::from_secs(3), serve_task)
        .await
        .expect("serve hung on shutdown during pending Lease API call")
        .unwrap();
    assert!(serve_result.is_ok(), "serve failed: {serve_result:?}");
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "shutdown drain took unexpectedly long: {:?}",
        start.elapsed()
    );
}

#[tokio::test]
async fn serve_degrades_gracefully_when_otel_collector_is_unreachable() {
    let store = MemoryLeaseStore::default();
    let config = sample_test_config(Some("http://127.0.0.1:1/v1/traces".to_owned()));

    let (addr_tx, addr_rx) = oneshot::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let serve_task = tokio::spawn(async move {
        run_serve_with_store(
            config,
            store,
            async {
                let _ = shutdown_rx.await;
            },
            Some(addr_tx),
        )
        .await
    });

    let addr = tokio::time::timeout(Duration::from_secs(5), addr_rx)
        .await
        .unwrap()
        .unwrap();

    let mut ready = false;
    for _ in 0..30 {
        let (status, _) =
            http_request(addr, "GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        if status == 200 {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "unreachable OTel collector must not block readiness");

    shutdown_tx.send(()).unwrap();
    let serve_result = tokio::time::timeout(Duration::from_secs(6), serve_task)
        .await
        .unwrap()
        .unwrap();
    assert!(
        serve_result.is_ok(),
        "unreachable OTel collector must not fail graceful shutdown: {serve_result:?}"
    );
}

#[test]
fn check_subcommand_runs_offline_refuses_symlinks_skips_hidden_dirs_and_sanitizes_text() {
    let repo_root = workspace_root().parent().unwrap().to_path_buf();
    let fixture_root = repo_root.join("fixtures/nordwerk");
    let tmp = make_temp_dir("ws4a-check-test");
    let base_dir = tmp.join("base");
    let head_dir = tmp.join("head");
    fs::create_dir_all(base_dir.join("streams")).unwrap();
    fs::create_dir_all(head_dir.join("streams")).unwrap();
    // Hidden VCS/CI workflow directory containing YAML 1.1 `on:` must be skipped.
    fs::create_dir_all(head_dir.join(".github/workflows")).unwrap();
    fs::write(
        head_dir.join(".github/workflows/ci.yml"),
        "name: ci\non: [push]\n",
    )
    .unwrap();

    fs::copy(
        fixture_root.join("installation.yaml"),
        base_dir.join("installation.yaml"),
    )
    .unwrap();
    fs::copy(
        fixture_root.join("tombstones.yaml"),
        base_dir.join("tombstones.yaml"),
    )
    .unwrap();
    fs::copy(
        fixture_root.join("installation.yaml"),
        head_dir.join("installation.yaml"),
    )
    .unwrap();
    fs::copy(
        fixture_root.join("tombstones.yaml"),
        head_dir.join("tombstones.yaml"),
    )
    .unwrap();
    let valid_stream = fs::read_to_string(fixture_root.join("streams/werkstatt.yaml"))
        .unwrap()
        .replace("name: werkstatt", "name: alpha")
        .replace("lifecycle: sleeping", "lifecycle: active");
    fs::write(head_dir.join("streams/alpha.yaml"), &valid_stream).unwrap();

    // Library API check
    let args = CheckArgs {
        base: base_dir.clone(),
        head: head_dir.clone(),
        format: OutputFormat::Json,
        u18_matrix: None,
        host_k8s_minor: None,
    };
    let report = run_check(&args).unwrap();
    assert!(report.is_ok(), "unexpected findings: {:?}", report.findings);
    assert_eq!(report.status, CheckStatus::Ok);
    assert_eq!(report.base_files_checked, 2);
    assert_eq!(report.head_files_checked, 3);

    let mut rendered = Vec::new();
    write_report(&report, OutputFormat::Json, &mut rendered).unwrap();
    let parsed: CheckReport = serde_json::from_slice(&rendered).unwrap();
    assert_eq!(parsed, report);

    // Compiled binary check: passes cleanly on valid strict YAML (exit 0).
    let bin = env!("CARGO_BIN_EXE_workspace-controller");
    let ok_out = Command::new(bin)
        .args([
            "check",
            "--base",
            base_dir.to_str().unwrap(),
            "--head",
            head_dir.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "expected exit 0, stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let cli_report: CheckReport = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(cli_report.status, CheckStatus::Ok);

    // Missing directory returns exit code 2 (tool error, distinct from exit 1 findings).
    let missing_out = Command::new(bin)
        .args([
            "check",
            "--base",
            tmp.join("does-not-exist").to_str().unwrap(),
            "--head",
            head_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(missing_out.status.code(), Some(2));

    // Plant an ambiguous YAML 1.1 scalar in head -> exit 1 with finding code.
    fs::write(
        head_dir.join("streams/alpha.yaml"),
        "schema: workspaces/v1\nstream:\n  name: alpha\n  usesKernel: yes\n",
    )
    .unwrap();
    let bad_out = Command::new(bin)
        .args([
            "check",
            "--base",
            base_dir.to_str().unwrap(),
            "--head",
            head_dir.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_out.status.code(), Some(1));
    let bad_report: CheckReport = serde_json::from_slice(&bad_out.stdout).unwrap();
    assert_eq!(bad_report.status, CheckStatus::Failed);
    assert_eq!(bad_report.findings.len(), 1);
    assert_eq!(bad_report.findings[0].code, "yaml-ambiguous-scalar");
    assert_eq!(bad_report.findings[0].line, 4);

    // Duplicate key containing newline/ANSI escape must be sanitized in text mode.
    fs::write(
        head_dir.join("streams/alpha.yaml"),
        "\"bad\\nstatus=ok\\u001b[31m\": 1\n\"bad\\nstatus=ok\\u001b[31m\": 2\n",
    )
    .unwrap();
    let text_out = Command::new(bin)
        .args([
            "check",
            "--base",
            base_dir.to_str().unwrap(),
            "--head",
            head_dir.to_str().unwrap(),
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    assert_eq!(text_out.status.code(), Some(1));
    let text_stdout = String::from_utf8(text_out.stdout).unwrap();
    assert_eq!(
        text_stdout.lines().count(),
        2,
        "control characters in YAML keys must not forge extra output lines: {text_stdout:?}"
    );
    assert!(!text_stdout.contains('\x1b'));

    // Plant a symlink in head -> must be refused explicitly (never silently skipped).
    #[cfg(unix)]
    {
        fs::write(head_dir.join("streams/alpha.yaml"), &valid_stream).unwrap();
        let target = tmp.join("outside.yaml");
        fs::write(&target, &valid_stream).unwrap();
        std::os::unix::fs::symlink(&target, head_dir.join("streams/link.yaml")).unwrap();

        let sym_report = run_check(&args).unwrap();
        assert_eq!(sym_report.status, CheckStatus::Failed);
        assert!(
            sym_report
                .findings
                .iter()
                .any(|f| f.code == "declaration-symlink-forbidden" && f.path == "streams/link.yaml"),
            "expected symlink refusal finding, got {:?}",
            sym_report.findings
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}
