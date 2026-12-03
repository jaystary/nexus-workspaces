//! Integration tests for unified `workspace-controller serve` across all six subsystems
//! (`WS5`–`WS8c`) and first-class standalone (no-kernel) mode (`SPEC.md` §§4.2, 7.1–7.3, 8.1–8.3).
//!
//! Feature: WS4a, WS5, WS6, WS7, WS8a, WS8b, WS8c

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test crate helpers and assertions"
)]

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use k8s_openapi::api::coordination::v1::{Lease, LeaseSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta};
use k8s_openapi::jiff::Timestamp;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, oneshot, watch};
use tokio::task::JoinHandle;
use workspace_controller::gate::{FailClosedPreGateHook, PrGatePipeline, stop_webhook_server};
use workspace_controller::git::{
    CommitStatusState, CommitStatusWrite, DEFAULT_WEBHOOK_PATH, DEFAULT_WEBHOOK_SIGNATURE_HEADER,
    DeclarationTreeSnapshot, GitAdapter, GitError, GitSha, PullRequestMetadata,
    StaticWebhookSecretSource, StatusContext, TreeEntryContent, TreeEntryKind, TreeFileEntry,
    WebhookSecretSet, WebhookServer, WebhookServerConfig, compute_webhook_hmac_header,
};
use workspace_controller::leader::{LeaseStore, LeaseStoreError};
use workspace_controller::probes::ProbeState;
use workspace_controller::serve::{
    LeaderTaskSpawner, LeaderWorker, ServeSubsystemsConfig, build_in_cluster_leader_spawner,
    compose_leader_spawners, leader_spawner_from_worker, run_serve_with_store_and_leader_task,
    run_serve_with_store_leader_and_probes,
};
use workspace_model::config::ControllerConfig;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn load_standalone_snapshot() -> DeclarationTreeSnapshot {
    let dir = repo_root().join("fixtures").join("standalone");
    let inst = fs::read_to_string(dir.join("installation.yaml")).unwrap();
    let tomb = fs::read_to_string(dir.join("tombstones.yaml")).unwrap();

    let mut streams_entries = Vec::new();
    for entry in fs::read_dir(dir.join("streams")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("yaml") {
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            let content = fs::read_to_string(&path).unwrap();
            streams_entries.push(TreeFileEntry {
                name,
                kind: TreeEntryKind::File,
                content: TreeEntryContent::Utf8(content),
            });
        }
    }
    streams_entries.sort_by(|a, b| a.name.cmp(&b.name));

    DeclarationTreeSnapshot {
        root_entries: vec![
            TreeFileEntry {
                name: "installation.yaml".to_owned(),
                kind: TreeEntryKind::File,
                content: TreeEntryContent::Utf8(inst),
            },
            TreeFileEntry {
                name: "tombstones.yaml".to_owned(),
                kind: TreeEntryKind::File,
                content: TreeEntryContent::Utf8(tomb),
            },
            TreeFileEntry {
                name: "streams".to_owned(),
                kind: TreeEntryKind::Directory,
                content: TreeEntryContent::None,
            },
        ],
        streams_entries,
        enterprise_entries: Vec::new(),
        kernel_entries: Vec::new(),
        adapters_entries: Vec::new(),
        schedulers_entries: Vec::new(),
    }
}

#[derive(Clone, Default)]
struct MemoryLeaseStore {
    inner: Arc<Mutex<(Option<Lease>, u64)>>,
}

impl MemoryLeaseStore {
    fn current_holder(&self) -> Option<String> {
        let guard = self.inner.lock().unwrap();
        guard
            .0
            .as_ref()
            .and_then(|l| l.spec.as_ref())
            .and_then(|s| s.holder_identity.clone())
    }

    fn hijack_holder(&self, other_holder: &str) {
        let mut guard = self.inner.lock().unwrap();
        guard.1 += 1;
        let rv = guard.1.to_string();
        let now = MicroTime(Timestamp::now());
        guard.0 = Some(Lease {
            metadata: ObjectMeta {
                name: Some("workspace-controller-leader".to_owned()),
                namespace: Some("meridian-ctrl".to_owned()),
                resource_version: Some(rv),
                ..ObjectMeta::default()
            },
            spec: Some(LeaseSpec {
                holder_identity: Some(other_holder.to_owned()),
                lease_duration_seconds: Some(30),
                acquire_time: Some(now.clone()),
                renew_time: Some(now),
                lease_transitions: Some(9),
                ..LeaseSpec::default()
            }),
        });
    }

    fn release_holder(&self) {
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

#[derive(Clone, Default)]
struct LoopTracker {
    starts: Arc<AtomicUsize>,
    stops: Arc<AtomicUsize>,
    active: Arc<AtomicUsize>,
}

impl LoopTracker {
    fn starts(&self) -> usize {
        self.starts.load(Ordering::SeqCst)
    }

    fn stops(&self) -> usize {
        self.stops.load(Ordering::SeqCst)
    }

    fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    fn to_spawner(&self) -> LeaderTaskSpawner {
        let tracker = self.clone();
        Box::new(move |mut stop_rx| {
            let t = tracker.clone();
            tokio::spawn(async move {
                struct ActiveDropGuard(Arc<AtomicUsize>);
                impl Drop for ActiveDropGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::SeqCst);
                        note_change();
                    }
                }
                t.starts.fetch_add(1, Ordering::SeqCst);
                t.active.fetch_add(1, Ordering::SeqCst);
                note_change();
                let _active_guard = ActiveDropGuard(Arc::clone(&t.active));
                while !*stop_rx.borrow() {
                    if stop_rx.changed().await.is_err() {
                        break;
                    }
                }
                t.stops.fetch_add(1, Ordering::SeqCst);
            })
        })
    }
}

/// Mock `LeaderWorker` exercising `leader_spawner_from_worker` (mirroring `IdentityLeaderWorker`).
struct TrackedLeaderWorker {
    tracker: LoopTracker,
}

impl LeaderWorker for TrackedLeaderWorker {
    fn spawn_leader_loop(&self, mut cancel_rx: watch::Receiver<bool>) -> JoinHandle<()> {
        let t = self.tracker.clone();
        tokio::spawn(async move {
            t.starts.fetch_add(1, Ordering::SeqCst);
            t.active.fetch_add(1, Ordering::SeqCst);
            note_change();
            while !*cancel_rx.borrow() {
                if cancel_rx.changed().await.is_err() {
                    break;
                }
            }
            t.active.fetch_sub(1, Ordering::SeqCst);
            t.stops.fetch_add(1, Ordering::SeqCst);
            note_change();
        })
    }
}

#[derive(Clone)]
struct InMemoryStandaloneGit {
    status_context: StatusContext,
    base_sha: GitSha,
    head_sha: GitSha,
    base_tree: DeclarationTreeSnapshot,
    head_tree: DeclarationTreeSnapshot,
    statuses: Arc<Mutex<Vec<(String, CommitStatusState)>>>,
}

impl GitAdapter for InMemoryStandaloneGit {
    fn declaration_repo(&self) -> &str {
        "https://git.meridian.example.invalid/meridian/declarations.git"
    }

    fn status_context(&self) -> &StatusContext {
        &self.status_context
    }

    async fn fetch_pull_request_metadata(
        &self,
        pr_number: u64,
    ) -> Result<PullRequestMetadata, GitError> {
        Ok(PullRequestMetadata {
            repository: "meridian/declarations".to_owned(),
            pr_number,
            base_branch: "main".to_owned(),
            base_sha: self.base_sha.clone(),
            head_sha: self.head_sha.clone(),
            merge_base: Some(self.base_sha.clone()),
            body: None,
        })
    }

    async fn list_open_pull_requests_for_base(
        &self,
        _base_branch: &str,
    ) -> Result<Vec<u64>, GitError> {
        Ok(vec![1])
    }

    async fn list_all_open_pull_requests(&self) -> Result<Vec<u64>, GitError> {
        Ok(vec![1])
    }

    async fn fetch_pull_request_trees(
        &self,
        _base_sha: &GitSha,
        _head_sha: &GitSha,
    ) -> Result<(DeclarationTreeSnapshot, DeclarationTreeSnapshot), GitError> {
        Ok((self.base_tree.clone(), self.head_tree.clone()))
    }

    async fn fetch_board_issue(
        &self,
        _repo: &str,
        _number: u64,
    ) -> Result<Option<workspace_controller::git::BoardIssue>, GitError> {
        Ok(Some(workspace_controller::git::BoardIssue {
            is_pull_request: false,
            closed: false,
            labels: vec!["kind/task".to_owned()],
        }))
    }
    async fn publish_commit_status(
        &self,
        _commit_sha: &GitSha,
        status: &CommitStatusWrite,
    ) -> Result<(), GitError> {
        self.statuses
            .lock()
            .unwrap()
            .push((status.context.clone(), status.state));
        Ok(())
    }
}

async fn http_get_status_and_body(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap();
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    (status, body)
}

async fn http_post_signed_webhook(
    addr: SocketAddr,
    path: &str,
    secret: &[u8],
    body: &str,
) -> (u16, String) {
    let sig = compute_webhook_hmac_header(secret, body.as_bytes());
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nX-Gitea-Event: pull_request\r\n{DEFAULT_WEBHOOK_SIGNATURE_HEADER}: {sig}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap();
    let resp_body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    (status, resp_body)
}

/// Woken on every change of a loop counter, so a wait follows the event instead of a wall-clock
/// deadline that a loaded machine can miss (#134).
static LOOP_CHANGED: Notify = Notify::const_new();

fn note_change() {
    LOOP_CHANGED.notify_waiters();
}

/// Hang guard only, far above any loaded run; the wait itself returns on the event (#134).
const WAIT_BOUND: Duration = Duration::from_secs(60);

/// Returns once `pred` holds, re-checked on every [`note_change`]; panics with `what` and the
/// counters from `state` if it does not hold within [`WAIT_BOUND`].
async fn wait_for(what: &str, mut pred: impl FnMut() -> bool, state: impl Fn() -> String) {
    let waited = tokio::time::timeout(WAIT_BOUND, async {
        loop {
            let changed = LOOP_CHANGED.notified();
            tokio::pin!(changed);
            // Register before checking, so a change between the check and the await is not lost.
            changed.as_mut().enable();
            if pred() {
                return;
            }
            changed.await;
        }
    })
    .await;
    assert!(waited.is_ok(), "{what} ({})", state());
}

fn counts(trackers: &[&LoopTracker]) -> String {
    trackers
        .iter()
        .map(|t| {
            format!(
                "starts={}, stops={}, active={}",
                t.starts(),
                t.stops(),
                t.active()
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

#[test]
fn subsystems_config_supports_standalone_zero_kernel_and_full_six_loops_and_fails_closed() {
    let ctrl = ControllerConfig::from_yaml_and_env(
        Some(
            "namespace: meridian-ctrl\n\
             holderIdentity: meridian-ctrl-0\n\
             installationName: meridian-local\n\
             webhookHmacSecret: synthetic-webhook-hmac-test-value\n",
        ),
        |_| None,
    )
    .unwrap();

    // 1. Standalone config: WS5 delivery + WS6 identity + WS7 RBAC + WS7 lifecycle + WS8a standalone
    //    with ZERO kernel/SPIFFE/metrics environment variables.
    let standalone_env: BTreeMap<&str, &str> = BTreeMap::from([
        (
            "WORKSPACE_CONTROLLER_LABEL_PREFIX",
            "meridian.example.invalid",
        ),
        ("WORKSPACE_CONTROLLER_FACTORY_NAME", "meridian"),
        ("WORKSPACE_CONTROLLER_DELIVERY_NAMESPACE", "gitops-ctrl"),
        (
            "WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL",
            "https://id.meridian.example.invalid/admin/realms/meridian",
        ),
        (
            "WORKSPACE_CONTROLLER_IDENTITY_ISSUER",
            "https://id.meridian.example.invalid/realms/meridian",
        ),
        (
            "WORKSPACE_CONTROLLER_ENTRY_DOMAIN",
            "streams.meridian.example.invalid",
        ),
        (
            "WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID",
            "meridian-controller",
        ),
        (
            "WORKSPACE_CONTROLLER_GROUP_SCHEME",
            "/{factory}/{stream}/{role}",
        ),
        ("WORKSPACE_CONTROLLER_LIFECYCLE_ENABLED", "true"),
        ("WORKSPACE_CONTROLLER_WEBHOOK_LISTEN_ADDR", "127.0.0.1:0"),
        (
            "WORKSPACE_CONTROLLER_GIT_API_URL",
            "https://git.meridian.example.invalid/api/v1",
        ),
        (
            "WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO",
            "https://git.meridian.example.invalid/meridian/declarations.git",
        ),
        ("WORKSPACE_CONTROLLER_GIT_STATUS_CONTEXT", "meridian-ws"),
        (
            "WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT",
            "https://id.meridian.example.invalid/realms/meridian/protocol/openid-connect/token",
        ),
        (
            "WORKSPACE_CONTROLLER_SA_TOKEN_FILE",
            "/var/run/secrets/tokens/controller-jwt",
        ),
    ]);

    let standalone = ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
        standalone_env.get(k).map(|v| (*v).to_owned())
    })
    .unwrap();
    assert!(standalone.is_standalone());
    assert!(standalone.has_leader_reconcilers());
    assert!(standalone.delivery.is_some());
    assert!(standalone.identity.is_some());
    assert_eq!(
        standalone
            .identity
            .as_ref()
            .unwrap()
            .keycloak()
            .kernel_audience,
        None,
        "standalone mode must leave kernel_audience unset"
    );
    assert!(standalone.rbac.is_some());
    assert!(standalone.lifecycle.is_some());
    assert!(standalone.git_gate.is_some());
    assert!(standalone.git_gate.as_ref().unwrap().kernel_gate.is_none());
    assert!(standalone.quiesce.is_none());
    assert!(standalone.metering.is_none());
    assert_eq!(
        standalone.enabled_subsystem_names(),
        vec![
            "delivery",
            "identity",
            "rbac",
            "lifecycle",
            "git-check-standalone",
        ]
    );

    // 2. Partial kernel Gate SPIFFE configuration fails closed (never silently downgrades to standalone).
    let mut partial_kernel = standalone_env.clone();
    partial_kernel.insert(
        "WORKSPACE_CONTROLLER_KERNEL_API_URL",
        "https://kernel.core-ns.svc:8443",
    );
    assert!(
        ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
            partial_kernel.get(k).map(|v| (*v).to_owned())
        })
        .is_err(),
        "partial kernel Gate env vars must fail closed"
    );

    // 3. Partial WS6 identity configuration fails closed.
    let mut partial_identity = standalone_env.clone();
    partial_identity.remove("WORKSPACE_CONTROLLER_ENTRY_DOMAIN");
    assert!(
        ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
            partial_identity.get(k).map(|v| (*v).to_owned())
        })
        .is_err(),
        "missing entryDomain when identity adminUrl is set must fail closed"
    );

    // 3b. Mismatched kernel mode between Git Gate and WS8b/WS8c fails closed at startup (N1).
    let mut quiesce_without_gate_kernel = standalone_env.clone();
    quiesce_without_gate_kernel.insert(
        "WORKSPACE_CONTROLLER_KERNEL_URL",
        "https://kernel.core-ns.svc:8443",
    );
    quiesce_without_gate_kernel.insert(
        "WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE",
        "/var/run/spire/svid.pem",
    );
    quiesce_without_gate_kernel.insert(
        "WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE",
        "/var/run/spire/key.pem",
    );
    quiesce_without_gate_kernel.insert(
        "WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE",
        "/var/run/spire/bundle.pem",
    );
    quiesce_without_gate_kernel.insert(
        "WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID",
        "spiffe://trust.meridian.example.invalid/core/workspace-controller",
    );
    quiesce_without_gate_kernel.insert(
        "WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID",
        "spiffe://trust.meridian.example.invalid/core/kernel",
    );
    assert!(
        ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
            quiesce_without_gate_kernel.get(k).map(|v| (*v).to_owned())
        })
        .is_err(),
        "WS8b quiesce without kernel Gate endpoint must fail closed at startup"
    );

    // 3c. Retired pre-N51a Bearer/auth-mode env vars MUST fail closed even in standalone mode
    //     (including empty/whitespace-only values and direct GitGateRuntimeConfig calls without
    //     WORKSPACE_CONTROLLER_WEBHOOK_LISTEN_ADDR)!
    for (retired_key, retired_val) in [
        ("WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE", "bearer-loopback"),
        ("WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE", "spiffe-mtls"),
        ("WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE", "   "),
        ("WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE", ""),
        (
            "WORKSPACE_CONTROLLER_KERNEL_BEARER_TOKEN_FILE",
            "/var/run/secrets/kernel-edge.jwt",
        ),
        ("WORKSPACE_CONTROLLER_KERNEL_BEARER_TOKEN_FILE", " \t"),
        (
            "WORKSPACE_CONTROLLER_KERNEL_CA_BUNDLE_FILE",
            "/var/run/secrets/kernel-ca.pem",
        ),
        (
            "WORKSPACE_CONTROLLER_KERNEL_CALLER_SUBJECT",
            "workspace-controller",
        ),
    ] {
        let mut retired_standalone = standalone_env.clone();
        retired_standalone.insert(retired_key, retired_val);
        assert!(
            ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
                retired_standalone.get(k).map(|v| (*v).to_owned())
            })
            .is_err(),
            "retired env var {retired_key}={retired_val:?} must fail closed in standalone mode"
        );

        assert!(
            workspace_controller::gate::GitGateRuntimeConfig::from_controller_config_and_env(
                &ctrl,
                |k| (k == retired_key).then(|| retired_val.to_owned()),
            )
            .is_err(),
            "direct GitGateRuntimeConfig loader must reject retired env {retired_key}={retired_val:?} even without webhookListenAddr"
        );
    }

    let mut gate_kernel_without_quiesce = standalone_env.clone();
    gate_kernel_without_quiesce.insert(
        "WORKSPACE_CONTROLLER_KERNEL_API_URL",
        "https://kernel.core-ns.svc:8443",
    );
    gate_kernel_without_quiesce.insert(
        "WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE",
        "/var/run/spire/svid.pem",
    );
    gate_kernel_without_quiesce.insert(
        "WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE",
        "/var/run/spire/key.pem",
    );
    gate_kernel_without_quiesce.insert(
        "WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE",
        "/var/run/spire/bundle.pem",
    );
    gate_kernel_without_quiesce.insert(
        "WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID",
        "spiffe://trust.meridian.example.invalid/core/workspace-controller",
    );
    gate_kernel_without_quiesce.insert(
        "WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID",
        "spiffe://trust.meridian.example.invalid/core/kernel",
    );
    gate_kernel_without_quiesce.insert(
        "WORKSPACE_CONTROLLER_KERNEL_KEY_LIST_FILE",
        "/var/run/kernel/key-list.json",
    );
    assert!(
        ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
            gate_kernel_without_quiesce.get(k).map(|v| (*v).to_owned())
        })
        .is_err(),
        "kernel Gate without WS8b quiesce must fail closed at startup"
    );

    // 4. Full 6-loop configuration enables WS5 + WS6 + WS7 RBAC/lifecycle + WS8a kernel Gate + WS8b + WS8c
    //    all unified over SPIFFE mTLS (`K2` primary production mode) with mandatory Cell KeyList.
    let mut full_env = standalone_env;
    full_env.insert(
        "WORKSPACE_CONTROLLER_KERNEL_API_URL",
        "https://kernel.core-ns.svc:8443",
    );
    full_env.insert(
        "WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE",
        "/var/run/spire/svid.pem",
    );
    full_env.insert(
        "WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE",
        "/var/run/spire/key.pem",
    );
    full_env.insert(
        "WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE",
        "/var/run/spire/bundle.pem",
    );
    full_env.insert(
        "WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID",
        "spiffe://trust.meridian.example.invalid/core/workspace-controller",
    );
    full_env.insert(
        "WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID",
        "spiffe://trust.meridian.example.invalid/core/kernel",
    );
    full_env.insert(
        "WORKSPACE_CONTROLLER_KERNEL_KEY_LIST_FILE",
        "/var/run/kernel/key-list.json",
    );
    full_env.insert(
        "WORKSPACE_CONTROLLER_KERNEL_URL",
        "https://kernel.core-ns.svc:8443",
    );
    full_env.insert(
        "WORKSPACE_CONTROLLER_KERNEL_AUDIENCE",
        "meridian-kernel-api",
    );
    full_env.insert(
        "WORKSPACE_CONTROLLER_IDENTITY_KERNEL_EXCHANGE_SUBJECT",
        "system:serviceaccount:app:bff-exchange",
    );
    full_env.insert(
        "WORKSPACE_CONTROLLER_METRICS_QUERY_URL",
        "http://127.0.0.1:9090/api/v1/query",
    );
    full_env.insert(
        "WORKSPACE_CONTROLLER_USAGE_KINDS_JSON",
        r#"{"cpu":{"name":"host_cpu_mcpu_s","unit":"mcpu-s"},"memory":{"name":"host_mem_mib_s","unit":"mib-s"},"storage":{"name":"host_vol_gib_h","unit":"gib-h"},"ownNode":{"name":"host_node_s","unit":"node-s"}}"#,
    );

    let full = ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
        full_env.get(k).map(|v| (*v).to_owned())
    })
    .unwrap();
    assert!(!full.is_standalone());
    assert_eq!(
        full.identity
            .as_ref()
            .unwrap()
            .keycloak()
            .kernel_audience
            .as_deref(),
        Some("meridian-kernel-api")
    );
    assert_eq!(
        full.identity
            .as_ref()
            .unwrap()
            .keycloak()
            .kernel_exchange_subject,
        "system:serviceaccount:app:bff-exchange"
    );
    assert_eq!(
        full.enabled_subsystem_names(),
        vec![
            "delivery",
            "identity",
            "rbac",
            "lifecycle",
            "git-gate",
            "quiesce",
            "metering",
        ]
    );

    // 4a. Missing mandatory WORKSPACE_CONTROLLER_KERNEL_KEY_LIST_FILE when kernel Gate is enabled
    //     MUST fail closed (Point 1 BLOCKING).
    let mut missing_key_list = full_env.clone();
    missing_key_list.remove("WORKSPACE_CONTROLLER_KERNEL_KEY_LIST_FILE");
    assert!(
        ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
            missing_key_list.get(k).map(|v| (*v).to_owned())
        })
        .is_err(),
        "kernel Gate without WORKSPACE_CONTROLLER_KERNEL_KEY_LIST_FILE must fail closed"
    );

    // 4a2. Missing WORKSPACE_CONTROLLER_KERNEL_AUDIENCE in kernel-enabled mode with identity
    //      enabled MUST fail closed (prevents deleting existing stream-*-kernel clients!).
    let mut missing_kernel_aud = full_env.clone();
    missing_kernel_aud.remove("WORKSPACE_CONTROLLER_KERNEL_AUDIENCE");
    missing_kernel_aud.remove("WORKSPACE_CONTROLLER_IDENTITY_KERNEL_EXCHANGE_SUBJECT");
    assert!(
        ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
            missing_kernel_aud.get(k).map(|v| (*v).to_owned())
        })
        .is_err(),
        "kernel mode with identity enabled but missing WORKSPACE_CONTROLLER_KERNEL_AUDIENCE must fail closed"
    );

    // 4b. Retired Bearer/auth-mode env vars fail closed across WS8a/WS8b/WS8c even when all five
    //     SPIFFE mTLS env vars are also present (`K2` strict SPIFFE-only guard).
    for (retired_key, retired_val) in [
        (
            "WORKSPACE_CONTROLLER_KERNEL_BEARER_TOKEN_FILE",
            "/var/run/secrets/kernel-edge.jwt",
        ),
        ("WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE", "bearer-loopback"),
        ("WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE", "spiffe-mtls"),
        (
            "WORKSPACE_CONTROLLER_KERNEL_CA_BUNDLE_FILE",
            "/var/run/secrets/kernel-ca.pem",
        ),
        (
            "WORKSPACE_CONTROLLER_KERNEL_CALLER_SUBJECT",
            "workspace-controller",
        ),
    ] {
        let mut mixed_auth = full_env.clone();
        mixed_auth.insert(retired_key, retired_val);
        assert!(
            ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
                mixed_auth.get(k).map(|v| (*v).to_owned())
            })
            .is_err(),
            "retired env var {retired_key}={retired_val} must fail closed alongside SPIFFE mTLS"
        );
    }

    // 4c. Guard (3) (`SPEC.md` §7.2): partial kernel, SPIFFE, quiesce-tuning, or metering-tuning
    //     env vars must fail closed at startup rather than silently degrading to standalone mode.
    let partial_cases: &[(&str, &[(&str, &str)])] = &[
        (
            "kernel_url_with_disabled_quiesce_and_metering",
            &[
                (
                    "WORKSPACE_CONTROLLER_KERNEL_URL",
                    "https://kernel.example.svc:8443",
                ),
                ("WORKSPACE_CONTROLLER_QUIESCE_ENABLED", "false"),
                ("WORKSPACE_CONTROLLER_METERING_ENABLED", "false"),
            ],
        ),
        (
            "spiffe_cert_without_webhook_or_kernel_loops",
            &[(
                "WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE",
                "/var/run/spire/svid.pem",
            )],
        ),
        (
            "kernel_audience_without_kernel_loops",
            &[(
                "WORKSPACE_CONTROLLER_KERNEL_AUDIENCE",
                "meridian-kernel-api",
            )],
        ),
        (
            "kernel_exchange_subject_without_kernel_loops",
            &[(
                "WORKSPACE_CONTROLLER_IDENTITY_KERNEL_EXCHANGE_SUBJECT",
                "system:serviceaccount:app:bff-exchange",
            )],
        ),
        (
            "kernel_key_list_without_webhook",
            &[(
                "WORKSPACE_CONTROLLER_KERNEL_KEY_LIST_FILE",
                "/etc/ws/keys.json",
            )],
        ),
        (
            "quiesce_resync_without_kernel_url",
            &[("WORKSPACE_CONTROLLER_QUIESCE_RESYNC_SECS", "10")],
        ),
        (
            "metering_poll_without_kernel_url",
            &[("WORKSPACE_CONTROLLER_METERING_POLL_SECS", "30")],
        ),
    ];
    for (case_name, overrides) in partial_cases {
        let mut partial_env = BTreeMap::new();
        for (k, v) in *overrides {
            partial_env.insert(*k, *v);
        }
        assert!(
            ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
                partial_env.get(k).map(|v| (*v).to_owned())
            })
            .is_err(),
            "Guard (3) partial kernel env case `{case_name}` must fail closed instead of degrading to standalone"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standalone_serve_boots_with_zero_kernel_config_handles_webhook_and_drains_cleanly() {
    let config = ControllerConfig::from_yaml_and_env(
        Some(
            "namespace: meridian-ctrl\n\
             holderIdentity: meridian-ctrl-0\n\
             probeListenAddr: 127.0.0.1:0\n\
             leaseDurationSecs: 6\n\
             leaseRenewIntervalSecs: 1\n\
             shutdownGraceSecs: 5\n",
        ),
        |_| None,
    )
    .unwrap();

    let store = MemoryLeaseStore::default();
    let ws5_delivery = LoopTracker::default();
    let ws6_identity = LoopTracker::default();
    let ws7_rbac = LoopTracker::default();
    let ws7_lifecycle = LoopTracker::default();

    // Zero kernel loops (WS8b/WS8c dormant) in standalone mode!
    let leader_spawner = compose_leader_spawners(vec![
        ws5_delivery.to_spawner(),
        leader_spawner_from_worker(TrackedLeaderWorker {
            tracker: ws6_identity.clone(),
        }),
        ws7_rbac.to_spawner(),
        ws7_lifecycle.to_spawner(),
    ]);

    // Real standalone WebhookServer backed by `PrGatePipeline::new_standalone` and fixtures/standalone.
    let base_tree = load_standalone_snapshot();
    let mut head_tree = base_tree.clone();
    for entry in &mut head_tree.streams_entries {
        if entry.name == "atelier.yaml"
            && let TreeEntryContent::Utf8(ref mut body) = entry.content
        {
            *body = body.replacen("size: small", "size: medium", 1);
        }
    }
    let recorded_statuses = Arc::new(Mutex::new(Vec::<(String, CommitStatusState)>::new()));
    let git_adapter = InMemoryStandaloneGit {
        status_context: StatusContext::parse("meridian-ws").unwrap(),
        base_sha: GitSha::parse("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "base").unwrap(),
        head_sha: GitSha::parse("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "head").unwrap(),
        base_tree,
        head_tree,
        statuses: Arc::clone(&recorded_statuses),
    };
    let pipeline = Arc::new(PrGatePipeline::new_standalone(
        git_adapter,
        FailClosedPreGateHook,
        Default::default(),
    ));
    let hmac_secret = b"standalone-webhook-secret-value";
    let (wh_stop_tx, wh_stop_rx) = watch::channel(false);
    let wh_server = WebhookServer::start(
        WebhookServerConfig::new("127.0.0.1:0".parse().unwrap()),
        Arc::new(StaticWebhookSecretSource::new(
            WebhookSecretSet::new(hmac_secret.to_vec(), None).unwrap(),
        )),
        pipeline,
        wh_stop_rx,
    )
    .await
    .unwrap();
    let wh_addr = wh_server.local_addr();

    let (bound_tx, bound_rx) = oneshot::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let wh_stop_on_sig = wh_stop_tx.clone();
    let store_clone = store.clone();
    let serve_task = tokio::spawn(async move {
        let res = run_serve_with_store_and_leader_task(
            config,
            store_clone,
            async move {
                let _ = shutdown_rx.await;
                let _ = wh_stop_on_sig.send(true);
            },
            Some(bound_tx),
            leader_spawner,
        )
        .await;
        stop_webhook_server(Some((wh_stop_tx, wh_server)), Duration::from_secs(2)).await;
        res
    });

    let probe_addr = bound_rx.await.unwrap();
    let standalone_trackers = [&ws5_delivery, &ws6_identity, &ws7_rbac, &ws7_lifecycle];
    wait_for(
        "all 4 standalone leader loops must start upon acquiring Lease",
        || standalone_trackers.iter().all(|t| t.active() == 1),
        || counts(&standalone_trackers),
    )
    .await;
    let (hz_status, _) = http_get_status_and_body(probe_addr, "/healthz").await;
    let (rz_status, rz_body) = http_get_status_and_body(probe_addr, "/readyz").await;
    assert_eq!(hz_status, 200);
    assert_eq!(rz_status, 200);
    assert!(rz_body.contains("\"leader\":true"), "body={rz_body}");

    // Send signed PR webhook -> standalone pipeline posts `meridian-ws/check = success`, 0 `/gate` calls.
    let (wh_status, wh_body) = http_post_signed_webhook(
        wh_addr,
        DEFAULT_WEBHOOK_PATH,
        hmac_secret,
        r#"{"action":"synchronized","number":7}"#,
    )
    .await;
    assert_eq!(wh_status, 200, "unexpected webhook response: {wh_body}");
    assert!(wh_body.contains("\"gate_open\":true"), "body={wh_body}");
    {
        let statuses = recorded_statuses.lock().unwrap();
        assert_eq!(
            statuses.as_slice(),
            &[
                ("meridian-ws/check".to_owned(), CommitStatusState::Pending),
                ("meridian-ws/check".to_owned(), CommitStatusState::Success),
            ]
        );
    }

    // Trigger SIGTERM-equivalent shutdown -> clean bounded drain, 0 active tasks, Lease released.
    let drain_start = Instant::now();
    let _ = shutdown_tx.send(());
    serve_task.await.unwrap().unwrap();
    assert!(
        drain_start.elapsed() < Duration::from_secs(3),
        "standalone serve drain exceeded bounded budget"
    );
    assert_eq!(ws5_delivery.active(), 0);
    assert_eq!(ws6_identity.active(), 0);
    assert_eq!(ws7_rbac.active(), 0);
    assert_eq!(ws7_lifecycle.active(), 0);
    assert_eq!(ws5_delivery.stops(), 1);
    assert_eq!(ws6_identity.stops(), 1);
    assert_eq!(ws7_rbac.stops(), 1);
    assert_eq!(ws7_lifecycle.stops(), 1);
    assert_eq!(store.current_holder(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_six_loop_serve_boots_steps_down_reacquires_and_drains_cleanly() {
    let config = ControllerConfig::from_yaml_and_env(
        Some(
            "namespace: meridian-ctrl\n\
             holderIdentity: meridian-ctrl-0\n\
             probeListenAddr: 127.0.0.1:0\n\
             leaseDurationSecs: 6\n\
             leaseRenewIntervalSecs: 1\n\
             shutdownGraceSecs: 5\n",
        ),
        |_| None,
    )
    .unwrap();

    let store = MemoryLeaseStore::default();
    let ws5_delivery = LoopTracker::default();
    let ws6_identity = LoopTracker::default();
    let ws7_rbac = LoopTracker::default();
    let ws7_lifecycle = LoopTracker::default();
    let ws8b_quiesce = LoopTracker::default();
    let ws8c_metering = LoopTracker::default();

    let leader_spawner = compose_leader_spawners(vec![
        ws5_delivery.to_spawner(),
        leader_spawner_from_worker(TrackedLeaderWorker {
            tracker: ws6_identity.clone(),
        }),
        ws7_rbac.to_spawner(),
        ws7_lifecycle.to_spawner(),
        ws8b_quiesce.to_spawner(),
        ws8c_metering.to_spawner(),
    ]);

    let all_trackers = [
        &ws5_delivery,
        &ws6_identity,
        &ws7_rbac,
        &ws7_lifecycle,
        &ws8b_quiesce,
        &ws8c_metering,
    ];

    let (bound_tx, bound_rx) = oneshot::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let store_clone = store.clone();
    let probe_state = ProbeState::new();
    let probe_for_serve = probe_state.clone();
    let serve_task = tokio::spawn(async move {
        run_serve_with_store_leader_and_probes(
            config,
            store_clone,
            async move {
                let _ = shutdown_rx.await;
            },
            Some(bound_tx),
            leader_spawner,
            probe_for_serve,
        )
        .await
    });

    let probe_addr = bound_rx.await.unwrap();

    // 1. All 6 leader loops start on leadership acquisition.
    wait_for(
        "all 6 leader loops must start when Lease is acquired",
        || all_trackers.iter().all(|t| t.active() == 1),
        || counts(&all_trackers),
    )
    .await;
    let (rz1_status, rz1_body) = http_get_status_and_body(probe_addr, "/readyz").await;
    assert_eq!(rz1_status, 200);
    assert!(rz1_body.contains("\"leader\":true"), "body={rz1_body}");

    // 1b. Simulate a persistent metering `401` config error while leading: `/readyz` degrades to 503.
    probe_state.record_metering_auth_config_error();
    let (rz_deg_status, rz_deg_body) = http_get_status_and_body(probe_addr, "/readyz").await;
    assert_eq!(rz_deg_status, 503);
    assert!(
        rz_deg_body.contains("metering-auth-config-error"),
        "body={rz_deg_body}"
    );

    // 2. Leadership preemption steps down cleanly: all 6 loops stop with 0 dangling tasks, AND
    //    standby `/readyz` clears the leader-scoped metering auth degradation so RollingUpdate
    //    never deadlocks while `/metrics` preserves the cumulative error counter.
    store.hijack_holder("other-replica-1");
    wait_for(
        "all 6 leader loops must cancel cleanly upon leadership loss",
        || {
            all_trackers
                .iter()
                .all(|t| t.active() == 0 && t.stops() == 1)
        },
        || counts(&all_trackers),
    )
    .await;
    // `serve.rs` clears leader-scoped metering readiness degradation and sets `leader: false`
    // immediately after `stop_leader_task` returns; wait for that probe transition before calling
    // `/readyz` so multi-threaded scheduling cannot observe the pre-stepdown 503.
    tokio::time::timeout(Duration::from_secs(5), async {
        while probe_state.is_leader() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("probe_state must transition to standby (leader=false) promptly after leader drain");
    let (rz2_status, rz2_body) = http_get_status_and_body(probe_addr, "/readyz").await;
    assert_eq!(rz2_status, 200);
    assert!(rz2_body.contains("\"leader\":false"), "body={rz2_body}");
    let (m2_status, m2_body) = http_get_status_and_body(probe_addr, "/metrics").await;
    assert_eq!(m2_status, 200);
    assert!(m2_body.contains("workspace_metering_auth_config_error_total 1\n"));
    assert!(m2_body.contains("workspace_metering_auth_config_healthy 1\n"));

    // 3. Once the competing Lease holder releases, all 6 leader loops restart cleanly.
    store.release_holder();
    wait_for(
        "all 6 leader loops must respawn upon re-acquiring leadership",
        || {
            all_trackers
                .iter()
                .all(|t| t.active() == 1 && t.starts() == 2)
        },
        || counts(&all_trackers),
    )
    .await;
    let (rz3_status, rz3_body) = http_get_status_and_body(probe_addr, "/readyz").await;
    assert_eq!(rz3_status, 200);
    assert!(rz3_body.contains("\"leader\":true"), "body={rz3_body}");

    // 4. SIGTERM-equivalent shutdown drains all 6 loops cleanly and releases the Lease.
    let drain_start = Instant::now();
    let _ = shutdown_tx.send(());
    serve_task.await.unwrap().unwrap();
    assert!(
        drain_start.elapsed() < Duration::from_secs(3),
        "full 6-loop serve drain exceeded bounded budget"
    );
    assert!(
        all_trackers
            .iter()
            .all(|t| t.active() == 0 && t.stops() == 2)
    );
    assert_eq!(store.current_holder(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_in_cluster_leader_spawner_wires_exact_standalone_and_six_loop_sets_and_cancels()
{
    let ctrl = ControllerConfig::from_yaml_and_env(
        Some(
            "namespace: meridian-ctrl\n\
             holderIdentity: meridian-ctrl-0\n\
             installationName: meridian-local\n\
             webhookHmacSecret: synthetic-webhook-hmac-test-value\n",
        ),
        |_| None,
    )
    .unwrap();

    // Closed loopback listener so `kube::Client` fails fast with connection-refused during any
    // initial poll without hanging on external DNS or network I/O.
    let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    let kube_cfg = kube::Config::new(
        format!("http://{closed_addr}")
            .parse::<http::Uri>()
            .unwrap(),
    );
    let client = kube::Client::try_from(kube_cfg).unwrap();

    // 1. Standalone production wiring: WS5 + WS6 + WS7 RBAC + WS7 lifecycle (zero kernel loops).
    let standalone_env: BTreeMap<&str, &str> = BTreeMap::from([
        (
            "WORKSPACE_CONTROLLER_LABEL_PREFIX",
            "meridian.example.invalid",
        ),
        ("WORKSPACE_CONTROLLER_FACTORY_NAME", "meridian"),
        ("WORKSPACE_CONTROLLER_DELIVERY_NAMESPACE", "gitops-ctrl"),
        (
            "WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL",
            "https://id.meridian.example.invalid/admin/realms/meridian",
        ),
        (
            "WORKSPACE_CONTROLLER_IDENTITY_ISSUER",
            "https://id.meridian.example.invalid/realms/meridian",
        ),
        (
            "WORKSPACE_CONTROLLER_ENTRY_DOMAIN",
            "streams.meridian.example.invalid",
        ),
        (
            "WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID",
            "meridian-controller",
        ),
        (
            "WORKSPACE_CONTROLLER_GROUP_SCHEME",
            "/{factory}/{stream}/{role}",
        ),
        ("WORKSPACE_CONTROLLER_LIFECYCLE_ENABLED", "true"),
    ]);
    let standalone_subsystems = ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
        standalone_env.get(k).map(|v| (*v).to_owned())
    })
    .unwrap();
    assert!(standalone_subsystems.is_standalone());
    assert!(
        !standalone_subsystems
            .lifecycle
            .as_ref()
            .unwrap()
            .spire_enabled(),
        "standalone mode must disable SPIRE ClusterSPIFFEID inspection to match standalone RBAC"
    );

    let (sa_spawner_opt, sa_loops) =
        build_in_cluster_leader_spawner(client.clone(), &standalone_subsystems);
    assert_eq!(sa_loops, vec!["delivery", "identity", "rbac", "lifecycle"]);
    let sa_spawner = sa_spawner_opt.unwrap();
    let (sa_stop_tx, sa_stop_rx) = watch::channel(false);
    let sa_handle = sa_spawner(sa_stop_rx);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = sa_stop_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), sa_handle)
        .await
        .expect("standalone production leader spawner must drain promptly")
        .unwrap();

    // 2. Full 6-loop production wiring: WS5 + WS6 + WS7 RBAC + WS7 lifecycle + WS8b + WS8c
    //    using unified SPIFFE mTLS kernel transport (`K2`).
    let kernel_url = format!("https://{closed_addr}");
    let metrics_url = format!("http://{closed_addr}/api/v1/query");
    let full_subsystems = ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| {
        match k {
            "WORKSPACE_CONTROLLER_KERNEL_URL" => Some(kernel_url.clone()),
            "WORKSPACE_CONTROLLER_KERNEL_AUDIENCE" => Some("meridian-kernel-api".to_owned()),
            "WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE" => Some("/var/run/spire/svid.pem".to_owned()),
            "WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE" => Some("/var/run/spire/key.pem".to_owned()),
            "WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE" => {
                Some("/var/run/spire/bundle.pem".to_owned())
            }
            "WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID" => {
                Some("spiffe://trust.meridian.example.invalid/core/workspace-controller".to_owned())
            }
            "WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID" => {
                Some("spiffe://trust.meridian.example.invalid/core/kernel".to_owned())
            }
            "WORKSPACE_CONTROLLER_METRICS_QUERY_URL" => Some(metrics_url.clone()),
            "WORKSPACE_CONTROLLER_USAGE_KINDS_JSON" => Some(
                r#"{"cpu":{"name":"host_cpu_mcpu_s","unit":"mcpu-s"},"memory":{"name":"host_mem_mib_s","unit":"mib-s"},"storage":{"name":"host_vol_gib_h","unit":"gib-h"},"ownNode":{"name":"host_node_s","unit":"node-s"}}"#
                    .to_owned(),
            ),
            _ => standalone_env.get(k).map(|v| (*v).to_owned()),
        }
    })
    .unwrap();
    assert!(!full_subsystems.is_standalone());

    let (full_spawner_opt, full_loops) = build_in_cluster_leader_spawner(client, &full_subsystems);
    assert_eq!(
        full_loops,
        vec![
            "delivery",
            "identity",
            "rbac",
            "lifecycle",
            "quiesce",
            "metering",
        ]
    );
    let full_spawner = full_spawner_opt.unwrap();
    let (full_stop_tx, full_stop_rx) = watch::channel(false);
    let full_handle = full_spawner(full_stop_rx);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = full_stop_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), full_handle)
        .await
        .expect("full 6-loop production leader spawner must drain promptly")
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_child_exit_while_leader_cancels_siblings_and_respawns_on_next_renewal() {
    let config = ControllerConfig::from_yaml_and_env(
        Some(
            "namespace: meridian-ctrl\n\
             holderIdentity: meridian-ctrl-0\n\
             probeListenAddr: 127.0.0.1:0\n\
             leaseDurationSecs: 6\n\
             leaseRenewIntervalSecs: 1\n\
             shutdownGraceSecs: 10\n",
        ),
        |_| None,
    )
    .unwrap();

    let store = MemoryLeaseStore::default();
    let transient_attempts = Arc::new(AtomicUsize::new(0));
    let transient_active = Arc::new(AtomicUsize::new(0));
    let sibling = LoopTracker::default();

    let attempts_clone = Arc::clone(&transient_attempts);
    let active_clone = Arc::clone(&transient_active);
    let first_sibling = sibling.clone();
    let transient_spawner: LeaderTaskSpawner = Box::new(move |mut stop_rx| {
        let attempts = Arc::clone(&attempts_clone);
        let active = Arc::clone(&active_clone);
        let attempt = attempts.fetch_add(1, Ordering::SeqCst);
        note_change();
        if attempt == 0 {
            // Simulate a transient spawn failure: a task that exits early (N2). It exits only once
            // the first sibling runs; otherwise the supervisor may abort that sibling before its
            // first poll and it never counts as started (the failure of #131/#134).
            let sibling = first_sibling.clone();
            tokio::spawn(async move {
                wait_for(
                    "first sibling must start before the transient child exits",
                    || sibling.starts() >= 1,
                    || counts(&[&sibling]),
                )
                .await;
            })
        } else {
            tokio::spawn(async move {
                struct ActiveDropGuard(Arc<AtomicUsize>);
                impl Drop for ActiveDropGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::SeqCst);
                        note_change();
                    }
                }
                active.fetch_add(1, Ordering::SeqCst);
                note_change();
                let _active_guard = ActiveDropGuard(Arc::clone(&active));
                while !*stop_rx.borrow() {
                    if stop_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
        }
    });

    let leader_spawner = compose_leader_spawners(vec![transient_spawner, sibling.to_spawner()]);

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let store_clone = store.clone();
    let serve_task = tokio::spawn(async move {
        run_serve_with_store_and_leader_task(
            config,
            store_clone,
            async move {
                let _ = shutdown_rx.await;
            },
            None,
            leader_spawner,
        )
        .await
    });

    // On attempt 0, the transient child exits early -> supervisor aborts the running sibling cleanly
    // and `ensure_leader_task_started` respawns the entire leader set on the next renewal tick!
    wait_for(
        "early child exit while leader must cancel siblings and respawn full set on next renewal",
        || {
            transient_attempts.load(Ordering::SeqCst) >= 2
                && transient_active.load(Ordering::SeqCst) == 1
                && sibling.starts() >= 2
                && sibling.active() == 1
        },
        || {
            format!(
                "attempts={}, transient_active={}, sibling_starts={}, sibling_active={}",
                transient_attempts.load(Ordering::SeqCst),
                transient_active.load(Ordering::SeqCst),
                sibling.starts(),
                sibling.active(),
            )
        },
    )
    .await;

    let _ = shutdown_tx.send(());
    serve_task.await.unwrap().unwrap();
    assert_eq!(transient_active.load(Ordering::SeqCst), 0);
    assert_eq!(sibling.active(), 0);
    assert_eq!(store.current_holder(), None);
}

#[test]
fn rendered_installation_helm_deployments_parse_cleanly_in_controller_config_and_subsystems() {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use workspace_controller::gate::GitTokenSourceConfig;

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap();
    let chart_dir = repo_root.join("charts/installation");

    // Helper: invoke `helm template` and extract `(namespace, env_map)` for container 0 of Deployment.
    let render_env = |fixture_rel: &str,
                      extra_sets: &[&str]|
     -> (String, BTreeMap<String, String>) {
        let fixture_path = repo_root.join(fixture_rel);
        let mut helm_cmd = Command::new("helm");
        helm_cmd
            .arg("template")
            .arg("rust-contract-check")
            .arg(&chart_dir)
            .arg("-f")
            .arg(&fixture_path)
            .arg("--set")
            .arg("controller.image.digest=sha256:1111111111111111111111111111111111111111111111111111111111111111")
            .arg("--set")
            .arg("controller.spire.helperImage.digest=sha256:2222222222222222222222222222222222222222222222222222222222222222");
        for kv in extra_sets {
            helm_cmd.arg("--set").arg(kv);
        }
        let helm_out = helm_cmd.output().expect("helm CLI must be installed");
        assert!(
            helm_out.status.success(),
            "helm template failed for {fixture_rel}:\n{}",
            String::from_utf8_lossy(&helm_out.stderr)
        );

        let py_script = r#"
import json, sys, yaml
docs = [d for d in yaml.safe_load_all(sys.stdin.read()) if d]
deps = [d for d in docs if d.get("kind") == "Deployment"]
assert len(deps) == 1, f"expected 1 Deployment, found {len(deps)}"
dep = deps[0]
ns = dep["metadata"]["namespace"]
c = dep["spec"]["template"]["spec"]["containers"][0]
env = {}
for item in c.get("env", []):
    if "value" in item:
        env[item["name"]] = str(item["value"])
json.dump({"namespace": ns, "env": env}, sys.stdout)
"#;
        let mut py_child = Command::new("python3")
            .arg("-c")
            .arg(py_script)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("python3 must be installed");
        {
            use std::io::Write;
            py_child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(&helm_out.stdout)
                .unwrap();
        }
        let py_out = py_child.wait_with_output().unwrap();
        assert!(
            py_out.status.success(),
            "python3 YAML parse failed:\n{}",
            String::from_utf8_lossy(&py_out.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&py_out.stdout).unwrap();
        let ns = parsed["namespace"].as_str().unwrap().to_owned();
        let mut map = BTreeMap::new();
        for (k, v) in parsed["env"].as_object().unwrap() {
            map.insert(k.clone(), v.as_str().unwrap().to_owned());
        }
        // Populate Downward API pod metadata supplied by kubelet at runtime.
        map.insert("POD_NAME".to_owned(), "workspace-controller-0".to_owned());
        map.insert("POD_NAMESPACE".to_owned(), ns.clone());
        (ns, map)
    };

    // 1. Standalone fixture: parses cleanly, standalone=true, lifecycle.spire_enabled=false, zero kernel loops.
    let (_sa_ns, sa_env) = render_env("fixtures/standalone/installation.yaml", &[]);
    let sa_ctrl = ControllerConfig::from_yaml_and_env(None, |k| sa_env.get(k).cloned()).unwrap();
    let sa_sub =
        ServeSubsystemsConfig::from_controller_config_and_env(&sa_ctrl, |k| sa_env.get(k).cloned())
            .unwrap();
    assert!(sa_sub.is_standalone());
    assert!(sa_sub.delivery.is_some());
    assert!(sa_sub.identity.is_some());
    assert_eq!(
        sa_sub.identity.as_ref().unwrap().keycloak().kernel_audience,
        None
    );
    assert!(sa_sub.rbac.is_some());
    assert!(!sa_sub.lifecycle.as_ref().unwrap().spire_enabled());
    assert!(sa_sub.git_gate.as_ref().unwrap().kernel_gate.is_none());
    assert!(sa_sub.quiesce.is_none());
    assert!(sa_sub.metering.is_none());

    // 2. Kernel-integrated fixture (verbatim rendered env, including HTTPS metricsQuery).
    let (_nw_ns, nw_env) = render_env("fixtures/nordwerk/installation.yaml", &[]);
    let nw_ctrl = ControllerConfig::from_yaml_and_env(None, |k| nw_env.get(k).cloned()).unwrap();
    let nw_sub =
        ServeSubsystemsConfig::from_controller_config_and_env(&nw_ctrl, |k| nw_env.get(k).cloned())
            .unwrap();
    assert!(!nw_sub.is_standalone());
    assert_eq!(
        nw_sub
            .identity
            .as_ref()
            .unwrap()
            .keycloak()
            .kernel_audience
            .as_deref(),
        Some("nordwerk-kernel-api")
    );
    assert!(nw_sub.lifecycle.as_ref().unwrap().spire_enabled());
    assert!(nw_sub.git_gate.as_ref().unwrap().kernel_gate.is_some());
    assert!(nw_sub.quiesce.is_some());
    let nw_metering = nw_sub.metering.as_ref().unwrap();
    assert!(nw_metering.metrics_query_url().starts_with("https://"));

    // 2b. Kernel-integrated fixture with custom CA bundles (git, identity/OIDC, metrics).
    let (_nw_ca_ns, mut nw_ca_env) = render_env(
        "fixtures/nordwerk/installation.yaml",
        &[
            "controller.caBundles.gitConfigMap=git-ca",
            "controller.caBundles.identityConfigMap=idp-ca",
            "controller.caBundles.metricsConfigMap=prom-ca",
        ],
    );
    assert_eq!(
        nw_ca_env
            .get("WORKSPACE_CONTROLLER_GIT_CA_BUNDLE_FILE")
            .map(String::as_str),
        Some("/var/run/nexus/ca/git/ca.crt")
    );
    assert_eq!(
        nw_ca_env
            .get("WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE")
            .map(String::as_str),
        Some("/var/run/nexus/ca/identity/ca.crt")
    );
    assert_eq!(
        nw_ca_env
            .get("WORKSPACE_CONTROLLER_OIDC_CA_BUNDLE_FILE")
            .map(String::as_str),
        Some("/var/run/nexus/ca/identity/ca.crt")
    );
    assert_eq!(
        nw_ca_env
            .get("WORKSPACE_CONTROLLER_METRICS_CA_BUNDLE_FILE")
            .map(String::as_str),
        Some("/var/run/nexus/ca/metrics/ca.crt")
    );
    // IdentityReconcilerConfig and ForgejoConfig eagerly read their CA bundle files; bind a
    // readable PEM on the host while keeping OIDC and metrics paths verbatim to assert wiring.
    let system_ca = Path::new("/etc/ssl/certs/ca-certificates.crt");
    if system_ca.is_file() {
        let ca_str = system_ca.display().to_string();
        nw_ca_env.insert(
            "WORKSPACE_CONTROLLER_GIT_CA_BUNDLE_FILE".to_owned(),
            ca_str.clone(),
        );
        nw_ca_env.insert(
            "WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE".to_owned(),
            ca_str,
        );
    } else {
        nw_ca_env.remove("WORKSPACE_CONTROLLER_GIT_CA_BUNDLE_FILE");
        nw_ca_env.remove("WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE");
    }
    let nw_ca_ctrl =
        ControllerConfig::from_yaml_and_env(None, |k| nw_ca_env.get(k).cloned()).unwrap();
    let nw_ca_sub = ServeSubsystemsConfig::from_controller_config_and_env(&nw_ca_ctrl, |k| {
        nw_ca_env.get(k).cloned()
    })
    .unwrap();
    assert_eq!(
        nw_ca_sub
            .metering
            .as_ref()
            .unwrap()
            .metrics_ca_bundle_path(),
        Some(Path::new("/var/run/nexus/ca/metrics/ca.crt"))
    );
    match &nw_ca_sub.git_gate.as_ref().unwrap().token_source {
        GitTokenSourceConfig::OidcClientAssertion { ca_bundle_path, .. } => {
            assert_eq!(
                ca_bundle_path.as_deref(),
                Some(Path::new("/var/run/nexus/ca/identity/ca.crt"))
            );
        }
        _ => panic!("expected OidcClientAssertion token source"),
    }

    // 3. Disjoint kernel-integrated fixture with in-cluster HTTP *.svc metricsQuery and CIDR apiserver/identity.
    let (_sl_ns, sl_env) = render_env("fixtures/suedlicht/installation.yaml", &[]);
    let sl_ctrl = ControllerConfig::from_yaml_and_env(None, |k| sl_env.get(k).cloned()).unwrap();
    let sl_sub =
        ServeSubsystemsConfig::from_controller_config_and_env(&sl_ctrl, |k| sl_env.get(k).cloned())
            .unwrap();
    assert!(!sl_sub.is_standalone());
    assert!(sl_sub.lifecycle.as_ref().unwrap().spire_enabled());
    assert!(sl_sub.git_gate.as_ref().unwrap().kernel_gate.is_some());
    assert!(sl_sub.quiesce.is_some());
    assert!(sl_sub.metering.is_some());

    // 4. Private-CA standalone fixture: inline `installation.identity.certificateAuthority` +
    //    custom `groupClaim` + custom `loginRedirectUris` render dedicated ConfigMap and wire both
    //    identity & OIDC CA bundles cleanly into `ServeSubsystemsConfig`.
    let (_pc_ns, mut pc_env) = render_env("fixtures/private-ca/installation.yaml", &[]);
    assert_eq!(
        pc_env
            .get("WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE")
            .map(String::as_str),
        Some("/var/run/nexus/ca/identity/ca.crt")
    );
    assert_eq!(
        pc_env
            .get("WORKSPACE_CONTROLLER_OIDC_CA_BUNDLE_FILE")
            .map(String::as_str),
        Some("/var/run/nexus/ca/identity/ca.crt")
    );
    assert_eq!(
        pc_env
            .get("WORKSPACE_CONTROLLER_IDENTITY_GROUP_CLAIM")
            .map(String::as_str),
        Some("roles_groups")
    );
    assert_eq!(
        pc_env
            .get("WORKSPACE_CONTROLLER_IDENTITY_LOGIN_REDIRECT_URIS_JSON")
            .map(String::as_str),
        Some(
            r#"["http://localhost:8000","http://localhost:18000","https://connect.kiesel.example.org/callback"]"#
        )
    );

    // Extract the private-CA PEM from the fixture installation.yaml so we exercise the exact
    // same certificate bytes both via mounted file and via `WORKSPACE_CONTROLLER_IDENTITY_CA_PEM`.
    let raw_pc_yaml =
        fs::read_to_string(repo_root.join("fixtures/private-ca/installation.yaml")).unwrap();
    let (pc_val, pc_spans) =
        workspace_model::strict_yaml::parse_strict_yaml_with_spans(&raw_pc_yaml).unwrap();
    let (pc_doc, pc_findings) = workspace_model::declarations::validate_installation_value(
        &pc_val,
        &pc_spans,
        "installation.yaml",
        workspace_model::declarations::TreeSide::Head,
    );
    assert!(pc_findings.is_empty(), "findings: {pc_findings:?}");
    let pc_inst = pc_doc.unwrap().installation;
    let from_spec_kc =
        workspace_controller::identity::KeycloakAdapterConfig::from_installation_spec(&pc_inst);
    from_spec_kc.validate().unwrap();
    assert_eq!(from_spec_kc.group_claim, "roles_groups");
    assert_eq!(
        from_spec_kc.login_redirect_uris,
        vec![
            "http://localhost:8000".to_owned(),
            "http://localhost:18000".to_owned(),
            "https://connect.kiesel.example.org/callback".to_owned(),
        ]
    );
    let pc_ca_pem = pc_inst
        .identity
        .certificate_authority
        .expect("private-ca fixture must carry certificateAuthority");
    assert_eq!(
        from_spec_kc.ca_cert_pem.as_deref(),
        Some(pc_ca_pem.as_bytes())
    );

    let ca_tmp_dir =
        std::env::temp_dir().join(format!("nw-serve-private-ca-{}", std::process::id()));
    fs::create_dir_all(&ca_tmp_dir).unwrap();
    let ca_file_path = ca_tmp_dir.join("ca.crt");
    fs::write(&ca_file_path, pc_ca_pem.as_bytes()).unwrap();

    // 4a. File-mounted CA bundle (production Helm deployment path).
    pc_env.insert(
        "WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE".to_owned(),
        ca_file_path.display().to_string(),
    );
    let pc_ctrl = ControllerConfig::from_yaml_and_env(None, |k| pc_env.get(k).cloned()).unwrap();
    let pc_sub =
        ServeSubsystemsConfig::from_controller_config_and_env(&pc_ctrl, |k| pc_env.get(k).cloned())
            .unwrap();
    assert!(pc_sub.is_standalone());
    let pc_kc = pc_sub.identity.as_ref().unwrap().keycloak();
    assert_eq!(pc_kc.group_claim, "roles_groups");
    assert_eq!(
        pc_kc.login_redirect_uris,
        vec![
            "http://localhost:8000".to_owned(),
            "http://localhost:18000".to_owned(),
            "https://connect.kiesel.example.org/callback".to_owned(),
        ]
    );
    assert_eq!(pc_kc.ca_cert_pem.as_deref(), Some(pc_ca_pem.as_bytes()));
    match &pc_sub.git_gate.as_ref().unwrap().token_source {
        GitTokenSourceConfig::OidcClientAssertion { ca_bundle_path, .. } => {
            assert_eq!(
                ca_bundle_path.as_deref(),
                Some(Path::new("/var/run/nexus/ca/identity/ca.crt"))
            );
        }
        _ => panic!("expected OidcClientAssertion token source"),
    }

    // 4b. Precedence: explicit WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE takes precedence over
    //     WORKSPACE_CONTROLLER_IDENTITY_CA_PEM (even when inline PEM is set to invalid text).
    let mut prec_env = pc_env.clone();
    prec_env.insert(
        "WORKSPACE_CONTROLLER_IDENTITY_CA_PEM".to_owned(),
        "not-used-when-file-is-set".to_owned(),
    );
    let prec_sub = ServeSubsystemsConfig::from_controller_config_and_env(&pc_ctrl, |k| {
        prec_env.get(k).cloned()
    })
    .unwrap();
    assert_eq!(
        prec_sub
            .identity
            .as_ref()
            .unwrap()
            .keycloak()
            .ca_cert_pem
            .as_deref(),
        Some(pc_ca_pem.as_bytes())
    );

    // 4c. Inline fallback: when CA_BUNDLE_FILE is unset, WORKSPACE_CONTROLLER_IDENTITY_CA_PEM is
    //     validated and loaded directly.
    let mut inline_env = pc_env.clone();
    inline_env.remove("WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE");
    inline_env.insert(
        "WORKSPACE_CONTROLLER_IDENTITY_CA_PEM".to_owned(),
        pc_ca_pem.clone(),
    );
    let inline_sub = ServeSubsystemsConfig::from_controller_config_and_env(&pc_ctrl, |k| {
        inline_env.get(k).cloned()
    })
    .unwrap();
    assert_eq!(
        inline_sub
            .identity
            .as_ref()
            .unwrap()
            .keycloak()
            .ca_cert_pem
            .as_deref(),
        Some(pc_ca_pem.as_bytes())
    );

    // 4d. Fail-closed on malformed inline CA, invalid redirect URI JSON, or M4 corrupt secondary
    //     CA / smuggled private key in `build_https_client_config_from_ca_bundle`.
    let mut bad_inline = inline_env.clone();
    bad_inline.insert(
        "WORKSPACE_CONTROLLER_IDENTITY_CA_PEM".to_owned(),
        "-----BEGIN CERTIFICATE-----\nMAMBAf8=\n-----END CERTIFICATE-----\n".to_owned(),
    );
    assert!(
        ServeSubsystemsConfig::from_controller_config_and_env(&pc_ctrl, |k| {
            bad_inline.get(k).cloned()
        })
        .is_err()
    );
    let mut bad_redirects = inline_env;
    bad_redirects.insert(
        "WORKSPACE_CONTROLLER_IDENTITY_LOGIN_REDIRECT_URIS_JSON".to_owned(),
        r#"["https://connect.kiesel.example.org/*"]"#.to_owned(),
    );
    assert!(
        ServeSubsystemsConfig::from_controller_config_and_env(&pc_ctrl, |k| {
            bad_redirects.get(k).cloned()
        })
        .is_err()
    );

    // M4: OIDC/Git HTTPS CA bundle loader fails closed when cert #2 is corrupt DER or when a
    // private-key block is smuggled alongside a valid CA certificate.
    let corrupt_second_ca = ca_tmp_dir.join("corrupt-second.crt");
    fs::write(
        &corrupt_second_ca,
        format!("{pc_ca_pem}\n-----BEGIN CERTIFICATE-----\nMAMBAf8=\n-----END CERTIFICATE-----\n"),
    )
    .unwrap();
    assert!(
        workspace_controller::gate::build_https_client_config_from_ca_bundle(&corrupt_second_ca)
            .is_err(),
        "CA bundle with corrupt secondary certificate must fail closed"
    );

    let smuggled_priv_ca = ca_tmp_dir.join("smuggled-priv.crt");
    let priv_hdr = concat!("-----BEGIN ", "PRIVATE KEY-----");
    let priv_ftr = concat!("-----END ", "PRIVATE KEY-----");
    fs::write(
        &smuggled_priv_ca,
        format!("{pc_ca_pem}\n{priv_hdr}\nMAMBAf8=\n{priv_ftr}\n"),
    )
    .unwrap();
    assert!(
        workspace_controller::gate::build_https_client_config_from_ca_bundle(&smuggled_priv_ca)
            .is_err(),
        "CA bundle containing smuggled private key block must fail closed"
    );

    assert!(
        workspace_controller::gate::build_https_client_config_from_ca_bundle(&ca_file_path).is_ok(),
        "valid private-CA bundle must load cleanly"
    );

    let _ = fs::remove_dir_all(&ca_tmp_dir);

    // 5. Optional `controller.gitTokenSecret` (U24 Option B for stock Forgejo) in BOTH standalone
    //    (including private-CA inline `installation.identity.certificateAuthority`) and
    //    kernel-integrated modes: omits WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT and
    //    WORKSPACE_CONTROLLER_OIDC_CA_BUNDLE_FILE, sets WORKSPACE_CONTROLLER_GIT_TOKEN_FILE, parses
    //    cleanly into GitTokenSourceConfig::TokenFile, and preserves WS6 Keycloak identity token
    //    endpoint derivation from IDENTITY_ISSUER (plus inline CA trust & login redirect URIs).
    for (fixture_rel, expect_standalone) in [
        ("fixtures/standalone/installation.yaml", true),
        ("fixtures/nordwerk/installation.yaml", false),
    ] {
        let (_ns, env) = render_env(
            fixture_rel,
            &["controller.gitTokenSecret.name=forgejo-controller-token"],
        );
        assert!(
            !env.contains_key("WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT"),
            "{fixture_rel}: WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT must be omitted when controller.gitTokenSecret.name is set"
        );
        assert!(
            !env.contains_key("WORKSPACE_CONTROLLER_OIDC_CA_BUNDLE_FILE"),
            "{fixture_rel}: WORKSPACE_CONTROLLER_OIDC_CA_BUNDLE_FILE must be omitted when controller.gitTokenSecret.name is set"
        );
        assert_eq!(
            env.get("WORKSPACE_CONTROLLER_GIT_TOKEN_FILE")
                .map(String::as_str),
            Some("/var/run/nexus/git-token/token")
        );
        let ctrl = ControllerConfig::from_yaml_and_env(None, |k| env.get(k).cloned()).unwrap();
        let sub =
            ServeSubsystemsConfig::from_controller_config_and_env(&ctrl, |k| env.get(k).cloned())
                .unwrap();
        assert_eq!(sub.is_standalone(), expect_standalone);
        let expected_kc_ep = format!(
            "{}/protocol/openid-connect/token",
            env["WORKSPACE_CONTROLLER_IDENTITY_ISSUER"].trim_end_matches('/')
        );
        assert_eq!(
            sub.identity
                .as_ref()
                .expect("WS6 identity reconciler must remain wired when gitTokenSecret is set")
                .keycloak()
                .token_endpoint,
            expected_kc_ep
        );
        match &sub.git_gate.as_ref().unwrap().token_source {
            GitTokenSourceConfig::TokenFile(path) => {
                assert_eq!(path, Path::new("/var/run/nexus/git-token/token"));
            }
            _ => panic!("{fixture_rel}: expected GitTokenSourceConfig::TokenFile"),
        }
    }

    // 5b. Private-CA standalone fixture combined with `controller.gitTokenSecret.name` (PR #91 + U24 Option B):
    let (_pc_gt_ns, mut pc_gt_env) = render_env(
        "fixtures/private-ca/installation.yaml",
        &["controller.gitTokenSecret.name=forgejo-controller-token"],
    );
    assert!(!pc_gt_env.contains_key("WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT"));
    assert!(!pc_gt_env.contains_key("WORKSPACE_CONTROLLER_OIDC_CA_BUNDLE_FILE"));
    assert_eq!(
        pc_gt_env
            .get("WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE")
            .map(String::as_str),
        Some("/var/run/nexus/ca/identity/ca.crt")
    );
    assert_eq!(
        pc_gt_env
            .get("WORKSPACE_CONTROLLER_GIT_TOKEN_FILE")
            .map(String::as_str),
        Some("/var/run/nexus/git-token/token")
    );
    let pc_gt_tmp_dir =
        std::env::temp_dir().join(format!("ws-private-ca-git-tok-test-{}", std::process::id()));
    fs::create_dir_all(&pc_gt_tmp_dir).unwrap();
    let pc_gt_ca_path = pc_gt_tmp_dir.join("ca.crt");
    fs::write(&pc_gt_ca_path, &pc_ca_pem).unwrap();
    pc_gt_env.insert(
        "WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE".to_owned(),
        pc_gt_ca_path.display().to_string(),
    );
    let pc_gt_ctrl =
        ControllerConfig::from_yaml_and_env(None, |k| pc_gt_env.get(k).cloned()).unwrap();
    let pc_gt_sub = ServeSubsystemsConfig::from_controller_config_and_env(&pc_gt_ctrl, |k| {
        pc_gt_env.get(k).cloned()
    })
    .unwrap();
    assert!(pc_gt_sub.is_standalone());
    assert!(
        pc_gt_sub
            .identity
            .as_ref()
            .unwrap()
            .keycloak()
            .ca_cert_pem
            .is_some()
    );
    assert_eq!(
        pc_gt_sub
            .identity
            .as_ref()
            .unwrap()
            .keycloak()
            .token_endpoint,
        format!(
            "{}/protocol/openid-connect/token",
            pc_gt_env["WORKSPACE_CONTROLLER_IDENTITY_ISSUER"].trim_end_matches('/')
        )
    );
    match &pc_gt_sub.git_gate.as_ref().unwrap().token_source {
        GitTokenSourceConfig::TokenFile(path) => {
            assert_eq!(path, Path::new("/var/run/nexus/git-token/token"));
        }
        _ => panic!("private-ca: expected GitTokenSourceConfig::TokenFile"),
    }
    let _ = fs::remove_dir_all(&pc_gt_tmp_dir);
}

/// Regression proof for `#131` M4: `compose_leader_spawners` constructs `AbortHandleOnDrop`
/// outside `children.spawn(async move ...)` and guards `child_abort_handles` with
/// `AbortAllOnDrop`, so aborting an unpolled supervisor or hitting a panic in a later spawner
/// closure never detaches an already-spawned inner child task.
#[tokio::test]
async fn compose_leader_spawners_aborts_inner_children_on_cancel_and_spawner_panic() {
    // 1. Mid-loop spawner panic must immediately abort every previously spawned inner child.
    let child_active = Arc::new(AtomicUsize::new(0));
    let child_started = Arc::new(tokio::sync::Notify::new());
    let active_for_child = Arc::clone(&child_active);
    let started_for_child = Arc::clone(&child_started);
    let first_spawner: LeaderTaskSpawner = Box::new(move |_stop_rx| {
        let active = Arc::clone(&active_for_child);
        let started = Arc::clone(&started_for_child);
        tokio::spawn(async move {
            struct ActiveDropGuard(Arc<AtomicUsize>);
            impl Drop for ActiveDropGuard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                    note_change();
                }
            }
            active.fetch_add(1, Ordering::SeqCst);
            let _guard = ActiveDropGuard(active);
            started.notify_one();
            std::future::pending::<()>().await;
        })
    });
    let panicking_spawner: LeaderTaskSpawner = Box::new(move |_stop_rx| {
        panic!("simulated spawner panic after earlier child spawned");
    });

    let composed = compose_leader_spawners(vec![first_spawner, panicking_spawner]).unwrap();
    let (_stop_tx, stop_rx) = watch::channel(false);
    let sup_handle = composed(stop_rx);
    let join_err = sup_handle
        .await
        .expect_err("panicking spawner must fail supervisor");
    assert!(join_err.is_panic());
    wait_for(
        "first inner child must be aborted after second spawner panicked",
        || child_active.load(Ordering::SeqCst) == 0,
        || format!("child_active={}", child_active.load(Ordering::SeqCst)),
    )
    .await;

    // 2. Non-vacuous unpolled-wrapper-drop proof: ensure inner child is actually spawned by
    //    `compose_leader_spawners`, then abort the supervisor immediately before wrapper polling
    //    completes; the inner child's captured drop guard MUST run (`dropped == true`).
    let child_spawned = Arc::new(AtomicUsize::new(0));
    let child_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let spawner_loop_ran = Arc::new(tokio::sync::Notify::new());

    let spawned_for_1 = Arc::clone(&child_spawned);
    let dropped_for_1 = Arc::clone(&child_dropped);
    let stubborn_spawner: LeaderTaskSpawner = Box::new(move |_stop_rx| {
        struct DropSignal(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
                note_change();
            }
        }
        spawned_for_1.fetch_add(1, Ordering::SeqCst);
        let signal = DropSignal(Arc::clone(&dropped_for_1));
        tokio::spawn(async move {
            let _keep_alive = signal;
            std::future::pending::<()>().await;
        })
    });
    let ran_for_2 = Arc::clone(&spawner_loop_ran);
    let marker_spawner: LeaderTaskSpawner = Box::new(move |_stop_rx| {
        ran_for_2.notify_one();
        tokio::spawn(std::future::pending::<()>())
    });

    let composed_abort = compose_leader_spawners(vec![stubborn_spawner, marker_spawner]).unwrap();
    let (_stop_tx2, stop_rx2) = watch::channel(false);
    let sup_handle2 = composed_abort(stop_rx2);
    // Wait until `stubborn_spawner` has definitely spawned its inner child and wrapped it in
    // `AbortHandleOnDrop` (marker_spawner runs synchronously right after in the same loop).
    spawner_loop_ran.notified().await;
    assert_eq!(
        child_spawned.load(Ordering::SeqCst),
        1,
        "stubborn_spawner must have actually spawned its inner child before abort"
    );
    sup_handle2.abort();
    let _ = sup_handle2.await;
    wait_for(
        "inner child future must be aborted and dropped when supervisor is aborted",
        || child_dropped.load(Ordering::SeqCst),
        || format!("child_dropped={}", child_dropped.load(Ordering::SeqCst)),
    )
    .await;
}

/// Regression proof for `#131` SF3: when a stubborn leader child ignores `stop_rx` past the
/// graceful drain budget, `stop_leader_task` drops `stop_tx` so `compose_leader_spawners` aborts
/// AND awaits inner child termination BEFORE `elector.release(...)` releases the Lease.
#[tokio::test]
async fn forced_shutdown_drains_stubborn_child_before_releasing_lease() {
    #[derive(Clone)]
    struct ObservingLeaseStore {
        inner: MemoryLeaseStore,
        stubborn_active: Arc<AtomicUsize>,
        active_at_release: Arc<Mutex<Option<usize>>>,
    }

    impl LeaseStore for ObservingLeaseStore {
        async fn get_lease(&self, name: &str) -> Result<Option<Lease>, LeaseStoreError> {
            self.inner.get_lease(name).await
        }
        async fn create_lease(&self, lease: &Lease) -> Result<Lease, LeaseStoreError> {
            self.inner.create_lease(lease).await
        }
        async fn replace_lease(&self, name: &str, lease: &Lease) -> Result<Lease, LeaseStoreError> {
            let is_release = lease
                .spec
                .as_ref()
                .is_none_or(|spec| spec.holder_identity.is_none());
            if is_release {
                *self.active_at_release.lock().unwrap() =
                    Some(self.stubborn_active.load(Ordering::SeqCst));
            }
            self.inner.replace_lease(name, lease).await
        }
    }

    let stubborn_active = Arc::new(AtomicUsize::new(0));
    let active_at_release = Arc::new(Mutex::new(None));
    let store = ObservingLeaseStore {
        inner: MemoryLeaseStore::default(),
        stubborn_active: Arc::clone(&stubborn_active),
        active_at_release: Arc::clone(&active_at_release),
    };

    let active_for_child = Arc::clone(&stubborn_active);
    let stubborn_spawner: LeaderTaskSpawner = Box::new(move |_stop_rx| {
        let active = Arc::clone(&active_for_child);
        tokio::spawn(async move {
            struct ActiveDropGuard(Arc<AtomicUsize>);
            impl Drop for ActiveDropGuard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                    note_change();
                }
            }
            active.fetch_add(1, Ordering::SeqCst);
            note_change();
            let _guard = ActiveDropGuard(active);
            // Deliberately ignore `stop_rx` to force timeout escalation in `stop_leader_task`.
            std::future::pending::<()>().await;
        })
    });

    let config = ControllerConfig::from_yaml_and_env(
        Some(
            "namespace: meridian-ctrl\n\
             holderIdentity: ctrl-sf3-0\n\
             probeListenAddr: 127.0.0.1:0\n\
             leaseDurationSecs: 6\n\
             leaseRenewIntervalSecs: 1\n\
             shutdownGraceSecs: 1\n",
        ),
        |_| None,
    )
    .unwrap();

    let leader_spawner = compose_leader_spawners(vec![stubborn_spawner]);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let store_clone = store.clone();
    let serve_task = tokio::spawn(async move {
        run_serve_with_store_and_leader_task(
            config,
            store_clone,
            async move {
                let _ = shutdown_rx.await;
            },
            None,
            leader_spawner,
        )
        .await
    });

    wait_for(
        "stubborn leader child must start",
        || stubborn_active.load(Ordering::SeqCst) == 1,
        || format!("stubborn_active={}", stubborn_active.load(Ordering::SeqCst)),
    )
    .await;

    let _ = shutdown_tx.send(());
    serve_task.await.unwrap().unwrap();
    assert_eq!(
        *active_at_release.lock().unwrap(),
        Some(0),
        "stubborn inner child must be aborted and drained BEFORE Lease release"
    );
    assert_eq!(store.inner.current_holder(), None);
}

/// Regression proof for `#131` M2: if a leader task ignores both `stop_rx = true` and `stop_tx`
/// drop past `force_drain_budget`, `stop_leader_task` returns `false` and `serve.rs` MUST skip
/// voluntary `elector.release(...)` (leaving the Lease held to expire by TTL) rather than risking
/// split-brain with a still-running child task.
#[tokio::test]
async fn unclean_forced_drain_skips_voluntary_lease_release_to_fence_split_brain() {
    let store = MemoryLeaseStore::default();
    let started = Arc::new(AtomicUsize::new(0));
    let started_for_task = Arc::clone(&started);

    // Raw (uncomposed) spawner that ignores both `stop_rx = true` and `stop_tx` drop so
    // `stop_leader_task` exhausts both `task_budget` and `force_drain_budget` and falls back to
    // `handle.abort()` (`drained_cleanly == false`).
    let uncooperative_spawner: LeaderTaskSpawner = Box::new(move |_stop_rx| {
        let started = Arc::clone(&started_for_task);
        tokio::spawn(async move {
            started.fetch_add(1, Ordering::SeqCst);
            note_change();
            std::future::pending::<()>().await;
        })
    });

    let config = ControllerConfig::from_yaml_and_env(
        Some(
            "namespace: meridian-ctrl\n\
             holderIdentity: ctrl-m2-fence-0\n\
             probeListenAddr: 127.0.0.1:0\n\
             leaseDurationSecs: 6\n\
             leaseRenewIntervalSecs: 1\n\
             shutdownGraceSecs: 1\n",
        ),
        |_| None,
    )
    .unwrap();

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let store_clone = store.clone();
    let serve_task = tokio::spawn(async move {
        run_serve_with_store_and_leader_task(
            config,
            store_clone,
            async move {
                let _ = shutdown_rx.await;
            },
            None,
            Some(uncooperative_spawner),
        )
        .await
    });

    wait_for(
        "uncooperative leader task must start",
        || started.load(Ordering::SeqCst) == 1,
        || format!("started={}", started.load(Ordering::SeqCst)),
    )
    .await;

    let _ = shutdown_tx.send(());
    serve_task.await.unwrap().unwrap();
    assert_eq!(
        store.current_holder().as_deref(),
        Some("ctrl-m2-fence-0"),
        "voluntary Lease release MUST be skipped after unclean forced drain timeout"
    );
}

/// Regression proof for `#131` M3: a leader supervisor task that panics during drain (`JoinError`)
/// MUST be treated as an unclean drain so `serve.rs` skips voluntary Lease release rather than
/// releasing the Lease while unjoined inner children may still be mutating cluster state.
#[tokio::test]
async fn panicking_leader_supervisor_skips_voluntary_lease_release_to_fence_split_brain() {
    let store = MemoryLeaseStore::default();
    let started = Arc::new(AtomicUsize::new(0));
    let started_for_task = Arc::clone(&started);

    let panicking_spawner: LeaderTaskSpawner = Box::new(move |mut stop_rx| {
        let started = Arc::clone(&started_for_task);
        tokio::spawn(async move {
            started.fetch_add(1, Ordering::SeqCst);
            note_change();
            let _ = stop_rx.changed().await;
            panic!("simulated supervisor panic during drain");
        })
    });

    let config = ControllerConfig::from_yaml_and_env(
        Some(
            "namespace: meridian-ctrl\n\
             holderIdentity: ctrl-m3-panic-0\n\
             probeListenAddr: 127.0.0.1:0\n\
             leaseDurationSecs: 6\n\
             leaseRenewIntervalSecs: 1\n\
             shutdownGraceSecs: 1\n",
        ),
        |_| None,
    )
    .unwrap();

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let store_clone = store.clone();
    let serve_task = tokio::spawn(async move {
        run_serve_with_store_and_leader_task(
            config,
            store_clone,
            async move {
                let _ = shutdown_rx.await;
            },
            None,
            Some(panicking_spawner),
        )
        .await
    });

    wait_for(
        "panicking leader task must start",
        || started.load(Ordering::SeqCst) == 1,
        || format!("started={}", started.load(Ordering::SeqCst)),
    )
    .await;

    let _ = shutdown_tx.send(());
    serve_task.await.unwrap().unwrap();
    assert_eq!(
        store.current_holder().as_deref(),
        Some("ctrl-m3-panic-0"),
        "voluntary Lease release MUST be skipped when leader supervisor panics on drain"
    );
}

/// Regression proof for `#131` M1/M2: if a leader supervisor panics BEFORE renewal (potentially
/// leaving unjoined inner children), the next renewal MUST await the finished handle, detect the
/// `JoinError`, fence without respawning a second worker set, and exit without voluntarily
/// releasing the Lease.
#[tokio::test]
async fn panicked_leader_supervisor_detected_on_renewal_fences_without_respawn_or_release() {
    let store = MemoryLeaseStore::default();
    let spawns = Arc::new(AtomicUsize::new(0));
    let spawns_for_task = Arc::clone(&spawns);

    let early_panic_spawner: LeaderTaskSpawner = Box::new(move |_stop_rx| {
        let spawns = Arc::clone(&spawns_for_task);
        tokio::spawn(async move {
            spawns.fetch_add(1, Ordering::SeqCst);
            note_change();
            panic!("simulated supervisor panic before renewal");
        })
    });

    let config = ControllerConfig::from_yaml_and_env(
        Some(
            "namespace: meridian-ctrl\n\
             holderIdentity: ctrl-m1-renew-panic-0\n\
             probeListenAddr: 127.0.0.1:0\n\
             leaseDurationSecs: 6\n\
             leaseRenewIntervalSecs: 1\n\
             shutdownGraceSecs: 1\n",
        ),
        |_| None,
    )
    .unwrap();

    let (_shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let store_clone = store.clone();
    let serve_task = tokio::spawn(async move {
        run_serve_with_store_and_leader_task(
            config,
            store_clone,
            async move {
                let _ = shutdown_rx.await;
            },
            None,
            Some(early_panic_spawner),
        )
        .await
    });

    // Server MUST fence and exit with a typed error (`leader-unclean-drain-fenced`) on its own
    // at the next renewal without waiting for external shutdown, without respawning a second
    // worker set, and without releasing the Lease (`M1`/`M2`).
    let fenced_err = tokio::time::timeout(Duration::from_secs(10), serve_task)
        .await
        .expect("serve loop must fence and exit after detecting panicked supervisor on renewal")
        .unwrap()
        .unwrap_err();
    assert_eq!(fenced_err.code(), "leader-unclean-drain-fenced");
    assert_eq!(
        spawns.load(Ordering::SeqCst),
        1,
        "fenced controller MUST NOT spawn a second leader worker set after supervisor panic"
    );
    assert_eq!(
        store.current_holder().as_deref(),
        Some("ctrl-m1-renew-panic-0"),
        "voluntary Lease release MUST be skipped after supervisor panic detected on renewal"
    );
}

/// Regression proof for `#131` M2/M3/SF2: an unclean stepdown (`Contended` leaving
/// `may_still_hold_lease = true` and clearing `active_leader_task`) MUST fence immediately without
/// respawning a second worker set and MUST skip voluntary Lease release.
#[tokio::test]
async fn unclean_stepdown_then_shutdown_skips_voluntary_lease_release() {
    #[derive(Clone)]
    struct ContendOnRenewStore {
        inner: MemoryLeaseStore,
        contended_count: Arc<AtomicUsize>,
        release_attempts: Arc<AtomicUsize>,
    }

    impl LeaseStore for ContendOnRenewStore {
        async fn get_lease(&self, name: &str) -> Result<Option<Lease>, LeaseStoreError> {
            self.inner.get_lease(name).await
        }

        async fn create_lease(&self, lease: &Lease) -> Result<Lease, LeaseStoreError> {
            self.inner.create_lease(lease).await
        }

        async fn replace_lease(&self, name: &str, lease: &Lease) -> Result<Lease, LeaseStoreError> {
            let is_release = lease
                .spec
                .as_ref()
                .is_none_or(|spec| spec.holder_identity.is_none());
            if is_release {
                self.release_attempts.fetch_add(1, Ordering::SeqCst);
                return self.inner.replace_lease(name, lease).await;
            }
            // Hold subsequent renewals contended so there is no timing window under load (`SF2`).
            self.contended_count.fetch_add(1, Ordering::SeqCst);
            Err(LeaseStoreError::Conflict)
        }
    }

    let store = ContendOnRenewStore {
        inner: MemoryLeaseStore::default(),
        contended_count: Arc::new(AtomicUsize::new(0)),
        release_attempts: Arc::new(AtomicUsize::new(0)),
    };
    let started = Arc::new(AtomicUsize::new(0));
    let started_for_task = Arc::clone(&started);
    let panicking_spawner: LeaderTaskSpawner = Box::new(move |mut stop_rx| {
        let started = Arc::clone(&started_for_task);
        tokio::spawn(async move {
            started.fetch_add(1, Ordering::SeqCst);
            note_change();
            let _ = stop_rx.changed().await;
            panic!("simulated unclean stepdown drain");
        })
    });

    let config = ControllerConfig::from_yaml_and_env(
        Some(
            "namespace: meridian-ctrl\n\
             holderIdentity: ctrl-m3-stepdown-0\n\
             probeListenAddr: 127.0.0.1:0\n\
             leaseDurationSecs: 6\n\
             leaseRenewIntervalSecs: 1\n\
             shutdownGraceSecs: 1\n",
        ),
        |_| None,
    )
    .unwrap();

    let probe_state = ProbeState::new();
    let probe_for_serve = probe_state.clone();
    let (_shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let store_clone = store.clone();
    let serve_task = tokio::spawn(async move {
        run_serve_with_store_leader_and_probes(
            config,
            store_clone,
            async move {
                let _ = shutdown_rx.await;
            },
            None,
            Some(panicking_spawner),
            probe_for_serve,
        )
        .await
    });

    let fenced_err = tokio::time::timeout(Duration::from_secs(10), serve_task)
        .await
        .expect("serve loop must fence and exit after unclean stepdown")
        .unwrap()
        .unwrap_err();
    assert_eq!(fenced_err.code(), "leader-unclean-drain-fenced");
    assert_eq!(
        started.load(Ordering::SeqCst),
        1,
        "fenced controller MUST NOT spawn a second leader worker set after unclean stepdown"
    );
    assert!(store.contended_count.load(Ordering::SeqCst) >= 1);
    assert!(!probe_state.is_leader());
    assert_eq!(
        store.release_attempts.load(Ordering::SeqCst),
        0,
        "voluntary Lease release MUST be skipped after prior unclean stepdown"
    );
    assert_eq!(
        store.inner.current_holder().as_deref(),
        Some("ctrl-m3-stepdown-0"),
        "Lease must remain held for TTL fencing after unclean stepdown"
    );
}
