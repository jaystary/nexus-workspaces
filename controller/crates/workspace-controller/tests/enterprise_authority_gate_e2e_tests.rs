//! Feature: WS-ENT-2
//!
//! Real-webhook end-to-end tests (`start_git_gate_webhook_server` /
//! `start_git_gate_webhook_server_with_kernel_watch`) over loopback HTTPS Forgejo, TLS 1.3 SPIFFE
//! X.509-SVID mTLS mock kernel (`POST /v1/publish` + `POST /v1/gate` `kind: "code"` &
//! `kind: "authority"` with real Ed25519 `CellKeyList` signing), and a loopback mock Kubernetes
//! API server streaming `argoproj.io/v1alpha1` `Application/kernel` watch events (`SPEC.md` §8.4).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "W2 real-webhook TLS 1.3 SPIFFE mTLS and Application/kernel watch E2E tests"
)]

mod common;

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use common::{EphemeralSpiffePki, TempDirGuard, read_tls_http1_request, write_tls_http1_response};
use rustls::ServerConfig;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;
use workspace_controller::gate::{
    AsyncTlsServerStream, GitGateRuntimeConfig, GitTokenSourceConfig, KernelGateEndpointConfig,
    SpiffeMtlsConfig, WebhookSecretSourceConfig, encode_standard_base64, sha256_prefixed_hex,
    start_git_gate_webhook_server, start_git_gate_webhook_server_with_kernel_watch,
    verify_exact_spiffe_uri_san,
};
use workspace_controller::git::{
    ForgejoConfig, StatusContext, WebhookSecretSet, WebhookServerConfig,
};
use workspace_controller::kernel_transport::{
    KernelTransportConfig, canonical_json_bytes, encode_lowercase_hex,
};
use workspace_model::canonical::EMPTY_BOOTSTRAP_AUTHORITY_CANONICAL;
use workspace_model::domain::DnsLabel;
use workspace_model::enterprise::KERNEL_GENERATED_REPO_PATH;
use workspace_model::validate::ValidationOptions;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn load_vocab_files(vocab: &str) -> BTreeMap<String, String> {
    let dir = repo_root().join("fixtures").join(vocab);
    let mut files = BTreeMap::new();
    for root_file in ["installation.yaml", "tombstones.yaml"] {
        files.insert(
            root_file.to_owned(),
            fs::read_to_string(dir.join(root_file)).unwrap(),
        );
    }
    for entry in fs::read_dir(dir.join("streams")).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            files.insert(
                format!("streams/{name}"),
                fs::read_to_string(entry.path()).unwrap(),
            );
        }
    }
    files
}

fn valid_enterprise_yaml() -> &'static str {
    r#"schema: enterprise/v1
enterprise:
  capabilities:
    vertragsfrist:
      stream: versand
  roles:
    stewards:
      stream: versand
  accounts:
    - id: "sub-alice-001"
      forge: "alice-forge"
      memberships:
        - role: stewards
          from: "2026-01-01"
          until: "2027-01-01"
          record: "E-101"
  longestTerm: 365
"#
}

fn kernel_generated_yaml_with_subject(subject: &str, reads_item: &str) -> String {
    format!(
        r#"declarations:
  authority:
    accounts:
      - forge: "alice-forge"
        id: "sub-alice-001"
        memberships:
          - from: "2026-01-01"
            record: "rec-1"
            subject: "{subject}"
            until: "2027-01-01"
    capabilities:
      - id: "vertragsfrist"
        run: "{subject}"
    rows:
      - action: "decide"
        capability: "vertragsfrist"
        class: 2
        object_type: "contract"
        row_rule: "r1"
        state: "open"
        subject: "{subject}"
        way: "direct"
  calls:
    - call: "project"
      capability: "vertragsfrist"
      object_type: ""
      subject: "{subject}"
  capabilities:
    - name: "vertragsfrist"
      version: "7.0.0"
      carrier: "dispatch/1"
      table:
        runData: null
  flow:
    classes: [public, normal, vertraulich, streng-vertraulich]
    model: "normal"
  rule_sets:
    - name: "vertragsfrist"
      verlaengerungsdauer: null
streams:
  reads:
    - "{reads_item}"
"#
    )
}

fn canonical_authority_for_subject(subject: &str) -> Vec<u8> {
    let val = json!({
        "accounts": [{
            "forge": "alice-forge",
            "id": "sub-alice-001",
            "memberships": [{
                "from": "2026-01-01",
                "record": "rec-1",
                "subject": subject,
                "until": "2027-01-01"
            }]
        }],
        "capabilities": [{
            "id": "vertragsfrist",
            "run": subject
        }],
        "rows": [{
            "action": "decide",
            "capability": "vertragsfrist",
            "class": 2,
            "object_type": "contract",
            "row_rule": "r1",
            "state": "open",
            "subject": subject,
            "way": "direct"
        }]
    });
    canonical_json_bytes(&val).unwrap()
}

// ===========================================================================
// 1. Minimal Loopback Mock Forgejo Server (supports root + streams/enterprise/kernel trees)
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
    merge_base: Option<String>,
    body: Option<String>,
}

#[derive(Debug, Clone)]
struct MockTreeEntry {
    path: String,
    mode: String,
    entry_type: String,
    sha: String,
    size: usize,
}

#[derive(Default)]
struct MockForgejoState {
    expected_token: String,
    prs: BTreeMap<u64, MockPrRecord>,
    /// Optional per-PR scripted `body` values consumed in FIFO order across successive
    /// `GET /pulls/{n}` calls (falls back to `pr.body` once drained) to test TOCTOU races.
    pr_body_queue: BTreeMap<u64, VecDeque<Option<String>>>,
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
    async fn start(expected_token: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockForgejoState {
            expected_token: expected_token.to_owned(),
            ..MockForgejoState::default()
        }));
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let st = Arc::clone(&state);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else { break; };
                        let st_c = Arc::clone(&st);
                        tokio::spawn(async move {
                            let Some((req_line, headers, body)) = read_plain_http1(&mut stream).await else {
                                return;
                            };
                            let (status, resp_body) = handle_forgejo(&st_c, &req_line, &headers, &body);
                            let resp = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                                resp_body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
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

    fn insert_tree(&self, commit_sha: &str, files: BTreeMap<String, String>) {
        let mut guard = self.state.lock().unwrap();
        let mut root_entries = Vec::new();
        let mut subdirs: BTreeMap<String, Vec<MockTreeEntry>> = BTreeMap::new();

        for (rel, content) in &files {
            if let Some((dir, rest)) = rel.split_once('/') {
                let blob_sha = fake_git_sha(&format!("{commit_sha}:{rel}:{content}"));
                let leaf = rest.split('/').next().unwrap().to_owned();
                let entry_type = if rest.contains('/') { "tree" } else { "blob" };
                let mode = if rest.contains('/') {
                    "040000"
                } else {
                    "100644"
                };
                subdirs
                    .entry(dir.to_owned())
                    .or_default()
                    .push(MockTreeEntry {
                        path: leaf,
                        mode: mode.to_owned(),
                        entry_type: entry_type.to_owned(),
                        sha: blob_sha,
                        size: content.len(),
                    });
            } else {
                let blob_sha = fake_git_sha(&format!("{commit_sha}:{rel}:{content}"));
                root_entries.push(MockTreeEntry {
                    path: rel.clone(),
                    mode: "100644".to_owned(),
                    entry_type: "blob".to_owned(),
                    sha: blob_sha,
                    size: content.len(),
                });
            }
        }
        for (dir_name, entries) in subdirs {
            let dir_sha = fake_git_sha(&format!("{commit_sha}:dir:{dir_name}"));
            root_entries.push(MockTreeEntry {
                path: dir_name,
                mode: "040000".to_owned(),
                entry_type: "tree".to_owned(),
                sha: dir_sha.clone(),
                size: 0,
            });
            guard.trees.insert(dir_sha, entries);
        }
        guard.trees.insert(commit_sha.to_owned(), root_entries);
        guard.raw_files.insert(commit_sha.to_owned(), files);
    }

    fn insert_pr(
        &self,
        number: u64,
        base_branch: &str,
        base_sha: &str,
        head_sha: &str,
        merge_base: Option<&str>,
    ) {
        self.insert_pr_with_body(number, base_branch, base_sha, head_sha, merge_base, None);
    }

    fn insert_pr_with_body(
        &self,
        number: u64,
        base_branch: &str,
        base_sha: &str,
        head_sha: &str,
        merge_base: Option<&str>,
        body: Option<&str>,
    ) {
        self.state.lock().unwrap().prs.insert(
            number,
            MockPrRecord {
                number,
                base_branch: base_branch.to_owned(),
                base_sha: base_sha.to_owned(),
                head_sha: head_sha.to_owned(),
                merge_base: merge_base.map(str::to_owned),
                body: body.map(str::to_owned),
            },
        );
    }

    fn set_pr_body_sequence(&self, number: u64, bodies: impl IntoIterator<Item = Option<String>>) {
        self.state
            .lock()
            .unwrap()
            .pr_body_queue
            .insert(number, bodies.into_iter().collect());
    }

    fn latest_status(&self, sha: &str, context: &str) -> Option<RecordedCommitStatus> {
        self.state
            .lock()
            .unwrap()
            .statuses
            .iter()
            .rev()
            .find(|s| s.sha == sha && s.context == context)
            .cloned()
    }

    fn statuses_for(&self, sha: &str, context: &str) -> Vec<RecordedCommitStatus> {
        self.state
            .lock()
            .unwrap()
            .statuses
            .iter()
            .filter(|s| s.sha == sha && s.context == context)
            .cloned()
            .collect()
    }

    async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

fn fake_git_sha(seed: &str) -> String {
    let hex = sha256_prefixed_hex(seed.as_bytes());
    hex.strip_prefix("sha256:").unwrap()[..40].to_owned()
}

fn handle_forgejo(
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
    let expected_auth = format!("Bearer {}", guard.expected_token);
    if !headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v.as_str() == expected_auth)
    {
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
        ("GET", ["pulls"]) => {
            let page: usize = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("page="))
                .and_then(|v| v.parse().ok())
                .unwrap_or(1);
            if page > 1 {
                return ("200 OK", "[]".to_owned());
            }
            let list: Vec<Value> = guard
                .prs
                .values()
                .map(|pr| {
                    json!({
                        "number": pr.number,
                        "base": { "ref": pr.base_branch, "sha": pr.base_sha }
                    })
                })
                .collect();
            ("200 OK", Value::Array(list).to_string())
        }
        ("GET", ["pulls", num_str]) => {
            let Ok(num) = num_str.parse::<u64>() else {
                return ("400 Bad Request", "{}".to_owned());
            };
            let Some(pr) = guard.prs.get(&num).cloned() else {
                return ("404 Not Found", "{}".to_owned());
            };
            let effective_body = guard
                .pr_body_queue
                .get_mut(&num)
                .and_then(VecDeque::pop_front)
                .unwrap_or_else(|| pr.body.clone());
            let mut doc = json!({
                "number": pr.number,
                "base": { "ref": pr.base_branch, "sha": pr.base_sha },
                "head": { "ref": format!("pr-{}", pr.number), "sha": pr.head_sha }
            });
            if let Some(ref mb) = pr.merge_base {
                doc["merge_base"] = json!(mb);
            }
            if let Some(ref pr_body) = effective_body {
                doc["body"] = json!(pr_body);
            }
            ("200 OK", doc.to_string())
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
// 2. TLS 1.3 SPIFFE X.509-SVID mTLS Mock Kernel (`/v1/publish` + `/v1/gate`)
// ===========================================================================

#[derive(Debug, Clone)]
enum MockPublishBehavior {
    Normal,
    WrongDigest,
    Refuse403(String),
}

#[derive(Debug, Clone)]
enum MockGateBehavior {
    Open {
        class: u8,
    },
    Closed {
        class: u8,
        rule: String,
        message: String,
    },
    TamperSig,
    WrongReceiptKey,
}

struct MockKernelState {
    expected_client_spiffe: String,
    publish_behavior: MockPublishBehavior,
    code_behavior: MockGateBehavior,
    authority_behavior: MockGateBehavior,
    publish_requests: Vec<Value>,
    code_requests: Vec<Value>,
    authority_requests: Vec<Value>,
}

struct MockKernelServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockKernelState>>,
    key_list_path: PathBuf,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MockKernelServer {
    async fn start(pki: &EphemeralSpiffePki, dir: &Path, expected_client_spiffe: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let signing_kp = Arc::new(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap());
        let pub_hex = encode_lowercase_hex(signing_kp.public_key().as_ref());

        let key_list_path = dir.join("key-list.json");
        let key_list_doc = json!({
            "keys": [{
                "id": "w2-test-gate-key",
                "scheme": "ed25519",
                "public": pub_hex,
                "kinds": ["gate"],
                "from": "2020-01-01T00:00:00Z",
                "until": "2035-01-01T00:00:00Z"
            }]
        });
        fs::write(&key_list_path, key_list_doc.to_string()).unwrap();

        let server_cfg: Arc<ServerConfig> = pki.build_tls13_mtls_server_config();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let state = Arc::new(Mutex::new(MockKernelState {
            expected_client_spiffe: expected_client_spiffe.to_owned(),
            publish_behavior: MockPublishBehavior::Normal,
            code_behavior: MockGateBehavior::Open { class: 2 },
            authority_behavior: MockGateBehavior::Open { class: 2 },
            publish_requests: Vec::new(),
            code_requests: Vec::new(),
            authority_requests: Vec::new(),
        }));

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let st = Arc::clone(&state);
        let task = tokio::spawn(async move {
            let mut seq = 1u64;
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((tcp, _)) = accepted else { break; };
                        let cfg = Arc::clone(&server_cfg);
                        let st_c = Arc::clone(&st);
                        let kp_c = Arc::clone(&signing_kp);
                        let this_seq = seq;
                        seq += 1;
                        tokio::spawn(async move {
                            let Ok(mut tls) = AsyncTlsServerStream::accept(tcp, cfg).await else {
                                return;
                            };
                            let peer_ok = tls.peer_certificates().and_then(|c| c.first()).is_some_and(|leaf| {
                                let expected = st_c.lock().unwrap().expected_client_spiffe.clone();
                                verify_exact_spiffe_uri_san(leaf.as_ref(), &expected).is_ok()
                            });
                            if !peer_ok {
                                return;
                            }
                            let Ok((method, path, headers, body)) = read_tls_http1_request(&mut tls).await else {
                                return;
                            };
                            // Structurally zero Authorization header on SPIFFE mTLS K2 path.
                            assert!(
                                !headers.contains_key("authorization"),
                                "controller MUST NEVER send Authorization header over SPIFFE mTLS"
                            );
                            let req_line = format!("{method} {path} HTTP/1.1");
                            let (status, resp_body) = handle_kernel(&st_c, &kp_c, this_seq, &req_line, &body);
                            write_tls_http1_response(&mut tls, status, resp_body.as_bytes(), false).await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            state,
            key_list_path,
            stop_tx,
            task,
        }
    }

    fn base_url(&self) -> String {
        format!("https://127.0.0.1:{}", self.addr.port())
    }

    async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

fn handle_kernel(
    state: &Arc<Mutex<MockKernelState>>,
    kp: &Ed25519KeyPair,
    chain_seq: u64,
    req_line: &str,
    body: &[u8],
) -> (&'static str, String) {
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let Ok(req_val) = serde_json::from_slice::<Value>(body) else {
        return (
            "400 Bad Request",
            "{\"code\":\"bad-json\",\"class\":\"invalid\"}".to_owned(),
        );
    };

    let mut guard = state.lock().unwrap();
    match (method, path) {
        ("POST", "/v1/publish") => {
            guard.publish_requests.push(req_val.clone());
            match &guard.publish_behavior {
                MockPublishBehavior::Normal => {
                    let b64 = req_val["bytes"].as_str().unwrap_or("");
                    let raw = decode_std_base64(b64).unwrap();
                    let digest = sha256_prefixed_hex(&raw);
                    ("200 OK", json!({ "digest": digest }).to_string())
                }
                MockPublishBehavior::WrongDigest => (
                    "200 OK",
                    json!({ "digest": format!("sha256:{}", "f".repeat(64)) }).to_string(),
                ),
                MockPublishBehavior::Refuse403(code) => {
                    ("403 Forbidden", json!({ "refused": code }).to_string())
                }
            }
        }
        ("POST", "/v1/gate") => {
            let kind = req_val["kind"].as_str().unwrap_or("");
            let caller = guard.expected_client_spiffe.clone();
            let behavior = match kind {
                "code" => {
                    guard.code_requests.push(req_val.clone());
                    guard.code_behavior.clone()
                }
                "authority" => {
                    guard.authority_requests.push(req_val.clone());
                    guard.authority_behavior.clone()
                }
                _ => {
                    return (
                        "400 Bad Request",
                        "{\"code\":\"unknown-kind\",\"class\":\"invalid\"}".to_owned(),
                    );
                }
            };
            let mut key_obj = req_val.as_object().unwrap().clone();
            key_obj.insert("caller".to_owned(), Value::String(caller));
            key_obj.insert("evidence".to_owned(), Value::Object(serde_json::Map::new()));
            let req_key =
                sha256_prefixed_hex(&canonical_json_bytes(&Value::Object(key_obj)).unwrap());

            let record_digest_raw = aws_lc_rs::digest::digest(
                &aws_lc_rs::digest::SHA256,
                format!("record:{req_key}:{chain_seq}").as_bytes(),
            );
            let record_digest = format!(
                "sha256:{}",
                encode_lowercase_hex(record_digest_raw.as_ref())
            );
            let mut sig_bytes: [u8; 64] = kp
                .sign(record_digest_raw.as_ref())
                .as_ref()
                .try_into()
                .unwrap();

            let (open, class, results, key) = match behavior {
                MockGateBehavior::Open { class } => (
                    true,
                    class,
                    vec![json!({ "rule": "w2-ok", "outcome": "erfuellt", "message": "" })],
                    req_key,
                ),
                MockGateBehavior::Closed {
                    class,
                    rule,
                    message,
                } => (
                    false,
                    class,
                    // Reproduce real `nexus_v2#207` `kernel-shell/src/gate.rs` ordering: bundle
                    // CEL rules fail first when `evidenz.befugnis`/`evidenz.code` is absent, and
                    // the kernel appends the system refusal at the END of `results[]`!
                    vec![
                        json!({ "rule": "bundle-cel-rule-0", "outcome": "verletzt", "message": "evidenz missing" }),
                        json!({ "rule": rule, "outcome": "verletzt", "message": message }),
                    ],
                    req_key,
                ),
                MockGateBehavior::TamperSig => {
                    sig_bytes[0] ^= 0xff;
                    (
                        true,
                        2,
                        vec![json!({ "rule": "w2-ok", "outcome": "erfuellt", "message": "" })],
                        req_key,
                    )
                }
                MockGateBehavior::WrongReceiptKey => (
                    true,
                    2,
                    vec![json!({ "rule": "w2-ok", "outcome": "erfuellt", "message": "" })],
                    format!("sha256:{}", "0".repeat(64)),
                ),
            };
            let resp = json!({
                "open": open,
                "class": class,
                "results": results,
                "chain": "evidenz/nordwerk",
                "chain_seq": chain_seq,
                "key": key,
                "digest": record_digest,
                "sig": encode_lowercase_hex(&sig_bytes)
            });
            ("200 OK", resp.to_string())
        }
        _ => ("404 Not Found", "{}".to_owned()),
    }
}

fn decode_std_base64(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] == b'=' {
            break;
        }
        let c = val(chunk[2])?;
        out.push((b << 4) | (c >> 2));
        if chunk[3] == b'=' {
            break;
        }
        let d = val(chunk[3])?;
        out.push((c << 6) | d);
    }
    Some(out)
}

// ===========================================================================
// 3. Minimal Loopback Mock Kubernetes API Server for `Application/kernel` Watch
// ===========================================================================

struct MockKubeWatchServer {
    addr: SocketAddr,
    initial_app: Arc<Mutex<Value>>,
    event_tx: broadcast::Sender<String>,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MockKubeWatchServer {
    async fn start(initial_app: Value) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let initial_app = Arc::new(Mutex::new(initial_app));
        let (event_tx, _) = broadcast::channel::<String>(32);
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let app_c = Arc::clone(&initial_app);
        let tx_c = event_tx.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else { break; };
                        let app_h = Arc::clone(&app_c);
                        let mut rx = tx_c.subscribe();
                        let mut shutdown = stop_rx.clone();
                        tokio::spawn(async move {
                            let Some((req_line, _, _)) = read_plain_http1(&mut stream).await else {
                                return;
                            };
                            let target = req_line.split_whitespace().nth(1).unwrap_or("");
                            if target.contains("watch=true") {
                                let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                                if stream.write_all(hdr.as_bytes()).await.is_err() {
                                    return;
                                }
                                loop {
                                    tokio::select! {
                                        biased;
                                        _ = shutdown.changed() => {
                                            if *shutdown.borrow() {
                                                break;
                                            }
                                        }
                                        ev = rx.recv() => {
                                            let Ok(line) = ev else { break; };
                                            let payload = format!("{line}\n");
                                            let chunk = format!("{:x}\r\n{payload}\r\n", payload.len());
                                            if stream.write_all(chunk.as_bytes()).await.is_err() {
                                                break;
                                            }
                                            let _ = stream.flush().await;
                                        }
                                    }
                                }
                                let _ = stream.write_all(b"0\r\n\r\n").await;
                            } else {
                                let item = app_h.lock().unwrap().clone();
                                let body = json!({
                                    "apiVersion": "argoproj.io/v1alpha1",
                                    "kind": "ApplicationList",
                                    "metadata": { "resourceVersion": "10" },
                                    "items": [item]
                                })
                                .to_string();
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = stream.write_all(resp.as_bytes()).await;
                            }
                        });
                    }
                }
            }
        });
        Self {
            addr,
            initial_app,
            event_tx,
            stop_tx,
            task,
        }
    }

    fn kube_client(&self) -> kube::Client {
        let uri: http::Uri = format!("http://127.0.0.1:{}", self.addr.port())
            .parse()
            .unwrap();
        let config = kube::Config::new(uri);
        kube::Client::try_from(config).unwrap()
    }

    fn emit_modified(&self, app_obj: Value) {
        *self.initial_app.lock().unwrap() = app_obj.clone();
        let line = json!({ "type": "MODIFIED", "object": app_obj }).to_string();
        let _ = self.event_tx.send(line);
    }

    async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

fn kernel_app_doc(sync_status: &str, health_status: &str, decl_rev: &str, rv: &str) -> Value {
    json!({
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Application",
        "metadata": {
            "name": "kernel",
            "namespace": "argocd-sys",
            "resourceVersion": rv
        },
        "status": {
            "sync": {
                "status": sync_status,
                "revisions": [decl_rev, "0.1.0"]
            },
            "health": {
                "status": health_status
            }
        }
    })
}

// ===========================================================================
// 4. Plain HTTP/1.1 helpers + signed webhook sender
// ===========================================================================

async fn read_plain_http1(
    stream: &mut TcpStream,
) -> Option<(String, Vec<(String, String)>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?.to_owned();
    let mut headers = Vec::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_owned();
            let val = v.trim().to_owned();
            if key.eq_ignore_ascii_case("content-length") {
                content_len = val.parse().unwrap_or(0);
            }
            headers.push((key, val));
        }
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    Some((req_line, headers, body))
}

async fn send_signed_pr_webhook(addr: SocketAddr, secret: &[u8], pr_number: u64) -> u16 {
    let payload = json!({
        "action": "synchronize",
        "pull_request": { "number": pr_number }
    })
    .to_string();
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, payload.as_bytes());
    let sig_hex = encode_lowercase_hex(tag.as_ref());

    let req = format!(
        "POST /webhooks/git HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nX-Forgejo-Event: pull_request\r\nX-Forgejo-Delivery: del-{pr_number}\r\nX-Hub-Signature-256: sha256={sig_hex}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp);
    text.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0)
}

// ===========================================================================
// Test 1: Standalone Webhook E2E refuses `enterprise/`, `kernel/`, unknown root
// ===========================================================================

#[tokio::test]
async fn standalone_webhook_e2e_refuses_enterprise_kernel_and_unknown_root_fail_closed() {
    let tmp = TempDirGuard::new("w2-standalone-e2e");
    let token = "standalone-technical-token-123";
    let token_path = tmp.path().join("git-token");
    fs::write(&token_path, token).unwrap();

    let forge = MockForgejoServer::start(token).await;
    let base_files = load_vocab_files("standalone");
    let base_sha = "1".repeat(40);
    forge.insert_tree(&base_sha, base_files.clone());

    // PR 1: valid standalone PR -> check = success.
    let mut ok_head = base_files.clone();
    ok_head.insert(
        "tombstones.yaml".to_owned(),
        "schema: workspaces/v1\ntombstones:\n  - retired-app\n".to_owned(),
    );
    let ok_sha = "2".repeat(40);
    forge.insert_tree(&ok_sha, ok_head);
    forge.insert_pr(1, "main", &base_sha, &ok_sha, Some(&base_sha));

    // PR 2: adds `enterprise/` in standalone -> check = failure.
    let mut ent_head = base_files.clone();
    ent_head.insert(
        "enterprise/meridian-ent.yaml".to_owned(),
        "schema: enterprise/v1\nenterprise:\n  capabilities: {}\n  roles:\n    ops:\n      stream: atelier\n".to_owned(),
    );
    let ent_sha = "3".repeat(40);
    forge.insert_tree(&ent_sha, ent_head);
    forge.insert_pr(2, "main", &base_sha, &ent_sha, Some(&base_sha));

    // PR 3: adds `kernel/enterprise.generated.yaml` in standalone -> check = failure.
    let mut kern_head = base_files.clone();
    kern_head.insert(
        KERNEL_GENERATED_REPO_PATH.to_owned(),
        "declarations:\n  authority:\n    capabilities: []\n    rows: []\n".to_owned(),
    );
    let kern_sha = "4".repeat(40);
    forge.insert_tree(&kern_sha, kern_head);
    forge.insert_pr(3, "main", &base_sha, &kern_sha, Some(&base_sha));

    // PR 4: adds unknown root entry `sources.json` -> check = failure.
    let mut unk_head = base_files.clone();
    unk_head.insert("sources.json".to_owned(), "{}\n".to_owned());
    let unk_sha = "5".repeat(40);
    forge.insert_tree(&unk_sha, unk_head);
    forge.insert_pr(4, "main", &base_sha, &unk_sha, Some(&base_sha));

    let secret = b"w2-standalone-hmac-secret";
    let cfg = GitGateRuntimeConfig {
        webhook: WebhookServerConfig::new("127.0.0.1:0".parse().unwrap()),
        secret_source: WebhookSecretSourceConfig::Static(
            WebhookSecretSet::new(secret.to_vec(), None).unwrap(),
        ),
        forgejo: ForgejoConfig::new_with_options(
            &forge.api_url(),
            "https://git.meridian.example.org/meridian/declarations.git",
            StatusContext::parse("workspace").unwrap(),
            None,
            true,
            Duration::from_secs(5),
        )
        .unwrap(),
        token_source: GitTokenSourceConfig::TokenFile(token_path),
        kernel_gate: None,
        validation_options: ValidationOptions::default(),
    };
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = start_git_gate_webhook_server(cfg, None, None, None, stop_rx)
        .await
        .unwrap();

    assert_eq!(
        send_signed_pr_webhook(server.local_addr(), secret, 1).await,
        200
    );
    assert_eq!(
        forge
            .latest_status(&ok_sha, "workspace/check")
            .unwrap()
            .state,
        "success"
    );

    assert_eq!(
        send_signed_pr_webhook(server.local_addr(), secret, 2).await,
        200
    );
    let st_ent = forge.latest_status(&ent_sha, "workspace/check").unwrap();
    assert_eq!(st_ent.state, "failure");
    assert!(st_ent.description.contains("enterprise-slot-requires-core"));

    assert_eq!(
        send_signed_pr_webhook(server.local_addr(), secret, 3).await,
        200
    );
    let st_kern = forge.latest_status(&kern_sha, "workspace/check").unwrap();
    assert_eq!(st_kern.state, "failure");
    assert!(st_kern.description.contains("kernel-slot-requires-core"));

    assert_eq!(
        send_signed_pr_webhook(server.local_addr(), secret, 4).await,
        200
    );
    let st_unk = forge.latest_status(&unk_sha, "workspace/check").unwrap();
    assert_eq!(st_unk.state, "failure");
    assert!(st_unk.description.contains("unexpected-root-entry"));

    let _ = stop_tx.send(true);
    server.join(Duration::from_secs(2)).await;
    forge.shutdown().await;
}

// ===========================================================================
// Test 2: Full Kernel-Enabled Dual-Gate, Planted Faults, and `Application/kernel` Watch Recovery
// ===========================================================================

#[tokio::test]
async fn kernel_enabled_dual_gate_publish_authority_faults_and_kernel_watch_recovery_e2e() {
    let tmp = TempDirGuard::new("w2-kernel-e2e");
    let token = "kernel-technical-token-456";
    let token_path = tmp.path().join("git-token");
    fs::write(&token_path, token).unwrap();

    let controller_spiffe = "spiffe://trust.nordwerk.example.org/core/workspace-controller";
    let kernel_spiffe = "spiffe://trust.nordwerk.example.org/core/kernel";
    let pki = EphemeralSpiffePki::generate("w2-test-ca", kernel_spiffe, controller_spiffe);
    let (client_cert, client_key, bundle) = pki.write_client_files(tmp.path());

    let forge = MockForgejoServer::start(token).await;
    let kernel = MockKernelServer::start(&pki, tmp.path(), controller_spiffe).await;
    let kube_watch = MockKubeWatchServer::start(kernel_app_doc(
        "Synced",
        "Progressing",
        &"1".repeat(40),
        "10",
    ))
    .await;

    let base_files = load_vocab_files("nordwerk");
    let base_sha = "1".repeat(40);
    forge.insert_tree(&base_sha, base_files.clone());

    let subj_a = "group:/nordwerk/versand/stewards";
    let subj_b = "group:/nordwerk/versand/leads";

    // PR 10: Enterprise binding file ONLY (no authority change) -> `code` ONLY with `objects: ["enterprise/*"]`.
    let mut pr10_head = base_files.clone();
    pr10_head.insert(
        "enterprise/nordwerk-ent.yaml".to_owned(),
        valid_enterprise_yaml().to_owned(),
    );
    let sha10 = "a".repeat(40);
    forge.insert_tree(&sha10, pr10_head.clone());
    forge.insert_pr(10, "main", &base_sha, &sha10, Some(&base_sha));

    // PR 11: Introduces `kernel/enterprise.generated.yaml` (authority changed from empty bootstrap -> subj_a).
    let mut pr11_head = pr10_head.clone();
    pr11_head.insert(
        KERNEL_GENERATED_REPO_PATH.to_owned(),
        kernel_generated_yaml_with_subject(subj_a, "vertragsfrist"),
    );
    let sha11 = "b".repeat(40);
    forge.insert_tree(&sha11, pr11_head.clone());
    forge.insert_pr(11, "main", &base_sha, &sha11, Some(&base_sha));

    // PR 12: Changes ONLY `streams.reads` in `kernel/enterprise.generated.yaml` (authority byte-identical!).
    let mut pr12_head = pr11_head.clone();
    pr12_head.insert(
        KERNEL_GENERATED_REPO_PATH.to_owned(),
        kernel_generated_yaml_with_subject(subj_a, "other-cap"),
    );
    let sha12 = "c".repeat(40);
    forge.insert_tree(&sha12, pr12_head);
    forge.insert_pr(12, "main", &sha11, &sha12, Some(&sha11));

    // PR 13: Removes `kernel/enterprise.generated.yaml` (authority reverts to empty bootstrap blob!).
    let sha13 = "d".repeat(40);
    forge.insert_tree(&sha13, pr10_head.clone());
    forge.insert_pr(13, "main", &sha11, &sha13, Some(&sha11));

    // PR 14: Absent `merge_base` -> MUST fail closed with `pr-branch-out-of-date`!
    let sha14 = "e".repeat(40);
    forge.insert_tree(&sha14, pr11_head.clone());
    forge.insert_pr(14, "main", &base_sha, &sha14, None);

    // PR 15: Stale `merge_base != base_sha` -> MUST fail closed with `pr-branch-out-of-date`!
    let sha15 = "f".repeat(40);
    forge.insert_tree(&sha15, pr11_head.clone());
    forge.insert_pr(15, "main", &base_sha, &sha15, Some(&"9".repeat(40)));

    // PR 77: Authority change from subj_a -> subj_b used to test `gate-authority-behind` + watch recovery!
    let mut pr77_head = pr10_head.clone();
    pr77_head.insert(
        KERNEL_GENERATED_REPO_PATH.to_owned(),
        kernel_generated_yaml_with_subject(subj_b, "vertragsfrist"),
    );
    let sha77 = "7".repeat(40);
    forge.insert_tree(&sha77, pr77_head);
    forge.insert_pr(77, "main", &sha11, &sha77, Some(&sha11));

    let spiffe_cfg = SpiffeMtlsConfig::new(
        client_cert,
        client_key,
        bundle,
        controller_spiffe,
        kernel_spiffe,
    )
    .unwrap();
    let transport_cfg =
        KernelTransportConfig::spiffe_mtls(kernel.base_url(), spiffe_cfg, Duration::from_secs(5))
            .unwrap();

    let secret = b"w2-kernel-hmac-secret";
    let cfg = GitGateRuntimeConfig {
        webhook: WebhookServerConfig::new("127.0.0.1:0".parse().unwrap()),
        secret_source: WebhookSecretSourceConfig::Static(
            WebhookSecretSet::new(secret.to_vec(), None).unwrap(),
        ),
        forgejo: ForgejoConfig::new_with_options(
            &forge.api_url(),
            "https://git.nordwerk.example.org/Nordwerk-Org/Declarations.git",
            StatusContext::parse("workspace").unwrap(),
            None,
            true,
            Duration::from_secs(5),
        )
        .unwrap(),
        token_source: GitTokenSourceConfig::TokenFile(token_path),
        kernel_gate: Some(KernelGateEndpointConfig {
            kernel_transport: transport_cfg,
            kernel_key_list_file: kernel.key_list_path.clone(),
        }),
        validation_options: ValidationOptions::default(),
    };

    let (stop_tx, stop_rx) = watch::channel(false);
    let delivery_ns = DnsLabel::parse("argocd-sys", "deliveryNamespace").unwrap();
    let server = start_git_gate_webhook_server_with_kernel_watch(
        cfg,
        None,
        Some((kube_watch.kube_client(), delivery_ns)),
        None,
        None,
        stop_rx,
    )
    .await
    .unwrap();

    // --- Case A: Non-authority enterprise change (PR 10) -> `code` ONLY, `objects: ["enterprise/*"]` ---
    assert_eq!(
        send_signed_pr_webhook(server.local_addr(), secret, 10).await,
        200
    );
    assert_eq!(
        forge.latest_status(&sha10, "workspace/gate").unwrap().state,
        "success"
    );
    {
        let st = kernel.state.lock().unwrap();
        assert_eq!(st.publish_requests.len(), 0);
        assert_eq!(st.authority_requests.len(), 0);
        assert_eq!(st.code_requests.len(), 1);
        assert_eq!(st.code_requests[0]["objects"], json!(["enterprise/*"]));
        assert_eq!(st.code_requests[0]["stream"], "nordwerk-eu");
        assert_eq!(st.code_requests[0]["task"], "betrieb");
    }

    // --- Case B: Non-authority `kernel/enterprise.generated.yaml` edit (PR 12) -> `code` ONLY ---
    assert_eq!(
        send_signed_pr_webhook(server.local_addr(), secret, 12).await,
        200
    );
    assert_eq!(
        forge.latest_status(&sha12, "workspace/gate").unwrap().state,
        "success"
    );
    {
        let st = kernel.state.lock().unwrap();
        assert_eq!(st.publish_requests.len(), 0);
        assert_eq!(st.authority_requests.len(), 0);
        assert_eq!(st.code_requests.len(), 2);
        assert_eq!(
            st.code_requests[1]["objects"],
            json!(["kernel/enterprise.generated.yaml"])
        );
    }

    // --- Case C: Authority introduction PR 11 -> `POST /v1/publish` + `code` + `authority` (NO `author`!) ---
    assert_eq!(
        send_signed_pr_webhook(server.local_addr(), secret, 11).await,
        200
    );
    assert_eq!(
        forge.latest_status(&sha11, "workspace/gate").unwrap().state,
        "success"
    );
    let expected_a_bytes = canonical_authority_for_subject(subj_a);
    let expected_a_digest = sha256_prefixed_hex(&expected_a_bytes);
    let expected_empty_digest = sha256_prefixed_hex(EMPTY_BOOTSTRAP_AUTHORITY_CANONICAL);
    {
        let st = kernel.state.lock().unwrap();
        assert_eq!(st.publish_requests.len(), 1);
        assert_eq!(
            st.publish_requests[0]["bytes"].as_str().unwrap(),
            encode_standard_base64(&expected_a_bytes)
        );
        assert_eq!(st.authority_requests.len(), 1);
        let auth_req = &st.authority_requests[0];
        assert_eq!(auth_req["kind"], "authority");
        assert_eq!(auth_req["factory"], "nordwerk");
        assert_eq!(auth_req["stream"], "nordwerk-eu");
        assert_eq!(auth_req["task"], "betrieb");
        assert_eq!(
            auth_req["objects"],
            json!(["kernel/enterprise.generated.yaml"])
        );
        assert_eq!(auth_req["body"]["before"], expected_empty_digest);
        assert_eq!(auth_req["body"]["after"], expected_a_digest);
        assert_eq!(auth_req["body"]["repository"], "Nordwerk-Org/Declarations");
        assert_eq!(auth_req["body"]["pull_request"], 11);
        assert_eq!(auth_req["body"]["base_sha"], base_sha);
        assert_eq!(auth_req["body"]["head_sha"], sha11);
        assert!(!auth_req["body"].as_object().unwrap().contains_key("author"));
    }

    // --- Case D: Authority removal PR 13 -> publishes empty bootstrap blob `{"capabilities":[],"rows":[]}` ---
    assert_eq!(
        send_signed_pr_webhook(server.local_addr(), secret, 13).await,
        200
    );
    assert_eq!(
        forge.latest_status(&sha13, "workspace/gate").unwrap().state,
        "success"
    );
    {
        let st = kernel.state.lock().unwrap();
        assert_eq!(st.publish_requests.len(), 2);
        assert_eq!(
            st.publish_requests[1]["bytes"].as_str().unwrap(),
            encode_standard_base64(EMPTY_BOOTSTRAP_AUTHORITY_CANONICAL)
        );
        assert_eq!(
            st.authority_requests[1]["body"]["before"],
            expected_a_digest
        );
        assert_eq!(
            st.authority_requests[1]["body"]["after"],
            expected_empty_digest
        );
    }

    // --- Case E: `pr-branch-out-of-date` on absent `merge_base` (PR 14) & stale `merge_base` (PR 15) ---
    let prev_code_count = kernel.state.lock().unwrap().code_requests.len();
    for (pr_num, sha) in [(14, &sha14), (15, &sha15)] {
        assert_eq!(
            send_signed_pr_webhook(server.local_addr(), secret, pr_num).await,
            200
        );
        let st_chk = forge.latest_status(sha, "workspace/check").unwrap();
        let st_gate = forge.latest_status(sha, "workspace/gate").unwrap();
        assert_eq!(st_chk.state, "failure");
        assert!(st_chk.description.contains("pr-branch-out-of-date"));
        assert_eq!(st_gate.state, "failure");
        assert!(st_gate.description.contains("pr-branch-out-of-date"));
    }
    assert_eq!(
        kernel.state.lock().unwrap().code_requests.len(),
        prev_code_count,
        "out-of-date PRs MUST NOT invoke kernel"
    );

    // --- Case F: Planted fault — `POST /v1/publish` digest mismatch -> fail closed, NO authority call ---
    {
        let mut st = kernel.state.lock().unwrap();
        st.publish_behavior = MockPublishBehavior::WrongDigest;
    }
    let auth_before_mismatch = kernel.state.lock().unwrap().authority_requests.len();
    assert_eq!(
        send_signed_pr_webhook(server.local_addr(), secret, 11).await,
        200
    );
    let st_mismatch = forge.latest_status(&sha11, "workspace/gate").unwrap();
    assert_eq!(st_mismatch.state, "error");
    assert!(
        st_mismatch
            .description
            .contains("kernel-publish-digest-mismatch")
    );
    assert_eq!(
        kernel.state.lock().unwrap().authority_requests.len(),
        auth_before_mismatch,
        "publish digest mismatch MUST NOT call kind: authority"
    );

    // --- Case G: Planted fault — `POST /v1/publish` 403 `publish-denied` -> fail closed ---
    {
        let mut st = kernel.state.lock().unwrap();
        st.publish_behavior = MockPublishBehavior::Refuse403("publish-denied".to_owned());
    }
    assert_eq!(
        send_signed_pr_webhook(server.local_addr(), secret, 11).await,
        200
    );
    let st_denied = forge.latest_status(&sha11, "workspace/gate").unwrap();
    assert_eq!(st_denied.state, "error");
    assert!(st_denied.description.contains("publish-denied"));
    assert_eq!(
        kernel.state.lock().unwrap().authority_requests.len(),
        auth_before_mismatch
    );

    // Restore normal publish.
    kernel.state.lock().unwrap().publish_behavior = MockPublishBehavior::Normal;

    // --- Case H: Planted fault — tampered signature & wrong receipt key on `kind: "authority"` ---
    for fault in [
        MockGateBehavior::TamperSig,
        MockGateBehavior::WrongReceiptKey,
    ] {
        kernel.state.lock().unwrap().authority_behavior = fault;
        assert_eq!(
            send_signed_pr_webhook(server.local_addr(), secret, 11).await,
            200
        );
        assert_eq!(
            forge.latest_status(&sha11, "workspace/gate").unwrap().state,
            "error"
        );
    }

    // --- Case I: Dual-Gate fail closed: `code` closed -> fail fast, ZERO publish/authority write amplification ---
    let pub_before_code_closed = kernel.state.lock().unwrap().publish_requests.len();
    let auth_before_code_closed = kernel.state.lock().unwrap().authority_requests.len();
    {
        let mut st = kernel.state.lock().unwrap();
        st.code_behavior = MockGateBehavior::Closed {
            class: 2,
            rule: "code-approval-missing".to_owned(),
            message: "requires 1 approval".to_owned(),
        };
        st.authority_behavior = MockGateBehavior::Open { class: 2 };
    }
    assert_eq!(
        send_signed_pr_webhook(server.local_addr(), secret, 11).await,
        200
    );
    assert_eq!(
        forge.latest_status(&sha11, "workspace/gate").unwrap().state,
        "failure"
    );
    assert_eq!(
        kernel.state.lock().unwrap().publish_requests.len(),
        pub_before_code_closed,
        "closed `code` gate MUST fail fast without publishing blobs to kernel"
    );
    assert_eq!(
        kernel.state.lock().unwrap().authority_requests.len(),
        auth_before_code_closed,
        "closed `code` gate MUST fail fast without appending authority decision record"
    );

    // --- Case J: `#207` typed codes surfaced (`gate-authority-unpublished`, `gate-authority-invalid`, `gate-facts-moved`) ---
    // Exercise exact `nexus_v2#207` wire shape: bundle CEL rule fails first, kernel system refusal
    // `{rule: "befugnis"|"code", outcome: "verletzt", message: "<typed_code>"}` is appended LAST.
    kernel.state.lock().unwrap().code_behavior = MockGateBehavior::Open { class: 2 };
    for (rule_name, typed_code) in [
        ("befugnis", "gate-authority-unpublished"),
        ("befugnis", "gate-authority-invalid"),
        ("code", "gate-facts-moved"),
    ] {
        kernel.state.lock().unwrap().authority_behavior = MockGateBehavior::Closed {
            class: 2,
            rule: rule_name.to_owned(),
            message: typed_code.to_owned(),
        };
        assert_eq!(
            send_signed_pr_webhook(server.local_addr(), secret, 11).await,
            200
        );
        let st_typed = forge.latest_status(&sha11, "workspace/gate").unwrap();
        assert_eq!(st_typed.state, "failure");
        assert!(
            st_typed.description.contains(typed_code),
            "description must surface `{typed_code}` even when preceded by bundle CEL failures, got `{}`",
            st_typed.description
        );
    }

    // --- Case K: `gate-authority-behind` -> `Application/kernel` transitions Progressing -> Synced+Healthy -> automatic re-eval with strictly newer `time` -> `success`! ---
    // Keep only PR 77 open in Forgejo for clean deterministic watch re-evaluation.
    {
        let mut fg = forge.state.lock().unwrap();
        let pr77 = fg.prs.get(&77).unwrap().clone();
        fg.prs.clear();
        fg.prs.insert(77, pr77);
    }
    kernel.state.lock().unwrap().authority_behavior = MockGateBehavior::Closed {
        class: 2,
        rule: "befugnis".to_owned(),
        message: "gate-authority-behind".to_owned(),
    };
    assert_eq!(
        send_signed_pr_webhook(server.local_addr(), secret, 77).await,
        200
    );
    let st_behind = forge.latest_status(&sha77, "workspace/gate").unwrap();
    assert_eq!(st_behind.state, "failure");
    assert!(st_behind.description.contains("gate-authority-behind"));

    let first_auth_time = kernel
        .state
        .lock()
        .unwrap()
        .authority_requests
        .last()
        .unwrap()["time"]
        .as_u64()
        .unwrap();

    // Kernel reloads `base`, then Argo CD `Application/kernel` transitions to `Synced` + `Healthy`.
    kernel.state.lock().unwrap().authority_behavior = MockGateBehavior::Open { class: 2 };
    // Allow watcher a brief moment to complete initial list+watch handshake before emitting event.
    tokio::time::sleep(Duration::from_millis(150)).await;
    kube_watch.emit_modified(kernel_app_doc("Synced", "Healthy", &sha11, "11"));

    // Poll until watcher automatically re-evaluates PR 77 -> `workspace/gate = success`!
    let mut recovered = false;
    for _ in 0..80 {
        if let Some(st) = forge.latest_status(&sha77, "workspace/gate")
            && st.state == "success"
        {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        recovered,
        "Application/kernel Synced+Healthy transition did not automatically re-evaluate PR 77 to success! statuses={:?}",
        forge.statuses_for(&sha77, "workspace/gate")
    );

    let second_auth_time = kernel
        .state
        .lock()
        .unwrap()
        .authority_requests
        .last()
        .unwrap()["time"]
        .as_u64()
        .unwrap();
    assert!(
        second_auth_time > first_auth_time,
        "watch-triggered retry MUST send a strictly fresher `time` (first={first_auth_time}, second={second_auth_time})"
    );

    let _ = stop_tx.send(true);
    server.join(Duration::from_secs(2)).await;
    kube_watch.shutdown().await;
    kernel.shutdown().await;
    forge.shutdown().await;
}

// ===========================================================================
// Test 3: `#216` / `nexus_v2#350` Genesis Attestation Forwarding & `approval_keys` E2E
// ===========================================================================

#[tokio::test]
async fn w2_real_webhook_genesis_attestation_and_approval_keys_e2e() {
    const PUB_ALICE: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const PUB_BOB: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

    let tmp = TempDirGuard::new("w2-genesis-e2e");
    let token = "kernel-genesis-token-789";
    let token_path = tmp.path().join("git-token");
    fs::write(&token_path, token).unwrap();

    let controller_spiffe = "spiffe://trust.nordwerk.example.org/core/workspace-controller";
    let kernel_spiffe = "spiffe://trust.nordwerk.example.org/core/kernel";
    let pki = EphemeralSpiffePki::generate("w2-genesis-ca", kernel_spiffe, controller_spiffe);
    let (client_cert, client_key, bundle) = pki.write_client_files(tmp.path());

    let forge = MockForgejoServer::start(token).await;
    let kernel = MockKernelServer::start(&pki, tmp.path(), controller_spiffe).await;

    let base_files = load_vocab_files("nordwerk");
    let base_sha = "1".repeat(40);
    forge.insert_tree(&base_sha, base_files.clone());

    let subj = "group:/nordwerk/versand/stewards";
    let ent_with_keys = format!(
        r#"schema: enterprise/v1
enterprise:
  capabilities:
    vertragsfrist:
      stream: versand
  roles:
    stewards:
      stream: versand
  accounts:
    - id: "sub-alice-001"
      forge: "alice-forge"
      person: "p-alice"
      approval_keys:
        - id: "yubikey-alice-1"
          scheme: "ed25519"
          public: "{PUB_ALICE}"
      memberships:
        - role: stewards
          from: "2026-01-01"
          until: "2027-01-01"
          record: "E-101"
    - id: "sub-bob-002"
      forge: "bob-forge"
      person: "p-bob"
      approval_keys:
        - id: "yubikey-bob-1"
          scheme: "ed25519"
          public: "{PUB_BOB}"
      memberships: []
  longestTerm: 365
"#
    );
    let kgen_with_keys = format!(
        r#"declarations:
  authority:
    accounts:
      - approval_keys:
          - id: "yubikey-alice-1"
            public: "{PUB_ALICE}"
            scheme: "ed25519"
        forge: "alice-forge"
        id: "sub-alice-001"
        memberships:
          - from: "2026-01-01"
            record: "rec-1"
            subject: "{subj}"
            until: "2027-01-01"
        person: "p-alice"
      - approval_keys:
          - id: "yubikey-bob-1"
            public: "{PUB_BOB}"
            scheme: "ed25519"
        forge: "bob-forge"
        id: "sub-bob-002"
        memberships: []
        person: "p-bob"
    capabilities:
      - id: "vertragsfrist"
        run: "{subj}"
    rows:
      - action: "decide"
        capability: "vertragsfrist"
        class: 2
        object_type: "contract"
        row_rule: "r1"
        state: "open"
        subject: "{subj}"
        way: "direct"
  calls:
    - call: "project"
      capability: "vertragsfrist"
      object_type: ""
      subject: "{subj}"
  capabilities:
    - name: "vertragsfrist"
      version: "7.0.0"
      carrier: "dispatch/1"
      table:
        runData: null
  flow:
    classes: [public, normal, vertraulich, streng-vertraulich]
    model: "normal"
  rule_sets:
    - name: "vertragsfrist"
      verlaengerungsdauer: null
streams:
  reads:
    - "vertragsfrist"
"#
    );

    let mut head_files = base_files.clone();
    head_files.insert("enterprise/nordwerk-ent.yaml".to_owned(), ent_with_keys);
    head_files.insert(KERNEL_GENERATED_REPO_PATH.to_owned(), kgen_with_keys);

    let sig1 = "a".repeat(128);
    let sig2 = "b".repeat(128);

    // PR 201: valid genesis PR with `accounts[].approval_keys` + fenced `nexus-authority-genesis-v1` block.
    let sha201 = "2".repeat(40);
    let genesis_pr_body = format!(
        "Genesis identity migration (#350).\n\n```nexus-authority-genesis-v1\n{{\"expires_at\":1795496900000,\"signatures\":[{{\"key\":\"ka-sec-1\",\"sig\":\"{sig1}\"}},{{\"key\":\"ka-ops-1\",\"sig\":\"{sig2}\"}}]}}\n```\n"
    );
    forge.insert_tree(&sha201, head_files.clone());
    forge.insert_pr_with_body(
        201,
        "main",
        &base_sha,
        &sha201,
        Some(&base_sha),
        Some(&genesis_pr_body),
    );

    // PR 202: malformed genesis JSON block -> MUST fail closed BEFORE `POST /v1/publish` or `kind: "authority"`.
    let sha202 = "3".repeat(40);
    let bad_genesis_body =
        "```nexus-authority-genesis-v1\n{\"expires_at\":1795496900000,\"signatures\":[]}\n```\n";
    forge.insert_tree(&sha202, head_files.clone());
    forge.insert_pr_with_body(
        202,
        "main",
        &base_sha,
        &sha202,
        Some(&base_sha),
        Some(bad_genesis_body),
    );

    // PR 203: normal authority PR with `nexus-authority-approval-v1` author attestation -> MUST omit `body.genesis`.
    let sha203 = "4".repeat(40);
    let normal_approval_body = format!(
        "Normal signed authority PR.\n\n```nexus-authority-approval-v1\n{{\"account\":\"sub-alice-001\",\"key\":\"yubikey-alice-1\",\"expires_at\":1795496900000,\"sig\":\"{sig1}\"}}\n```\n"
    );
    forge.insert_tree(&sha203, head_files.clone());
    forge.insert_pr_with_body(
        203,
        "main",
        &base_sha,
        &sha203,
        Some(&base_sha),
        Some(&normal_approval_body),
    );

    // PR 204: Step-9 TOCTOU mutation — first `GET /pulls/204` serves valid genesis, second fetch
    // serves a modified `expires_at` while `base_sha`/`head_sha` stay fixed -> MUST withhold
    // `success` and publish `workspace/gate = pending`.
    let sha204 = "5".repeat(40);
    let mutated_genesis_body = format!(
        "Genesis identity migration (#350).\n\n```nexus-authority-genesis-v1\n{{\"expires_at\":1795499999000,\"signatures\":[{{\"key\":\"ka-sec-1\",\"sig\":\"{sig1}\"}},{{\"key\":\"ka-ops-1\",\"sig\":\"{sig2}\"}}]}}\n```\n"
    );
    forge.insert_tree(&sha204, head_files.clone());
    forge.insert_pr_with_body(
        204,
        "main",
        &base_sha,
        &sha204,
        Some(&base_sha),
        Some(&mutated_genesis_body),
    );
    forge.set_pr_body_sequence(
        204,
        [Some(genesis_pr_body.clone()), Some(mutated_genesis_body)],
    );

    // PR 205: Step-9 TOCTOU corruption — first `GET /pulls/205` serves valid genesis, second fetch
    // serves malformed genesis JSON -> MUST withhold `success` and publish `workspace/gate = pending`.
    let sha205 = "6".repeat(40);
    forge.insert_tree(&sha205, head_files);
    forge.insert_pr_with_body(
        205,
        "main",
        &base_sha,
        &sha205,
        Some(&base_sha),
        Some(bad_genesis_body),
    );
    forge.set_pr_body_sequence(
        205,
        [Some(genesis_pr_body), Some(bad_genesis_body.to_owned())],
    );

    let spiffe_cfg = SpiffeMtlsConfig::new(
        client_cert,
        client_key,
        bundle,
        controller_spiffe,
        kernel_spiffe,
    )
    .unwrap();
    let transport_cfg =
        KernelTransportConfig::spiffe_mtls(kernel.base_url(), spiffe_cfg, Duration::from_secs(5))
            .unwrap();
    let secret = b"w2-genesis-hmac-secret";
    let cfg = GitGateRuntimeConfig {
        webhook: WebhookServerConfig::new("127.0.0.1:0".parse().unwrap()),
        secret_source: WebhookSecretSourceConfig::Static(
            WebhookSecretSet::new(secret.to_vec(), None).unwrap(),
        ),
        forgejo: ForgejoConfig::new_with_options(
            &forge.api_url(),
            "https://git.nordwerk.example.org/Nordwerk-Org/Declarations.git",
            StatusContext::parse("workspace").unwrap(),
            None,
            true,
            Duration::from_secs(5),
        )
        .unwrap(),
        token_source: GitTokenSourceConfig::TokenFile(token_path),
        kernel_gate: Some(KernelGateEndpointConfig {
            kernel_transport: transport_cfg,
            kernel_key_list_file: kernel.key_list_path.clone(),
        }),
        validation_options: ValidationOptions::default(),
    };
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = start_git_gate_webhook_server(cfg, None, None, None, stop_rx)
        .await
        .unwrap();

    // Case 1: PR 201 opens with exact `body.genesis` forwarded to kernel `POST /v1/gate` (`kind: "authority"`).
    assert_eq!(
        send_signed_pr_webhook(server.local_addr(), secret, 201).await,
        200
    );
    assert_eq!(
        forge
            .latest_status(&sha201, "workspace/check")
            .unwrap()
            .state,
        "success"
    );
    assert_eq!(
        forge
            .latest_status(&sha201, "workspace/gate")
            .unwrap()
            .state,
        "success"
    );
    {
        let kg = kernel.state.lock().unwrap();
        assert_eq!(kg.publish_requests.len(), 1);
        assert_eq!(kg.authority_requests.len(), 1);
        let auth_req = &kg.authority_requests[0];
        assert_eq!(
            auth_req["body"]["genesis"],
            json!({
                "expires_at": 1_795_496_900_000u64,
                "signatures": [
                    {"key": "ka-sec-1", "sig": sig1},
                    {"key": "ka-ops-1", "sig": sig2}
                ]
            })
        );
        assert!(auth_req["body"].get("author").is_none());
    }

    // Case 2: PR 202 with malformed genesis fails closed BEFORE `POST /v1/publish` or `kind: "authority"`.
    assert_eq!(
        send_signed_pr_webhook(server.local_addr(), secret, 202).await,
        200
    );
    assert_eq!(
        forge
            .latest_status(&sha202, "workspace/check")
            .unwrap()
            .state,
        "success"
    );
    let st_bad = forge.latest_status(&sha202, "workspace/gate").unwrap();
    assert_eq!(st_bad.state, "failure");
    assert!(
        st_bad
            .description
            .contains("gate-authority-genesis-invalid"),
        "expected gate-authority-genesis-invalid in status desc, got `{}`",
        st_bad.description
    );
    {
        let kg = kernel.state.lock().unwrap();
        assert_eq!(
            kg.publish_requests.len(),
            1,
            "malformed genesis MUST NOT invoke POST /v1/publish"
        );
        assert_eq!(
            kg.authority_requests.len(),
            1,
            "malformed genesis MUST NOT invoke kind: authority"
        );
    }

    // Case 3: PR 203 with `nexus-authority-approval-v1` omits `body.genesis` cleanly and opens.
    assert_eq!(
        send_signed_pr_webhook(server.local_addr(), secret, 203).await,
        200
    );
    assert_eq!(
        forge
            .latest_status(&sha203, "workspace/gate")
            .unwrap()
            .state,
        "success"
    );
    {
        let kg = kernel.state.lock().unwrap();
        assert_eq!(kg.publish_requests.len(), 2);
        assert_eq!(kg.authority_requests.len(), 2);
        assert!(
            kg.authority_requests[1]["body"].get("genesis").is_none(),
            "normal nexus-authority-approval-v1 PR MUST omit body.genesis"
        );
    }

    // Case 4: PR 204 whose genesis block mutates before Step-9 re-fetch MUST NOT publish `success`.
    assert_eq!(
        send_signed_pr_webhook(server.local_addr(), secret, 204).await,
        200
    );
    assert_eq!(
        forge
            .latest_status(&sha204, "workspace/gate")
            .unwrap()
            .state,
        "pending",
        "mutated genesis body between Step 1 and Step 9 must withhold success"
    );
    assert!(
        forge
            .statuses_for(&sha204, "workspace/gate")
            .iter()
            .all(|s| s.state != "success"),
        "PR 204 must never publish workspace/gate = success"
    );

    // Case 5: PR 205 whose genesis block becomes malformed before Step-9 re-fetch MUST NOT publish `success`.
    assert_eq!(
        send_signed_pr_webhook(server.local_addr(), secret, 205).await,
        200
    );
    assert_eq!(
        forge
            .latest_status(&sha205, "workspace/gate")
            .unwrap()
            .state,
        "pending",
        "corrupted genesis body between Step 1 and Step 9 must withhold success"
    );
    assert!(
        forge
            .statuses_for(&sha205, "workspace/gate")
            .iter()
            .all(|s| s.state != "success"),
        "PR 205 must never publish workspace/gate = success"
    );

    let _ = stop_tx.send(true);
    server.join(Duration::from_secs(2)).await;
    kernel.shutdown().await;
    forge.shutdown().await;
}
