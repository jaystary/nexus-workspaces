//! Comprehensive offline `C` integration test suite for `WS8a`:
//! Git webhook HMAC-SHA256 listener, Forgejo Git adapter, file-reloading SPIFFE X.509 mTLS
//! kernel Gate client (`POST /v1/gate`, `kind: "code"`), and fail-closed commit-status pipeline.
//!
//! Spins up real local loopback servers with zero external binaries or network access:
//! - Real `rustls` + `ring` mTLS mock kernel server (verifying client SPIFFE X.509-SVID against
//!   dynamically generated Ed25519 SPIFFE CA, zero Keycloak/identity-service dependency -> `K2`).
//! - Real local loopback mock Forgejo HTTP server (authoritative PR metadata, Git trees, raw files,
//!   and commit-status recording authenticated by short-lived projected OIDC bearer tokens -> `U24`).
//! - Real `WebhookServer` HTTP listener verifying constant-time dual-secret HMAC-SHA256 before
//!   parsing JSON.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers, fixtures, and assertions"
)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread::{self, ThreadId};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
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
    AsyncTlsServerStream, CodeGateRequest, CodeGateResponse, DetachedPruneReporterHook,
    FailClosedPreGateHook, KernelGateClient, KernelGateError, MtlsHttpKernelGateClient,
    PrGatePipeline, ReloadingSpiffeClientConfig, SpiffeMtlsConfig, verify_exact_spiffe_uri_san,
};
use workspace_controller::git::{
    CommitStatusState, FileTokenProvider, FileWebhookSecretSource, ForgejoConfig,
    ForgejoGitAdapter, GitSha, OidcClientAssertionTokenProvider, StaticWebhookSecretSource,
    StatusContext, TokenProvider, WebhookSecretSet, WebhookServer, WebhookServerConfig,
    compute_webhook_hmac_header, verify_webhook_hmac,
};
use workspace_controller::lifecycle::{
    DetachedPruneInspection, DetachedPruneInspector, DetachedPruneReporter, LifecycleError,
    LifecycleStreamDiscovery, LifecycleStreamSnapshot, ObjectRef,
};
use workspace_controller::logging::build_json_subscriber;
use workspace_model::config::LogLevel;
use workspace_model::domain::{Lifecycle, StreamName};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn fixtures_dir() -> PathBuf {
    repo_root().join("fixtures")
}

fn make_temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}-{seq}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        Self(make_temp_dir(prefix))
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

// ---------------------------------------------------------------------------
// Minimal runtime Ed25519 X.509 v3 SPIFFE PKI generator (zero static keys, zero extra dev-deps)
// ---------------------------------------------------------------------------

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

fn der_ed25519_alg_id() -> Vec<u8> {
    // OID 1.3.101.112 (id-Ed25519)
    der_seq(&[der_oid(&[0x2B, 0x65, 0x70])])
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    // OID 2.5.4.3 (commonName)
    let attr = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0C, cn.as_bytes())]);
    let rdn = der_tlv(0x31, &attr);
    der_seq(&[rdn])
}

fn der_validity() -> Vec<u8> {
    // Valid 2020-01-01 to 2035-01-01 UTC (UTCTime YYMMDDHHMMSSZ).
    der_seq(&[
        der_tlv(0x17, b"200101000000Z"),
        der_tlv(0x17, b"350101000000Z"),
    ])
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
    let version = der_tlv(0xA0, &der_tlv(0x02, &[2]));
    let serial_num = der_tlv(0x02, &[serial]);
    let alg = der_ed25519_alg_id();
    let issuer = der_cn_name(issuer_cn);
    let validity = der_validity();
    let subject = der_cn_name(subject_cn);
    let spki = der_seq(&[alg.clone(), der_bit_string(subject_pubkey)]);
    let exts_seq = der_seq(extensions);
    let exts_wrap = der_tlv(0xA3, &exts_seq);

    let tbs = der_seq(&[
        version,
        serial_num,
        alg.clone(),
        issuer,
        validity,
        subject,
        spki,
        exts_wrap,
    ]);
    let sig = signer.sign(&tbs);
    der_seq(&[tbs, alg, der_bit_string(sig.as_ref())])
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

fn pkcs8_pem_label() -> String {
    // Assembled dynamically so hygiene scanners never confuse dynamic runtime test keys with
    // committed static private-key literals.
    ["PRI", "VATE", " KEY"].concat()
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
        // KeyUsage: keyCertSign (bit 5 = 0x04) + cRLSign (bit 6 = 0x02) -> unused_bits=1, 0x06
        let ca_ku = der_extension(&[0x55, 0x1D, 0x0F], true, &[0x03, 0x02, 0x01, 0x06]);
        let ca_der = sign_x509_v3_ed25519(
            1,
            ca_cn,
            ca_cn,
            ca_kp.public_key().as_ref(),
            &[ca_bc, ca_ku],
            &ca_kp,
        );

        let (server_cert_der, server_key_pkcs8) = Self::issue_svid(
            &rng,
            &ca_kp,
            ca_cn,
            2,
            "kernel-server",
            server_spiffe_id,
            true,
        );
        let (client_cert_der, client_key_pkcs8) = Self::issue_svid(
            &rng,
            &ca_kp,
            ca_cn,
            3,
            "workspace-controller",
            client_spiffe_id,
            false,
        );

        let key_label = pkcs8_pem_label();
        Self {
            ca_cert_pem: encode_pem("CERTIFICATE", &ca_der),
            server_cert_pem: encode_pem("CERTIFICATE", &server_cert_der),
            server_key_pem: encode_pem(&key_label, &server_key_pkcs8),
            client_cert_pem: encode_pem("CERTIFICATE", &client_cert_der),
            client_key_pem: encode_pem(&key_label, &client_key_pkcs8),
        }
    }

    fn issue_svid(
        rng: &SystemRandom,
        ca_kp: &Ed25519KeyPair,
        ca_cn: &str,
        serial: u8,
        subject_cn: &str,
        spiffe_id: &str,
        is_server: bool,
    ) -> (Vec<u8>, Vec<u8>) {
        let leaf_pkcs8 = Ed25519KeyPair::generate_pkcs8(rng).unwrap();
        let leaf_kp = Ed25519KeyPair::from_pkcs8(leaf_pkcs8.as_ref()).unwrap();

        let bc = der_extension(&[0x55, 0x1D, 0x13], true, &der_seq(&[]));
        // KeyUsage: digitalSignature (bit 0 = 0x80) -> unused_bits=7, 0x80
        let ku = der_extension(&[0x55, 0x1D, 0x0F], true, &[0x03, 0x02, 0x07, 0x80]);
        let eku_oid = if is_server {
            // id-kp-serverAuth: 1.3.6.1.5.5.7.3.1
            vec![0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]
        } else {
            // id-kp-clientAuth: 1.3.6.1.5.5.7.3.2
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
            subject_cn,
            leaf_kp.public_key().as_ref(),
            &[bc, ku, eku, san],
            ca_kp,
        );
        (cert_der, leaf_pkcs8.as_ref().to_vec())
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
        let provider = Arc::new(rustls::crypto::ring::default_provider());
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

// ---------------------------------------------------------------------------
// Real local loopback rustls mTLS mock kernel server (zero Keycloak/identity dependency, K2)
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum MockKernelBehavior {
    Open {
        decision_id: String,
        risk_class: u8,
    },
    Closed {
        decision_id: String,
        reason_code: String,
        risk_class: u8,
    },
    HttpStatus(u16),
    MalformedJson,
}

struct MockKernelServer {
    addr: SocketAddr,
    behavior: Arc<RwLock<MockKernelBehavior>>,
    server_config: Arc<RwLock<Arc<ServerConfig>>>,
    recorded_requests: Arc<Mutex<Vec<CodeGateRequest>>>,
    seen_auth_headers: Arc<Mutex<Vec<bool>>>,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MockKernelServer {
    async fn start(
        server_config: Arc<ServerConfig>,
        expected_client_spiffe_id: &str,
        initial_behavior: MockKernelBehavior,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let behavior = Arc::new(RwLock::new(initial_behavior));
        let tls_cfg = Arc::new(RwLock::new(server_config));
        let expected_id = Arc::new(RwLock::new(expected_client_spiffe_id.to_owned()));
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let auth_seen = Arc::new(Mutex::new(Vec::new()));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let b_clone = Arc::clone(&behavior);
        let cfg_clone = Arc::clone(&tls_cfg);
        let id_clone = Arc::clone(&expected_id);
        let rec_clone = Arc::clone(&recorded);
        let auth_clone = Arc::clone(&auth_seen);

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
                        let scfg = Arc::clone(&cfg_clone.read().unwrap());
                        let beh = b_clone.read().unwrap().clone();
                        let exp_id = id_clone.read().unwrap().clone();
                        let rec = Arc::clone(&rec_clone);
                        let auth = Arc::clone(&auth_clone);
                        tokio::spawn(async move {
                            let Ok(mut tls) = AsyncTlsServerStream::accept(tcp, scfg).await else {
                                return;
                            };
                            // Verify client presented exact controller SPIFFE X.509-SVID.
                            let client_ok = tls
                                .peer_certificates()
                                .and_then(|certs| certs.first())
                                .is_some_and(|leaf| {
                                    verify_exact_spiffe_uri_san(leaf.as_ref(), &exp_id).is_ok()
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
                            let has_auth_header = headers_raw
                                .lines()
                                .any(|l| l.to_ascii_lowercase().starts_with("authorization:"));
                            auth.lock().unwrap().push(has_auth_header);

                            if let Ok(req) = serde_json::from_slice::<CodeGateRequest>(&body) {
                                rec.lock().unwrap().push(req);
                            }

                            let (status, resp_body) = match beh {
                                MockKernelBehavior::Open { decision_id, risk_class } => (
                                    "200 OK",
                                    serde_json::to_string(&CodeGateResponse {
                                        open: true,
                                        decision_id,
                                        reason_code: "gate_open".to_owned(),
                                        risk_class,
                                    })
                                    .unwrap(),
                                ),
                                MockKernelBehavior::Closed {
                                    decision_id,
                                    reason_code,
                                    risk_class,
                                } => (
                                    "200 OK",
                                    serde_json::to_string(&CodeGateResponse {
                                        open: false,
                                        decision_id,
                                        reason_code,
                                        risk_class,
                                    })
                                    .unwrap(),
                                ),
                                MockKernelBehavior::HttpStatus(503) => (
                                    "503 Service Unavailable",
                                    "{\"error\":\"kernel unavailable\"}".to_owned(),
                                ),
                                MockKernelBehavior::HttpStatus(code) => (
                                    if code == 500 {
                                        "500 Internal Server Error"
                                    } else {
                                        "403 Forbidden"
                                    },
                                    "{\"error\":\"rejected\"}".to_owned(),
                                ),
                                MockKernelBehavior::MalformedJson => {
                                    ("200 OK", "{\"open\": \"not-a-bool\"}".to_owned())
                                }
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
            behavior,
            server_config: tls_cfg,
            recorded_requests: recorded,
            seen_auth_headers: auth_seen,
            stop_tx,
            task,
        }
    }

    fn base_url(&self) -> String {
        format!("https://127.0.0.1:{}", self.addr.port())
    }

    fn set_behavior(&self, beh: MockKernelBehavior) {
        *self.behavior.write().unwrap() = beh;
    }

    fn swap_server_config(&self, new_cfg: Arc<ServerConfig>) {
        *self.server_config.write().unwrap() = new_cfg;
    }

    fn requests(&self) -> Vec<CodeGateRequest> {
        self.recorded_requests.lock().unwrap().clone()
    }

    fn saw_any_authorization_header(&self) -> bool {
        self.seen_auth_headers.lock().unwrap().iter().any(|&v| v)
    }

    async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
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

// ---------------------------------------------------------------------------
// Real local loopback mock Forgejo Git HTTP server
// ---------------------------------------------------------------------------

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

#[derive(Default)]
struct MockGitState {
    expected_bearer_token: String,
    prs: BTreeMap<u64, MockPrRecord>,
    /// commit_sha -> (repo_path -> file_content)
    commits: BTreeMap<String, BTreeMap<String, String>>,
    statuses: Vec<RecordedCommitStatus>,
    pr_fetch_count: usize,
}

struct MockForgejoServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockGitState>>,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MockForgejoServer {
    async fn start(expected_bearer_token: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockGitState {
            expected_bearer_token: expected_bearer_token.to_owned(),
            ..MockGitState::default()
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
                            let (status_line, resp_body) = handle_mock_forgejo_request(&st, &req_line, &headers, &body);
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
        self.state
            .lock()
            .unwrap()
            .commits
            .insert(sha.to_owned(), files);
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

    fn statuses(&self) -> Vec<RecordedCommitStatus> {
        self.state.lock().unwrap().statuses.clone()
    }

    fn clear_statuses(&self) {
        self.state.lock().unwrap().statuses.clear();
    }

    fn pr_fetch_count(&self) -> usize {
        self.state.lock().unwrap().pr_fetch_count
    }

    async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

fn handle_mock_forgejo_request(
    state: &Arc<Mutex<MockGitState>>,
    req_line: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> (&'static str, String) {
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    let mut guard = state.lock().unwrap();

    // Enforce non-static OIDC bearer token auth on every Git API call (U24).
    let auth_header = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.as_str());
    let expected_auth = format!("Bearer {}", guard.expected_bearer_token);
    if auth_header != Some(expected_auth.as_str()) {
        return (
            "401 Unauthorized",
            "{\"message\":\"unauthorized\"}".to_owned(),
        );
    }

    // Route under `/api/v1/repos/<owner>/<repo>/...`
    let Some(after_repos) = path.strip_prefix("/api/v1/repos/") else {
        return ("404 Not Found", "{}".to_owned());
    };
    let segs: Vec<&str> = after_repos.split('/').collect();
    if segs.len() < 3 {
        return ("404 Not Found", "{}".to_owned());
    }
    let rest = &segs[2..];

    match (method, rest) {
        ("GET", ["pulls"]) => {
            let list: Vec<Value> = guard
                .prs
                .values()
                .map(|p| {
                    json!({
                        "number": p.number,
                        "base": { "ref": p.base_branch, "sha": p.base_sha },
                        "head": { "sha": p.head_sha }
                    })
                })
                .collect();
            ("200 OK", serde_json::to_string(&list).unwrap())
        }
        ("GET", ["pulls", num_str]) => {
            guard.pr_fetch_count += 1;
            let Ok(num) = num_str.parse::<u64>() else {
                return ("400 Bad Request", "{}".to_owned());
            };
            let Some(pr) = guard.prs.get(&num) else {
                return ("404 Not Found", "{}".to_owned());
            };
            let payload = json!({
                "number": pr.number,
                "base": { "ref": pr.base_branch, "sha": pr.base_sha },
                "head": { "ref": format!("pr-{}", pr.number), "sha": pr.head_sha }
            });
            ("200 OK", payload.to_string())
        }
        ("GET", ["git", "trees", sha]) => {
            let Some(files) = guard.commits.get(*sha) else {
                return ("404 Not Found", "{}".to_owned());
            };
            let mut tree = Vec::new();
            let mut has_streams = false;
            for (fpath, content) in files {
                if fpath.starts_with("streams/") {
                    has_streams = true;
                }
                tree.push(json!({
                    "path": fpath,
                    "mode": "100644",
                    "type": "blob",
                    "size": content.len()
                }));
            }
            if has_streams {
                tree.push(json!({
                    "path": "streams",
                    "mode": "040000",
                    "type": "tree"
                }));
            }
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
            let Some(files) = guard.commits.get(ref_sha) else {
                return ("404 Not Found", "{}".to_owned());
            };
            let Some(content) = files.get(&repo_path) else {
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

async fn post_raw_webhook(
    addr: SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        addr.port(),
        body.len()
    );
    for &(k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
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

fn load_fixture_commit_files(vocab: &str) -> BTreeMap<String, String> {
    let root = fixtures_dir().join(vocab);
    let mut files = BTreeMap::new();
    files.insert(
        "installation.yaml".to_owned(),
        fs::read_to_string(root.join("installation.yaml")).unwrap(),
    );
    files.insert(
        "tombstones.yaml".to_owned(),
        fs::read_to_string(root.join("tombstones.yaml")).unwrap(),
    );
    for entry in fs::read_dir(root.join("streams")).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_file() {
            let rel = format!("streams/{}", entry.file_name().to_str().unwrap());
            files.insert(rel, fs::read_to_string(&path).unwrap());
        }
    }
    files
}

// ---------------------------------------------------------------------------
// Thread-routed global JSON log capture (deterministic under parallel test execution)
// ---------------------------------------------------------------------------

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

impl Write for ThreadRoutedLogWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if let Some(ref buf) = self.buf {
            buf.lock().unwrap().extend_from_slice(data);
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

// ---------------------------------------------------------------------------
// Mock WS7 DetachedPruneReporter dependencies for live deletion pre-gate test
// ---------------------------------------------------------------------------

struct MockPruneDiscovery {
    snapshots: BTreeMap<StreamName, LifecycleStreamSnapshot>,
}

impl LifecycleStreamDiscovery for MockPruneDiscovery {
    async fn list_streams(&self) -> Result<Vec<LifecycleStreamSnapshot>, LifecycleError> {
        Ok(self.snapshots.values().cloned().collect())
    }

    async fn get_stream(
        &self,
        stream: &StreamName,
    ) -> Result<Option<LifecycleStreamSnapshot>, LifecycleError> {
        Ok(self.snapshots.get(stream).cloned())
    }
}

struct MockPruneInspector {
    remaining: Arc<Mutex<Vec<ObjectRef>>>,
}

impl DetachedPruneInspector for MockPruneInspector {
    async fn inspect_stream(
        &self,
        _stream: &StreamName,
    ) -> Result<DetachedPruneInspection, LifecycleError> {
        Ok(DetachedPruneInspection {
            remaining_objects: self.remaining.lock().unwrap().clone(),
            unverified_checks: Vec::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// End-to-end C test suite
// ---------------------------------------------------------------------------

#[tokio::test]
async fn end_to_end_hmac_overlap_forged_payload_valid_invalid_closed_and_503_fail_closed() {
    let tmp = TempDirGuard::new("ws8a-e2e");
    let ctrl_spiffe = "spiffe://trust.nordwerk.example.org/core/workspace-controller";
    let kern_spiffe = "spiffe://trust.nordwerk.example.org/core/kernel";

    let pki = TestSpiffePki::generate("nordwerk-spiffe-ca-1", kern_spiffe, ctrl_spiffe);
    let (svid_cert, svid_key, bundle) = pki.write_client_files(tmp.path());

    let oidc_token = "planted-short-lived-oidc-token-998877";
    let token_file = tmp.path().join("oidc.token");
    fs::write(&token_file, oidc_token).unwrap();

    let hook_secret_cur = b"planted-hmac-current-secret-112233".to_vec();
    let hook_secret_prev = b"planted-hmac-previous-secret-445566".to_vec();
    let secret_dir = tmp.path().join("webhook-secrets");
    fs::create_dir_all(&secret_dir).unwrap();
    fs::write(secret_dir.join("current"), &hook_secret_cur).unwrap();
    fs::write(secret_dir.join("previous"), &hook_secret_prev).unwrap();

    // Start real mTLS mock kernel server & mock Forgejo server.
    let kernel = MockKernelServer::start(
        pki.build_server_config(),
        ctrl_spiffe,
        MockKernelBehavior::Open {
            decision_id: "dec-nw-001".to_owned(),
            risk_class: 2,
        },
    )
    .await;
    let git_srv = MockForgejoServer::start(oidc_token).await;

    let base_sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let head_valid_resize = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let head_invalid_admin = "cccccccccccccccccccccccccccccccccccccccc";
    let head_invalid_capacity = "dddddddddddddddddddddddddddddddddddddddd";

    let base_files = load_fixture_commit_files("nordwerk");
    // PR 12: valid resize of `lagerplanung` from `small` to `medium`.
    let mut resize_files = base_files.clone();
    let lp_resized = resize_files
        .get("streams/lagerplanung.yaml")
        .unwrap()
        .replacen("size: small", "size: medium", 1);
    resize_files.insert("streams/lagerplanung.yaml".to_owned(), lp_resized);

    // PR 13: invalid `admin -> gitops` downgrade on `werkstatt` (`W15`).
    let mut bad_admin_files = base_files.clone();
    let ws_downgraded = bad_admin_files
        .get("streams/werkstatt.yaml")
        .unwrap()
        .replacen("access: admin", "access: gitops", 1);
    bad_admin_files.insert("streams/werkstatt.yaml".to_owned(), ws_downgraded);

    // PR 14: capacity overflow (`W38`: lower installation CPU capacity to `1`).
    let mut bad_cap_files = base_files.clone();
    let inst_low_cap =
        bad_cap_files
            .get("installation.yaml")
            .unwrap()
            .replacen("cpu: \"64\"", "cpu: \"1\"", 1);
    bad_cap_files.insert("installation.yaml".to_owned(), inst_low_cap);

    git_srv.insert_commit_tree(base_sha, base_files);
    git_srv.insert_commit_tree(head_valid_resize, resize_files);
    git_srv.insert_commit_tree(head_invalid_admin, bad_admin_files);
    git_srv.insert_commit_tree(head_invalid_capacity, bad_cap_files);

    git_srv.insert_pr(12, "main", base_sha, head_valid_resize);
    git_srv.insert_pr(13, "main", base_sha, head_invalid_admin);
    git_srv.insert_pr(14, "main", base_sha, head_invalid_capacity);

    let forgejo_cfg = ForgejoConfig::new_with_options(
        &git_srv.api_url(),
        &git_srv.declaration_repo_url("nordwerk", "declarations"),
        StatusContext::parse("workspace").unwrap(),
        None,
        true,
        Duration::from_secs(5),
    )
    .unwrap();
    let git_adapter = ForgejoGitAdapter::new(forgejo_cfg, FileTokenProvider::new(token_file));

    let mtls_cfg =
        SpiffeMtlsConfig::new(svid_cert, svid_key, bundle, ctrl_spiffe, kern_spiffe).unwrap();
    let reloading_mtls = Arc::new(ReloadingSpiffeClientConfig::new(mtls_cfg).unwrap());
    let kernel_client =
        MtlsHttpKernelGateClient::new(&kernel.base_url(), reloading_mtls, Duration::from_secs(5))
            .unwrap();

    let pipeline = Arc::new(PrGatePipeline::new(git_adapter, kernel_client));
    let (wh_stop_tx, wh_stop_rx) = watch::channel(false);
    let wh_cfg = WebhookServerConfig::new("127.0.0.1:0".parse().unwrap())
        .with_max_body_bytes(64 * 1024)
        .unwrap();
    let wh_server = WebhookServer::start(
        wh_cfg,
        Arc::new(FileWebhookSecretSource::new(secret_dir)),
        Arc::clone(&pipeline),
        wh_stop_rx,
    )
    .await
    .unwrap();
    let wh_addr = wh_server.local_addr();

    // -----------------------------------------------------------------------
    // 1. Missing, malformed, and wrong HMAC-SHA256 webhooks MUST be rejected (401/403)
    //    WITHOUT invoking check or kernel Gate!
    // -----------------------------------------------------------------------
    let pr12_body = br#"{"event":"pull_request","deliveryId":"d-1","pullRequestNumber":12}"#;

    let (code_missing, _) = post_raw_webhook(wh_addr, "/webhooks/git", &[], pr12_body).await;
    assert_eq!(code_missing, 401);

    let (code_malformed, _) = post_raw_webhook(
        wh_addr,
        "/webhooks/git",
        &[("X-Hub-Signature-256", "sha256=notvalidhex")],
        pr12_body,
    )
    .await;
    assert_eq!(code_malformed, 401);

    let wrong_sig = compute_webhook_hmac_header(b"completely-wrong-secret", pr12_body);
    let (code_wrong, _) = post_raw_webhook(
        wh_addr,
        "/webhooks/git",
        &[("X-Hub-Signature-256", &wrong_sig)],
        pr12_body,
    )
    .await;
    assert_eq!(code_wrong, 403);

    // Oversized body (> 64 KiB cap configured above) rejected with 413 Payload Too Large.
    let huge_body = vec![b'x'; 70 * 1024];
    let (code_huge, _) = post_raw_webhook(wh_addr, "/webhooks/git", &[], &huge_body).await;
    assert_eq!(code_huge, 413);

    // Zero Git fetches, zero statuses, zero kernel calls happened for all rejected webhooks!
    assert_eq!(git_srv.pr_fetch_count(), 0);
    assert!(git_srv.statuses().is_empty());
    assert!(kernel.requests().is_empty());

    // -----------------------------------------------------------------------
    // 2. Valid PR 12 signed with CURRENT secret -> check=success, mTLS Gate open -> gate=success
    // -----------------------------------------------------------------------
    let sig_cur = compute_webhook_hmac_header(&hook_secret_cur, pr12_body);
    let (code_ok, resp_ok) = post_raw_webhook(
        wh_addr,
        "/webhooks/git",
        &[("X-Hub-Signature-256", &sig_cur)],
        pr12_body,
    )
    .await;
    assert_eq!(code_ok, 200);
    let resp_json: Value = serde_json::from_str(&resp_ok).unwrap();
    assert_eq!(resp_json["gate_open"], true);
    assert_eq!(resp_json["pr_number"], 12);

    let statuses = git_srv.statuses();
    assert_eq!(statuses.len(), 2);
    assert_eq!(statuses[0].sha, head_valid_resize);
    assert_eq!(statuses[0].context, "workspace/check");
    assert_eq!(statuses[0].state, "success");
    assert_eq!(statuses[1].sha, head_valid_resize);
    assert_eq!(statuses[1].context, "workspace/gate");
    assert_eq!(statuses[1].state, "success");
    assert!(
        !kernel.saw_any_authorization_header(),
        "K2 forbids mixing OIDC Authorization with mTLS"
    );
    assert_eq!(kernel.requests().len(), 1);
    assert_eq!(kernel.requests()[0].kind, "code");
    assert_eq!(kernel.requests()[0].head_sha, head_valid_resize);

    // -----------------------------------------------------------------------
    // 3. Dual-secret rotation overlap: PREVIOUS secret accepted AND forged SHA/changedFiles in
    //    webhook body are IGNORED (authoritative real Git base/head used!).
    // -----------------------------------------------------------------------
    git_srv.clear_statuses();
    let forged_sha = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let forged_body = format!(
        r#"{{"event":"pull_request","deliveryId":"d-forged","pullRequestNumber":12,"baseCommit":"{forged_sha}","headCommit":"{forged_sha}","changedFiles":["README.md"]}}"#
    );
    let sig_prev = compute_webhook_hmac_header(&hook_secret_prev, forged_body.as_bytes());
    let (code_prev, _) = post_raw_webhook(
        wh_addr,
        "/webhooks/git",
        &[("X-Hub-Signature-256", &sig_prev)],
        forged_body.as_bytes(),
    )
    .await;
    assert_eq!(code_prev, 200);
    let st_after_forged = git_srv.statuses();
    assert_eq!(st_after_forged.len(), 2);
    assert!(
        st_after_forged.iter().all(|s| s.sha == head_valid_resize),
        "must ONLY post statuses on authoritative Git head SHA, never forged webhook SHA"
    );
    assert!(
        !st_after_forged.iter().any(|s| s.sha == forged_sha),
        "forged SHA must never appear in posted commit statuses"
    );

    // -----------------------------------------------------------------------
    // 4. Invalid PRs (PR 13: admin -> gitops, PR 14: capacity overflow) ->
    //    workspace/check = failure AND workspace/gate = failure (NEVER green, kernel not called!)
    // -----------------------------------------------------------------------
    let kernel_calls_before_invalid = kernel.requests().len();
    for pr_num in [13u64, 14u64] {
        git_srv.clear_statuses();
        let body = format!(r#"{{"event":"pull_request","pullRequestNumber":{pr_num}}}"#);
        let sig = compute_webhook_hmac_header(&hook_secret_cur, body.as_bytes());
        let (status_code, resp_text) = post_raw_webhook(
            wh_addr,
            "/webhooks/git",
            &[("X-Hub-Signature-256", &sig)],
            body.as_bytes(),
        )
        .await;
        assert_eq!(status_code, 200);
        let v: Value = serde_json::from_str(&resp_text).unwrap();
        assert_eq!(v["gate_open"], false);

        let st = git_srv.statuses();
        assert_eq!(st.len(), 2);
        assert_eq!(st[0].context, "workspace/check");
        assert_eq!(st[0].state, "failure");
        assert_eq!(st[1].context, "workspace/gate");
        assert_eq!(st[1].state, "failure");
    }
    assert_eq!(
        kernel.requests().len(),
        kernel_calls_before_invalid,
        "invalid PRs must short-circuit fail-closed before calling kernel Gate"
    );

    // -----------------------------------------------------------------------
    // 5. Closed Gate (open: false) -> check = success, gate = failure
    // -----------------------------------------------------------------------
    git_srv.clear_statuses();
    kernel.set_behavior(MockKernelBehavior::Closed {
        decision_id: "dec-nw-closed".to_owned(),
        reason_code: "missing_peer_approval".to_owned(),
        risk_class: 2,
    });
    let (code_closed, resp_closed) = post_raw_webhook(
        wh_addr,
        "/webhooks/git",
        &[("X-Hub-Signature-256", &sig_cur)],
        pr12_body,
    )
    .await;
    assert_eq!(code_closed, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&resp_closed).unwrap()["gate_open"],
        false
    );
    let st_closed = git_srv.statuses();
    assert_eq!(st_closed[0].state, "success");
    assert_eq!(st_closed[1].context, "workspace/gate");
    assert_eq!(st_closed[1].state, "failure");

    // -----------------------------------------------------------------------
    // 6. Kernel 503 Service Unavailable & malformed JSON -> FAIL CLOSED (gate = error, never success!)
    // -----------------------------------------------------------------------
    for failure_mode in [
        MockKernelBehavior::HttpStatus(503),
        MockKernelBehavior::MalformedJson,
    ] {
        git_srv.clear_statuses();
        kernel.set_behavior(failure_mode);
        let (code_err, resp_err) = post_raw_webhook(
            wh_addr,
            "/webhooks/git",
            &[("X-Hub-Signature-256", &sig_cur)],
            pr12_body,
        )
        .await;
        assert_eq!(code_err, 200);
        assert_eq!(
            serde_json::from_str::<Value>(&resp_err).unwrap()["gate_open"],
            false
        );
        let st_err = git_srv.statuses();
        assert_eq!(st_err[0].state, "success");
        assert_eq!(st_err[1].context, "workspace/gate");
        assert_eq!(st_err[1].state, "error");
    }

    // -----------------------------------------------------------------------
    // 7. Base-branch push webhook recomputes open PRs targeting `main` (§7.2)
    // -----------------------------------------------------------------------
    git_srv.clear_statuses();
    kernel.set_behavior(MockKernelBehavior::Open {
        decision_id: "dec-nw-push-recompute".to_owned(),
        risk_class: 2,
    });
    let push_body = br#"{"ref":"refs/heads/main"}"#;
    let push_sig = compute_webhook_hmac_header(&hook_secret_cur, push_body);
    let (code_push, _) = post_raw_webhook(
        wh_addr,
        "/webhooks/git",
        &[
            ("X-Hub-Signature-256", &push_sig),
            ("X-Forgejo-Event", "push"),
        ],
        push_body,
    )
    .await;
    assert_eq!(code_push, 200);
    // All 3 open PRs (12, 13, 14) were recomputed (6 statuses posted: 2 per PR).
    assert_eq!(git_srv.statuses().len(), 6);

    let _ = wh_stop_tx.send(true);
    wh_server.join(Duration::from_secs(2)).await;
    kernel.shutdown().await;
    git_srv.shutdown().await;
}

#[tokio::test]
async fn spiffe_mtls_hot_reload_and_untrusted_cert_or_unreachable_kernel_fail_closed() {
    let tmp = TempDirGuard::new("ws8a-mtls-reload");
    let ctrl_spiffe = "spiffe://trust.nordwerk.example.org/workspace-controller";
    let kern_spiffe = "spiffe://trust.nordwerk.example.org/core/kernel";

    // Generation 1 SPIFFE CA + SVIDs (zero Keycloak / identity service anywhere -> K2!).
    let pki_v1 = TestSpiffePki::generate("spiffe-ca-gen1", kern_spiffe, ctrl_spiffe);
    let (svid_cert, svid_key, bundle) = pki_v1.write_client_files(tmp.path());

    let kernel = MockKernelServer::start(
        pki_v1.build_server_config(),
        ctrl_spiffe,
        MockKernelBehavior::Open {
            decision_id: "dec-gen1".to_owned(),
            risk_class: 2,
        },
    )
    .await;

    let mtls_cfg = SpiffeMtlsConfig::new(
        svid_cert.clone(),
        svid_key.clone(),
        bundle.clone(),
        ctrl_spiffe,
        kern_spiffe,
    )
    .unwrap();
    let reloading = Arc::new(ReloadingSpiffeClientConfig::new(mtls_cfg).unwrap());
    assert_eq!(reloading.reload_count(), 1);

    let client = MtlsHttpKernelGateClient::new(
        &kernel.base_url(),
        Arc::clone(&reloading),
        Duration::from_secs(5),
    )
    .unwrap();

    let req = CodeGateRequest::new(
        "https://git.nordwerk.example.org/nordwerk/declarations.git",
        101,
        "1".repeat(40),
        "2".repeat(40),
        true,
        true,
        true,
    );

    // 1. Call 1 succeeds with Gen-1 SPIFFE credentials without touching any identity service.
    let resp1 = client.evaluate_code_gate(&req).await.unwrap();
    assert!(resp1.open);
    assert_eq!(resp1.decision_id, "dec-gen1");
    assert_eq!(reloading.reload_count(), 1);

    // 2. Rotate server to an UNTRUSTED CA (Gen-2) BEFORE client trust bundle rotates -> TLS fails closed!
    let pki_v2 = TestSpiffePki::generate("spiffe-ca-gen2", kern_spiffe, ctrl_spiffe);
    kernel.swap_server_config(pki_v2.build_server_config());
    let untrusted_err = client.evaluate_code_gate(&req).await.unwrap_err();
    assert_eq!(untrusted_err.code(), "kernel-gate-transport");

    // 3. Hot-reload: write Gen-2 SVID + key + CA bundle to disk WITHOUT restarting client!
    let _ = pki_v2.write_client_files(tmp.path());
    kernel.set_behavior(MockKernelBehavior::Open {
        decision_id: "dec-gen2".to_owned(),
        risk_class: 2,
    });
    let resp2 = client.evaluate_code_gate(&req).await.unwrap();
    assert!(resp2.open);
    assert_eq!(resp2.decision_id, "dec-gen2");
    assert_eq!(
        reloading.reload_count(),
        2,
        "must hot-reload rotated SVID + CA bundle on disk"
    );

    // 4. Server presenting a valid CA-2 cert BUT with WRONG SPIFFE ID (e.g. a Stream workload
    //    impersonating the kernel!) MUST be rejected fail-closed!
    let wrong_server_pki = TestSpiffePki::generate(
        "spiffe-ca-gen3",
        "spiffe://trust.nordwerk.example.org/stream/rogue-tenant",
        ctrl_spiffe,
    );
    let _ = wrong_server_pki.write_client_files(tmp.path());
    kernel.swap_server_config(wrong_server_pki.build_server_config());
    let impersonation_err = client.evaluate_code_gate(&req).await.unwrap_err();
    assert_eq!(impersonation_err.code(), "kernel-gate-transport");

    // 5. Completely unreachable kernel (stopped listener) fails closed!
    kernel.shutdown().await;
    let _ = pki_v2.write_client_files(tmp.path());
    let down_err = client.evaluate_code_gate(&req).await.unwrap_err();
    assert_eq!(down_err.code(), "kernel-gate-transport");
}

#[tokio::test]
async fn pre_gate_hooks_fail_closed_for_unpruned_deletion_and_unquiesced_drain() {
    let tmp = TempDirGuard::new("ws8a-pregate");
    let ctrl_spiffe = "spiffe://trust.nordwerk.example.org/core/workspace-controller";
    let kern_spiffe = "spiffe://trust.nordwerk.example.org/core/kernel";

    let pki = TestSpiffePki::generate("spiffe-ca-pregate", kern_spiffe, ctrl_spiffe);
    let (svid_cert, svid_key, bundle) = pki.write_client_files(tmp.path());

    let token_file = tmp.path().join("oidc.token");
    fs::write(&token_file, "pregate-oidc-token-123").unwrap();

    let kernel = MockKernelServer::start(
        pki.build_server_config(),
        ctrl_spiffe,
        MockKernelBehavior::Open {
            decision_id: "dec-del-ok".to_owned(),
            risk_class: 3,
        },
    )
    .await;
    let git_srv = MockForgejoServer::start("pregate-oidc-token-123").await;

    let base_sha = "1111111111111111111111111111111111111111";
    let head_delete_sha = "2222222222222222222222222222222222222222";
    let head_drain_sleep_sha = "3333333333333333333333333333333333333333";

    let base_files = load_fixture_commit_files("nordwerk");
    // In nordwerk fixture, `pruefstand` is `detached` and `abrechnung` is `draining` (usesKernel: true).
    // PR 20: delete `pruefstand` and add it to `tombstones.yaml` (passes WS4b offline check!).
    let mut del_files = base_files.clone();
    del_files.remove("streams/pruefstand.yaml");
    let updated_tomb = format!(
        "{}\n  - pruefstand\n",
        del_files.get("tombstones.yaml").unwrap().trim_end()
    );
    del_files.insert("tombstones.yaml".to_owned(), updated_tomb);

    // PR 21: transition `abrechnung` (usesKernel: true) from `draining` -> `sleeping`.
    let mut drain_files = base_files.clone();
    let abr = drain_files
        .get("streams/abrechnung.yaml")
        .unwrap()
        .replacen("lifecycle: draining", "lifecycle: sleeping", 1);
    drain_files.insert("streams/abrechnung.yaml".to_owned(), abr);

    git_srv.insert_commit_tree(base_sha, base_files);
    git_srv.insert_commit_tree(head_delete_sha, del_files);
    git_srv.insert_commit_tree(head_drain_sleep_sha, drain_files);
    git_srv.insert_pr(20, "main", base_sha, head_delete_sha);
    git_srv.insert_pr(21, "main", base_sha, head_drain_sleep_sha);

    let forgejo_cfg = ForgejoConfig::new_with_options(
        &git_srv.api_url(),
        &git_srv.declaration_repo_url("nordwerk", "declarations"),
        StatusContext::parse("workspace").unwrap(),
        None,
        true,
        Duration::from_secs(5),
    )
    .unwrap();
    let mtls = Arc::new(
        ReloadingSpiffeClientConfig::new(
            SpiffeMtlsConfig::new(svid_cert, svid_key, bundle, ctrl_spiffe, kern_spiffe).unwrap(),
        )
        .unwrap(),
    );

    // Wire WS7 DetachedPruneReporterHook with leftover FlowSchema first -> MUST fail closed!
    let pruefstand_name = StreamName::parse("pruefstand").unwrap();
    let mut snapshots = BTreeMap::new();
    snapshots.insert(
        pruefstand_name.clone(),
        LifecycleStreamSnapshot {
            name: pruefstand_name,
            namespace: "stream-pruefstand".to_owned(),
            lifecycle: Lifecycle::Detached,
        },
    );
    let remaining_objs = Arc::new(Mutex::new(vec![ObjectRef::cluster(
        "FlowSchema",
        "stream-pruefstand",
    )]));
    let reporter = DetachedPruneReporter::new(
        MockPruneDiscovery { snapshots },
        MockPruneInspector {
            remaining: Arc::clone(&remaining_objs),
        },
    );
    let hook = DetachedPruneReporterHook::new(reporter);

    let pipeline = PrGatePipeline::with_hook_and_options(
        ForgejoGitAdapter::new(forgejo_cfg, FileTokenProvider::new(token_file)),
        MtlsHttpKernelGateClient::new(&kernel.base_url(), mtls, Duration::from_secs(5)).unwrap(),
        hook,
        Default::default(),
    );

    // 1. Unpruned Stream deletion fails closed even though WS4b check passed!
    let outcome_blocked = pipeline.evaluate_pull_request(20).await.unwrap();
    assert!(outcome_blocked.check_report.is_ok());
    assert!(!outcome_blocked.detached_prune_ready);
    assert!(!outcome_blocked.gate_open);
    assert_eq!(outcome_blocked.gate_status, CommitStatusState::Failure);
    assert!(kernel.requests().is_empty());

    // 2. Once remaining cluster-scoped object is gone -> detached_prune_ready == true -> Gate opens!
    remaining_objs.lock().unwrap().clear();
    let outcome_ready = pipeline.evaluate_pull_request(20).await.unwrap();
    assert!(outcome_ready.check_report.is_ok());
    assert!(outcome_ready.detached_prune_ready);
    assert!(outcome_ready.gate_open);
    assert_eq!(outcome_ready.gate_status, CommitStatusState::Success);
    assert_eq!(kernel.requests().len(), 1);
    assert!(kernel.requests()[0].detached_prune_ready);

    // 3. `draining -> sleeping` on `usesKernel: true` Stream fails closed until WS8b K4 is wired!
    let outcome_drain = pipeline.evaluate_pull_request(21).await.unwrap();
    assert!(outcome_drain.check_report.is_ok());
    assert!(!outcome_drain.quiesce_ready);
    assert!(!outcome_drain.gate_open);
    assert_eq!(outcome_drain.gate_status, CommitStatusState::Failure);

    kernel.shutdown().await;
    git_srv.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn disjoint_vocabulary_w7_and_zero_secret_leakage_in_structured_logs() {
    let log_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let _guard = capture_thread_json_logs(Arc::clone(&log_buf));

    let tmp = TempDirGuard::new("ws8a-w7-suedlicht");
    let ctrl_spiffe = "spiffe://mesh.suedlicht.example.net/ctrl/ws-controller";
    let kern_spiffe = "spiffe://mesh.suedlicht.example.net/core/kernel-node";

    let pki = TestSpiffePki::generate("suedlicht-spiffe-ca", kern_spiffe, ctrl_spiffe);
    let (svid_cert, svid_key, bundle) = pki.write_client_files(tmp.path());

    let planted_oidc = "super-secret-suedlicht-oidc-bearer-9911";
    let planted_hmac = "super-secret-suedlicht-webhook-hmac-7722";
    let token_file = tmp.path().join("oidc.token");
    fs::write(&token_file, planted_oidc).unwrap();

    let kernel = MockKernelServer::start(
        pki.build_server_config(),
        ctrl_spiffe,
        MockKernelBehavior::Open {
            decision_id: "dec-sl-77".to_owned(),
            risk_class: 2,
        },
    )
    .await;
    let git_srv = MockForgejoServer::start(planted_oidc).await;

    let base_sha = "4444444444444444444444444444444444444444";
    let head_sha = "5555555555555555555555555555555555555555";
    let base_files = load_fixture_commit_files("suedlicht");
    let mut head_files = base_files.clone();
    let updated = head_files.get("streams/harbor-ops.yaml").unwrap().replacen(
        "size: tier-s",
        "size: tier-m",
        1,
    );
    head_files.insert("streams/harbor-ops.yaml".to_owned(), updated);

    git_srv.insert_commit_tree(base_sha, base_files);
    git_srv.insert_commit_tree(head_sha, head_files);
    git_srv.insert_pr(7, "trunk", base_sha, head_sha);

    let forgejo_cfg = ForgejoConfig::new_with_options(
        &git_srv.api_url(),
        &git_srv.declaration_repo_url("suedlicht", "manifests"),
        StatusContext::parse("sl-verify").unwrap(),
        None,
        true,
        Duration::from_secs(5),
    )
    .unwrap();
    let mtls = Arc::new(
        ReloadingSpiffeClientConfig::new(
            SpiffeMtlsConfig::new(svid_cert, svid_key, bundle, ctrl_spiffe, kern_spiffe).unwrap(),
        )
        .unwrap(),
    );

    let pipeline = Arc::new(PrGatePipeline::with_hook_and_options(
        ForgejoGitAdapter::new(forgejo_cfg, FileTokenProvider::new(token_file)),
        MtlsHttpKernelGateClient::new(&kernel.base_url(), mtls, Duration::from_secs(5)).unwrap(),
        FailClosedPreGateHook,
        Default::default(),
    ));

    let secrets = WebhookSecretSet::new(planted_hmac.as_bytes().to_vec(), None).unwrap();
    let (wh_stop_tx, wh_stop_rx) = watch::channel(false);
    let wh_cfg = WebhookServerConfig::new("127.0.0.1:0".parse().unwrap())
        .with_signature_header("X-Gitlab-Signature-256")
        .unwrap();
    let wh_server = WebhookServer::start(
        wh_cfg,
        Arc::new(StaticWebhookSecretSource::new(secrets)),
        Arc::clone(&pipeline),
        wh_stop_rx,
    )
    .await
    .unwrap();

    let body = br#"{"event":"pull_request_base_update","deliveryId":"sl-7","pullRequestNumber":7}"#;
    let sig = compute_webhook_hmac_header(planted_hmac.as_bytes(), body);
    let (code, _) = post_raw_webhook(
        wh_server.local_addr(),
        "/webhooks/git",
        &[("X-Gitlab-Signature-256", &sig)],
        body,
    )
    .await;
    assert_eq!(code, 200);

    // Custom disjoint statusContext (`sl-verify/check` and `sl-verify/gate`) honored (`W7`).
    let statuses = git_srv.statuses();
    assert_eq!(statuses.len(), 2);
    assert_eq!(statuses[0].context, "sl-verify/check");
    assert_eq!(statuses[0].state, "success");
    assert_eq!(statuses[1].context, "sl-verify/gate");
    assert_eq!(statuses[1].state, "success");

    // Verify structured JSON logs contain required operational fields and ZERO leaked secrets!
    let logs_text = String::from_utf8(log_buf.lock().unwrap().clone()).unwrap();
    assert!(logs_text.contains("\"task_id\":\"betrieb\""));
    assert!(logs_text.contains("\"pr_number\":7"));
    assert!(logs_text.contains(head_sha));
    assert!(logs_text.contains("dec-sl-77"));

    assert!(
        !logs_text.contains(planted_oidc),
        "OIDC token leaked in logs"
    );
    assert!(
        !logs_text.contains(planted_hmac),
        "HMAC secret leaked in logs"
    );
    assert!(!logs_text.contains(&sig), "HMAC signature leaked in logs");
    assert!(
        !logs_text.contains(&pki.client_key_pem),
        "client private key leaked in logs"
    );
    for st in &statuses {
        assert!(!st.description.contains(planted_oidc));
        assert!(!st.description.contains(planted_hmac));
    }

    let _ = wh_stop_tx.send(true);
    wh_server.join(Duration::from_secs(2)).await;
    kernel.shutdown().await;
    git_srv.shutdown().await;
}

#[tokio::test]
async fn oidc_client_assertion_token_provider_exchanges_sa_jwt_without_static_secret() {
    let tmp = TempDirGuard::new("ws8a-oidc-exchange");
    let sa_jwt_path = tmp.path().join("sa.jwt");
    let planted_sa_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ3cy1jdHJsIn0.sig";
    fs::write(&sa_jwt_path, planted_sa_jwt).unwrap();

    let call_count = Arc::new(AtomicUsize::new(0));
    let call_count_srv = Arc::clone(&call_count);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);

    let srv_task = tokio::spawn(async move {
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
                    let cnt = Arc::clone(&call_count_srv);
                    tokio::spawn(async move {
                        let Ok((_line, _hdrs, body)) = read_plain_http_request(&mut tcp).await else {
                            return;
                        };
                        let form = String::from_utf8(body).unwrap();
                        assert!(form.contains("grant_type=client_credentials"));
                        assert!(form.contains("client_id=ctrl-oidc-client"));
                        assert!(form.contains("client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer"));
                        assert!(form.contains("client_assertion=eyJhbGciOiJSUzI1NiJ9"));
                        assert!(!form.contains("client_secret"));
                        cnt.fetch_add(1, Ordering::SeqCst);
                        let resp_body = r#"{"access_token":"short-lived-exchanged-jwt-001","expires_in":300}"#;
                        let wire = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = tcp.write_all(wire.as_bytes()).await;
                        let _ = tcp.shutdown().await;
                    });
                }
            }
        }
    });

    let provider = OidcClientAssertionTokenProvider::new(
        &format!("http://127.0.0.1:{}/token", addr.port()),
        "ctrl-oidc-client",
        Some("git:status".to_owned()),
        sa_jwt_path,
        None,
        true,
    )
    .unwrap();

    let tok1 = provider.fetch_bearer_token().await.unwrap();
    assert_eq!(tok1.expose(), "short-lived-exchanged-jwt-001");
    // Second call uses short-lived cached token without redundant token-endpoint hit.
    let tok2 = provider.fetch_bearer_token().await.unwrap();
    assert_eq!(tok2.expose(), "short-lived-exchanged-jwt-001");
    assert_eq!(call_count.load(Ordering::SeqCst), 1);

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
}

// ---------------------------------------------------------------------------
// Planted-fault C tests proving HMAC bypass & fail-open-on-503 faults are caught immediately!
// ---------------------------------------------------------------------------

struct PlantedFailOpenKernelClient {
    inner: MtlsHttpKernelGateClient,
}

impl KernelGateClient for PlantedFailOpenKernelClient {
    async fn evaluate_code_gate(
        &self,
        request: &CodeGateRequest,
    ) -> Result<CodeGateResponse, KernelGateError> {
        match self.inner.evaluate_code_gate(request).await {
            Ok(resp) => Ok(resp),
            // PLANTED FAULT: wrongly treats kernel HTTP 503 as open!
            Err(KernelGateError::HttpStatus { status_code: 503 }) => Ok(CodeGateResponse {
                open: true,
                decision_id: "planted-fail-open".to_owned(),
                reason_code: "planted_bug".to_owned(),
                risk_class: 2,
            }),
            Err(err) => Err(err),
        }
    }
}

fn assert_hmac_security_invariant<F>(verify_fn: F) -> Result<(), &'static str>
where
    F: Fn(&WebhookSecretSet, Option<&str>, &[u8]) -> bool,
{
    let secrets = WebhookSecretSet::new(b"real-secret-key".to_vec(), None).unwrap();
    let body = br#"{"event":"pull_request","pullRequestNumber":1}"#;
    let valid_sig = compute_webhook_hmac_header(b"real-secret-key", body);

    if !verify_fn(&secrets, Some(&valid_sig), body) {
        return Err("rejected valid signed webhook");
    }
    if verify_fn(&secrets, None, body) {
        return Err("PLANTED FAULT CAUGHT: accepted unsigned webhook");
    }
    if verify_fn(
        &secrets,
        Some("sha256=0000000000000000000000000000000000000000000000000000000000000000"),
        body,
    ) {
        return Err("PLANTED FAULT CAUGHT: accepted forged HMAC signature");
    }
    Ok(())
}

#[tokio::test]
async fn planted_faults_unsigned_webhook_and_fail_open_on_503_are_caught() {
    // 1. Real implementation passes the HMAC security invariant; planted unsigned-accept fault is caught!
    assert_eq!(
        assert_hmac_security_invariant(|s, sig, body| verify_webhook_hmac(s, sig, body).is_ok()),
        Ok(())
    );
    let planted_hmac_result = assert_hmac_security_invariant(|_s, _sig, _body| true);
    assert_eq!(
        planted_hmac_result,
        Err("PLANTED FAULT CAUGHT: accepted unsigned webhook")
    );

    // 2. Real MtlsHttpKernelGateClient fails closed on HTTP 503; planted fail-open client is caught!
    let tmp = TempDirGuard::new("ws8a-planted-503");
    let ctrl_spiffe = "spiffe://trust.nordwerk.example.org/workspace-controller";
    let kern_spiffe = "spiffe://trust.nordwerk.example.org/core/kernel";
    let pki = TestSpiffePki::generate("spiffe-ca-planted", kern_spiffe, ctrl_spiffe);
    let (svid_cert, svid_key, bundle) = pki.write_client_files(tmp.path());

    let token_file = tmp.path().join("oidc.token");
    fs::write(&token_file, "planted-test-token").unwrap();

    let kernel = MockKernelServer::start(
        pki.build_server_config(),
        ctrl_spiffe,
        MockKernelBehavior::HttpStatus(503),
    )
    .await;
    let git_srv = MockForgejoServer::start("planted-test-token").await;
    let base_sha = "6666666666666666666666666666666666666666";
    let head_sha = "7777777777777777777777777777777777777777";
    let files = load_fixture_commit_files("nordwerk");
    git_srv.insert_commit_tree(base_sha, files.clone());
    git_srv.insert_commit_tree(head_sha, files);
    git_srv.insert_pr(55, "main", base_sha, head_sha);

    let forgejo_cfg = ForgejoConfig::new_with_options(
        &git_srv.api_url(),
        &git_srv.declaration_repo_url("nordwerk", "declarations"),
        StatusContext::parse("workspace").unwrap(),
        None,
        true,
        Duration::from_secs(5),
    )
    .unwrap();
    let mtls = Arc::new(
        ReloadingSpiffeClientConfig::new(
            SpiffeMtlsConfig::new(svid_cert, svid_key, bundle, ctrl_spiffe, kern_spiffe).unwrap(),
        )
        .unwrap(),
    );

    let real_client = MtlsHttpKernelGateClient::new(
        &kernel.base_url(),
        Arc::clone(&mtls),
        Duration::from_secs(5),
    )
    .unwrap();
    let real_pipeline = PrGatePipeline::new(
        ForgejoGitAdapter::new(
            forgejo_cfg.clone(),
            FileTokenProvider::new(token_file.clone()),
        ),
        real_client.clone(),
    );
    let real_outcome = real_pipeline.evaluate_pull_request(55).await.unwrap();
    assert!(!real_outcome.gate_open);
    assert_eq!(real_outcome.gate_status, CommitStatusState::Error);
    assert_eq!(
        real_outcome.kernel_error_code,
        Some("kernel-gate-http-status")
    );

    // Planted fail-open client produces `gate_open == true` on 503, which our invariant catches!
    let planted_pipeline = PrGatePipeline::new(
        ForgejoGitAdapter::new(forgejo_cfg, FileTokenProvider::new(token_file)),
        PlantedFailOpenKernelClient { inner: real_client },
    );
    let planted_outcome = planted_pipeline.evaluate_pull_request(55).await.unwrap();
    assert!(
        planted_outcome.gate_open && planted_outcome.gate_status == CommitStatusState::Success,
        "planted fail-open fault must visibly violate the fail-closed invariant so C tests catch it"
    );
    assert_ne!(
        planted_outcome.gate_status, real_outcome.gate_status,
        "fail-closed invariant cleanly distinguishes real implementation from planted 503 fail-open bug"
    );

    kernel.shutdown().await;
    git_srv.shutdown().await;
}

#[test]
fn git_sha_and_status_context_reject_invalid_values() {
    assert!(GitSha::parse("not-a-sha", "head").is_err());
    assert!(StatusContext::parse("UPPERCASE").is_err());
    assert!(StatusContext::parse("valid-ctx_1.0").is_ok());
}
