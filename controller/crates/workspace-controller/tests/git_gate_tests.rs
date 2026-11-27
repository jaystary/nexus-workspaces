//! Feature: WS8a
//!
//! Comprehensive offline `C` integration test suite for `WS8a`:
//! Git webhook HMAC-SHA256 listener, Forgejo Git adapter, file-reloading SPIFFE X.509 mTLS
//! kernel Gate client (`POST /v1/gate`, `kind: "code"`), and fail-closed commit-status pipeline.
//!
//! Spins up real local loopback servers with zero external binaries or network access:
//! - Real `rustls` + `aws-lc-rs` TLS 1.3 mTLS mock kernel server (verifying client SPIFFE X.509-SVID
//!   against dynamically generated Ed25519 SPIFFE CA, zero Keycloak/identity-service dependency ->
//!   `K2`).
//! - Real local loopback mock Forgejo HTTP server (authoritative PR metadata, non-recursive Git
//!   trees, blob-SHA dedup, raw files, pagination, and commit-status recording authenticated by
//!   short-lived projected JWT bearer tokens -> `U24`).
//! - Real `WebhookServer` HTTP listener verifying constant-time dual-secret HMAC-SHA256 before
//!   parsing JSON and rejecting HTTP request-smuggling vectors.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test helpers, fixtures, and assertions"
)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread::{self, ThreadId};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    AsyncTlsServerStream, CellKeyEntry, CellKeyKind, CellKeyList, CodeChangeBody, CodeGateRequest,
    CodeGateResponse, FailClosedPreGateHook, GateRuleResult, KernelGateClient, KernelGateError,
    LivePreGateHook, MtlsError, MtlsHttpKernelGateClient, PrGatePipeline, QuiescePreGateVerifier,
    ReloadingSpiffeClientConfig, SpiffeMtlsConfig, verify_exact_spiffe_uri_san,
};
use workspace_controller::git::{
    CommitStatusState, FileTokenProvider, FileWebhookSecretSource, ForgejoConfig,
    ForgejoGitAdapter, GitSha, GitTokenFileProvider, OidcClientAssertionTokenProvider,
    StaticWebhookSecretSource, StatusContext, TokenProvider, WebhookSecretSet, WebhookServer,
    WebhookServerConfig, compute_webhook_hmac_header, validate_short_lived_jwt,
    verify_webhook_hmac,
};
use workspace_controller::kernel_transport::encode_lowercase_hex;
use workspace_controller::lifecycle::{
    DetachedPruneInspection, DetachedPruneInspector, DetachedPruneReporter, LifecycleError,
    LifecycleStreamDiscovery, LifecycleStreamSnapshot, ObjectRef,
};
use workspace_controller::logging::build_json_subscriber;
use workspace_controller::quiesce::{
    KernelQuiesceClient, OpenHoldRef, OpenTimerRef, QuiesceAck, QuiesceError, StreamOpenStatus,
};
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

/// Builds a synthetic 3-segment short-lived JWT (`iat = now`, `exp = iat + ttl_secs`) for U24 tests.
fn make_short_lived_test_jwt(sub: &str, ttl_secs: u64, tag: &str) -> String {
    let hdr = base64url_encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let iat = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let exp = iat + ttl_secs;
    let payload_json = format!(r#"{{"sub":"{sub}","iat":{iat},"exp":{exp},"jti":"{tag}"}}"#);
    let payload = base64url_encode(payload_json.as_bytes());
    let sig = base64url_encode(format!("synthetic-sig-{tag}").as_bytes());
    format!("{hdr}.{payload}.{sig}")
}

/// Builds a synthetic 3-segment JWT with custom JSON claims (for M5 unit tests).
fn make_test_jwt_with_claims(claims: &Value, tag: &str) -> String {
    let hdr = base64url_encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let payload = base64url_encode(serde_json::to_string(claims).unwrap().as_bytes());
    let sig = base64url_encode(format!("synthetic-sig-{tag}").as_bytes());
    format!("{hdr}.{payload}.{sig}")
}

/// Decodes a JWT payload's base64url JSON claims in-memory (without logging any raw token).
fn decode_jwt_payload_claims(jwt: &str) -> Value {
    let payload_b64 = jwt
        .split('.')
        .nth(1)
        .expect("JWT must have payload segment");
    let trimmed = payload_b64.trim_end_matches('=');
    let mut out = Vec::with_capacity(trimmed.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in trimmed.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            other => panic!("unexpected base64url byte {other}"),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buf >> bits) & 0xff).unwrap());
        }
    }
    serde_json::from_slice(&out).expect("JWT payload must be valid JSON")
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
    der_seq(&[der_oid(&[0x2B, 0x65, 0x70])])
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    let attr = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0C, cn.as_bytes())]);
    let rdn = der_tlv(0x31, &attr);
    der_seq(&[rdn])
}

fn der_validity() -> Vec<u8> {
    der_seq(&[
        der_tlv(0x17, concat!("200101", "000000Z").as_bytes()),
        der_tlv(0x17, concat!("350101", "000000Z").as_bytes()),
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
    Hang(Duration),
}

struct MockKernelServer {
    addr: SocketAddr,
    behavior: Arc<RwLock<MockKernelBehavior>>,
    server_config: Arc<RwLock<Arc<ServerConfig>>>,
    key_list: Arc<CellKeyList>,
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
        let rng = SystemRandom::new();
        let pkcs8 = Arc::new(
            Ed25519KeyPair::generate_pkcs8(&rng)
                .unwrap()
                .as_ref()
                .to_vec(),
        );
        let kp_init = Ed25519KeyPair::from_pkcs8(&pkcs8).unwrap();
        let pub_arr: [u8; 32] = kp_init.public_key().as_ref().try_into().unwrap();
        let key_list = Arc::new(
            CellKeyList::from_entries(vec![
                CellKeyEntry::new(
                    "mock-gate-1",
                    pub_arr,
                    BTreeSet::from([CellKeyKind::Gate]),
                    0,
                    None,
                )
                .unwrap(),
            ])
            .unwrap(),
        );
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
        let pkcs8_clone = Arc::clone(&pkcs8);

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
                        let key_bytes = Arc::clone(&pkcs8_clone);
                        tokio::spawn(async move {
                            let Ok(mut tls) = AsyncTlsServerStream::accept(tcp, scfg).await else {
                                return;
                            };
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

                            let parsed_req = serde_json::from_slice::<CodeGateRequest>(&body).ok();
                            if let Some(ref req) = parsed_req {
                                rec.lock().unwrap().push(req.clone());
                            }

                            if let MockKernelBehavior::Hang(delay) = beh {
                                tokio::time::sleep(delay).await;
                                tls.shutdown().await;
                                return;
                            }

                            let sign_receipt = |seed: &str, open: bool, risk_class: u8, results: Vec<GateRuleResult>, seq: u64| {
                                let key = parsed_req
                                    .as_ref()
                                    .and_then(|r| r.canonical_request_key(&exp_id).ok())
                                    .unwrap_or_else(|| format!("sha256:{}", "a".repeat(64)));
                                let d = digest::digest(&digest::SHA256, format!("{seed}:{key}:{seq}").as_bytes());
                                let kp = Ed25519KeyPair::from_pkcs8(&key_bytes).unwrap();
                                let sig = kp.sign(d.as_ref());
                                serde_json::to_string(&CodeGateResponse {
                                    open,
                                    class: risk_class,
                                    results,
                                    chain: "evidenz/mock".to_owned(),
                                    chain_seq: seq,
                                    key,
                                    digest: format!("sha256:{}", encode_lowercase_hex(d.as_ref())),
                                    sig: encode_lowercase_hex(sig.as_ref()),
                                })
                                .unwrap()
                            };

                            let (status, resp_body) = match beh {
                                MockKernelBehavior::Open {
                                    decision_id,
                                    risk_class,
                                } => (
                                    "200 OK",
                                    sign_receipt(
                                        &decision_id,
                                        true,
                                        risk_class,
                                        vec![GateRuleResult {
                                            rule: "code".to_owned(),
                                            outcome: "erfuellt".to_owned(),
                                            message: String::new(),
                                        }],
                                        1,
                                    ),
                                ),
                                MockKernelBehavior::Closed {
                                    decision_id,
                                    reason_code,
                                    risk_class,
                                } => (
                                    "200 OK",
                                    sign_receipt(
                                        &decision_id,
                                        false,
                                        risk_class,
                                        vec![GateRuleResult {
                                            rule: "code".to_owned(),
                                            outcome: "verletzt".to_owned(),
                                            message: reason_code,
                                        }],
                                        2,
                                    ),
                                ),
                                MockKernelBehavior::HttpStatus(503) => (
                                    "503 Service Unavailable",
                                    "{\"code\":\"signer-unavailable\",\"class\":\"unavailable\"}"
                                        .to_owned(),
                                ),
                                MockKernelBehavior::HttpStatus(code) => (
                                    if code == 500 {
                                        "500 Internal Server Error"
                                    } else {
                                        "403 Forbidden"
                                    },
                                    if code == 500 {
                                        "{\"error\":\"internal\"}".to_owned()
                                    } else {
                                        "{\"refused\":\"gate-denied\"}".to_owned()
                                    },
                                ),
                                MockKernelBehavior::MalformedJson => {
                                    ("200 OK", "{\"open\": \"not-a-bool\"}".to_owned())
                                }
                                MockKernelBehavior::Hang(_) => ("503 Service Unavailable", "{}".to_owned()),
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
            key_list,
            recorded_requests: recorded,
            seen_auth_headers: auth_seen,
            stop_tx,
            task,
        }
    }

    fn key_list(&self) -> Arc<CellKeyList> {
        Arc::clone(&self.key_list)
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
// Real local loopback mock Forgejo Git HTTP server (non-recursive trees, pagination, fault injection)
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
    merge_base: Option<String>,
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
struct MockGitState {
    expected_bearer_token: String,
    prs: BTreeMap<u64, MockPrRecord>,
    /// tree_sha (commit sha for root, or streams subtree sha) -> entries
    trees: BTreeMap<String, Vec<MockTreeEntry>>,
    /// commit_sha -> (repo_path -> raw_content)
    raw_files: BTreeMap<String, BTreeMap<String, String>>,
    statuses: Vec<RecordedCommitStatus>,
    pr_fetch_count: usize,
    raw_fetch_count: usize,
    tree_fault_status: Option<u16>,
    tree_truncated: bool,
    pulls_page_size: usize,
    /// Optional hook mutating `base_sha` of a PR after the Nth metadata read (for H1 race test).
    mutate_pr_base_after_reads: Option<(u64, usize, String)>,
    /// Board issues by number (`SPEC.md` §4.3); an absent number answers 404.
    issues: BTreeMap<u64, Value>,
    /// Paths of every board issue read, in order (counts reads, shows the board repository).
    issue_reads: Vec<String>,
    /// Injected HTTP status for every board issue read.
    issue_fault_status: Option<u16>,
    /// When set, board issue reads never answer (client timeout).
    issue_hang: bool,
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
        // Every fixture board item (1..=40) is an open task unless a test says otherwise.
        let issues = (1..=40)
            .map(|n| (n, mock_issue("open", &["kind/task"], false)))
            .collect();
        let state = Arc::new(Mutex::new(MockGitState {
            expected_bearer_token: expected_bearer_token.to_owned(),
            pulls_page_size: 50,
            issues,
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
                            if req_line.contains("/issues/") && st.lock().unwrap().issue_hang {
                                tokio::time::sleep(Duration::from_secs(30)).await;
                                return;
                            }
                            let (status_line, resp_body) =
                                handle_mock_forgejo_request(&st, &req_line, &headers, &body);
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

    /// Inserts a regular declaration commit tree as two non-recursive Git trees (root + `streams`)
    /// with content-addressed blob SHAs (enabling M5 deduplication tests).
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

    fn add_special_stream_entry(&self, commit_sha: &str, entry: MockTreeEntry) {
        let mut guard = self.state.lock().unwrap();
        let streams_sha = guard
            .trees
            .get(commit_sha)
            .unwrap()
            .iter()
            .find(|e| e.path == "streams")
            .unwrap()
            .sha
            .clone();
        guard.trees.get_mut(&streams_sha).unwrap().push(entry);
    }

    fn add_special_root_entry(&self, commit_sha: &str, entry: MockTreeEntry) {
        let mut guard = self.state.lock().unwrap();
        guard.trees.get_mut(commit_sha).unwrap().push(entry);
    }

    fn insert_pr(&self, number: u64, base_branch: &str, base_sha: &str, head_sha: &str) {
        self.insert_pr_with_merge_base(number, base_branch, base_sha, head_sha, Some(base_sha));
    }

    fn insert_pr_with_merge_base(
        &self,
        number: u64,
        base_branch: &str,
        base_sha: &str,
        head_sha: &str,
        merge_base: Option<&str>,
    ) {
        self.state.lock().unwrap().prs.insert(
            number,
            MockPrRecord {
                number,
                base_branch: base_branch.to_owned(),
                base_sha: base_sha.to_owned(),
                head_sha: head_sha.to_owned(),
                merge_base: merge_base.map(str::to_owned),
            },
        );
    }

    fn set_tree_fault(&self, status: Option<u16>) {
        self.state.lock().unwrap().tree_fault_status = status;
    }

    fn set_tree_truncated(&self, truncated: bool) {
        self.state.lock().unwrap().tree_truncated = truncated;
    }

    fn set_pulls_page_size(&self, size: usize) {
        self.state.lock().unwrap().pulls_page_size = size;
    }

    fn set_mutate_pr_base_after_reads(&self, pr_number: u64, after_reads: usize, new_base: &str) {
        self.state.lock().unwrap().mutate_pr_base_after_reads =
            Some((pr_number, after_reads, new_base.to_owned()));
    }

    fn set_issue(&self, number: u64, issue: Option<Value>) {
        let mut guard = self.state.lock().unwrap();
        match issue {
            Some(v) => guard.issues.insert(number, v),
            None => guard.issues.remove(&number),
        };
    }

    fn set_issue_fault(&self, status: Option<u16>) {
        self.state.lock().unwrap().issue_fault_status = status;
    }

    fn set_issue_hang(&self, hang: bool) {
        self.state.lock().unwrap().issue_hang = hang;
    }

    fn issue_reads(&self) -> Vec<String> {
        self.state.lock().unwrap().issue_reads.clone()
    }

    fn statuses(&self) -> Vec<RecordedCommitStatus> {
        self.state.lock().unwrap().statuses.clone()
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

    fn clear_statuses(&self) {
        self.state.lock().unwrap().statuses.clear();
    }

    fn pr_fetch_count(&self) -> usize {
        self.state.lock().unwrap().pr_fetch_count
    }

    fn raw_fetch_count(&self) -> usize {
        self.state.lock().unwrap().raw_fetch_count
    }

    fn reset_raw_fetch_count(&self) {
        self.state.lock().unwrap().raw_fetch_count = 0;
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
            let page = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("page="))
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(1)
                .max(1);
            let page_size = guard.pulls_page_size.max(1);
            let all: Vec<MockPrRecord> = guard.prs.values().cloned().collect();
            let start = (page - 1).saturating_mul(page_size);
            let slice = if start >= all.len() {
                &[][..]
            } else {
                &all[start..(start + page_size).min(all.len())]
            };
            let list: Vec<Value> = slice
                .iter()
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
            let fetch_cnt = guard.pr_fetch_count;
            if let Some((target_pr, threshold, new_base)) = guard.mutate_pr_base_after_reads.clone()
                && target_pr == num
                && fetch_cnt >= threshold
                && let Some(pr_mut) = guard.prs.get_mut(&num)
            {
                pr_mut.base_sha = new_base.clone();
                pr_mut.merge_base = Some(new_base);
            }
            let Some(pr) = guard.prs.get(&num) else {
                return ("404 Not Found", "{}".to_owned());
            };
            let payload = json!({
                "number": pr.number,
                "base": { "ref": pr.base_branch, "sha": pr.base_sha },
                "head": { "ref": format!("pr-{}", pr.number), "sha": pr.head_sha },
                "merge_base": pr.merge_base
            });
            ("200 OK", payload.to_string())
        }
        ("GET", ["issues", num_str]) => {
            guard.issue_reads.push(path.to_owned());
            if let Some(code) = guard.issue_fault_status {
                // 200 here is an answer without `state`, the body of no issue.
                let line = match code {
                    200 => "200 OK",
                    302 => "302 Found",
                    401 => "401 Unauthorized",
                    403 => "403 Forbidden",
                    _ => "503 Service Unavailable",
                };
                return (line, "{\"message\":\"injected issue fault\"}".to_owned());
            }
            match num_str
                .parse::<u64>()
                .ok()
                .and_then(|n| guard.issues.get(&n))
            {
                Some(issue) => ("200 OK", issue.to_string()),
                None => ("404 Not Found", "{}".to_owned()),
            }
        }
        ("GET", ["git", "trees", sha]) => {
            if let Some(code) = guard.tree_fault_status {
                let line = if code == 500 {
                    "500 Internal Server Error"
                } else {
                    "503 Service Unavailable"
                };
                return (line, "{\"message\":\"injected tree fault\"}".to_owned());
            }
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
                json!({ "tree": tree, "truncated": guard.tree_truncated }).to_string(),
            )
        }
        ("GET", ["raw", file_segs @ ..]) => {
            guard.raw_fetch_count += 1;
            let repo_path = file_segs.join("/");
            let ref_sha = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("ref="))
                .unwrap_or("");
            let Some(files) = guard.raw_files.get(ref_sha) else {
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

/// A Forgejo issue answer with only the fields the board rule reads (U28).
fn mock_issue(state: &str, labels: &[&str], pull_request: bool) -> Value {
    let labels: Vec<Value> = labels.iter().map(|l| json!({ "name": l })).collect();
    json!({
        "state": state,
        "labels": labels,
        "pull_request": if pull_request { json!({ "merged": false }) } else { Value::Null },
    })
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

async fn send_raw_bytes_http(addr: SocketAddr, raw_request: &[u8]) -> (u16, String) {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(raw_request).await.unwrap();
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

async fn post_raw_webhook(
    addr: SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        addr.port(),
        body.len()
    );
    for &(k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut bytes = req.into_bytes();
    bytes.extend_from_slice(body);
    send_raw_bytes_http(addr, &bytes).await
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

    let oidc_jwt = make_short_lived_test_jwt("nordwerk-ws-controller", 600, "e2e-998877");
    let token_file = tmp.path().join("oidc.token");
    fs::write(&token_file, &oidc_jwt).unwrap();

    let hook_secret_cur = b"planted-hmac-current-secret-112233".to_vec();
    let hook_secret_prev = b"planted-hmac-previous-secret-445566".to_vec();
    let secret_dir = tmp.path().join("webhook-secrets");
    fs::create_dir_all(&secret_dir).unwrap();
    fs::write(secret_dir.join("current"), &hook_secret_cur).unwrap();
    fs::write(secret_dir.join("previous"), &hook_secret_prev).unwrap();

    let kernel = MockKernelServer::start(
        pki.build_server_config(),
        ctrl_spiffe,
        MockKernelBehavior::Open {
            decision_id: "dec-nw-001".to_owned(),
            risk_class: 2,
        },
    )
    .await;
    let git_srv = MockForgejoServer::start(&oidc_jwt).await;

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
    let kernel_client = MtlsHttpKernelGateClient::new(
        &kernel.base_url(),
        reloading_mtls,
        kernel.key_list(),
        Duration::from_secs(5),
    )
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

    // 1. Missing, malformed, wrong HMAC-SHA256, and oversized webhooks rejected BEFORE check/Gate!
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

    let huge_body = vec![b'x'; 70 * 1024];
    let (code_huge, _) = post_raw_webhook(wh_addr, "/webhooks/git", &[], &huge_body).await;
    assert_eq!(code_huge, 413);

    assert_eq!(git_srv.pr_fetch_count(), 0);
    assert!(git_srv.statuses().is_empty());
    assert!(kernel.requests().is_empty());

    // 2. Valid PR 12 signed with CURRENT secret -> pending -> check=success -> gate=success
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
    assert_eq!(statuses.len(), 3);
    assert_eq!(statuses[0].context, "workspace/gate");
    assert_eq!(statuses[0].state, "pending");
    assert_eq!(statuses[1].context, "workspace/check");
    assert_eq!(statuses[1].state, "success");
    assert_eq!(statuses[2].context, "workspace/gate");
    assert_eq!(statuses[2].state, "success");
    assert!(!kernel.saw_any_authorization_header());
    assert_eq!(kernel.requests().len(), 1);
    assert_eq!(kernel.requests()[0].kind, "code");
    assert_eq!(kernel.requests()[0].factory, "nordwerk");
    assert_eq!(kernel.requests()[0].stream, "lagerplanung");
    assert_eq!(kernel.requests()[0].task, "betrieb/lagerplanung");
    assert_eq!(
        kernel.requests()[0].objects,
        vec!["streams/lagerplanung.yaml".to_owned()]
    );
    assert_eq!(
        kernel.requests()[0].body.repository,
        "nordwerk/declarations"
    );
    assert_eq!(kernel.requests()[0].body.pull_request, 12);
    assert_eq!(kernel.requests()[0].body.base_sha, base_sha);
    assert_eq!(kernel.requests()[0].body.head_sha, head_valid_resize);
    assert!(
        !serde_json::to_value(&kernel.requests()[0])
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("evidence"),
        "post-#140 CodeGateRequest must never emit request evidence"
    );
    // M5: 7 declaration files in base + 7 in head, 6 identical by blob SHA -> only 8 raw fetches!
    assert_eq!(
        git_srv.raw_fetch_count(),
        8,
        "blob-SHA deduplication must fetch unchanged files only once across base and head"
    );

    // 3. Dual-secret rotation overlap: PREVIOUS secret accepted AND forged SHA/changedFiles IGNORED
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
    assert!(st_after_forged.iter().all(|s| s.sha == head_valid_resize));
    assert!(!st_after_forged.iter().any(|s| s.sha == forged_sha));

    // 4. Invalid PRs (PR 13: admin -> gitops, PR 14: capacity overflow) -> check=failure, gate=failure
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
        assert_eq!(st.len(), 3);
        assert_eq!(st[0].state, "pending");
        assert_eq!(st[1].context, "workspace/check");
        assert_eq!(st[1].state, "failure");
        assert_eq!(st[2].context, "workspace/gate");
        assert_eq!(st[2].state, "failure");
    }
    assert_eq!(kernel.requests().len(), kernel_calls_before_invalid);

    // 5. Closed Gate (open: false) -> check=success, gate=failure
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
    assert_eq!(st_closed[1].state, "success");
    assert_eq!(st_closed[2].context, "workspace/gate");
    assert_eq!(st_closed[2].state, "failure");

    // 6. Kernel 503 & malformed JSON -> FAIL CLOSED (gate=error, never success!)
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
        assert_eq!(st_err[1].state, "success");
        assert_eq!(st_err[2].context, "workspace/gate");
        assert_eq!(st_err[2].state, "error");
    }

    // 7. Review/approval webhook triggers re-evaluation (M6)
    git_srv.clear_statuses();
    kernel.set_behavior(MockKernelBehavior::Open {
        decision_id: "dec-nw-approved".to_owned(),
        risk_class: 2,
    });
    let review_body = br#"{"action":"submitted","pull_request":{"number":12}}"#;
    let review_sig = compute_webhook_hmac_header(&hook_secret_cur, review_body);
    let (code_rev, _) = post_raw_webhook(
        wh_addr,
        "/webhooks/git",
        &[
            ("X-Hub-Signature-256", &review_sig),
            ("X-Forgejo-Event", "pull_request_review_approved"),
        ],
        review_body,
    )
    .await;
    assert_eq!(code_rev, 200);
    assert_eq!(
        git_srv
            .latest_status_for(head_valid_resize, "workspace/gate")
            .unwrap()
            .state,
        "success"
    );

    // 8. Base-branch push webhook recomputes open PRs across multiple pages (H3)
    git_srv.clear_statuses();
    git_srv.set_pulls_page_size(2); // Force 2 pages (2 + 1 PRs) below OPEN_PR_PAGE_LIMIT (50)!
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
    // All 3 open PRs across 2 pages were recomputed (3 statuses each = 9 statuses total).
    assert_eq!(git_srv.statuses().len(), 9);

    let _ = wh_stop_tx.send(true);
    wh_server.join(Duration::from_secs(2)).await;
    kernel.shutdown().await;
    git_srv.shutdown().await;
}

#[tokio::test]
async fn b1_stale_green_cleared_on_tree_500_and_h1_h2_race_and_outdated_branch_fail_closed() {
    let tmp = TempDirGuard::new("ws8a-b1-h1-h2");
    let ctrl_spiffe = "spiffe://trust.nordwerk.example.org/core/workspace-controller";
    let kern_spiffe = "spiffe://trust.nordwerk.example.org/core/kernel";

    let pki = TestSpiffePki::generate("nordwerk-spiffe-b1", kern_spiffe, ctrl_spiffe);
    let (svid_cert, svid_key, bundle) = pki.write_client_files(tmp.path());

    let oidc_jwt = make_short_lived_test_jwt("nordwerk-ws-controller", 600, "b1-test");
    let token_file = tmp.path().join("oidc.token");
    fs::write(&token_file, &oidc_jwt).unwrap();
    let hook_secret = b"b1-webhook-secret-999".to_vec();

    let kernel = MockKernelServer::start(
        pki.build_server_config(),
        ctrl_spiffe,
        MockKernelBehavior::Open {
            decision_id: "dec-b1-ok".to_owned(),
            risk_class: 2,
        },
    )
    .await;
    let git_srv = MockForgejoServer::start(&oidc_jwt).await;

    let base_sha = "1010101010101010101010101010101010101010";
    let head_sha = "2020202020202020202020202020202020202020";
    let old_merge_base = "3030303030303030303030303030303030303030";
    let moved_base_sha = "4040404040404040404040404040404040404040";

    let files = load_fixture_commit_files("nordwerk");
    git_srv.insert_commit_tree(base_sha, files.clone());
    git_srv.insert_commit_tree(head_sha, files);
    git_srv.insert_pr(30, "main", base_sha, head_sha);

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
    let pipeline = Arc::new(PrGatePipeline::new(
        ForgejoGitAdapter::new(forgejo_cfg, FileTokenProvider::new(token_file)),
        MtlsHttpKernelGateClient::new(
            &kernel.base_url(),
            mtls,
            kernel.key_list(),
            Duration::from_secs(5),
        )
        .unwrap(),
    ));

    let (wh_stop_tx, wh_stop_rx) = watch::channel(false);
    let wh_server = WebhookServer::start(
        WebhookServerConfig::new("127.0.0.1:0".parse().unwrap()),
        Arc::new(StaticWebhookSecretSource::new(
            WebhookSecretSet::new(hook_secret.clone(), None).unwrap(),
        )),
        Arc::clone(&pipeline),
        wh_stop_rx,
    )
    .await
    .unwrap();

    // Seed PR 30 with a green `workspace/gate = success`.
    let outcome_seed = pipeline.evaluate_pull_request(30).await.unwrap();
    assert!(outcome_seed.gate_open);
    assert_eq!(
        git_srv
            .latest_status_for(head_sha, "workspace/gate")
            .unwrap()
            .state,
        "success"
    );

    // B1: Make Git tree endpoint return HTTP 500, then trigger base-branch push webhook.
    // Final status on head_sha MUST NOT remain `success`, and push webhook MUST return 503!
    git_srv.set_tree_fault(Some(500));
    let push_body = br#"{"ref":"refs/heads/main"}"#;
    let push_sig = compute_webhook_hmac_header(&hook_secret, push_body);
    let (code_push_err, _) = post_raw_webhook(
        wh_server.local_addr(),
        "/webhooks/git",
        &[
            ("X-Hub-Signature-256", &push_sig),
            ("X-Forgejo-Event", "push"),
        ],
        push_body,
    )
    .await;
    assert_eq!(
        code_push_err, 503,
        "failed base-branch push recomputation must return 503"
    );
    let latest_after_500 = git_srv
        .latest_status_for(head_sha, "workspace/gate")
        .unwrap();
    assert_ne!(
        latest_after_500.state, "success",
        "stale green must NEVER survive a failed re-check (B1)"
    );
    assert_eq!(latest_after_500.state, "error");
    git_srv.set_tree_fault(None);

    // H2: Out-of-date PR branch (`merge_base != base.sha`) fails closed without calling kernel!
    git_srv.insert_pr_with_merge_base(31, "main", base_sha, head_sha, Some(old_merge_base));
    let reqs_before_h2 = kernel.requests().len();
    let out_h2 = pipeline.evaluate_pull_request(31).await.unwrap();
    assert!(!out_h2.gate_open);
    assert_eq!(out_h2.gate_status, CommitStatusState::Failure);
    assert_eq!(
        out_h2.check_report.findings[0].code,
        "pr-branch-out-of-date"
    );
    assert_eq!(kernel.requests().len(), reqs_before_h2);

    // H1: PR base SHA changes mid-evaluation -> pre-publish metadata re-check refuses `success`!
    let reads_now = git_srv.pr_fetch_count();
    git_srv.set_mutate_pr_base_after_reads(30, reads_now + 2, moved_base_sha);
    let out_race = pipeline.evaluate_pull_request(30).await.unwrap();
    assert!(!out_race.gate_open);
    assert_eq!(
        out_race.gate_status,
        CommitStatusState::Pending,
        "moved base SHA mid-evaluation must refuse to publish success (H1)"
    );
    assert_eq!(
        git_srv
            .latest_status_for(head_sha, "workspace/gate")
            .unwrap()
            .state,
        "pending"
    );

    let _ = wh_stop_tx.send(true);
    wh_server.join(Duration::from_secs(2)).await;
    kernel.shutdown().await;
    git_srv.shutdown().await;
}

#[tokio::test]
async fn m4_m8_adapter_tree_parity_rejects_symlinks_submodules_yml_dotfiles_subdirs_and_truncation()
{
    let tmp = TempDirGuard::new("ws8a-tree-parity");
    let ctrl_spiffe = "spiffe://trust.nordwerk.example.org/core/workspace-controller";
    let kern_spiffe = "spiffe://trust.nordwerk.example.org/core/kernel";

    let pki = TestSpiffePki::generate("spiffe-ca-parity", kern_spiffe, ctrl_spiffe);
    let (svid_cert, svid_key, bundle) = pki.write_client_files(tmp.path());

    let oidc_jwt = make_short_lived_test_jwt("nordwerk-ws-controller", 600, "parity");
    let token_file = tmp.path().join("oidc.token");
    fs::write(&token_file, &oidc_jwt).unwrap();

    let kernel = MockKernelServer::start(
        pki.build_server_config(),
        ctrl_spiffe,
        MockKernelBehavior::Open {
            decision_id: "dec-never-called".to_owned(),
            risk_class: 2,
        },
    )
    .await;
    let git_srv = MockForgejoServer::start(&oidc_jwt).await;

    let base_sha = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
    let base_files = load_fixture_commit_files("nordwerk");
    git_srv.insert_commit_tree(base_sha, base_files.clone());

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
    let pipeline = PrGatePipeline::new(
        ForgejoGitAdapter::new(forgejo_cfg, FileTokenProvider::new(token_file)),
        MtlsHttpKernelGateClient::new(
            &kernel.base_url(),
            mtls,
            kernel.key_list(),
            Duration::from_secs(5),
        )
        .unwrap(),
    );

    let dummy_sha = "f".repeat(40);
    let cases: Vec<(u64, &str, bool, MockTreeEntry, &str)> = vec![
        (
            41,
            "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1",
            false,
            MockTreeEntry {
                path: "evil-link.yaml".to_owned(),
                mode: "120000".to_owned(),
                entry_type: "blob".to_owned(),
                sha: dummy_sha.clone(),
                size: 10,
            },
            "declaration-symlink-forbidden",
        ),
        (
            42,
            "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
            false,
            MockTreeEntry {
                path: "submod.yaml".to_owned(),
                mode: "160000".to_owned(),
                entry_type: "commit".to_owned(),
                sha: dummy_sha.clone(),
                size: 0,
            },
            "unexpected-stream-entry",
        ),
        (
            43,
            "b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3",
            false,
            MockTreeEntry {
                path: ".hidden.yaml".to_owned(),
                mode: "100644".to_owned(),
                entry_type: "blob".to_owned(),
                sha: dummy_sha.clone(),
                size: 20,
            },
            "invalid-stream-filename",
        ),
        (
            44,
            "b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4",
            false,
            MockTreeEntry {
                path: "nested-dir".to_owned(),
                mode: "040000".to_owned(),
                entry_type: "tree".to_owned(),
                sha: dummy_sha.clone(),
                size: 0,
            },
            "unexpected-stream-entry",
        ),
        (
            45,
            "b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5",
            true,
            MockTreeEntry {
                path: "installation.yml".to_owned(),
                mode: "100644".to_owned(),
                entry_type: "blob".to_owned(),
                sha: dummy_sha,
                size: 10,
            },
            "unexpected-declaration-file",
        ),
    ];

    for (pr_num, head_sha, is_root, entry, expected_code) in cases {
        git_srv.insert_commit_tree(head_sha, base_files.clone());
        if is_root {
            git_srv.add_special_root_entry(head_sha, entry);
        } else {
            git_srv.add_special_stream_entry(head_sha, entry);
        }
        git_srv.insert_pr(pr_num, "main", base_sha, head_sha);
        let outcome = pipeline.evaluate_pull_request(pr_num).await.unwrap();
        assert!(!outcome.gate_open);
        assert_eq!(outcome.gate_status, CommitStatusState::Failure);
        assert!(
            outcome
                .check_report
                .findings
                .iter()
                .any(|f| f.code == expected_code),
            "PR {pr_num} expected finding `{expected_code}`, got {:?}",
            outcome.check_report.findings
        );
    }

    // Truncated Git tree listing MUST fail closed and post gate=error!
    git_srv.set_tree_truncated(true);
    let trunc_err = pipeline.evaluate_pull_request(41).await.unwrap_err();
    assert_eq!(trunc_err.code(), "git-malformed-response");
    assert_eq!(
        git_srv
            .latest_status_for("b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1", "workspace/gate")
            .unwrap()
            .state,
        "error"
    );
    git_srv.set_tree_truncated(false);

    assert!(kernel.requests().is_empty());
    kernel.shutdown().await;
    git_srv.shutdown().await;
}

#[tokio::test]
async fn m8_inbound_http_smuggling_and_chunked_bounds_rejected() {
    struct NoopHandler;
    impl workspace_controller::git::WebhookHandler for NoopHandler {
        async fn handle_trigger(
            &self,
            _t: workspace_controller::git::WebhookTrigger,
        ) -> workspace_controller::git::WebhookDispatchOutcome {
            workspace_controller::git::WebhookDispatchOutcome::ignored()
        }
    }

    let secrets = WebhookSecretSet::new(b"smuggle-test-secret".to_vec(), None).unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let cfg = WebhookServerConfig::new("127.0.0.1:0".parse().unwrap())
        .with_max_body_bytes(64)
        .unwrap();
    let server = WebhookServer::start(
        cfg,
        Arc::new(StaticWebhookSecretSource::new(secrets)),
        Arc::new(NoopHandler),
        stop_rx,
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    // 1. Both Transfer-Encoding: chunked and Content-Length -> 400 Bad Request
    let (c1, _) = send_raw_bytes_http(
        addr,
        b"POST /webhooks/git HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    )
    .await;
    assert_eq!(c1, 400);

    // 2. Conflicting duplicate Content-Length -> 400 Bad Request
    let (c2, _) = send_raw_bytes_http(
        addr,
        b"POST /webhooks/git HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n{}",
    )
    .await;
    assert_eq!(c2, 400);

    // 3. Space before colon in header name -> 400 Bad Request
    let (c3, _) = send_raw_bytes_http(
        addr,
        b"POST /webhooks/git HTTP/1.1\r\nHost: localhost\r\nContent-Length : 2\r\n\r\n{}",
    )
    .await;
    assert_eq!(c3, 400);

    // 4. Obsolete line-folding (obs-fold leading space) -> 400 Bad Request
    let (c4, _) = send_raw_bytes_http(
        addr,
        b"POST /webhooks/git HTTP/1.1\r\nHost: localhost\r\n X-Folded: bad\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await;
    assert_eq!(c4, 400);

    // 5. Leading `+` on Content-Length -> 400 Bad Request
    let (c5, _) = send_raw_bytes_http(
        addr,
        b"POST /webhooks/git HTTP/1.1\r\nHost: localhost\r\nContent-Length: +2\r\n\r\n{}",
    )
    .await;
    assert_eq!(c5, 400);

    // 6. Chunked body exceeding max_body_bytes (64) -> 413 Payload Too Large
    let big_chunk = "a".repeat(80);
    let chunked_big = format!(
        "POST /webhooks/git HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n50\r\n{big_chunk}\r\n0\r\n\r\n"
    );
    let (c6, _) = send_raw_bytes_http(addr, chunked_big.as_bytes()).await;
    assert_eq!(c6, 413);

    // 7. Missing CRLF after chunk payload -> 400 Bad Request
    let (c7, _) = send_raw_bytes_http(
        addr,
        b"POST /webhooks/git HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}XX0\r\n\r\n",
    )
    .await;
    assert_eq!(c7, 400);

    let _ = stop_tx.send(true);
    server.join(Duration::from_secs(2)).await;
}

#[tokio::test]
async fn spiffe_mtls_hot_reload_timeout_and_untrusted_cert_or_unreachable_kernel_fail_closed() {
    let tmp = TempDirGuard::new("ws8a-mtls-reload");
    let ctrl_spiffe = "spiffe://trust.nordwerk.example.org/workspace-controller";
    let kern_spiffe = "spiffe://trust.nordwerk.example.org/core/kernel";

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
        kernel.key_list(),
        Duration::from_millis(400),
    )
    .unwrap();

    let req = CodeGateRequest::new(
        "nordwerk",
        "lagerplanung",
        "betrieb/lagerplanung",
        vec!["streams/lagerplanung.yaml".to_owned()],
        CodeChangeBody {
            repository: "nordwerk/declarations".to_owned(),
            pull_request: 101,
            base_sha: "1".repeat(40),
            head_sha: "2".repeat(40),
        },
        1_795_496_810_479,
    );

    // 1. Call 1 succeeds with Gen-1 SPIFFE credentials without touching any identity service (K2).
    let expected_req_key = req.canonical_request_key(ctrl_spiffe).unwrap();
    let resp1 = client.evaluate_code_gate(&req).await.unwrap();
    assert!(resp1.open);
    assert_eq!(resp1.decision_id(), expected_req_key);
    assert_eq!(reloading.reload_count(), 1);

    // 2. Kernel hang exceeds client timeout -> typed Timeout error (fail closed!).
    kernel.set_behavior(MockKernelBehavior::Hang(Duration::from_secs(2)));
    let timeout_err = client.evaluate_code_gate(&req).await.unwrap_err();
    assert_eq!(timeout_err, KernelGateError::Timeout);
    kernel.set_behavior(MockKernelBehavior::Open {
        decision_id: "dec-gen2".to_owned(),
        risk_class: 2,
    });

    // 3. Rotate server to untrusted CA-2 BEFORE client trust bundle rotates -> TLS fails closed!
    let pki_v2 = TestSpiffePki::generate("spiffe-ca-gen2", kern_spiffe, ctrl_spiffe);
    kernel.swap_server_config(pki_v2.build_server_config());
    let untrusted_err = client.evaluate_code_gate(&req).await.unwrap_err();
    assert_eq!(untrusted_err.code(), "kernel-gate-transport");

    // 4. Hot-reload Gen-2 SVID + key + CA bundle on disk WITHOUT restarting client!
    let _ = pki_v2.write_client_files(tmp.path());
    let resp2 = client.evaluate_code_gate(&req).await.unwrap();
    assert!(resp2.open);
    assert_eq!(resp2.decision_id(), expected_req_key);
    assert_eq!(reloading.reload_count(), 2);

    // 5. Valid CA cert with WRONG server SPIFFE ID (Stream impersonating kernel) rejected!
    let wrong_server_pki = TestSpiffePki::generate(
        "spiffe-ca-gen3",
        "spiffe://trust.nordwerk.example.org/stream/rogue-tenant",
        ctrl_spiffe,
    );
    let _ = wrong_server_pki.write_client_files(tmp.path());
    kernel.swap_server_config(wrong_server_pki.build_server_config());
    let impersonation_err = client.evaluate_code_gate(&req).await.unwrap_err();
    assert_eq!(impersonation_err.code(), "kernel-gate-transport");

    // 6. Unreachable kernel fails closed!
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

    let jwt = make_short_lived_test_jwt("nordwerk-ws-controller", 600, "pregate");
    let token_file = tmp.path().join("oidc.token");
    fs::write(&token_file, &jwt).unwrap();

    let kernel = MockKernelServer::start(
        pki.build_server_config(),
        ctrl_spiffe,
        MockKernelBehavior::Open {
            decision_id: "dec-del-ok".to_owned(),
            risk_class: 3,
        },
    )
    .await;
    let git_srv = MockForgejoServer::start(&jwt).await;

    let base_sha = "1111111111111111111111111111111111111111";
    let head_delete_sha = "2222222222222222222222222222222222222222";
    let head_drain_sleep_sha = "3333333333333333333333333333333333333333";

    let base_files = load_fixture_commit_files("nordwerk");
    let mut del_files = base_files.clone();
    del_files.remove("streams/pruefstand.yaml");
    let updated_tomb = format!(
        "{}\n  - pruefstand\n",
        del_files.get("tombstones.yaml").unwrap().trim_end()
    );
    del_files.insert("tombstones.yaml".to_owned(), updated_tomb);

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
    let hook = LivePreGateHook::prune_only(reporter);

    let pipeline = PrGatePipeline::with_hook_and_options(
        ForgejoGitAdapter::new(forgejo_cfg, FileTokenProvider::new(token_file)),
        MtlsHttpKernelGateClient::new(
            &kernel.base_url(),
            mtls,
            kernel.key_list(),
            Duration::from_secs(5),
        )
        .unwrap(),
        hook,
        Default::default(),
    );

    let outcome_blocked = pipeline.evaluate_pull_request(20).await.unwrap();
    assert!(outcome_blocked.check_report.is_ok());
    assert!(!outcome_blocked.detached_prune_ready);
    assert!(!outcome_blocked.gate_open);
    assert_eq!(outcome_blocked.gate_status, CommitStatusState::Failure);
    assert!(kernel.requests().is_empty());

    remaining_objs.lock().unwrap().clear();
    let outcome_ready = pipeline.evaluate_pull_request(20).await.unwrap();
    assert!(outcome_ready.check_report.is_ok());
    assert!(outcome_ready.detached_prune_ready);
    assert!(outcome_ready.gate_open);
    assert_eq!(outcome_ready.gate_status, CommitStatusState::Success);
    assert_eq!(kernel.requests().len(), 1);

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

    let planted_oidc = make_short_lived_test_jwt("suedlicht-layer-ctrl", 600, "secret-oidc-9911");
    let planted_hmac = "super-secret-suedlicht-webhook-hmac-7722";
    let token_file = tmp.path().join("oidc.token");
    fs::write(&token_file, &planted_oidc).unwrap();

    let kernel = MockKernelServer::start(
        pki.build_server_config(),
        ctrl_spiffe,
        MockKernelBehavior::Open {
            decision_id: "dec-sl-77".to_owned(),
            risk_class: 2,
        },
    )
    .await;
    let git_srv = MockForgejoServer::start(&planted_oidc).await;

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
        MtlsHttpKernelGateClient::new(
            &kernel.base_url(),
            mtls,
            kernel.key_list(),
            Duration::from_secs(5),
        )
        .unwrap(),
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

    let statuses = git_srv.statuses();
    assert_eq!(statuses.len(), 3);
    assert_eq!(statuses[0].context, "sl-verify/gate");
    assert_eq!(statuses[0].state, "pending");
    assert_eq!(statuses[1].context, "sl-verify/check");
    assert_eq!(statuses[1].state, "success");
    assert_eq!(statuses[2].context, "sl-verify/gate");
    assert_eq!(statuses[2].state, "success");

    let logs_text = String::from_utf8(log_buf.lock().unwrap().clone()).unwrap();
    assert!(logs_text.contains("\"task_id\":\"betrieb\""));
    assert!(logs_text.contains("\"pr_number\":7"));
    assert!(logs_text.contains(head_sha));
    assert!(logs_text.contains("\"decision_id\":\"sha256:"));

    assert!(
        !logs_text.contains(&planted_oidc),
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
        assert!(!st.description.contains(&planted_oidc));
        assert!(!st.description.contains(planted_hmac));
    }

    let _ = wh_stop_tx.send(true);
    wh_server.join(Duration::from_secs(2)).await;
    kernel.shutdown().await;
    git_srv.shutdown().await;
}

#[tokio::test]
async fn oidc_client_assertion_token_provider_exchanges_sa_jwt_and_u24_rejects_static_pat() {
    let tmp = TempDirGuard::new("ws8a-oidc-exchange");

    // U24: FileTokenProvider MUST reject static non-JWT PATs and long-lived (>900s) JWTs!
    let pat_path = tmp.path().join("static.pat");
    fs::write(&pat_path, "0123456789abcdef0123456789abcdef01234567").unwrap();
    assert!(FileTokenProvider::new(pat_path).read_token_sync().is_err());

    let long_jwt = make_short_lived_test_jwt("ws-ctrl", 86_400, "too-long");
    assert!(validate_short_lived_jwt(&long_jwt).is_err());

    let valid_sa_jwt = make_short_lived_test_jwt("ws-ctrl", 600, "sa-assertion");
    assert!(validate_short_lived_jwt(&valid_sa_jwt).is_ok());

    let sa_jwt_path = tmp.path().join("sa.jwt");
    fs::write(&sa_jwt_path, &valid_sa_jwt).unwrap();

    let call_count = Arc::new(AtomicUsize::new(0));
    let call_count_srv = Arc::clone(&call_count);

    let expected_exchanged = make_short_lived_test_jwt("ctrl-oidc-client", 300, "oidc-exch-001");
    let expected_exchanged_srv = expected_exchanged.clone();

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
                    let exchanged = expected_exchanged_srv.clone();
                    tokio::spawn(async move {
                        let Ok((_line, _hdrs, body)) = read_plain_http_request(&mut tcp).await else {
                            return;
                        };
                        let form = String::from_utf8(body).unwrap();
                        assert!(form.contains("grant_type=client_credentials"));
                        assert!(form.contains("client_id=ctrl-oidc-client"));
                        assert!(form.contains("client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer"));
                        assert!(form.contains("client_assertion="));
                        assert!(!form.contains("client_secret"));
                        cnt.fetch_add(1, Ordering::SeqCst);
                        let resp_body = format!(r#"{{"access_token":"{exchanged}","expires_in":300}}"#);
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
    assert_eq!(tok1.expose(), &expected_exchanged);
    let tok2 = provider.fetch_bearer_token().await.unwrap();
    assert_eq!(tok2.expose(), &expected_exchanged);
    assert_eq!(call_count.load(Ordering::SeqCst), 1);

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
}

// ---------------------------------------------------------------------------
// Exhaustive fail-closed invariant & planted-fault C tests
// ---------------------------------------------------------------------------

struct FixedErrorKernelClient {
    error: KernelGateError,
}

impl KernelGateClient for FixedErrorKernelClient {
    async fn evaluate_code_gate(
        &self,
        _request: &CodeGateRequest,
    ) -> Result<CodeGateResponse, KernelGateError> {
        Err(self.error.clone())
    }

    async fn publish_blob(
        &self,
        _raw_bytes: &[u8],
    ) -> Result<workspace_controller::gate::PublishResponse, KernelGateError> {
        Err(self.error.clone())
    }

    async fn evaluate_authority_gate(
        &self,
        _request: &workspace_controller::gate::AuthorityGateRequest,
    ) -> Result<CodeGateResponse, KernelGateError> {
        Err(self.error.clone())
    }
}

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
            Err(
                KernelGateError::KernelFailure {
                    status_code: 503, ..
                }
                | KernelGateError::HttpStatus { status_code: 503 },
            ) => Ok(CodeGateResponse {
                open: true,
                class: 2,
                results: vec![GateRuleResult {
                    rule: "planted_bug".to_owned(),
                    outcome: "erfuellt".to_owned(),
                    message: String::new(),
                }],
                chain: "evidenz/mock".to_owned(),
                chain_seq: 1,
                key: "planted-fail-open".to_owned(),
                digest: format!("sha256:{}", "b".repeat(64)),
                sig: "c".repeat(128),
            }),
            Err(err) => Err(err),
        }
    }

    async fn publish_blob(
        &self,
        raw_bytes: &[u8],
    ) -> Result<workspace_controller::gate::PublishResponse, KernelGateError> {
        self.inner.publish_blob(raw_bytes).await
    }

    async fn evaluate_authority_gate(
        &self,
        request: &workspace_controller::gate::AuthorityGateRequest,
    ) -> Result<CodeGateResponse, KernelGateError> {
        self.inner.evaluate_authority_gate(request).await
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
async fn exhaustive_kernel_error_fail_closed_and_planted_faults_caught() {
    // 1. HMAC security invariant catches planted unsigned-webhook bypass.
    assert_eq!(
        assert_hmac_security_invariant(|s, sig, body| verify_webhook_hmac(s, sig, body).is_ok()),
        Ok(())
    );
    assert_eq!(
        assert_hmac_security_invariant(|_s, _sig, _body| true),
        Err("PLANTED FAULT CAUGHT: accepted unsigned webhook")
    );

    let tmp = TempDirGuard::new("ws8a-planted-503");
    let ctrl_spiffe = "spiffe://trust.nordwerk.example.org/workspace-controller";
    let kern_spiffe = "spiffe://trust.nordwerk.example.org/core/kernel";
    let pki = TestSpiffePki::generate("spiffe-ca-planted", kern_spiffe, ctrl_spiffe);
    let (svid_cert, svid_key, bundle) = pki.write_client_files(tmp.path());

    let jwt = make_short_lived_test_jwt("nordwerk-ws-controller", 600, "planted-503");
    let token_file = tmp.path().join("oidc.token");
    fs::write(&token_file, &jwt).unwrap();

    let kernel = MockKernelServer::start(
        pki.build_server_config(),
        ctrl_spiffe,
        MockKernelBehavior::HttpStatus(503),
    )
    .await;
    let git_srv = MockForgejoServer::start(&jwt).await;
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

    // 2. Exhaustively verify EVERY KernelGateError variant forces fail-closed (never Success)!
    let all_kernel_errors = vec![
        KernelGateError::InvalidConfig {
            field: "kind",
            reason: "bad",
        },
        KernelGateError::Mtls(MtlsError::TrustBundleEmpty),
        KernelGateError::Transport {
            detail: "connection refused",
        },
        KernelGateError::Timeout,
        KernelGateError::Refused {
            status_code: 403,
            refused: "gate-denied".to_owned(),
        },
        KernelGateError::KernelFailure {
            status_code: 503,
            code: "signer-unavailable".to_owned(),
            class: "unavailable".to_owned(),
        },
        KernelGateError::HttpStatus { status_code: 503 },
        KernelGateError::HttpStatus { status_code: 500 },
        KernelGateError::HttpStatus { status_code: 403 },
        KernelGateError::ResponseTooLarge { limit_bytes: 1024 },
        KernelGateError::MalformedResponse {
            reason: "truncated JSON",
        },
        KernelGateError::SignatureInvalid {
            reason: "bad Ed25519 signature",
        },
    ];
    for err in all_kernel_errors {
        git_srv.clear_statuses();
        let err_pipeline = PrGatePipeline::new(
            ForgejoGitAdapter::new(
                forgejo_cfg.clone(),
                FileTokenProvider::new(token_file.clone()),
            ),
            FixedErrorKernelClient { error: err.clone() },
        );
        let outcome = err_pipeline.evaluate_pull_request(55).await.unwrap();
        assert!(!outcome.gate_open, "error `{err}` must never open Gate");
        assert_ne!(
            outcome.gate_status,
            CommitStatusState::Success,
            "error `{err}` must never post Success"
        );
        assert_eq!(outcome.gate_status, CommitStatusState::Error);
    }

    // 3. Real mTLS client on HTTP 503 fails closed; planted fail-open wrapper violates the invariant!
    let real_client = MtlsHttpKernelGateClient::new(
        &kernel.base_url(),
        Arc::clone(&mtls),
        kernel.key_list(),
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
    assert_eq!(real_outcome.kernel_error_code, Some("kernel-gate-failure"));

    let planted_pipeline = PrGatePipeline::new(
        ForgejoGitAdapter::new(forgejo_cfg, FileTokenProvider::new(token_file)),
        PlantedFailOpenKernelClient { inner: real_client },
    );
    let planted_outcome = planted_pipeline.evaluate_pull_request(55).await.unwrap();
    assert_ne!(
        planted_outcome.gate_status, real_outcome.gate_status,
        "fail-closed invariant cleanly distinguishes real implementation from planted 503 bug"
    );

    git_srv.reset_raw_fetch_count();
    kernel.shutdown().await;
    git_srv.shutdown().await;
}

#[tokio::test]
async fn pipeline_routes_single_stream_installation_and_multi_stream_prs() {
    let tmp = TempDirGuard::new("ws8a-routing-matrix");
    let ctrl_spiffe = "spiffe://trust.nordwerk.example.org/core/workspace-controller";
    let kern_spiffe = "spiffe://trust.nordwerk.example.org/core/kernel";

    let pki = TestSpiffePki::generate("spiffe-ca-matrix", kern_spiffe, ctrl_spiffe);
    let (svid_cert, svid_key, bundle) = pki.write_client_files(tmp.path());

    let jwt = make_short_lived_test_jwt("nordwerk-ws-controller", 600, "matrix");
    let token_file = tmp.path().join("oidc.token");
    fs::write(&token_file, &jwt).unwrap();

    let kernel = MockKernelServer::start(
        pki.build_server_config(),
        ctrl_spiffe,
        MockKernelBehavior::Open {
            decision_id: "dec-matrix".to_owned(),
            risk_class: 3,
        },
    )
    .await;
    let git_srv = MockForgejoServer::start(&jwt).await;

    let base_sha = "1111111111111111111111111111111111111111";
    let head_single = "2222222222222222222222222222222222222222";
    let head_inst = "3333333333333333333333333333333333333333";
    let head_multi = "4444444444444444444444444444444444444444";

    let base_files = load_fixture_commit_files("nordwerk");

    let mut single_files = base_files.clone();
    let lp = single_files
        .get("streams/lagerplanung.yaml")
        .unwrap()
        .replacen("size: small", "size: medium", 1);
    single_files.insert("streams/lagerplanung.yaml".to_owned(), lp.clone());

    let mut inst_files = base_files.clone();
    let inst = inst_files.get("installation.yaml").unwrap().replacen(
        "modelTokensPerDay: 20000000",
        "modelTokensPerDay: 25000000",
        1,
    );
    inst_files.insert("installation.yaml".to_owned(), inst);

    let mut multi_files = base_files.clone();
    multi_files.insert("streams/lagerplanung.yaml".to_owned(), lp);
    let orig_ws = multi_files.get("streams/werkstatt.yaml").unwrap().clone();
    let ws = orig_ws.replacen("modelTokensPerDay: 500000", "modelTokensPerDay: 600000", 1);
    assert_ne!(ws, orig_ws);
    multi_files.insert("streams/werkstatt.yaml".to_owned(), ws);

    git_srv.insert_commit_tree(base_sha, base_files);
    git_srv.insert_commit_tree(head_single, single_files);
    git_srv.insert_commit_tree(head_inst, inst_files);
    git_srv.insert_commit_tree(head_multi, multi_files);

    git_srv.insert_pr(71, "main", base_sha, head_single);
    git_srv.insert_pr(72, "main", base_sha, head_inst);
    git_srv.insert_pr(73, "main", base_sha, head_multi);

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
    let pipeline = PrGatePipeline::new(
        ForgejoGitAdapter::new(forgejo_cfg, FileTokenProvider::new(token_file)),
        MtlsHttpKernelGateClient::new(
            &kernel.base_url(),
            mtls,
            kernel.key_list(),
            Duration::from_secs(5),
        )
        .unwrap(),
    );

    assert!(pipeline.evaluate_pull_request(71).await.unwrap().gate_open);
    assert!(pipeline.evaluate_pull_request(72).await.unwrap().gate_open);
    assert!(pipeline.evaluate_pull_request(73).await.unwrap().gate_open);

    let reqs = kernel.requests();
    assert_eq!(reqs.len(), 3);

    // 1. Single-Stream PR -> stream = <stream>, task = betrieb/<stream>
    assert_eq!(reqs[0].factory, "nordwerk");
    assert_eq!(reqs[0].stream, "lagerplanung");
    assert_eq!(reqs[0].task, "betrieb/lagerplanung");
    assert_eq!(
        reqs[0].objects,
        vec!["streams/lagerplanung.yaml".to_owned()]
    );
    assert_eq!(reqs[0].body.repository, "nordwerk/declarations");

    // 2. Installation-wide PR (`installation.yaml`) -> stream = installation.name, task = betrieb
    assert_eq!(reqs[1].factory, "nordwerk");
    assert_eq!(reqs[1].stream, "nordwerk-eu");
    assert_eq!(reqs[1].task, "betrieb");
    assert_eq!(reqs[1].objects, vec!["installation.yaml".to_owned()]);

    // 3. Multi-Stream PR -> stream = installation.name, task = betrieb, sorted objects
    assert_eq!(reqs[2].factory, "nordwerk");
    assert_eq!(reqs[2].stream, "nordwerk-eu");
    assert_eq!(reqs[2].task, "betrieb");
    assert_eq!(
        reqs[2].objects,
        vec![
            "streams/lagerplanung.yaml".to_owned(),
            "streams/werkstatt.yaml".to_owned(),
        ]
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

#[derive(Clone)]
struct MockQuiesceClient {
    response: Arc<Mutex<Result<StreamOpenStatus, QuiesceError>>>,
    calls: Arc<Mutex<Vec<(String, String)>>>,
}

impl MockQuiesceClient {
    fn new(initial: Result<StreamOpenStatus, QuiesceError>) -> Self {
        Self {
            response: Arc::new(Mutex::new(initial)),
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn set_response(&self, next: Result<StreamOpenStatus, QuiesceError>) {
        *self.response.lock().unwrap() = next;
    }

    fn calls(&self) -> Vec<(String, String)> {
        self.calls.lock().unwrap().clone()
    }
}

impl KernelQuiesceClient for MockQuiesceClient {
    async fn stream_open(
        &self,
        factory: &str,
        stream: &str,
    ) -> Result<StreamOpenStatus, QuiesceError> {
        self.calls
            .lock()
            .unwrap()
            .push((factory.to_owned(), stream.to_owned()));
        self.response.lock().unwrap().clone()
    }

    async fn stream_quiesce(
        &self,
        _factory: &str,
        _stream: &str,
    ) -> Result<QuiesceAck, QuiesceError> {
        Err(QuiesceError::KernelUnavailable {
            operation: "stream-quiesce",
            status_code: None,
        })
    }

    async fn stream_resume(
        &self,
        _factory: &str,
        _stream: &str,
    ) -> Result<QuiesceAck, QuiesceError> {
        Err(QuiesceError::KernelUnavailable {
            operation: "stream-resume",
            status_code: None,
        })
    }
}

#[tokio::test(flavor = "current_thread")]
async fn live_pre_gate_hook_enforces_ws8b_k4_stream_open_ws7_prune_and_bypasses_non_kernel() {
    let tmp = TempDirGuard::new("ws-int-1-live-pre-gate-hook");
    let ctrl_spiffe = "spiffe://trust.nordwerk.example.org/core/workspace-controller";
    let kern_spiffe = "spiffe://trust.nordwerk.example.org/core/kernel";

    let pki = TestSpiffePki::generate("nordwerk-ca-live-hook", kern_spiffe, ctrl_spiffe);
    let (svid_cert, svid_key, bundle) = pki.write_client_files(tmp.path());

    let oidc_token = make_short_lived_test_jwt("workspace-controller", 600, "live-hook-oidc");
    let token_file = tmp.path().join("oidc.token");
    fs::write(&token_file, &oidc_token).unwrap();

    let kernel = MockKernelServer::start(
        pki.build_server_config(),
        ctrl_spiffe,
        MockKernelBehavior::Open {
            decision_id: "dec-k4-01".to_owned(),
            risk_class: 2,
        },
    )
    .await;
    let git_srv = MockForgejoServer::start(&oidc_token).await;

    let base_files = load_fixture_commit_files("nordwerk");

    // PR 30: `usesKernel: true` Stream `lagerplanung` transitioning `draining -> sleeping`.
    let mut drain_base = base_files.clone();
    let lp_draining = drain_base
        .get("streams/lagerplanung.yaml")
        .unwrap()
        .replacen("lifecycle: active", "lifecycle: draining", 1);
    drain_base.insert("streams/lagerplanung.yaml".to_owned(), lp_draining);
    let mut drain_head = drain_base.clone();
    let lp_sleeping = drain_head
        .get("streams/lagerplanung.yaml")
        .unwrap()
        .replacen("lifecycle: draining", "lifecycle: sleeping", 1);
    drain_head.insert("streams/lagerplanung.yaml".to_owned(), lp_sleeping);
    let d_base = "1010101010101010101010101010101010101010";
    let d_head = "2020202020202020202020202020202020202020";
    git_srv.insert_commit_tree(d_base, drain_base);
    git_srv.insert_commit_tree(d_head, drain_head);
    git_srv.insert_pr(30, "main", d_base, d_head);

    // PR 31: `usesKernel: false` Stream `werkstatt` transitioning `draining -> sleeping`
    // (must bypass K4 `stream-open` with zero kernel calls).
    let mut non_kernel_base = base_files.clone();
    let ws_draining = non_kernel_base
        .get("streams/werkstatt.yaml")
        .unwrap()
        .replacen("lifecycle: sleeping", "lifecycle: draining", 1);
    non_kernel_base.insert("streams/werkstatt.yaml".to_owned(), ws_draining);
    let mut non_kernel_head = non_kernel_base.clone();
    let ws_sleeping = non_kernel_head
        .get("streams/werkstatt.yaml")
        .unwrap()
        .replacen("lifecycle: draining", "lifecycle: sleeping", 1);
    non_kernel_head.insert("streams/werkstatt.yaml".to_owned(), ws_sleeping);
    let nk_base = "3030303030303030303030303030303030303030";
    let nk_head = "4040404040404040404040404040404040404040";
    git_srv.insert_commit_tree(nk_base, non_kernel_base);
    git_srv.insert_commit_tree(nk_head, non_kernel_head);
    git_srv.insert_pr(31, "main", nk_base, nk_head);

    // PR 32: Deleting detached Stream `pruefstand` (exercises WS7 prune through same composite hook).
    let mut del_head = base_files.clone();
    del_head.remove("streams/pruefstand.yaml");
    let tomb = format!(
        "{}  - pruefstand\n",
        del_head.get("tombstones.yaml").unwrap()
    );
    del_head.insert("tombstones.yaml".to_owned(), tomb);
    let del_base = "5050505050505050505050505050505050505050";
    let del_head_sha = "6060606060606060606060606060606060606060";
    git_srv.insert_commit_tree(del_base, base_files);
    git_srv.insert_commit_tree(del_head_sha, del_head);
    git_srv.insert_pr(32, "main", del_base, del_head_sha);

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

    let pruefstand_name = StreamName::parse("pruefstand").unwrap();
    let snapshots = BTreeMap::from([(
        pruefstand_name.clone(),
        LifecycleStreamSnapshot {
            name: pruefstand_name,
            namespace: "stream-pruefstand".to_owned(),
            lifecycle: Lifecycle::Detached,
        },
    )]);
    let remaining_objs = Arc::new(Mutex::new(vec![ObjectRef::cluster(
        "FlowSchema",
        "workspace-syncer-pruefstand",
    )]));
    let reporter = DetachedPruneReporter::new(
        MockPruneDiscovery { snapshots },
        MockPruneInspector {
            remaining: Arc::clone(&remaining_objs),
        },
    );

    let mock_quiesce = MockQuiesceClient::new(Ok(StreamOpenStatus {
        quiesced: true,
        runs: vec!["run/acme/lagerplanung/r1".to_owned()],
        holds: Vec::new(),
        timers: Vec::new(),
        seq: 11,
    }));
    let verifier = QuiescePreGateVerifier::new("nordwerk", mock_quiesce.clone()).unwrap();
    let hook = LivePreGateHook::with_prune_and_quiesce(reporter, verifier);

    let pipeline = PrGatePipeline::with_hook_and_options(
        ForgejoGitAdapter::new(forgejo_cfg, FileTokenProvider::new(token_file)),
        MtlsHttpKernelGateClient::new(
            &kernel.base_url(),
            mtls,
            kernel.key_list(),
            Duration::from_secs(5),
        )
        .unwrap(),
        hook,
        Default::default(),
    );

    // 1. Open runs / holds / timers / not-quiesced / malformed run id / kernel error ALL refuse.
    let blocking_cases: Vec<Result<StreamOpenStatus, QuiesceError>> = vec![
        Ok(StreamOpenStatus {
            quiesced: true,
            runs: vec![
                "run/nordwerk/lagerplanung/r1".to_owned(),
                "run/nordwerk/lagerplanung/r2".to_owned(),
            ],
            holds: Vec::new(),
            timers: Vec::new(),
            seq: 11,
        }),
        Ok(StreamOpenStatus {
            quiesced: true,
            runs: Vec::new(),
            holds: vec![OpenHoldRef {
                hold: "hold-1".to_owned(),
                run: "run/nordwerk/lagerplanung/r1".to_owned(),
            }],
            timers: Vec::new(),
            seq: 12,
        }),
        Ok(StreamOpenStatus {
            quiesced: true,
            runs: Vec::new(),
            holds: Vec::new(),
            timers: vec![OpenTimerRef {
                run: "run/nordwerk/lagerplanung/r1".to_owned(),
                due: 1_795_496_820_000,
            }],
            seq: 13,
        }),
        Ok(StreamOpenStatus {
            quiesced: false,
            runs: Vec::new(),
            holds: Vec::new(),
            timers: Vec::new(),
            seq: 14,
        }),
        Ok(StreamOpenStatus {
            quiesced: true,
            runs: vec![String::new()],
            holds: Vec::new(),
            timers: Vec::new(),
            seq: 15,
        }),
        Err(QuiesceError::KernelUnavailable {
            operation: "stream-open",
            status_code: Some(503),
        }),
    ];
    for case in blocking_cases {
        mock_quiesce.set_response(case);
        let outcome = pipeline.evaluate_pull_request(30).await.unwrap();
        assert!(outcome.check_report.is_ok());
        assert!(!outcome.quiesce_ready);
        assert!(!outcome.gate_open);
        assert_eq!(outcome.gate_status, CommitStatusState::Failure);
        assert!(kernel.requests().is_empty());
    }

    // 2. Once `stream-open` reports quiesced=true and empty runs/holds/timers, Gate opens!
    mock_quiesce.set_response(Ok(StreamOpenStatus {
        quiesced: true,
        runs: Vec::new(),
        holds: Vec::new(),
        timers: Vec::new(),
        seq: 16,
    }));
    let admitted = pipeline.evaluate_pull_request(30).await.unwrap();
    assert!(admitted.check_report.is_ok());
    assert!(admitted.quiesce_ready);
    assert!(admitted.gate_open);
    assert_eq!(admitted.gate_status, CommitStatusState::Success);
    assert_eq!(kernel.requests().len(), 1);

    // 3. `usesKernel: false` Stream `werkstatt` draining -> sleeping bypasses K4 with 0 calls!
    let calls_before = mock_quiesce.calls().len();
    let non_kernel_outcome = pipeline.evaluate_pull_request(31).await.unwrap();
    assert!(non_kernel_outcome.check_report.is_ok());
    assert!(non_kernel_outcome.quiesce_ready);
    assert!(non_kernel_outcome.gate_open);
    assert_eq!(non_kernel_outcome.gate_status, CommitStatusState::Success);
    assert_eq!(
        mock_quiesce.calls().len(),
        calls_before,
        "usesKernel: false Stream must make zero K4 stream-open calls"
    );

    // 4. WS7 detached prune on PR 32 blocks while leftover objects exist and admits once pruned.
    let del_blocked = pipeline.evaluate_pull_request(32).await.unwrap();
    assert!(!del_blocked.detached_prune_ready);
    assert!(!del_blocked.gate_open);
    assert_eq!(del_blocked.gate_status, CommitStatusState::Failure);

    remaining_objs.lock().unwrap().clear();
    let del_ready = pipeline.evaluate_pull_request(32).await.unwrap();
    assert!(del_ready.detached_prune_ready);
    assert!(del_ready.gate_open);
    assert_eq!(del_ready.gate_status, CommitStatusState::Success);

    kernel.shutdown().await;
    git_srv.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn standalone_pr_pipeline_runs_ws4b_without_kernel_and_fails_closed_on_uses_kernel() {
    let tmp = TempDirGuard::new("ws-int-1-standalone-pipeline");
    let oidc_token = make_short_lived_test_jwt("meridian-controller", 600, "sa-oidc");
    let token_file = tmp.path().join("oidc.token");
    fs::write(&token_file, &oidc_token).unwrap();

    let git_srv = MockForgejoServer::start(&oidc_token).await;
    let base_files = load_fixture_commit_files("standalone");

    // PR 40: valid standalone resize (`atelier` small -> medium, core omitted, usesKernel: false).
    let mut ok_head = base_files.clone();
    let updated_atelier =
        ok_head
            .get("streams/atelier.yaml")
            .unwrap()
            .replacen("size: small", "size: medium", 1);
    ok_head.insert("streams/atelier.yaml".to_owned(), updated_atelier);
    let sha_base = "7171717171717171717171717171717171717171";
    let sha_ok = "7272727272727272727272727272727272727272";
    git_srv.insert_commit_tree(sha_base, base_files.clone());
    git_srv.insert_commit_tree(sha_ok, ok_head);
    git_srv.insert_pr(40, "main", sha_base, sha_ok);

    // PR 41: invalid standalone PR attempting to set `usesKernel: true` -> fails closed!
    let mut kern_head = base_files.clone();
    let bad_atelier = kern_head.get("streams/atelier.yaml").unwrap().replacen(
        "usesKernel: false",
        "usesKernel: true",
        1,
    );
    kern_head.insert("streams/atelier.yaml".to_owned(), bad_atelier);
    let sha_kern = "7373737373737373737373737373737373737373";
    git_srv.insert_commit_tree(sha_kern, kern_head);
    git_srv.insert_pr(41, "main", sha_base, sha_kern);

    // PR 42: standalone WS4b failure (capacity exceeded) -> `<statusContext>/check = failure`, zero `/gate`.
    let mut fail_head = base_files;
    let orig_inst = fail_head.get("installation.yaml").unwrap().clone();
    let tiny_cap = orig_inst.replacen("cpu: \"16\"", "cpu: \"1\"", 1);
    assert_ne!(tiny_cap, orig_inst);
    fail_head.insert("installation.yaml".to_owned(), tiny_cap);
    let sha_fail = "7474747474747474747474747474747474747474";
    git_srv.insert_commit_tree(sha_fail, fail_head);
    git_srv.insert_pr(42, "main", sha_base, sha_fail);

    let forgejo_cfg = ForgejoConfig::new_with_options(
        &git_srv.api_url(),
        &git_srv.declaration_repo_url("meridian", "declarations"),
        StatusContext::parse("meridian-ws").unwrap(),
        None,
        true,
        Duration::from_secs(5),
    )
    .unwrap();

    let pipeline = PrGatePipeline::new_standalone(
        ForgejoGitAdapter::new(forgejo_cfg, FileTokenProvider::new(token_file)),
        FailClosedPreGateHook,
        Default::default(),
    );
    assert!(pipeline.is_standalone());
    assert!(pipeline.kernel().is_none());

    // 1. Valid standalone PR succeeds with `<statusContext>/check` only (zero `/gate` posts).
    let ok_outcome = pipeline.evaluate_pull_request(40).await.unwrap();
    assert!(ok_outcome.check_report.is_ok());
    assert!(ok_outcome.gate_open);
    assert_eq!(ok_outcome.gate_status, CommitStatusState::Success);
    assert!(ok_outcome.decision.is_none());
    let ok_statuses: Vec<_> = git_srv
        .statuses()
        .into_iter()
        .filter(|s| s.sha == sha_ok)
        .collect();
    assert_eq!(ok_statuses.len(), 2);
    assert_eq!(ok_statuses[0].context, "meridian-ws/check");
    assert_eq!(ok_statuses[0].state, "pending");
    assert_eq!(ok_statuses[1].context, "meridian-ws/check");
    assert_eq!(ok_statuses[1].state, "success");

    // 2. PR enabling `usesKernel: true` on standalone controller fails closed with `gate-kernel-not-configured`.
    let kern_outcome = pipeline.evaluate_pull_request(41).await.unwrap();
    assert!(!kern_outcome.gate_open);
    assert_eq!(kern_outcome.gate_status, CommitStatusState::Error);
    assert_eq!(
        kern_outcome.kernel_error_code,
        Some("gate-kernel-not-configured")
    );
    let kern_statuses: Vec<_> = git_srv
        .statuses()
        .into_iter()
        .filter(|s| s.sha == sha_kern)
        .collect();
    assert!(
        kern_statuses
            .iter()
            .any(|s| s.context == "meridian-ws/check" && s.state == "error")
    );
    assert!(
        kern_statuses
            .iter()
            .any(|s| s.context == "meridian-ws/gate" && s.state == "error")
    );

    // 3. Standalone WS4b failure posts `meridian-ws/check = failure` with zero `/gate` status.
    let fail_outcome = pipeline.evaluate_pull_request(42).await.unwrap();
    assert!(!fail_outcome.check_report.is_ok());
    assert!(!fail_outcome.gate_open);
    assert_eq!(fail_outcome.gate_status, CommitStatusState::Failure);
    let fail_statuses: Vec<_> = git_srv
        .statuses()
        .into_iter()
        .filter(|s| s.sha == sha_fail)
        .collect();
    assert!(
        fail_statuses
            .iter()
            .all(|s| s.context == "meridian-ws/check")
    );
    assert_eq!(fail_statuses.last().unwrap().state, "failure");

    // 4. Fail-closed boundary: if `base` declares `installation.core` (even when `head` omits it)
    //    or if `head` declares a malformed/partial `installation.core` or a `usesKernel: true`
    //    Stream (even with unrelated schema errors), standalone mode MUST fail closed with
    //    `gate-kernel-not-configured` and NEVER post `<statusContext>/check = success` or
    //    `<statusContext>/gate = success`.
    let core_base_files = load_fixture_commit_files("nordwerk");
    let sha_core_base = "7575757575757575757575757575757575757575";
    let sha_core_base_head = "7777777777777777777777777777777777777777";
    git_srv.insert_commit_tree(sha_core_base, core_base_files);
    git_srv.insert_commit_tree(sha_core_base_head, load_fixture_commit_files("standalone"));
    git_srv.insert_pr(43, "main", sha_core_base, sha_core_base_head);

    let core_base_outcome = pipeline.evaluate_pull_request(43).await.unwrap();
    assert!(!core_base_outcome.gate_open);
    assert_eq!(core_base_outcome.gate_status, CommitStatusState::Error);
    assert_eq!(
        core_base_outcome.kernel_error_code,
        Some("gate-kernel-not-configured")
    );
    let pr43_statuses: Vec<_> = git_srv
        .statuses()
        .into_iter()
        .filter(|s| s.sha == sha_core_base_head)
        .collect();
    assert!(
        !pr43_statuses.iter().any(|s| s.state == "success"),
        "standalone fail-closed PR must NEVER publish success on check or gate: {pr43_statuses:?}"
    );
    assert!(
        pr43_statuses
            .iter()
            .any(|s| s.context == "meridian-ws/gate" && s.state == "error"),
        "standalone fail-closed PR must publish error on gate context: {pr43_statuses:?}"
    );

    // Malformed `core: {}` in head installation.yaml still triggers `gate-kernel-not-configured`.
    let mut partial_core_head = load_fixture_commit_files("standalone");
    let inst_with_empty_core = format!(
        "{}\n  core: {{}}\n",
        partial_core_head
            .get("installation.yaml")
            .unwrap()
            .trim_end()
    );
    partial_core_head.insert("installation.yaml".to_owned(), inst_with_empty_core);
    let sha_partial_core = "7676767676767676767676767676767676767676";
    git_srv.insert_commit_tree(sha_partial_core, partial_core_head);
    git_srv.insert_pr(44, "main", sha_base, sha_partial_core);

    let partial_core_outcome = pipeline.evaluate_pull_request(44).await.unwrap();
    assert!(!partial_core_outcome.gate_open);
    assert_eq!(partial_core_outcome.gate_status, CommitStatusState::Error);
    assert_eq!(
        partial_core_outcome.kernel_error_code,
        Some("gate-kernel-not-configured")
    );

    // Partial kernel env vars (missing KERNEL_API_URL while setting KEY_LIST_FILE) must fail
    // closed at startup rather than silently falling into standalone mode.
    let ctrl_cfg =
        workspace_model::config::ControllerConfig::from_yaml_and_env(None, |k| match k {
            "WORKSPACE_CONTROLLER_NAMESPACE" => Some("ws-ctrl".to_owned()),
            "WORKSPACE_CONTROLLER_HOLDER_IDENTITY" => Some("ctrl-0".to_owned()),
            "WORKSPACE_CONTROLLER_WEBHOOK_HMAC_SECRET" => Some("unit-hmac-secret".to_owned()),
            _ => None,
        })
        .unwrap();
    let partial_env_err =
        workspace_controller::gate::GitGateRuntimeConfig::from_controller_config_and_env(
            &ctrl_cfg,
            |k| match k {
                "WORKSPACE_CONTROLLER_WEBHOOK_LISTEN_ADDR" => Some("127.0.0.1:0".to_owned()),
                "WORKSPACE_CONTROLLER_GIT_API_URL" => {
                    Some("https://git.example.org/api/v1".to_owned())
                }
                "WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO" => {
                    Some("https://git.example.org/org/decl.git".to_owned())
                }
                "WORKSPACE_CONTROLLER_GIT_STATUS_CONTEXT" => Some("workspace".to_owned()),
                "WORKSPACE_CONTROLLER_GIT_TOKEN_FILE" => Some("/tmp/unused.jwt".to_owned()),
                // Kernel key list set, but WORKSPACE_CONTROLLER_KERNEL_API_URL accidentally omitted!
                "WORKSPACE_CONTROLLER_KERNEL_KEY_LIST_FILE" => Some("/tmp/keys.json".to_owned()),
                _ => None,
            },
        );
    assert!(matches!(
        partial_env_err,
        Err(workspace_controller::gate::PipelineError::InvalidConfig {
            field: "kernelApiUrl",
            ..
        })
    ));

    git_srv.shutdown().await;
}

#[tokio::test]
async fn git_token_file_provider_authenticates_opaque_forgejo_token_and_rejects_dual_oidc_config() {
    let tmp = TempDirGuard::new("ws8a-git-token-secret");
    let token_path = tmp.path().join("token");
    let token_v1 = "0123456789abcdef0123456789abcdef01234567";
    let token_v2 = "fedcba9876543210fedcba9876543210fedcba98";
    fs::write(&token_path, format!("{token_v1}\n")).unwrap();

    // 1. GitGateRuntimeConfig fails closed when both WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT and
    //    WORKSPACE_CONTROLLER_GIT_TOKEN_FILE are configured simultaneously, and resolves TokenFile
    //    cleanly when only WORKSPACE_CONTROLLER_GIT_TOKEN_FILE is configured.
    let ctrl_cfg =
        workspace_model::config::ControllerConfig::from_yaml_and_env(None, |k| match k {
            "WORKSPACE_CONTROLLER_NAMESPACE" => Some("ws-ctrl".to_owned()),
            "WORKSPACE_CONTROLLER_HOLDER_IDENTITY" => Some("ctrl-0".to_owned()),
            "WORKSPACE_CONTROLLER_WEBHOOK_HMAC_SECRET" => Some("unit-hmac-secret".to_owned()),
            _ => None,
        })
        .unwrap();

    let dual_err = workspace_controller::gate::GitGateRuntimeConfig::from_controller_config_and_env(
        &ctrl_cfg,
        |k| match k {
            "WORKSPACE_CONTROLLER_WEBHOOK_LISTEN_ADDR" => Some("127.0.0.1:0".to_owned()),
            "WORKSPACE_CONTROLLER_GIT_API_URL" => Some("https://git.example.org/api/v1".to_owned()),
            "WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO" => {
                Some("https://git.example.org/org/decl.git".to_owned())
            }
            "WORKSPACE_CONTROLLER_GIT_STATUS_CONTEXT" => Some("workspace".to_owned()),
            "WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT" => {
                Some("https://id.example.org/realms/r/protocol/openid-connect/token".to_owned())
            }
            "WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID" => Some("ctrl-client".to_owned()),
            "WORKSPACE_CONTROLLER_SA_TOKEN_FILE" => Some("/var/run/sa/jwt".to_owned()),
            "WORKSPACE_CONTROLLER_GIT_TOKEN_FILE" => Some(token_path.display().to_string()),
            _ => None,
        },
    );
    assert!(matches!(
        dual_err,
        Err(workspace_controller::gate::PipelineError::InvalidConfig {
            field: "gitTokenFile",
            ..
        })
    ));

    // Stray OIDC Git auth vars alongside WORKSPACE_CONTROLLER_GIT_TOKEN_FILE must also fail closed.
    for (stray_key, stray_val) in [
        (
            "WORKSPACE_CONTROLLER_OIDC_CA_BUNDLE_FILE",
            "/var/run/nexus/ca/identity/ca.crt",
        ),
        ("WORKSPACE_CONTROLLER_OIDC_SCOPE", "git-api"),
    ] {
        let stray_err =
            workspace_controller::gate::GitGateRuntimeConfig::from_controller_config_and_env(
                &ctrl_cfg,
                |k| {
                    if k == stray_key {
                        return Some(stray_val.to_owned());
                    }
                    match k {
                        "WORKSPACE_CONTROLLER_WEBHOOK_LISTEN_ADDR" => {
                            Some("127.0.0.1:0".to_owned())
                        }
                        "WORKSPACE_CONTROLLER_GIT_API_URL" => {
                            Some("https://git.example.org/api/v1".to_owned())
                        }
                        "WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO" => {
                            Some("https://git.example.org/org/decl.git".to_owned())
                        }
                        "WORKSPACE_CONTROLLER_GIT_STATUS_CONTEXT" => Some("workspace".to_owned()),
                        "WORKSPACE_CONTROLLER_GIT_TOKEN_FILE" => {
                            Some(token_path.display().to_string())
                        }
                        _ => None,
                    }
                },
            );
        assert!(
            matches!(
                stray_err,
                Err(workspace_controller::gate::PipelineError::InvalidConfig {
                    field: "gitTokenFile",
                    ..
                })
            ),
            "stray {stray_key} alongside WORKSPACE_CONTROLLER_GIT_TOKEN_FILE must fail closed"
        );
    }

    let token_file_cfg =
        workspace_controller::gate::GitGateRuntimeConfig::from_controller_config_and_env(
            &ctrl_cfg,
            |k| match k {
                "WORKSPACE_CONTROLLER_WEBHOOK_LISTEN_ADDR" => Some("127.0.0.1:0".to_owned()),
                "WORKSPACE_CONTROLLER_GIT_API_URL" => {
                    Some("https://git.example.org/api/v1".to_owned())
                }
                "WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO" => {
                    Some("https://git.example.org/org/decl.git".to_owned())
                }
                "WORKSPACE_CONTROLLER_GIT_STATUS_CONTEXT" => Some("workspace".to_owned()),
                "WORKSPACE_CONTROLLER_GIT_TOKEN_FILE" => Some(token_path.display().to_string()),
                _ => None,
            },
        )
        .unwrap()
        .unwrap();
    match token_file_cfg.token_source {
        workspace_controller::gate::GitTokenSourceConfig::TokenFile(p) => {
            assert_eq!(p, token_path);
        }
        _ => panic!("expected GitTokenSourceConfig::TokenFile"),
    }

    // 2. End-to-end ForgejoGitAdapter with GitTokenFileProvider sends `Authorization: Bearer <hex>`
    //    and picks up rotated token immediately on the next call.
    let git_srv = MockForgejoServer::start(token_v1).await;
    let base_sha = "1111111111111111111111111111111111111111";
    let head_sha = "2222222222222222222222222222222222222222";
    git_srv.insert_pr(7, "main", base_sha, head_sha);

    let forgejo_cfg = ForgejoConfig::new_with_options(
        &git_srv.api_url(),
        &git_srv.declaration_repo_url("org-alpha", "declarations"),
        StatusContext::parse("workspace").unwrap(),
        None,
        true,
        Duration::from_secs(5),
    )
    .unwrap();
    let adapter =
        ForgejoGitAdapter::new(forgejo_cfg, GitTokenFileProvider::new(token_path.clone()));
    let meta = workspace_controller::git::GitAdapter::fetch_pull_request_metadata(&adapter, 7)
        .await
        .unwrap();
    assert_eq!(meta.pr_number, 7);
    assert_eq!(meta.head_sha.as_str(), head_sha);

    // Rotate the file on disk to a different token: the adapter re-reads it and MockForgejoServer
    // (still expecting token_v1) rejects with HTTP 401, proving live rotation without caching.
    fs::write(&token_path, format!("{token_v2}\n")).unwrap();
    let rotated_err =
        workspace_controller::git::GitAdapter::fetch_pull_request_metadata(&adapter, 7)
            .await
            .unwrap_err();
    assert!(matches!(
        rotated_err,
        workspace_controller::git::GitError::HttpStatus {
            status_code: 401,
            ..
        }
    ));

    git_srv.shutdown().await;
}

// ---------------------------------------------------------------------------
// WS-COST-1: the board rule in the pull-request pipeline (SPEC.md §4.3, W43–W47)
// ---------------------------------------------------------------------------

/// Builds one standalone PR per case against the `standalone` fixture on a fake forge.
struct BoardCase {
    git_srv: MockForgejoServer,
    base_files: BTreeMap<String, String>,
    next_pr: u64,
}

const BOARD_BASE_SHA: &str = "b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0";

impl BoardCase {
    async fn start(token: &str) -> Self {
        let git_srv = MockForgejoServer::start(token).await;
        let base_files = load_fixture_commit_files("standalone");
        git_srv.insert_commit_tree(BOARD_BASE_SHA, base_files.clone());
        Self {
            git_srv,
            base_files,
            next_pr: 100,
        }
    }

    fn adapter_cfg(&self, timeout: Duration) -> ForgejoConfig {
        ForgejoConfig::new_with_options(
            &self.git_srv.api_url(),
            &self
                .git_srv
                .declaration_repo_url("meridian", "declarations"),
            StatusContext::parse("meridian-ws").unwrap(),
            None,
            true,
            timeout,
        )
        .unwrap()
    }

    /// Opens a PR whose head is the base with `edits` (`path`, `from`, `to`) applied; a missing
    /// `from` panics so a stale fixture cannot silently weaken a case.
    fn pr_with_base(&mut self, base_sha: &str, edits: &[(&str, &str, &str)]) -> (u64, String) {
        let mut head = self.base_files.clone();
        for (path, from, to) in edits {
            let raw = head.get(*path).unwrap().clone();
            assert!(raw.contains(from), "{path} lacks {from:?}");
            head.insert((*path).to_owned(), raw.replacen(from, to, 1));
        }
        self.next_pr += 1;
        let sha = format!("{:040x}", self.next_pr);
        self.git_srv.insert_commit_tree(&sha, head);
        self.git_srv.insert_pr(self.next_pr, "main", base_sha, &sha);
        (self.next_pr, sha)
    }

    fn pr(&mut self, edits: &[(&str, &str, &str)]) -> (u64, String) {
        self.pr_with_base(BOARD_BASE_SHA, edits)
    }

    fn states(&self, sha: &str, context: &str) -> Vec<String> {
        self.git_srv
            .statuses()
            .into_iter()
            .filter(|s| s.sha == sha && s.context == context)
            .map(|s| s.state)
            .collect()
    }
}

fn finding_codes(outcome: &workspace_controller::gate::PrGateOutcome) -> Vec<&str> {
    outcome
        .check_report
        .findings
        .iter()
        .map(|f| f.code.as_str())
        .collect()
}

const ATELIER: &str = "streams/atelier.yaml";
const ATELIER_ITEM: &str = "boardItem: 22";

#[tokio::test(flavor = "current_thread")]
async fn board_rule_w43_to_w46_w56_w57_against_a_fake_forge() {
    let tmp = TempDirGuard::new("ws-cost-1-board");
    let token = make_short_lived_test_jwt("meridian-controller", 600, "board");
    let token_file = tmp.path().join("oidc.token");
    fs::write(&token_file, &token).unwrap();
    let mut case = BoardCase::start(&token).await;
    let pipeline = PrGatePipeline::new_standalone(
        ForgejoGitAdapter::new(
            case.adapter_cfg(Duration::from_secs(5)),
            FileTokenProvider::new(token_file),
        ),
        FailClosedPreGateHook,
        Default::default(),
    );
    let default_repo_path = "/api/v1/repos/meridian/declarations/issues/";

    // W43: head without `boardItem` fails with `stream-board-item-missing` and reads no board.
    let (pr, sha) = case.pr(&[(ATELIER, "\n  boardItem: 22", "")]);
    let out = pipeline.evaluate_pull_request(pr).await.unwrap();
    assert_eq!(finding_codes(&out), ["stream-board-item-missing"]);
    assert_eq!(
        case.states(&sha, "meridian-ws/check").last().unwrap(),
        "failure"
    );
    assert!(case.git_srv.issue_reads().is_empty());

    // W43: the same Stream without `boardItem` on base and with it on head passes this rule.
    let (_, base_without) = case.pr(&[(ATELIER, "\n  boardItem: 22", "")]);
    let (pr, sha) = case.pr_with_base(&base_without, &[]);
    let out = pipeline.evaluate_pull_request(pr).await.unwrap();
    assert!(out.check_report.is_ok(), "{:?}", out.check_report.findings);
    assert_eq!(
        case.states(&sha, "meridian-ws/check").last().unwrap(),
        "success"
    );
    // Defaults: the board is the declaration repository's own `owner/name` from its URL.
    assert_eq!(
        case.git_srv.issue_reads(),
        [format!("{default_repo_path}22")]
    );

    // W44: 404 and a pull request's number both give `board-item-not-found`.
    case.git_srv.set_issue(33, None);
    case.git_srv
        .set_issue(34, Some(mock_issue("open", &["kind/task"], true)));
    for item in ["boardItem: 33", "boardItem: 34"] {
        let (pr, sha) = case.pr(&[(ATELIER, ATELIER_ITEM, item)]);
        let out = pipeline.evaluate_pull_request(pr).await.unwrap();
        assert_eq!(finding_codes(&out), ["board-item-not-found"], "{item}");
        assert_eq!(out.check_report.findings[0].path, ATELIER);
        assert_eq!(
            case.states(&sha, "meridian-ws/check").last().unwrap(),
            "failure"
        );
    }

    // W45: neither label or both refuse; exactly one of the default labels with `open` passes.
    case.git_srv
        .set_issue(35, Some(mock_issue("open", &["bug"], false)));
    case.git_srv.set_issue(
        36,
        Some(mock_issue("open", &["kind/epic", "kind/task"], false)),
    );
    case.git_srv
        .set_issue(37, Some(mock_issue("open", &["kind/epic", "bug"], false)));
    for (item, expected) in [
        ("boardItem: 35", vec!["board-item-not-epic-or-task"]),
        ("boardItem: 36", vec!["board-item-not-epic-or-task"]),
        ("boardItem: 37", vec![]),
        ("boardItem: 38", vec![]),
    ] {
        let (pr, _) = case.pr(&[(ATELIER, ATELIER_ITEM, item)]);
        let out = pipeline.evaluate_pull_request(pr).await.unwrap();
        assert_eq!(finding_codes(&out), expected, "{item}");
    }

    // W46: a new reference to a closed issue fails with `board-item-closed`.
    case.git_srv
        .set_issue(39, Some(mock_issue("closed", &["kind/task"], false)));
    let (pr, _) = case.pr(&[(ATELIER, ATELIER_ITEM, "boardItem: 39")]);
    let out = pipeline.evaluate_pull_request(pr).await.unwrap();
    assert_eq!(finding_codes(&out), ["board-item-closed"]);

    // W46: a pull request that leaves the Stream file (and its since-closed item) unchanged
    // makes no board read; changing another field of that Stream file reads it again and admits
    // the kept closed item (Q1).
    case.git_srv
        .set_issue(22, Some(mock_issue("closed", &["kind/task"], false)));
    let reads_before = case.git_srv.issue_reads().len();
    let (pr, _) = case.pr(&[(
        "installation.yaml",
        "modelTokensPerDay: 5000000",
        "modelTokensPerDay: 6000000",
    )]);
    let out = pipeline.evaluate_pull_request(pr).await.unwrap();
    assert!(out.check_report.is_ok(), "{:?}", out.check_report.findings);
    assert_eq!(case.git_srv.issue_reads().len(), reads_before);
    let (pr, _) = case.pr(&[(ATELIER, "size: small", "size: medium")]);
    let out = pipeline.evaluate_pull_request(pr).await.unwrap();
    assert!(out.check_report.is_ok(), "{:?}", out.check_report.findings);
    assert_eq!(case.git_srv.issue_reads().len(), reads_before + 1);
    case.git_srv
        .set_issue(22, Some(mock_issue("open", &["kind/task"], false)));

    // W56: only `repo` set replaces the repository and keeps the default labels, so both Streams'
    // `kind/task` items on the new board pass.
    let reads_before = case.git_srv.issue_reads().len();
    let (pr, _) = case.pr(&[(
        "installation.yaml",
        "  labelPrefix:",
        "  board: {repo: planung/tafel}\n  labelPrefix:",
    )]);
    let out = pipeline.evaluate_pull_request(pr).await.unwrap();
    assert!(out.check_report.is_ok(), "{:?}", out.check_report.findings);
    assert_eq!(
        case.git_srv.issue_reads()[reads_before..],
        [
            "/api/v1/repos/planung/tafel/issues/22".to_owned(),
            "/api/v1/repos/planung/tafel/issues/23".to_owned()
        ]
    );

    // W56 and W57: a change of `installation.board` reads every Stream against head's board, and
    // set values replace the defaults (repository and both labels).
    let board = "  board: {repo: planung/tafel, epicLabel: typ/epos, taskLabel: typ/aufgabe}\n  labelPrefix:";
    let reads_before = case.git_srv.issue_reads().len();
    let (pr, _) = case.pr(&[("installation.yaml", "  labelPrefix:", board)]);
    let out = pipeline.evaluate_pull_request(pr).await.unwrap();
    assert_eq!(
        finding_codes(&out),
        ["board-item-not-epic-or-task", "board-item-not-epic-or-task"]
    );
    assert_eq!(
        case.git_srv.issue_reads()[reads_before..],
        [
            "/api/v1/repos/planung/tafel/issues/22".to_owned(),
            "/api/v1/repos/planung/tafel/issues/23".to_owned()
        ]
    );
    case.git_srv
        .set_issue(22, Some(mock_issue("open", &["typ/aufgabe"], false)));
    case.git_srv
        .set_issue(23, Some(mock_issue("open", &["typ/epos"], false)));
    let out = pipeline.evaluate_pull_request(pr).await.unwrap();
    assert!(out.check_report.is_ok(), "{:?}", out.check_report.findings);
    // Under a changed board a closed item counts as a new reference and is refused (W57, W46).
    case.git_srv
        .set_issue(23, Some(mock_issue("closed", &["typ/epos"], false)));
    let out = pipeline.evaluate_pull_request(pr).await.unwrap();
    assert_eq!(finding_codes(&out), ["board-item-closed"]);

    case.git_srv.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn board_rule_w47_unreachable_board_is_error_never_success() {
    let tmp = TempDirGuard::new("ws-cost-1-board-w47");
    let token = make_short_lived_test_jwt("meridian-controller", 600, "board-w47");
    let token_file = tmp.path().join("oidc.token");
    fs::write(&token_file, &token).unwrap();
    let mut case = BoardCase::start(&token).await;
    let (pr, sha) = case.pr(&[(ATELIER, ATELIER_ITEM, "boardItem: 24")]);

    let standalone = PrGatePipeline::new_standalone(
        ForgejoGitAdapter::new(
            case.adapter_cfg(Duration::from_millis(500)),
            FileTokenProvider::new(token_file.clone()),
        ),
        FailClosedPreGateHook,
        Default::default(),
    );
    let gated = PrGatePipeline::new(
        ForgejoGitAdapter::new(
            case.adapter_cfg(Duration::from_millis(500)),
            FileTokenProvider::new(token_file),
        ),
        FixedErrorKernelClient {
            error: KernelGateError::Timeout,
        },
    );

    // 200 is an answer with an unexpected body, 302 a redirect the client does not follow.
    for fault in ["503", "401", "403", "302", "200", "timeout"] {
        match fault {
            "timeout" => case.git_srv.set_issue_hang(true),
            code => case.git_srv.set_issue_fault(Some(code.parse().unwrap())),
        }
        let out = standalone.evaluate_pull_request(pr).await.unwrap();
        assert_eq!(out.gate_status, CommitStatusState::Error, "{fault}");
        assert_eq!(out.kernel_error_code, None, "{fault}");
        assert!(
            finding_codes(&out).contains(&"board-unreachable"),
            "{fault}"
        );
        assert_eq!(
            case.states(&sha, "meridian-ws/check").last().unwrap(),
            "error"
        );

        let out = gated.evaluate_pull_request(pr).await.unwrap();
        assert_eq!(out.gate_status, CommitStatusState::Error, "{fault}");
        assert_eq!(out.kernel_error_code, Some("board-unreachable"), "{fault}");
        assert_eq!(
            case.states(&sha, "meridian-ws/check").last().unwrap(),
            "error"
        );
        assert_eq!(
            case.states(&sha, "meridian-ws/gate").last().unwrap(),
            "error"
        );
        case.git_srv.set_issue_fault(None);
        case.git_srv.set_issue_hang(false);
    }
    // While the forge failed, neither context was ever `success` for that head.
    for context in ["meridian-ws/check", "meridian-ws/gate"] {
        assert!(!case.states(&sha, context).iter().any(|s| s == "success"));
    }
    // The next event re-evaluates; with the board back the kernel-gated check passes and the Gate
    // gives this kernel's own result (its timeout), no longer the board's.
    let out = gated.evaluate_pull_request(pr).await.unwrap();
    assert!(out.check_report.is_ok(), "{:?}", out.check_report.findings);
    assert_eq!(
        case.states(&sha, "meridian-ws/check").last().unwrap(),
        "success"
    );
    assert_ne!(out.kernel_error_code, Some("board-unreachable"));
    assert!(out.kernel_error_code.is_some());
    // And so does the standalone check.
    let out = standalone.evaluate_pull_request(pr).await.unwrap();
    assert!(out.check_report.is_ok(), "{:?}", out.check_report.findings);
    assert_eq!(
        case.states(&sha, "meridian-ws/check").last().unwrap(),
        "success"
    );

    case.git_srv.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn board_issue_read_works_with_the_token_file_and_the_identity_service_token() {
    let tmp = TempDirGuard::new("ws-cost-1-board-credentials");

    // 1. Mounted token file (`WORKSPACE_CONTROLLER_GIT_TOKEN_FILE`, opaque Forgejo token).
    let opaque = "0123456789abcdef0123456789abcdef01234567";
    let token_path = tmp.path().join("git.token");
    fs::write(&token_path, format!("{opaque}\n")).unwrap();
    let case = BoardCase::start(opaque).await;
    let adapter = ForgejoGitAdapter::new(
        case.adapter_cfg(Duration::from_secs(5)),
        GitTokenFileProvider::new(token_path),
    );
    let issue = workspace_controller::git::GitAdapter::fetch_board_issue(
        &adapter,
        "meridian/declarations",
        22,
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!issue.closed && !issue.is_pull_request);
    assert_eq!(issue.labels, ["kind/task"]);
    case.git_srv.shutdown().await;

    // 2. Identity-service token (RFC 7523 client assertion, the documented default).
    let exchanged = make_short_lived_test_jwt("ctrl-oidc-client", 300, "board-exch");
    let exchanged_srv = exchanged.clone();
    let sa_jwt_path = tmp.path().join("sa.jwt");
    fs::write(
        &sa_jwt_path,
        make_short_lived_test_jwt("system:serviceaccount:ws:ctrl", 600, "board-sa"),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let token_addr = listener.local_addr().unwrap();
    let token_srv = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let _ = read_plain_http_request(&mut tcp).await.unwrap();
        let body = format!(r#"{{"access_token":"{exchanged_srv}","expires_in":300}}"#);
        let wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        tcp.write_all(wire.as_bytes()).await.unwrap();
    });
    let case = BoardCase::start(&exchanged).await;
    case.git_srv.set_issue(22, None);
    let provider = OidcClientAssertionTokenProvider::new(
        &format!("http://127.0.0.1:{}/token", token_addr.port()),
        "ctrl-oidc-client",
        None,
        sa_jwt_path,
        None,
        true,
    )
    .unwrap();
    let adapter = ForgejoGitAdapter::new(case.adapter_cfg(Duration::from_secs(5)), provider);
    let missing = workspace_controller::git::GitAdapter::fetch_board_issue(
        &adapter,
        "meridian/declarations",
        22,
    )
    .await
    .unwrap();
    assert!(missing.is_none(), "404 is `Ok(None)`, not an error");
    assert_eq!(case.git_srv.issue_reads().len(), 1);
    token_srv.await.unwrap();
    case.git_srv.shutdown().await;
}

#[test]
fn oidc_scope_refuses_kc_admin_api_and_accepts_forgejo_scope() {
    let tmp = TempDirGuard::new("oidc-scope-ca");
    let pki = TestSpiffePki::generate(
        "test-git-ca",
        "spiffe://example.invalid/ns/core/sa/kernel",
        "spiffe://example.invalid/ns/ws/sa/controller",
    );
    let ca_path = tmp.path().join("ca.pem");
    fs::write(&ca_path, &pki.ca_cert_pem).unwrap();
    let ca_str = ca_path.to_str().unwrap().to_owned();

    let ctrl_cfg =
        workspace_model::config::ControllerConfig::from_yaml_and_env(None, |k| match k {
            "WORKSPACE_CONTROLLER_NAMESPACE" => Some("ws-ctrl".to_owned()),
            "WORKSPACE_CONTROLLER_HOLDER_IDENTITY" => Some("ctrl-0".to_owned()),
            "WORKSPACE_CONTROLLER_WEBHOOK_HMAC_SECRET" => Some("unit-hmac-secret".to_owned()),
            _ => None,
        })
        .unwrap();

    let parse_with_scope = |scope_val: Option<&str>| {
        workspace_controller::gate::GitGateRuntimeConfig::from_controller_config_and_env(
            &ctrl_cfg,
            |k| match k {
                "WORKSPACE_CONTROLLER_WEBHOOK_LISTEN_ADDR" => Some("127.0.0.1:0".to_owned()),
                "WORKSPACE_CONTROLLER_GIT_API_URL" => {
                    Some("https://git.example.org/api/v1".to_owned())
                }
                "WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO" => {
                    Some("https://git.example.org/org/decl.git".to_owned())
                }
                "WORKSPACE_CONTROLLER_GIT_STATUS_CONTEXT" => Some("workspace".to_owned()),
                "WORKSPACE_CONTROLLER_GIT_CA_BUNDLE_FILE" => Some(ca_str.clone()),
                "WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT" => {
                    Some("https://id.example.org/realms/r/protocol/openid-connect/token".to_owned())
                }
                "WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID" => Some("ctrl-client".to_owned()),
                "WORKSPACE_CONTROLLER_SA_TOKEN_FILE" => Some("/var/run/sa/jwt".to_owned()),
                "WORKSPACE_CONTROLLER_OIDC_SCOPE" => scope_val.map(str::to_owned),
                _ => None,
            },
        )
    };

    let ok_cfg = parse_with_scope(Some("forgejo-api")).unwrap().unwrap();
    match ok_cfg.token_source {
        workspace_controller::gate::GitTokenSourceConfig::OidcClientAssertion { scope, .. } => {
            assert_eq!(scope.as_deref(), Some("forgejo-api"));
        }
        _ => panic!("expected OidcClientAssertion"),
    }

    let ok_multi = parse_with_scope(Some("forgejo-api read:repo"))
        .unwrap()
        .unwrap();
    match ok_multi.token_source {
        workspace_controller::gate::GitTokenSourceConfig::OidcClientAssertion { scope, .. } => {
            assert_eq!(scope.as_deref(), Some("forgejo-api read:repo"));
        }
        _ => panic!("expected OidcClientAssertion"),
    }

    // Empty string means unset (consistent with Helm `empty $oidcScopeRaw`), while whitespace-only
    // or untrimmed/control/disallowed-punct characters MUST fail closed (matching Helm + render-core).
    let unset_cfg = parse_with_scope(Some("")).unwrap().unwrap();
    match unset_cfg.token_source {
        workspace_controller::gate::GitTokenSourceConfig::OidcClientAssertion { scope, .. } => {
            assert_eq!(scope, None);
        }
        _ => panic!("expected OidcClientAssertion"),
    }

    let overlong = "a".repeat(257);
    for bad_scope in [
        "kc-admin-api",
        "forgejo-api kc-admin-api",
        "   ",
        " forgejo-api",
        "forgejo-api ",
        "forgejo-api\r\n",
        "forgejo-api  extra",
        "forgejo-api\nkc-admin-api",
        "forgejo-api\tbad",
        "forgejo\"api",
        "forgejo\\api",
        "forgejo%api",
        "forgejo=api",
        "forgejo;api",
        overlong.as_str(),
    ] {
        let err = parse_with_scope(Some(bad_scope));
        assert!(
            matches!(
                err,
                Err(workspace_controller::gate::PipelineError::InvalidConfig {
                    field: "oidcScope",
                    ..
                })
            ),
            "expected InvalidConfig(oidcScope) for {bad_scope:?}"
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn oidc_client_assertion_rejects_opaque_long_lived_and_admin_privileged_jwts() {
    use workspace_controller::git::GitError;

    let tmp = TempDirGuard::new("oidc-exch-validation");
    let sa_jwt_path = tmp.path().join("sa.jwt");
    fs::write(
        &sa_jwt_path,
        make_short_lived_test_jwt("system:serviceaccount:ws:ctrl", 600, "sa-m5"),
    )
    .unwrap();

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let padded_hdr = format!("{}=", base64url_encode(br#"{"alg":"RS256"}"#));
    let valid_payload = base64url_encode(
        format!(
            r#"{{"sub":"ctrl","iat":{now_unix},"exp":{}}}"#,
            now_unix + 300
        )
        .as_bytes(),
    );
    let valid_sig = base64url_encode(b"sig-ok");
    let non_obj_hdr = base64url_encode(br#"["RS256"]"#);

    let bad_tokens = [
        ("opaque-non-jwt", "static-opaque-token-123".to_owned()),
        (
            "long-lived-jwt",
            make_short_lived_test_jwt("ctrl", 901, "too-long"),
        ),
        (
            "already-expired-jwt",
            make_test_jwt_with_claims(
                &serde_json::json!({
                    "sub": "ctrl",
                    "iat": now_unix.saturating_sub(600),
                    "exp": now_unix.saturating_sub(10),
                    "scope": "basic forgejo-api",
                }),
                "expired",
            ),
        ),
        (
            "kc-admin-api-scope",
            make_test_jwt_with_claims(
                &serde_json::json!({
                    "sub": "ctrl",
                    "iat": now_unix,
                    "exp": now_unix + 300,
                    "scope": "basic kc-admin-api",
                }),
                "admin-scope",
            ),
        ),
        (
            "non-string-scope-array",
            make_test_jwt_with_claims(
                &serde_json::json!({
                    "sub": "ctrl",
                    "iat": now_unix,
                    "exp": now_unix + 300,
                    "scope": ["kc-admin-api"],
                }),
                "scope-arr",
            ),
        ),
        (
            "realm-management-resource-access",
            make_test_jwt_with_claims(
                &serde_json::json!({
                    "sub": "ctrl",
                    "iat": now_unix,
                    "exp": now_unix + 300,
                    "scope": "basic forgejo-api",
                    "resource_access": {
                        "realm-management": { "roles": ["manage-clients"] }
                    },
                }),
                "realm-mgmt",
            ),
        ),
        (
            "non-object-resource-access",
            make_test_jwt_with_claims(
                &serde_json::json!({
                    "sub": "ctrl",
                    "iat": now_unix,
                    "exp": now_unix + 300,
                    "scope": "basic forgejo-api",
                    "resource_access": ["realm-management"],
                }),
                "ra-arr",
            ),
        ),
        (
            "padded-base64url-segment",
            format!("{padded_hdr}.{valid_payload}.{valid_sig}"),
        ),
        (
            "non-object-jwt-header",
            format!("{non_obj_hdr}.{valid_payload}.{valid_sig}"),
        ),
    ];

    // Mounted Git token files must also enforce `validate_exchanged_git_jwt` for 3-segment JWTs
    // while keeping opaque fallback tokens accepted.
    assert!(
        workspace_controller::git::validate_mounted_git_token(
            "0123456789abcdef0123456789abcdef01234567"
        )
        .is_ok()
    );
    for (label, tok) in &bad_tokens {
        if tok.split('.').count() == 3 && *label != "already-expired-jwt" {
            assert!(
                workspace_controller::git::validate_mounted_git_token(tok).is_err(),
                "validate_mounted_git_token must reject 3-segment JWT case `{label}`"
            );
        }
    }

    for (label, returned_token) in bad_tokens {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token_srv = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let _ = read_plain_http_request(&mut tcp).await.unwrap();
            let body = format!(r#"{{"access_token":"{returned_token}","expires_in":300}}"#);
            let wire = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            tcp.write_all(wire.as_bytes()).await.unwrap();
        });

        let provider = OidcClientAssertionTokenProvider::new(
            &format!("http://127.0.0.1:{}/token", addr.port()),
            "ctrl-oidc-client",
            Some("forgejo-api".to_owned()),
            sa_jwt_path.clone(),
            None,
            true,
        )
        .unwrap();
        let err = provider.fetch_bearer_token().await.unwrap_err();
        assert!(
            matches!(err, GitError::TokenUnavailable { .. }),
            "case `{label}` must fail closed with TokenUnavailable, got {err:?}"
        );
        token_srv.await.unwrap();
    }

    // Cache TTL must clamp against the JWT's own remaining `exp - now` even when `expires_in`
    // is inflated (e.g. `expires_in: 900` on a JWT with only 25s remaining -> never cached).
    let short_exp_jwt = make_test_jwt_with_claims(
        &serde_json::json!({
            "sub": "ctrl",
            "iat": now_unix.saturating_sub(35),
            "exp": now_unix + 25,
            "scope": "basic forgejo-api",
        }),
        "short-remaining",
    );
    let hit_count = Arc::new(AtomicUsize::new(0));
    let hit_count_srv = Arc::clone(&hit_count);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let short_srv = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let _ = read_plain_http_request(&mut tcp).await.unwrap();
            hit_count_srv.fetch_add(1, Ordering::SeqCst);
            let body = format!(r#"{{"access_token":"{short_exp_jwt}","expires_in":900}}"#);
            let wire = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            tcp.write_all(wire.as_bytes()).await.unwrap();
        }
    });
    let clamp_provider = OidcClientAssertionTokenProvider::new(
        &format!("http://127.0.0.1:{}/token", addr.port()),
        "ctrl-oidc-client",
        Some("forgejo-api".to_owned()),
        sa_jwt_path,
        None,
        true,
    )
    .unwrap();
    let _ = clamp_provider.fetch_bearer_token().await.unwrap();
    let _ = clamp_provider.fetch_bearer_token().await.unwrap();
    assert_eq!(
        hit_count.load(Ordering::SeqCst),
        2,
        "JWT with <= 30s remaining must NOT be cached even when response declares expires_in=900"
    );
    short_srv.await.unwrap();
}

/// Live U24 integration test (`#92`, `make verify-git-jwt-live`): proves end-to-end RFC 7523
/// (`federated-jwt`) Bearer JWT authentication from `workspace-controller`'s real
/// `OidcClientAssertionTokenProvider` + `ForgejoGitAdapter` to digest-pinned Forgejo `17.0.1`
/// `AuthorizedIntegration` backed by digest-pinned Keycloak `26.8.2` over strict HTTPS with zero
/// static PATs or static OIDC client secrets, plus fail-closed negative and positive controls.
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires live Keycloak + Forgejo containers via `make verify-git-jwt-live`"]
async fn forgejo_keycloak_live_rfc7523_bearer_jwt_reads_repo_and_posts_statuses() {
    use rustls::pki_types::ServerName;
    use workspace_controller::gate::mtls::{
        build_http1_request, build_https_client_config_from_ca_bundle, http1_roundtrip_tls,
    };
    use workspace_controller::git::{CommitStatusWrite, GitAdapter, GitError, ParsedHttpUrl};

    let env_req = |name: &str| {
        std::env::var(name).unwrap_or_else(|_| {
            panic!("missing required live test env var {name}; run via `make verify-git-jwt-live`")
        })
    };

    let token_endpoint = env_req("WS_GIT_JWT_LIVE_TOKEN_ENDPOINT");
    let kc_admin_url = env_req("WS_GIT_JWT_LIVE_KEYCLOAK_ADMIN_URL");
    let forgejo_api_url = env_req("WS_GIT_JWT_LIVE_FORGEJO_API_URL");
    let ca_bundle = PathBuf::from(env_req("WS_GIT_JWT_LIVE_CA_BUNDLE"));
    let sa_jwt_file = PathBuf::from(env_req("WS_GIT_JWT_LIVE_SA_JWT_FILE"));
    let wrong_sa_jwt_file = PathBuf::from(env_req("WS_GIT_JWT_LIVE_WRONG_SA_JWT_FILE"));
    let client_id = env_req("WS_GIT_JWT_LIVE_CLIENT_ID");
    let wrong_client_id = env_req("WS_GIT_JWT_LIVE_WRONG_CLIENT_ID");
    let oidc_scope = env_req("WS_GIT_JWT_LIVE_OIDC_SCOPE");
    let expected_aud = env_req("WS_GIT_JWT_LIVE_EXPECTED_AUD");
    let repo_slug = env_req("WS_GIT_JWT_LIVE_REPO");
    let forbidden_repo_slug = env_req("WS_GIT_JWT_LIVE_FORBIDDEN_REPO");
    let expected_head_sha = GitSha::parse(&env_req("WS_GIT_JWT_LIVE_HEAD_SHA"), "head").unwrap();
    let pr_number: u64 = env_req("WS_GIT_JWT_LIVE_PR_NUMBER").parse().unwrap();
    let issue_number: u64 = env_req("WS_GIT_JWT_LIVE_ISSUE_NUMBER").parse().unwrap();

    let api_base = forgejo_api_url
        .strip_suffix("/api/v1")
        .unwrap_or(&forgejo_api_url);
    let decl_repo_url = format!("{api_base}/{repo_slug}.git");
    let forbidden_repo_url = format!("{api_base}/{forbidden_repo_slug}.git");
    let status_ctx = StatusContext::parse("workspace").unwrap();

    // 1. Positive path: real OidcClientAssertionTokenProvider (strict HTTPS, zero static PAT/secret)
    //    + real ForgejoGitAdapter.
    let provider = OidcClientAssertionTokenProvider::new(
        &token_endpoint,
        &client_id,
        Some(oidc_scope.clone()),
        sa_jwt_file.clone(),
        Some(ca_bundle.clone()),
        false,
    )
    .unwrap();
    let fg_cfg = ForgejoConfig::new(
        &forgejo_api_url,
        &decl_repo_url,
        status_ctx.clone(),
        Some(ca_bundle.clone()),
    )
    .unwrap();
    let adapter = ForgejoGitAdapter::new(fg_cfg, provider);

    let pr_meta = adapter
        .fetch_pull_request_metadata(pr_number)
        .await
        .unwrap();
    assert_eq!(pr_meta.pr_number, pr_number);
    assert_eq!(pr_meta.head_sha, expected_head_sha);

    let (base_tree, head_tree) = adapter
        .fetch_pull_request_trees(&pr_meta.base_sha, &pr_meta.head_sha)
        .await
        .unwrap();
    assert!(
        base_tree
            .root_entries
            .iter()
            .any(|e| e.name == "installation.yaml"),
        "base tree must read installation.yaml over OIDC Bearer JWT"
    );
    assert!(
        head_tree
            .streams_entries
            .iter()
            .any(|e| e.name == "harbor.yaml"),
        "head tree must read streams/harbor.yaml over OIDC Bearer JWT"
    );

    let board_issue = adapter
        .fetch_board_issue(&repo_slug, issue_number)
        .await
        .unwrap()
        .expect("board issue must exist");
    assert!(!board_issue.closed && !board_issue.is_pull_request);
    assert!(board_issue.labels.iter().any(|l| l == "kind/task"));

    adapter
        .publish_commit_status(
            &pr_meta.head_sha,
            &CommitStatusWrite::new(
                status_ctx.check_context(),
                CommitStatusState::Success,
                "live U24 OIDC Bearer JWT check passed",
                None,
            ),
        )
        .await
        .unwrap();
    adapter
        .publish_commit_status(
            &pr_meta.head_sha,
            &CommitStatusWrite::new(
                status_ctx.gate_context(),
                CommitStatusState::Success,
                "live U24 OIDC Bearer JWT gate passed",
                None,
            ),
        )
        .await
        .unwrap();

    // Verify both posted commit statuses read back from Forgejo using the same OIDC Bearer JWT.
    let readback_provider = OidcClientAssertionTokenProvider::new(
        &token_endpoint,
        &client_id,
        Some(oidc_scope.clone()),
        sa_jwt_file.clone(),
        Some(ca_bundle.clone()),
        false,
    )
    .unwrap();
    let fg_jwt = readback_provider.fetch_bearer_token().await.unwrap();
    let fg_claims = decode_jwt_payload_claims(fg_jwt.expose());
    assert_eq!(
        fg_claims.get("aud").and_then(Value::as_str),
        Some(expected_aud.as_str()),
        "controller forgejo-api JWT must carry exact single-value AuthorizedIntegration aud"
    );
    assert_eq!(
        fg_claims.get("azp").and_then(Value::as_str),
        Some(client_id.as_str()),
        "controller forgejo-api JWT must carry expected azp"
    );

    let tls_cfg = build_https_client_config_from_ca_bundle(&ca_bundle).unwrap();
    let parsed_fg = ParsedHttpUrl::parse(&forgejo_api_url, "apiUrl", false).unwrap();
    let status_path = format!(
        "{}/repos/{}/commits/{}/statuses",
        parsed_fg.base_path, repo_slug, pr_meta.head_sha
    );
    let auth_hdr = format!("Bearer {}", fg_jwt.expose());
    let req_bytes = build_http1_request(
        "GET",
        &status_path,
        &parsed_fg.host_header(),
        &[
            ("Authorization", auth_hdr.as_str()),
            ("Accept", "application/json"),
        ],
        None,
    )
    .unwrap();
    let status_resp = http1_roundtrip_tls(
        &parsed_fg.connect_addr(),
        Arc::clone(&tls_cfg),
        ServerName::try_from(parsed_fg.host.clone()).unwrap(),
        &req_bytes,
        Duration::from_secs(10),
        256 * 1024,
    )
    .await
    .unwrap();
    assert_eq!(status_resp.status_code, 200);
    let statuses_json: Vec<Value> = serde_json::from_slice(&status_resp.body).unwrap();
    let ctx_states: BTreeMap<String, String> = statuses_json
        .iter()
        .filter_map(|s| {
            Some((
                s.get("context")?.as_str()?.to_owned(),
                s.get("status")?.as_str()?.to_owned(),
            ))
        })
        .collect();
    assert_eq!(
        ctx_states.get("workspace/check").map(String::as_str),
        Some("success")
    );
    assert_eq!(
        ctx_states.get("workspace/gate").map(String::as_str),
        Some("success")
    );

    // 2. Negative 1: unscoped token (verified missing `forgejo-api` audience) -> Forgejo 401.
    let unscoped_provider = OidcClientAssertionTokenProvider::new(
        &token_endpoint,
        &client_id,
        None,
        sa_jwt_file.clone(),
        Some(ca_bundle.clone()),
        false,
    )
    .unwrap();
    let unscoped_jwt = unscoped_provider.fetch_bearer_token().await.unwrap();
    let unscoped_claims = decode_jwt_payload_claims(unscoped_jwt.expose());
    let unscoped_has_aud = match unscoped_claims.get("aud") {
        Some(Value::String(s)) => s == &expected_aud,
        Some(Value::Array(arr)) => arr
            .iter()
            .any(|v| v.as_str() == Some(expected_aud.as_str())),
        _ => false,
    };
    assert!(
        !unscoped_has_aud,
        "unscoped JWT must NOT carry expected AuthorizedIntegration aud {expected_aud}, got {unscoped_claims}"
    );
    let unscoped_adapter = ForgejoGitAdapter::new(
        ForgejoConfig::new(
            &forgejo_api_url,
            &decl_repo_url,
            status_ctx.clone(),
            Some(ca_bundle.clone()),
        )
        .unwrap(),
        unscoped_provider,
    );
    let err_unscoped = unscoped_adapter
        .fetch_pull_request_metadata(pr_number)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err_unscoped,
            GitError::HttpStatus {
                status_code: 401,
                ..
            }
        ),
        "unscoped JWT without Forgejo aud must fail with 401, got {err_unscoped:?}"
    );

    // 3. Negative 2: wrong client (`azp=wrong-client`) WITH verified matching `aud` -> Forgejo 401.
    //    Assert decoded JWT claims (`aud == expected`, `azp == wrong_client_id`) before calling
    //    Forgejo so this proves `--claim-eq azp` actually rejected the token (not a missing aud).
    let wrong_azp_provider = OidcClientAssertionTokenProvider::new(
        &token_endpoint,
        &wrong_client_id,
        Some(oidc_scope.clone()),
        wrong_sa_jwt_file,
        Some(ca_bundle.clone()),
        false,
    )
    .unwrap();
    let wrong_jwt = wrong_azp_provider.fetch_bearer_token().await.unwrap();
    let wrong_claims = decode_jwt_payload_claims(wrong_jwt.expose());
    assert_eq!(
        wrong_claims.get("aud").and_then(Value::as_str),
        Some(expected_aud.as_str()),
        "wrong-client JWT must carry the exact AuthorizedIntegration audience to prove --claim-eq azp"
    );
    assert_eq!(
        wrong_claims.get("azp").and_then(Value::as_str),
        Some(wrong_client_id.as_str()),
        "wrong-client JWT must carry azp=wrong-client"
    );
    let wrong_azp_adapter = ForgejoGitAdapter::new(
        ForgejoConfig::new(
            &forgejo_api_url,
            &decl_repo_url,
            status_ctx.clone(),
            Some(ca_bundle.clone()),
        )
        .unwrap(),
        wrong_azp_provider,
    );
    let err_wrong_azp = wrong_azp_adapter
        .fetch_pull_request_metadata(pr_number)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err_wrong_azp,
            GitError::HttpStatus {
                status_code: 401,
                ..
            }
        ),
        "wrong azp claim must fail with 401 even with valid aud, got {err_wrong_azp:?}"
    );

    // 4. Negative 3: same-repo Forgejo call excluded by `--scope write:repository,read:issue,write:issue`
    //    (`GET /repos/{repo_slug}/notifications` requires `read:notification`) -> Forgejo 403.
    let notif_path = format!("{}/repos/{}/notifications", parsed_fg.base_path, repo_slug);
    let notif_req = build_http1_request(
        "GET",
        &notif_path,
        &parsed_fg.host_header(),
        &[
            ("Authorization", auth_hdr.as_str()),
            ("Accept", "application/json"),
        ],
        None,
    )
    .unwrap();
    let notif_resp = http1_roundtrip_tls(
        &parsed_fg.connect_addr(),
        Arc::clone(&tls_cfg),
        ServerName::try_from(parsed_fg.host.clone()).unwrap(),
        &notif_req,
        Duration::from_secs(10),
        256 * 1024,
    )
    .await
    .unwrap();
    assert_eq!(
        notif_resp.status_code, 403,
        "out-of-scope same-repo call (/notifications) must be rejected with 403 by --scope, got {}",
        notif_resp.status_code
    );
    let notif_body = String::from_utf8_lossy(&notif_resp.body).to_ascii_lowercase();
    assert!(
        notif_body.contains("scope") || notif_body.contains("notification"),
        "expected Forgejo 403 body to indicate missing token scope, got: {notif_body:?}"
    );

    // 5. Negative 4: valid `workspace-controller` `forgejo-api` JWT targeting sibling private repo
    //    (where `ws-controller` IS a collaborator) -> Forgejo `--repo` confinement returns 404.
    let forbidden_provider = OidcClientAssertionTokenProvider::new(
        &token_endpoint,
        &client_id,
        Some(oidc_scope.clone()),
        sa_jwt_file.clone(),
        Some(ca_bundle.clone()),
        false,
    )
    .unwrap();
    let forbidden_adapter = ForgejoGitAdapter::new(
        ForgejoConfig::new(
            &forgejo_api_url,
            &forbidden_repo_url,
            status_ctx,
            Some(ca_bundle.clone()),
        )
        .unwrap(),
        forbidden_provider,
    );
    let err_cross_repo = forbidden_adapter
        .list_all_open_pull_requests()
        .await
        .unwrap_err();
    assert!(
        matches!(
            err_cross_repo,
            GitError::HttpStatus {
                status_code: 404,
                ..
            }
        ),
        "sibling repo outside AuthorizedIntegration --repo must fail with 404, got {err_cross_repo:?}"
    );

    // 6. Defense-in-depth (M5) + Negative 5 + Keycloak Admin API positive control:
    //    (a) `OidcClientAssertionTokenProvider` itself refuses to return a `kc-admin-api` /
    //        `realm-management` token for Git use before any request reaches Forgejo.
    let kc_admin_provider = OidcClientAssertionTokenProvider::new(
        &token_endpoint,
        &client_id,
        Some("kc-admin-api".to_owned()),
        sa_jwt_file.clone(),
        Some(ca_bundle.clone()),
        false,
    )
    .unwrap();
    let err_local_admin_refusal = kc_admin_provider.fetch_bearer_token().await.unwrap_err();
    assert!(
        matches!(
            err_local_admin_refusal,
            GitError::TokenUnavailable { reason }
                if reason.contains("kc-admin-api") || reason.contains("realm-management")
        ),
        "Git OidcClientAssertionTokenProvider must refuse kc-admin-api/realm-management JWT with explicit privilege reason, got {err_local_admin_refusal:?}"
    );

    //    (b) Exchange `kc-admin-api` directly against Keycloak's token endpoint and prove:
    //        - Positive control: `kc-admin-api` token receives HTTP 200 on Keycloak Admin API.
    //        - Negative control: presenting that same `kc-admin-api` token directly to Forgejo
    //          returns HTTP 401 (Forgejo independently rejects admin tokens).
    //        - Negative control: presenting the `forgejo-api` token to that same Keycloak Admin
    //          API URL returns HTTP 401/403 (strict bidirectional privilege isolation).
    let parsed_tok = ParsedHttpUrl::parse(&token_endpoint, "tokenEndpoint", false).unwrap();
    let raw_sa = fs::read_to_string(&sa_jwt_file).unwrap();
    let raw_form = format!(
        "grant_type=client_credentials&client_id={}&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion={}&scope=kc-admin-api",
        client_id,
        raw_sa.trim()
    );
    let tok_req = build_http1_request(
        "POST",
        &parsed_tok.base_path,
        &parsed_tok.host_header(),
        &[
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Accept", "application/json"),
        ],
        Some(raw_form.as_bytes()),
    )
    .unwrap();
    let tok_resp = http1_roundtrip_tls(
        &parsed_tok.connect_addr(),
        Arc::clone(&tls_cfg),
        ServerName::try_from(parsed_tok.host.clone()).unwrap(),
        &tok_req,
        Duration::from_secs(10),
        256 * 1024,
    )
    .await
    .unwrap();
    assert_eq!(
        tok_resp.status_code, 200,
        "direct kc-admin-api exchange must succeed"
    );
    let tok_json: Value = serde_json::from_slice(&tok_resp.body).unwrap();
    let kc_admin_jwt = tok_json
        .get("access_token")
        .and_then(Value::as_str)
        .expect("kc-admin-api exchange must return access_token");
    let kc_admin_auth_hdr = format!("Bearer {kc_admin_jwt}");

    let parsed_kc_admin = ParsedHttpUrl::parse(&kc_admin_url, "adminUrl", false).unwrap();
    let kc_pos_req = build_http1_request(
        "GET",
        &parsed_kc_admin.base_path,
        &parsed_kc_admin.host_header(),
        &[
            ("Authorization", kc_admin_auth_hdr.as_str()),
            ("Accept", "application/json"),
        ],
        None,
    )
    .unwrap();
    let kc_pos_resp = http1_roundtrip_tls(
        &parsed_kc_admin.connect_addr(),
        Arc::clone(&tls_cfg),
        ServerName::try_from(parsed_kc_admin.host.clone()).unwrap(),
        &kc_pos_req,
        Duration::from_secs(10),
        256 * 1024,
    )
    .await
    .unwrap();
    assert_eq!(
        kc_pos_resp.status_code, 200,
        "positive control: controller kc-admin-api token must get HTTP 200 on Keycloak Admin API, got {}",
        kc_pos_resp.status_code
    );

    let fg_pr_path = format!(
        "{}/repos/{}/pulls/{}",
        parsed_fg.base_path, repo_slug, pr_number
    );
    let fg_admin_req = build_http1_request(
        "GET",
        &fg_pr_path,
        &parsed_fg.host_header(),
        &[
            ("Authorization", kc_admin_auth_hdr.as_str()),
            ("Accept", "application/json"),
        ],
        None,
    )
    .unwrap();
    let fg_admin_resp = http1_roundtrip_tls(
        &parsed_fg.connect_addr(),
        Arc::clone(&tls_cfg),
        ServerName::try_from(parsed_fg.host.clone()).unwrap(),
        &fg_admin_req,
        Duration::from_secs(10),
        256 * 1024,
    )
    .await
    .unwrap();
    assert_eq!(
        fg_admin_resp.status_code, 401,
        "kc-admin-api token presented directly to Forgejo must be rejected with 401, got {}",
        fg_admin_resp.status_code
    );

    let kc_neg_req = build_http1_request(
        "GET",
        &parsed_kc_admin.base_path,
        &parsed_kc_admin.host_header(),
        &[
            ("Authorization", auth_hdr.as_str()),
            ("Accept", "application/json"),
        ],
        None,
    )
    .unwrap();
    let kc_neg_resp = http1_roundtrip_tls(
        &parsed_kc_admin.connect_addr(),
        Arc::clone(&tls_cfg),
        ServerName::try_from(parsed_kc_admin.host.clone()).unwrap(),
        &kc_neg_req,
        Duration::from_secs(10),
        256 * 1024,
    )
    .await
    .unwrap();
    assert!(
        matches!(kc_neg_resp.status_code, 401 | 403),
        "forgejo-api token must be rejected by Keycloak Admin API (401/403), got {}",
        kc_neg_resp.status_code
    );
}
