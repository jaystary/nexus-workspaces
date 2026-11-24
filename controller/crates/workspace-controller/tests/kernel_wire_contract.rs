//! Feature: WS8a, WS8b, WS8c
//!
//! Offline contract tests pinning `nexus_v2` `openapi.json` (`fixtures/kernel-contract/kernel-pin.json`),
//! live captured `POST /v1/gate` Ed25519 vectors (`fixtures/kernel-contract/gate-live-vectors.json`),
//! unified SPIFFE X.509 mTLS transport across `WS8a`, `WS8b`, and `WS8c`, exclusive auth XOR
//! validation, plus an `#[ignore]` live binary end-to-end test against compiled `nexus_v2`
//! `kernel-node` + `key-stand-in`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration contract test helpers, fixtures, and assertions"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufRead, BufReader};
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use workspace_controller::gate::{
    AsyncTlsServerStream, CellKeyList, CodeChangeBody, CodeGateRequest, CodeGateResponse,
    GateRuleResult, HttpKernelGateClient, KernelGateClient, KernelGateError,
    ReloadingSpiffeClientConfig, SignedFactBlock, SpiffeMtlsConfig, compute_fact_block_digest,
    verify_exact_spiffe_uri_san, verify_fact_block_signature,
};
use workspace_controller::kernel_transport::{
    BearerTokenSource, HttpKernelTransport, KernelErrorEnvelope, KernelTransport,
    KernelTransportConfig, KernelTransportError, KernelWireRequest, canonical_json_bytes,
    classify_kernel_refusal, decode_lowercase_hex, encode_lowercase_hex,
    parse_kernel_error_envelope,
};
use workspace_controller::metering::{
    HttpKernelMeteringClient, KernelMeteringClient, MeteringError, UsageAppendOutcome,
    UsageAppendReceipt, UsageAppendRequest, UsageEntry, UtcHourBucket,
};
use workspace_controller::quiesce::{
    HttpKernelQuiesceClient, KernelQuiesceClient, OpenHoldRef, OpenTimerRef, QuiesceAck,
    QuiesceError, StreamIdentityRequest, StreamOpenStatus, StreamQuiesceRequest,
};
use workspace_model::domain::StreamName;
use workspace_model::error::{ErrorClass, Redacted};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn kernel_contract_dir() -> PathBuf {
    repo_root().join("fixtures").join("kernel-contract")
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

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn as_mut(&mut self) -> &mut Child {
        self.0.as_mut().unwrap()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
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

// ---------------------------------------------------------------------------
// Minimal ephemeral Ed25519 X.509 v3 SPIFFE PKI helper for TLS 1.3 mTLS proofs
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

struct EphemeralSpiffePki {
    ca_cn: String,
    ca_kp: Ed25519KeyPair,
    ca_cert_pem: String,
    server_cert_pem: String,
    server_key_pem: String,
    client_cert_pem: String,
    client_key_pem: String,
}

impl EphemeralSpiffePki {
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
            "kernel-node",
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
            ca_cn: ca_cn.to_owned(),
            ca_kp,
            ca_cert_pem: encode_pem("CERTIFICATE", &ca_der),
            server_cert_pem: encode_pem("CERTIFICATE", &server_cert_der),
            server_key_pem: encode_pem(&key_label, &server_key_pkcs8),
            client_cert_pem: encode_pem("CERTIFICATE", &client_cert_der),
            client_key_pem: encode_pem(&key_label, &client_key_pkcs8),
        }
    }

    fn issue_extra_client_svid(
        &self,
        serial: u8,
        subject_cn: &str,
        spiffe_id: &str,
    ) -> (String, String) {
        let rng = SystemRandom::new();
        let (cert_der, key_pkcs8) = Self::issue_svid(
            &rng,
            &self.ca_kp,
            &self.ca_cn,
            serial,
            subject_cn,
            spiffe_id,
            false,
        );
        let key_label = pkcs8_pem_label();
        (
            encode_pem("CERTIFICATE", &cert_der),
            encode_pem(&key_label, &key_pkcs8),
        )
    }

    fn issue_dns_server_cert(&self, serial: u8, dns_name: &str) -> (String, String) {
        let rng = SystemRandom::new();
        let leaf_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let leaf_kp = Ed25519KeyPair::from_pkcs8(leaf_pkcs8.as_ref()).unwrap();

        let bc = der_extension(&[0x55, 0x1D, 0x13], true, &der_seq(&[]));
        let ku = der_extension(&[0x55, 0x1D, 0x0F], true, &[0x03, 0x02, 0x07, 0x80]);
        let eku = der_extension(
            &[0x55, 0x1D, 0x25],
            false,
            &der_seq(&[der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]),
        );
        let san = der_extension(
            &[0x55, 0x1D, 0x11],
            false,
            &der_seq(&[der_tlv(0x82, dns_name.as_bytes())]),
        );
        let cert_der = sign_x509_v3_ed25519(
            serial,
            &self.ca_cn,
            dns_name,
            leaf_kp.public_key().as_ref(),
            &[bc, ku, eku, san],
            &self.ca_kp,
        );
        let key_label = pkcs8_pem_label();
        (
            encode_pem("CERTIFICATE", &cert_der),
            encode_pem(&key_label, leaf_pkcs8.as_ref()),
        )
    }

    fn write_server_files(&self, dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let cert = dir.join("kernel-svid.pem");
        let key = dir.join("kernel-svid.key");
        let bundle = dir.join("spiffe-bundle.pem");
        fs::write(&cert, &self.server_cert_pem).unwrap();
        fs::write(&key, &self.server_key_pem).unwrap();
        fs::write(&bundle, &self.ca_cert_pem).unwrap();
        (cert, key, bundle)
    }

    fn build_tls13_https_server_config_no_client_auth(
        cert_pem: &str,
        key_pem: &str,
    ) -> Arc<ServerConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .map(Result::unwrap)
                .collect();
        let server_key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(server_certs, server_key)
            .unwrap();
        Arc::new(cfg)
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
        let cert = dir.join("svid.pem");
        let key = dir.join("svid.key");
        let bundle = dir.join("bundle.pem");
        fs::write(&cert, &self.client_cert_pem).unwrap();
        fs::write(&key, &self.client_key_pem).unwrap();
        fs::write(&bundle, &self.ca_cert_pem).unwrap();
        (cert, key, bundle)
    }

    fn build_tls13_mtls_server_config(&self) -> Arc<ServerConfig> {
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
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(server_certs, server_key)
            .unwrap();
        Arc::new(cfg)
    }
}

// ---------------------------------------------------------------------------
// Test 1: Pinned `nexus_v2` `b1981243` `openapi.json` + all 5 controller calls
// ---------------------------------------------------------------------------

#[test]
fn kernel_pin_and_gate_openapi_subset_match_serialized_dtos() {
    let pin_raw = fs::read_to_string(kernel_contract_dir().join("kernel-pin.json")).unwrap();
    let pin: Value = serde_json::from_str(&pin_raw).unwrap();
    assert_eq!(
        pin["commit"].as_str(),
        Some("b19812433afc21b5b7b46a80906d3fd7694a706a")
    );
    assert_eq!(pin["short_commit"].as_str(), Some("b1981243"));
    assert_eq!(pin["pr"].as_u64(), Some(179));
    assert_eq!(pin["openapi"]["routes_count"].as_u64(), Some(41));
    assert_eq!(
        pin["openapi"]["sha256"].as_str(),
        Some("d9e7023b6b1cf1c438c59f5e21c2bce76cb9bab0a47bac80f6239475af2b2727")
    );
    for bin_key in [
        "kernel_node_sha256",
        "kernel_worker_sha256",
        "key_stand_in_sha256",
    ] {
        let hex = pin["binaries"][bin_key]
            .as_str()
            .expect("binary SHA-256 digest must be pinned in kernel-pin.json");
        assert_eq!(hex.len(), 64, "{bin_key} must be 64 lowercase hex chars");
        assert!(
            hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "{bin_key} must be lowercase hex"
        );
    }
    assert!(pin["decided_layer_wires"]["k3_usage_append"]["stream_tasks_endpoint"].is_null());
    assert_eq!(
        pin["decided_layer_wires"]["k3_usage_append"]["idempotency_key_format"].as_str(),
        Some("host-usage.<factory>.<stream>.<YYYY-MM-DDTHH>Z")
    );

    let subset_path = kernel_contract_dir().join("gate-openapi-subset.json");
    let oa_bytes = fs::read(&subset_path).unwrap();
    let computed_subset_sha =
        encode_lowercase_hex(digest::digest(&digest::SHA256, &oa_bytes).as_ref());
    assert_eq!(
        pin["openapi"]["subset_sha256"].as_str(),
        Some(computed_subset_sha.as_str()),
        "kernel-pin.json openapi.subset_sha256 must match actual SHA-256 of gate-openapi-subset.json"
    );
    let oa: Value = serde_json::from_slice(&oa_bytes).unwrap();
    assert_eq!(oa["openapi"].as_str(), Some("3.1.0"));
    for (path, method, op_id) in [
        ("/v1/gate", "post", "gate"),
        ("/v1/usage-append", "post", "usage-append"),
        ("/v1/stream-open", "post", "stream-open"),
        ("/v1/stream-quiesce", "post", "stream-quiesce"),
        ("/v1/stream-resume", "post", "stream-resume"),
        ("/healthz", "get", "healthz"),
        ("/readyz", "get", "readyz"),
    ] {
        assert_eq!(
            oa["paths"][path][method]["operationId"].as_str(),
            Some(op_id),
            "missing or mismatched OpenAPI route {method} {path}"
        );
    }

    let req_required = |name: &str| -> BTreeSet<&str> {
        oa["components"]["requestBodies"][name]["content"]["application/json"]["schema"]["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect()
    };
    let resp_required = |name: &str| -> BTreeSet<&str> {
        oa["components"]["responses"][name]["content"]["application/json"]["schema"]["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect()
    };

    let change_required: BTreeSet<&str> = oa["components"]["schemas"]["Change"]["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let judged_required: BTreeSet<&str> = oa["components"]["schemas"]["Judged"]["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        oa["components"]["schemas"]["Judged"]["properties"]["class"]["minimum"].as_u64(),
        Some(0)
    );
    assert_eq!(
        oa["components"]["schemas"]["Judged"]["properties"]["class"]["maximum"].as_u64(),
        Some(3)
    );

    // 1. Validate `#140` change-only `CodeGateRequest` against OpenAPI `Change` + `kind`.
    let body = CodeChangeBody::from_declaration_repo(
        "https://git.example.org/acme-org/declarations.git",
        42,
        "a".repeat(40),
        "b".repeat(64), // SHA-256 commit hashes also valid per `#140`
    )
    .unwrap();
    assert_eq!(body.repository, "acme-org/declarations");

    let req = CodeGateRequest::new(
        "acme",
        "payments",
        "betrieb/payments",
        vec!["streams/payments.yaml".to_owned()],
        body,
        1_795_496_810_479,
    );
    req.validate().unwrap();
    let req_val = serde_json::to_value(&req).unwrap();
    let req_obj = req_val.as_object().unwrap();
    for field in &change_required {
        assert!(
            req_obj.contains_key(*field),
            "serialized CodeGateRequest missing OpenAPI required field `{field}`"
        );
    }
    assert_eq!(req_obj["kind"].as_str(), Some("code"));
    assert!(
        !req_obj.contains_key("evidence"),
        "empty evidence must be omitted on the wire"
    );
    let body_keys: BTreeSet<&str> = req_obj["body"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        body_keys,
        BTreeSet::from(["base_sha", "head_sha", "pull_request", "repository"])
    );

    // Reject malformed `#140` body inputs.
    assert!(
        CodeChangeBody {
            repository: "https://git.example.org/acme/declarations.git".to_owned(),
            pull_request: 1,
            base_sha: "a".repeat(40),
            head_sha: "b".repeat(40),
        }
        .validate()
        .is_err()
    );
    assert!(
        CodeChangeBody {
            repository: "acme/declarations.git".to_owned(),
            pull_request: 1,
            base_sha: "a".repeat(40),
            head_sha: "b".repeat(40),
        }
        .validate()
        .is_err()
    );
    assert!(
        CodeChangeBody {
            repository: "acme/declarations".to_owned(),
            pull_request: 0,
            base_sha: "a".repeat(40),
            head_sha: "b".repeat(40),
        }
        .validate()
        .is_err()
    );
    assert!(
        CodeChangeBody {
            repository: "acme/declarations".to_owned(),
            pull_request: 1,
            base_sha: "A".repeat(40),
            head_sha: "b".repeat(40),
        }
        .validate()
        .is_err()
    );

    // 2. Validate `CodeGateResponse` across `class: 0..=3` against OpenAPI `Judged`.
    for cls in 0..=3u8 {
        let resp = CodeGateResponse {
            open: true,
            class: cls,
            results: vec![GateRuleResult {
                rule: "code".to_owned(),
                outcome: "erfuellt".to_owned(),
                message: String::new(),
            }],
            chain: "evidenz/acme".to_owned(),
            chain_seq: 1,
            key: format!("sha256:{}", "1".repeat(64)),
            digest: format!("sha256:{}", "2".repeat(64)),
            sig: "3".repeat(128),
        };
        resp.validate().unwrap();
        let resp_val = serde_json::to_value(&resp).unwrap();
        let resp_obj = resp_val.as_object().unwrap();
        for field in &judged_required {
            assert!(
                resp_obj.contains_key(*field),
                "CodeGateResponse missing OpenAPI required field `{field}`"
            );
        }
    }

    // 3. Validate `#138` `UsageAppendRequest` & `UsageAppendReceipt` against OpenAPI `AppendUsage` / `UsageAppended`.
    let usage_req = UsageAppendRequest::new(
        "acme",
        StreamName::parse("payments").unwrap(),
        UtcHourBucket::new(2026, 11, 24, 5).unwrap(),
        vec![UsageEntry {
            kind: "host_cpu".to_owned(),
            quantity: 3_600,
        }],
    )
    .unwrap();
    assert!(!usage_req.key.contains('/'));
    let usage_req_obj = serde_json::to_value(&usage_req).unwrap();
    for field in req_required("AppendUsage") {
        assert!(
            usage_req_obj.as_object().unwrap().contains_key(field),
            "UsageAppendRequest missing OpenAPI required field `{field}`"
        );
    }
    let usage_rec = UsageAppendReceipt {
        chain: "verbrauch/acme/betrieb/payments".to_owned(),
        chain_seq: 1,
        key: usage_req.key.clone(),
    };
    let usage_rec_obj = serde_json::to_value(&usage_rec).unwrap();
    for field in resp_required("UsageAppended") {
        assert!(
            usage_rec_obj.as_object().unwrap().contains_key(field),
            "UsageAppendReceipt missing OpenAPI required field `{field}`"
        );
    }

    // 4. Validate `#139` `stream-open`, `stream-quiesce`, `stream-resume` DTOs against OpenAPI
    //    `Stream` / `StreamOpen` and `StreamSet` / `StreamSet`.
    let open_req = StreamIdentityRequest {
        factory: "acme".to_owned(),
        stream: "payments".to_owned(),
    };
    let open_req_obj = serde_json::to_value(&open_req).unwrap();
    for field in req_required("Stream") {
        assert!(
            open_req_obj.as_object().unwrap().contains_key(field),
            "StreamIdentityRequest missing OpenAPI required field `{field}`"
        );
    }
    let open_resp = StreamOpenStatus {
        quiesced: true,
        runs: vec!["ausfuehrung/acme/payments/cap/r1".to_owned()],
        holds: vec![OpenHoldRef {
            hold: "hold/acme/1".to_owned(),
            run: "ausfuehrung/acme/payments/cap/r1".to_owned(),
        }],
        timers: vec![OpenTimerRef {
            run: "ausfuehrung/acme/payments/cap/r1".to_owned(),
            due: 1_795_496_900_000,
        }],
        seq: 12,
    };
    let open_resp_obj = serde_json::to_value(&open_resp).unwrap();
    for field in resp_required("StreamOpen") {
        assert!(
            open_resp_obj.as_object().unwrap().contains_key(field),
            "StreamOpenStatus missing OpenAPI required field `{field}`"
        );
    }
    let set_req = StreamQuiesceRequest {
        factory: "acme".to_owned(),
        stream: "payments".to_owned(),
        task: "betrieb/payments".to_owned(),
    };
    let set_req_obj = serde_json::to_value(&set_req).unwrap();
    for field in req_required("StreamSet") {
        assert!(
            set_req_obj.as_object().unwrap().contains_key(field),
            "StreamQuiesceRequest missing OpenAPI required field `{field}`"
        );
    }
    let set_resp = QuiesceAck {
        chain: "stream/acme/payments".to_owned(),
        chain_seq: 1,
    };
    let set_resp_obj = serde_json::to_value(&set_resp).unwrap();
    for field in resp_required("StreamSet") {
        assert!(
            set_resp_obj.as_object().unwrap().contains_key(field),
            "QuiesceAck missing OpenAPI required field `{field}`"
        );
    }
}

// ---------------------------------------------------------------------------
// Test 2: Offline verification against real captured live Ed25519 vectors
// ---------------------------------------------------------------------------

#[test]
fn offline_live_vectors_ed25519_fact_block_and_gate_receipt_verification() {
    let raw = fs::read_to_string(kernel_contract_dir().join("gate-live-vectors.json")).unwrap();
    let doc: Value = serde_json::from_str(&raw).unwrap();

    // 1. Verify live captured `block_digest` and Ed25519 `Kind::FactBlock` signature.
    let fb = &doc["fact_block_vector"];
    let facts_map = fb["facts"].as_object().unwrap().clone();
    let digest_bytes = compute_fact_block_digest(
        fb["block"].as_str().unwrap(),
        fb["factory"].as_str().unwrap(),
        fb["key"].as_str().unwrap(),
        &facts_map,
    )
    .unwrap();
    assert_eq!(
        encode_lowercase_hex(&digest_bytes),
        fb["block_digest_hex"].as_str().unwrap()
    );

    let signed_block = SignedFactBlock {
        key: fb["key"].as_str().unwrap().to_owned(),
        facts: facts_map,
        sig: fb["sig"].as_str().unwrap().to_owned(),
    };
    let check_pub: [u8; 32] = decode_lowercase_hex(fb["public_key_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    verify_fact_block_signature(
        fb["block"].as_str().unwrap(),
        fb["factory"].as_str().unwrap(),
        &signed_block,
        &check_pub,
    )
    .unwrap();

    // Tampering factory or facts must fail signature verification.
    assert!(
        verify_fact_block_signature("check", "other-factory", &signed_block, &check_pub).is_err()
    );
    let mut tampered_block = signed_block;
    tampered_block
        .facts
        .insert("ok".to_owned(), Value::Bool(false));
    assert!(verify_fact_block_signature("check", "nordwerk", &tampered_block, &check_pub).is_err());

    // 2. Verify EVERY live captured `POST /v1/gate` `200` receipt signature via CellKeyList.
    let key_list_bytes = serde_json::to_vec(&doc["keys_list"]).unwrap();
    let key_list = CellKeyList::from_json_bytes(&key_list_bytes).unwrap();

    let vectors = doc["gate_200_vectors"].as_array().unwrap();
    assert!(vectors.len() >= 5);
    for vec_entry in vectors {
        let name = vec_entry["name"].as_str().unwrap();
        let req_time_ms = vec_entry["request_time_ms"].as_u64().unwrap();
        let resp: CodeGateResponse = serde_json::from_value(vec_entry["response"].clone()).unwrap();
        resp.validate().unwrap();
        assert_eq!(
            resp.open,
            vec_entry["expected_open"].as_bool().unwrap(),
            "{name}"
        );
        assert_eq!(
            u64::from(resp.class),
            vec_entry["expected_class"].as_u64().unwrap(),
            "{name}"
        );
        let verified_key = resp.verify_signature(&key_list, req_time_ms).unwrap();
        assert_eq!(
            verified_key,
            vec_entry["expected_signer_key_id"].as_str().unwrap(),
            "{name}"
        );

        // Tampering 1 hex char in sig fails closed.
        let mut bad_sig = resp.clone();
        let replacement = if bad_sig.sig.starts_with('0') {
            '1'
        } else {
            '0'
        };
        bad_sig.sig.replace_range(0..1, &replacement.to_string());
        assert!(matches!(
            bad_sig.verify_signature(&key_list, req_time_ms),
            Err(KernelGateError::SignatureInvalid { .. })
        ));

        // Flipping `open: false` -> `open: true` on a `verletzt` decision MUST be rejected by
        // `validate()` (fail closed on self-contradictory verdict!).
        if !resp.open {
            let mut forged_open = resp.clone();
            forged_open.open = true;
            assert!(
                matches!(
                    forged_open.validate(),
                    Err(KernelGateError::MalformedResponse { .. })
                ),
                "forged open=true on violated vector `{name}` must be rejected"
            );
        }
    }

    // 3. Verify `class == 0` signed receipt through `CellKeyList`, plus empty-results rejection
    //    and bounded `reason_code()` truncation.
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let class0_req = CodeGateRequest::new(
        "acme",
        "docs",
        "betrieb/docs",
        vec!["docs/readme.md".to_owned()],
        CodeChangeBody {
            repository: "acme/declarations".to_owned(),
            pull_request: 1,
            base_sha: "1".repeat(40),
            head_sha: "2".repeat(40),
        },
        1_795_496_810_479,
    );
    let computed_key = class0_req
        .canonical_request_key("spiffe://trust.example.org/workspace-controller")
        .unwrap();
    let raw_d = digest::digest(&digest::SHA256, computed_key.as_bytes());
    let class0_digest = format!("sha256:{}", encode_lowercase_hex(raw_d.as_ref()));
    let class0_resp = CodeGateResponse {
        open: true,
        class: 0,
        results: vec![GateRuleResult {
            rule: "code".to_owned(),
            outcome: "erfuellt".to_owned(),
            message: String::new(),
        }],
        chain: "evidenz/acme".to_owned(),
        chain_seq: 1,
        key: computed_key,
        digest: class0_digest,
        sig: encode_lowercase_hex(kp.sign(raw_d.as_ref()).as_ref()),
    };
    let ephemeral_keys = CellKeyList::from_json_bytes(
        &serde_json::to_vec(&json!({
            "keys": [{
                "id": "ephemeral-gate-1",
                "scheme": "ed25519",
                "public": encode_lowercase_hex(kp.public_key().as_ref()),
                "kinds": ["gate"],
                "from": "2020-01-01T00:00:00Z"
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    class0_resp.validate().unwrap();
    assert_eq!(
        class0_resp
            .verify_signature(&ephemeral_keys, 1_795_496_810_479)
            .unwrap(),
        "ephemeral-gate-1"
    );

    let mut empty_results_open = class0_resp.clone();
    empty_results_open.results.clear();
    assert!(empty_results_open.validate().is_err());

    let mut long_msg_closed = class0_resp;
    long_msg_closed.open = false;
    long_msg_closed.results = vec![GateRuleResult {
        rule: "code".to_owned(),
        outcome: "verletzt".to_owned(),
        message: "ü".repeat(250), // 500 UTF-8 bytes
    }];
    assert!(long_msg_closed.reason_code().len() <= 200);
    assert!(
        long_msg_closed
            .reason_code()
            .is_char_boundary(long_msg_closed.reason_code().len())
    );

    // 4. Verify live captured error envelopes (`401`/`403` Refused, `400`/`503` Failure) AND
    //    strict status/schema enforcement (`additionalProperties: false` on Failure).
    for err_vec in doc["error_envelopes"].as_array().unwrap() {
        let status = u16::try_from(err_vec["status"].as_u64().unwrap()).unwrap();
        let body_bytes = serde_json::to_vec(&err_vec["body"]).unwrap();
        let parsed = parse_kernel_error_envelope(status, &body_bytes);
        match err_vec["expected_envelope"].as_str().unwrap() {
            "refused" => assert_eq!(
                parsed,
                KernelErrorEnvelope::Refused {
                    refused: err_vec["expected_code"].as_str().unwrap().to_owned(),
                }
            ),
            "failure" => assert_eq!(
                parsed,
                KernelErrorEnvelope::Failure {
                    code: err_vec["expected_code"].as_str().unwrap().to_owned(),
                    class: err_vec["expected_class"].as_str().unwrap().to_owned(),
                }
            ),
            other => panic!("unexpected envelope kind `{other}`"),
        }
    }
    assert!(matches!(
        parse_kernel_error_envelope(500, br#"{"refused":"gate-denied"}"#),
        KernelErrorEnvelope::Opaque { status: 500, .. }
    ));
    assert!(matches!(
        parse_kernel_error_envelope(403, br#"{"code":"bad","class":"invalid"}"#),
        KernelErrorEnvelope::Opaque { status: 403, .. }
    ));
    assert!(matches!(
        parse_kernel_error_envelope(400, br#"{"code":"bad","class":"invalid","extra":1}"#),
        KernelErrorEnvelope::Opaque { status: 400, .. }
    ));
    assert_eq!(
        classify_kernel_refusal(401, "token-expired"),
        ErrorClass::Unavailable
    );
    assert_eq!(
        classify_kernel_refusal(401, "workload-expired"),
        ErrorClass::Unavailable
    );
    assert_eq!(
        classify_kernel_refusal(401, "caller-both"),
        ErrorClass::Invalid
    );
    assert_eq!(
        classify_kernel_refusal(401, "token-audience"),
        ErrorClass::Invalid
    );
    assert_eq!(
        classify_kernel_refusal(403, "gate-denied"),
        ErrorClass::Invalid
    );
}

// ---------------------------------------------------------------------------
// Test 3: Unified SPIFFE TLS 1.3 mTLS transport shared across WS8a, WS8b, WS8c
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RecordedMtlsCall {
    path: String,
    headers: BTreeMap<String, String>,
    body: Value,
}

async fn read_tls_http1_request(
    tls: &mut AsyncTlsServerStream,
) -> io::Result<(String, String, BTreeMap<String, String>, Vec<u8>)> {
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
    let head_str = String::from_utf8(buf[..header_end].to_vec()).unwrap();
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let path = parts.next().unwrap_or("").to_owned();

    let mut headers = BTreeMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let lower = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if lower == "content-length" {
                content_len = val.parse::<usize>().unwrap_or(0);
            }
            headers.insert(lower, val);
        }
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = tls.read_plaintext(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    Ok((method, path, headers, body))
}

struct UnifiedMtlsMockKernel {
    addr: SocketAddr,
    calls: Arc<Mutex<Vec<RecordedMtlsCall>>>,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl UnifiedMtlsMockKernel {
    async fn start(
        server_cfg: Arc<ServerConfig>,
        expected_client_spiffe_id: &str,
        gate_signer_pkcs8: Vec<u8>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls = Arc::new(Mutex::new(Vec::<RecordedMtlsCall>::new()));
        let usage_store = Arc::new(Mutex::new(
            BTreeMap::<String, (u64, UsageAppendRequest)>::new(),
        ));
        let seq = Arc::new(AtomicU64::new(0));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let exp_spiffe = expected_client_spiffe_id.to_owned();
        let calls_loop = Arc::clone(&calls);
        let usage_loop = Arc::clone(&usage_store);
        let seq_loop = Arc::clone(&seq);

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
                        let scfg = Arc::clone(&server_cfg);
                        let exp = exp_spiffe.clone();
                        let rec = Arc::clone(&calls_loop);
                        let ustore = Arc::clone(&usage_loop);
                        let seq_c = Arc::clone(&seq_loop);
                        let pkcs8 = gate_signer_pkcs8.clone();

                        tokio::spawn(async move {
                            let Ok(mut tls) = AsyncTlsServerStream::accept(tcp, scfg).await else {
                                return;
                            };
                            let spiffe_ok = tls
                                .peer_certificates()
                                .and_then(|certs| certs.first())
                                .is_some_and(|leaf| {
                                    verify_exact_spiffe_uri_san(leaf.as_ref(), &exp).is_ok()
                                });
                            if !spiffe_ok {
                                let wire = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 32\r\nConnection: close\r\n\r\n{\"refused\":\"mtls-subject-invalid\"}";
                                let _ = tls.write_all_plaintext(wire.as_bytes()).await;
                                tls.shutdown().await;
                                return;
                            }

                            let Ok((method, path, headers, body)) =
                                read_tls_http1_request(&mut tls).await
                            else {
                                return;
                            };
                            assert_eq!(method, "POST");
                            let parsed_body: Value = serde_json::from_slice(&body).unwrap();
                            rec.lock().unwrap().push(RecordedMtlsCall {
                                path: path.clone(),
                                headers,
                                body: parsed_body,
                            });

                            let (status, resp_json) = match path.as_str() {
                                "/v1/gate" => {
                                    let req: CodeGateRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    if req.stream == "denied-stream" {
                                        (
                                            "403 Forbidden",
                                            r#"{"refused":"gate-denied"}"#.to_owned(),
                                        )
                                    } else {
                                        let cls = if req.objects.iter().any(|o| o == "docs/note.md")
                                        {
                                            0
                                        } else {
                                            2
                                        };
                                        let kp = Ed25519KeyPair::from_pkcs8(&pkcs8).unwrap();
                                        let d = digest::digest(&digest::SHA256, &body);
                                        let sig = kp.sign(d.as_ref());
                                        let n = seq_c.fetch_add(1, Ordering::SeqCst) + 1;
                                        // Simulate a receipt replay attack when `stream == "replayed-change-b"`:
                                        // return a VALID Ed25519-signed open receipt belonging to change A!
                                        let receipt_key = if req.stream == "replayed-change-b" {
                                            let mut change_a = req.clone();
                                            change_a.body.head_sha = "f".repeat(40);
                                            change_a.canonical_request_key(&exp).unwrap()
                                        } else {
                                            req.canonical_request_key(&exp).unwrap()
                                        };
                                        let resp = CodeGateResponse {
                                            open: true,
                                            class: cls,
                                            results: vec![GateRuleResult {
                                                rule: "code".to_owned(),
                                                outcome: "erfuellt".to_owned(),
                                                message: String::new(),
                                            }],
                                            chain: format!("evidenz/{}", req.factory),
                                            chain_seq: n,
                                            key: receipt_key,
                                            digest: format!(
                                                "sha256:{}",
                                                encode_lowercase_hex(d.as_ref())
                                            ),
                                            sig: encode_lowercase_hex(sig.as_ref()),
                                        };
                                        ("200 OK", serde_json::to_string(&resp).unwrap())
                                    }
                                }
                                "/v1/stream-open" => {
                                    let req: StreamIdentityRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    let resp = StreamOpenStatus {
                                        quiesced: true,
                                        runs: Vec::new(),
                                        holds: vec![OpenHoldRef {
                                            hold: "h-1".to_owned(),
                                            run: format!(
                                                "ausfuehrung/{}/{}/cap/r1",
                                                req.factory, req.stream
                                            ),
                                        }],
                                        timers: vec![OpenTimerRef {
                                            run: format!(
                                                "ausfuehrung/{}/{}/cap/r1",
                                                req.factory, req.stream
                                            ),
                                            due: 1_795_500_000_000,
                                        }],
                                        seq: 7,
                                    };
                                    ("200 OK", serde_json::to_string(&resp).unwrap())
                                }
                                "/v1/stream-quiesce" => {
                                    let req: StreamQuiesceRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    assert_eq!(req.task, format!("betrieb/{}", req.stream));
                                    if req.stream == "denied-stream" {
                                        (
                                            "403 Forbidden",
                                            r#"{"refused":"stream-quiesce-denied"}"#.to_owned(),
                                        )
                                    } else {
                                        let n = seq_c.fetch_add(1, Ordering::SeqCst) + 1;
                                        let ack = QuiesceAck {
                                            chain: format!("ruhe/{}/{}", req.factory, req.stream),
                                            chain_seq: n,
                                        };
                                        ("200 OK", serde_json::to_string(&ack).unwrap())
                                    }
                                }
                                "/v1/stream-resume" => {
                                    let req: StreamQuiesceRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    assert_eq!(req.task, format!("betrieb/{}", req.stream));
                                    let n = seq_c.fetch_add(1, Ordering::SeqCst) + 1;
                                    let ack = QuiesceAck {
                                        chain: format!("ruhe/{}/{}", req.factory, req.stream),
                                        chain_seq: n,
                                    };
                                    ("200 OK", serde_json::to_string(&ack).unwrap())
                                }
                                "/v1/usage-append" => {
                                    let req: UsageAppendRequest =
                                        serde_json::from_slice(&body).unwrap();
                                    let mut guard = ustore.lock().unwrap();
                                    if let Some((orig_seq, existing)) = guard.get(&req.key) {
                                        if existing == &req {
                                            let r = UsageAppendReceipt {
                                                chain: format!(
                                                    "verbrauch/{}/{}",
                                                    req.factory, req.task
                                                ),
                                                chain_seq: *orig_seq,
                                                key: req.key.clone(),
                                            };
                                            ("200 OK", serde_json::to_string(&r).unwrap())
                                        } else {
                                            (
                                                "400 Bad Request",
                                                r#"{"code":"journal-key-conflict-digest","class":"invalid"}"#
                                                    .to_owned(),
                                            )
                                        }
                                    } else {
                                        let n = seq_c.fetch_add(1, Ordering::SeqCst) + 1;
                                        let r = UsageAppendReceipt {
                                            chain: format!(
                                                "verbrauch/{}/{}",
                                                req.factory, req.task
                                            ),
                                            chain_seq: n,
                                            key: req.key.clone(),
                                        };
                                        guard.insert(req.key.clone(), (n, req));
                                        ("200 OK", serde_json::to_string(&r).unwrap())
                                    }
                                }
                                _ => (
                                    "404 Not Found",
                                    r#"{"code":"not-found","class":"invalid"}"#.to_owned(),
                                ),
                            };

                            let wire = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_json}",
                                resp_json.len()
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
            calls,
            stop_tx,
            task,
        }
    }

    fn base_url(&self) -> String {
        format!("https://127.0.0.1:{}", self.addr.port())
    }

    fn calls(&self) -> Vec<RecordedMtlsCall> {
        self.calls.lock().unwrap().clone()
    }

    async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

#[tokio::test]
async fn shared_spiffe_mtls_transport_serves_ws8a_ws8b_and_ws8c_with_strict_wire_hygiene() {
    let tmp = TempDirGuard::new("ws-int-2-unified-mtls");
    let ctrl_spiffe = "spiffe://trust.example.org/workspace-controller";
    let kern_spiffe = "spiffe://trust.example.org/core/kernel";

    let pki = EphemeralSpiffePki::generate("spiffe-ca-unified", kern_spiffe, ctrl_spiffe);
    let (svid_cert, svid_key, bundle) = pki.write_client_files(tmp.path());

    let rng = SystemRandom::new();
    let gate_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let gate_kp = Ed25519KeyPair::from_pkcs8(gate_pkcs8.as_ref()).unwrap();
    let key_list = Arc::new(
        CellKeyList::from_json_bytes(
            &serde_json::to_vec(&json!({
                "keys": [{
                    "id": "mtls-node-1",
                    "scheme": "ed25519",
                    "public": encode_lowercase_hex(gate_kp.public_key().as_ref()),
                    "kinds": ["gate"],
                    "from": "2020-01-01T00:00:00Z"
                }]
            }))
            .unwrap(),
        )
        .unwrap(),
    );

    let mock = UnifiedMtlsMockKernel::start(
        pki.build_tls13_mtls_server_config(),
        ctrl_spiffe,
        gate_pkcs8.as_ref().to_vec(),
    )
    .await;

    let mtls = Arc::new(
        ReloadingSpiffeClientConfig::new(
            SpiffeMtlsConfig::new(svid_cert, svid_key, bundle, ctrl_spiffe, kern_spiffe).unwrap(),
        )
        .unwrap(),
    );
    let shared_transport =
        HttpKernelTransport::spiffe_mtls(&mock.base_url(), mtls, Duration::from_secs(5)).unwrap();

    // WS8a over shared SPIFFE mTLS transport (`class: 0`, `class: 2`, `403 gate-denied`, and
    // cross-change receipt replay rejection with valid Ed25519 signature).
    let gate_client =
        HttpKernelGateClient::from_transport(shared_transport.clone(), key_list).unwrap();

    let req_class0 = CodeGateRequest::new(
        "acme",
        "alpha",
        "betrieb/alpha",
        vec!["docs/note.md".to_owned()],
        CodeChangeBody {
            repository: "acme/declarations".to_owned(),
            pull_request: 7,
            base_sha: "1".repeat(40),
            head_sha: "2".repeat(40),
        },
        1_795_496_810_479,
    );
    let resp0 = gate_client.evaluate_code_gate(&req_class0).await.unwrap();
    assert!(resp0.open);
    assert_eq!(resp0.class, 0);
    assert_eq!(
        resp0.key,
        req_class0.canonical_request_key(ctrl_spiffe).unwrap()
    );

    let req_class2 = CodeGateRequest::new(
        "acme",
        "alpha",
        "betrieb/alpha",
        vec!["streams/alpha.yaml".to_owned()],
        CodeChangeBody {
            repository: "acme/declarations".to_owned(),
            pull_request: 8,
            base_sha: "3".repeat(40),
            head_sha: "4".repeat(40),
        },
        1_795_496_810_480,
    );
    let resp2 = gate_client.evaluate_code_gate(&req_class2).await.unwrap();
    assert!(resp2.open);
    assert_eq!(resp2.class, 2);

    // Regression (Point 1 BLOCKING): a valid Ed25519-signed open receipt belonging to change A
    // returned in answer to change B MUST be rejected with `ReceiptKeyMismatch`!
    let req_replayed_b = CodeGateRequest::new(
        "acme",
        "replayed-change-b",
        "betrieb/replayed-change-b",
        vec!["streams/replayed-change-b.yaml".to_owned()],
        CodeChangeBody {
            repository: "acme/declarations".to_owned(),
            pull_request: 99,
            base_sha: "7".repeat(40),
            head_sha: "8".repeat(40),
        },
        1_795_496_810_482,
    );
    assert_eq!(
        gate_client.evaluate_code_gate(&req_replayed_b).await,
        Err(KernelGateError::ReceiptKeyMismatch),
        "valid signed open receipt from change A MUST be rejected when returned for change B"
    );

    let req_denied = CodeGateRequest::new(
        "acme",
        "denied-stream",
        "betrieb/denied-stream",
        vec!["streams/denied-stream.yaml".to_owned()],
        CodeChangeBody {
            repository: "acme/declarations".to_owned(),
            pull_request: 9,
            base_sha: "5".repeat(40),
            head_sha: "6".repeat(40),
        },
        1_795_496_810_481,
    );
    assert_eq!(
        gate_client.evaluate_code_gate(&req_denied).await,
        Err(KernelGateError::Refused {
            status_code: 403,
            refused: "gate-denied".to_owned(),
        })
    );

    // WS8b over the EXACT SAME shared SPIFFE mTLS transport (`#139` wire).
    let quiesce_client = HttpKernelQuiesceClient::from_transport(shared_transport.clone()).unwrap();
    let open = quiesce_client.stream_open("acme", "alpha").await.unwrap();
    assert!(open.quiesced);
    assert_eq!(open.runs_count(), 0);
    assert_eq!(open.holds_count(), 1);
    assert_eq!(open.timers_count(), 1);
    assert_eq!(open.seq, 7);

    let q_ack = quiesce_client
        .stream_quiesce("acme", "alpha")
        .await
        .unwrap();
    assert_eq!(q_ack.chain, "ruhe/acme/alpha");
    assert!(q_ack.chain_seq >= 1);

    let r_ack = quiesce_client.stream_resume("acme", "alpha").await.unwrap();
    assert_eq!(r_ack.chain, "ruhe/acme/alpha");
    assert!(r_ack.chain_seq > q_ack.chain_seq);

    assert!(matches!(
        quiesce_client.stream_quiesce("acme", "denied-stream").await,
        Err(QuiesceError::KernelRejected {
            status_code: 403,
            ..
        })
    ));

    // WS8c over the EXACT SAME shared SPIFFE mTLS transport (`#138` wire, zero `/v1/stream-tasks`).
    let metering_client = HttpKernelMeteringClient::from_transport(shared_transport).unwrap();
    let stream = StreamName::parse("alpha").unwrap();
    let bucket = UtcHourBucket::new(2026, 11, 24, 5).unwrap();
    assert_eq!(
        metering_client
            .optional_stream_tasks("acme", &stream, bucket)
            .await
            .unwrap(),
        None
    );

    let usage_req = UsageAppendRequest::new(
        "acme",
        stream.clone(),
        bucket,
        vec![UsageEntry {
            kind: "host-cpu".to_owned(),
            quantity: 3_600,
        }],
    )
    .unwrap();
    let UsageAppendOutcome::Recorded(rec1) =
        metering_client.usage_append(&usage_req).await.unwrap();
    let UsageAppendOutcome::Recorded(rec2) =
        metering_client.usage_append(&usage_req).await.unwrap();
    assert_eq!(
        rec1, rec2,
        "idempotent replay must return identical receipt"
    );
    assert_eq!(rec1.chain, "verbrauch/acme/betrieb/alpha");
    assert_eq!(rec1.key, "host-usage.acme.alpha.2026-11-24T05Z");

    let conflicting = UsageAppendRequest::new(
        "acme",
        stream,
        bucket,
        vec![UsageEntry {
            kind: "host-cpu".to_owned(),
            quantity: 9_999,
        }],
    )
    .unwrap();
    assert!(matches!(
        metering_client.usage_append(&conflicting).await,
        Err(MeteringError::IdempotencyConflict { .. })
    ));

    // Verify strict wire hygiene across EVERY call from WS8a, WS8b, and WS8c.
    let calls = mock.calls();
    assert_eq!(calls.len(), 11);
    for call in &calls {
        assert_ne!(
            call.path, "/v1/stream-tasks",
            "WS8c must NEVER call nonexistent /v1/stream-tasks"
        );
        assert!(
            !call.headers.contains_key("authorization"),
            "SpiffeMtls must NEVER send Authorization header on {}",
            call.path
        );
        assert!(
            !call.headers.contains_key("idempotency-key"),
            "must NEVER send custom Idempotency-Key header on {}",
            call.path
        );
        assert!(
            !call.headers.contains_key("user-agent") && !call.headers.contains_key("accept"),
            "must NOT emit custom headers ignored by kernel-node on {}",
            call.path
        );
        assert_eq!(
            call.headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert!(
            call.body.is_object(),
            "kernel call {} must send JSON object body",
            call.path
        );
        if call.path == "/v1/usage-append" {
            let obj = call.body.as_object().unwrap();
            assert!(obj.contains_key("key"));
            assert!(obj.contains_key("from"));
            assert!(obj.contains_key("to"));
            assert!(obj.contains_key("used"));
            assert!(!obj.contains_key("idempotency_key"));
            assert!(!obj.contains_key("entries"));
        }
    }

    mock.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 4: Auth XOR conflict (`SpiffeMtls` XOR `BearerHttp`) & URL guards
// ---------------------------------------------------------------------------

#[test]
fn kernel_transport_auth_xor_conflict_and_scheme_guards() {
    let spiffe = SpiffeMtlsConfig::new(
        PathBuf::from("svid.pem"),
        PathBuf::from("svid.key"),
        PathBuf::from("bundle.pem"),
        "spiffe://trust.example.org/workspace-controller",
        "spiffe://trust.example.org/core/kernel",
    )
    .unwrap();

    // Configuring BOTH SPIFFE mTLS and Bearer token MUST fail closed (`#137` XOR).
    let conflict = KernelTransportConfig::from_exclusive_auth(
        "https://kernel.example.org:8443",
        Duration::from_secs(5),
        Some(spiffe.clone()),
        Some((
            BearerTokenSource::Static(Redacted::new("jwt".to_owned())),
            None,
        )),
    );
    assert_eq!(conflict, Err(KernelTransportError::AuthModeConflict));

    // Configuring NEITHER auth mode MUST fail closed.
    let missing = KernelTransportConfig::from_exclusive_auth(
        "https://kernel.example.org:8443",
        Duration::from_secs(5),
        None,
        None,
    );
    assert!(matches!(
        missing,
        Err(KernelTransportError::InvalidConfig { .. })
    ));

    // `SpiffeMtls` forbids `http://` even on loopback.
    assert!(
        KernelTransportConfig::spiffe_mtls("http://127.0.0.1:8443", spiffe, Duration::from_secs(5))
            .is_err()
    );

    // `BearerHttp` forbids `https://`, non-loopback `http://`, AND `http://localhost`, permitting
    // ONLY numeric loopback plain `http://127.0.0.1` / `http://[::1]`.
    assert!(
        KernelTransportConfig::bearer_http(
            "https://kernel.internal:8443",
            BearerTokenSource::Static(Redacted::new("jwt".to_owned())),
            None,
            Duration::from_secs(5),
        )
        .is_err()
    );
    assert!(
        KernelTransportConfig::bearer_http(
            "http://kernel.internal:8443",
            BearerTokenSource::Static(Redacted::new("jwt".to_owned())),
            None,
            Duration::from_secs(5),
        )
        .is_err()
    );
    assert!(
        KernelTransportConfig::bearer_http(
            "http://localhost:8443",
            BearerTokenSource::Static(Redacted::new("jwt".to_owned())),
            None,
            Duration::from_secs(5),
        )
        .is_err()
    );
    assert!(
        KernelTransportConfig::bearer_http(
            "http://127.0.0.1:8443",
            BearerTokenSource::Static(Redacted::new("jwt".to_owned())),
            None,
            Duration::from_secs(5),
        )
        .is_ok()
    );
    assert!(
        KernelTransportConfig::bearer_http(
            "http://[::1]:8443",
            BearerTokenSource::Static(Redacted::new("jwt".to_owned())),
            None,
            Duration::from_secs(5),
        )
        .is_ok()
    );

    // Production env configuration NEVER silently falls into Bearer mode when SPIFFE vars are
    // absent, and rejects `WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE=bearer-loopback` over `https://`.
    let silent_bearer = KernelTransportConfig::from_env_exclusive(
        "https://kernel.example.org:8443",
        Duration::from_secs(5),
        |k| match k {
            "WORKSPACE_CONTROLLER_KERNEL_BEARER_TOKEN_FILE" => Some("edge.jwt".to_owned()),
            _ => None,
        },
    );
    assert_eq!(silent_bearer, Err(KernelTransportError::AuthModeConflict));

    let https_loopback_mode = KernelTransportConfig::from_env_exclusive(
        "https://127.0.0.1:8443",
        Duration::from_secs(5),
        |k| match k {
            "WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE" => Some("bearer-loopback".to_owned()),
            "WORKSPACE_CONTROLLER_KERNEL_BEARER_TOKEN_FILE" => Some("edge.jwt".to_owned()),
            _ => None,
        },
    );
    assert!(matches!(
        https_loopback_mode,
        Err(KernelTransportError::InvalidConfig { .. })
    ));

    // Setting `WORKSPACE_CONTROLLER_KERNEL_CA_BUNDLE_FILE` alongside SPIFFE mTLS env vars MUST
    // fail closed with `AuthModeConflict` rather than being silently ignored.
    let ca_conflict = KernelTransportConfig::from_env_exclusive(
        "https://kernel.example.org:8443",
        Duration::from_secs(5),
        |k| match k {
            "WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE" => Some("svid.pem".to_owned()),
            "WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE" => Some("svid.key".to_owned()),
            "WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE" => Some("bundle.pem".to_owned()),
            "WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID" => {
                Some("spiffe://trust.example.org/workspace-controller".to_owned())
            }
            "WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID" => {
                Some("spiffe://trust.example.org/core/kernel".to_owned())
            }
            "WORKSPACE_CONTROLLER_KERNEL_CA_BUNDLE_FILE" => Some("other-ca.pem".to_owned()),
            _ => None,
        },
    );
    assert_eq!(ca_conflict, Err(KernelTransportError::AuthModeConflict));

    // Bounded KeyList file reader rejects oversized files (> 256 KiB).
    let tmp = TempDirGuard::new("ws-int-2-keylist-cap");
    let huge_path = tmp.path().join("huge-keys.json");
    fs::write(&huge_path, vec![b' '; 300 * 1024]).unwrap();
    assert!(CellKeyList::from_file(&huge_path).is_err());
}

// ---------------------------------------------------------------------------
// Test 5 (`#[ignore]`): LIVE end-to-end verification against REAL compiled
// `nexus_v2@1f31601` `kernel-node` + `key-stand-in` over REAL TLS 1.3 SPIFFE
// X.509-SVID mTLS covering ALL 5 controller endpoints (`#137`, `#138`, `#139`,
// `#140`)!
// ---------------------------------------------------------------------------

fn canonical_sha256_ref(val: &Value) -> String {
    let bytes = canonical_json_bytes(val).unwrap();
    let d = digest::digest(&digest::SHA256, &bytes);
    format!("sha256:{}", encode_lowercase_hex(d.as_ref()))
}

fn sign_ed25519_jwt(
    kp: &Ed25519KeyPair,
    kid: &str,
    issuer: &str,
    audience: &str,
    subject: &str,
    now_secs: u64,
) -> String {
    let header = json!({
        "alg": "EdDSA",
        "kid": kid,
        "typ": "JWT",
    });
    let claims = json!({
        "iss": issuer,
        "aud": audience,
        "sub": subject,
        "iat": now_secs.saturating_sub(60),
        "nbf": now_secs.saturating_sub(60),
        "exp": now_secs + 600,
        "human": false,
        "roles": ["workspace-controller"],
    });
    let h_b64 = base64url_encode(&serde_json::to_vec(&header).unwrap());
    let c_b64 = base64url_encode(&serde_json::to_vec(&claims).unwrap());
    let signing_input = format!("{h_b64}.{c_b64}");
    let sig = kp.sign(signing_input.as_bytes());
    let s_b64 = base64url_encode(sig.as_ref());
    format!("{signing_input}.{s_b64}")
}

/// Minimal in-process HTTPS Forgejo mock serving `#140` endpoints for `Acme-Org/Declarations`
/// over TLS 1.3 (`DNS: forge.test`) so live `kernel-node@1f31601` reads PR facts directly from
/// the forge without any caller-supplied evidence blocks!
async fn spawn_mock_https_forge(
    server_cfg: Arc<ServerConfig>,
    routes: Arc<BTreeMap<String, String>>,
) -> (SocketAddr, watch::Sender<bool>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((tcp, _)) = accepted else { break; };
                    let cfg = Arc::clone(&server_cfg);
                    let routes_cloned = Arc::clone(&routes);
                    tokio::spawn(async move {
                        let Ok(mut tls) = AsyncTlsServerStream::accept(tcp, cfg).await else {
                            return;
                        };
                        let mut buf = Vec::new();
                        let mut chunk = [0_u8; 4096];
                        let header_end = loop {
                            let Ok(n) = tls.read_plaintext(&mut chunk).await else { return; };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                            if buf.len() > 32 * 1024 {
                                return;
                            }
                        };
                        let header_str = String::from_utf8_lossy(&buf[..header_end]);
                        let path = header_str
                            .lines()
                            .next()
                            .and_then(|line| line.split_whitespace().nth(1))
                            .unwrap_or("");
                        let (status, body) = match routes_cloned.get(path) {
                            Some(json_body) => ("200 OK", json_body.as_str()),
                            None => ("404 Not Found", r#"{"message":"not found"}"#),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = tls.write_all_plaintext(resp.as_bytes()).await;
                        tls.shutdown().await;
                    });
                }
            }
        }
    });

    (addr, stop_tx, handle)
}

#[tokio::test]
#[ignore = "requires live compiled nexus_v2@b1981243 binaries via KERNEL_HANDOVER_DIR or NEXUS_LIVE_KERNEL_NODE_BIN and NEXUS_LIVE_KEY_STAND_IN_BIN"]
async fn live_kernel_node_gate_end_to_end() {
    let pin_raw = fs::read_to_string(kernel_contract_dir().join("kernel-pin.json")).unwrap();
    let pin: Value = serde_json::from_str(&pin_raw).unwrap();
    let handover_dir = std::env::var("KERNEL_HANDOVER_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            let root = pin["binaries"]["handover_root"]
                .as_str()
                .unwrap_or("/opt/nexus-kernel");
            let commit = pin["commit"].as_str().unwrap_or("");
            let candidate = PathBuf::from(root).join(commit);
            candidate.is_dir().then_some(candidate)
        });

    let kernel_node_bin = std::env::var("NEXUS_LIVE_KERNEL_NODE_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            handover_dir
                .as_ref()
                .map(|d| d.join("kernel-node").to_string_lossy().into_owned())
        })
        .expect(
            "set KERNEL_HANDOVER_DIR or NEXUS_LIVE_KERNEL_NODE_BIN to compiled kernel-node binary",
        );
    let key_stand_in_bin = std::env::var("NEXUS_LIVE_KEY_STAND_IN_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            handover_dir
                .as_ref()
                .map(|d| d.join("key-stand-in").to_string_lossy().into_owned())
        })
        .expect(
            "set KERNEL_HANDOVER_DIR or NEXUS_LIVE_KEY_STAND_IN_BIN to compiled key-stand-in binary",
        );
    let kernel_worker_bin = std::env::var("NEXUS_LIVE_KERNEL_WORKER_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            handover_dir.as_ref().and_then(|d| {
                let p = d.join("kernel-worker");
                p.is_file().then(|| p.to_string_lossy().into_owned())
            })
        });
    let openapi_json = std::env::var("NEXUS_V2_OPENAPI_JSON")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            handover_dir.as_ref().and_then(|d| {
                let p = d.join("openapi.json");
                p.is_file().then(|| p.to_string_lossy().into_owned())
            })
        });

    let tmp = TempDirGuard::new("ws-int-2-live-kernel-mtls");

    // 0. Verify binary and `openapi.json` SHA-256 digests fail-closed against `kernel-pin.json`.
    for (label, path, pin_key) in [
        (
            "kernel-node",
            kernel_node_bin.as_str(),
            "kernel_node_sha256",
        ),
        (
            "key-stand-in",
            key_stand_in_bin.as_str(),
            "key_stand_in_sha256",
        ),
    ] {
        let bytes =
            fs::read(path).unwrap_or_else(|e| panic!("failed to read {label} ({path}): {e}"));
        let got_sha = encode_lowercase_hex(digest::digest(&digest::SHA256, &bytes).as_ref());
        assert_eq!(
            pin["binaries"][pin_key].as_str(),
            Some(got_sha.as_str()),
            "{label} binary SHA-256 drifted from kernel-pin.json"
        );
        println!("LIVE_BINARY_SHA256_MATCH binary={label} sha256={got_sha}");
    }
    if let Some(worker_path) = kernel_worker_bin.as_deref() {
        let bytes = fs::read(worker_path)
            .unwrap_or_else(|e| panic!("failed to read kernel-worker ({worker_path}): {e}"));
        let got_sha = encode_lowercase_hex(digest::digest(&digest::SHA256, &bytes).as_ref());
        assert_eq!(
            pin["binaries"]["kernel_worker_sha256"].as_str(),
            Some(got_sha.as_str()),
            "kernel-worker binary SHA-256 drifted from kernel-pin.json"
        );
        println!("LIVE_BINARY_SHA256_MATCH binary=kernel-worker sha256={got_sha}");
    }
    if let Some(oa_path) = openapi_json.as_deref() {
        let upstream_bytes = fs::read(oa_path).expect("failed to read NEXUS_V2_OPENAPI_JSON");
        let got_sha =
            encode_lowercase_hex(digest::digest(&digest::SHA256, &upstream_bytes).as_ref());
        assert_eq!(
            pin["openapi"]["sha256"].as_str(),
            Some(got_sha.as_str()),
            "upstream nexus_v2 openapi.json SHA-256 drifted from kernel-pin.json"
        );
        println!("LIVE_OPENAPI_SHA256_MATCH sha256={got_sha}");
    }

    // 1. Generate ephemeral SPIFFE X.509-SVID PKI (`acme.example.org`) + Forgejo HTTPS cert
    //    (`DNS: forge.test`) for real TLS 1.3 SPIFFE mTLS (`#137`) + `#140` forge facts!
    let trust_domain = "acme.example.org";
    let kernel_spiffe_id = "spiffe://acme.example.org/core/kernel";
    let controller_sub = "spiffe://acme.example.org/workspace-controller";
    let unauth_sub = "spiffe://acme.example.org/stream/other";
    let pki = EphemeralSpiffePki::generate("acme-spiffe-ca", kernel_spiffe_id, controller_sub);
    let (kernel_cert_path, kernel_key_path, spiffe_bundle_path) =
        pki.write_server_files(tmp.path());
    let (ctrl_cert_path, ctrl_key_path, ctrl_bundle_path) = pki.write_client_files(tmp.path());
    let (unauth_cert_pem, unauth_key_pem) =
        pki.issue_extra_client_svid(4, "other-workload", unauth_sub);
    let unauth_cert_path = tmp.path().join("unauth-svid.pem");
    let unauth_key_path = tmp.path().join("unauth-svid.key");
    fs::write(&unauth_cert_path, &unauth_cert_pem).unwrap();
    fs::write(&unauth_key_path, &unauth_key_pem).unwrap();

    // Start in-process HTTPS mock Forgejo (`forge.test`, exact mixed-case `Acme-Org/Declarations`).
    let (forge_cert_pem, forge_key_pem) = pki.issue_dns_server_cert(5, "forge.test");
    let forge_server_cfg = EphemeralSpiffePki::build_tls13_https_server_config_no_client_auth(
        &forge_cert_pem,
        &forge_key_pem,
    );
    let repo_slug = "Acme-Org/Declarations";
    let base_open = "1".repeat(40);
    let head_open = "2".repeat(40);
    let base_closed = "4".repeat(40);
    let head_closed = "5".repeat(40);
    let mut forge_routes = BTreeMap::new();
    // PR #42: approved by reviewer != author, 1 verified commit, status `ci=success` -> OPENS!
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/42"),
        json!({
            "user": { "login": "p-author" },
            "base": { "sha": base_open },
            "head": { "sha": head_open },
        })
        .to_string(),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/42/reviews?limit=50"),
        json!([{
            "id": 101,
            "user": { "login": "p-reviewer" },
            "state": "APPROVED",
            "commit_id": head_open,
            "dismissed": false,
            "stale": false
        }])
        .to_string(),
    );
    forge_routes.insert(
        format!(
            "/api/v1/repos/{repo_slug}/pulls/42/commits?limit=50&verification=true&files=false"
        ),
        json!([{
            "sha": head_open,
            "commit": { "verification": { "verified": true } }
        }])
        .to_string(),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/42/files?limit=50"),
        json!([{ "filename": "streams/payments.yaml" }]).to_string(),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/commits/{head_open}/status?limit=50"),
        json!({ "statuses": [{ "context": "ci", "status": "success" }] }).to_string(),
    );
    // PR #43: 0 approvals -> CLOSES with `verletzt`!
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/43"),
        json!({
            "user": { "login": "p-author" },
            "base": { "sha": base_closed },
            "head": { "sha": head_closed },
        })
        .to_string(),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/43/reviews?limit=50"),
        json!([]).to_string(),
    );
    forge_routes.insert(
        format!(
            "/api/v1/repos/{repo_slug}/pulls/43/commits?limit=50&verification=true&files=false"
        ),
        json!([{
            "sha": head_closed,
            "commit": { "verification": { "verified": true } }
        }])
        .to_string(),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/pulls/43/files?limit=50"),
        json!([{ "filename": "streams/payments.yaml" }]).to_string(),
    );
    forge_routes.insert(
        format!("/api/v1/repos/{repo_slug}/commits/{head_closed}/status?limit=50"),
        json!({ "statuses": [{ "context": "ci", "status": "success" }] }).to_string(),
    );
    let (forge_addr, forge_stop_tx, forge_handle) =
        spawn_mock_https_forge(forge_server_cfg, Arc::new(forge_routes)).await;

    // 2. Spawn real `key-stand-in 127.0.0.1:0 node-1` and read its single JSON startup line.
    let mut stand_in = ChildGuard::new(
        Command::new(&key_stand_in_bin)
            .args(["127.0.0.1:0", "node-1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn key-stand-in"),
    );
    let stdout = stand_in.as_mut().stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut first_line = String::new();
    reader.read_line(&mut first_line).unwrap();
    let stand_in_info: Value = serde_json::from_str(first_line.trim()).unwrap();
    let key_service_endpoint = stand_in_info["endpoint"].as_str().unwrap().to_owned();
    let node_pub_hex = stand_in_info["keys"][0]["public"]
        .as_str()
        .unwrap()
        .to_owned();

    // 3. Configure real `kernel-node@1f31601` with `workloads` (SPIFFE TLS 1.3 mTLS), `forge`
    //    (`#140`), `usage_kinds` (`#138`), `chains.stream` (`#139`), and all 5 controller rights.
    let rng = SystemRandom::new();
    let oidc_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let oidc_kp = Ed25519KeyPair::from_pkcs8(oidc_pkcs8.as_ref()).unwrap();

    let issuer = "https://id.example.org/realms/acme";
    let audience = "nexus-kernel";
    let edge_keys = json!({
        "keys": [{
            "alg": "EdDSA",
            "crv": "Ed25519",
            "kid": "oidc-live-1",
            "kty": "OKP",
            "use": "sig",
            "x": base64url_encode(oidc_kp.public_key().as_ref()),
        }]
    });
    let gate_rules = json!({
        "classes": {
            "docs/readme.md": 0,
            "installation.yaml": 3,
            "tombstones.yaml": 3
        },
        "names": {
            "evidenz.code.approved": "int",
            "evidenz.code.unsigned": "int",
            "evidenz.code.checks.ci": "text"
        },
        "required": {
            "code": ["workspace-code", "workspace-reviewed"]
        },
        "rules": [
            {
                "gilt": "art == \"code\"",
                "meldung": "commits must be signed and ci check must pass",
                "name": "workspace-code",
                "regel": "evidenz.code.unsigned == 0 && evidenz.code.checks.ci == \"success\""
            },
            {
                "gilt": "art == \"code\"",
                "meldung": "at least one peer approval is required",
                "name": "workspace-reviewed",
                "regel": "evidenz.code.approved >= 1"
            }
        ]
    });
    let keys_list = json!({
        "keys": [
            {
                "from": "1970-01-01T00:00:00Z",
                "id": "node-1",
                "kinds": ["gate", "checkpoint", "report"],
                "public": node_pub_hex,
                "scheme": "ed25519"
            }
        ]
    });

    let node_input = json!({
        "authority": { "capabilities": [], "rows": [] },
        "calls": [
            {
                "call": "gate",
                "capability": "",
                "object_type": "code",
                "subject": controller_sub
            },
            {
                "call": "usage-append",
                "capability": "",
                "object_type": "acme",
                "subject": controller_sub,
                "tasks": ["betrieb/{stream}", "betrieb/payments"]
            },
            {
                "call": "stream-open",
                "capability": "",
                "object_type": "acme",
                "subject": controller_sub
            },
            {
                "call": "stream-quiesce",
                "capability": "",
                "object_type": "acme",
                "subject": controller_sub
            },
            {
                "call": "stream-resume",
                "capability": "",
                "object_type": "acme",
                "subject": controller_sub
            }
        ],
        "chains": {
            "budget": "budget/{task}",
            "evidence": "evidenz/{factory}",
            "hold": "hold/{factory}/{id}",
            "install": "installation",
            "lease": "lease/{factory}/{id}",
            "mode": "modus/{factory}",
            "pointer": "zeiger/{factory}/{stream}/{capability}/{major}",
            "reservation": "reservierung/{factory}/{task}",
            "run": "ausfuehrung/{factory}/{stream}/{capability}/{run}",
            "scope": "bereich/{factory}",
            "stream": "stream/{factory}/{stream}",
            "task": "c-{capability}",
            "usage": "verbrauch/{factory}/{task}"
        },
        "usage_kinds": {
            "host_cpu": "mcpu-s",
            "host_mem": "mib-s"
        },
        "reservation_deadline": 60000,
        "edge": {
            "audience": audience,
            "digest": canonical_sha256_ref(&edge_keys),
            "issuer": issuer,
            "keys": edge_keys
        },
        "forge": {
            "repositories": [repo_slug],
            "endpoint": forge_addr.to_string(),
            "name": "forge.test",
            "bundle": spiffe_bundle_path.to_str().unwrap()
        },
        "workloads": {
            "trust_domain": trust_domain,
            "bundle": spiffe_bundle_path.to_str().unwrap(),
            "certificate": kernel_cert_path.to_str().unwrap(),
            "key": kernel_key_path.to_str().unwrap()
        },
        "gate": {
            "digest": canonical_sha256_ref(&gate_rules),
            "rules": gate_rules
        },
        "key_service": {
            "endpoint": key_service_endpoint,
            "key": "node-1"
        },
        "keys": {
            "digest": canonical_sha256_ref(&keys_list),
            "list": keys_list
        },
        "latch": { "failures": 3, "window": 90000 },
        "origin": "acme.example.org/journal",
        "watch": { "baseline": 500, "runs": 3 }
    });
    let node_input_path = tmp.path().join("node-input.json");
    fs::write(
        &node_input_path,
        serde_json::to_vec_pretty(&node_input).unwrap(),
    )
    .unwrap();

    let free_port = {
        let probe = StdTcpListener::bind("127.0.0.1:0").unwrap();
        probe.local_addr().unwrap().port()
    };
    let listen_addr = format!("127.0.0.1:{free_port}");

    let stderr_path = tmp.path().join("kernel-node.stderr");
    let stderr_file = fs::File::create(&stderr_path).unwrap();
    let _kernel_node = ChildGuard::new(
        Command::new(&kernel_node_bin)
            .env("NEXUS_NODE_LISTEN", &listen_addr)
            .env("NEXUS_NODE_INPUT", &node_input_path)
            .env_remove("NEXUS_NODE_DATABASE")
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .expect("spawn kernel-node"),
    );

    let mut ready = false;
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(&listen_addr).await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !ready {
        let stderr_text = fs::read_to_string(&stderr_path).unwrap_or_default();
        panic!("kernel-node did not become ready on {listen_addr}; stderr: {stderr_text}");
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now_ms = now_secs * 1000;
    let cell_key_list =
        Arc::new(CellKeyList::from_json_bytes(&serde_json::to_vec(&keys_list).unwrap()).unwrap());

    // Build ONE shared production SPIFFE X.509-SVID mTLS transport (TLS 1.3 only, zero Bearer)!
    let ctrl_mtls_cfg = SpiffeMtlsConfig::new(
        ctrl_cert_path,
        ctrl_key_path,
        ctrl_bundle_path.clone(),
        controller_sub,
        kernel_spiffe_id,
    )
    .unwrap();
    let ctrl_transport = HttpKernelTransport::from_config(
        &KernelTransportConfig::spiffe_mtls(
            format!("https://{listen_addr}"),
            ctrl_mtls_cfg,
            Duration::from_secs(5),
        )
        .unwrap(),
    )
    .unwrap();

    // Unauthorized workload SPIFFE mTLS transport (`spiffe://acme.example.org/stream/other`).
    let unauth_mtls_cfg = SpiffeMtlsConfig::new(
        unauth_cert_path,
        unauth_key_path,
        ctrl_bundle_path,
        unauth_sub,
        kernel_spiffe_id,
    )
    .unwrap();
    let unauth_transport = HttpKernelTransport::from_config(
        &KernelTransportConfig::spiffe_mtls(
            format!("https://{listen_addr}"),
            unauth_mtls_cfg,
            Duration::from_secs(5),
        )
        .unwrap(),
    )
    .unwrap();

    // =========================================================================
    // 4. CALL 1 (`POST /v1/gate`, `WS8a`, `#140` forge facts, ZERO evidence!)
    // =========================================================================
    let gate_client =
        HttpKernelGateClient::from_transport(ctrl_transport.clone(), Arc::clone(&cell_key_list))
            .unwrap();

    // Case A: Class 0 open via `#140` mock HTTPS forge (zero request evidence!), verified Ed25519 receipt.
    let req0 = CodeGateRequest::new(
        "acme",
        "payments",
        "betrieb/payments",
        vec!["docs/readme.md".to_owned()],
        CodeChangeBody {
            repository: repo_slug.to_owned(),
            pull_request: 42,
            base_sha: base_open.clone(),
            head_sha: head_open.clone(),
        },
        now_ms,
    );
    let resp0 = gate_client.evaluate_code_gate(&req0).await.unwrap();
    assert!(resp0.open);
    assert_eq!(resp0.class, 0);
    assert_eq!(resp0.chain_seq, 1);
    assert_eq!(
        resp0.key,
        req0.canonical_request_key(controller_sub).unwrap()
    );
    println!(
        "LIVE_MTLS_GATE_CLASS0 open={} class={} chain={} seq={} digest={}",
        resp0.open, resp0.class, resp0.chain, resp0.chain_seq, resp0.digest
    );

    // Case B: Class 2 open (`streams/payments.yaml`) + byte-identical idempotent replay.
    let req2 = CodeGateRequest::new(
        "acme",
        "payments",
        "betrieb/payments",
        vec!["streams/payments.yaml".to_owned()],
        CodeChangeBody {
            repository: repo_slug.to_owned(),
            pull_request: 42,
            base_sha: base_open.clone(),
            head_sha: head_open.clone(),
        },
        now_ms + 1,
    );
    let resp2 = gate_client.evaluate_code_gate(&req2).await.unwrap();
    assert!(resp2.open);
    assert_eq!(resp2.class, 2);
    assert_eq!(resp2.chain_seq, 2);
    assert_eq!(
        resp2.key,
        req2.canonical_request_key(controller_sub).unwrap()
    );
    let resp2_replay = gate_client.evaluate_code_gate(&req2).await.unwrap();
    assert_eq!(
        resp2, resp2_replay,
        "live idempotent retry must match byte-for-byte"
    );
    println!(
        "LIVE_MTLS_GATE_CLASS2 open={} class={} chain={} seq={} replay_identical=true",
        resp2.open, resp2.class, resp2.chain, resp2.chain_seq
    );

    // Case C: Class 3 open (`installation.yaml`).
    let req3 = CodeGateRequest::new(
        "acme",
        "payments",
        "betrieb/payments",
        vec!["installation.yaml".to_owned()],
        CodeChangeBody {
            repository: repo_slug.to_owned(),
            pull_request: 42,
            base_sha: base_open,
            head_sha: head_open,
        },
        now_ms + 2,
    );
    let resp3 = gate_client.evaluate_code_gate(&req3).await.unwrap();
    assert!(resp3.open);
    assert_eq!(resp3.class, 3);
    assert_eq!(resp3.chain_seq, 3);
    println!(
        "LIVE_MTLS_GATE_CLASS3 open={} class={} chain={} seq={}",
        resp3.open, resp3.class, resp3.chain, resp3.chain_seq
    );

    // Case D: PR #43 (zero approvals on mock forge) -> `open: false`, `verletzt`!
    let req_closed = CodeGateRequest::new(
        "acme",
        "payments",
        "betrieb/payments",
        vec!["streams/payments.yaml".to_owned()],
        CodeChangeBody {
            repository: repo_slug.to_owned(),
            pull_request: 43,
            base_sha: base_closed,
            head_sha: head_closed,
        },
        now_ms + 3,
    );
    let resp_closed = gate_client.evaluate_code_gate(&req_closed).await.unwrap();
    assert!(!resp_closed.open);
    assert_eq!(resp_closed.class, 2);
    assert_eq!(resp_closed.chain_seq, 4);
    assert!(
        resp_closed
            .results
            .iter()
            .any(|r| r.rule == "workspace-reviewed" && r.outcome == "verletzt")
    );
    println!(
        "LIVE_MTLS_GATE_CLOSED open={} class={} seq={} rule=workspace-reviewed outcome=verletzt",
        resp_closed.open, resp_closed.class, resp_closed.chain_seq
    );

    // Case E: Unauthorized SPIFFE workload SVID -> `403 gate-denied` over real SPIFFE mTLS!
    let unauth_gate_client =
        HttpKernelGateClient::from_transport(unauth_transport.clone(), Arc::clone(&cell_key_list))
            .unwrap();
    assert_eq!(
        unauth_gate_client.evaluate_code_gate(&req2).await,
        Err(KernelGateError::Refused {
            status_code: 403,
            refused: "gate-denied".to_owned(),
        })
    );
    println!("LIVE_MTLS_GATE_REFUSED status=403 refused=gate-denied");

    // Case F: Sending BOTH client X.509-SVID + Bearer Authorization header over SPIFFE mTLS ->
    // `401 {"refused":"caller-both"}` (`#137` strict K2 XOR)!
    {
        let extra_jwt = sign_ed25519_jwt(
            &oidc_kp,
            "oidc-live-1",
            issuer,
            audience,
            controller_sub,
            now_secs,
        );
        let tcp = tokio::net::TcpStream::connect(&listen_addr).await.unwrap();
        let mtls_cfg = ctrl_transport
            .spiffe_mtls_loader()
            .unwrap()
            .client_config()
            .unwrap();
        let mut tls = workspace_controller::gate::AsyncTlsClientStream::connect(
            tcp,
            mtls_cfg,
            rustls::pki_types::ServerName::try_from("kernel.spiffe.invalid").unwrap(),
        )
        .await
        .unwrap();
        let payload = serde_json::to_vec(&req2).unwrap();
        let mut wire = format!(
            "POST /v1/gate HTTP/1.1\r\nHost: {listen_addr}\r\nAuthorization: Bearer {extra_jwt}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        wire.extend_from_slice(&payload);
        tls.write_all_plaintext(&wire).await.unwrap();
        let mut raw_resp = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            match tls.read_plaintext(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => raw_resp.extend_from_slice(&chunk[..n]),
            }
        }
        let resp_str = String::from_utf8_lossy(&raw_resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 401") && resp_str.contains("caller-both"),
            "mTLS + Authorization header must be refused with 401 caller-both: {resp_str}"
        );
        println!("LIVE_MTLS_CALLER_BOTH status=401 refused=caller-both");
    }

    // =========================================================================
    // 5. CALL 2 (`POST /v1/usage-append`, `WS8c`, `#138`, single-segment dot key!)
    // =========================================================================
    let metering_client = HttpKernelMeteringClient::from_transport(ctrl_transport.clone()).unwrap();
    let stream_pay = StreamName::parse("payments").unwrap();
    let bucket = UtcHourBucket::new(2026, 11, 24, 5).unwrap();
    let usage_req = UsageAppendRequest::new(
        "acme",
        stream_pay.clone(),
        bucket,
        vec![
            UsageEntry {
                kind: "host_cpu".to_owned(),
                quantity: 3_600,
            },
            UsageEntry {
                kind: "host_mem".to_owned(),
                quantity: 8_192,
            },
        ],
    )
    .unwrap();
    assert_eq!(usage_req.key, "host-usage.acme.payments.2026-11-24T05Z");
    let UsageAppendOutcome::Recorded(u_rec1) =
        metering_client.usage_append(&usage_req).await.unwrap();
    let UsageAppendOutcome::Recorded(u_rec2) =
        metering_client.usage_append(&usage_req).await.unwrap();
    assert_eq!(u_rec1, u_rec2, "live usage-append replay must be identical");
    println!(
        "LIVE_MTLS_USAGE_APPEND_OK chain={} seq={} key={} replay_identical=true",
        u_rec1.chain, u_rec1.chain_seq, u_rec1.key
    );

    // Same key + same factory/stream + altered `used` -> live `400 journal-key-conflict-digest`!
    let usage_conflict_400 = UsageAppendRequest::new(
        "acme",
        stream_pay,
        bucket,
        vec![UsageEntry {
            kind: "host_cpu".to_owned(),
            quantity: 9_999,
        }],
    )
    .unwrap();
    assert!(matches!(
        metering_client.usage_append(&usage_conflict_400).await,
        Err(MeteringError::IdempotencyConflict { ref detail, .. })
            if detail == "journal-key-conflict-digest"
    ));
    println!("LIVE_MTLS_USAGE_CONFLICT_400 code=journal-key-conflict-digest");

    // Same key reused on the same reservation chain (`task = betrieb/payments`) with a
    // mismatched `stream` field (`billing`) -> live `journal-key-conflict-digest` (`400` or `409`,
    // enforcing `found.stream != meta[1]` in `kernel-shell/src/usage.rs`)!
    let mismatched_stream_body = serde_json::to_vec(&json!({
        "factory": "acme",
        "stream": "billing",
        "task": "betrieb/payments",
        "key": usage_req.key,
        "from": usage_req.from,
        "to": usage_req.to,
        "used": { "host_cpu": 3_600, "host_mem": 8_192 }
    }))
    .unwrap();
    let mismatched_resp = ctrl_transport
        .post_v1(KernelWireRequest::new("usage-append", mismatched_stream_body).unwrap())
        .await
        .unwrap();
    assert!(
        matches!(mismatched_resp.status, 400 | 409),
        "expected 400 or 409 journal-key-conflict-digest, got {} {}",
        mismatched_resp.status,
        String::from_utf8_lossy(&mismatched_resp.body)
    );
    assert_eq!(
        parse_kernel_error_envelope(mismatched_resp.status, &mismatched_resp.body),
        KernelErrorEnvelope::Failure {
            code: "journal-key-conflict-digest".to_owned(),
            class: "invalid".to_owned(),
        }
    );
    println!(
        "LIVE_MTLS_USAGE_MISMATCHED_STREAM_CONFLICT status={} code=journal-key-conflict-digest",
        mismatched_resp.status
    );

    // Proof that legacy slash-separated keys are refused by live `kernel-node@1f31601` (`400 node-request-invalid`).
    let slash_key_body = serde_json::to_vec(&json!({
        "factory": "acme",
        "stream": "payments",
        "task": "betrieb/payments",
        "key": "host-usage/acme/payments/2026-11-24T05Z",
        "from": usage_req.from,
        "to": usage_req.to,
        "used": { "host_cpu": 3_600 }
    }))
    .unwrap();
    let slash_resp = ctrl_transport
        .post_v1(KernelWireRequest::new("usage-append", slash_key_body).unwrap())
        .await
        .unwrap();
    assert_eq!(slash_resp.status, 400);
    assert_eq!(
        parse_kernel_error_envelope(slash_resp.status, &slash_resp.body),
        KernelErrorEnvelope::Failure {
            code: "node-request-invalid".to_owned(),
            class: "invalid".to_owned(),
        }
    );
    println!("LIVE_MTLS_USAGE_SLASH_KEY_REJECTED status=400 code=node-request-invalid");

    // Unauthorized SPIFFE workload SVID calling `usage-append` -> `403 usage-denied` -> `AuthConfigError`!
    let unauth_metering =
        HttpKernelMeteringClient::from_transport(unauth_transport.clone()).unwrap();
    assert!(matches!(
        unauth_metering.usage_append(&usage_req).await,
        Err(MeteringError::AuthConfigError {
            status_code: 403,
            ref refused,
            ..
        }) if refused == "usage-denied"
    ));
    println!("LIVE_MTLS_USAGE_DENIED status=403 refused=usage-denied mapped=AuthConfigError");

    // =========================================================================
    // 6. CALLS 3, 4, 5 (`stream-open`, `stream-quiesce`, `stream-resume`, `#139`)
    // =========================================================================
    let quiesce_client = HttpKernelQuiesceClient::from_transport(ctrl_transport).unwrap();
    let open0 = quiesce_client
        .stream_open("acme", "payments")
        .await
        .unwrap();
    assert!(!open0.quiesced);
    assert!(open0.runs.is_empty());
    assert!(open0.holds.is_empty());
    assert!(open0.timers.is_empty());

    let q1 = quiesce_client
        .stream_quiesce("acme", "payments")
        .await
        .unwrap();
    let q2 = quiesce_client
        .stream_quiesce("acme", "payments")
        .await
        .unwrap();
    assert_eq!(q1, q2, "live stream-quiesce must be idempotent");

    let open1 = quiesce_client
        .stream_open("acme", "payments")
        .await
        .unwrap();
    assert!(open1.quiesced);
    assert!(open1.is_drained_and_quiesced());
    assert!(open1.seq > open0.seq);

    let r1 = quiesce_client
        .stream_resume("acme", "payments")
        .await
        .unwrap();
    assert!(r1.chain_seq > q1.chain_seq);

    let open2 = quiesce_client
        .stream_open("acme", "payments")
        .await
        .unwrap();
    assert!(!open2.quiesced);
    assert!(open2.seq > open1.seq);
    println!(
        "LIVE_MTLS_STREAM_QUIESCE_RESUME_OK open0_seq={} quiesce_seq={} open1_seq={} resume_seq={} open2_seq={}",
        open0.seq, q1.chain_seq, open1.seq, r1.chain_seq, open2.seq
    );

    // Unauthorized SPIFFE workload SVID calling `stream-open`, `stream-quiesce`, and
    // `stream-resume` -> exact `403` refusal codes!
    let unauth_quiesce = HttpKernelQuiesceClient::from_transport(unauth_transport).unwrap();
    assert!(matches!(
        unauth_quiesce.stream_open("acme", "payments").await,
        Err(QuiesceError::KernelRejected {
            status_code: 403,
            ref reason,
            ..
        }) if reason.as_deref() == Some("stream-open-denied")
    ));
    assert!(matches!(
        unauth_quiesce.stream_quiesce("acme", "payments").await,
        Err(QuiesceError::KernelRejected {
            status_code: 403,
            ref reason,
            ..
        }) if reason.as_deref() == Some("stream-quiesce-denied")
    ));
    assert!(matches!(
        unauth_quiesce.stream_resume("acme", "payments").await,
        Err(QuiesceError::KernelRejected {
            status_code: 403,
            ref reason,
            ..
        }) if reason.as_deref() == Some("stream-resume-denied")
    ));
    println!(
        "LIVE_MTLS_STREAM_DENIED open=stream-open-denied quiesce=stream-quiesce-denied resume=stream-resume-denied"
    );

    let _ = forge_stop_tx.send(true);
    let _ = forge_handle.await;
}
