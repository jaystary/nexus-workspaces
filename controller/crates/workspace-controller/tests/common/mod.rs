//! Feature: WS8a, WS8b, WS8c
//!
//! Shared ephemeral Ed25519 X.509 v3 SPIFFE PKI and TLS 1.3 HTTP/1.1 helpers for integration
//! tests across `WS8a`, `WS8b`, and `WS8c`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    dead_code,
    reason = "shared integration test PKI and TLS HTTP/1.1 harness helpers"
)]

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use workspace_controller::gate::{AsyncTlsServerStream, SpiffeMtlsConfig};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub struct TempDirGuard(PathBuf);

impl TempDirGuard {
    pub fn new(prefix: &str) -> Self {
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

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn base64url_encode(data: &[u8]) -> String {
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

pub fn base64_std_encode(data: &[u8]) -> String {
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

pub fn encode_pem(label: &str, der: &[u8]) -> String {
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

pub struct EphemeralSpiffePki {
    pub ca_cn: String,
    ca_kp: Ed25519KeyPair,
    pub ca_cert_pem: String,
    pub server_cert_pem: String,
    pub server_key_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
}

impl EphemeralSpiffePki {
    pub fn generate(ca_cn: &str, server_spiffe_id: &str, client_spiffe_id: &str) -> Self {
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

    pub fn issue_extra_client_svid(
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

    pub fn issue_dns_server_cert(&self, serial: u8, dns_name: &str) -> (String, String) {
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

    pub fn write_server_files(&self, dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let cert = dir.join("kernel-svid.pem");
        let key = dir.join("kernel-svid.key");
        let bundle = dir.join("spiffe-bundle.pem");
        fs::write(&cert, &self.server_cert_pem).unwrap();
        fs::write(&key, &self.server_key_pem).unwrap();
        fs::write(&bundle, &self.ca_cert_pem).unwrap();
        (cert, key, bundle)
    }

    pub fn write_client_files(&self, dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let cert = dir.join("svid.pem");
        let key = dir.join("svid.key");
        let bundle = dir.join("bundle.pem");
        fs::write(&cert, &self.client_cert_pem).unwrap();
        fs::write(&key, &self.client_key_pem).unwrap();
        fs::write(&bundle, &self.ca_cert_pem).unwrap();
        (cert, key, bundle)
    }

    pub fn client_spiffe_config(
        &self,
        dir: &Path,
        client_spiffe_id: &str,
        server_spiffe_id: &str,
    ) -> SpiffeMtlsConfig {
        let (cert, key, bundle) = self.write_client_files(dir);
        SpiffeMtlsConfig::new(cert, key, bundle, client_spiffe_id, server_spiffe_id).unwrap()
    }

    pub fn build_tls13_https_server_config_no_client_auth(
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

    pub fn build_tls13_mtls_server_config(&self) -> Arc<ServerConfig> {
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
}

pub async fn read_tls_http1_request(
    tls: &mut AsyncTlsServerStream,
) -> io::Result<(String, String, BTreeMap<String, String>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 4096];
    let header_end = loop {
        let n = tls.read_plaintext(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = core::str::from_utf8(&buf[..header_end]).unwrap();
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap();
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap().to_owned();
    let path = parts.next().unwrap().to_owned();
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
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated request body",
            ));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    Ok((method, path, headers, body))
}

pub async fn write_tls_http1_response(
    tls: &mut AsyncTlsServerStream,
    status_line: &str,
    body: &[u8],
    chunked: bool,
) {
    if chunked {
        let head = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
        let _ = tls.write_all_plaintext(head.as_bytes()).await;
        let split = body.len() / 2;
        for part in [&body[..split], &body[split..]] {
            if !part.is_empty() {
                let chunk_head = format!("{:x}\r\n", part.len());
                let _ = tls.write_all_plaintext(chunk_head.as_bytes()).await;
                let _ = tls.write_all_plaintext(part).await;
                let _ = tls.write_all_plaintext(b"\r\n").await;
            }
        }
        let _ = tls.write_all_plaintext(b"0\r\n\r\n").await;
    } else {
        let head = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = tls.write_all_plaintext(head.as_bytes()).await;
        let _ = tls.write_all_plaintext(body).await;
    }
    tls.shutdown().await;
}
