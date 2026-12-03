//! Feature: WS8a
//!
//! File-reloading SPIFFE X.509 mTLS loader, SPIFFE URI SAN verifier, and bounded `rustls` async
//! HTTP/1.1 transport (`SPEC.md` §§4.2, 8.3 `K2`, 10.2 `W41`).
//!
//! Security properties:
//! - Uses `rustls` + `aws-lc-rs` exclusively for all TLS, X.509 chain verification, and signature
//!   verification (zero hand-rolled cryptography, zero `unsafe`).
//! - Verifies the controller's client X.509-SVID (`svid.pem` + `svid.key`) carries the exact
//!   configured `core.controllerSpiffeId` SPIFFE URI SAN and matches its private key.
//! - Verifies the kernel server certificate chain against the CSI-mounted SPIFFE trust bundle
//!   (`bundle.pem`) AND enforces that its end-entity certificate carries the exact configured
//!   `core.kernelSpiffeId` URI SAN (per SPIFFE X.509-SVID spec: exactly one URI SAN).
//! - Detects on-disk SVID/key/bundle rotation by SHA-256 content digest across all three files and
//!   reloads `rustls::ClientConfig` cleanly without restart or identity-service connectivity (`K2`).
//! - Never logs private key bytes, PEM material, or bearer tokens.

use core::fmt;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use aws_lc_rs::digest;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::verify_server_cert_signed_by_trust_anchor;
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore,
    ServerConfig, ServerConnection, SignatureScheme,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::error::ErrorClass;
use workspace_model::quantities::is_spiffe_id;

/// Maximum permitted size of a PEM certificate, key, or trust-bundle file (1 MiB).
pub const MAX_TLS_PEM_FILE_BYTES: u64 = 1024 * 1024;

/// Maximum permitted HTTP/1.1 response header block size (32 KiB).
pub const MAX_HTTP_RESPONSE_HEADER_BYTES: usize = 32 * 1024;

/// Typed error returned by SPIFFE X.509 mTLS loading, verification, and TLS transport.
///
/// Never embeds private keys, PEM payloads, or credential contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MtlsError {
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    FileReadFailed {
        label: &'static str,
    },
    FileTooLarge {
        label: &'static str,
    },
    PemParseFailed {
        label: &'static str,
    },
    ClientSpiffeIdMismatch {
        expected: String,
    },
    ClientConfigBuildFailed,
    TrustBundleEmpty,
    LockPoisoned,
}

impl MtlsError {
    /// Stable machine-readable error code for structured logs and telemetry.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "mtls-invalid-config",
            Self::FileReadFailed { .. } => "mtls-file-read-failed",
            Self::FileTooLarge { .. } => "mtls-file-too-large",
            Self::PemParseFailed { .. } => "mtls-pem-parse-failed",
            Self::ClientSpiffeIdMismatch { .. } => "mtls-client-spiffe-id-mismatch",
            Self::ClientConfigBuildFailed => "mtls-client-config-build-failed",
            Self::TrustBundleEmpty => "mtls-trust-bundle-empty",
            Self::LockPoisoned => "mtls-lock-poisoned",
        }
    }

    /// Error class separating static config errors from retryable credential/runtime issues.
    #[must_use]
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::InvalidConfig { .. } => ErrorClass::Invalid,
            Self::FileReadFailed { .. }
            | Self::FileTooLarge { .. }
            | Self::PemParseFailed { .. }
            | Self::ClientSpiffeIdMismatch { .. }
            | Self::ClientConfigBuildFailed
            | Self::TrustBundleEmpty
            | Self::LockPoisoned => ErrorClass::Unavailable,
        }
    }
}

impl fmt::Display for MtlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid SPIFFE mTLS config `{field}`: {reason}")
            }
            Self::FileReadFailed { label } => {
                write!(f, "failed to read SPIFFE mTLS `{label}` file")
            }
            Self::FileTooLarge { label } => {
                write!(f, "SPIFFE mTLS `{label}` file exceeds 1 MiB size limit")
            }
            Self::PemParseFailed { label } => {
                write!(f, "failed to parse PEM contents in SPIFFE mTLS `{label}`")
            }
            Self::ClientSpiffeIdMismatch { expected } => {
                write!(
                    f,
                    "client X.509-SVID does not carry expected SPIFFE ID `{expected}`"
                )
            }
            Self::ClientConfigBuildFailed => {
                f.write_str("failed to build rustls SPIFFE mTLS ClientConfig (key/cert mismatch)")
            }
            Self::TrustBundleEmpty => {
                f.write_str("SPIFFE trust bundle contains zero valid root CA certificates")
            }
            Self::LockPoisoned => f.write_str("internal SPIFFE mTLS cache lock poisoned"),
        }
    }
}

impl core::error::Error for MtlsError {}

/// CSI-mounted SPIFFE X.509-SVID and trust-bundle paths plus expected peer SPIFFE IDs (`K2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpiffeMtlsConfig {
    pub svid_cert_path: PathBuf,
    pub svid_key_path: PathBuf,
    pub trust_bundle_path: PathBuf,
    pub expected_client_spiffe_id: String,
    pub expected_server_spiffe_id: String,
}

impl SpiffeMtlsConfig {
    /// Validates SPIFFE ID syntax and constructs a [`SpiffeMtlsConfig`].
    pub fn new(
        svid_cert_path: PathBuf,
        svid_key_path: PathBuf,
        trust_bundle_path: PathBuf,
        expected_client_spiffe_id: impl Into<String>,
        expected_server_spiffe_id: impl Into<String>,
    ) -> Result<Self, MtlsError> {
        let client_id = expected_client_spiffe_id.into();
        let server_id = expected_server_spiffe_id.into();
        if !is_spiffe_id(&client_id) {
            return Err(MtlsError::InvalidConfig {
                field: "controllerSpiffeId",
                reason: "must be a valid spiffe://<trustDomain>/<path> URI",
            });
        }
        if !is_spiffe_id(&server_id) {
            return Err(MtlsError::InvalidConfig {
                field: "kernelSpiffeId",
                reason: "must be a valid spiffe://<trustDomain>/<path> URI",
            });
        }
        Ok(Self {
            svid_cert_path,
            svid_key_path,
            trust_bundle_path,
            expected_client_spiffe_id: client_id,
            expected_server_spiffe_id: server_id,
        })
    }
}

struct CachedMtlsState {
    fingerprint: [u8; 32],
    client_config: Arc<ClientConfig>,
    reload_count: u64,
}

/// File-reloading SPIFFE X.509 mTLS [`ClientConfig`] provider (`SPEC.md` §8.3 `K2`, §10.2 `W41`).
///
/// Re-checks the SHA-256 content fingerprint of `svid.pem`, `svid.key`, and `bundle.pem` on every
/// acquisition and rebuilds `Arc<ClientConfig>` atomically whenever CSI files rotate on disk.
/// Operates completely independently of the Zentrale identity service (Keycloak).
pub struct ReloadingSpiffeClientConfig {
    config: SpiffeMtlsConfig,
    cache: RwLock<Option<CachedMtlsState>>,
}

impl ReloadingSpiffeClientConfig {
    /// Creates a reloading SPIFFE mTLS provider and validates the initial on-disk credentials
    /// immediately so misconfigurations fail fast.
    pub fn new(config: SpiffeMtlsConfig) -> Result<Self, MtlsError> {
        let loader = Self {
            config,
            cache: RwLock::new(None),
        };
        let _ = loader.client_config()?;
        Ok(loader)
    }

    /// Creates a reloading SPIFFE mTLS provider without eagerly loading files on startup (useful
    /// when CSI mounts become ready right before first request).
    #[must_use]
    pub const fn new_lazy(config: SpiffeMtlsConfig) -> Self {
        Self {
            config,
            cache: RwLock::new(None),
        }
    }

    /// Borrows the configured paths and expected SPIFFE IDs.
    #[must_use]
    pub const fn config(&self) -> &SpiffeMtlsConfig {
        &self.config
    }

    /// Returns how many times on-disk SPIFFE credentials have been loaded/reloaded.
    #[must_use]
    pub fn reload_count(&self) -> u64 {
        self.cache
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.reload_count))
            .unwrap_or(0)
    }

    /// Returns an up-to-date `Arc<ClientConfig>`, hot-reloading from disk whenever `svid.pem`,
    /// `svid.key`, or `bundle.pem` changes.
    pub fn client_config(&self) -> Result<Arc<ClientConfig>, MtlsError> {
        let cert_pem = read_bounded_pem_file(&self.config.svid_cert_path, "svid.pem")?;
        let key_pem = read_bounded_pem_file(&self.config.svid_key_path, "svid.key")?;
        let bundle_pem = read_bounded_pem_file(&self.config.trust_bundle_path, "bundle.pem")?;

        let fingerprint = compute_triple_fingerprint(&cert_pem, &key_pem, &bundle_pem);

        {
            let guard = self.cache.read().map_err(|_| MtlsError::LockPoisoned)?;
            if let Some(ref cached) = *guard
                && cached.fingerprint == fingerprint
            {
                return Ok(Arc::clone(&cached.client_config));
            }
        }

        let (client_config, bundle_count) =
            build_spiffe_client_config(&self.config, &cert_pem, &key_pem, &bundle_pem)?;
        let client_config = Arc::new(client_config);

        let mut guard = self.cache.write().map_err(|_| MtlsError::LockPoisoned)?;
        let next_count = guard
            .as_ref()
            .map_or(1, |prev| prev.reload_count.saturating_add(1));
        *guard = Some(CachedMtlsState {
            fingerprint,
            client_config: Arc::clone(&client_config),
            reload_count: next_count,
        });

        tracing::info!(
            event = "spiffe_mtls_loaded",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            reload_count = next_count,
            client_spiffe_id = %self.config.expected_client_spiffe_id,
            server_spiffe_id = %self.config.expected_server_spiffe_id,
            bundle_certs_count = bundle_count,
        );

        Ok(client_config)
    }

    /// Returns the pinned controller SPIFFE ID URI expected on the client X.509-SVID (`K2`).
    #[must_use]
    pub fn expected_client_spiffe_id(&self) -> &str {
        &self.config.expected_client_spiffe_id
    }
}

fn compute_triple_fingerprint(a: &[u8], b: &[u8], c: &[u8]) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    for slice in [a, b, c] {
        let len_bytes = (slice.len() as u64).to_be_bytes();
        ctx.update(&len_bytes);
        ctx.update(slice);
    }
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn read_bounded_pem_file(path: &Path, label: &'static str) -> Result<Vec<u8>, MtlsError> {
    let file = File::open(path).map_err(|_| MtlsError::FileReadFailed { label })?;
    let meta = file
        .metadata()
        .map_err(|_| MtlsError::FileReadFailed { label })?;
    if !meta.file_type().is_file() {
        return Err(MtlsError::FileReadFailed { label });
    }
    if meta.len() > MAX_TLS_PEM_FILE_BYTES {
        return Err(MtlsError::FileTooLarge { label });
    }
    let mut buf = Vec::new();
    let limit = MAX_TLS_PEM_FILE_BYTES.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|_| MtlsError::FileReadFailed { label })?;
    if buf.len() as u64 > MAX_TLS_PEM_FILE_BYTES {
        return Err(MtlsError::FileTooLarge { label });
    }
    Ok(buf)
}

fn build_spiffe_client_config(
    cfg: &SpiffeMtlsConfig,
    cert_pem: &[u8],
    key_pem: &[u8],
    bundle_pem: &[u8],
) -> Result<(ClientConfig, usize), MtlsError> {
    let cert_chain = parse_cert_chain_pem(cert_pem, "svid.pem")?;
    let leaf_cert = cert_chain
        .first()
        .ok_or(MtlsError::PemParseFailed { label: "svid.pem" })?;

    // Verify client X.509-SVID carries the exact expected controller SPIFFE ID URI SAN.
    verify_exact_spiffe_uri_san(leaf_cert.as_ref(), &cfg.expected_client_spiffe_id).map_err(
        |_| MtlsError::ClientSpiffeIdMismatch {
            expected: cfg.expected_client_spiffe_id.clone(),
        },
    )?;

    let private_key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|_| MtlsError::PemParseFailed { label: "svid.key" })?;

    let (roots, bundle_count) = parse_root_store_pem(bundle_pem, "bundle.pem")?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let verifier = Arc::new(SpiffeServerCertVerifier {
        roots: Arc::new(roots),
        expected_spiffe_id: cfg.expected_server_spiffe_id.clone(),
        provider: Arc::clone(&provider),
    });

    let mut client_config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| MtlsError::ClientConfigBuildFailed)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(cert_chain, private_key)
        .map_err(|_| MtlsError::ClientConfigBuildFailed)?;
    // Disable TLS session resumption so every kernel Gate connection re-runs full server
    // certificate chain, expiry, and SPIFFE URI SAN verification.
    client_config.resumption = rustls::client::Resumption::disabled();

    Ok((client_config, bundle_count))
}

/// Builds a WebPKI HTTPS [`ClientConfig`] using `rustls` + `aws-lc-rs` and a PEM CA trust bundle
/// with safe default protocol versions (TLS 1.3 and TLS 1.2) for external Forgejo and OIDC
/// identity endpoints (`git.apiUrl`, Keycloak).
///
/// Kernel SPIFFE mTLS connections use [`build_spiffe_client_config`] instead and remain strictly
/// restricted to TLS 1.3 only.
pub fn build_https_client_config_from_ca_bundle(
    ca_bundle_path: &Path,
) -> Result<Arc<ClientConfig>, MtlsError> {
    let bundle_pem = read_bounded_pem_file(ca_bundle_path, "ca-bundle.pem")?;
    let (roots, _) = parse_root_store_pem(&bundle_pem, "ca-bundle.pem")?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| MtlsError::ClientConfigBuildFailed)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

fn parse_cert_chain_pem(
    pem_bytes: &[u8],
    label: &'static str,
) -> Result<Vec<CertificateDer<'static>>, MtlsError> {
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem_bytes) {
        let cert = item.map_err(|_| MtlsError::PemParseFailed { label })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(MtlsError::PemParseFailed { label });
    }
    Ok(certs)
}

fn parse_root_store_pem(
    pem_bytes: &[u8],
    label: &'static str,
) -> Result<(RootCertStore, usize), MtlsError> {
    let pem_str =
        core::str::from_utf8(pem_bytes).map_err(|_| MtlsError::PemParseFailed { label })?;
    let max_bytes = usize::try_from(MAX_TLS_PEM_FILE_BYTES).unwrap_or(1_048_576);
    let der_certs = workspace_model::quantities::parse_pem_ca_bundle_with_limit(pem_str, max_bytes)
        .map_err(|_| MtlsError::PemParseFailed { label })?;
    let mut roots = RootCertStore::empty();
    for der in der_certs {
        roots
            .add(CertificateDer::from(der))
            .map_err(|_| MtlsError::PemParseFailed { label })?;
    }
    let added = roots.len();
    if added == 0 {
        return Err(MtlsError::TrustBundleEmpty);
    }
    Ok((roots, added))
}

/// Custom [`ServerCertVerifier`] verifying X.509 server certificates against the SPIFFE trust
/// bundle via `rustls` + `aws-lc-rs` AND enforcing exact SPIFFE URI SAN identity matching (`K2`).
struct SpiffeServerCertVerifier {
    roots: Arc<RootCertStore>,
    expected_spiffe_id: String,
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for SpiffeServerCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpiffeServerCertVerifier")
            .field("expected_spiffe_id", &self.expected_spiffe_id)
            .field("root_count", &self.roots.len())
            .finish()
    }
}

impl ServerCertVerifier for SpiffeServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let parsed = ParsedCertificate::try_from(end_entity)?;
        verify_server_cert_signed_by_trust_anchor(
            &parsed,
            &self.roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )?;
        verify_exact_spiffe_uri_san(end_entity.as_ref(), &self.expected_spiffe_id)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Verifies that an X.509 DER certificate carries **exactly one** URI SAN and that it matches
/// `expected_spiffe_id` (per the SPIFFE X.509-SVID specification).
pub fn verify_exact_spiffe_uri_san(
    cert_der: &[u8],
    expected_spiffe_id: &str,
) -> Result<(), rustls::Error> {
    let uris = extract_uri_sans_from_x509_der(cert_der)
        .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
    if uris.len() != 1 || uris[0] != expected_spiffe_id {
        return Err(rustls::Error::InvalidCertificate(
            CertificateError::NotValidForName,
        ));
    }
    Ok(())
}

/// Extracts all `uniformResourceIdentifier` (`[6] IMPLICIT IA5String`, tag `0x86`) entries from
/// the `SubjectAltName` (`2.5.29.17`) extension of a strict DER-encoded X.509 v3 certificate.
pub fn extract_uri_sans_from_x509_der(cert_der: &[u8]) -> Result<Vec<String>, &'static str> {
    const TAG_SEQUENCE: u8 = 0x30;
    const TAG_OID: u8 = 0x06;
    const TAG_BOOLEAN: u8 = 0x01;
    const TAG_OCTET_STRING: u8 = 0x04;
    const TAG_VERSION_EXPLICIT: u8 = 0xA0;
    const TAG_ISSUER_UID: u8 = 0x81;
    const TAG_SUBJECT_UID: u8 = 0x82;
    const TAG_EXTENSIONS_EXPLICIT: u8 = 0xA3;
    const TAG_SAN_URI: u8 = 0x86;
    const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11]; // 2.5.29.17

    let (outer_tag, outer_val, outer_rest) = read_der_tlv(cert_der)?;
    if outer_tag != TAG_SEQUENCE || !outer_rest.is_empty() {
        return Err("certificate must be a single DER SEQUENCE");
    }

    let (tbs_tag, mut tbs, _after_tbs) = read_der_tlv(outer_val)?;
    if tbs_tag != TAG_SEQUENCE {
        return Err("tbsCertificate must be a DER SEQUENCE");
    }

    // Optional [0] EXPLICIT version
    if tbs.first().copied() == Some(TAG_VERSION_EXPLICIT) {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }

    // Mandatory fields: serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    for _ in 0..6 {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }

    // Optional [1] issuerUniqueID and [2] subjectUniqueID
    if tbs.first().copied() == Some(TAG_ISSUER_UID) {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    if tbs.first().copied() == Some(TAG_SUBJECT_UID) {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }

    // Optional [3] EXPLICIT extensions
    if tbs.is_empty() {
        return Ok(Vec::new());
    }
    let (ext_wrap_tag, ext_wrap_val, ext_trailing) = read_der_tlv(tbs)?;
    if ext_wrap_tag != TAG_EXTENSIONS_EXPLICIT || !ext_trailing.is_empty() {
        return Err("unexpected trailing field in tbsCertificate");
    }

    let (exts_tag, mut exts_bytes, exts_trailing) = read_der_tlv(ext_wrap_val)?;
    if exts_tag != TAG_SEQUENCE || !exts_trailing.is_empty() {
        return Err("extensions wrapper must contain a single SEQUENCE");
    }

    let mut found_san = false;
    let mut uris = Vec::new();

    while !exts_bytes.is_empty() {
        let (ext_tag, mut ext_val, rest_exts) = read_der_tlv(exts_bytes)?;
        if ext_tag != TAG_SEQUENCE {
            return Err("extension entry must be a SEQUENCE");
        }
        exts_bytes = rest_exts;

        let (oid_tag, oid_bytes, after_oid) = read_der_tlv(ext_val)?;
        if oid_tag != TAG_OID {
            return Err("extension extnID must be an OID");
        }
        ext_val = after_oid;

        // Optional critical BOOLEAN
        if ext_val.first().copied() == Some(TAG_BOOLEAN) {
            let (_, _, after_crit) = read_der_tlv(ext_val)?;
            ext_val = after_crit;
        }

        let (val_tag, octet_val, after_val) = read_der_tlv(ext_val)?;
        if val_tag != TAG_OCTET_STRING || !after_val.is_empty() {
            return Err("extension extnValue must be a single OCTET STRING");
        }

        if oid_bytes == OID_SUBJECT_ALT_NAME {
            if found_san {
                return Err("duplicate SubjectAltName extension forbidden by RFC 5280");
            }
            found_san = true;

            let (gn_tag, mut gn_bytes, gn_trailing) = read_der_tlv(octet_val)?;
            if gn_tag != TAG_SEQUENCE || !gn_trailing.is_empty() {
                return Err("SubjectAltName must be a DER SEQUENCE");
            }
            while !gn_bytes.is_empty() {
                let (name_tag, name_val, next_gn) = read_der_tlv(gn_bytes)?;
                gn_bytes = next_gn;
                if name_tag == TAG_SAN_URI {
                    if !name_val.is_ascii() {
                        return Err("SubjectAltName URI must be valid IA5String ASCII");
                    }
                    let uri = core::str::from_utf8(name_val)
                        .map_err(|_| "SubjectAltName URI must be valid UTF-8")?;
                    uris.push(uri.to_owned());
                }
            }
        }
    }

    Ok(uris)
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), &'static str> {
    if input.len() < 2 {
        return Err("truncated DER TLV");
    }
    let tag = input[0];
    if (tag & 0x1f) == 0x1f {
        return Err("unsupported DER high-tag-number form");
    }
    let len_byte = input[1];
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err("invalid DER length encoding");
        }
        // Strict DER: no leading zero byte in long-form length.
        if input[2] == 0 {
            return Err("non-canonical DER length");
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | usize::from(b);
        }
        if len < 128 {
            return Err("non-minimal DER length");
        }
        (len, 2 + num_octets)
    };

    let end = header_len.checked_add(len).ok_or("DER length overflow")?;
    if end > input.len() {
        return Err("DER value exceeds buffer");
    }
    Ok((tag, &input[header_len..end], &input[end..]))
}

/// Async TLS client stream driving a `rustls::ClientConnection` over `tokio::net::TcpStream`
/// with zero `unsafe` code.
pub struct AsyncTlsClientStream {
    tcp: TcpStream,
    conn: ClientConnection,
}

impl AsyncTlsClientStream {
    /// Performs a full TLS handshake over `tcp` using `config` and `server_name`.
    pub async fn connect(
        tcp: TcpStream,
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
    ) -> io::Result<Self> {
        let conn = ClientConnection::new(config, server_name)
            .map_err(|err| io::Error::new(ErrorKind::InvalidInput, err))?;
        let mut stream = Self { tcp, conn };
        stream.complete_handshake().await?;
        Ok(stream)
    }

    async fn flush_tls_write(&mut self) -> io::Result<()> {
        let mut out = Vec::new();
        while self.conn.wants_write() {
            out.clear();
            let _ = self.conn.write_tls(&mut out)?;
            if !out.is_empty() {
                self.tcp.write_all(&out).await?;
            }
        }
        Ok(())
    }

    async fn read_tls_step(&mut self) -> io::Result<usize> {
        let mut raw = [0u8; 4096];
        let n = self.tcp.read(&mut raw).await?;
        if n == 0 {
            return Ok(0);
        }
        let mut offset = 0usize;
        while offset < n {
            let mut slice = &raw[offset..n];
            let consumed = self.conn.read_tls(&mut slice)?;
            offset += consumed;
            if let Err(err) = self.conn.process_new_packets() {
                let _ = self.flush_tls_write().await;
                return Err(io::Error::new(ErrorKind::InvalidData, err));
            }
            if consumed == 0 {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "TLS deframer made no progress",
                ));
            }
        }
        Ok(n)
    }

    async fn complete_handshake(&mut self) -> io::Result<()> {
        while self.conn.is_handshaking() {
            self.flush_tls_write().await?;
            if !self.conn.is_handshaking() {
                break;
            }
            if self.conn.wants_read() {
                let n = self.read_tls_step().await?;
                if n == 0 {
                    return Err(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "EOF during TLS handshake",
                    ));
                }
            }
        }
        self.flush_tls_write().await?;
        Ok(())
    }

    /// Writes plaintext bytes encrypted over TLS and flushes the underlying TCP socket.
    ///
    /// Chunks writes to stay well below rustls's internal plaintext send buffer limit.
    pub async fn write_all_plaintext(&mut self, data: &[u8]) -> io::Result<()> {
        for chunk in data.chunks(16 * 1024) {
            self.conn.writer().write_all(chunk)?;
            self.flush_tls_write().await?;
        }
        self.flush_tls_write().await?;
        self.tcp.flush().await
    }

    /// Reads decrypted plaintext bytes into `dst`, returning `0` ONLY on clean TLS `close_notify`
    /// EOF and failing closed with `UnexpectedEof` if the peer cuts TCP without `close_notify`.
    pub async fn read_plaintext(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.conn.reader().read(dst) {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    self.flush_tls_write().await?;
                    let n = self.read_tls_step().await?;
                    if n == 0 {
                        match self.conn.reader().read(dst) {
                            Ok(m) => return Ok(m),
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                return Err(io::Error::new(
                                    ErrorKind::UnexpectedEof,
                                    "TLS peer closed TCP connection without close_notify",
                                ));
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Sends TLS `close_notify` and shuts down the TCP write half cleanly.
    pub async fn shutdown(&mut self) {
        self.conn.send_close_notify();
        let _ = self.flush_tls_write().await;
        let _ = self.tcp.shutdown().await;
    }
}

/// Async TLS server stream driving a `rustls::ServerConnection` over `tokio::net::TcpStream`
/// (used by loopback mTLS tests and server adapters, with zero `unsafe` code).
pub struct AsyncTlsServerStream {
    tcp: TcpStream,
    conn: ServerConnection,
}

impl AsyncTlsServerStream {
    /// Accepts a TLS connection and completes the handshake (including client certificate auth).
    pub async fn accept(tcp: TcpStream, config: Arc<ServerConfig>) -> io::Result<Self> {
        let conn = ServerConnection::new(config)
            .map_err(|err| io::Error::new(ErrorKind::InvalidInput, err))?;
        let mut stream = Self { tcp, conn };
        stream.complete_handshake().await?;
        Ok(stream)
    }

    /// Returns peer certificates presented by the client during mTLS handshake.
    #[must_use]
    pub fn peer_certificates(&self) -> Option<&[CertificateDer<'static>]> {
        self.conn.peer_certificates()
    }

    async fn flush_tls_write(&mut self) -> io::Result<()> {
        let mut out = Vec::new();
        while self.conn.wants_write() {
            out.clear();
            let _ = self.conn.write_tls(&mut out)?;
            if !out.is_empty() {
                self.tcp.write_all(&out).await?;
            }
        }
        Ok(())
    }

    async fn read_tls_step(&mut self) -> io::Result<usize> {
        let mut raw = [0u8; 4096];
        let n = self.tcp.read(&mut raw).await?;
        if n == 0 {
            return Ok(0);
        }
        let mut offset = 0usize;
        while offset < n {
            let mut slice = &raw[offset..n];
            let consumed = self.conn.read_tls(&mut slice)?;
            offset += consumed;
            if let Err(err) = self.conn.process_new_packets() {
                let _ = self.flush_tls_write().await;
                return Err(io::Error::new(ErrorKind::InvalidData, err));
            }
            if consumed == 0 {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "TLS deframer made no progress",
                ));
            }
        }
        Ok(n)
    }

    async fn complete_handshake(&mut self) -> io::Result<()> {
        while self.conn.is_handshaking() {
            self.flush_tls_write().await?;
            if !self.conn.is_handshaking() {
                break;
            }
            if self.conn.wants_read() {
                let n = self.read_tls_step().await?;
                if n == 0 {
                    return Err(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "EOF during server TLS handshake",
                    ));
                }
            }
        }
        self.flush_tls_write().await?;
        Ok(())
    }

    /// Writes encrypted plaintext bytes to the peer in bounded chunks.
    pub async fn write_all_plaintext(&mut self, data: &[u8]) -> io::Result<()> {
        for chunk in data.chunks(16 * 1024) {
            self.conn.writer().write_all(chunk)?;
            self.flush_tls_write().await?;
        }
        self.flush_tls_write().await?;
        self.tcp.flush().await
    }

    /// Reads decrypted plaintext bytes from the peer, failing closed on missing `close_notify`.
    pub async fn read_plaintext(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.conn.reader().read(dst) {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    self.flush_tls_write().await?;
                    let n = self.read_tls_step().await?;
                    if n == 0 {
                        match self.conn.reader().read(dst) {
                            Ok(m) => return Ok(m),
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                return Err(io::Error::new(
                                    ErrorKind::UnexpectedEof,
                                    "TLS client closed TCP connection without close_notify",
                                ));
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Sends TLS `close_notify` and shuts down cleanly.
    pub async fn shutdown(&mut self) {
        self.conn.send_close_notify();
        let _ = self.flush_tls_write().await;
        let _ = self.tcp.shutdown().await;
    }
}

/// Bounded HTTP/1.1 client response returned by [`http1_roundtrip_tls`] / [`http1_roundtrip_plain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http1Response {
    pub status_code: u16,
    /// Optional W3C `traceparent` header echoed by the peer (e.g. `kernel-node`).
    pub traceparent: Option<String>,
    /// Optional causal `X-Nexus-Auth-Epoch` response header (`N21`, `D-12`).
    pub auth_epoch: Option<u64>,
    pub body: Vec<u8>,
}

/// Typed failure returned by bounded HTTP/1.1 wire helpers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Http1Error {
    ConnectFailed,
    TlsHandshakeFailed,
    Timeout,
    Io,
    ResponseTooLarge { limit_bytes: usize },
    MalformedResponse(&'static str),
}

enum ByteStream {
    Plain(TcpStream),
    Tls(Box<AsyncTlsClientStream>),
}

impl ByteStream {
    async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Plain(s) => {
                s.write_all(data).await?;
                s.flush().await
            }
            Self::Tls(s) => s.write_all_plaintext(data).await,
        }
    }

    async fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(dst).await,
            Self::Tls(s) => s.read_plaintext(dst).await,
        }
    }

    async fn shutdown(&mut self) {
        match self {
            Self::Plain(s) => {
                let _ = s.shutdown().await;
            }
            Self::Tls(s) => s.shutdown().await,
        }
    }
}

/// Executes one bounded HTTP/1.1 request over TLS (`rustls` + `aws-lc-rs`) within `timeout`.
pub async fn http1_roundtrip_tls(
    connect_addr: &str,
    tls_config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    raw_request: &[u8],
    timeout: Duration,
    max_body_bytes: usize,
) -> Result<Http1Response, Http1Error> {
    tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect(connect_addr)
            .await
            .map_err(|_| Http1Error::ConnectFailed)?;
        let tls = AsyncTlsClientStream::connect(tcp, tls_config, server_name)
            .await
            .map_err(|_| Http1Error::TlsHandshakeFailed)?;
        let mut stream = ByteStream::Tls(Box::new(tls));
        let res = execute_http1_exchange(&mut stream, raw_request, max_body_bytes).await;
        stream.shutdown().await;
        res
    })
    .await
    .map_err(|_| Http1Error::Timeout)?
}

/// Executes one bounded HTTP/1.1 request over plain TCP (strictly loopback-only in tests).
pub async fn http1_roundtrip_plain(
    connect_addr: &str,
    raw_request: &[u8],
    timeout: Duration,
    max_body_bytes: usize,
) -> Result<Http1Response, Http1Error> {
    tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect(connect_addr)
            .await
            .map_err(|_| Http1Error::ConnectFailed)?;
        let mut stream = ByteStream::Plain(tcp);
        let res = execute_http1_exchange(&mut stream, raw_request, max_body_bytes).await;
        stream.shutdown().await;
        res
    })
    .await
    .map_err(|_| Http1Error::Timeout)?
}

async fn execute_http1_exchange(
    stream: &mut ByteStream,
    raw_request: &[u8],
    max_body_bytes: usize,
) -> Result<Http1Response, Http1Error> {
    stream
        .write_all(raw_request)
        .await
        .map_err(|_| Http1Error::Io)?;

    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HTTP_RESPONSE_HEADER_BYTES {
            return Err(Http1Error::ResponseTooLarge {
                limit_bytes: MAX_HTTP_RESPONSE_HEADER_BYTES,
            });
        }
        let n = stream.read(&mut chunk).await.map_err(|_| Http1Error::Io)?;
        if n == 0 {
            return Err(Http1Error::MalformedResponse(
                "EOF before HTTP response headers",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    if header_end > MAX_HTTP_RESPONSE_HEADER_BYTES {
        return Err(Http1Error::ResponseTooLarge {
            limit_bytes: MAX_HTTP_RESPONSE_HEADER_BYTES,
        });
    }

    let header_str = core::str::from_utf8(&buf[..header_end])
        .map_err(|_| Http1Error::MalformedResponse("non-UTF-8 HTTP response headers"))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or(Http1Error::MalformedResponse("missing HTTP status line"))?;
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or(Http1Error::MalformedResponse("missing HTTP version"))?;
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(Http1Error::MalformedResponse("unsupported HTTP version"));
    }
    let status_code = parts
        .next()
        .ok_or(Http1Error::MalformedResponse("missing HTTP status code"))?
        .parse::<u16>()
        .map_err(|_| Http1Error::MalformedResponse("invalid HTTP status code"))?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut traceparent: Option<String> = None;
    let mut auth_epoch: Option<u64> = None;
    for line in lines {
        if line.starts_with([' ', '\t']) {
            return Err(Http1Error::MalformedResponse(
                "obsolete line-folded response header forbidden",
            ));
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(Http1Error::MalformedResponse("malformed response header"));
        };
        if k.is_empty()
            || k.bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(Http1Error::MalformedResponse(
                "invalid response header name",
            ));
        }
        let key = k;
        let val = v.trim();
        if key.eq_ignore_ascii_case("content-length") {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Http1Error::MalformedResponse("invalid Content-Length"));
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| Http1Error::MalformedResponse("invalid Content-Length"))?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(Http1Error::MalformedResponse(
                    "conflicting Content-Length headers",
                ));
            }
            content_length = Some(parsed);
        } else if key.eq_ignore_ascii_case("transfer-encoding") {
            if val.eq_ignore_ascii_case("chunked") {
                is_chunked = true;
            } else {
                return Err(Http1Error::MalformedResponse(
                    "unsupported Transfer-Encoding",
                ));
            }
        } else if key.eq_ignore_ascii_case("traceparent")
            && !val.is_empty()
            && val.len() <= 128
            && !val.bytes().any(|b| b.is_ascii_control())
        {
            traceparent = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("x-nexus-auth-epoch") {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Http1Error::MalformedResponse("invalid X-Nexus-Auth-Epoch"));
            }
            let parsed = val
                .parse::<u64>()
                .map_err(|_| Http1Error::MalformedResponse("invalid X-Nexus-Auth-Epoch"))?;
            if let Some(prev) = auth_epoch
                && prev != parsed
            {
                return Err(Http1Error::MalformedResponse(
                    "conflicting X-Nexus-Auth-Epoch headers",
                ));
            }
            auth_epoch = Some(parsed);
        }
    }

    if is_chunked && content_length.is_some() {
        return Err(Http1Error::MalformedResponse(
            "ambiguous Content-Length and Transfer-Encoding",
        ));
    }

    let leftover = buf[header_end + 4..].to_vec();
    let body = if matches!(status_code, 204 | 304) {
        Vec::new()
    } else if is_chunked {
        read_chunked_response_body(stream, leftover, max_body_bytes).await?
    } else if let Some(expected_len) = content_length {
        if expected_len > max_body_bytes {
            return Err(Http1Error::ResponseTooLarge {
                limit_bytes: max_body_bytes,
            });
        }
        let mut body = Vec::with_capacity(expected_len);
        body.extend_from_slice(&leftover[..leftover.len().min(expected_len)]);
        while body.len() < expected_len {
            let remaining = expected_len - body.len();
            let to_read = remaining.min(chunk.len());
            let n = stream
                .read(&mut chunk[..to_read])
                .await
                .map_err(|_| Http1Error::Io)?;
            if n == 0 {
                return Err(Http1Error::MalformedResponse(
                    "truncated HTTP response body",
                ));
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body
    } else {
        // Reject unframed non-204/304 responses so a truncated TCP stream can never be mistaken
        // for a complete YAML or Gate JSON payload.
        return Err(Http1Error::MalformedResponse(
            "HTTP response missing Content-Length or Transfer-Encoding: chunked",
        ));
    };

    Ok(Http1Response {
        status_code,
        traceparent,
        auth_epoch,
        body,
    })
}

async fn read_chunked_response_body(
    stream: &mut ByteStream,
    mut raw: Vec<u8>,
    max_body_bytes: usize,
) -> Result<Vec<u8>, Http1Error> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut cursor = 0usize;

    loop {
        let line_end = loop {
            if let Some(rel) = raw[cursor..].windows(2).position(|w| w == b"\r\n") {
                break cursor + rel;
            }
            if raw.len().saturating_sub(cursor) > 128 {
                return Err(Http1Error::MalformedResponse("chunk size line too long"));
            }
            let n = stream.read(&mut tmp).await.map_err(|_| Http1Error::Io)?;
            if n == 0 {
                return Err(Http1Error::MalformedResponse("EOF in chunked response"));
            }
            raw.extend_from_slice(&tmp[..n]);
        };

        let size_line = core::str::from_utf8(&raw[cursor..line_end])
            .map_err(|_| Http1Error::MalformedResponse("invalid chunk size UTF-8"))?;
        let size_hex = size_line.split(';').next().unwrap_or(size_line).trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Http1Error::MalformedResponse("invalid chunk size hex"));
        }
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| Http1Error::MalformedResponse("invalid chunk size hex"))?;
        cursor = line_end + 2;

        if chunk_len == 0 {
            return Ok(out);
        }

        let new_total = out
            .len()
            .checked_add(chunk_len)
            .ok_or(Http1Error::ResponseTooLarge {
                limit_bytes: max_body_bytes,
            })?;
        if new_total > max_body_bytes {
            return Err(Http1Error::ResponseTooLarge {
                limit_bytes: max_body_bytes,
            });
        }

        let need_end = cursor
            .checked_add(chunk_len)
            .and_then(|v| v.checked_add(2))
            .ok_or(Http1Error::ResponseTooLarge {
                limit_bytes: max_body_bytes,
            })?;
        while raw.len() < need_end {
            let n = stream.read(&mut tmp).await.map_err(|_| Http1Error::Io)?;
            if n == 0 {
                return Err(Http1Error::MalformedResponse(
                    "EOF reading chunked response payload",
                ));
            }
            raw.extend_from_slice(&tmp[..n]);
        }

        if &raw[cursor + chunk_len..cursor + chunk_len + 2] != b"\r\n" {
            return Err(Http1Error::MalformedResponse("missing CRLF after chunk"));
        }
        out.extend_from_slice(&raw[cursor..cursor + chunk_len]);
        cursor += chunk_len + 2;

        if cursor >= 8192 {
            raw.drain(..cursor);
            cursor = 0;
        }
    }
}

/// Formats an HTTP/1.1 request with `Connection: close` and explicit `Host` + headers,
/// rejecting CR/LF/NUL injection characters in any request-line or header component.
pub fn build_http1_request(
    method: &str,
    path_and_query: &str,
    host_header: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<Vec<u8>, Http1Error> {
    let has_forbidden = |s: &str| s.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0));
    if method.is_empty()
        || path_and_query.is_empty()
        || host_header.is_empty()
        || has_forbidden(method)
        || has_forbidden(path_and_query)
        || has_forbidden(host_header)
        || method.bytes().any(|b| b.is_ascii_whitespace())
        || path_and_query.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(Http1Error::MalformedResponse(
            "outbound HTTP request line or Host header contains forbidden characters",
        ));
    }
    for &(name, value) in headers {
        if name.is_empty()
            || name
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b':')
            || has_forbidden(value)
        {
            return Err(Http1Error::MalformedResponse(
                "outbound HTTP header contains forbidden characters",
            ));
        }
    }

    let body_bytes = body.unwrap_or(&[]);
    let mut req = Vec::with_capacity(256 + body_bytes.len());
    req.extend_from_slice(method.as_bytes());
    req.push(b' ');
    req.extend_from_slice(path_and_query.as_bytes());
    req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    req.extend_from_slice(host_header.as_bytes());
    req.extend_from_slice(b"\r\nConnection: close\r\n");
    for &(name, value) in headers {
        req.extend_from_slice(name.as_bytes());
        req.extend_from_slice(b": ");
        req.extend_from_slice(value.as_bytes());
        req.extend_from_slice(b"\r\n");
    }
    if body.is_some() {
        req.extend_from_slice(b"Content-Length: ");
        req.extend_from_slice(body_bytes.len().to_string().as_bytes());
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(b"\r\n");
    req.extend_from_slice(body_bytes);
    Ok(req)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = value.len();
        if len < 128 {
            out.push(u8::try_from(len).unwrap());
        } else if len <= 255 {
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

    fn synthetic_cert_with_uri_sans(uris: &[&str]) -> Vec<u8> {
        let mut gns = Vec::new();
        for uri in uris {
            gns.extend_from_slice(&der_tlv(0x86, uri.as_bytes()));
        }
        let san_seq = der_tlv(0x30, &gns);
        let san_ext_inner = [der_tlv(0x06, &[0x55, 0x1D, 0x11]), der_tlv(0x04, &san_seq)].concat();
        let san_ext = der_tlv(0x30, &san_ext_inner);
        let exts_seq = der_tlv(0x30, &san_ext);
        let exts_explicit = der_tlv(0xA3, &exts_seq);

        let version = der_tlv(0xA0, &der_tlv(0x02, &[2]));
        let serial = der_tlv(0x02, &[1]);
        let sig_alg = der_tlv(0x30, &[]);
        let issuer = der_tlv(0x30, &[]);
        let validity = der_tlv(0x30, &[]);
        let subject = der_tlv(0x30, &[]);
        let spki = der_tlv(0x30, &[]);

        let tbs_inner = [
            version,
            serial,
            sig_alg.clone(),
            issuer,
            validity,
            subject,
            spki,
            exts_explicit,
        ]
        .concat();
        let tbs = der_tlv(0x30, &tbs_inner);
        let sig_val = der_tlv(0x03, &[0]);
        der_tlv(0x30, &[tbs, sig_alg, sig_val].concat())
    }

    #[test]
    fn der_san_parser_enforces_exact_single_spiffe_uri() {
        let id = "spiffe://trust.example.org/workspace-controller";
        let cert_ok = synthetic_cert_with_uri_sans(&[id]);
        assert!(verify_exact_spiffe_uri_san(&cert_ok, id).is_ok());
        assert!(verify_exact_spiffe_uri_san(&cert_ok, "spiffe://trust.example.org/other").is_err());

        // Multiple URI SANs violate the SPIFFE X.509-SVID spec and must fail closed.
        let cert_multi = synthetic_cert_with_uri_sans(&[id, "spiffe://trust.example.org/extra"]);
        assert!(verify_exact_spiffe_uri_san(&cert_multi, id).is_err());

        // Zero URI SANs must fail closed.
        let cert_empty = synthetic_cert_with_uri_sans(&[]);
        assert!(verify_exact_spiffe_uri_san(&cert_empty, id).is_err());

        // Malformed DER inputs must fail closed: truncated, indefinite length, non-canonical
        // length, high-tag-number form, and trailing garbage.
        assert!(extract_uri_sans_from_x509_der(&[]).is_err());
        assert!(extract_uri_sans_from_x509_der(&[0x30, 0x80, 0x00, 0x00]).is_err());
        assert!(extract_uri_sans_from_x509_der(&[0x30, 0x81, 0x01, 0x00]).is_err());
        assert!(extract_uri_sans_from_x509_der(&[0x30, 0x82, 0x00, 0x80]).is_err());
        assert!(extract_uri_sans_from_x509_der(&[0x1F, 0x01, 0x00]).is_err());
        let mut with_trailing = cert_ok.clone();
        with_trailing.push(0x00);
        assert!(extract_uri_sans_from_x509_der(&with_trailing).is_err());
    }

    #[test]
    fn build_http1_request_rejects_crlf_and_nul_injection() {
        assert!(build_http1_request("GET", "/v1/gate", "kernel:8443", &[], None).is_ok());
        assert!(
            build_http1_request("GET", "/v1/gate\r\nEvil: 1", "kernel:8443", &[], None).is_err()
        );
        assert!(build_http1_request("GET", "/v1/gate", "kernel:8443\r\nX: 1", &[], None).is_err());
        assert!(
            build_http1_request(
                "GET",
                "/v1/gate",
                "kernel:8443",
                &[("Authorization", "Bearer a\r\nX-Inject: 1")],
                None,
            )
            .is_err()
        );
        assert!(
            build_http1_request("GET", "/v1/gate", "kernel:8443", &[("Bad Name", "v")], None)
                .is_err()
        );
    }

    #[test]
    fn spiffe_config_validates_spiffe_id_syntax() {
        assert!(
            SpiffeMtlsConfig::new(
                PathBuf::from("svid.pem"),
                PathBuf::from("svid.key"),
                PathBuf::from("bundle.pem"),
                "spiffe://trust.example.org/workspace-controller",
                "spiffe://trust.example.org/core/kernel",
            )
            .is_ok()
        );
        assert!(
            SpiffeMtlsConfig::new(
                PathBuf::from("svid.pem"),
                PathBuf::from("svid.key"),
                PathBuf::from("bundle.pem"),
                "https://not-spiffe.example.org/ctrl",
                "spiffe://trust.example.org/core/kernel",
            )
            .is_err()
        );
    }
}
