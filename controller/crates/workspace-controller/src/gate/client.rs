//! Feature: WS8a
//!
//! Pull-request `Gate` (`kind: "code"`) kernel client boundary and real SPIFFE X.509 mTLS
//! HTTP/JSON client (`SPEC.md` §§8.1–8.3, `K2`, `K6`, `K7`, `W35`).
//!
//! Built against the pinned `nexus_v2` PR `#143` baseline (`SPEC.md` §8.3):
//! shortcut: swap HTTP client wire calls onto nexus_v2 K7 client crate once nexus_v2 #126/#137/#140 merge after PR #143

use core::fmt;
use core::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use workspace_model::error::ErrorClass;

use crate::gate::mtls::{
    Http1Error, MtlsError, ReloadingSpiffeClientConfig, build_http1_request, http1_roundtrip_tls,
};
use crate::git::adapter::ParsedHttpUrl;

/// Fixed change kind for declaration repository pull requests (`SPEC.md` §8.1).
pub const GATE_KIND_CODE: &str = "code";

/// Kernel Client API route for Gate evaluation (`SPEC.md` §§8.1, 8.3).
pub const GATE_ENDPOINT_PATH: &str = "/v1/gate";

/// Default kernel Gate HTTP request timeout.
pub const DEFAULT_KERNEL_GATE_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum permitted response body size from `POST /v1/gate` (256 KiB).
pub const MAX_KERNEL_GATE_RESPONSE_BYTES: usize = 256 * 1024;

/// Request payload submitted to kernel `POST /v1/gate` with `kind: "code"` (`SPEC.md` §§8.1–8.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeGateRequest {
    pub kind: String,
    pub repository: String,
    pub pull_request: u64,
    pub base_sha: String,
    pub head_sha: String,
    pub check_passed: bool,
    pub detached_prune_ready: bool,
    pub quiesce_ready: bool,
}

impl CodeGateRequest {
    /// Builds a `kind: "code"` Gate request payload.
    #[must_use]
    pub fn new(
        repository: impl Into<String>,
        pull_request: u64,
        base_sha: impl Into<String>,
        head_sha: impl Into<String>,
        check_passed: bool,
        detached_prune_ready: bool,
        quiesce_ready: bool,
    ) -> Self {
        Self {
            kind: GATE_KIND_CODE.to_owned(),
            repository: repository.into(),
            pull_request,
            base_sha: base_sha.into(),
            head_sha: head_sha.into(),
            check_passed,
            detached_prune_ready,
            quiesce_ready,
        }
    }
}

/// Decision response returned by kernel `POST /v1/gate` (`SPEC.md` §§8.1–8.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeGateResponse {
    pub open: bool,
    pub decision_id: String,
    pub reason_code: String,
    pub risk_class: u8,
}

impl CodeGateResponse {
    /// Validates mandatory response fields so malformed or empty JSON fails closed.
    pub fn validate(&self) -> Result<(), KernelGateError> {
        if self.decision_id.trim().is_empty()
            || self.decision_id.len() > 128
            || self.decision_id.bytes().any(|b| b.is_ascii_control())
        {
            return Err(KernelGateError::MalformedResponse {
                reason: "response `decision_id` is empty or invalid",
            });
        }
        if self.reason_code.trim().is_empty()
            || self.reason_code.len() > 128
            || self.reason_code.bytes().any(|b| b.is_ascii_control())
        {
            return Err(KernelGateError::MalformedResponse {
                reason: "response `reason_code` is empty or invalid",
            });
        }
        if !(1..=3).contains(&self.risk_class) {
            return Err(KernelGateError::MalformedResponse {
                reason: "response `risk_class` must be 1, 2, or 3",
            });
        }
        Ok(())
    }
}

/// Typed error returned by [`KernelGateClient`] (`REPORT.md` §3.10).
///
/// Every error fails closed in the PR Gate pipeline (Invariant 4, `W35`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelGateError {
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    Mtls(MtlsError),
    Transport {
        detail: &'static str,
    },
    Timeout,
    HttpStatus {
        status_code: u16,
    },
    ResponseTooLarge {
        limit_bytes: usize,
    },
    MalformedResponse {
        reason: &'static str,
    },
}

impl KernelGateError {
    /// Stable machine-readable error code for structured logs and commit statuses.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "kernel-gate-invalid-config",
            Self::Mtls(err) => err.code(),
            Self::Transport { .. } => "kernel-gate-transport",
            Self::Timeout => "kernel-gate-timeout",
            Self::HttpStatus { .. } => "kernel-gate-http-status",
            Self::ResponseTooLarge { .. } => "kernel-gate-response-too-large",
            Self::MalformedResponse { .. } => "kernel-gate-malformed-response",
        }
    }

    /// Error class separating static config/4xx rejections from retryable kernel outages.
    #[must_use]
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::InvalidConfig { .. } => ErrorClass::Invalid,
            Self::Mtls(err) => err.class(),
            Self::HttpStatus {
                status_code: 400 | 401 | 403 | 422,
            } => ErrorClass::Invalid,
            Self::Transport { .. }
            | Self::Timeout
            | Self::HttpStatus { .. }
            | Self::ResponseTooLarge { .. }
            | Self::MalformedResponse { .. } => ErrorClass::Unavailable,
        }
    }
}

impl From<MtlsError> for KernelGateError {
    fn from(value: MtlsError) -> Self {
        Self::Mtls(value)
    }
}

impl fmt::Display for KernelGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid kernel Gate client config `{field}`: {reason}")
            }
            Self::Mtls(err) => err.fmt(f),
            Self::Transport { detail } => {
                write!(f, "kernel Gate SPIFFE mTLS transport failed: {detail}")
            }
            Self::Timeout => f.write_str("kernel Gate request timed out"),
            Self::HttpStatus { status_code } => {
                write!(f, "kernel Gate endpoint returned HTTP {status_code}")
            }
            Self::ResponseTooLarge { limit_bytes } => {
                write!(
                    f,
                    "kernel Gate response exceeded {limit_bytes} byte size bound"
                )
            }
            Self::MalformedResponse { reason } => {
                write!(f, "malformed kernel Gate response: {reason}")
            }
        }
    }
}

impl core::error::Error for KernelGateError {}

/// Read-only kernel pull-request Gate client boundary (`SPEC.md` §§8.1–8.3, `K2`, `K6`, `K7`).
pub trait KernelGateClient: Send + Sync {
    /// Submits a `Gate` (`kind: "code"`) evaluation request over SPIFFE X.509 mTLS.
    fn evaluate_code_gate(
        &self,
        request: &CodeGateRequest,
    ) -> impl Future<Output = Result<CodeGateResponse, KernelGateError>> + Send;
}

/// Real file-reloading SPIFFE X.509 mTLS HTTP/JSON [`KernelGateClient`] calling `POST /v1/gate`
/// (`SPEC.md` §§8.1–8.3, `K2`, `W41`).
///
/// Always enforces `https://` and mutual SPIFFE X.509-SVID authentication with zero OIDC/Keycloak
/// dependency (`K2`: mTLS SVID only, never mixed with an OIDC Authorization header).
///
/// shortcut: swap HTTP client wire calls onto nexus_v2 K7 client crate once nexus_v2 #126/#137/#140 merge after PR #143
#[derive(Clone)]
pub struct MtlsHttpKernelGateClient {
    base_url: ParsedHttpUrl,
    server_name: ServerName<'static>,
    mtls: Arc<ReloadingSpiffeClientConfig>,
    timeout: Duration,
}

impl MtlsHttpKernelGateClient {
    /// Constructs a validated SPIFFE mTLS [`MtlsHttpKernelGateClient`].
    ///
    /// Strictly requires `https://` for `kernel_base_url` (plain `http://` is never permitted,
    /// even on loopback, because `K2` requires SPIFFE X.509 mTLS).
    pub fn new(
        kernel_base_url: &str,
        mtls: Arc<ReloadingSpiffeClientConfig>,
        timeout: Duration,
    ) -> Result<Self, KernelGateError> {
        if timeout.is_zero() {
            return Err(KernelGateError::InvalidConfig {
                field: "kernelGateTimeout",
                reason: "must be greater than zero",
            });
        }
        let base_url =
            ParsedHttpUrl::parse(kernel_base_url, "kernelBaseUrl", false).map_err(|_| {
                KernelGateError::InvalidConfig {
                    field: "kernelBaseUrl",
                    reason: "must be a valid https:// URL without embedded credentials",
                }
            })?;
        let server_name = ServerName::try_from(base_url.host.clone()).map_err(|_| {
            KernelGateError::InvalidConfig {
                field: "kernelBaseUrl",
                reason: "host is not a valid TLS ServerName",
            }
        })?;
        Ok(Self {
            base_url,
            server_name,
            mtls,
            timeout,
        })
    }

    /// Borrows the underlying file-reloading SPIFFE mTLS provider.
    #[must_use]
    pub fn mtls(&self) -> &ReloadingSpiffeClientConfig {
        self.mtls.as_ref()
    }
}

impl KernelGateClient for MtlsHttpKernelGateClient {
    async fn evaluate_code_gate(
        &self,
        request: &CodeGateRequest,
    ) -> Result<CodeGateResponse, KernelGateError> {
        // shortcut: swap HTTP client wire calls onto nexus_v2 K7 client crate once nexus_v2 #126/#137/#140 merge after PR #143
        if request.kind != GATE_KIND_CODE {
            return Err(KernelGateError::InvalidConfig {
                field: "kind",
                reason: "PR Gate requests must use kind `code`",
            });
        }

        let tls_config = self.mtls.client_config()?;
        let body = serde_json::to_vec(request).map_err(|_| KernelGateError::MalformedResponse {
            reason: "failed to serialize CodeGateRequest JSON",
        })?;

        let path = format!("{}{GATE_ENDPOINT_PATH}", self.base_url.base_path);
        let host_header = self.base_url.host_header();
        // K2: authenticate strictly by SPIFFE X.509-SVID over mTLS — NEVER attach an OIDC
        // Authorization header on the dual-auth kernel Client API listener.
        let headers = [
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
            ("User-Agent", "workspace-controller/ws8a"),
        ];
        let raw_request = build_http1_request("POST", &path, &host_header, &headers, Some(&body))
            .map_err(map_kernel_http_err)?;
        let connect_addr = self.base_url.connect_addr();

        let response = http1_roundtrip_tls(
            &connect_addr,
            tls_config,
            self.server_name.clone(),
            &raw_request,
            self.timeout,
            MAX_KERNEL_GATE_RESPONSE_BYTES,
        )
        .await
        .map_err(map_kernel_http_err)?;

        if response.status_code != 200 {
            return Err(KernelGateError::HttpStatus {
                status_code: response.status_code,
            });
        }

        let parsed: CodeGateResponse = serde_json::from_slice(&response.body).map_err(|_| {
            KernelGateError::MalformedResponse {
                reason: "kernel Gate response body is not valid CodeGateResponse JSON",
            }
        })?;
        parsed.validate()?;
        Ok(parsed)
    }
}

fn map_kernel_http_err(err: Http1Error) -> KernelGateError {
    match err {
        Http1Error::ConnectFailed => KernelGateError::Transport {
            detail: "connection to kernel API failed",
        },
        Http1Error::TlsHandshakeFailed => KernelGateError::Transport {
            detail: "SPIFFE mTLS handshake rejected",
        },
        Http1Error::Timeout => KernelGateError::Timeout,
        Http1Error::Io => KernelGateError::Transport {
            detail: "TLS I/O error",
        },
        Http1Error::ResponseTooLarge { limit_bytes } => {
            KernelGateError::ResponseTooLarge { limit_bytes }
        }
        Http1Error::MalformedResponse(reason) => KernelGateError::MalformedResponse { reason },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::mtls::SpiffeMtlsConfig;
    use std::path::PathBuf;

    #[test]
    fn code_gate_response_validation_rejects_empty_or_out_of_range_fields() {
        let valid = CodeGateResponse {
            open: true,
            decision_id: "dec-001".to_owned(),
            reason_code: "approved".to_owned(),
            risk_class: 2,
        };
        assert!(valid.validate().is_ok());

        let empty_id = CodeGateResponse {
            decision_id: "   ".to_owned(),
            ..valid.clone()
        };
        assert!(empty_id.validate().is_err());

        let bad_risk = CodeGateResponse {
            risk_class: 4,
            ..valid
        };
        assert!(bad_risk.validate().is_err());
    }

    #[test]
    fn mtls_client_refuses_plain_http_even_on_loopback() {
        let mtls = Arc::new(ReloadingSpiffeClientConfig::new_lazy(
            SpiffeMtlsConfig::new(
                PathBuf::from("svid.pem"),
                PathBuf::from("svid.key"),
                PathBuf::from("bundle.pem"),
                "spiffe://trust.example.org/workspace-controller",
                "spiffe://trust.example.org/core/kernel",
            )
            .unwrap(),
        ));
        assert!(
            MtlsHttpKernelGateClient::new(
                "http://127.0.0.1:8443",
                Arc::clone(&mtls),
                Duration::from_secs(5)
            )
            .is_err()
        );
        assert!(
            MtlsHttpKernelGateClient::new("https://127.0.0.1:8443", mtls, Duration::from_secs(5))
                .is_ok()
        );
    }
}
