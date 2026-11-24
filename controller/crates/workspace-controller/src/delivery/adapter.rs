//! Provider-agnostic Zentrale delivery contract boundary (`SPEC.md` §7.3, `W18`).
//!
//! Feature: WS5
//!
//! Abstracts cluster registration behind [`DeliveryAdapter`] so replacing Argo CD with another
//! delivery service changes only the adapter implementation and installation configuration while
//! keeping declarations and the reconciler unchanged.

use core::fmt;
use core::future::Future;
use std::time::Duration;

use workspace_model::config::ControllerConfig;
use workspace_model::domain::{DnsLabel, StreamName, validate_dns_label};
use workspace_model::error::{ErrorClass, Redacted};

/// Default periodic resync interval for virtual-cluster access renewal (`SPEC.md` §7.3: 10 min).
pub const DEFAULT_DELIVERY_RESYNC_SECS: u64 = 600;

/// Minimum periodic resync interval matching `schemas/contracts/delivery.schema.json`.
pub const MIN_DELIVERY_RESYNC_SECS: u64 = 60;

/// Maximum periodic resync interval matching `schemas/contracts/delivery.schema.json`.
pub const MAX_DELIVERY_RESYNC_SECS: u64 = 3_600;

/// Default change-detection poll cadence in seconds *(Vorschlag)*.
pub const DEFAULT_DELIVERY_POLL_SECS: u64 = 15;

/// Maximum allowed change-detection poll interval in seconds *(Vorschlag)*.
pub const MAX_DELIVERY_POLL_SECS: u64 = 3_600;

/// Default deterministic Secret name prefix (`SPEC.md` §§4.6, 5.5; `delivery.schema.json`).
///
/// Must match the prefix enforced by the installation chart's `delivery.namespace`
/// `ValidatingAdmissionPolicy` (`SPEC.md` §5.5). Combined with a Stream name (`<= 35` bytes),
/// `workspace-cluster-<name>` is at most 53 bytes (`<= 63` Kubernetes DNS label limit).
pub const DEFAULT_SECRET_NAME_PREFIX: &str = "workspace-cluster-";

/// Maximum permitted `secretNamePrefix` length (`schemas/contracts/delivery.schema.json`).
///
/// `28 + 35 = 63` fills Kubernetes's DNS label limit without truncation or hashing.
pub const MAX_SECRET_NAME_PREFIX_LEN: usize = 28;

/// Minimum permitted `secretNamePrefix` length (`schemas/contracts/delivery.schema.json`).
pub const MIN_SECRET_NAME_PREFIX_LEN: usize = 2;

/// Maximum DNS subdomain length in Kubernetes label prefixes (`<= 253` bytes).
pub const MAX_LABEL_PREFIX_LEN: usize = 253;

/// Ownership label and Server-Side Apply field-manager name (`W6`).
pub const MANAGED_BY_VALUE: &str = "workspace-controller";

/// Standard Argo CD cluster Secret discriminator label key (`SPEC.md` §7.3).
pub const ARGOCD_SECRET_TYPE_LABEL_KEY: &str = "argocd.argoproj.io/secret-type";

/// Standard Argo CD cluster Secret discriminator label value (`SPEC.md` §7.3).
pub const ARGOCD_SECRET_TYPE_CLUSTER_VALUE: &str = "cluster";

/// Secret access strategy for `delivery.namespace` (`SPEC.md` §§5.5, 5.6).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DeliveryAccessMode {
    /// Exact `SPEC.md` §5.6 item (3) RBAC mode (production default): uses exclusively `patch`
    /// (Server-Side Apply with `force = false`, which requires only `create` + `patch`) and
    /// `delete` on `Secret`s in `delivery.namespace` — zero `get`, zero `list`, and zero `update`
    /// verbs. Ownership and non-collision are enforced server-side by the §5.5
    /// `ValidatingAdmissionPolicy` and SSA field-manager conflict rejection (`409 Conflict`).
    #[default]
    SpecRbacWriteOnly,
    /// Client-side ownership verification mode for environments granting `get`/`list` in
    /// `delivery.namespace`: reads existing Secrets, enforces `<labelPrefix>/managed-by` and
    /// `<labelPrefix>/installation` ownership labels in code, skips writes on exact semantic match,
    /// applies updates via SSA `patch`, deletes with `Preconditions { uid, resource_version }`,
    /// and sweeps orphaned owned registrations on resync.
    ClientVerified,
}

/// Universal configuration for the delivery access reconciler (`W7`, `W31`).
///
/// Carries zero hardcoded installation, Factory, Stream, or label-prefix names; every
/// installation-specific identifier is supplied by configuration and validated against
/// `schemas/contracts/delivery.schema.json` on construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryConfig {
    installation_name: DnsLabel,
    label_prefix: String,
    delivery_namespace: DnsLabel,
    secret_name_prefix: String,
    resync_interval: Duration,
    poll_interval: Duration,
    access_mode: DeliveryAccessMode,
}

impl DeliveryConfig {
    /// Constructs and validates a [`DeliveryConfig`] in [`DeliveryAccessMode::SpecRbacWriteOnly`]
    /// (`SPEC.md` §5.6 item 3).
    ///
    /// Enforces `resync_interval` within `60..=3600` seconds matching `renewIntervalSeconds` in
    /// `schemas/contracts/delivery.schema.json`, and `secret_name_prefix` matching the installation
    /// chart's `delivery.namespace` `ValidatingAdmissionPolicy` prefix (`workspace-cluster-` by
    /// default).
    pub fn new(
        installation_name: DnsLabel,
        label_prefix: impl Into<String>,
        delivery_namespace: DnsLabel,
        secret_name_prefix: impl Into<String>,
        resync_interval: Duration,
        poll_interval: Duration,
    ) -> Result<Self, DeliveryError> {
        let label_prefix = label_prefix.into();
        validate_dns_subdomain(&label_prefix).map_err(|reason| DeliveryError::InvalidConfig {
            field: "labelPrefix",
            reason,
        })?;

        let secret_name_prefix = secret_name_prefix.into();
        validate_secret_name_prefix(&secret_name_prefix).map_err(|reason| {
            DeliveryError::InvalidConfig {
                field: "secretNamePrefix",
                reason,
            }
        })?;

        let resync_secs = resync_interval.as_secs();
        if resync_interval.subsec_nanos() != 0
            || !(MIN_DELIVERY_RESYNC_SECS..=MAX_DELIVERY_RESYNC_SECS).contains(&resync_secs)
        {
            return Err(DeliveryError::InvalidConfig {
                field: "resyncInterval",
                reason: "must be a whole number of seconds between 60 and 3600 (delivery contract schema)",
            });
        }
        if poll_interval.is_zero() || poll_interval.as_secs() > MAX_DELIVERY_POLL_SECS {
            return Err(DeliveryError::InvalidConfig {
                field: "pollInterval",
                reason: "must be greater than zero and at most 3600 seconds",
            });
        }

        Ok(Self {
            installation_name,
            label_prefix,
            delivery_namespace,
            secret_name_prefix,
            resync_interval,
            poll_interval,
            access_mode: DeliveryAccessMode::SpecRbacWriteOnly,
        })
    }

    /// Returns a copy of this configuration with an explicit [`DeliveryAccessMode`].
    #[must_use]
    pub const fn with_access_mode(mut self, access_mode: DeliveryAccessMode) -> Self {
        self.access_mode = access_mode;
        self
    }

    /// Loads optional delivery reconciler configuration from [`ControllerConfig`] and environment
    /// variables mirroring `installation.yaml` (`SPEC.md` §4.2) and `delivery.schema.json`.
    ///
    /// Returns `Ok(None)` when `WORKSPACE_CONTROLLER_DELIVERY_NAMESPACE` is unset so minimal
    /// startup runs without delivery reconciliation unless configured. When set, fails closed if
    /// `installation_name` or `WORKSPACE_CONTROLLER_LABEL_PREFIX` is missing or invalid (`W7`).
    /// Always uses [`DeliveryAccessMode::SpecRbacWriteOnly`] matching `SPEC.md` §5.6 item (3).
    pub fn from_controller_config_and_env<F>(
        controller: &ControllerConfig,
        env_lookup: F,
    ) -> Result<Option<Self>, DeliveryError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let non_empty = |key: &str| -> Option<String> {
            env_lookup(key).and_then(|raw| {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                }
            })
        };

        let Some(raw_delivery_ns) = non_empty("WORKSPACE_CONTROLLER_DELIVERY_NAMESPACE") else {
            return Ok(None);
        };

        let delivery_namespace =
            DnsLabel::parse(&raw_delivery_ns, "deliveryNamespace").map_err(|_| {
                DeliveryError::InvalidConfig {
                    field: "deliveryNamespace",
                    reason: "must be a valid lowercase RFC 1123 DNS label (1..=63 characters)",
                }
            })?;

        let installation_name = match controller.installation_name.clone() {
            Some(name) => name,
            None => {
                let raw = non_empty("WORKSPACE_CONTROLLER_INSTALLATION_NAME").ok_or(
                    DeliveryError::InvalidConfig {
                        field: "installationName",
                        reason: "must be configured when delivery reconciliation is enabled",
                    },
                )?;
                DnsLabel::parse(&raw, "installationName").map_err(|_| {
                    DeliveryError::InvalidConfig {
                        field: "installationName",
                        reason: "must be a valid lowercase RFC 1123 DNS label (1..=63 characters)",
                    }
                })?
            }
        };

        let label_prefix = non_empty("WORKSPACE_CONTROLLER_LABEL_PREFIX").ok_or(
            DeliveryError::InvalidConfig {
                field: "labelPrefix",
                reason: "must be configured via WORKSPACE_CONTROLLER_LABEL_PREFIX when delivery reconciliation is enabled",
            },
        )?;

        let secret_name_prefix = non_empty("WORKSPACE_CONTROLLER_DELIVERY_SECRET_PREFIX")
            .unwrap_or_else(|| DEFAULT_SECRET_NAME_PREFIX.to_owned());

        let resync_secs = match non_empty("WORKSPACE_CONTROLLER_DELIVERY_RESYNC_SECS") {
            Some(raw) => raw
                .parse::<u64>()
                .map_err(|_| DeliveryError::InvalidConfig {
                    field: "resyncInterval",
                    reason: "must be an integer between 60 and 3600 seconds",
                })?,
            None => DEFAULT_DELIVERY_RESYNC_SECS,
        };

        let poll_secs = match non_empty("WORKSPACE_CONTROLLER_DELIVERY_POLL_SECS") {
            Some(raw) => raw
                .parse::<u64>()
                .map_err(|_| DeliveryError::InvalidConfig {
                    field: "pollInterval",
                    reason: "must be a positive integer number of seconds",
                })?,
            None => DEFAULT_DELIVERY_POLL_SECS,
        };

        let config = Self::new(
            installation_name,
            label_prefix,
            delivery_namespace,
            secret_name_prefix,
            Duration::from_secs(resync_secs),
            Duration::from_secs(poll_secs),
        )?;
        Ok(Some(config))
    }

    /// Installation identifier (`installation.name`).
    #[must_use]
    pub const fn installation_name(&self) -> &DnsLabel {
        &self.installation_name
    }

    /// Configured layer label prefix (`installation.labelPrefix`).
    #[must_use]
    pub fn label_prefix(&self) -> &str {
        &self.label_prefix
    }

    /// Delivery service namespace (`installation.delivery.namespace`).
    #[must_use]
    pub const fn delivery_namespace(&self) -> &DnsLabel {
        &self.delivery_namespace
    }

    /// Prefix prepended to Stream names for delivery cluster Secrets.
    #[must_use]
    pub fn secret_name_prefix(&self) -> &str {
        &self.secret_name_prefix
    }

    /// Periodic resync interval (`SPEC.md` §7.3: default 10 minutes).
    #[must_use]
    pub const fn resync_interval(&self) -> Duration {
        self.resync_interval
    }

    /// In-cluster change-detection polling cadence.
    #[must_use]
    pub const fn poll_interval(&self) -> Duration {
        self.poll_interval
    }

    /// Secret access strategy in `delivery.namespace`.
    #[must_use]
    pub const fn access_mode(&self) -> DeliveryAccessMode {
        self.access_mode
    }

    /// Ownership label key: `<labelPrefix>/managed-by`.
    #[must_use]
    pub fn managed_by_label_key(&self) -> String {
        format!("{}/managed-by", self.label_prefix)
    }

    /// Stream label key: `<labelPrefix>/stream`.
    #[must_use]
    pub fn stream_label_key(&self) -> String {
        format!("{}/stream", self.label_prefix)
    }

    /// Installation label key: `<labelPrefix>/installation`.
    #[must_use]
    pub fn installation_label_key(&self) -> String {
        format!("{}/installation", self.label_prefix)
    }

    /// Lifecycle label key: `<labelPrefix>/lifecycle`.
    #[must_use]
    pub fn lifecycle_label_key(&self) -> String {
        format!("{}/lifecycle", self.label_prefix)
    }

    /// Deterministic cluster Secret name inside `delivery.namespace` (`<= 63` chars).
    #[must_use]
    pub fn cluster_secret_name(&self, stream: &StreamName) -> String {
        let mut name = String::with_capacity(self.secret_name_prefix.len() + stream.as_str().len());
        name.push_str(&self.secret_name_prefix);
        name.push_str(stream.as_str());
        name
    }

    /// Exported virtual-cluster kubeconfig Secret name in `stream-<name>` (`SPEC.md` §4.4, U6).
    #[must_use]
    pub fn source_access_secret_name(stream: &StreamName) -> String {
        format!("vc-{}-access", stream.as_str())
    }

    /// Fixed in-cluster virtual API server URL convention (`SPEC.md` §§4.4, 7.3).
    #[must_use]
    pub fn virtual_cluster_server_url(stream: &StreamName) -> String {
        format!(
            "https://vc-{}.stream-{}.svc:443",
            stream.as_str(),
            stream.as_str()
        )
    }
}

/// Validates a lowercase RFC 1123 DNS subdomain (`1..=253` bytes, dot-separated DNS labels).
pub fn validate_dns_subdomain(value: &str) -> Result<(), &'static str> {
    if value.is_empty() || value.len() > MAX_LABEL_PREFIX_LEN {
        return Err("must be a non-empty DNS subdomain of at most 253 characters");
    }
    for label in value.split('.') {
        if validate_dns_label(label, 63).is_err() {
            return Err("every dot-separated segment must be a valid lowercase RFC 1123 DNS label");
        }
    }
    Ok(())
}

/// Validates `secretNamePrefix` against `schemas/contracts/delivery.schema.json`.
pub fn validate_secret_name_prefix(value: &str) -> Result<(), &'static str> {
    let bytes = value.as_bytes();
    if !(MIN_SECRET_NAME_PREFIX_LEN..=MAX_SECRET_NAME_PREFIX_LEN).contains(&bytes.len()) {
        return Err("must be between 2 and 28 characters so `<prefix><stream>` stays <= 63 chars");
    }
    let first_ok = bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let last_ok = bytes.last() == Some(&b'-');
    let chars_ok = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
    if !(first_ok && last_ok && chars_ok) {
        return Err(
            "must start with a lowercase letter or digit, contain only `[a-z0-9-]`, and end with `-`",
        );
    }
    Ok(())
}

/// Client authentication credentials extracted from `vc-<name>-access`.
///
/// All sensitive material is wrapped in [`Redacted`] and never exposed by [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub enum ClusterAuth {
    /// Mutual TLS client certificate and private key (canonical single-line standard base64).
    ClientCert {
        cert_data: Redacted<String>,
        key_data: Redacted<String>,
    },
    /// Bearer token credential (paired with verified CA bundle, never `insecure: true`).
    BearerToken { token: Redacted<String> },
}

impl fmt::Debug for ClusterAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClientCert { .. } => f
                .debug_struct("ClientCert")
                .field("cert_data", &"[REDACTED]")
                .field("key_data", &"[REDACTED]")
                .finish(),
            Self::BearerToken { .. } => f
                .debug_struct("BearerToken")
                .field("token", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Validated virtual-cluster access bundle ready to register at the delivery service.
///
/// TLS verification is strictly enabled (`insecure: false`); `ca_data` and `auth` are redacted in
/// [`fmt::Debug`] so credentials cannot leak into logs.
#[derive(Clone, PartialEq, Eq)]
pub struct ClusterAccess {
    pub stream: StreamName,
    pub server: String,
    pub ca_data: Redacted<String>,
    pub auth: ClusterAuth,
}

impl fmt::Debug for ClusterAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClusterAccess")
            .field("stream", &self.stream)
            .field("server", &self.server)
            .field("ca_data", &"[REDACTED]")
            .field("auth", &self.auth)
            .finish()
    }
}

/// Concrete action taken while reconciling a Stream's delivery registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryAction {
    Created,
    Updated,
    Noop,
    Deleted,
    SkippedUnowned,
}

impl DeliveryAction {
    /// Stable structured-log identifier for this action.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "create",
            Self::Updated => "update",
            Self::Noop => "noop",
            Self::Deleted => "delete",
            Self::SkippedUnowned => "skip_unowned",
        }
    }
}

impl fmt::Display for DeliveryAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result of reconciling a single Stream's delivery registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileOutcome {
    pub stream: StreamName,
    pub action: DeliveryAction,
}

/// Summary of a full delivery reconciliation pass including optional orphan sweeps.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub outcomes: Vec<ReconcileOutcome>,
    pub orphan_outcomes: Vec<ReconcileOutcome>,
    pub errors: Vec<(StreamName, DeliveryError)>,
}

/// Typed error for delivery access reconciliation.
///
/// Every variant omits raw kubeconfig content, certificates, keys, tokens, and arbitrary untrusted
/// URL strings so credential material can never enter structured logs or error reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryError {
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    InvalidKubeconfig {
        stream: String,
        reason: &'static str,
    },
    ServerUrlMismatch {
        stream: String,
    },
    InsecureTlsForbidden {
        stream: String,
    },
    OwnershipViolation {
        secret_name: String,
        namespace: String,
        reason: &'static str,
    },
    ScopeViolation {
        namespace: String,
        expected_namespace: String,
    },
    StoreConflict {
        operation: &'static str,
    },
    StoreRejected {
        operation: &'static str,
        status_code: u16,
        reason: String,
    },
    StoreUnavailable {
        operation: &'static str,
        status_code: Option<u16>,
    },
}

impl DeliveryError {
    /// Stable machine-readable error code for structured logs.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "delivery-config-invalid",
            Self::InvalidKubeconfig { .. } => "delivery-kubeconfig-invalid",
            Self::ServerUrlMismatch { .. } => "delivery-server-url-mismatch",
            Self::InsecureTlsForbidden { .. } => "delivery-insecure-tls-forbidden",
            Self::OwnershipViolation { .. } => "delivery-ownership-violation",
            Self::ScopeViolation { .. } => "delivery-scope-violation",
            Self::StoreConflict { .. } => "delivery-store-conflict",
            Self::StoreRejected { .. } => "delivery-store-rejected",
            Self::StoreUnavailable { .. } => "delivery-store-unavailable",
        }
    }

    /// Error classification separating non-retryable violations from transient API failures.
    #[must_use]
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::InvalidConfig { .. }
            | Self::InvalidKubeconfig { .. }
            | Self::ServerUrlMismatch { .. }
            | Self::InsecureTlsForbidden { .. }
            | Self::OwnershipViolation { .. }
            | Self::ScopeViolation { .. }
            | Self::StoreRejected { .. } => ErrorClass::Invalid,
            Self::StoreConflict { .. } | Self::StoreUnavailable { .. } => ErrorClass::Unavailable,
        }
    }
}

impl fmt::Display for DeliveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(
                    f,
                    "invalid delivery configuration field `{field}`: {reason}"
                )
            }
            Self::InvalidKubeconfig { stream, reason } => {
                write!(
                    f,
                    "invalid exported kubeconfig for stream `{stream}`: {reason}"
                )
            }
            Self::ServerUrlMismatch { stream } => write!(
                f,
                "exported kubeconfig server URL for stream `{stream}` does not match expected in-cluster virtual API URL"
            ),
            Self::InsecureTlsForbidden { stream } => write!(
                f,
                "exported kubeconfig for stream `{stream}` requests insecure TLS verification, which is forbidden"
            ),
            Self::OwnershipViolation {
                secret_name,
                namespace,
                reason,
            } => write!(
                f,
                "refusing to modify or delete unowned Secret `{namespace}/{secret_name}`: {reason}"
            ),
            Self::ScopeViolation {
                namespace,
                expected_namespace,
            } => write!(
                f,
                "refusing delivery write targeting namespace `{namespace}` outside configured delivery namespace `{expected_namespace}`"
            ),
            Self::StoreConflict { operation } => {
                write!(f, "Kubernetes delivery store conflict during `{operation}`")
            }
            Self::StoreRejected {
                operation,
                status_code,
                reason,
            } => write!(
                f,
                "Kubernetes delivery store operation `{operation}` rejected ({status_code} {reason})"
            ),
            Self::StoreUnavailable {
                operation,
                status_code: Some(code),
            } => write!(
                f,
                "Kubernetes delivery store operation `{operation}` unavailable (HTTP {code})"
            ),
            Self::StoreUnavailable {
                operation,
                status_code: None,
            } => write!(
                f,
                "Kubernetes delivery store operation `{operation}` unavailable"
            ),
        }
    }
}

impl core::error::Error for DeliveryError {}

/// Replaceable Zentrale delivery service adapter (`SPEC.md` §7.3, `W18`).
pub trait DeliveryAdapter: Send + Sync {
    /// Idempotently creates or updates the virtual-cluster registration for `access.stream`.
    ///
    /// Implementations must perform zero etcd writes (`Ok(DeliveryAction::Noop)`) when the
    /// registration already matches `access`, and must refuse to mutate any unowned object.
    fn ensure_cluster_registration(
        &self,
        access: &ClusterAccess,
    ) -> impl Future<Output = Result<DeliveryAction, DeliveryError>> + Send;

    /// Idempotently removes the virtual-cluster registration for `stream`.
    ///
    /// Returns `Ok(DeliveryAction::Deleted)` when removed and `Ok(DeliveryAction::Noop)` when
    /// already absent (`404 Not Found`). Refuses to delete any unowned object.
    fn remove_cluster_registration(
        &self,
        stream: &StreamName,
    ) -> impl Future<Output = Result<DeliveryAction, DeliveryError>> + Send;

    /// Lists Stream names of currently owned registrations when the active access mode permits
    /// listing (returns empty under `SPEC.md` §5.6 write-only RBAC).
    fn list_owned_registrations(
        &self,
    ) -> impl Future<Output = Result<Vec<StreamName>, DeliveryError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn delivery_config_validates_contract_bounds_and_derives_universal_names() {
        let inst = DnsLabel::parse("kestrel-inst", "installationName").unwrap();
        let ns = DnsLabel::parse("delivery-sys", "deliveryNamespace").unwrap();
        let cfg = DeliveryConfig::new(
            inst,
            "ws.kestrel.example",
            ns,
            DEFAULT_SECRET_NAME_PREFIX,
            Duration::from_secs(600),
            Duration::from_secs(15),
        )
        .unwrap();

        let stream = StreamName::parse("harbor").unwrap();
        assert_eq!(cfg.access_mode(), DeliveryAccessMode::SpecRbacWriteOnly);
        assert_eq!(cfg.managed_by_label_key(), "ws.kestrel.example/managed-by");
        assert_eq!(cfg.stream_label_key(), "ws.kestrel.example/stream");
        assert_eq!(
            cfg.installation_label_key(),
            "ws.kestrel.example/installation"
        );
        assert_eq!(cfg.lifecycle_label_key(), "ws.kestrel.example/lifecycle");
        assert_eq!(cfg.cluster_secret_name(&stream), "workspace-cluster-harbor");
        assert_eq!(
            DeliveryConfig::source_access_secret_name(&stream),
            "vc-harbor-access"
        );
        assert_eq!(
            DeliveryConfig::virtual_cluster_server_url(&stream),
            "https://vc-harbor.stream-harbor.svc:443"
        );

        let max_stream = StreamName::parse(&"s".repeat(35)).unwrap();
        assert!(cfg.cluster_secret_name(&max_stream).len() <= 63);
    }

    #[test]
    fn delivery_config_rejects_invalid_prefix_subdomain_or_out_of_contract_resync() {
        let inst = DnsLabel::parse("inst-a", "installationName").unwrap();
        let ns = DnsLabel::parse("gitops-ns", "deliveryNamespace").unwrap();

        assert!(
            DeliveryConfig::new(
                inst.clone(),
                "Upper.Invalid",
                ns.clone(),
                DEFAULT_SECRET_NAME_PREFIX,
                Duration::from_secs(600),
                Duration::from_secs(15),
            )
            .is_err()
        );
        assert!(
            DeliveryConfig::new(
                inst.clone(),
                "ws.valid.example",
                ns.clone(),
                "no-trailing-dash",
                Duration::from_secs(600),
                Duration::from_secs(15),
            )
            .is_err()
        );
        assert!(
            DeliveryConfig::new(
                inst.clone(),
                "ws.valid.example",
                ns.clone(),
                format!("{}-", "a".repeat(28)),
                Duration::from_secs(600),
                Duration::from_secs(15),
            )
            .is_err()
        );
        // Below 60s minimum in delivery.schema.json -> rejected.
        assert!(
            DeliveryConfig::new(
                inst.clone(),
                "ws.valid.example",
                ns.clone(),
                DEFAULT_SECRET_NAME_PREFIX,
                Duration::from_secs(59),
                Duration::from_secs(15),
            )
            .is_err()
        );
        // Above 3600s maximum in delivery.schema.json -> rejected.
        assert!(
            DeliveryConfig::new(
                inst,
                "ws.valid.example",
                ns,
                DEFAULT_SECRET_NAME_PREFIX,
                Duration::from_secs(3601),
                Duration::from_secs(15),
            )
            .is_err()
        );
    }

    #[test]
    fn cluster_access_debug_redacts_all_credential_fields() {
        let access = ClusterAccess {
            stream: StreamName::parse("harbor").unwrap(),
            server: "https://vc-harbor.stream-harbor.svc:443".to_owned(),
            ca_data: Redacted::new("SYNTHETIC_CA_SENTINEL_112233".to_owned()),
            auth: ClusterAuth::ClientCert {
                cert_data: Redacted::new("SYNTHETIC_CERT_SENTINEL_445566".to_owned()),
                key_data: Redacted::new("SYNTHETIC_KEY_SENTINEL_778899".to_owned()),
            },
        };
        let dbg = format!("{access:?}");
        assert!(!dbg.contains("SYNTHETIC_CA_SENTINEL_112233"));
        assert!(!dbg.contains("SYNTHETIC_CERT_SENTINEL_445566"));
        assert!(!dbg.contains("SYNTHETIC_KEY_SENTINEL_778899"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn from_controller_config_and_env_handles_disabled_valid_and_partial_fail_closed() {
        let ctrl = ControllerConfig::from_yaml_and_env(
            Some("namespace: ctrl-ns\nholderIdentity: ctrl-0\ninstallationName: kestrel-inst\n"),
            |_| None,
        )
        .unwrap();

        // Disabled when WORKSPACE_CONTROLLER_DELIVERY_NAMESPACE is unset.
        assert_eq!(
            DeliveryConfig::from_controller_config_and_env(&ctrl, |_| None).unwrap(),
            None
        );

        // Partial config missing WORKSPACE_CONTROLLER_LABEL_PREFIX fails closed.
        let mut partial = BTreeMap::new();
        partial.insert(
            "WORKSPACE_CONTROLLER_DELIVERY_NAMESPACE".to_owned(),
            "gitops-ns".to_owned(),
        );
        assert_eq!(
            DeliveryConfig::from_controller_config_and_env(&ctrl, |k| partial.get(k).cloned())
                .unwrap_err()
                .code(),
            "delivery-config-invalid"
        );

        // Valid env vars construct complete DeliveryConfig in SpecRbacWriteOnly mode.
        partial.insert(
            "WORKSPACE_CONTROLLER_LABEL_PREFIX".to_owned(),
            "ws.kestrel.example".to_owned(),
        );
        partial.insert(
            "WORKSPACE_CONTROLLER_DELIVERY_RESYNC_SECS".to_owned(),
            "300".to_owned(),
        );
        let loaded =
            DeliveryConfig::from_controller_config_and_env(&ctrl, |k| partial.get(k).cloned())
                .unwrap()
                .unwrap();
        assert_eq!(loaded.installation_name().as_str(), "kestrel-inst");
        assert_eq!(loaded.delivery_namespace().as_str(), "gitops-ns");
        assert_eq!(loaded.label_prefix(), "ws.kestrel.example");
        assert_eq!(loaded.secret_name_prefix(), DEFAULT_SECRET_NAME_PREFIX);
        assert_eq!(loaded.resync_interval(), Duration::from_secs(300));
        assert_eq!(loaded.access_mode(), DeliveryAccessMode::SpecRbacWriteOnly);
    }
}
