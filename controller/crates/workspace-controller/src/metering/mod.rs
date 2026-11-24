//! Hourly host-usage metering under each Stream's standing kernel Task `betrieb/<stream>`
//! (`SPEC.md` §§3.1 D14/D18, 4.2, 8.1, 8.3 `K3`, 9, 10.2, 12 `W7`/`W12`/`W14`/`W21`, 14 Part 8).
//!
//! Feature: WS8c
//!
//! Built against the pinned `nexus_v2` commit in `fixtures/kernel-contract/kernel-pin.json`
//! and the decided `#138` (`POST /v1/usage-append`) and `#137` (SPIFFE mTLS) wire contracts.
//! Measures every non-deleted Stream (`usesKernel: true` and `false`, across `active`, `draining`,
//! `sleeping`, and `detached` states), books host pod/PVC/node usage kinds under standing Task
//! `betrieb/<stream>` (with optional application-Task exclusion hook when enabled), aggregates
//! strictly integer quantities mapped purely from `installation.core.usageKinds` (`W7`) with zero
//! prices (`W21`), and replays buffered UTC-hour buckets under deterministic key
//! `host-usage.<factory>.<stream>.<YYYY-MM-DDTHH>Z` across transient outages (`§10.2`).

pub mod buffer;
pub mod client;
pub mod metrics;
pub mod reconciler;

use core::fmt;
use core::future::Future;
use core::str::FromStr;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use k8s_openapi::api::core::v1::Namespace;
use kube::Api;
use kube::api::ListParams;
use serde::Deserialize;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use workspace_model::MAX_FACTORY_NAME_LEN;
use workspace_model::config::ControllerConfig;
use workspace_model::declarations::{
    CANONICAL_CPU_USAGE_UNIT, CANONICAL_MEMORY_USAGE_UNIT, CANONICAL_OWN_NODE_USAGE_UNIT,
    CANONICAL_STORAGE_USAGE_UNIT, UsageKindSpec, UsageKindsSpec,
};
use workspace_model::domain::{DnsLabel, Lifecycle, PoolKind, StreamName};
use workspace_model::error::ErrorClass;
use workspace_model::quantities::{is_factory_name, is_usage_kind_name};

use crate::delivery::adapter::validate_dns_subdomain;
use crate::kernel_transport::KernelTransportConfig;

pub use buffer::{
    BufferInsertOutcome, DEFAULT_MAX_PENDING_BUCKETS, HOST_USAGE_KEY_PREFIX, MAX_BUCKET_YEAR,
    MAX_CONFIGURABLE_PENDING_BUCKETS, MIN_BUCKET_YEAR, PendingBucketBuffer, PendingBucketKey,
    PendingEntry, PendingPayload, SECONDS_PER_DAY, SECONDS_PER_HOUR, UtcHourBucket, is_leap_year,
    parse_idempotency_key,
};
pub use client::{
    DEFAULT_METERING_HTTP_TIMEOUT_SECS, HttpKernelMeteringClient, KernelMeteringClient,
    MAX_HTTP_RESPONSE_BYTES, MAX_KERNEL_METERING_RESPONSE_BYTES, MAX_METERING_HTTP_TIMEOUT_SECS,
    ROUTE_NAME_USAGE_APPEND, UsageAppendOutcome, UsageAppendReceipt, UsageAppendRequest,
    UsageEntry,
};
pub use metrics::{
    AggregatedUsage, HostClusterMetricsReader, KubeHostClusterMetricsReader, MetricsSource,
    OwnPoolNodeSample, PodMetricSample, PodOwnership, PodTaskDisposition,
    PrometheusKubeMetricsSource, PvcStorageSample, StreamHostMetrics, aggregate_stream_usage,
    classify_pod_task, node_active_seconds_in_bucket, parse_k8s_storage_bytes,
    parse_prom_cpu_seconds_to_millicore_seconds, parse_prom_memory_byte_seconds_to_mib_seconds,
    pvc_active_seconds_in_bucket, pvc_storage_gib_hours_in_bucket,
};
pub use reconciler::{
    Clock, MeteringPassReport, MeteringReconciler, StreamHourRecord, StreamMeteringOutcome,
    SystemClock,
};

/// Default polling interval in seconds for checking UTC-hour boundaries and outage replay *(Vorschlag)*.
pub const DEFAULT_METERING_POLL_SECS: u64 = 60;

/// Minimum permitted metering polling interval in seconds *(Vorschlag)*.
pub const MIN_METERING_POLL_SECS: u64 = 1;

/// Maximum permitted metering polling interval in seconds *(Vorschlag)*.
pub const MAX_METERING_POLL_SECS: u64 = 3_600;

/// Default settle delay in seconds after a UTC hour boundary before querying Prometheus *(Vorschlag: 120s)*.
pub const DEFAULT_METERING_SETTLE_DELAY_SECS: u64 = 120;

/// Maximum permitted settle delay in seconds *(Vorschlag: 30 minutes)*.
pub const MAX_METERING_SETTLE_DELAY_SECS: u64 = 1_800;

/// Default startup backfill window in hours (`SPEC.md` §9 *(Vorschlag: 24 hours)*).
pub const DEFAULT_BACKFILL_WINDOW_HOURS: u32 = 24;

/// Maximum permitted backfill window in hours (7 days *(Vorschlag)*).
pub const MAX_BACKFILL_WINDOW_HOURS: u32 = 168;

/// Typed errors for hourly host-usage metering (`nexus_v2/REPORT.md` §3.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeteringError {
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    UnsupportedTransport {
        field: &'static str,
        scheme: &'static str,
        reason: &'static str,
    },
    InvalidUtcHour {
        reason: &'static str,
    },
    InvalidIdempotencyKey {
        reason: &'static str,
    },
    InvalidRequest {
        field: &'static str,
        reason: &'static str,
    },
    MissingStreamTasksVerification {
        stream: StreamName,
    },
    QuantityOverflow {
        category: &'static str,
    },
    MetricsUnavailable {
        source: &'static str,
        status_code: Option<u16>,
    },
    MetricsInvalidResponse {
        reason: &'static str,
    },
    KernelUnavailable {
        operation: &'static str,
        status_code: Option<u16>,
    },
    /// Persistent HTTP 401/403 credential or authorization configuration refusal (any `401` code
    /// other than transient `*-expired`/`*-early` rotation codes, or any `403` refusal such as
    /// `usage-denied` / `stream-denied`). Keeps the completed UTC hour buffered while surfacing
    /// an operator-visible metric and degrading `/readyz` until credentials/rights recover.
    AuthConfigError {
        operation: &'static str,
        status_code: u16,
        refused: String,
    },
    KernelRejected {
        operation: &'static str,
        status_code: u16,
        reason: String,
    },
    KernelInvalidResponse {
        operation: &'static str,
        reason: &'static str,
    },
    IdempotencyConflict {
        idempotency_key: String,
        detail: String,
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

impl MeteringError {
    /// Stable machine-readable error code for structured JSON logs and span attributes.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "metering-config-invalid",
            Self::UnsupportedTransport { .. } => "metering-transport-unsupported",
            Self::InvalidUtcHour { .. } => "metering-invalid-utc-hour",
            Self::InvalidIdempotencyKey { .. } => "metering-invalid-idempotency-key",
            Self::InvalidRequest { .. } => "metering-invalid-request",
            Self::MissingStreamTasksVerification { .. } => "metering-missing-stream-tasks",
            Self::QuantityOverflow { .. } => "metering-quantity-overflow",
            Self::MetricsUnavailable { .. } => "metering-metrics-unavailable",
            Self::MetricsInvalidResponse { .. } => "metering-metrics-invalid-response",
            Self::KernelUnavailable { .. } => "metering-kernel-unavailable",
            Self::AuthConfigError { .. } => "metering-auth-config-error",
            Self::KernelRejected { .. } => "metering-kernel-rejected",
            Self::KernelInvalidResponse { .. } => "metering-kernel-invalid-response",
            Self::IdempotencyConflict { .. } => "metering-idempotency-conflict",
            Self::StoreRejected { .. } => "metering-store-rejected",
            Self::StoreUnavailable { .. } => "metering-store-unavailable",
        }
    }

    /// Separates non-retryable contract/configuration errors (`Invalid`) from transient outages
    /// (`Unavailable`) that remain buffered for replay (`SPEC.md` §10.2).
    #[must_use]
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::MetricsUnavailable { .. }
            | Self::KernelUnavailable { .. }
            | Self::StoreUnavailable { .. } => ErrorClass::Unavailable,
            Self::InvalidConfig { .. }
            | Self::UnsupportedTransport { .. }
            | Self::InvalidUtcHour { .. }
            | Self::InvalidIdempotencyKey { .. }
            | Self::InvalidRequest { .. }
            | Self::MissingStreamTasksVerification { .. }
            | Self::QuantityOverflow { .. }
            | Self::MetricsInvalidResponse { .. }
            | Self::AuthConfigError { .. }
            | Self::KernelRejected { .. }
            | Self::KernelInvalidResponse { .. }
            | Self::IdempotencyConflict { .. }
            | Self::StoreRejected { .. } => ErrorClass::Invalid,
        }
    }
}

impl fmt::Display for MeteringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid metering configuration `{field}`: {reason}")
            }
            Self::UnsupportedTransport {
                field,
                scheme,
                reason,
            } => write!(
                f,
                "unsupported transport scheme `{scheme}` for `{field}`: {reason}"
            ),
            Self::InvalidUtcHour { reason } => write!(f, "invalid UTC hour bucket: {reason}"),
            Self::InvalidIdempotencyKey { reason } => {
                write!(f, "invalid host-usage idempotency key: {reason}")
            }
            Self::InvalidRequest { field, reason } => {
                write!(f, "invalid K3 metering request field `{field}`: {reason}")
            }
            Self::MissingStreamTasksVerification { stream } => write!(
                f,
                "refused to aggregate usesKernel=true Stream `{stream}` without K3 stream-tasks verification"
            ),
            Self::QuantityOverflow { category } => {
                write!(
                    f,
                    "integer overflow aggregating `{category}` usage quantity"
                )
            }
            Self::MetricsUnavailable {
                source,
                status_code: Some(code),
            } => write!(f, "metrics source `{source}` unavailable (HTTP {code})"),
            Self::MetricsUnavailable {
                source,
                status_code: None,
            } => write!(f, "metrics source `{source}` unavailable"),
            Self::MetricsInvalidResponse { reason } => {
                write!(f, "invalid metrics source response: {reason}")
            }
            Self::KernelUnavailable {
                operation,
                status_code: Some(code),
            } => write!(f, "kernel `{operation}` unavailable (HTTP {code})"),
            Self::KernelUnavailable {
                operation,
                status_code: None,
            } => write!(f, "kernel `{operation}` unavailable"),
            Self::AuthConfigError {
                operation,
                status_code,
                refused,
            } => write!(
                f,
                "kernel `{operation}` authentication configuration error ({status_code} {refused})"
            ),
            Self::KernelRejected {
                operation,
                status_code,
                reason,
            } => write!(
                f,
                "kernel `{operation}` rejected request ({status_code} {reason})"
            ),
            Self::KernelInvalidResponse { operation, reason } => {
                write!(f, "invalid kernel `{operation}` response: {reason}")
            }
            Self::IdempotencyConflict {
                idempotency_key,
                detail,
            } => write!(
                f,
                "kernel idempotency conflict for key `{idempotency_key}`: {detail}"
            ),
            Self::StoreRejected {
                operation,
                status_code,
                reason,
            } => write!(
                f,
                "Kubernetes metering read `{operation}` rejected ({status_code} {reason})"
            ),
            Self::StoreUnavailable {
                operation,
                status_code: Some(code),
            } => write!(
                f,
                "Kubernetes metering read `{operation}` unavailable (HTTP {code})"
            ),
            Self::StoreUnavailable {
                operation,
                status_code: None,
            } => write!(f, "Kubernetes metering read `{operation}` unavailable"),
        }
    }
}

impl core::error::Error for MeteringError {}

/// Universal configuration for the hourly host-usage metering reconciler (`SPEC.md` §§4.2, 9; `W7`).
///
/// Contains zero hardcoded installation, Factory, Stream, label-prefix, or usage-kind strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeteringConfig {
    installation_name: DnsLabel,
    factory_name: DnsLabel,
    label_prefix: String,
    kernel_transport: KernelTransportConfig,
    metrics_query_url: String,
    metrics_ca_bundle_path: Option<PathBuf>,
    usage_kinds: UsageKindsSpec,
    poll_interval: Duration,
    settle_delay: Duration,
    backfill_window_hours: u32,
    max_pending_buckets: usize,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawUsageKindJson {
    name: String,
    unit: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawUsageKindsJson {
    cpu: RawUsageKindJson,
    memory: RawUsageKindJson,
    storage: RawUsageKindJson,
    own_node: RawUsageKindJson,
}

impl MeteringConfig {
    /// Constructs and validates a [`MeteringConfig`] enforcing `W7` universality, distinct
    /// declared `usageKinds` names (`SPEC.md` §9), TLS 1.3 SPIFFE X.509-SVID mTLS kernel
    /// transport validation (`K2`), and bounded intervals/buffers.
    ///
    /// Defaults `settle_delay` to [`DEFAULT_METERING_SETTLE_DELAY_SECS`] (120s *(Vorschlag)*);
    /// call [`Self::with_settle_delay`] to override.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit validated installation fields mirroring SPEC.md §4.2 without hidden defaults"
    )]
    pub fn new(
        installation_name: DnsLabel,
        factory_name: DnsLabel,
        label_prefix: impl Into<String>,
        kernel_transport: KernelTransportConfig,
        metrics_query_url: impl Into<String>,
        usage_kinds: UsageKindsSpec,
        poll_interval: Duration,
        backfill_window_hours: u32,
        max_pending_buckets: usize,
    ) -> Result<Self, MeteringError> {
        if factory_name.as_str().len() > MAX_FACTORY_NAME_LEN
            || !is_factory_name(factory_name.as_str())
        {
            return Err(MeteringError::InvalidConfig {
                field: "factory",
                reason: "must be a valid lowercase RFC 1123 DNS label (1..=30 characters)",
            });
        }

        let label_prefix = label_prefix.into();
        validate_dns_subdomain(&label_prefix).map_err(|reason| MeteringError::InvalidConfig {
            field: "labelPrefix",
            reason,
        })?;

        client::validate_http_timeout(kernel_transport.timeout)?;

        let metrics_query_url = metrics_query_url.into();
        let _ =
            client::http1::ParsedHttpEndpoint::parse_base_url(&metrics_query_url, "metricsQuery")?;

        validate_usage_kinds(&usage_kinds)?;

        let poll_secs = poll_interval.as_secs();
        if poll_interval.subsec_nanos() != 0
            || !(MIN_METERING_POLL_SECS..=MAX_METERING_POLL_SECS).contains(&poll_secs)
        {
            return Err(MeteringError::InvalidConfig {
                field: "pollInterval",
                reason: "must be a whole number of seconds between 1 and 3600",
            });
        }

        if backfill_window_hours > MAX_BACKFILL_WINDOW_HOURS {
            return Err(MeteringError::InvalidConfig {
                field: "backfillWindowHours",
                reason: "must be between 0 and 168 hours",
            });
        }

        if max_pending_buckets == 0 || max_pending_buckets > MAX_CONFIGURABLE_PENDING_BUCKETS {
            return Err(MeteringError::InvalidConfig {
                field: "maxPendingBuckets",
                reason: "must be between 1 and 65536",
            });
        }

        Ok(Self {
            installation_name,
            factory_name,
            label_prefix,
            kernel_transport,
            metrics_query_url,
            metrics_ca_bundle_path: None,
            usage_kinds,
            poll_interval,
            settle_delay: Duration::from_secs(DEFAULT_METERING_SETTLE_DELAY_SECS),
            backfill_window_hours,
            max_pending_buckets,
        })
    }

    /// Configures a custom PEM CA trust bundle path used when `metrics_query_url` uses `https://`
    /// (defaults to `/etc/ssl/certs/ca-certificates.crt` when `None`).
    #[must_use]
    pub fn with_metrics_ca_bundle_path(mut self, path: PathBuf) -> Self {
        self.metrics_ca_bundle_path = Some(path);
        self
    }

    /// Configures the post-hour settle delay (`0..=1800`s) waited before querying Prometheus for
    /// a newly completed UTC hour (`M5`).
    pub fn with_settle_delay(mut self, settle_delay: Duration) -> Result<Self, MeteringError> {
        if settle_delay.subsec_nanos() != 0
            || settle_delay.as_secs() > MAX_METERING_SETTLE_DELAY_SECS
        {
            return Err(MeteringError::InvalidConfig {
                field: "settleDelay",
                reason: "must be a whole number of seconds between 0 and 1800",
            });
        }
        self.settle_delay = settle_delay;
        Ok(self)
    }

    /// Loads optional metering reconciler configuration from [`ControllerConfig`] and environment
    /// variables mirroring `installation.yaml` (`SPEC.md` §4.2).
    ///
    /// Returns `Ok(None)` when disabled or when neither `WORKSPACE_CONTROLLER_KERNEL_URL` nor
    /// `WORKSPACE_CONTROLLER_METRICS_QUERY_URL` is configured (unless explicitly enabled via
    /// `WORKSPACE_CONTROLLER_METERING_ENABLED=true`). Fails closed on partial or invalid config.
    pub fn from_controller_config_and_env<F>(
        controller: &ControllerConfig,
        env_lookup: F,
    ) -> Result<Option<Self>, MeteringError>
    where
        F: Fn(&str) -> Option<String>,
    {
        // Reject retired pre-N51a Bearer/auth-mode env vars unconditionally before any early
        // Ok(None) return so direct library callers also fail closed in standalone/disabled mode.
        KernelTransportConfig::reject_retired_bearer_envs(&env_lookup)
            .map_err(client::map_config_transport_err)?;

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

        let explicit_toggle = match non_empty("WORKSPACE_CONTROLLER_METERING_ENABLED") {
            None => None,
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => {
                    return Err(MeteringError::InvalidConfig {
                        field: "meteringEnabled",
                        reason: "must be a boolean (`true` or `false`)",
                    });
                }
            },
        };
        if explicit_toggle == Some(false) {
            return Ok(None);
        }

        let raw_kernel_url = non_empty("WORKSPACE_CONTROLLER_KERNEL_URL");
        let raw_metrics_url = non_empty("WORKSPACE_CONTROLLER_METRICS_QUERY_URL");
        let raw_usage_kinds = non_empty("WORKSPACE_CONTROLLER_USAGE_KINDS_JSON");

        if explicit_toggle.is_none()
            && raw_kernel_url.is_none()
            && raw_metrics_url.is_none()
            && raw_usage_kinds.is_none()
        {
            return Ok(None);
        }

        let installation_name = match controller.installation_name.clone() {
            Some(name) => name,
            None => {
                let raw = non_empty("WORKSPACE_CONTROLLER_INSTALLATION_NAME").ok_or(
                    MeteringError::InvalidConfig {
                        field: "installationName",
                        reason: "must be configured when hourly metering is enabled",
                    },
                )?;
                DnsLabel::parse(&raw, "installationName").map_err(|_| {
                    MeteringError::InvalidConfig {
                        field: "installationName",
                        reason: "must be a valid lowercase RFC 1123 DNS label (1..=63 characters)",
                    }
                })?
            }
        };

        let raw_factory =
            non_empty("WORKSPACE_CONTROLLER_FACTORY_NAME").ok_or(MeteringError::InvalidConfig {
                field: "factory",
                reason: "must be configured via WORKSPACE_CONTROLLER_FACTORY_NAME when hourly metering is enabled",
            })?;
        let factory_name =
            DnsLabel::parse(&raw_factory, "factory").map_err(|_| MeteringError::InvalidConfig {
                field: "factory",
                reason: "must be a valid lowercase RFC 1123 DNS label (1..=30 characters)",
            })?;

        let label_prefix =
            non_empty("WORKSPACE_CONTROLLER_LABEL_PREFIX").ok_or(MeteringError::InvalidConfig {
                field: "labelPrefix",
                reason: "must be configured via WORKSPACE_CONTROLLER_LABEL_PREFIX when hourly metering is enabled",
            })?;

        let kernel_url = raw_kernel_url.ok_or(MeteringError::InvalidConfig {
            field: "kernelUrl",
            reason: "must be configured via WORKSPACE_CONTROLLER_KERNEL_URL when hourly metering is enabled",
        })?;

        let metrics_query_url = raw_metrics_url.ok_or(MeteringError::InvalidConfig {
            field: "metricsQuery",
            reason: "must be configured via WORKSPACE_CONTROLLER_METRICS_QUERY_URL when hourly metering is enabled",
        })?;

        let usage_kinds_json = raw_usage_kinds.ok_or(MeteringError::InvalidConfig {
            field: "usageKinds",
            reason: "must be configured via WORKSPACE_CONTROLLER_USAGE_KINDS_JSON when hourly metering is enabled",
        })?;
        let raw_kinds: RawUsageKindsJson =
            serde_json::from_str(&usage_kinds_json).map_err(|_| MeteringError::InvalidConfig {
                field: "usageKinds",
                reason: "must be a valid JSON object matching installation.core.usageKinds (`cpu`, `memory`, `storage`, `ownNode`)",
            })?;
        let usage_kinds = UsageKindsSpec {
            cpu: UsageKindSpec {
                name: raw_kinds.cpu.name,
                unit: raw_kinds.cpu.unit,
            },
            memory: UsageKindSpec {
                name: raw_kinds.memory.name,
                unit: raw_kinds.memory.unit,
            },
            storage: UsageKindSpec {
                name: raw_kinds.storage.name,
                unit: raw_kinds.storage.unit,
            },
            own_node: UsageKindSpec {
                name: raw_kinds.own_node.name,
                unit: raw_kinds.own_node.unit,
            },
        };

        let poll_secs = match non_empty("WORKSPACE_CONTROLLER_METERING_POLL_SECS") {
            Some(raw) => raw
                .parse::<u64>()
                .map_err(|_| MeteringError::InvalidConfig {
                    field: "pollInterval",
                    reason: "must be an integer between 1 and 3600 seconds",
                })?,
            None => DEFAULT_METERING_POLL_SECS,
        };

        let settle_secs = match non_empty("WORKSPACE_CONTROLLER_METERING_SETTLE_DELAY_SECS") {
            Some(raw) => raw
                .parse::<u64>()
                .map_err(|_| MeteringError::InvalidConfig {
                    field: "settleDelay",
                    reason: "must be an integer between 0 and 1800 seconds",
                })?,
            None => DEFAULT_METERING_SETTLE_DELAY_SECS,
        };

        let backfill_hours = match non_empty("WORKSPACE_CONTROLLER_METERING_BACKFILL_HOURS") {
            Some(raw) => raw
                .parse::<u32>()
                .map_err(|_| MeteringError::InvalidConfig {
                    field: "backfillWindowHours",
                    reason: "must be an integer between 0 and 168 hours",
                })?,
            None => DEFAULT_BACKFILL_WINDOW_HOURS,
        };

        let max_pending = match non_empty("WORKSPACE_CONTROLLER_METERING_MAX_PENDING_BUCKETS") {
            Some(raw) => raw
                .parse::<usize>()
                .map_err(|_| MeteringError::InvalidConfig {
                    field: "maxPendingBuckets",
                    reason: "must be an integer between 1 and 65536",
                })?,
            None => DEFAULT_MAX_PENDING_BUCKETS,
        };

        let timeout_secs = match non_empty("WORKSPACE_CONTROLLER_METERING_HTTP_TIMEOUT_SECS") {
            Some(raw) => raw
                .parse::<u64>()
                .map_err(|_| MeteringError::InvalidConfig {
                    field: "httpTimeout",
                    reason: "must be an integer between 1 and 60 seconds",
                })?,
            None => DEFAULT_METERING_HTTP_TIMEOUT_SECS,
        };

        let kernel_transport = KernelTransportConfig::from_env_exclusive(
            &kernel_url,
            Duration::from_secs(timeout_secs),
            &env_lookup,
        )
        .map_err(client::map_config_transport_err)?;

        let mut cfg = Self::new(
            installation_name,
            factory_name,
            label_prefix,
            kernel_transport,
            metrics_query_url,
            usage_kinds,
            Duration::from_secs(poll_secs),
            backfill_hours,
            max_pending,
        )?
        .with_settle_delay(Duration::from_secs(settle_secs))?;
        if let Some(ca_path) = non_empty("WORKSPACE_CONTROLLER_METRICS_CA_BUNDLE_FILE") {
            if ca_path.bytes().any(|b| b.is_ascii_control()) {
                return Err(MeteringError::InvalidConfig {
                    field: "metricsCaBundleFile",
                    reason: "CA bundle path must not contain control characters",
                });
            }
            cfg = cfg.with_metrics_ca_bundle_path(PathBuf::from(ca_path));
        }
        Ok(Some(cfg))
    }

    #[must_use]
    pub const fn installation_name(&self) -> &DnsLabel {
        &self.installation_name
    }

    #[must_use]
    pub const fn factory_name(&self) -> &DnsLabel {
        &self.factory_name
    }

    #[must_use]
    pub fn label_prefix(&self) -> &str {
        &self.label_prefix
    }

    #[must_use]
    pub const fn kernel_transport(&self) -> &KernelTransportConfig {
        &self.kernel_transport
    }

    #[must_use]
    pub fn kernel_url(&self) -> &str {
        &self.kernel_transport.base_url
    }

    #[must_use]
    pub fn metrics_query_url(&self) -> &str {
        &self.metrics_query_url
    }

    #[must_use]
    pub fn metrics_ca_bundle_path(&self) -> Option<&Path> {
        self.metrics_ca_bundle_path.as_deref()
    }

    #[must_use]
    pub const fn usage_kinds(&self) -> &UsageKindsSpec {
        &self.usage_kinds
    }

    #[must_use]
    pub const fn poll_interval(&self) -> Duration {
        self.poll_interval
    }

    #[must_use]
    pub const fn settle_delay(&self) -> Duration {
        self.settle_delay
    }

    #[must_use]
    pub const fn backfill_window_hours(&self) -> u32 {
        self.backfill_window_hours
    }

    #[must_use]
    pub const fn max_pending_buckets(&self) -> usize {
        self.max_pending_buckets
    }

    #[must_use]
    pub const fn http_timeout(&self) -> Duration {
        self.kernel_transport.timeout
    }

    #[must_use]
    pub fn stream_label_key(&self) -> String {
        format!("{}/stream", self.label_prefix)
    }

    #[must_use]
    pub fn installation_label_key(&self) -> String {
        format!("{}/installation", self.label_prefix)
    }

    #[must_use]
    pub fn lifecycle_label_key(&self) -> String {
        format!("{}/lifecycle", self.label_prefix)
    }

    #[must_use]
    pub fn pool_label_key(&self) -> String {
        format!("{}/pool", self.label_prefix)
    }

    #[must_use]
    pub fn uses_kernel_label_key(&self) -> String {
        format!("{}/uses-kernel", self.label_prefix)
    }

    #[must_use]
    pub fn uses_kernel_camel_label_key(&self) -> String {
        format!("{}/usesKernel", self.label_prefix)
    }

    #[must_use]
    pub fn task_label_key(&self) -> String {
        format!("{}/task", self.label_prefix)
    }
}

fn validate_usage_kinds(kinds: &UsageKindsSpec) -> Result<(), MeteringError> {
    let entries = [
        (
            "usageKinds.cpu",
            &kinds.cpu,
            CANONICAL_CPU_USAGE_UNIT,
            "usageKinds.cpu.unit must equal canonical emitted unit `mcpu-s` (SPEC.md §9)",
        ),
        (
            "usageKinds.memory",
            &kinds.memory,
            CANONICAL_MEMORY_USAGE_UNIT,
            "usageKinds.memory.unit must equal canonical emitted unit `mib-s` (SPEC.md §9)",
        ),
        (
            "usageKinds.storage",
            &kinds.storage,
            CANONICAL_STORAGE_USAGE_UNIT,
            "usageKinds.storage.unit must equal canonical emitted unit `gib-h` (SPEC.md §9)",
        ),
        (
            "usageKinds.ownNode",
            &kinds.own_node,
            CANONICAL_OWN_NODE_USAGE_UNIT,
            "usageKinds.ownNode.unit must equal canonical emitted unit `node-s` (SPEC.md §9)",
        ),
    ];
    let mut seen_names = BTreeSet::new();
    for (field, spec, expected_unit, unit_reason) in entries {
        if !is_usage_kind_name(&spec.name) {
            return Err(MeteringError::InvalidConfig {
                field,
                reason: "usageKind name must match `^[a-z][a-z0-9._-]{0,63}$`",
            });
        }
        if spec.unit != expected_unit {
            return Err(MeteringError::InvalidConfig {
                field,
                reason: unit_reason,
            });
        }
        if !seen_names.insert(spec.name.as_str()) {
            return Err(MeteringError::InvalidConfig {
                field: "usageKinds",
                reason: "cpu, memory, storage, and ownNode must map to four distinct usage kind names (SPEC.md §9)",
            });
        }
    }
    Ok(())
}

/// Discovered non-deleted Stream namespace targeted for hourly host metering (`D18`, `SPEC.md` §9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamMeteringTarget {
    pub stream: StreamName,
    pub namespace: String,
    pub lifecycle: Lifecycle,
    pub pool: PoolKind,
    pub uses_kernel: bool,
}

/// Strictly read-only discovery boundary for non-deleted Stream namespaces (`SPEC.md` §5.6 item 2).
pub trait MeteringStreamDiscovery: Send + Sync {
    /// Lists every non-deleted Stream namespace belonging to this installation (`active`,
    /// `draining`, `sleeping`, and `detached`; both `usesKernel: true` and `false`), ordered
    /// deterministically by Stream name.
    fn list_streams(
        &self,
    ) -> impl Future<Output = Result<Vec<StreamMeteringTarget>, MeteringError>> + Send;
}

/// Production read-only [`MeteringStreamDiscovery`] backed by cluster-scoped `Api<Namespace>`.
#[derive(Clone)]
pub struct KubeMeteringStreamDiscovery {
    namespaces: Api<Namespace>,
    config: MeteringConfig,
}

impl KubeMeteringStreamDiscovery {
    /// Creates a read-only Stream namespace discovery client for `config`.
    #[must_use]
    pub fn new(client: kube::Client, config: MeteringConfig) -> Self {
        Self {
            namespaces: Api::all(client),
            config,
        }
    }
}

impl MeteringStreamDiscovery for KubeMeteringStreamDiscovery {
    async fn list_streams(&self) -> Result<Vec<StreamMeteringTarget>, MeteringError> {
        let selector = self.config.stream_label_key();
        let list = self
            .namespaces
            .list(&ListParams::default().labels(&selector))
            .await
            .map_err(|err| classify_kube_error("list_stream_namespaces", &err))?;

        let mut streams = Vec::new();
        for ns in &list.items {
            if let Some(target) = parse_metering_stream_namespace(ns, &self.config) {
                streams.push(target);
            }
        }
        streams.sort_by(|a, b| a.stream.cmp(&b.stream));
        Ok(streams)
    }
}

/// Parses a Kubernetes `Namespace` into a [`StreamMeteringTarget`] if and only if it carries a
/// matching `<labelPrefix>/installation` label for `config.installation_name()` (`W31`), is
/// non-terminating, carries valid `stream`, `lifecycle`, `pool`, and `usesKernel` labels matching
/// `SPEC.md` §4.4, and has exact name `stream-<name>`.
///
/// Fails closed (returns `None` with a structured warning) on missing, invalid, or conflicting
/// labels.
#[must_use]
pub fn parse_metering_stream_namespace(
    ns: &Namespace,
    config: &MeteringConfig,
) -> Option<StreamMeteringTarget> {
    if ns.metadata.deletion_timestamp.is_some() {
        return None;
    }
    let ns_name = ns.metadata.name.as_deref()?;
    let labels = ns.metadata.labels.as_ref()?;

    let stream_key = config.stream_label_key();
    let raw_stream = labels.get(&stream_key)?;
    let Ok(stream) = StreamName::parse(raw_stream) else {
        tracing::warn!(
            event = "metering_ignored_invalid_stream_label",
            namespace = ns_name,
            label_key = %stream_key,
        );
        return None;
    };
    if ns_name != stream.namespace() {
        tracing::warn!(
            event = "metering_ignored_mismatched_stream_namespace",
            namespace = ns_name,
            expected_namespace = %stream.namespace(),
        );
        return None;
    }

    // Require explicit `<labelPrefix>/installation` matching this installation (`W31`, `M3`).
    let inst_key = config.installation_label_key();
    match labels.get(&inst_key) {
        Some(inst_val) if inst_val == config.installation_name().as_str() => {}
        Some(_) => return None,
        None => {
            tracing::warn!(
                event = "metering_ignored_missing_installation_label",
                namespace = ns_name,
                stream = %stream,
                label_key = %inst_key,
            );
            return None;
        }
    }

    let lifecycle_key = config.lifecycle_label_key();
    let Some(raw_lifecycle) = labels.get(&lifecycle_key) else {
        tracing::warn!(
            event = "metering_ignored_missing_lifecycle_label",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    };
    let Ok(lifecycle) = Lifecycle::from_str(raw_lifecycle) else {
        tracing::warn!(
            event = "metering_ignored_invalid_lifecycle_label",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    };

    let pool_key = config.pool_label_key();
    let Some(raw_pool) = labels.get(&pool_key) else {
        tracing::warn!(
            event = "metering_ignored_missing_pool_label",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    };
    let Ok(pool) = PoolKind::from_str(raw_pool) else {
        tracing::warn!(
            event = "metering_ignored_invalid_pool_label",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    };

    let kebab_uk = labels.get(&config.uses_kernel_label_key());
    let camel_uk = labels.get(&config.uses_kernel_camel_label_key());
    let uses_kernel = match (kebab_uk, camel_uk) {
        (Some(a), Some(b)) => {
            let parsed_a = parse_bool_label(a)?;
            let parsed_b = parse_bool_label(b)?;
            if parsed_a != parsed_b {
                tracing::warn!(
                    event = "metering_ignored_conflicting_uses_kernel_labels",
                    namespace = ns_name,
                    stream = %stream,
                );
                return None;
            }
            parsed_a
        }
        (Some(raw), None) | (None, Some(raw)) => match parse_bool_label(raw) {
            Some(v) => v,
            None => {
                tracing::warn!(
                    event = "metering_ignored_invalid_uses_kernel_label",
                    namespace = ns_name,
                    stream = %stream,
                );
                return None;
            }
        },
        (None, None) => {
            tracing::warn!(
                event = "metering_ignored_missing_uses_kernel_label",
                namespace = ns_name,
                stream = %stream,
            );
            return None;
        }
    };

    Some(StreamMeteringTarget {
        stream,
        namespace: ns_name.to_owned(),
        lifecycle,
        pool,
        uses_kernel,
    })
}

fn parse_bool_label(raw: &str) -> Option<bool> {
    match raw {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

pub(crate) fn classify_kube_error(operation: &'static str, err: &kube::Error) -> MeteringError {
    match err {
        kube::Error::Api(status) => {
            let code = status.code;
            // Treat 401 as transient `StoreUnavailable` (projected ServiceAccount token rotation)
            // so a temporary auth refresh never permanently drops an hour (`M4`).
            if matches!(code, 400 | 403 | 404 | 422) {
                MeteringError::StoreRejected {
                    operation,
                    status_code: code,
                    reason: status.reason.clone(),
                }
            } else {
                MeteringError::StoreUnavailable {
                    operation,
                    status_code: Some(code),
                }
            }
        }
        _ => MeteringError::StoreUnavailable {
            operation,
            status_code: None,
        },
    }
}

/// Spawns the leader-scoped hourly host-usage metering reconciler loop.
///
/// Validates transport endpoints upfront (`HttpKernelMeteringClient` + `PrometheusKubeMetricsSource`),
/// runs bounded startup backfill (`SPEC.md` §9), and polls on `config.poll_interval()` until
/// `shutdown_rx` signals `true` or closes.
pub fn spawn_kube_metering_reconciler(
    client: kube::Client,
    config: MeteringConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, MeteringError> {
    spawn_kube_metering_reconciler_with_probes(client, config, None, shutdown_rx)
}

/// Spawns the leader-scoped hourly host-usage metering reconciler loop wired to the controller's
/// shared [`crate::probes::ProbeState`] so persistent HTTP `401` credential/configuration errors
/// degrade `/readyz` and increment `/metrics` immediately while keeping buckets buffered.
pub fn spawn_kube_metering_reconciler_with_probes(
    client: kube::Client,
    config: MeteringConfig,
    probe_state: Option<crate::probes::ProbeState>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, MeteringError> {
    let discovery = KubeMeteringStreamDiscovery::new(client.clone(), config.clone());
    let cluster_reader = KubeHostClusterMetricsReader::new(client);
    let metrics = PrometheusKubeMetricsSource::from_config(&config, cluster_reader)?;
    let kernel = HttpKernelMeteringClient::from_transport_config(config.kernel_transport())?;
    let mut reconciler = MeteringReconciler::new(config, discovery, metrics, kernel, SystemClock)?;
    if let Some(probes) = probe_state {
        reconciler = reconciler.with_probe_state(probes);
    }
    Ok(tokio::spawn(reconciler.run(shutdown_rx)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use std::collections::BTreeMap;

    fn sample_usage_kinds_json() -> String {
        r#"{"cpu":{"name":"cpu_m_s","unit":"mcpu-s"},"memory":{"name":"mem_m_s","unit":"mib-s"},"storage":{"name":"vol_g_h","unit":"gib-h"},"ownNode":{"name":"node_s","unit":"node-s"}}"#.to_owned()
    }

    fn sample_spiffe_env() -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        env.insert(
            "WORKSPACE_CONTROLLER_FACTORY_NAME".to_owned(),
            "fac-a".to_owned(),
        );
        env.insert(
            "WORKSPACE_CONTROLLER_LABEL_PREFIX".to_owned(),
            "ws.example.org".to_owned(),
        );
        env.insert(
            "WORKSPACE_CONTROLLER_KERNEL_URL".to_owned(),
            "https://kernel.internal:8443".to_owned(),
        );
        env.insert(
            "WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE".to_owned(),
            "svid.pem".to_owned(),
        );
        env.insert(
            "WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE".to_owned(),
            "svid.key".to_owned(),
        );
        env.insert(
            "WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE".to_owned(),
            "bundle.pem".to_owned(),
        );
        env.insert(
            "WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID".to_owned(),
            "spiffe://trust.example.org/workspace-controller".to_owned(),
        );
        env.insert(
            "WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID".to_owned(),
            "spiffe://trust.example.org/core/kernel".to_owned(),
        );
        env.insert(
            "WORKSPACE_CONTROLLER_METRICS_QUERY_URL".to_owned(),
            "http://127.0.0.1:9090/api/v1/query".to_owned(),
        );
        env.insert(
            "WORKSPACE_CONTROLLER_USAGE_KINDS_JSON".to_owned(),
            sample_usage_kinds_json(),
        );
        env
    }

    #[test]
    fn metering_config_env_loader_supports_spiffe_mtls_and_fails_fast_on_conflict_or_bad_kinds() {
        let ctrl = ControllerConfig::from_yaml_and_env(
            Some("namespace: ctrl-ns\nholderIdentity: ctrl-0\ninstallationName: inst-a\n"),
            |_| None,
        )
        .unwrap();

        // Disabled when unset.
        assert!(
            MeteringConfig::from_controller_config_and_env(&ctrl, |_| None)
                .unwrap()
                .is_none()
        );

        // Complete valid SPIFFE mTLS config loads cleanly (`https://` now supported via K2).
        let env = sample_spiffe_env();
        let cfg = MeteringConfig::from_controller_config_and_env(&ctrl, |k| env.get(k).cloned())
            .unwrap()
            .unwrap();
        assert_eq!(cfg.factory_name().as_str(), "fac-a");
        assert_eq!(cfg.kernel_url(), "https://kernel.internal:8443");
        assert_eq!(cfg.usage_kinds().cpu.name, "cpu_m_s");
        assert_eq!(cfg.backfill_window_hours(), DEFAULT_BACKFILL_WINDOW_HOURS);
        assert_eq!(
            cfg.settle_delay(),
            Duration::from_secs(DEFAULT_METERING_SETTLE_DELAY_SECS)
        );

        // Retired Bearer/auth-mode env vars fail closed both alongside SPIFFE mTLS and when
        // metering is standalone/disabled (`K2` strict SPIFFE-only guard).
        for (retired_key, retired_val) in [
            ("WORKSPACE_CONTROLLER_KERNEL_BEARER_TOKEN_FILE", "token.jwt"),
            ("WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE", "bearer-loopback"),
            ("WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE", "   "),
            ("WORKSPACE_CONTROLLER_KERNEL_CA_BUNDLE_FILE", "ca.pem"),
            (
                "WORKSPACE_CONTROLLER_KERNEL_CALLER_SUBJECT",
                "workspace-controller",
            ),
        ] {
            let mut mixed_env = env.clone();
            mixed_env.insert(retired_key.to_owned(), retired_val.to_owned());
            assert!(
                MeteringConfig::from_controller_config_and_env(&ctrl, |k| {
                    mixed_env.get(k).cloned()
                })
                .is_err(),
                "retired env {retired_key}={retired_val:?} must fail closed when metering is enabled"
            );

            let mut standalone_retired = BTreeMap::new();
            standalone_retired.insert(retired_key.to_owned(), retired_val.to_owned());
            assert!(
                MeteringConfig::from_controller_config_and_env(&ctrl, |k| {
                    standalone_retired.get(k).cloned()
                })
                .is_err(),
                "retired env {retired_key}={retired_val:?} must fail closed even when metering is unset"
            );

            standalone_retired.insert(
                "WORKSPACE_CONTROLLER_METERING_ENABLED".to_owned(),
                "false".to_owned(),
            );
            assert!(
                MeteringConfig::from_controller_config_and_env(&ctrl, |k| {
                    standalone_retired.get(k).cloned()
                })
                .is_err(),
                "retired env {retired_key}={retired_val:?} must fail closed even when metering is explicitly disabled"
            );
        }

        // Accept https:// Prometheus endpoint with optional custom CA bundle path.
        let mut https_prom = env.clone();
        https_prom.insert(
            "WORKSPACE_CONTROLLER_METRICS_QUERY_URL".to_owned(),
            "https://prom.internal:9090/api/v1/query".to_owned(),
        );
        https_prom.insert(
            "WORKSPACE_CONTROLLER_METRICS_CA_BUNDLE_FILE".to_owned(),
            "/var/run/nexus/ca/metrics/ca.crt".to_owned(),
        );
        let https_cfg =
            MeteringConfig::from_controller_config_and_env(&ctrl, |k| https_prom.get(k).cloned())
                .unwrap()
                .unwrap();
        assert_eq!(
            https_cfg.metrics_query_url(),
            "https://prom.internal:9090/api/v1/query"
        );
        assert_eq!(
            https_cfg.metrics_ca_bundle_path(),
            Some(Path::new("/var/run/nexus/ca/metrics/ca.crt"))
        );

        // Fail fast on unsupported non-HTTP schemes (`M1`).
        let mut grpc_prom = env.clone();
        grpc_prom.insert(
            "WORKSPACE_CONTROLLER_METRICS_QUERY_URL".to_owned(),
            "grpc://prom.internal:9090/api/v1/query".to_owned(),
        );
        assert!(matches!(
            MeteringConfig::from_controller_config_and_env(&ctrl, |k| grpc_prom.get(k).cloned()),
            Err(MeteringError::UnsupportedTransport {
                field: "metricsQuery",
                scheme: "grpc",
                ..
            })
        ));

        // Duplicate usageKind names rejected (`SPEC.md` §9).
        let mut dup_env = env.clone();
        dup_env.insert(
            "WORKSPACE_CONTROLLER_USAGE_KINDS_JSON".to_owned(),
            r#"{"cpu":{"name":"same_kind","unit":"mcpu-s"},"memory":{"name":"same_kind","unit":"mib-s"},"storage":{"name":"vol_g_h","unit":"gib-h"},"ownNode":{"name":"node_s","unit":"node-s"}}"#.to_owned(),
        );
        assert!(
            MeteringConfig::from_controller_config_and_env(&ctrl, |k| dup_env.get(k).cloned())
                .is_err()
        );

        // Non-canonical units fail closed at startup (WS-INST-2 / SPEC.md §9).
        for (bad_json, expected_field) in [
            (
                r#"{"cpu":{"name":"cpu_m_s","unit":"mcpu-hour"},"memory":{"name":"mem_m_s","unit":"mib-s"},"storage":{"name":"vol_g_h","unit":"gib-h"},"ownNode":{"name":"node_s","unit":"node-s"}}"#,
                "usageKinds.cpu",
            ),
            (
                r#"{"cpu":{"name":"cpu_m_s","unit":"mcpu-s"},"memory":{"name":"mem_m_s","unit":"mib-hour"},"storage":{"name":"vol_g_h","unit":"gib-h"},"ownNode":{"name":"node_s","unit":"node-s"}}"#,
                "usageKinds.memory",
            ),
            (
                r#"{"cpu":{"name":"cpu_m_s","unit":"mcpu-s"},"memory":{"name":"mem_m_s","unit":"mib-s"},"storage":{"name":"vol_g_h","unit":"gib-hour"},"ownNode":{"name":"node_s","unit":"node-s"}}"#,
                "usageKinds.storage",
            ),
            (
                r#"{"cpu":{"name":"cpu_m_s","unit":"mcpu-s"},"memory":{"name":"mem_m_s","unit":"mib-s"},"storage":{"name":"vol_g_h","unit":"gib-h"},"ownNode":{"name":"node_s","unit":"node-hour"}}"#,
                "usageKinds.ownNode",
            ),
        ] {
            let mut bad_unit_env = env.clone();
            bad_unit_env.insert(
                "WORKSPACE_CONTROLLER_USAGE_KINDS_JSON".to_owned(),
                bad_json.to_owned(),
            );
            let err = MeteringConfig::from_controller_config_and_env(&ctrl, |k| {
                bad_unit_env.get(k).cloned()
            })
            .unwrap_err();
            assert!(
                matches!(err, MeteringError::InvalidConfig { field, .. } if field == expected_field),
                "expected InvalidConfig for {expected_field}, got {err:?}"
            );
        }

        // Partial config missing usageKinds fails closed.
        let mut partial = env;
        partial.remove("WORKSPACE_CONTROLLER_USAGE_KINDS_JSON");
        assert!(
            MeteringConfig::from_controller_config_and_env(&ctrl, |k| partial.get(k).cloned())
                .is_err()
        );
    }

    #[test]
    fn parse_metering_stream_namespace_requires_installation_label_and_rejects_conflicts() {
        let ctrl = ControllerConfig::from_yaml_and_env(
            Some("namespace: ctrl-ns\nholderIdentity: ctrl-0\ninstallationName: inst-a\n"),
            |_| None,
        )
        .unwrap();
        let env = sample_spiffe_env();
        let cfg = MeteringConfig::from_controller_config_and_env(&ctrl, |k| env.get(k).cloned())
            .unwrap()
            .unwrap();

        let mut labels = BTreeMap::new();
        labels.insert("ws.example.org/stream".to_owned(), "alpha".to_owned());
        labels.insert(
            "ws.example.org/installation".to_owned(),
            "inst-a".to_owned(),
        );
        labels.insert("ws.example.org/lifecycle".to_owned(), "sleeping".to_owned());
        labels.insert("ws.example.org/pool".to_owned(), "own".to_owned());
        labels.insert("ws.example.org/uses-kernel".to_owned(), "true".to_owned());

        let ns = Namespace {
            metadata: ObjectMeta {
                name: Some("stream-alpha".to_owned()),
                labels: Some(labels.clone()),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        };
        let target = parse_metering_stream_namespace(&ns, &cfg).unwrap();
        assert_eq!(target.stream.as_str(), "alpha");
        assert_eq!(target.lifecycle, Lifecycle::Sleeping);
        assert_eq!(target.pool, PoolKind::Own);
        assert!(target.uses_kernel);

        // Missing installation label fails closed (`M3`, `W31`).
        let mut missing_inst = labels.clone();
        missing_inst.remove("ws.example.org/installation");
        let no_inst_ns = Namespace {
            metadata: ObjectMeta {
                name: Some("stream-alpha".to_owned()),
                labels: Some(missing_inst),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        };
        assert!(parse_metering_stream_namespace(&no_inst_ns, &cfg).is_none());

        // Conflicting kebab + camel usesKernel labels fail closed.
        let mut conflict = labels;
        conflict.insert("ws.example.org/usesKernel".to_owned(), "false".to_owned());
        let bad_ns = Namespace {
            metadata: ObjectMeta {
                name: Some("stream-alpha".to_owned()),
                labels: Some(conflict),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        };
        assert!(parse_metering_stream_namespace(&bad_ns, &cfg).is_none());
    }
}
