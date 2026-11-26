//! Merge/lifecycle `K5` kernel quiesce and resume reconciler (`SPEC.md` §§4.6, 8.1, 8.3 `K5`,
//! 10.2, 12 `W34`).
//!
//! Feature: WS8b
//!
//! Periodically reconciles Stream lifecycles (with optional coalescing trigger notifications via
//! [`QuiesceReconciler::run_with_triggers`]) over a pluggable [`QuiesceStreamSource`] or read-only
//! Kubernetes `stream-*` namespace discovery reading `<labelPrefix>/stream`,
//! `<labelPrefix>/lifecycle`, and `<labelPrefix>/uses-kernel` *(Vorschlag)*, converging kernel
//! quiesce state with bounded exponential backoff:
//! - `usesKernel: false`: ZERO kernel calls (immediately skipped).
//! - `usesKernel: true` & `lifecycle == draining`: calls idempotent `stream_quiesce(factory, stream)`
//!   with bounded exponential backoff until confirmed; once confirmed, periodic resyncs observe via
//!   read-only `stream_open` (avoiding redundant journal writes) and re-assert `stream_quiesce` if
//!   kernel state ever drifts.
//! - `usesKernel: true` & `lifecycle == active`: calls idempotent `stream_resume(factory, stream)`
//!   until confirmed (safe when already resumed; lifts quiesce when waking from `draining`,
//!   `sleeping`, or `detached`); once confirmed, periodic resyncs observe via read-only `stream_open`
//!   and re-assert `stream_resume` if kernel state ever drifts.
//! - `usesKernel: true` & `lifecycle == sleeping | detached`: verifies quiesce remains held via
//!   read-only `stream_open` observation (re-asserting `stream_quiesce` if ever unexpectedly
//!   unquiesced; never calls `stream_resume` and never calls `Stop`).

use core::future::Future;
use core::str::FromStr;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use k8s_openapi::api::core::v1::{Namespace, ResourceQuota};
use kube::Api;
use kube::api::ListParams;
use opentelemetry::trace::{Span, SpanKind, Tracer};
use opentelemetry::{KeyValue, global};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard, mpsc, watch};
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::budgets::BudgetState;
use workspace_model::config::ControllerConfig;
use workspace_model::domain::{DnsLabel, Lifecycle, StreamName};
use workspace_model::quantities::{is_dns_subdomain, is_factory_name};

use crate::budget::{BUDGET_SUSPEND_QUOTA_NAME, BudgetStatusCache};
use crate::kernel_transport::KernelTransportConfig;
use crate::quiesce::client::{
    DEFAULT_KERNEL_TIMEOUT_SECS, KernelQuiesceClient, MAX_KERNEL_TIMEOUT_SECS,
    MIN_KERNEL_TIMEOUT_MS, QuiesceAck, QuiesceAckOperation, QuiesceError, StreamOpenStatus,
    map_config_transport_err,
};

/// Default periodic quiesce resync interval in seconds *(Vorschlag)*.
pub const DEFAULT_QUIESCE_RESYNC_SECS: u64 = 30;

/// Minimum operator-configured env resync interval in seconds *(Vorschlag)*.
pub const MIN_QUIESCE_ENV_RESYNC_SECS: u64 = 5;

/// Maximum permitted resync interval in seconds *(Vorschlag)*.
pub const MAX_QUIESCE_RESYNC_SECS: u64 = 3_600;

/// Default initial exponential retry backoff in seconds *(Vorschlag)*.
pub const DEFAULT_QUIESCE_BACKOFF_SECS: u64 = 2;

/// Default maximum exponential retry backoff in seconds *(Vorschlag)*.
pub const DEFAULT_QUIESCE_MAX_BACKOFF_SECS: u64 = 60;

/// Minimum programmatic resync interval in milliseconds (allows fast deterministic `C` tests).
pub const MIN_QUIESCE_RESYNC_MS: u64 = 10;

/// Minimum programmatic initial retry backoff in milliseconds.
pub const MIN_QUIESCE_BACKOFF_MS: u64 = 5;

/// Maximum permitted retry backoff in seconds *(Vorschlag)*.
pub const MAX_QUIESCE_BACKOFF_SECS: u64 = 600;

/// Maximum shift exponent applied in bounded exponential backoff (`2^16`).
const MAX_BACKOFF_SHIFT: u32 = 16;

/// Universal runtime configuration for the `K5` kernel quiesce/resume reconciler (`W7`).
///
/// Carries zero hardcoded installation, Factory, Stream, or label-prefix names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuiesceConfig {
    installation_name: DnsLabel,
    factory_name: DnsLabel,
    label_prefix: String,
    kernel_transport: KernelTransportConfig,
    resync_interval: Duration,
    initial_backoff: Duration,
    max_backoff: Duration,
}

impl QuiesceConfig {
    /// Constructs and validates a [`QuiesceConfig`] backed by a TLS 1.3 SPIFFE X.509-SVID mTLS
    /// [`KernelTransportConfig`] (`K2`).
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit universal W7 installation and timing parameters without hidden defaults"
    )]
    pub fn new(
        installation_name: DnsLabel,
        factory_name: DnsLabel,
        label_prefix: impl Into<String>,
        kernel_transport: KernelTransportConfig,
        resync_interval: Duration,
        initial_backoff: Duration,
        max_backoff: Duration,
    ) -> Result<Self, QuiesceError> {
        if !is_factory_name(factory_name.as_str()) {
            return Err(QuiesceError::InvalidConfig {
                field: "factory",
                reason: "must be a lowercase DNS label of 1..=30 characters",
            });
        }

        let label_prefix = label_prefix.into();
        if !is_dns_subdomain(&label_prefix) {
            return Err(QuiesceError::InvalidConfig {
                field: "labelPrefix",
                reason: "must be a valid lowercase RFC 1123 DNS subdomain (1..=253 characters)",
            });
        }

        if kernel_transport.timeout < Duration::from_millis(MIN_KERNEL_TIMEOUT_MS)
            || kernel_transport.timeout > Duration::from_secs(MAX_KERNEL_TIMEOUT_SECS)
        {
            return Err(QuiesceError::InvalidConfig {
                field: "kernelTimeout",
                reason: "must be between 50ms and 60s",
            });
        }

        if resync_interval < Duration::from_millis(MIN_QUIESCE_RESYNC_MS)
            || resync_interval > Duration::from_secs(MAX_QUIESCE_RESYNC_SECS)
        {
            return Err(QuiesceError::InvalidConfig {
                field: "resyncInterval",
                reason: "must be between 10ms and 3600s",
            });
        }

        if initial_backoff < Duration::from_millis(MIN_QUIESCE_BACKOFF_MS)
            || initial_backoff > Duration::from_secs(MAX_QUIESCE_BACKOFF_SECS)
        {
            return Err(QuiesceError::InvalidConfig {
                field: "initialBackoff",
                reason: "must be between 5ms and 600s",
            });
        }

        if max_backoff < initial_backoff
            || max_backoff > Duration::from_secs(MAX_QUIESCE_BACKOFF_SECS)
        {
            return Err(QuiesceError::InvalidConfig {
                field: "maxBackoff",
                reason: "must be >= initialBackoff and at most 600s",
            });
        }

        Ok(Self {
            installation_name,
            factory_name,
            label_prefix,
            kernel_transport,
            resync_interval,
            initial_backoff,
            max_backoff,
        })
    }

    /// Loads optional quiesce reconciler configuration from [`ControllerConfig`] and environment
    /// variables mirroring `installation.yaml` (`SPEC.md` §4.2).
    ///
    /// Returns `Ok(None)` when `WORKSPACE_CONTROLLER_KERNEL_URL` is unset (and not explicitly
    /// forced via `WORKSPACE_CONTROLLER_QUIESCE_ENABLED=true`) or when explicitly disabled via
    /// `WORKSPACE_CONTROLLER_QUIESCE_ENABLED=false`. Fails closed on partial or invalid config.
    pub fn from_controller_config_and_env<F>(
        controller: &ControllerConfig,
        env_lookup: F,
    ) -> Result<Option<Self>, QuiesceError>
    where
        F: Fn(&str) -> Option<String>,
    {
        // Reject retired pre-N51a Bearer/auth-mode env vars unconditionally before any early
        // Ok(None) return so direct library callers also fail closed in standalone/disabled mode.
        KernelTransportConfig::reject_retired_bearer_envs(&env_lookup)
            .map_err(map_config_transport_err)?;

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

        let explicit_toggle = match non_empty("WORKSPACE_CONTROLLER_QUIESCE_ENABLED") {
            None => None,
            Some(raw) => match raw.to_ascii_lowercase().as_str() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => {
                    return Err(QuiesceError::InvalidConfig {
                        field: "quiesceEnabled",
                        reason: "must be a boolean (`true` or `false`)",
                    });
                }
            },
        };
        if explicit_toggle == Some(false) {
            return Ok(None);
        }

        let raw_kernel_url = non_empty("WORKSPACE_CONTROLLER_KERNEL_URL");
        if explicit_toggle.is_none() && raw_kernel_url.is_none() {
            return Ok(None);
        }

        let kernel_base_url = raw_kernel_url.ok_or(QuiesceError::InvalidConfig {
            field: "kernelBaseUrl",
            reason: "must be configured via WORKSPACE_CONTROLLER_KERNEL_URL when quiesce reconciliation is enabled",
        })?;

        let installation_name = match controller.installation_name.clone() {
            Some(name) => name,
            None => {
                let raw = non_empty("WORKSPACE_CONTROLLER_INSTALLATION_NAME").ok_or(
                    QuiesceError::InvalidConfig {
                        field: "installationName",
                        reason: "must be configured when quiesce reconciliation is enabled",
                    },
                )?;
                DnsLabel::parse(&raw, "installationName").map_err(|_| {
                    QuiesceError::InvalidConfig {
                        field: "installationName",
                        reason: "must be a valid lowercase RFC 1123 DNS label (1..=63 characters)",
                    }
                })?
            }
        };

        let raw_factory = non_empty("WORKSPACE_CONTROLLER_FACTORY_NAME").ok_or(
            QuiesceError::InvalidConfig {
                field: "factory",
                reason: "must be configured via WORKSPACE_CONTROLLER_FACTORY_NAME when quiesce reconciliation is enabled",
            },
        )?;
        let factory_name =
            DnsLabel::parse(&raw_factory, "factory").map_err(|_| QuiesceError::InvalidConfig {
                field: "factory",
                reason: "must be a lowercase DNS label of 1..=30 characters",
            })?;

        let label_prefix = non_empty("WORKSPACE_CONTROLLER_LABEL_PREFIX").ok_or(
            QuiesceError::InvalidConfig {
                field: "labelPrefix",
                reason: "must be configured via WORKSPACE_CONTROLLER_LABEL_PREFIX when quiesce reconciliation is enabled",
            },
        )?;

        let timeout_secs = match non_empty("WORKSPACE_CONTROLLER_KERNEL_TIMEOUT_SECS") {
            Some(raw) => raw
                .parse::<u64>()
                .map_err(|_| QuiesceError::InvalidConfig {
                    field: "kernelTimeout",
                    reason: "must be an integer between 1 and 60 seconds",
                })?,
            None => DEFAULT_KERNEL_TIMEOUT_SECS,
        };
        if !(1..=MAX_KERNEL_TIMEOUT_SECS).contains(&timeout_secs) {
            return Err(QuiesceError::InvalidConfig {
                field: "kernelTimeout",
                reason: "must be between 1 and 60 seconds",
            });
        }

        let resync_secs = match non_empty("WORKSPACE_CONTROLLER_QUIESCE_RESYNC_SECS") {
            Some(raw) => raw
                .parse::<u64>()
                .map_err(|_| QuiesceError::InvalidConfig {
                    field: "resyncInterval",
                    reason: "must be an integer between 5 and 3600 seconds",
                })?,
            None => DEFAULT_QUIESCE_RESYNC_SECS,
        };
        if !(MIN_QUIESCE_ENV_RESYNC_SECS..=MAX_QUIESCE_RESYNC_SECS).contains(&resync_secs) {
            return Err(QuiesceError::InvalidConfig {
                field: "resyncInterval",
                reason: "must be between 5 and 3600 seconds",
            });
        }

        let backoff_secs = match non_empty("WORKSPACE_CONTROLLER_QUIESCE_BACKOFF_SECS") {
            Some(raw) => raw
                .parse::<u64>()
                .map_err(|_| QuiesceError::InvalidConfig {
                    field: "initialBackoff",
                    reason: "must be an integer between 1 and 60 seconds",
                })?,
            None => DEFAULT_QUIESCE_BACKOFF_SECS,
        };
        if !(1..=60).contains(&backoff_secs) {
            return Err(QuiesceError::InvalidConfig {
                field: "initialBackoff",
                reason: "must be between 1 and 60 seconds",
            });
        }

        let max_backoff_secs = match non_empty("WORKSPACE_CONTROLLER_QUIESCE_MAX_BACKOFF_SECS") {
            Some(raw) => raw
                .parse::<u64>()
                .map_err(|_| QuiesceError::InvalidConfig {
                    field: "maxBackoff",
                    reason: "must be an integer between 1 and 600 seconds",
                })?,
            None => DEFAULT_QUIESCE_MAX_BACKOFF_SECS.max(backoff_secs),
        };
        if max_backoff_secs < backoff_secs || max_backoff_secs > MAX_QUIESCE_BACKOFF_SECS {
            return Err(QuiesceError::InvalidConfig {
                field: "maxBackoff",
                reason: "must be >= initialBackoff and at most 600 seconds",
            });
        }

        let kernel_transport = KernelTransportConfig::from_env_exclusive(
            &kernel_base_url,
            Duration::from_secs(timeout_secs),
            &env_lookup,
        )
        .map_err(map_config_transport_err)?;

        let cfg = Self::new(
            installation_name,
            factory_name,
            label_prefix,
            kernel_transport,
            Duration::from_secs(resync_secs),
            Duration::from_secs(backoff_secs),
            Duration::from_secs(max_backoff_secs),
        )?;
        Ok(Some(cfg))
    }

    /// Installation identifier (`installation.name`).
    #[must_use]
    pub const fn installation_name(&self) -> &DnsLabel {
        &self.installation_name
    }

    /// Factory identifier (`installation.factory`, `D10`).
    #[must_use]
    pub const fn factory_name(&self) -> &DnsLabel {
        &self.factory_name
    }

    /// Configured layer label prefix (`installation.labelPrefix`).
    #[must_use]
    pub fn label_prefix(&self) -> &str {
        &self.label_prefix
    }

    /// Shared TLS 1.3 SPIFFE X.509-SVID mTLS kernel Client API transport configuration (`K2`).
    #[must_use]
    pub const fn kernel_transport(&self) -> &KernelTransportConfig {
        &self.kernel_transport
    }

    /// Normalized kernel Client API base URL.
    #[must_use]
    pub fn kernel_base_url(&self) -> &str {
        &self.kernel_transport.base_url
    }

    /// Per-call kernel request timeout.
    #[must_use]
    pub const fn request_timeout(&self) -> Duration {
        self.kernel_transport.timeout
    }

    /// Periodic resync interval when all Streams are converged.
    #[must_use]
    pub const fn resync_interval(&self) -> Duration {
        self.resync_interval
    }

    /// Initial retry backoff duration after a failed kernel or discovery call.
    #[must_use]
    pub const fn initial_backoff(&self) -> Duration {
        self.initial_backoff
    }

    /// Maximum bounded exponential retry backoff duration.
    #[must_use]
    pub const fn max_backoff(&self) -> Duration {
        self.max_backoff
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

    /// Kernel opt-in label key: `<labelPrefix>/uses-kernel` *(Vorschlag)*.
    #[must_use]
    pub fn uses_kernel_label_key(&self) -> String {
        format!("{}/uses-kernel", self.label_prefix)
    }
}

/// Observed lifecycle state of a declared Stream for `K5` quiesce/resume reconciliation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuiesceStreamSnapshot {
    pub name: StreamName,
    pub namespace: String,
    pub lifecycle: Lifecycle,
    pub uses_kernel: bool,
}

/// Pluggable read-only discovery boundary supplying Stream lifecycle snapshots (`SPEC.md` §5.6).
pub trait QuiesceStreamSource: Send + Sync {
    /// Lists all valid Stream snapshots belonging to this installation in deterministic order.
    fn list_streams(
        &self,
    ) -> impl Future<Output = Result<Vec<QuiesceStreamSnapshot>, QuiesceError>> + Send;

    /// Fetches a single Stream snapshot, or `Ok(None)` if absent, terminating, or invalid.
    fn get_stream(
        &self,
        stream: &StreamName,
    ) -> impl Future<Output = Result<Option<QuiesceStreamSnapshot>, QuiesceError>> + Send;

    /// Returns `true` when `stream` is currently suspended by [`crate::budget::BudgetReconciler`],
    /// preventing automatic `stream_resume` while budget suspension is active (`#148`,
    /// `SPEC.md` §9.8).
    ///
    /// Returns `Err(...)` if suspension status cannot be verified so [`QuiesceReconciler`] fails
    /// closed without issuing `stream_resume`.
    fn is_budget_suspended(
        &self,
        _stream: &StreamName,
    ) -> impl Future<Output = Result<bool, QuiesceError>> + Send {
        async { Ok(false) }
    }
}

/// Production read-only [`QuiesceStreamSource`] watching host `stream-*` [`Namespace`] labels
/// (`<labelPrefix>/stream`, `<labelPrefix>/lifecycle`, `<labelPrefix>/uses-kernel`) and optional
/// budget-suspension state (`BudgetStatusCache` + `ResourceQuota/workspace-budget-suspend`).
#[derive(Clone)]
pub struct KubeQuiesceStreamSource {
    client: kube::Client,
    namespaces: Api<Namespace>,
    config: QuiesceConfig,
    budget_status_cache: Option<BudgetStatusCache>,
    check_budget_suspend_quota: bool,
}

impl KubeQuiesceStreamSource {
    /// Creates a read-only `Namespace`-backed [`QuiesceStreamSource`] without budget gating.
    #[must_use]
    pub fn new(client: kube::Client, config: QuiesceConfig) -> Self {
        Self::with_budget_suspension(client, config, None, false)
    }

    /// Creates a read-only `Namespace`-backed [`QuiesceStreamSource`] that gates `stream_resume`
    /// while `stream` is suspended in `budget_status_cache` or carries host
    /// `ResourceQuota/workspace-budget-suspend` (`#148`, `SPEC.md` §9.8).
    #[must_use]
    pub fn with_budget_suspension(
        client: kube::Client,
        config: QuiesceConfig,
        budget_status_cache: Option<BudgetStatusCache>,
        check_budget_suspend_quota: bool,
    ) -> Self {
        Self {
            namespaces: Api::all(client.clone()),
            client,
            config,
            budget_status_cache,
            check_budget_suspend_quota,
        }
    }
}

impl QuiesceStreamSource for KubeQuiesceStreamSource {
    async fn list_streams(&self) -> Result<Vec<QuiesceStreamSnapshot>, QuiesceError> {
        let selector = self.config.stream_label_key();
        let list = self
            .namespaces
            .list(&ListParams::default().labels(&selector))
            .await
            .map_err(|err| classify_discovery_kube_error("list_stream_namespaces", &err))?;

        let mut snapshots = Vec::new();
        for ns in &list.items {
            if let Some(snap) = parse_quiesce_stream_namespace(&self.config, ns) {
                snapshots.push(snap);
            }
        }
        snapshots.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(snapshots)
    }

    async fn get_stream(
        &self,
        stream: &StreamName,
    ) -> Result<Option<QuiesceStreamSnapshot>, QuiesceError> {
        let ns_name = stream.namespace();
        let maybe_ns = self
            .namespaces
            .get_opt(&ns_name)
            .await
            .map_err(|err| classify_discovery_kube_error("get_stream_namespace", &err))?;

        Ok(maybe_ns
            .as_ref()
            .and_then(|ns| parse_quiesce_stream_namespace(&self.config, ns))
            .filter(|snap| snap.name == *stream))
    }

    async fn is_budget_suspended(&self, stream: &StreamName) -> Result<bool, QuiesceError> {
        if self.check_budget_suspend_quota {
            let quotas: Api<ResourceQuota> =
                Api::namespaced(self.client.clone(), &stream.namespace());
            let maybe_quota = quotas
                .get_opt(BUDGET_SUSPEND_QUOTA_NAME)
                .await
                .map_err(|err| classify_discovery_kube_error("get_budget_suspend_quota", &err))?;
            return Ok(maybe_quota.is_some());
        }
        Ok(self.budget_status_cache.as_ref().is_some_and(|cache| {
            cache
                .get(stream)
                .is_some_and(|card| card.state == BudgetState::Suspended)
        }))
    }
}

/// Parses and validates a host [`Namespace`] into a [`QuiesceStreamSnapshot`], rejecting
/// terminating namespaces, mismatched namespace names, foreign installations (`W31`), or missing
/// / malformed `lifecycle` or `uses-kernel` labels.
#[must_use]
pub fn parse_quiesce_stream_namespace(
    config: &QuiesceConfig,
    ns: &Namespace,
) -> Option<QuiesceStreamSnapshot> {
    if ns.metadata.deletion_timestamp.is_some() {
        return None;
    }

    let labels = ns.metadata.labels.as_ref()?;
    let ns_name = ns.metadata.name.as_deref()?;

    let stream_key = config.stream_label_key();
    let raw_stream = labels.get(&stream_key)?;
    let Ok(stream) = StreamName::parse(raw_stream) else {
        tracing::warn!(
            event = "quiesce_stream_namespace_ignored",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            reason = "invalid_stream_label",
            namespace = ns_name,
        );
        return None;
    };

    let expected_ns = stream.namespace();
    if ns_name != expected_ns {
        tracing::warn!(
            event = "quiesce_stream_namespace_ignored",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            reason = "namespace_name_mismatch",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    }

    // `SPEC.md` §4.4 does not mandate `<labelPrefix>/installation` on every namespace; when
    // present, enforce strict installation isolation (`W31`).
    let inst_key = config.installation_label_key();
    if let Some(found_inst) = labels.get(&inst_key)
        && found_inst != config.installation_name().as_str()
    {
        tracing::warn!(
            event = "quiesce_stream_namespace_ignored",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            reason = "installation_mismatch",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    }

    let lifecycle_key = config.lifecycle_label_key();
    let Some(raw_lifecycle) = labels.get(&lifecycle_key) else {
        tracing::warn!(
            event = "quiesce_stream_namespace_ignored",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            reason = "missing_lifecycle_label",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    };
    let Ok(lifecycle) = Lifecycle::from_str(raw_lifecycle) else {
        tracing::warn!(
            event = "quiesce_stream_namespace_ignored",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            reason = "invalid_lifecycle_label",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    };

    let uses_kernel_key = config.uses_kernel_label_key();
    let Some(raw_uses_kernel) = labels.get(&uses_kernel_key) else {
        tracing::warn!(
            event = "quiesce_stream_namespace_ignored",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            reason = "missing_uses_kernel_label",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    };
    let uses_kernel = match raw_uses_kernel.as_str() {
        "true" => true,
        "false" => false,
        _ => {
            tracing::warn!(
                event = "quiesce_stream_namespace_ignored",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                reason = "invalid_uses_kernel_label",
                namespace = ns_name,
                stream = %stream,
            );
            return None;
        }
    };

    Some(QuiesceStreamSnapshot {
        name: stream,
        namespace: expected_ns,
        lifecycle,
        uses_kernel,
    })
}

fn classify_discovery_kube_error(operation: &'static str, err: &kube::Error) -> QuiesceError {
    match err {
        kube::Error::Api(status) if matches!(status.code, 400 | 401 | 403 | 422) => {
            QuiesceError::DiscoveryRejected {
                operation,
                status_code: status.code,
                reason: status.reason.clone(),
            }
        }
        kube::Error::Api(status) => QuiesceError::DiscoveryUnavailable {
            operation,
            status_code: Some(status.code),
        },
        _ => QuiesceError::DiscoveryUnavailable {
            operation,
            status_code: None,
        },
    }
}

/// Outcome of reconciling kernel quiesce state for a single Stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuiesceStreamOutcome {
    /// Stream has `usesKernel: false`: skipped immediately with zero kernel calls.
    SkippedNonKernel {
        stream: StreamName,
        lifecycle: Lifecycle,
    },
    /// Stream declaration remains `active` (`W6`) while suspended by
    /// [`crate::budget::BudgetReconciler`]: automatic `stream_resume` is suppressed until budget
    /// suspension lifts (`#148`, `SPEC.md` §9.8).
    SkippedBudgetSuspended {
        stream: StreamName,
        lifecycle: Lifecycle,
    },
    /// Confirmed `stream_quiesce(factory, stream)` (`quiesced == true`).
    Quiesced {
        stream: StreamName,
        lifecycle: Lifecycle,
        ack: QuiesceAck,
    },
    /// Confirmed `stream_resume(factory, stream)` (`quiesced == false`).
    Resumed {
        stream: StreamName,
        lifecycle: Lifecycle,
        ack: QuiesceAck,
    },
    /// Observed read-only `stream_open(factory, stream)` confirming quiesce remains held while
    /// `draining`, `sleeping`, or `detached` without emitting redundant journal writes.
    QuiesceHeld {
        stream: StreamName,
        lifecycle: Lifecycle,
        status: StreamOpenStatus,
    },
    /// Observed read-only `stream_open(factory, stream)` confirming Stream remains resumed while
    /// `active` without emitting redundant journal writes.
    ResumeHeld {
        stream: StreamName,
        lifecycle: Lifecycle,
        status: StreamOpenStatus,
    },
    /// Stream namespace is absent or ignored.
    StreamAbsent { stream: StreamName },
}

/// Summary of one full reconciliation pass across all discovered Streams.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuiescePassReport {
    pub outcomes: Vec<QuiesceStreamOutcome>,
    pub errors: Vec<(StreamName, QuiesceError)>,
    pub needs_retry: bool,
}

/// Computes bounded exponential retry backoff: `min(initial * 2^attempt, max)`.
#[must_use]
pub fn compute_exponential_backoff(initial: Duration, max: Duration, attempt: u32) -> Duration {
    let shift = attempt.min(MAX_BACKOFF_SHIFT);
    let factor = 1_u32.checked_shl(shift).unwrap_or(u32::MAX);
    initial.saturating_mul(factor).min(max)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfirmedKernelState {
    Quiesced,
    Resumed,
}

/// Shared per-Stream asynchronous mutex registry serializing `BudgetReconciler` suspend/lift
/// transitions (`apply_suspend_quota` + `stream_quiesce` and `stream_resume` +
/// `delete_suspend_quota`) against `QuiesceReconciler::reconcile_active` (`is_budget_suspended` +
/// `stream_resume`) within a leader process (`#148`, `SPEC.md` §9.8).
#[derive(Debug, Clone, Default)]
pub struct StreamQuiesceLocks {
    locks: Arc<Mutex<BTreeMap<StreamName, Arc<AsyncMutex<()>>>>>,
}

impl StreamQuiesceLocks {
    /// Creates an empty per-Stream lock registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Acquires exclusive access for `stream`'s quiesce/resume transition.
    pub async fn lock_stream(&self, stream: &StreamName) -> OwnedMutexGuard<()> {
        let stream_mutex = {
            let mut map = self
                .locks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(
                map.entry(stream.clone())
                    .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
            )
        };
        stream_mutex.lock_owned().await
    }

    /// Evicts idle entries for Streams no longer present while preserving any mutex currently held
    /// or awaited (`Arc::strong_count > 1`) so concurrent holders are never split across two locks.
    pub fn retain(&self, live: &BTreeSet<StreamName>) {
        let mut map = self
            .locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.retain(|name, mutex| live.contains(name) || Arc::strong_count(mutex) > 1);
    }
}

/// `K5` merge/lifecycle kernel quiesce and resume reconciler (`SPEC.md` §§4.6, 8.1, 8.3 `K5`).
pub struct QuiesceReconciler<S, C> {
    config: QuiesceConfig,
    source: S,
    client: C,
    confirmed: Mutex<BTreeMap<StreamName, ConfirmedKernelState>>,
    stream_locks: Option<StreamQuiesceLocks>,
}

impl<S, C> QuiesceReconciler<S, C>
where
    S: QuiesceStreamSource,
    C: KernelQuiesceClient,
{
    /// Creates a new [`QuiesceReconciler`].
    #[must_use]
    pub const fn new(config: QuiesceConfig, source: S, client: C) -> Self {
        Self {
            config,
            source,
            client,
            confirmed: Mutex::new(BTreeMap::new()),
            stream_locks: None,
        }
    }

    /// Attaches a shared [`StreamQuiesceLocks`] registry to serialize active `stream_resume`
    /// transitions against concurrent [`crate::budget::BudgetReconciler`] suspend/lift operations
    /// (`#148`, `SPEC.md` §9.8).
    #[must_use]
    pub fn with_stream_locks(mut self, stream_locks: StreamQuiesceLocks) -> Self {
        self.stream_locks = Some(stream_locks);
        self
    }

    /// Borrows the validated [`QuiesceConfig`].
    #[must_use]
    pub const fn config(&self) -> &QuiesceConfig {
        &self.config
    }

    fn get_confirmed(&self, stream: &StreamName) -> Option<ConfirmedKernelState> {
        self.confirmed
            .lock()
            .ok()
            .and_then(|guard| guard.get(stream).copied())
    }

    fn set_confirmed(&self, stream: &StreamName, state: ConfirmedKernelState) {
        if let Ok(mut guard) = self.confirmed.lock() {
            guard.insert(stream.clone(), state);
        }
    }

    fn clear_confirmed(&self, stream: &StreamName) {
        if let Ok(mut guard) = self.confirmed.lock() {
            guard.remove(stream);
        }
    }

    fn retain_confirmed(&self, live: &BTreeSet<StreamName>) {
        if let Ok(mut guard) = self.confirmed.lock() {
            guard.retain(|name, _| live.contains(name));
        }
    }

    /// Reconciles kernel quiesce state for a single Stream by name.
    pub async fn reconcile_stream(
        &self,
        stream: &StreamName,
    ) -> Result<QuiesceStreamOutcome, QuiesceError> {
        let Some(snapshot) = self.source.get_stream(stream).await? else {
            self.clear_confirmed(stream);
            return Ok(QuiesceStreamOutcome::StreamAbsent {
                stream: stream.clone(),
            });
        };
        self.reconcile_snapshot(&snapshot).await
    }

    /// Reconciles kernel quiesce state for one discovered [`QuiesceStreamSnapshot`].
    pub async fn reconcile_snapshot(
        &self,
        snapshot: &QuiesceStreamSnapshot,
    ) -> Result<QuiesceStreamOutcome, QuiesceError> {
        let factory = self.config.factory_name().as_str();
        let stream = snapshot.name.as_str();
        let lifecycle = snapshot.lifecycle;

        if !snapshot.uses_kernel {
            self.clear_confirmed(&snapshot.name);
            tracing::debug!(
                event = "quiesce_reconcile_skipped_non_kernel",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                factory = factory,
                stream = stream,
                lifecycle = lifecycle.as_str(),
                action = "skip_non_kernel",
                uses_kernel = false,
            );
            return Ok(QuiesceStreamOutcome::SkippedNonKernel {
                stream: snapshot.name.clone(),
                lifecycle,
            });
        }

        let tracer = global::tracer("workspace-controller");
        let mut span = tracer
            .span_builder("quiesce.reconcile_stream")
            .with_kind(SpanKind::Client)
            .with_attributes(vec![
                KeyValue::new("workspace.task_id", LOCAL_OPERATIONAL_TASK_LABEL),
                KeyValue::new("workspace.factory", factory.to_owned()),
                KeyValue::new("workspace.stream", stream.to_owned()),
                KeyValue::new("workspace.lifecycle", lifecycle.as_str().to_owned()),
            ])
            .start(&tracer);

        let result = match lifecycle {
            Lifecycle::Draining => {
                span.set_attribute(KeyValue::new("workspace.action", "stream_quiesce"));
                self.reconcile_draining(factory, &snapshot.name, lifecycle, &mut span)
                    .await
            }
            Lifecycle::Active => {
                span.set_attribute(KeyValue::new("workspace.action", "stream_resume"));
                self.reconcile_active(factory, &snapshot.name, lifecycle, &mut span)
                    .await
            }
            Lifecycle::Sleeping | Lifecycle::Detached => {
                span.set_attribute(KeyValue::new("workspace.action", "observe_quiesced"));
                self.reconcile_stopped(factory, &snapshot.name, lifecycle, &mut span)
                    .await
            }
        };

        if let Err(ref err) = result {
            span.set_attribute(KeyValue::new("workspace.error_code", err.code()));
            tracing::warn!(
                event = "quiesce_reconcile_stream_failed",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                factory = factory,
                stream = stream,
                lifecycle = lifecycle.as_str(),
                action = action_for_lifecycle(lifecycle),
                error_code = err.code(),
                error_class = err.class().as_str(),
            );
        }

        span.end();
        result
    }

    async fn reconcile_draining<Sp: Span>(
        &self,
        factory: &str,
        stream: &StreamName,
        lifecycle: Lifecycle,
        span: &mut Sp,
    ) -> Result<QuiesceStreamOutcome, QuiesceError> {
        // Once confirmed quiesced in this process, resync passes observe read-only `stream_open`
        // so steady-state polling avoids redundant journal writes while still self-healing if the
        // kernel ever loses quiesce state across a restart.
        if self.get_confirmed(stream) == Some(ConfirmedKernelState::Quiesced) {
            let status = self.observe_stream_open(factory, stream, span).await?;
            if status.quiesced {
                span.set_attribute(KeyValue::new("workspace.action", "observe_quiesced"));
                tracing::info!(
                    event = "quiesce_stream_held",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    factory = factory,
                    stream = stream.as_str(),
                    lifecycle = lifecycle.as_str(),
                    action = "observe_quiesced",
                    quiesced = status.quiesced,
                    runs = status.runs_count(),
                    holds = status.holds_count(),
                    timers = status.timers_count(),
                    seq = status.seq,
                );
                return Ok(QuiesceStreamOutcome::QuiesceHeld {
                    stream: stream.clone(),
                    lifecycle,
                    status,
                });
            }
            self.clear_confirmed(stream);
        }

        let ack = self.client.stream_quiesce(factory, stream.as_str()).await?;
        ack.validate(QuiesceAckOperation::StreamQuiesce)?;
        self.set_confirmed(stream, ConfirmedKernelState::Quiesced);

        span.set_attribute(KeyValue::new("workspace.quiesced", true));
        tracing::info!(
            event = "quiesce_stream_quiesced",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            factory = factory,
            stream = stream.as_str(),
            lifecycle = lifecycle.as_str(),
            action = "stream_quiesce",
            quiesced = true,
            chain = %ack.chain,
            chain_seq = ack.chain_seq,
        );

        Ok(QuiesceStreamOutcome::Quiesced {
            stream: stream.clone(),
            lifecycle,
            ack,
        })
    }

    fn record_budget_suspended_skip<Sp: Span>(
        &self,
        factory: &str,
        stream: &StreamName,
        lifecycle: Lifecycle,
        span: &mut Sp,
    ) -> QuiesceStreamOutcome {
        self.clear_confirmed(stream);
        span.set_attribute(KeyValue::new("workspace.action", "skip_budget_suspended"));
        tracing::info!(
            event = "quiesce_reconcile_skipped_budget_suspended",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            factory = factory,
            stream = stream.as_str(),
            lifecycle = lifecycle.as_str(),
            action = "skip_budget_suspended",
        );
        QuiesceStreamOutcome::SkippedBudgetSuspended {
            stream: stream.clone(),
            lifecycle,
        }
    }

    async fn reconcile_active<Sp: Span>(
        &self,
        factory: &str,
        stream: &StreamName,
        lifecycle: Lifecycle,
        span: &mut Sp,
    ) -> Result<QuiesceStreamOutcome, QuiesceError> {
        // Serialize per-Stream active-resume checks and kernel calls against concurrent
        // `BudgetReconciler` suspend/lift transitions (`#148`, `SPEC.md` §9.8) so a cold-leader
        // or transition-window `stream_resume` can never overtake `apply_suspend_quota` +
        // `stream_quiesce`.
        let _stream_guard = match &self.stream_locks {
            Some(locks) => Some(locks.lock_stream(stream).await),
            None => None,
        };

        // Gate auto-resume while epic budget suspension is active (`#148`, `SPEC.md` §9.8) so a
        // `usesKernel: true` Stream staying `lifecycle: active` (`W6`) never oscillates between
        // `BudgetReconciler::stream_quiesce` and `QuiesceReconciler::stream_resume`.
        if self.source.is_budget_suspended(stream).await? {
            return Ok(self.record_budget_suspended_skip(factory, stream, lifecycle, span));
        }

        // Once confirmed resumed in this process, resync passes observe read-only `stream_open`
        // to avoid redundant journal writes while self-healing if quiesce ever reappears.
        let prev = self.get_confirmed(stream);
        let mut was_quiesced = prev == Some(ConfirmedKernelState::Quiesced);
        if prev == Some(ConfirmedKernelState::Resumed) {
            let status = self.observe_stream_open(factory, stream, span).await?;
            if !status.quiesced {
                span.set_attribute(KeyValue::new("workspace.action", "observe_resumed"));
                tracing::info!(
                    event = "quiesce_stream_resume_held",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    factory = factory,
                    stream = stream.as_str(),
                    lifecycle = lifecycle.as_str(),
                    action = "observe_resumed",
                    quiesced = status.quiesced,
                    runs = status.runs_count(),
                    holds = status.holds_count(),
                    timers = status.timers_count(),
                    seq = status.seq,
                );
                return Ok(QuiesceStreamOutcome::ResumeHeld {
                    stream: stream.clone(),
                    lifecycle,
                    status,
                });
            }
            // Re-check budget suspension after observing `status.quiesced == true`: because
            // `BudgetReconciler::suspend_stream` applies `ResourceQuota/workspace-budget-suspend`
            // strictly before calling `stream_quiesce`, any budget-triggered quiesce observed here
            // is guaranteed visible on this re-check, eliminating the transition-window race.
            if self.source.is_budget_suspended(stream).await? {
                return Ok(self.record_budget_suspended_skip(factory, stream, lifecycle, span));
            }
            was_quiesced = true;
            self.clear_confirmed(stream);
        }

        let ack = self.client.stream_resume(factory, stream.as_str()).await?;
        ack.validate(QuiesceAckOperation::StreamResume)?;
        // Lifting a known-quiesced Stream must append a journal entry (`chain_seq >= 1`); only a
        // cold un-quiesced Stream with an empty journal chain validly returns `chain_seq == 0`.
        if was_quiesced && ack.chain_seq == 0 {
            return Err(QuiesceError::MalformedResponse {
                operation: QuiesceAckOperation::StreamResume.as_str(),
            });
        }
        self.set_confirmed(stream, ConfirmedKernelState::Resumed);

        span.set_attribute(KeyValue::new("workspace.quiesced", false));
        tracing::info!(
            event = "quiesce_stream_resumed",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            factory = factory,
            stream = stream.as_str(),
            lifecycle = lifecycle.as_str(),
            action = "stream_resume",
            quiesced = false,
            chain = %ack.chain,
            chain_seq = ack.chain_seq,
        );

        Ok(QuiesceStreamOutcome::Resumed {
            stream: stream.clone(),
            lifecycle,
            ack,
        })
    }

    async fn reconcile_stopped<Sp: Span>(
        &self,
        factory: &str,
        stream: &StreamName,
        lifecycle: Lifecycle,
        span: &mut Sp,
    ) -> Result<QuiesceStreamOutcome, QuiesceError> {
        // Read-only observation first: never calls `stream_resume` and never calls `Stop`.
        let status = self.observe_stream_open(factory, stream, span).await?;

        if status.quiesced {
            self.set_confirmed(stream, ConfirmedKernelState::Quiesced);
            tracing::info!(
                event = "quiesce_stream_held",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                factory = factory,
                stream = stream.as_str(),
                lifecycle = lifecycle.as_str(),
                action = "observe_quiesced",
                quiesced = status.quiesced,
                runs = status.runs_count(),
                holds = status.holds_count(),
                timers = status.timers_count(),
                seq = status.seq,
            );
            return Ok(QuiesceStreamOutcome::QuiesceHeld {
                stream: stream.clone(),
                lifecycle,
                status,
            });
        }

        // Unexpectedly unquiesced while `sleeping`/`detached`: re-assert quiesce idempotently so
        // no new `Begin` can enter a stopped Stream.
        self.clear_confirmed(stream);
        span.set_attribute(KeyValue::new("workspace.action", "reassert_quiesce"));
        let ack = self.client.stream_quiesce(factory, stream.as_str()).await?;
        ack.validate(QuiesceAckOperation::StreamQuiesce)?;
        self.set_confirmed(stream, ConfirmedKernelState::Quiesced);

        span.set_attribute(KeyValue::new("workspace.quiesced", true));
        tracing::warn!(
            event = "quiesce_stream_reasserted",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            factory = factory,
            stream = stream.as_str(),
            lifecycle = lifecycle.as_str(),
            action = "reassert_quiesce",
            quiesced = true,
            runs = status.runs_count(),
            holds = status.holds_count(),
            timers = status.timers_count(),
            chain = %ack.chain,
            chain_seq = ack.chain_seq,
        );

        Ok(QuiesceStreamOutcome::Quiesced {
            stream: stream.clone(),
            lifecycle,
            ack,
        })
    }

    async fn observe_stream_open<Sp: Span>(
        &self,
        factory: &str,
        stream: &StreamName,
        span: &mut Sp,
    ) -> Result<StreamOpenStatus, QuiesceError> {
        let status = self.client.stream_open(factory, stream.as_str()).await?;

        span.set_attribute(KeyValue::new("workspace.quiesced", status.quiesced));
        span.set_attribute(KeyValue::new(
            "workspace.runs",
            i64::try_from(status.runs_count()).unwrap_or(i64::MAX),
        ));
        span.set_attribute(KeyValue::new(
            "workspace.holds",
            i64::try_from(status.holds_count()).unwrap_or(i64::MAX),
        ));
        span.set_attribute(KeyValue::new(
            "workspace.timers",
            i64::try_from(status.timers_count()).unwrap_or(i64::MAX),
        ));
        Ok(status)
    }

    /// Runs one full reconciliation pass across all Streams discovered from [`QuiesceStreamSource`].
    ///
    /// A failure on one Stream never stops other Streams from converging in the same pass.
    pub async fn reconcile_all(&self) -> Result<QuiescePassReport, QuiesceError> {
        let snapshots = self.source.list_streams().await?;
        let live_names: BTreeSet<StreamName> = snapshots.iter().map(|s| s.name.clone()).collect();
        self.retain_confirmed(&live_names);
        if let Some(ref locks) = self.stream_locks {
            locks.retain(&live_names);
        }

        let mut report = QuiescePassReport::default();

        for snapshot in &snapshots {
            match self.reconcile_snapshot(snapshot).await {
                Ok(outcome) => report.outcomes.push(outcome),
                Err(err) => {
                    report.needs_retry = true;
                    report.errors.push((snapshot.name.clone(), err));
                }
            }
        }

        Ok(report)
    }

    /// Runs the background `K5` quiesce/resume loop until `shutdown_rx` signals `true` or closes.
    pub async fn run(&self, shutdown_rx: watch::Receiver<bool>) {
        let (_unused_tx, rx) = mpsc::channel(1);
        self.run_with_triggers(rx, shutdown_rx).await;
    }

    /// Runs the background `K5` quiesce/resume loop with an optional coalescing trigger channel
    /// (for immediate reconciliation on lifecycle updates) and clean cancellation via `shutdown_rx`.
    ///
    /// Dropping all trigger senders disables the trigger branch cleanly without busy-looping; the
    /// periodic resync and backoff timer continue until `shutdown_rx` signals shutdown.
    pub async fn run_with_triggers(
        &self,
        mut trigger_rx: mpsc::Receiver<()>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let resync = self.config.resync_interval();
        let initial_backoff = self.config.initial_backoff();
        let max_backoff = self.config.max_backoff();
        let mut backoff_attempt: u32 = 0;
        let mut triggers_open = true;

        'reconcile: loop {
            if *shutdown_rx.borrow() {
                break;
            }

            let pass_result = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = self.reconcile_all() => res,
            };

            let next_wait = match pass_result {
                Ok(report) if !report.needs_retry => {
                    backoff_attempt = 0;
                    resync
                }
                Ok(_) => {
                    let wait =
                        compute_exponential_backoff(initial_backoff, max_backoff, backoff_attempt);
                    backoff_attempt = backoff_attempt.saturating_add(1).min(MAX_BACKOFF_SHIFT);
                    wait
                }
                Err(err) => {
                    tracing::error!(
                        event = "quiesce_reconcile_pass_discovery_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        factory = self.config.factory_name().as_str(),
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                    );
                    let wait =
                        compute_exponential_backoff(initial_backoff, max_backoff, backoff_attempt);
                    backoff_attempt = backoff_attempt.saturating_add(1).min(MAX_BACKOFF_SHIFT);
                    wait
                }
            };

            let sleep = tokio::time::sleep(next_wait);
            tokio::pin!(sleep);

            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break 'reconcile;
                        }
                    }
                    maybe_trigger = trigger_rx.recv(), if triggers_open => {
                        match maybe_trigger {
                            Some(()) => {
                                while trigger_rx.try_recv().is_ok() {}
                                break;
                            }
                            None => {
                                // All trigger senders were dropped: disable the trigger arm and
                                // finish waiting out the remaining timer without busy-looping.
                                triggers_open = false;
                            }
                        }
                    }
                    () = &mut sleep => {
                        break;
                    }
                }
            }
        }

        tracing::info!(
            event = "quiesce_reconciler_stopped",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            factory = self.config.factory_name().as_str(),
        );
    }
}

const fn action_for_lifecycle(lifecycle: Lifecycle) -> &'static str {
    match lifecycle {
        Lifecycle::Draining => "stream_quiesce",
        Lifecycle::Active => "stream_resume",
        Lifecycle::Sleeping | Lifecycle::Detached => "observe_quiesced",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::mtls::SpiffeMtlsConfig;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn make_config() -> QuiesceConfig {
        let spiffe = SpiffeMtlsConfig::new(
            PathBuf::from("svid.pem"),
            PathBuf::from("svid.key"),
            PathBuf::from("bundle.pem"),
            "spiffe://trust.example.org/workspace-controller",
            "spiffe://trust.example.org/core/kernel",
        )
        .unwrap();
        let transport = KernelTransportConfig::spiffe_mtls(
            "https://127.0.0.1:18443",
            spiffe,
            Duration::from_secs(2),
        )
        .unwrap();
        QuiesceConfig::new(
            DnsLabel::parse("kestrel-inst", "installationName").unwrap(),
            DnsLabel::parse("kestrel-fac", "factory").unwrap(),
            "ws.kestrel.example",
            transport,
            Duration::from_secs(30),
            Duration::from_millis(50),
            Duration::from_secs(5),
        )
        .unwrap()
    }

    #[test]
    fn exponential_backoff_is_bounded_and_monotonic() {
        let init = Duration::from_millis(100);
        let max = Duration::from_millis(500);
        assert_eq!(
            compute_exponential_backoff(init, max, 0),
            Duration::from_millis(100)
        );
        assert_eq!(
            compute_exponential_backoff(init, max, 1),
            Duration::from_millis(200)
        );
        assert_eq!(
            compute_exponential_backoff(init, max, 2),
            Duration::from_millis(400)
        );
        assert_eq!(
            compute_exponential_backoff(init, max, 3),
            Duration::from_millis(500)
        );
        assert_eq!(
            compute_exponential_backoff(init, max, 100),
            Duration::from_millis(500)
        );
    }

    #[test]
    fn parses_stream_namespace_labels_and_rejects_malformed_or_foreign() {
        let cfg = make_config();
        let make_ns = |name: &str, labels: &[(&str, &str)]| Namespace {
            metadata: ObjectMeta {
                name: Some(name.to_owned()),
                labels: Some(
                    labels
                        .iter()
                        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                        .collect(),
                ),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        };

        let valid = make_ns(
            "stream-harbor",
            &[
                ("ws.kestrel.example/stream", "harbor"),
                ("ws.kestrel.example/installation", "kestrel-inst"),
                ("ws.kestrel.example/lifecycle", "draining"),
                ("ws.kestrel.example/uses-kernel", "true"),
            ],
        );
        let snap = parse_quiesce_stream_namespace(&cfg, &valid).unwrap();
        assert_eq!(snap.name.as_str(), "harbor");
        assert_eq!(snap.lifecycle, Lifecycle::Draining);
        assert!(snap.uses_kernel);

        // Missing uses-kernel label is ignored fail-closed.
        let missing_uk = make_ns(
            "stream-harbor",
            &[
                ("ws.kestrel.example/stream", "harbor"),
                ("ws.kestrel.example/lifecycle", "draining"),
            ],
        );
        assert!(parse_quiesce_stream_namespace(&cfg, &missing_uk).is_none());

        // Foreign installation is ignored (W31).
        let foreign = make_ns(
            "stream-harbor",
            &[
                ("ws.kestrel.example/stream", "harbor"),
                ("ws.kestrel.example/installation", "other-inst"),
                ("ws.kestrel.example/lifecycle", "draining"),
                ("ws.kestrel.example/uses-kernel", "true"),
            ],
        );
        assert!(parse_quiesce_stream_namespace(&cfg, &foreign).is_none());

        // Namespace name mismatch is ignored.
        let wrong_ns = make_ns(
            "stream-other",
            &[
                ("ws.kestrel.example/stream", "harbor"),
                ("ws.kestrel.example/lifecycle", "draining"),
                ("ws.kestrel.example/uses-kernel", "true"),
            ],
        );
        assert!(parse_quiesce_stream_namespace(&cfg, &wrong_ns).is_none());
    }

    #[test]
    fn env_config_loader_is_opt_in_and_fails_closed_on_partial_config() {
        let ctrl = ControllerConfig::from_yaml_and_env(
            Some("namespace: ctrl-ns\nholderIdentity: ctrl-0\ninstallationName: kestrel-inst\n"),
            |_| None,
        )
        .unwrap();

        // Unset -> None.
        assert!(
            QuiesceConfig::from_controller_config_and_env(&ctrl, |_| None)
                .unwrap()
                .is_none()
        );

        // Partial config missing factory -> fails closed.
        let mut partial = BTreeMap::new();
        partial.insert(
            "WORKSPACE_CONTROLLER_KERNEL_URL".to_owned(),
            "http://127.0.0.1:18443".to_owned(),
        );
        assert_eq!(
            QuiesceConfig::from_controller_config_and_env(&ctrl, |k| partial.get(k).cloned())
                .unwrap_err()
                .code(),
            "quiesce-config-invalid"
        );

        // Complete SPIFFE mTLS config succeeds.
        partial.insert(
            "WORKSPACE_CONTROLLER_KERNEL_URL".to_owned(),
            "https://127.0.0.1:18443".to_owned(),
        );
        partial.insert(
            "WORKSPACE_CONTROLLER_FACTORY_NAME".to_owned(),
            "kestrel-fac".to_owned(),
        );
        partial.insert(
            "WORKSPACE_CONTROLLER_LABEL_PREFIX".to_owned(),
            "ws.kestrel.example".to_owned(),
        );
        partial.insert(
            "WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE".to_owned(),
            "svid.pem".to_owned(),
        );
        partial.insert(
            "WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE".to_owned(),
            "svid.key".to_owned(),
        );
        partial.insert(
            "WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE".to_owned(),
            "bundle.pem".to_owned(),
        );
        partial.insert(
            "WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID".to_owned(),
            "spiffe://trust.example.org/workspace-controller".to_owned(),
        );
        partial.insert(
            "WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID".to_owned(),
            "spiffe://trust.example.org/core/kernel".to_owned(),
        );
        let loaded =
            QuiesceConfig::from_controller_config_and_env(&ctrl, |k| partial.get(k).cloned())
                .unwrap()
                .unwrap();
        assert_eq!(loaded.factory_name().as_str(), "kestrel-fac");
        assert_eq!(loaded.kernel_base_url(), "https://127.0.0.1:18443");

        // Retired Bearer/auth-mode env vars fail closed both alongside SPIFFE mTLS and when
        // quiesce is standalone/disabled (`K2` strict SPIFFE-only guard).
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
            let mut mixed = partial.clone();
            mixed.insert(retired_key.to_owned(), retired_val.to_owned());
            assert_eq!(
                QuiesceConfig::from_controller_config_and_env(&ctrl, |k| mixed.get(k).cloned())
                    .unwrap_err()
                    .code(),
                "quiesce-config-invalid",
                "retired env {retired_key}={retired_val:?} must fail closed when quiesce is enabled"
            );

            let mut standalone_retired = BTreeMap::new();
            standalone_retired.insert(retired_key.to_owned(), retired_val.to_owned());
            assert_eq!(
                QuiesceConfig::from_controller_config_and_env(&ctrl, |k| {
                    standalone_retired.get(k).cloned()
                })
                .unwrap_err()
                .code(),
                "quiesce-config-invalid",
                "retired env {retired_key}={retired_val:?} must fail closed even when quiesce is unset"
            );

            standalone_retired.insert(
                "WORKSPACE_CONTROLLER_QUIESCE_ENABLED".to_owned(),
                "false".to_owned(),
            );
            assert_eq!(
                QuiesceConfig::from_controller_config_and_env(&ctrl, |k| {
                    standalone_retired.get(k).cloned()
                })
                .unwrap_err()
                .code(),
                "quiesce-config-invalid",
                "retired env {retired_key}={retired_val:?} must fail closed even when quiesce is explicitly disabled"
            );
        }
    }
}
