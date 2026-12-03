//! In-cluster controller runtime (`workspace-controller serve`).
//!
//! Feature: WS4a, WS5, WS6, WS7, WS8a, WS8b, WS8c, WS-UX-1, WS-COST-6
//!
//! Coordinates structured JSON stderr logging, direct OpenTelemetry spans (with Mode C graceful
//! degradation), `/healthz` and `/readyz` HTTP probes, optional HMAC-authenticated Git webhook /
//! PR Gate HTTP server, namespace-scoped `Lease` leader election, leader-gated background
//! reconcilers (delivery access, identity JWKS/OIDC client binding, virtual `workspace-members`
//! RBAC, lifecycle pod cleanup / detached prune status, `K5` kernel quiesce/resume, and `K3`
//! hourly host-usage metering), and bounded `SIGTERM`/`SIGINT` graceful drain.

use core::future::Future;
use std::env;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use k8s_openapi::jiff::Timestamp;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::config::ControllerConfig;
use workspace_model::domain::DnsLabel;
use workspace_model::error::{ErrorClass, ModelError};

use crate::budget::{
    BudgetConfig, BudgetError, BudgetStatusCache, spawn_kube_budget_reconciler_with_locks,
};
use crate::connect::{
    ConnectConfig, ConnectError, start_kube_connect_server_with_budget_cache, stop_connect_server,
};
use crate::delivery::{DeliveryConfig, DeliveryError, spawn_kube_delivery_reconciler};
use crate::error::ControllerError;
use crate::gate::{
    GitGateRuntimeConfig, PipelineError,
    start_git_gate_webhook_server_with_kernel_watch_leader_and_revocation_hub, stop_webhook_server,
};
use crate::git::{
    ForgejoRevocationError, ForgejoRevocationRuntimeConfig, ForgejoRevocationTriggerHub,
    PreparedForgejoRevocationRuntime,
};
use crate::identity::{
    AuthorityProjectionSource, HttpKernelAuthorityProjectionClient, IdentityError,
    IdentityRuntimeConfig, build_keycloak_identity_prune_checker,
    spawn_kube_identity_reconciler_with_authority_projection,
};
use crate::kernel_transport::{
    HttpKernelTransport, KernelTransportConfig, KernelTransportError, RETIRED_KERNEL_BEARER_ENVS,
};
use crate::leader::{KubeLeaseStore, LeaseElector, LeaseStepOutcome, LeaseStore};
use crate::lifecycle::{
    IdentityPruneCheckFn, LifecycleConfig, LifecycleError,
    spawn_kube_lifecycle_reconciler_with_identity_checker,
};
use crate::logging::{active_span_id, active_trace_id};
use crate::metering::{MeteringConfig, MeteringError, spawn_kube_metering_reconciler_with_probes};
use crate::probes::{ProbeServer, ProbeState};
use crate::quiesce::{
    QuiesceConfig, QuiesceError, StreamQuiesceLocks, spawn_kube_quiesce_reconciler_with_budget_gate,
};
use crate::rbac::{RbacError, VirtualRbacConfig, spawn_kube_virtual_rbac_reconciler};
use crate::telemetry::TelemetryGuard;

/// Factory spawning a leader-scoped background task cancelled when `stop_rx` signals `true`.
pub type LeaderTaskSpawner = Box<dyn Fn(watch::Receiver<bool>) -> JoinHandle<()> + Send + Sync>;

/// Backoff interval after a non-retryable RBAC/configuration rejection (`401`/`403`/`422`).
const REJECTED_BACKOFF: Duration = Duration::from_secs(10);

/// Bounded wait for a leader-scoped background task to acknowledge cancellation before aborting on
/// leadership step-down (*(Vorschlag)*; kept short so Lease-expiry overlap stays tightly bounded;
/// `SIGTERM`/`SIGINT` shutdown uses `task_budget` capped at 3 s).
const WORKER_STEPDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Spawns leader-scoped background reconciliation work that stops on `cancel_rx == true`
/// (within `WORKER_STEPDOWN_TIMEOUT` on step-down or `task_budget` on shutdown).
pub trait LeaderWorker: Send + Sync {
    fn spawn_leader_loop(&self, cancel_rx: watch::Receiver<bool>) -> JoinHandle<()>;
}

/// Adapts any [`LeaderWorker`] (such as [`crate::identity::IdentityLeaderWorker`]) into a
/// composable [`LeaderTaskSpawner`] for [`compose_leader_spawners`].
pub fn leader_spawner_from_worker<W>(worker: W) -> LeaderTaskSpawner
where
    W: LeaderWorker + 'static,
{
    Box::new(move |stop_rx| worker.spawn_leader_loop(stop_rx))
}

/// Composes multiple leader-scoped [`LeaderTaskSpawner`]s into a single supervised
/// [`LeaderTaskSpawner`] whose child tasks start together on leadership acquisition, cancel
/// cleanly together on leadership step-down or `SIGTERM`/`SIGINT`, and abort siblings cleanly
/// without dangling tasks if any child exits unexpectedly while still leader.
///
/// Returns `None` when `spawners` is empty.
#[must_use]
pub fn compose_leader_spawners(spawners: Vec<LeaderTaskSpawner>) -> Option<LeaderTaskSpawner> {
    if spawners.is_empty() {
        return None;
    }
    let spawners = std::sync::Arc::new(spawners);
    Some(Box::new(move |mut stop_rx| {
        let spawners = std::sync::Arc::clone(&spawners);
        tokio::spawn(async move {
            struct AbortHandleOnDrop(JoinHandle<()>);
            impl std::future::Future for AbortHandleOnDrop {
                type Output = Result<(), tokio::task::JoinError>;
                fn poll(
                    mut self: std::pin::Pin<&mut Self>,
                    cx: &mut std::task::Context<'_>,
                ) -> std::task::Poll<Self::Output> {
                    std::pin::Pin::new(&mut self.0).poll(cx)
                }
            }
            impl Drop for AbortHandleOnDrop {
                fn drop(&mut self) {
                    self.0.abort();
                }
            }

            struct AbortAllOnDrop(Vec<tokio::task::AbortHandle>);
            impl AbortAllOnDrop {
                fn abort_all(&self) {
                    for handle in &self.0 {
                        handle.abort();
                    }
                }
            }
            impl Drop for AbortAllOnDrop {
                fn drop(&mut self) {
                    self.abort_all();
                }
            }

            // JoinSet + AbortAllOnDrop + AbortHandleOnDrop-as-Future guarantees every spawned
            // reconciler task is aborted even if a wrapper task is dropped before its first poll,
            // a later spawner closure panics, or the supervisor is cancelled/exits early (`#131`).
            let mut children = tokio::task::JoinSet::new();
            let mut child_abort_handles = AbortAllOnDrop(Vec::with_capacity(spawners.len()));
            for spawner in spawners.iter() {
                let handle = spawner(stop_rx.clone());
                child_abort_handles.0.push(handle.abort_handle());
                children.spawn(AbortHandleOnDrop(handle));
            }

            loop {
                let next_res = tokio::select! {
                    biased;
                    res = children.join_next() => res,
                    changed = stop_rx.changed() => {
                        match changed {
                            Ok(()) => continue,
                            Err(_) => {
                                // `stop_tx` was dropped (forced timeout escalation in
                                // `stop_leader_task`): abort every remaining inner child and await
                                // all wrappers to completion before returning so zero child tasks
                                // remain running across Lease release.
                                child_abort_handles.abort_all();
                                while children.join_next().await.is_some() {}
                                break;
                            }
                        }
                    }
                };
                let Some(res) = next_res else {
                    break;
                };
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) | Err(err) => {
                        tracing::error!(
                            event = "leader_child_task_failed",
                            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            cancelled = err.is_cancelled(),
                            panicked = err.is_panic(),
                        );
                    }
                }
                if !*stop_rx.borrow() {
                    // Unexpected child exit while still leader: abort every sibling inner task
                    // AND await all wrappers to completion before returning so zero siblings
                    // remain running when `ensure_leader_task_started` respawns the leader set on
                    // the next renewal tick (`#131`).
                    tracing::warn!(
                        event = "leader_child_exited_while_leader",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    );
                    child_abort_handles.abort_all();
                    while children.join_next().await.is_some() {}
                    break;
                }
            }
        })
    }))
}

/// Unified parsed subsystem configuration for `workspace-controller serve` spanning all six
/// runtime loops (`WS5` delivery, `WS6` identity, `WS7` RBAC + lifecycle, `WS8a` Git/Gate,
/// `WS8b` kernel quiesce, `WS8c` hourly metering).
///
/// Standalone installations (where `installation.core` is omitted and every Stream declares
/// `usesKernel: false`) require zero kernel configuration: `WS5`, `WS6`, `WS7`, and standalone
/// `WS8a` run cleanly while `WS8b` and `WS8c` remain dormant (`is_standalone() == true`).
#[derive(Clone)]
pub struct ServeSubsystemsConfig {
    pub delivery: Option<DeliveryConfig>,
    pub identity: Option<IdentityRuntimeConfig>,
    pub rbac: Option<VirtualRbacConfig>,
    pub lifecycle: Option<LifecycleConfig>,
    pub git_gate: Option<GitGateRuntimeConfig>,
    pub quiesce: Option<QuiesceConfig>,
    pub metering: Option<MeteringConfig>,
    pub connect: Option<ConnectConfig>,
    pub budget: Option<BudgetConfig>,
    pub forgejo_revocation: Option<ForgejoRevocationRuntimeConfig>,
}

impl ServeSubsystemsConfig {
    /// Parses and validates all optional subsystem configurations from [`ControllerConfig`] and
    /// environment variables, failing closed on any partial or invalid subsystem configuration.
    pub fn from_controller_config_and_env<F>(
        config: &ControllerConfig,
        env_lookup: F,
    ) -> Result<Self, ControllerError>
    where
        F: Fn(&str) -> Option<String>,
    {
        // Reject retired pre-N51a Bearer/auth-mode environment variables unconditionally at
        // startup (for both standalone and kernel-integrated deployments) so no installation can
        // accidentally attempt retired Bearer kernel authentication (`K2`).
        KernelTransportConfig::reject_retired_bearer_envs(&env_lookup).map_err(|err| {
            tracing::error!(
                event = "kernel_auth_config_invalid",
                error_code = err.code(),
                error_class = err.class().as_str(),
                detail = %err,
            );
            match err {
                KernelTransportError::AuthModeConflict => {
                    ControllerError::Model(ModelError::ConfigInvalid {
                        field: "kernelAuth",
                        reason: "kernel Bearer token or non-SPIFFE CA bundle configuration is retired; kernel Client API requires TLS 1.3 SPIFFE X.509-SVID mTLS exclusively (K2)",
                    })
                }
                KernelTransportError::InvalidConfig { field, reason } => {
                    ControllerError::Model(ModelError::ConfigInvalid { field, reason })
                }
                _ => ControllerError::Model(ModelError::ConfigInvalid {
                    field: "kernelAuth",
                    reason: "retired kernel Bearer authentication environment variable is forbidden",
                }),
            }
        })?;

        let delivery = DeliveryConfig::from_controller_config_and_env(config, &env_lookup)
            .map_err(|err| {
                tracing::error!(
                    event = "delivery_config_invalid",
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
                match err {
                    DeliveryError::InvalidConfig { field, reason } => {
                        ControllerError::Model(ModelError::ConfigInvalid { field, reason })
                    }
                    _ => ControllerError::Model(ModelError::ConfigInvalid {
                        field: "delivery",
                        reason: "invalid delivery reconciler configuration",
                    }),
                }
            })?;

        let identity = IdentityRuntimeConfig::from_controller_config_and_env(config, &env_lookup)
            .map_err(|err| {
            tracing::error!(
                event = "identity_config_invalid",
                error_code = err.code(),
                error_class = err.class().as_str(),
                detail = %err,
            );
            match err {
                IdentityError::InvalidConfig { field, reason } => {
                    ControllerError::Model(ModelError::ConfigInvalid { field, reason })
                }
                _ => ControllerError::Model(ModelError::ConfigInvalid {
                    field: "identity",
                    reason: "invalid identity JWKS reconciler configuration",
                }),
            }
        })?;

        let rbac = VirtualRbacConfig::from_controller_config_and_env(config, &env_lookup).map_err(
            |err| {
                tracing::error!(
                    event = "rbac_config_invalid",
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
                match err {
                    RbacError::InvalidConfig { field, reason } => {
                        ControllerError::Model(ModelError::ConfigInvalid { field, reason })
                    }
                    _ => ControllerError::Model(ModelError::ConfigInvalid {
                        field: "rbac",
                        reason: "invalid virtual RBAC reconciler configuration",
                    }),
                }
            },
        )?;

        let lifecycle = LifecycleConfig::from_controller_config_and_env(config, &env_lookup)
            .map_err(|err| {
                tracing::error!(
                    event = "lifecycle_config_invalid",
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
                match err {
                    LifecycleError::InvalidConfig { field, reason } => {
                        ControllerError::Model(ModelError::ConfigInvalid { field, reason })
                    }
                    LifecycleError::GracePeriodOutOfBounds { .. } => {
                        ControllerError::Model(ModelError::ConfigInvalid {
                            field: "podGracePeriodSecs",
                            reason: "must be between 1 and 30 seconds (rule A7, zero force-delete)",
                        })
                    }
                    _ => ControllerError::Model(ModelError::ConfigInvalid {
                        field: "lifecycle",
                        reason: "invalid lifecycle reconciler configuration",
                    }),
                }
            })?;

        let quiesce =
            QuiesceConfig::from_controller_config_and_env(config, &env_lookup).map_err(|err| {
                tracing::error!(
                    event = "quiesce_config_invalid",
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
                match err {
                    QuiesceError::InvalidConfig { field, reason } => {
                        ControllerError::Model(ModelError::ConfigInvalid { field, reason })
                    }
                    _ => ControllerError::Model(ModelError::ConfigInvalid {
                        field: "quiesce",
                        reason: "invalid kernel quiesce reconciler configuration",
                    }),
                }
            })?;

        let metering = MeteringConfig::from_controller_config_and_env(config, &env_lookup)
            .map_err(|err| {
                tracing::error!(
                    event = "metering_config_invalid",
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
                match err {
                    MeteringError::InvalidConfig { field, reason }
                    | MeteringError::UnsupportedTransport { field, reason, .. } => {
                        ControllerError::Model(ModelError::ConfigInvalid { field, reason })
                    }
                    _ => ControllerError::Model(ModelError::ConfigInvalid {
                        field: "metering",
                        reason: "invalid hourly metering reconciler configuration",
                    }),
                }
            })?;

        let git_gate = GitGateRuntimeConfig::from_controller_config_and_env(config, &env_lookup)
            .map_err(|err| {
                tracing::error!(
                    event = "git_gate_config_invalid",
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
                match err {
                    PipelineError::InvalidConfig { field, reason } => {
                        ControllerError::Model(ModelError::ConfigInvalid { field, reason })
                    }
                    _ => ControllerError::Model(ModelError::ConfigInvalid {
                        field: "gitGate",
                        reason: "invalid Git webhook / PR Gate configuration",
                    }),
                }
            })?;

        let connect =
            ConnectConfig::from_controller_config_and_env(config, &env_lookup).map_err(|err| {
                tracing::error!(
                    event = "connect_config_invalid",
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
                match err {
                    ConnectError::InvalidConfig { field, reason } => {
                        ControllerError::Model(ModelError::ConfigInvalid { field, reason })
                    }
                    _ => ControllerError::Model(ModelError::ConfigInvalid {
                        field: "connect",
                        reason: "invalid connect page configuration",
                    }),
                }
            })?;

        let budget =
            BudgetConfig::from_controller_config_and_env(config, &env_lookup).map_err(|err| {
                tracing::error!(
                    event = "budget_config_invalid",
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
                match err {
                    BudgetError::InvalidConfig { field, reason } => {
                        ControllerError::Model(ModelError::ConfigInvalid { field, reason })
                    }
                    _ => ControllerError::Model(ModelError::ConfigInvalid {
                        field: "budget",
                        reason: "invalid budget reconciler configuration",
                    }),
                }
            })?;

        let forgejo_revocation =
            ForgejoRevocationRuntimeConfig::from_env(&env_lookup).map_err(|err| {
                tracing::error!(
                    event = "forgejo_revocation_config_invalid",
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
                match err {
                    ForgejoRevocationError::InvalidConfig { field, reason }
                    | ForgejoRevocationError::InvalidIdentifier { field, reason } => {
                        ControllerError::Model(ModelError::ConfigInvalid { field, reason })
                    }
                    _ => ControllerError::Model(ModelError::ConfigInvalid {
                        field: "forgejoRevocation",
                        reason: "invalid Forgejo leaver revocation reconciler configuration",
                    }),
                }
            })?;

        // Fail closed at startup when Git/Gate kernel mode contradicts WS8b quiesce or WS8c
        // metering kernel settings so mismatched standalone/kernel deployments never silently drop
        // K4 verification or strand PRs in error state.
        if let Some(ref gate) = git_gate {
            let kernel_loops_enabled = quiesce.is_some() || metering.is_some();
            if kernel_loops_enabled && gate.kernel_gate.is_none() {
                return Err(ControllerError::Model(ModelError::ConfigInvalid {
                    field: "kernelApiUrl",
                    reason: "kernel Gate endpoint must be configured when quiesce or metering kernel subsystems are enabled",
                }));
            }
            if gate.kernel_gate.is_some() && quiesce.is_none() {
                return Err(ControllerError::Model(ModelError::ConfigInvalid {
                    field: "quiesceKernelUrl",
                    reason: "WS8b quiesce kernel URL must be configured whenever kernel Gate is enabled so K4 stream-open verification is wired",
                }));
            }
        }

        // Guard (3) (`SPEC.md` §7.2): fail closed at startup whenever any subset of kernel, SPIFFE
        // mTLS, quiesce, or metering env vars is present without a complete kernel subsystem
        // configuration so misconfigured deployments never silently degrade into standalone mode.
        let non_empty = |key: &str| {
            env_lookup(key)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let is_explicit_false =
            |key: &str| non_empty(key).is_some_and(|v| v.eq_ignore_ascii_case("false") || v == "0");

        let standalone = quiesce.is_none()
            && metering.is_none()
            && git_gate.as_ref().is_none_or(|g| g.kernel_gate.is_none());
        if standalone {
            if identity
                .as_ref()
                .is_some_and(|id| id.keycloak().e_auth_sync_enabled)
            {
                return Err(ControllerError::Model(ModelError::ConfigInvalid {
                    field: "eAuthSyncEnabled",
                    reason: "WORKSPACE_CONTROLLER_IDENTITY_E_AUTH_SYNC_ENABLED requires a configured kernel SPIFFE mTLS transport (`installation.core`)",
                }));
            }
            const KERNEL_OR_SPIFFE_ENVS: &[&str] = &[
                "WORKSPACE_CONTROLLER_KERNEL_API_URL",
                "WORKSPACE_CONTROLLER_KERNEL_URL",
                "WORKSPACE_CONTROLLER_KERNEL_AUDIENCE",
                "WORKSPACE_CONTROLLER_IDENTITY_KERNEL_EXCHANGE_SUBJECT",
                "WORKSPACE_CONTROLLER_KERNEL_KEY_LIST_FILE",
                "WORKSPACE_CONTROLLER_KERNEL_TIMEOUT_SECS",
                "WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE",
                "WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE",
                "WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE",
                "WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID",
                "WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID",
                "WORKSPACE_CONTROLLER_GATEWAY_NAMESPACE",
            ];
            if KERNEL_OR_SPIFFE_ENVS.iter().any(|k| non_empty(k).is_some())
                || RETIRED_KERNEL_BEARER_ENVS
                    .iter()
                    .any(|k| env_lookup(k).is_some())
            {
                return Err(ControllerError::Model(ModelError::ConfigInvalid {
                    field: "kernelConfig",
                    reason: "partial kernel or SPIFFE mTLS environment variables are set without a complete kernel subsystem configuration; refusing silent standalone degradation",
                }));
            }
        } else if identity
            .as_ref()
            .is_some_and(|id| id.keycloak().kernel_audience.is_none())
        {
            return Err(ControllerError::Model(ModelError::ConfigInvalid {
                field: "kernelAudience",
                reason: "WORKSPACE_CONTROLLER_KERNEL_AUDIENCE must be configured whenever kernel subsystems and identity reconciliation are both enabled",
            }));
        }

        if quiesce.is_none() && !is_explicit_false("WORKSPACE_CONTROLLER_QUIESCE_ENABLED") {
            const QUIESCE_TUNING_ENVS: &[&str] = &[
                "WORKSPACE_CONTROLLER_QUIESCE_RESYNC_SECS",
                "WORKSPACE_CONTROLLER_QUIESCE_BACKOFF_SECS",
                "WORKSPACE_CONTROLLER_QUIESCE_MAX_BACKOFF_SECS",
            ];
            if QUIESCE_TUNING_ENVS.iter().any(|k| non_empty(k).is_some()) {
                return Err(ControllerError::Model(ModelError::ConfigInvalid {
                    field: "quiesce",
                    reason: "quiesce tuning environment variables are set without WORKSPACE_CONTROLLER_KERNEL_URL or explicit WORKSPACE_CONTROLLER_QUIESCE_ENABLED=false",
                }));
            }
        }

        if metering.is_none() && !is_explicit_false("WORKSPACE_CONTROLLER_METERING_ENABLED") {
            const METERING_TUNING_ENVS: &[&str] = &[
                "WORKSPACE_CONTROLLER_METRICS_QUERY_URL",
                "WORKSPACE_CONTROLLER_METRICS_CA_BUNDLE_FILE",
                "WORKSPACE_CONTROLLER_USAGE_KINDS_JSON",
                "WORKSPACE_CONTROLLER_METERING_POLL_SECS",
                "WORKSPACE_CONTROLLER_METERING_SETTLE_DELAY_SECS",
                "WORKSPACE_CONTROLLER_METERING_BACKFILL_HOURS",
                "WORKSPACE_CONTROLLER_METERING_MAX_PENDING_BUCKETS",
                "WORKSPACE_CONTROLLER_METERING_HTTP_TIMEOUT_SECS",
            ];
            if METERING_TUNING_ENVS.iter().any(|k| non_empty(k).is_some()) {
                return Err(ControllerError::Model(ModelError::ConfigInvalid {
                    field: "metering",
                    reason: "metering configuration or tuning environment variables are set without complete kernel metering settings or explicit WORKSPACE_CONTROLLER_METERING_ENABLED=false",
                }));
            }
        }

        if budget.is_some() && git_gate.is_none() {
            return Err(ControllerError::Model(ModelError::ConfigInvalid {
                field: "budget",
                reason: "budget enforcement requires Git declaration-repo configuration (git_gate)",
            }));
        }

        // In standalone mode (zero kernel/SPIRE configuration), fail closed if a stray
        // WORKSPACE_CONTROLLER_GATEWAY_NAMESPACE is set and align detached prune inspection
        // with standalone RBAC (which omits `spire.spiffe.io/clusterspiffeids`, `httproutes`,
        // and `agentgatewaypolicies`) so Stream deletion is never blocked on absent core CRDs.
        if standalone
            && lifecycle
                .as_ref()
                .is_some_and(|cfg| cfg.gateway_namespace().is_some())
        {
            return Err(ControllerError::Model(ModelError::ConfigInvalid {
                field: "gatewayNamespace",
                reason: "WORKSPACE_CONTROLLER_GATEWAY_NAMESPACE may not be set in standalone mode without kernel configuration",
            }));
        }
        let lifecycle = if standalone {
            lifecycle.map(|cfg| cfg.with_spire_enabled(false))
        } else {
            lifecycle
        };

        Ok(Self {
            delivery,
            identity,
            rbac,
            lifecycle,
            git_gate,
            quiesce,
            metering,
            connect,
            budget,
            forgejo_revocation,
        })
    }

    /// Returns the shared SPIFFE mTLS [`KernelTransportConfig`] when at least one kernel
    /// subsystem (`WS8a`, `WS8b`, or `WS8c`) is configured.
    #[must_use]
    pub fn kernel_transport_config(&self) -> Option<&KernelTransportConfig> {
        self.git_gate
            .as_ref()
            .and_then(|g| g.kernel_gate.as_ref())
            .map(|kg| &kg.kernel_transport)
            .or_else(|| self.quiesce.as_ref().map(QuiesceConfig::kernel_transport))
            .or_else(|| self.metering.as_ref().map(MeteringConfig::kernel_transport))
    }

    /// Returns `true` when zero kernel subsystems (`WS8b`, `WS8c`, or kernel Gate endpoint on
    /// `WS8a`) are configured.
    #[must_use]
    pub fn is_standalone(&self) -> bool {
        self.quiesce.is_none()
            && self.metering.is_none()
            && self
                .git_gate
                .as_ref()
                .is_none_or(|g| g.kernel_gate.is_none())
    }

    /// Returns `true` when at least one leader-scoped reconciler loop is enabled.
    #[must_use]
    pub const fn has_leader_reconcilers(&self) -> bool {
        self.delivery.is_some()
            || self.identity.is_some()
            || self.rbac.is_some()
            || self.lifecycle.is_some()
            || self.quiesce.is_some()
            || self.metering.is_some()
            || self.budget.is_some()
            || self.forgejo_revocation.is_some()
    }

    /// Stable names of enabled runtime subsystems for diagnostics and verification.
    #[must_use]
    pub fn enabled_subsystem_names(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if self.delivery.is_some() {
            names.push("delivery");
        }
        if self.identity.is_some() {
            names.push("identity");
        }
        if self.rbac.is_some() {
            names.push("rbac");
        }
        if self.lifecycle.is_some() {
            names.push("lifecycle");
        }
        if let Some(ref gate) = self.git_gate {
            if gate.kernel_gate.is_some() {
                names.push("git-gate");
            } else {
                names.push("git-check-standalone");
            }
        }
        if self.quiesce.is_some() {
            names.push("quiesce");
        }
        if self.metering.is_some() {
            names.push("metering");
        }
        if self.connect.is_some() {
            names.push("connect");
        }
        if self.budget.is_some() {
            names.push("budget");
        }
        if self.forgejo_revocation.is_some() {
            names.push("forgejo-revocation");
        }
        names
    }
}

/// Pre-registered OS termination signal handle (`SIGTERM` / `SIGINT`).
///
/// Must be constructed synchronously at startup (inside the Tokio runtime) before any I/O so
/// signals arriving during kubeconfig inference, probe binding, or the first Lease call are
/// captured instead of terminating the process with exit 143.
pub struct ShutdownSignal {
    #[cfg(unix)]
    sigterm: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    sigint: Option<tokio::signal::unix::Signal>,
}

impl ShutdownSignal {
    /// Registers OS signal streams synchronously.
    #[must_use]
    pub fn register() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let sigterm = signal(SignalKind::terminate()).ok();
            let sigint = signal(SignalKind::interrupt()).ok();
            Self { sigterm, sigint }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    /// Awaits the first received termination signal (`SIGTERM` or `SIGINT`).
    pub async fn wait(self) {
        #[cfg(unix)]
        {
            match (self.sigterm, self.sigint) {
                (Some(mut term), Some(mut int)) => {
                    tokio::select! {
                        _ = term.recv() => {
                            tracing::info!(event = "signal_received", signal = "SIGTERM");
                        }
                        _ = int.recv() => {
                            tracing::info!(event = "signal_received", signal = "SIGINT");
                        }
                    }
                }
                (Some(mut term), None) => {
                    let _ = term.recv().await;
                    tracing::info!(event = "signal_received", signal = "SIGTERM");
                }
                (None, Some(mut int)) => {
                    let _ = int.recv().await;
                    tracing::info!(event = "signal_received", signal = "SIGINT");
                }
                (None, None) => {
                    let _ = tokio::signal::ctrl_c().await;
                    tracing::info!(event = "signal_received", signal = "CTRL_C");
                }
            }
        }

        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!(event = "signal_received", signal = "CTRL_C");
        }
    }
}

/// Builds the production leader-scoped reconciler spawner for all enabled subsystems in
/// `subsystems` (`WS5` delivery, `WS6` identity, `WS7` RBAC + lifecycle, `WS8b` quiesce, `WS8c`
/// metering), returning both the composed [`LeaderTaskSpawner`] and the ordered names of wired
/// leader loops.
///
/// If a subsystem fails to spawn while still leader, its child exits immediately so the supervisor
/// cancels sibling tasks and retries spawning the full leader set on the next renewal tick.
#[must_use]
pub fn build_in_cluster_leader_spawner(
    client: kube::Client,
    subsystems: &ServeSubsystemsConfig,
) -> (Option<LeaderTaskSpawner>, Vec<&'static str>) {
    build_in_cluster_leader_spawner_with_probes(client, subsystems, None)
}

fn build_identity_authority_projection(
    subsystems: &ServeSubsystemsConfig,
) -> Result<Option<Arc<dyn AuthorityProjectionSource>>, ControllerError> {
    let Some(ref id_cfg) = subsystems.identity else {
        return Ok(None);
    };
    if !id_cfg.keycloak().e_auth_sync_enabled {
        return Ok(None);
    }
    let Some(kcfg) = subsystems.kernel_transport_config() else {
        return Err(ControllerError::Model(ModelError::ConfigInvalid {
            field: "eAuthSyncEnabled",
            reason: "WORKSPACE_CONTROLLER_IDENTITY_E_AUTH_SYNC_ENABLED requires a configured kernel SPIFFE mTLS transport (`installation.core`)",
        }));
    };
    let transport = HttpKernelTransport::from_config(kcfg).map_err(|err| {
        tracing::error!(
            event = "identity_authority_projection_init_failed",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            error_code = err.code(),
            error_class = err.class().as_str(),
            detail = %err,
        );
        ControllerError::RuntimeInitFailed
    })?;
    Ok(Some(Arc::new(HttpKernelAuthorityProjectionClient::new(
        transport,
    ))))
}

/// Builds the production leader-scoped reconciler spawner with optional shared [`ProbeState`] so
/// persistent `WS8c` metering `401` credential configuration errors degrade `/readyz` and update
/// `/metrics` immediately.
#[must_use]
pub fn build_in_cluster_leader_spawner_with_probes(
    client: kube::Client,
    subsystems: &ServeSubsystemsConfig,
    probe_state: Option<ProbeState>,
) -> (Option<LeaderTaskSpawner>, Vec<&'static str>) {
    let prebuilt_revocation = subsystems.forgejo_revocation.clone().and_then(|cfg| {
        match PreparedForgejoRevocationRuntime::build(cfg) {
            Ok(rt) => Some((rt, ForgejoRevocationTriggerHub::new())),
            Err(err) => {
                tracing::error!(
                    event = "forgejo_revocation_spawner_init_failed",
                    task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
                None
            }
        }
    });
    let prebuilt_authority_projection =
        build_identity_authority_projection(subsystems).unwrap_or(None);
    build_in_cluster_leader_spawner_inner(
        client,
        subsystems,
        probe_state,
        None,
        prebuilt_authority_projection,
        BudgetStatusCache::new(),
        prebuilt_revocation,
    )
}

fn build_in_cluster_leader_spawner_inner(
    client: kube::Client,
    subsystems: &ServeSubsystemsConfig,
    probe_state: Option<ProbeState>,
    prebuilt_identity_checker: Option<IdentityPruneCheckFn>,
    prebuilt_authority_projection: Option<Arc<dyn AuthorityProjectionSource>>,
    budget_status_cache: BudgetStatusCache,
    prebuilt_forgejo_revocation: Option<(
        PreparedForgejoRevocationRuntime,
        ForgejoRevocationTriggerHub,
    )>,
) -> (Option<LeaderTaskSpawner>, Vec<&'static str>) {
    let mut spawners: Vec<LeaderTaskSpawner> = Vec::new();
    let mut wired_loops: Vec<&'static str> = Vec::new();

    if let Some(delivery_cfg) = subsystems.delivery.clone() {
        wired_loops.push("delivery");
        let client_for_delivery = client.clone();
        spawners.push(Box::new(move |stop_rx| {
            let client_cloned = client_for_delivery.clone();
            let cfg = delivery_cfg.clone();
            match spawn_kube_delivery_reconciler(client_cloned, cfg, stop_rx) {
                Ok(handle) => handle,
                Err(err) => {
                    tracing::error!(
                        event = "delivery_reconciler_spawn_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                        detail = %err,
                    );
                    tokio::spawn(async {})
                }
            }
        }));
    }

    if let Some(identity_cfg) = subsystems.identity.clone() {
        wired_loops.push("identity");
        let client_for_identity = client.clone();
        let authority_projection = prebuilt_authority_projection;
        spawners.push(Box::new(move |stop_rx| {
            let client_cloned = client_for_identity.clone();
            let cfg = identity_cfg.clone();
            match spawn_kube_identity_reconciler_with_authority_projection(
                client_cloned,
                cfg,
                authority_projection.clone(),
                stop_rx,
            ) {
                Ok(handle) => handle,
                Err(err) => {
                    tracing::error!(
                        event = "identity_reconciler_spawn_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                        detail = %err,
                    );
                    tokio::spawn(async {})
                }
            }
        }));
    }

    if let Some(rbac_cfg) = subsystems.rbac.clone() {
        wired_loops.push("rbac");
        let client_for_rbac = client.clone();
        spawners.push(Box::new(move |stop_rx| {
            spawn_kube_virtual_rbac_reconciler(client_for_rbac.clone(), rbac_cfg.clone(), stop_rx)
        }));
    }

    if let Some(lifecycle_cfg) = subsystems.lifecycle.clone() {
        wired_loops.push("lifecycle");
        let client_for_lifecycle = client.clone();
        let identity_cfg_for_lifecycle = subsystems.identity.clone();
        let prebuilt_checker = prebuilt_identity_checker;
        spawners.push(Box::new(move |stop_rx| {
            let identity_checker = if let Some(checker) = prebuilt_checker.clone() {
                Some(checker)
            } else if let Some(ref identity_cfg) = identity_cfg_for_lifecycle {
                match build_keycloak_identity_prune_checker(identity_cfg) {
                    Ok(checker) => Some(checker),
                    Err(err) => {
                        tracing::error!(
                            event = "lifecycle_identity_prune_checker_init_failed",
                            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            error_code = err.code(),
                            error_class = err.class().as_str(),
                            detail = %err,
                        );
                        return tokio::spawn(async {});
                    }
                }
            } else {
                None
            };
            spawn_kube_lifecycle_reconciler_with_identity_checker(
                client_for_lifecycle.clone(),
                lifecycle_cfg.clone(),
                identity_checker,
                stop_rx,
            )
        }));
    }

    let shared_stream_quiesce_locks =
        (subsystems.quiesce.is_some() && subsystems.budget.is_some()).then(StreamQuiesceLocks::new);

    if let Some(quiesce_cfg) = subsystems.quiesce.clone() {
        wired_loops.push("quiesce");
        let client_for_quiesce = client.clone();
        let budget_enabled = subsystems.budget.is_some();
        let budget_cache_for_quiesce = budget_enabled.then(|| budget_status_cache.clone());
        let locks_for_quiesce = shared_stream_quiesce_locks.clone();
        spawners.push(Box::new(move |stop_rx| {
            let client_cloned = client_for_quiesce.clone();
            let cfg = quiesce_cfg.clone();
            match spawn_kube_quiesce_reconciler_with_budget_gate(
                client_cloned,
                cfg,
                budget_cache_for_quiesce.clone(),
                budget_enabled,
                locks_for_quiesce.clone(),
                stop_rx,
            ) {
                Ok(handle) => handle,
                Err(err) => {
                    tracing::error!(
                        event = "quiesce_reconciler_spawn_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                        detail = %err,
                    );
                    tokio::spawn(async {})
                }
            }
        }));
    }

    if let Some(metering_cfg) = subsystems.metering.clone() {
        wired_loops.push("metering");
        let client_for_metering = client.clone();
        let probes_for_metering = probe_state;
        spawners.push(Box::new(move |stop_rx| {
            let client_cloned = client_for_metering.clone();
            let cfg = metering_cfg.clone();
            match spawn_kube_metering_reconciler_with_probes(
                client_cloned,
                cfg,
                probes_for_metering.clone(),
                stop_rx,
            ) {
                Ok(handle) => handle,
                Err(err) => {
                    tracing::error!(
                        event = "metering_reconciler_spawn_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                        detail = %err,
                    );
                    tokio::spawn(async {})
                }
            }
        }));
    }

    if let (Some(budget_cfg), Some(git_gate_cfg)) =
        (subsystems.budget.clone(), subsystems.git_gate.clone())
    {
        wired_loops.push("budget");
        let client_for_budget = client;
        let quiesce_for_budget = subsystems.quiesce.clone();
        let cache_for_budget = budget_status_cache;
        let locks_for_budget = shared_stream_quiesce_locks;
        spawners.push(Box::new(
            move |stop_rx| match spawn_kube_budget_reconciler_with_locks(
                client_for_budget.clone(),
                budget_cfg.clone(),
                &git_gate_cfg,
                quiesce_for_budget.as_ref(),
                cache_for_budget.clone(),
                locks_for_budget.clone(),
                stop_rx,
            ) {
                Ok(handle) => handle,
                Err(err) => {
                    tracing::error!(
                        event = "budget_reconciler_spawn_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                        detail = %err,
                    );
                    tokio::spawn(async {})
                }
            },
        ));
    }

    if let Some((prepared_revocation, trigger_hub)) = prebuilt_forgejo_revocation {
        wired_loops.push("forgejo-revocation");
        spawners.push(Box::new(move |stop_rx| {
            prepared_revocation.spawn_leader_term(trigger_hub.clone(), stop_rx)
        }));
    }

    (compose_leader_spawners(spawners), wired_loops)
}

/// Runs `workspace-controller serve` against the ambient Kubernetes cluster (in-cluster or
/// `KUBECONFIG`) until `SIGTERM` or `SIGINT` triggers graceful drain.
pub async fn run_serve_in_cluster(config: ControllerConfig) -> Result<(), ControllerError> {
    // Register signal handlers synchronously BEFORE any network/kube initialization.
    let signal = ShutdownSignal::register();
    let shutdown_fut = signal.wait();
    tokio::pin!(shutdown_fut);

    let subsystems =
        ServeSubsystemsConfig::from_controller_config_and_env(&config, |key| env::var(key).ok())?;

    tracing::info!(
        event = "controller_subsystems_configured",
        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        standalone = subsystems.is_standalone(),
        delivery = subsystems.delivery.is_some(),
        identity = subsystems.identity.is_some(),
        rbac = subsystems.rbac.is_some(),
        lifecycle = subsystems.lifecycle.is_some(),
        git_gate = subsystems.git_gate.is_some(),
        git_gate_kernel = subsystems
            .git_gate
            .as_ref()
            .is_some_and(|g| g.kernel_gate.is_some()),
        quiesce = subsystems.quiesce.is_some(),
        metering = subsystems.metering.is_some(),
        budget = subsystems.budget.is_some(),
        forgejo_revocation = subsystems.forgejo_revocation.is_some(),
        connect = subsystems.connect.is_some(),
    );

    let client = tokio::select! {
        biased;
        () = &mut shutdown_fut => {
            tracing::info!(event = "shutdown_during_startup");
            return Ok(());
        }
        res = kube::Client::try_default() => res.map_err(|err| {
            tracing::error!(
                event = "kube_client_init_failed",
                error_code = "kube-config-failed",
                reason = classify_kube_init_error(&err),
            );
            ControllerError::KubernetesConfigFailed
        })?,
    };

    let probe_state = ProbeState::new();
    // Eagerly construct the Keycloak identity prune checker whenever `subsystems.identity` is
    // enabled so misconfigured identity endpoints/CA bundles fail startup closed immediately
    // (even before leader election or the first tombstone PR) and both Gate and the lifecycle
    // reconciler share one singleflight-cached adapter.
    let identity_prune_checker = match subsystems.identity.as_ref() {
        Some(identity_cfg) => Some(build_keycloak_identity_prune_checker(identity_cfg).map_err(
            |err| {
                tracing::error!(
                    event = "identity_prune_checker_init_failed",
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
                ControllerError::RuntimeInitFailed
            },
        )?),
        None => None,
    };
    let kube_prune_context = subsystems
        .lifecycle
        .as_ref()
        .map(|cfg| (client.clone(), cfg.clone()));
    let kernel_watch_context = subsystems
        .lifecycle
        .as_ref()
        .map(|cfg| cfg.delivery_namespace().clone())
        .or_else(|| {
            subsystems
                .delivery
                .as_ref()
                .map(|cfg| cfg.delivery_namespace().clone())
        })
        .or_else(|| {
            env::var("WORKSPACE_CONTROLLER_DELIVERY_NAMESPACE")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .and_then(|v| DnsLabel::parse(&v, "deliveryNamespace").ok())
        })
        .map(|delivery_ns| (client.clone(), delivery_ns));
    if subsystems
        .git_gate
        .as_ref()
        .is_some_and(|g| g.kernel_gate.is_some())
        && kernel_watch_context.is_none()
    {
        tracing::warn!(
            event = "kernel_app_watch_disabled_missing_delivery_namespace",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            "kernel Gate is enabled but delivery.namespace is unavailable; automatic Application/kernel gate-authority-behind recovery watcher is disabled",
        );
    }
    let budget_status_cache = BudgetStatusCache::new();
    let budget_observer_inputs = if subsystems.connect.is_some() {
        subsystems
            .budget
            .as_ref()
            .zip(subsystems.git_gate.as_ref())
            .map(|(b, g)| (b.clone(), g.clone()))
    } else {
        None
    };
    let quiesce_context_for_gate = subsystems.quiesce.clone();
    // Eagerly construct and validate the Forgejo revocation reconciler runtime at startup
    // BEFORE leader election so bad URLs / CA bundles / token providers fail startup closed
    // immediately instead of degrading silently at leadership acquisition (SPEC.md §7.2).
    let prebuilt_forgejo_revocation = match subsystems.forgejo_revocation.as_ref() {
        Some(rev_cfg) => {
            let prepared =
                PreparedForgejoRevocationRuntime::build(rev_cfg.clone()).map_err(|err| {
                    tracing::error!(
                        event = "forgejo_revocation_init_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                        detail = %err,
                    );
                    ControllerError::RuntimeInitFailed
                })?;
            Some((prepared, ForgejoRevocationTriggerHub::new()))
        }
        None => None,
    };
    let revocation_hub_for_webhook = prebuilt_forgejo_revocation
        .as_ref()
        .map(|(_, hub)| hub.clone());

    let prebuilt_authority_projection = build_identity_authority_projection(&subsystems)?;

    let (leader_spawner, _) = build_in_cluster_leader_spawner_inner(
        client.clone(),
        &subsystems,
        Some(probe_state.clone()),
        identity_prune_checker.clone(),
        prebuilt_authority_projection,
        budget_status_cache.clone(),
        prebuilt_forgejo_revocation,
    );
    let budget_observer_handle = match budget_observer_inputs {
        Some((budget_cfg, git_gate_cfg)) => {
            let (stop_tx, stop_rx) = watch::channel(false);
            let probe_for_observer = probe_state.clone();
            let leader_check = Arc::new(move || probe_for_observer.is_leader());
            match crate::budget::spawn_kube_budget_cache_observer(
                client.clone(),
                budget_cfg,
                &git_gate_cfg,
                budget_status_cache.clone(),
                leader_check,
                stop_rx,
            ) {
                Ok(handle) => Some((stop_tx, handle)),
                Err(err) => {
                    tracing::error!(
                        event = "budget_cache_observer_init_failed",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                        detail = %err,
                    );
                    return Err(ControllerError::RuntimeInitFailed);
                }
            }
        }
        None => None,
    };
    let webhook_handle = match subsystems.git_gate {
        Some(cfg) => {
            let (stop_tx, stop_rx) = watch::channel(false);
            let probe_for_watch = probe_state.clone();
            let leader_check = Arc::new(move || probe_for_watch.is_leader());
            let server = start_git_gate_webhook_server_with_kernel_watch_leader_and_revocation_hub(
                cfg,
                kube_prune_context,
                kernel_watch_context,
                Some(leader_check),
                identity_prune_checker,
                quiesce_context_for_gate,
                revocation_hub_for_webhook,
                stop_rx,
            )
            .await
            .map_err(|err| {
                tracing::error!(
                    event = "webhook_server_init_failed",
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
                ControllerError::RuntimeInitFailed
            })?;
            Some((stop_tx, server))
        }
        None => None,
    };

    let connect_handle = match subsystems.connect {
        Some(cfg) => {
            let (stop_tx, stop_rx) = watch::channel(false);
            let server = start_kube_connect_server_with_budget_cache(
                client.clone(),
                cfg,
                budget_status_cache,
                stop_rx,
            )
            .await
            .map_err(|err| {
                tracing::error!(
                    event = "connect_server_init_failed",
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                );
                ControllerError::RuntimeInitFailed
            })?;
            Some((stop_tx, server))
        }
        None => None,
    };

    let webhook_stop_on_signal = webhook_handle.as_ref().map(|(tx, _)| tx.clone());
    let connect_stop_on_signal = connect_handle.as_ref().map(|(tx, _)| tx.clone());
    let budget_observer_stop_on_signal = budget_observer_handle.as_ref().map(|(tx, _)| tx.clone());
    let combined_shutdown = async move {
        shutdown_fut.await;
        if let Some(tx) = budget_observer_stop_on_signal {
            let _ = tx.send(true);
        }
        if let Some(tx) = webhook_stop_on_signal {
            let _ = tx.send(true);
        }
        if let Some(tx) = connect_stop_on_signal {
            let _ = tx.send(true);
        }
    };

    let store = KubeLeaseStore::new(client, config.namespace.as_str());
    let serve_result = run_serve_with_store_leader_and_probes(
        config,
        store,
        combined_shutdown,
        None,
        leader_spawner,
        probe_state,
    )
    .await;
    if let Some((stop_tx, handle)) = budget_observer_handle {
        let _ = stop_tx.send(true);
        if tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .is_err()
        {
            tracing::warn!(
                event = "budget_cache_observer_shutdown_timeout",
                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
            );
        }
    }
    stop_connect_server(connect_handle, Duration::from_secs(2)).await;
    stop_webhook_server(webhook_handle, Duration::from_secs(2)).await;
    serve_result
}

fn classify_kube_init_error(err: &kube::Error) -> &'static str {
    match err {
        kube::Error::InferConfig(_) | kube::Error::InferKubeconfig(_) => "infer-config",
        kube::Error::RustlsTls(_) | kube::Error::TlsRequired => "tls-config",
        kube::Error::ProxyProtocolUnsupported { .. }
        | kube::Error::ProxyProtocolDisabled { .. } => "proxy-config",
        kube::Error::Auth(_) => "auth-config",
        _ => "client-init",
    }
}

/// Runs the controller runtime over an injected [`LeaseStore`] and shutdown trigger.
///
/// If `bound_addr_tx` is provided, the actual probe listener address is sent once bound (used by
/// offline integration tests binding `127.0.0.1:0`).
pub async fn run_serve_with_store<S, F>(
    config: ControllerConfig,
    store: S,
    shutdown_signal: F,
    bound_addr_tx: Option<oneshot::Sender<SocketAddr>>,
) -> Result<(), ControllerError>
where
    S: LeaseStore,
    F: Future<Output = ()>,
{
    run_serve_with_store_and_leader_task(config, store, shutdown_signal, bound_addr_tx, None).await
}

/// Runs the controller runtime with an optional leader-gated background [`LeaderWorker`] (e.g.,
/// [`crate::identity::IdentityLeaderWorker`]) that starts upon acquiring the Lease and is cancelled
/// within the bounded step-down / shutdown drain budget before Lease release.
pub async fn run_serve_with_worker<S, F, W>(
    config: ControllerConfig,
    store: S,
    shutdown_signal: F,
    bound_addr_tx: Option<oneshot::Sender<SocketAddr>>,
    leader_worker: Option<W>,
) -> Result<(), ControllerError>
where
    S: LeaseStore,
    F: Future<Output = ()>,
    W: LeaderWorker + 'static,
{
    let leader_spawner = leader_worker.map(|worker| -> LeaderTaskSpawner {
        Box::new(move |stop_rx| worker.spawn_leader_loop(stop_rx))
    });
    run_serve_with_store_and_leader_task(
        config,
        store,
        shutdown_signal,
        bound_addr_tx,
        leader_spawner,
    )
    .await
}

/// Runs the controller runtime over an injected [`LeaseStore`], shutdown trigger, and optional
/// leader-scoped background task spawner (such as the delivery, identity, RBAC, lifecycle, quiesce,
/// and metering reconcilers).
pub async fn run_serve_with_store_and_leader_task<S, F>(
    config: ControllerConfig,
    store: S,
    shutdown_signal: F,
    bound_addr_tx: Option<oneshot::Sender<SocketAddr>>,
    leader_spawner: Option<LeaderTaskSpawner>,
) -> Result<(), ControllerError>
where
    S: LeaseStore,
    F: Future<Output = ()>,
{
    run_serve_with_store_leader_and_probes(
        config,
        store,
        shutdown_signal,
        bound_addr_tx,
        leader_spawner,
        ProbeState::new(),
    )
    .await
}

/// Runs the controller runtime over an injected [`LeaseStore`], shutdown trigger, optional
/// leader-scoped background task spawner, and shared [`ProbeState`].
pub async fn run_serve_with_store_leader_and_probes<S, F>(
    config: ControllerConfig,
    store: S,
    shutdown_signal: F,
    bound_addr_tx: Option<oneshot::Sender<SocketAddr>>,
    leader_spawner: Option<LeaderTaskSpawner>,
    probe_state: ProbeState,
) -> Result<(), ControllerError>
where
    S: LeaseStore,
    F: Future<Output = ()>,
{
    let telemetry = TelemetryGuard::init(&config);
    let (probe_stop_tx, probe_stop_rx) = watch::channel(false);

    let probe_server =
        ProbeServer::start(config.probe_listen_addr, probe_state.clone(), probe_stop_rx).await?;
    if let Some(tx) = bound_addr_tx {
        let _ = tx.send(probe_server.local_addr());
    }

    let lease_duration_u32 = u32::try_from(config.lease_duration_secs).unwrap_or(15);
    let mut elector = LeaseElector::new(
        config.namespace.as_str(),
        config.lease_name.as_str(),
        config.holder_identity.clone(),
        lease_duration_u32,
    );

    let renew_interval = Duration::from_secs(config.lease_renew_interval_secs);
    let renew_deadline = Duration::from_secs(
        config
            .lease_duration_secs
            .saturating_sub(config.lease_renew_interval_secs)
            .max(1),
    );
    let step_timeout = renew_deadline.min(Duration::from_secs(10));
    let retry_interval = Duration::from_secs(1).min(renew_interval);

    let mut is_leader = false;
    let mut may_still_hold_lease = false;
    let mut had_unclean_drain = false;
    let mut last_renewed_at: Option<Instant> = None;
    let mut active_leader_task: Option<(watch::Sender<bool>, JoinHandle<()>)> = None;

    tracing::info!(
        event = "controller_started",
        namespace = %config.namespace,
        lease_name = %config.lease_name,
        holder_identity = %config.holder_identity,
        otel_export_enabled = telemetry.export_enabled(),
    );

    tokio::pin!(shutdown_signal);

    loop {
        let step_outcome = tokio::select! {
            biased;
            () = &mut shutdown_signal => {
                break;
            }
            timed = tokio::time::timeout(
                step_timeout,
                elector.try_acquire_or_renew(&store, Instant::now(), Timestamp::now),
            ) => {
                match timed {
                    Ok(res) => res,
                    Err(_) => Err(ControllerError::LeaseOperationTimedOut {
                        operation: "acquire_or_renew",
                    }),
                }
            }
        };

        let now_mono = Instant::now();
        let wait_duration = match step_outcome {
            Ok(LeaseStepOutcome::Acquired) => {
                is_leader = true;
                may_still_hold_lease = true;
                last_renewed_at = Some(now_mono);
                if !ensure_leader_task_started(
                    &mut active_leader_task,
                    leader_spawner.as_ref(),
                    &mut had_unclean_drain,
                )
                .await
                {
                    is_leader = false;
                    probe_state.set_ready(false, false);
                    tracing::error!(
                        event = "leader_fenced_after_unclean_drain",
                        namespace = %config.namespace,
                        lease_name = %config.lease_name,
                        error_code = "leader-unclean-drain-fenced",
                    );
                    break;
                }
                probe_state.set_ready(true, true);
                telemetry.in_operation_span(
                    "leader_election.acquired",
                    Some(LOCAL_OPERATIONAL_TASK_LABEL),
                    None,
                    |_cx| {
                        tracing::info!(
                            event = "leader_acquired",
                            namespace = %config.namespace,
                            lease_name = %config.lease_name,
                            holder_identity = %config.holder_identity,
                            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                            trace_id = %active_trace_id(),
                            span_id = %active_span_id(),
                        );
                    },
                );
                renew_interval
            }
            Ok(LeaseStepOutcome::Renewed) => {
                is_leader = true;
                may_still_hold_lease = true;
                last_renewed_at = Some(now_mono);
                if !ensure_leader_task_started(
                    &mut active_leader_task,
                    leader_spawner.as_ref(),
                    &mut had_unclean_drain,
                )
                .await
                {
                    is_leader = false;
                    probe_state.set_ready(false, false);
                    tracing::error!(
                        event = "leader_fenced_after_unclean_drain",
                        namespace = %config.namespace,
                        lease_name = %config.lease_name,
                        error_code = "leader-unclean-drain-fenced",
                    );
                    break;
                }
                probe_state.set_ready(true, true);
                tracing::debug!(
                    event = "leader_renewed",
                    namespace = %config.namespace,
                    lease_name = %config.lease_name,
                );
                renew_interval
            }
            Ok(LeaseStepOutcome::HeldByOther { holder }) => {
                if is_leader {
                    is_leader = false;
                    may_still_hold_lease = false;
                    last_renewed_at = None;
                    probe_state.set_ready(false, false);
                    if !stop_leader_task(&mut active_leader_task, WORKER_STEPDOWN_TIMEOUT).await {
                        had_unclean_drain = true;
                    }
                    // Clear leader-scoped metering auth readiness degradation when stepping down
                    // to standby so RollingUpdate Deployments never deadlock on a standby replica.
                    probe_state.clear_metering_auth_config_error();
                    tracing::warn!(
                        event = "leader_lost",
                        namespace = %config.namespace,
                        lease_name = %config.lease_name,
                        observed_holder = %holder,
                    );
                } else {
                    tracing::debug!(
                        event = "leader_standby",
                        namespace = %config.namespace,
                        lease_name = %config.lease_name,
                        observed_holder = %holder,
                    );
                }
                // Standby replica is healthy and connected to the API server: report ready with
                // `leader: false` only when drain succeeded cleanly (`SF1`).
                if !had_unclean_drain {
                    probe_state.set_ready(true, false);
                }
                renew_interval
            }
            Ok(LeaseStepOutcome::Contended) => {
                if is_leader {
                    is_leader = false;
                    last_renewed_at = None;
                    probe_state.set_ready(false, false);
                    if !stop_leader_task(&mut active_leader_task, WORKER_STEPDOWN_TIMEOUT).await {
                        had_unclean_drain = true;
                    }
                    probe_state.clear_metering_auth_config_error();
                }
                if !had_unclean_drain {
                    probe_state.set_ready(true, false);
                }
                tracing::warn!(
                    event = "leader_contended",
                    namespace = %config.namespace,
                    lease_name = %config.lease_name,
                );
                retry_interval
            }
            Err(err) => {
                let deadline_exceeded = last_renewed_at
                    .is_some_and(|t| now_mono.saturating_duration_since(t) >= renew_deadline);
                if is_leader && (deadline_exceeded || err.class() == ErrorClass::Invalid) {
                    is_leader = false;
                    last_renewed_at = None;
                    probe_state.set_ready(false, false);
                    if !stop_leader_task(&mut active_leader_task, WORKER_STEPDOWN_TIMEOUT).await {
                        had_unclean_drain = true;
                    }
                    probe_state.clear_metering_auth_config_error();
                    tracing::warn!(
                        event = "leader_stepped_down",
                        reason = "renew_deadline_or_rejection",
                        error_code = err.code(),
                    );
                }
                probe_state.set_ready(false, is_leader);
                tracing::error!(
                    event = "leader_election_error",
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    detail = %err,
                    namespace = %config.namespace,
                    lease_name = %config.lease_name,
                );
                if err.class() == ErrorClass::Invalid {
                    REJECTED_BACKOFF
                } else {
                    retry_interval
                }
            }
        };

        if had_unclean_drain {
            probe_state.set_ready(false, false);
            tracing::error!(
                event = "leader_fenced_after_unclean_drain",
                namespace = %config.namespace,
                lease_name = %config.lease_name,
                error_code = "leader-unclean-drain-fenced",
            );
            break;
        }

        tokio::select! {
            biased;
            () = &mut shutdown_signal => {
                break;
            }
            () = tokio::time::sleep(wait_duration) => {}
        }
    }

    tracing::info!(
        event = "shutdown_started",
        was_leader = is_leader,
        may_hold_lease = may_still_hold_lease,
        grace_secs = config.shutdown_grace_secs,
    );

    // Stop signalling ready immediately so kubelet / traffic stops routing during drain.
    probe_state.set_ready(false, false);

    let grace_budget = Duration::from_secs(config.shutdown_grace_secs);
    // Split the grace budget cleanly across leader-task drain, lease release, probe drain, and
    // OTel flush so no phase starves another even when `shutdown_grace_secs` is small.
    let task_budget = (grace_budget / 4).clamp(Duration::from_millis(200), Duration::from_secs(3));
    let release_budget =
        (grace_budget / 4).clamp(Duration::from_millis(200), Duration::from_secs(3));
    let probe_budget = (grace_budget / 4).clamp(Duration::from_millis(200), Duration::from_secs(2));
    let telemetry_budget =
        (grace_budget / 4).clamp(Duration::from_millis(200), Duration::from_secs(2));

    let drain_result = tokio::time::timeout(grace_budget, async {
        // Drain leader-scoped reconcilers BEFORE releasing the Lease so the next leader cannot
        // overlap with an in-flight write. If this or any prior stepdown drain failed uncleanly
        // (`!leader_drained_cleanly || had_unclean_drain`), skip voluntary Lease release and let
        // Lease TTL fence split-brain (`#131`).
        let leader_drained_cleanly =
            stop_leader_task(&mut active_leader_task, task_budget).await && !had_unclean_drain;

        if may_still_hold_lease && !leader_drained_cleanly {
            tracing::warn!(
                event = "leader_release_skipped_unclean_drain",
                namespace = %config.namespace,
                lease_name = %config.lease_name,
                error_code = "leader-drain-timeout",
            );
        } else if may_still_hold_lease {
            let release_result =
                tokio::time::timeout(release_budget, elector.release(&store, Timestamp::now()))
                    .await;
            match release_result {
                Ok(Ok(true)) => {
                    tracing::info!(
                        event = "leader_released",
                        namespace = %config.namespace,
                        lease_name = %config.lease_name,
                    );
                }
                Ok(Ok(false)) => {
                    tracing::info!(
                        event = "leader_release_skipped",
                        namespace = %config.namespace,
                        lease_name = %config.lease_name,
                    );
                }
                Ok(Err(err)) => {
                    tracing::warn!(
                        event = "leader_release_failed",
                        error_code = err.code(),
                        error_class = err.class().as_str(),
                    );
                }
                Err(_) => {
                    tracing::warn!(
                        event = "leader_release_timed_out",
                        error_code = "lease-release-timeout",
                    );
                }
            }
        }

        let _ = probe_stop_tx.send(true);
        probe_server.join(probe_budget).await;
        telemetry.shutdown(telemetry_budget).await;
    })
    .await;

    if drain_result.is_err() {
        let _ = stop_leader_task(&mut active_leader_task, Duration::from_millis(100)).await;
        tracing::warn!(
            event = "shutdown_grace_exceeded",
            error_code = "shutdown-grace-timeout",
        );
    }

    probe_state.set_alive(false);
    tracing::info!(event = "shutdown_complete");
    if had_unclean_drain {
        return Err(ControllerError::LeaderUncleanDrainFenced);
    }
    Ok(())
}

/// Ensures the leader task is running when no unclean drain has occurred. Awaits any finished
/// handle to distinguish a clean early exit (`Ok(())`, safe to respawn) from a supervisor panic
/// (`Err(JoinError)`, sets `*had_unclean_drain = true` and refuses to spawn a second worker set).
async fn ensure_leader_task_started(
    active: &mut Option<(watch::Sender<bool>, JoinHandle<()>)>,
    spawner: Option<&LeaderTaskSpawner>,
    had_unclean_drain: &mut bool,
) -> bool {
    if *had_unclean_drain {
        return false;
    }
    if let Some((_, handle)) = active.as_ref() {
        if !handle.is_finished() {
            return true;
        }
        if let Some((stop_tx, finished_handle)) = active.take() {
            drop(stop_tx);
            match finished_handle.await {
                Ok(()) => {
                    // Clean early termination: self-heal via respawn on renewal.
                    tracing::warn!(
                        event = "leader_task_exited_unexpectedly",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                    );
                }
                Err(_) => {
                    // Supervisor panicked (may have left unjoined inner children): fence this
                    // process so it never spawns a duplicate worker set or voluntarily releases
                    // the Lease before TTL expires (`#131`).
                    *had_unclean_drain = true;
                    tracing::error!(
                        event = "leader_task_panicked",
                        task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        error_code = "leader-supervisor-panic",
                    );
                    return false;
                }
            }
        }
    }
    if let Some(spawn_fn) = spawner {
        let (stop_tx, stop_rx) = watch::channel(false);
        let handle = spawn_fn(stop_rx);
        *active = Some((stop_tx, handle));
    }
    true
}

/// Signals the active leader task to stop and returns `true` iff it drained cleanly (either
/// cooperatively within `budget` or via `stop_tx`-drop child drain within `force_drain_budget`).
/// Returns `false` when forced abort fallback had to cancel the wrapper without awaiting inner
/// child completion, signalling the caller to skip voluntary Lease release (`#131`).
async fn stop_leader_task(
    active: &mut Option<(watch::Sender<bool>, JoinHandle<()>)>,
    budget: Duration,
) -> bool {
    let Some((stop_tx, mut handle)) = active.take() else {
        return true;
    };
    let _ = stop_tx.send(true);
    match tokio::time::timeout(budget, &mut handle).await {
        Ok(Ok(())) => return true,
        Ok(Err(_)) => return false,
        Err(_) => {}
    }
    // Drop `stop_tx` so `compose_leader_spawners` aborts all remaining inner children and
    // awaits their termination before leadership Lease release (`#131`).
    drop(stop_tx);
    let force_drain_budget = Duration::from_millis(200);
    match tokio::time::timeout(force_drain_budget, &mut handle).await {
        Ok(Ok(())) => return true,
        Ok(Err(_)) => return false,
        Err(_) => {}
    }
    handle.abort();
    let _ = handle.await;
    false
}
