//! In-cluster controller runtime (`workspace-controller serve`).
//!
//! Feature: WS4a, WS5, WS6, WS7, WS8a, WS8b, WS8c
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
use std::time::{Duration, Instant};

use k8s_openapi::jiff::Timestamp;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::config::ControllerConfig;
use workspace_model::error::{ErrorClass, ModelError};

use crate::delivery::{DeliveryConfig, DeliveryError, spawn_kube_delivery_reconciler};
use crate::error::ControllerError;
use crate::gate::{
    GitGateRuntimeConfig, PipelineError, start_git_gate_webhook_server, stop_webhook_server,
};
use crate::leader::{KubeLeaseStore, LeaseElector, LeaseStepOutcome, LeaseStore};
use crate::lifecycle::{LifecycleConfig, LifecycleError, spawn_kube_lifecycle_reconciler};
use crate::logging::{active_span_id, active_trace_id};
use crate::metering::{MeteringConfig, MeteringError, spawn_kube_metering_reconciler};
use crate::probes::{ProbeServer, ProbeState};
use crate::quiesce::{QuiesceConfig, QuiesceError, spawn_kube_quiesce_reconciler};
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

/// Runs `workspace-controller serve` against the ambient Kubernetes cluster (in-cluster or
/// `KUBECONFIG`) until `SIGTERM` or `SIGINT` triggers graceful drain.
pub async fn run_serve_in_cluster(config: ControllerConfig) -> Result<(), ControllerError> {
    // Register signal handlers synchronously BEFORE any network/kube initialization.
    let signal = ShutdownSignal::register();
    let shutdown_fut = signal.wait();
    tokio::pin!(shutdown_fut);

    let delivery_config =
        DeliveryConfig::from_controller_config_and_env(&config, |key| env::var(key).ok()).map_err(
            |err| {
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
            },
        )?;

    let rbac_config =
        VirtualRbacConfig::from_controller_config_and_env(&config, |key| env::var(key).ok())
            .map_err(|err| {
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
            })?;

    let lifecycle_config =
        LifecycleConfig::from_controller_config_and_env(&config, |key| env::var(key).ok())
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

    let quiesce_config =
        QuiesceConfig::from_controller_config_and_env(&config, |key| env::var(key).ok()).map_err(
            |err| {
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
            },
        )?;

    let metering_config =
        MeteringConfig::from_controller_config_and_env(&config, |key| env::var(key).ok()).map_err(
            |err| {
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
            },
        )?;

    let git_gate_config =
        GitGateRuntimeConfig::from_controller_config_and_env(&config, |key| env::var(key).ok())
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

    let kube_prune_context = lifecycle_config
        .as_ref()
        .map(|cfg| (client.clone(), cfg.clone()));

    let leader_spawner: Option<LeaderTaskSpawner> = if delivery_config.is_some()
        || rbac_config.is_some()
        || lifecycle_config.is_some()
        || quiesce_config.is_some()
        || metering_config.is_some()
    {
        let client_for_reconcilers = client.clone();
        let spawner: LeaderTaskSpawner = Box::new(move |stop_rx| {
            let client_cloned = client_for_reconcilers.clone();
            let delivery_cfg = delivery_config.clone();
            let rbac_cfg = rbac_config.clone();
            let lifecycle_cfg = lifecycle_config.clone();
            let quiesce_cfg = quiesce_config.clone();
            let metering_cfg = metering_config.clone();
            tokio::spawn(async move {
                struct AbortHandleOnDrop(JoinHandle<()>);
                impl Drop for AbortHandleOnDrop {
                    fn drop(&mut self) {
                        self.0.abort();
                    }
                }

                // JoinSet + AbortHandleOnDrop guarantees every spawned reconciler task is
                // aborted if this supervisor is cancelled on shutdown/step-down or exits early.
                let mut children = tokio::task::JoinSet::new();

                if let Some(cfg) = delivery_cfg {
                    match spawn_kube_delivery_reconciler(
                        client_cloned.clone(),
                        cfg,
                        stop_rx.clone(),
                    ) {
                        Ok(handle) => {
                            children.spawn(async move {
                                let mut guard = AbortHandleOnDrop(handle);
                                (&mut guard.0).await
                            });
                        }
                        Err(err) => {
                            tracing::error!(
                                event = "delivery_reconciler_spawn_failed",
                                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                                error_code = err.code(),
                                error_class = err.class().as_str(),
                                detail = %err,
                            );
                        }
                    }
                }

                if let Some(cfg) = rbac_cfg {
                    let handle = spawn_kube_virtual_rbac_reconciler(
                        client_cloned.clone(),
                        cfg,
                        stop_rx.clone(),
                    );
                    children.spawn(async move {
                        let mut guard = AbortHandleOnDrop(handle);
                        (&mut guard.0).await
                    });
                }

                if let Some(cfg) = lifecycle_cfg {
                    let handle = spawn_kube_lifecycle_reconciler(
                        client_cloned.clone(),
                        cfg,
                        stop_rx.clone(),
                    );
                    children.spawn(async move {
                        let mut guard = AbortHandleOnDrop(handle);
                        (&mut guard.0).await
                    });
                }

                if let Some(cfg) = quiesce_cfg {
                    match spawn_kube_quiesce_reconciler(client_cloned.clone(), cfg, stop_rx.clone())
                    {
                        Ok(handle) => {
                            children.spawn(async move {
                                let mut guard = AbortHandleOnDrop(handle);
                                (&mut guard.0).await
                            });
                        }
                        Err(err) => {
                            tracing::error!(
                                event = "quiesce_reconciler_spawn_failed",
                                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                                error_code = err.code(),
                                error_class = err.class().as_str(),
                                detail = %err,
                            );
                        }
                    }
                }

                if let Some(cfg) = metering_cfg {
                    match spawn_kube_metering_reconciler(client_cloned, cfg, stop_rx.clone()) {
                        Ok(handle) => {
                            children.spawn(async move {
                                let mut guard = AbortHandleOnDrop(handle);
                                (&mut guard.0).await
                            });
                        }
                        Err(err) => {
                            tracing::error!(
                                event = "metering_reconciler_spawn_failed",
                                task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                                error_code = err.code(),
                                error_class = err.class().as_str(),
                                detail = %err,
                            );
                        }
                    }
                }

                while let Some(res) = children.join_next().await {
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
                        // Unexpected child exit while still leader: dropping `children` aborts
                        // siblings cleanly so `ensure_leader_task_started` respawns the full
                        // leader task set on the next renewal tick.
                        tracing::warn!(
                            event = "leader_child_exited_while_leader",
                            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
                        );
                        break;
                    }
                }
            })
        });
        Some(spawner)
    } else {
        None
    };
    let webhook_handle = match git_gate_config {
        Some(cfg) => {
            let (stop_tx, stop_rx) = watch::channel(false);
            let server = start_git_gate_webhook_server(cfg, kube_prune_context, stop_rx)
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

    let webhook_stop_on_signal = webhook_handle.as_ref().map(|(tx, _)| tx.clone());
    let combined_shutdown = async move {
        shutdown_fut.await;
        if let Some(tx) = webhook_stop_on_signal {
            let _ = tx.send(true);
        }
    };

    let store = KubeLeaseStore::new(client, config.namespace.as_str());
    // shortcut: wire `identity::build_in_cluster_identity_worker` into `leader_spawner` once
    // unified identity installation runtime config fields land in `ControllerConfig`.
    let serve_result = run_serve_with_store_and_leader_task(
        config,
        store,
        combined_shutdown,
        None,
        leader_spawner,
    )
    .await;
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
    let telemetry = TelemetryGuard::init(&config);
    let probe_state = ProbeState::new();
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
                probe_state.set_ready(true, true);
                ensure_leader_task_started(&mut active_leader_task, leader_spawner.as_ref());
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
                probe_state.set_ready(true, true);
                ensure_leader_task_started(&mut active_leader_task, leader_spawner.as_ref());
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
                    stop_leader_task(&mut active_leader_task, WORKER_STEPDOWN_TIMEOUT).await;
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
                // `leader: false` so RollingUpdate Deployments complete without deadlocking.
                probe_state.set_ready(true, false);
                renew_interval
            }
            Ok(LeaseStepOutcome::Contended) => {
                if is_leader {
                    is_leader = false;
                    last_renewed_at = None;
                    stop_leader_task(&mut active_leader_task, WORKER_STEPDOWN_TIMEOUT).await;
                }
                probe_state.set_ready(true, false);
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
                    stop_leader_task(&mut active_leader_task, WORKER_STEPDOWN_TIMEOUT).await;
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
        // overlap with an in-flight write.
        stop_leader_task(&mut active_leader_task, task_budget).await;

        if may_still_hold_lease {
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
        stop_leader_task(&mut active_leader_task, Duration::from_millis(100)).await;
        tracing::warn!(
            event = "shutdown_grace_exceeded",
            error_code = "shutdown-grace-timeout",
        );
    }

    probe_state.set_alive(false);
    tracing::info!(event = "shutdown_complete");
    Ok(())
}

fn ensure_leader_task_started(
    active: &mut Option<(watch::Sender<bool>, JoinHandle<()>)>,
    spawner: Option<&LeaderTaskSpawner>,
) {
    if let Some((_, handle)) = active.as_ref() {
        if !handle.is_finished() {
            return;
        }
        // Reap unexpectedly terminated task so leadership renewal self-heals via respawn.
        let _ = active.take();
        tracing::warn!(
            event = "leader_task_exited_unexpectedly",
            task_id = LOCAL_OPERATIONAL_TASK_LABEL,
        );
    }
    if let Some(spawn_fn) = spawner {
        let (stop_tx, stop_rx) = watch::channel(false);
        let handle = spawn_fn(stop_rx);
        *active = Some((stop_tx, handle));
    }
}

async fn stop_leader_task(
    active: &mut Option<(watch::Sender<bool>, JoinHandle<()>)>,
    budget: Duration,
) {
    let Some((stop_tx, mut handle)) = active.take() else {
        return;
    };
    let _ = stop_tx.send(true);
    if tokio::time::timeout(budget, &mut handle).await.is_err() {
        handle.abort();
        let _ = handle.await;
    }
}
