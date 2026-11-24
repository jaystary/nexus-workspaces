//! In-cluster controller runtime (`workspace-controller serve`).
//!
//! Feature: WS4a, WS6
//!
//! Coordinates structured JSON stderr logging, direct OpenTelemetry spans (with Mode C graceful
//! degradation), `/healthz` and `/readyz` HTTP probes, namespace-scoped `Lease` leader election,
//! leader-gated background reconciliation loops, and bounded `SIGTERM`/`SIGINT` graceful drain.

use core::future::Future;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use k8s_openapi::jiff::Timestamp;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use workspace_model::LOCAL_OPERATIONAL_TASK_LABEL;
use workspace_model::config::ControllerConfig;
use workspace_model::error::ErrorClass;

use crate::error::ControllerError;
use crate::leader::{KubeLeaseStore, LeaseElector, LeaseStepOutcome, LeaseStore};
use crate::logging::{active_span_id, active_trace_id};
use crate::probes::{ProbeServer, ProbeState};
use crate::telemetry::TelemetryGuard;

/// Backoff interval after a non-retryable RBAC/configuration rejection (`401`/`403`/`422`).
const REJECTED_BACKOFF: Duration = Duration::from_secs(10);

/// Bounded wait for a leader-scoped background loop to stop on leadership loss (*(Vorschlag)*;
/// strictly exceeds the 4 s default per-request timeout in `identity::jwks` / `identity::keycloak`
/// so in-flight requests drain before Lease handoff).
const WORKER_STEPDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Spawns leader-scoped background reconciliation work that stops cleanly when `cancel_rx`
/// transitions to `true` (on leadership loss or `SIGTERM`).
pub trait LeaderWorker: Send + Sync {
    fn spawn_leader_loop(&self, cancel_rx: watch::Receiver<bool>) -> JoinHandle<()>;
}

struct NoopLeaderWorker;

impl LeaderWorker for NoopLeaderWorker {
    fn spawn_leader_loop(&self, _cancel_rx: watch::Receiver<bool>) -> JoinHandle<()> {
        tokio::spawn(async {})
    }
}

struct ActiveWorker {
    cancel_tx: watch::Sender<bool>,
    handle: JoinHandle<()>,
}

async fn stop_active_worker(slot: &mut Option<ActiveWorker>, timeout: Duration) {
    if let Some(mut active) = slot.take() {
        let _ = active.cancel_tx.send(true);
        if tokio::time::timeout(timeout, &mut active.handle)
            .await
            .is_err()
        {
            active.handle.abort();
        }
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

/// Runs `workspace-controller serve` against the ambient Kubernetes cluster (in-cluster or
/// `KUBECONFIG`) until `SIGTERM` or `SIGINT` triggers graceful drain.
pub async fn run_serve_in_cluster(config: ControllerConfig) -> Result<(), ControllerError> {
    // Register signal handlers synchronously BEFORE any network/kube initialization.
    let signal = ShutdownSignal::register();
    let shutdown_fut = signal.wait();
    tokio::pin!(shutdown_fut);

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

    let store = KubeLeaseStore::new(client, config.namespace.as_str());
    // shortcut: `run_serve_in_cluster` wires leader-gated workers (WS5 delivery, WS6 identity via
    // `identity::build_in_cluster_identity_worker`, WS7 lifecycle, WS8 kernel) once the unified
    // installation runtime config fields land in `workspace-model::config::ControllerConfig`.
    run_serve_with_store(config, store, shutdown_fut, None).await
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
    run_serve_with_worker::<S, F, NoopLeaderWorker>(
        config,
        store,
        shutdown_signal,
        bound_addr_tx,
        None,
    )
    .await
}

/// Runs the controller runtime with an optional leader-gated background [`LeaderWorker`] (e.g.,
/// [`crate::identity::IdentityLeaderWorker`]) that starts upon acquiring the Lease and stops
/// cleanly upon leadership loss or `SIGTERM`/`SIGINT` before Lease release.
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
    W: LeaderWorker,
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
    let mut active_worker: Option<ActiveWorker> = None;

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
                if active_worker.is_none()
                    && let Some(ref worker) = leader_worker
                {
                    let (cancel_tx, cancel_rx) = watch::channel(false);
                    let handle = worker.spawn_leader_loop(cancel_rx);
                    active_worker = Some(ActiveWorker { cancel_tx, handle });
                }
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
                if active_worker.is_none()
                    && let Some(ref worker) = leader_worker
                {
                    let (cancel_tx, cancel_rx) = watch::channel(false);
                    let handle = worker.spawn_leader_loop(cancel_rx);
                    active_worker = Some(ActiveWorker { cancel_tx, handle });
                }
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
                    stop_active_worker(&mut active_worker, WORKER_STEPDOWN_TIMEOUT).await;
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
                    stop_active_worker(&mut active_worker, WORKER_STEPDOWN_TIMEOUT).await;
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
                    stop_active_worker(&mut active_worker, WORKER_STEPDOWN_TIMEOUT).await;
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
    // Split the grace budget cleanly so leader worker drain, lease release, probe drain, and OTel
    // flush each get bounded time without starving one another.
    let worker_budget =
        (grace_budget / 4).clamp(Duration::from_millis(250), Duration::from_secs(2));
    let release_budget =
        (grace_budget / 4).clamp(Duration::from_millis(250), Duration::from_secs(3));
    let probe_budget = (grace_budget / 4).clamp(Duration::from_millis(250), Duration::from_secs(2));
    let telemetry_budget =
        (grace_budget / 4).clamp(Duration::from_millis(250), Duration::from_secs(2));

    let drain_result = tokio::time::timeout(grace_budget, async {
        // Stop leader-scoped reconciliation loops BEFORE releasing the Lease to avoid split-brain.
        stop_active_worker(&mut active_worker, worker_budget).await;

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
        tracing::warn!(
            event = "shutdown_grace_exceeded",
            error_code = "shutdown-grace-timeout",
        );
    }

    probe_state.set_alive(false);
    tracing::info!(event = "shutdown_complete");
    Ok(())
}
