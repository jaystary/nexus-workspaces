//! In-cluster controller runtime (`workspace-controller serve`).
//!
//! Feature: WS4a
//!
//! Coordinates structured JSON stderr logging, direct OpenTelemetry spans (with Mode C graceful
//! degradation), `/healthz` and `/readyz` HTTP probes, namespace-scoped `Lease` leader election,
//! and bounded `SIGTERM`/`SIGINT` graceful drain.

use core::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use k8s_openapi::jiff::Timestamp;
use tokio::sync::{oneshot, watch};
use workspace_model::config::ControllerConfig;

use crate::error::ControllerError;
use crate::leader::{KubeLeaseStore, LeaseElector, LeaseStepOutcome, LeaseStore};
use crate::logging::{active_span_id, active_trace_id};
use crate::probes::{ProbeServer, ProbeState};
use crate::telemetry::TelemetryGuard;

/// Bounded timeout for releasing the leader `Lease` during shutdown drain.
const LEASE_RELEASE_TIMEOUT: Duration = Duration::from_secs(3);

/// Bounded timeout for stopping the probe accept loop during shutdown drain.
const PROBE_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Runs `workspace-controller serve` against the ambient Kubernetes cluster (in-cluster or
/// `KUBECONFIG`) until `SIGTERM` or `SIGINT` triggers graceful drain.
pub async fn run_serve_in_cluster(config: ControllerConfig) -> Result<(), ControllerError> {
    let client = kube::Client::try_default().await.map_err(|err| {
        tracing::error!(
            event = "kube_client_init_failed",
            error_code = "kube-config-failed",
            reason = classify_kube_init_error(&err),
        );
        ControllerError::KubernetesConfigFailed
    })?;
    let store = KubeLeaseStore::new(client, config.namespace.as_str());
    run_serve_with_store(config, store, wait_for_termination_signal(), None).await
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
    let telemetry = TelemetryGuard::init(&config);
    let probe_state = ProbeState::new();
    let (probe_stop_tx, probe_stop_rx) = watch::channel(false);

    let probe_server =
        ProbeServer::start(config.probe_listen_addr, probe_state.clone(), probe_stop_rx).await?;
    if let Some(tx) = bound_addr_tx {
        let _ = tx.send(probe_server.local_addr());
    }

    let elector = LeaseElector::new(
        config.namespace.as_str(),
        config.lease_name.as_str(),
        config.holder_identity.clone(),
        config.lease_duration_secs,
    );

    let renew_interval = Duration::from_secs(config.lease_renew_interval_secs);
    let retry_interval = Duration::from_secs(1).min(renew_interval);
    let mut is_leader = false;

    tracing::info!(
        event = "controller_started",
        namespace = %config.namespace,
        lease_name = %config.lease_name,
        holder_identity = %config.holder_identity,
        otel_export_enabled = telemetry.export_enabled(),
    );

    tokio::pin!(shutdown_signal);

    loop {
        let now = Timestamp::now();
        let step_result = elector.try_acquire_or_renew(&store, now).await;

        let wait_duration = match step_result {
            Ok(LeaseStepOutcome::Acquired) => {
                is_leader = true;
                probe_state.set_ready(true, true);
                telemetry.in_operation_span("leader_election.acquired", None, None, |_cx| {
                    tracing::info!(
                        event = "leader_acquired",
                        namespace = %config.namespace,
                        lease_name = %config.lease_name,
                        holder_identity = %config.holder_identity,
                        trace_id = %active_trace_id(),
                        span_id = %active_span_id(),
                    );
                });
                renew_interval
            }
            Ok(LeaseStepOutcome::Renewed) => {
                if !is_leader {
                    is_leader = true;
                    probe_state.set_ready(true, true);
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
                    probe_state.set_ready(false, false);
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
                renew_interval
            }
            Ok(LeaseStepOutcome::Contended) => {
                if is_leader {
                    is_leader = false;
                    probe_state.set_ready(false, false);
                }
                tracing::warn!(
                    event = "leader_contended",
                    namespace = %config.namespace,
                    lease_name = %config.lease_name,
                );
                retry_interval
            }
            Err(err) => {
                if is_leader {
                    is_leader = false;
                    probe_state.set_ready(false, false);
                }
                tracing::error!(
                    event = "leader_election_error",
                    error_code = err.code(),
                    error_class = err.class().as_str(),
                    namespace = %config.namespace,
                    lease_name = %config.lease_name,
                );
                retry_interval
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
        grace_secs = config.shutdown_grace_secs,
    );

    // Stop signalling ready immediately so kubelet / traffic stops routing during drain.
    probe_state.set_ready(false, false);

    let grace_budget = Duration::from_secs(config.shutdown_grace_secs);
    let drain_result = tokio::time::timeout(grace_budget, async {
        if is_leader {
            let release_result = tokio::time::timeout(
                LEASE_RELEASE_TIMEOUT,
                elector.release(&store, Timestamp::now()),
            )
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
        probe_server.join(PROBE_DRAIN_TIMEOUT).await;
        telemetry.shutdown().await;
    })
    .await;

    if drain_result.is_err() {
        tracing::warn!(
            event = "shutdown_grace_exceeded",
            error_code = "shutdown-grace-timeout",
        );
    }

    tracing::info!(event = "shutdown_complete");
    Ok(())
}

async fn wait_for_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let sigterm = signal(SignalKind::terminate());
        let sigint = signal(SignalKind::interrupt());

        match (sigterm, sigint) {
            (Ok(mut term), Ok(mut int)) => {
                tokio::select! {
                    _ = term.recv() => {
                        tracing::info!(event = "signal_received", signal = "SIGTERM");
                    }
                    _ = int.recv() => {
                        tracing::info!(event = "signal_received", signal = "SIGINT");
                    }
                }
            }
            (Ok(mut term), Err(_)) => {
                let _ = term.recv().await;
                tracing::info!(event = "signal_received", signal = "SIGTERM");
            }
            (Err(_), Ok(mut int)) => {
                let _ = int.recv().await;
                tracing::info!(event = "signal_received", signal = "SIGINT");
            }
            (Err(_), Err(_)) => {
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
