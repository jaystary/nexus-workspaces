//! Kubernetes `coordination.k8s.io/v1` `Lease` leader election (`SPEC.md` section 5.6).
//!
//! Feature: WS4a
//!
//! Strictly namespace-scoped (`Api::<Lease>::namespaced`), using optimistic concurrency via
//! `metadata.resource_version` and monotonic local observation times (`client-go` observed-record
//! model) so wall-clock skew between replicas can cause neither split-brain nor stalled failover.

use core::future::Future;
use std::time::{Duration, Instant};

use k8s_openapi::api::coordination::v1::{Lease, LeaseSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta};
use k8s_openapi::jiff::Timestamp;
use kube::Api;
use kube::api::PostParams;

use crate::error::ControllerError;

/// Failure mode returned by a [`LeaseStore`] operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseStoreError {
    /// Optimistic concurrency conflict (`409 Conflict` or `409 AlreadyExists`).
    Conflict,
    /// Non-retryable API rejection (`401 Unauthorized`, `403 Forbidden`, `422 Invalid`).
    Rejected {
        operation: &'static str,
        status_code: u16,
        reason: String,
    },
    /// Transient API server or transport failure.
    Unavailable {
        operation: &'static str,
        status_code: Option<u16>,
    },
}

impl LeaseStoreError {
    /// Converts a non-conflict store error into a typed [`ControllerError`].
    #[must_use]
    pub fn into_controller_error(self) -> ControllerError {
        match self {
            Self::Conflict => ControllerError::LeaseOperationFailed {
                operation: "conflict",
                status_code: Some(409),
            },
            Self::Rejected {
                operation,
                status_code,
                reason,
            } => ControllerError::LeaseOperationRejected {
                operation,
                status_code,
                reason,
            },
            Self::Unavailable {
                operation,
                status_code,
            } => ControllerError::LeaseOperationFailed {
                operation,
                status_code,
            },
        }
    }
}

/// Abstract persistence boundary for Kubernetes `Lease` objects.
pub trait LeaseStore: Send + Sync {
    /// Reads the named `Lease` if it exists (`None` on `404 Not Found`).
    fn get_lease(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Option<Lease>, LeaseStoreError>> + Send;

    /// Creates a new `Lease` object.
    fn create_lease(
        &self,
        lease: &Lease,
    ) -> impl Future<Output = Result<Lease, LeaseStoreError>> + Send;

    /// Replaces an existing `Lease` object, preserving `metadata.resource_version` for CAS.
    fn replace_lease(
        &self,
        name: &str,
        lease: &Lease,
    ) -> impl Future<Output = Result<Lease, LeaseStoreError>> + Send;
}

/// Production [`LeaseStore`] backed by `kube::Api<Lease>` in a single namespace.
#[derive(Clone)]
pub struct KubeLeaseStore {
    api: Api<Lease>,
}

impl KubeLeaseStore {
    /// Creates a namespace-scoped `Lease` store.
    #[must_use]
    pub fn new(client: kube::Client, namespace: &str) -> Self {
        Self {
            api: Api::namespaced(client, namespace),
        }
    }
}

impl LeaseStore for KubeLeaseStore {
    async fn get_lease(&self, name: &str) -> Result<Option<Lease>, LeaseStoreError> {
        self.api
            .get_opt(name)
            .await
            .map_err(|err| classify_kube_error("get", &err))
    }

    async fn create_lease(&self, lease: &Lease) -> Result<Lease, LeaseStoreError> {
        self.api
            .create(&PostParams::default(), lease)
            .await
            .map_err(|err| classify_kube_error("create", &err))
    }

    async fn replace_lease(&self, name: &str, lease: &Lease) -> Result<Lease, LeaseStoreError> {
        self.api
            .replace(name, &PostParams::default(), lease)
            .await
            .map_err(|err| classify_kube_error("replace", &err))
    }
}

fn classify_kube_error(operation: &'static str, err: &kube::Error) -> LeaseStoreError {
    if let kube::Error::Api(status) = err {
        if status.is_conflict() || status.is_already_exists() {
            return LeaseStoreError::Conflict;
        }
        if status.is_forbidden() || status.is_invalid() || status.code == 401 {
            return LeaseStoreError::Rejected {
                operation,
                status_code: status.code,
                reason: status.reason.clone(),
            };
        }
        return LeaseStoreError::Unavailable {
            operation,
            status_code: Some(status.code),
        };
    }
    LeaseStoreError::Unavailable {
        operation,
        status_code: None,
    }
}

/// Outcome of a single leader election acquire/renew step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseStepOutcome {
    /// This instance newly acquired the Lease.
    Acquired,
    /// This instance successfully renewed a Lease it already held.
    Renewed,
    /// Another replica currently holds a non-expired Lease.
    HeldByOther { holder: String },
    /// A concurrent `409 Conflict` / `AlreadyExists` occurred; retry on the next tick.
    Contended,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ObservedLeaseKey {
    holder: String,
    renew_time: Option<Timestamp>,
    acquire_time: Option<Timestamp>,
    lease_duration_secs: Option<i32>,
    lease_transitions: Option<i32>,
}

#[derive(Debug, Clone)]
struct ObservedLease {
    key: ObservedLeaseKey,
    observed_at: Instant,
}

/// Deterministic, clock-skew-safe `Lease` leader elector operating over a [`LeaseStore`].
#[derive(Debug, Clone)]
pub struct LeaseElector {
    namespace: String,
    lease_name: String,
    holder_identity: String,
    lease_duration_secs: i32,
    observed: Option<ObservedLease>,
}

impl LeaseElector {
    /// Creates a new [`LeaseElector`] for `namespace/lease_name` and `holder_identity`.
    ///
    /// `lease_duration_secs` is validated to fit inside Kubernetes's `i32` field (`>= 3`).
    #[must_use]
    pub fn new(
        namespace: impl Into<String>,
        lease_name: impl Into<String>,
        holder_identity: impl Into<String>,
        lease_duration_secs: u32,
    ) -> Self {
        let clamped_duration = i32::try_from(lease_duration_secs)
            .unwrap_or(i32::MAX)
            .max(3);
        Self {
            namespace: namespace.into(),
            lease_name: lease_name.into(),
            holder_identity: holder_identity.into(),
            lease_duration_secs: clamped_duration,
            observed: None,
        }
    }

    /// Attempts to acquire or renew the `Lease`.
    ///
    /// `mono_now` is the local monotonic clock used for expiry measurement (immune to wall-clock
    /// skew across nodes). `wall_clock` is sampled only after reading the Lease so write
    /// timestamps (`acquireTime`/`renewTime`) never lag behind a slow GET.
    pub async fn try_acquire_or_renew<S, W>(
        &mut self,
        store: &S,
        mono_now: Instant,
        wall_clock: W,
    ) -> Result<LeaseStepOutcome, ControllerError>
    where
        S: LeaseStore,
        W: Fn() -> Timestamp,
    {
        let existing = match store.get_lease(&self.lease_name).await {
            Ok(lease) => lease,
            Err(LeaseStoreError::Conflict) => return Ok(LeaseStepOutcome::Contended),
            Err(err) => return Err(err.into_controller_error()),
        };

        match existing {
            None => {
                let write_now = wall_clock();
                let fresh = self.build_new_lease(write_now);
                match store.create_lease(&fresh).await {
                    Ok(_) => {
                        self.observed = None;
                        Ok(LeaseStepOutcome::Acquired)
                    }
                    Err(LeaseStoreError::Conflict) => Ok(LeaseStepOutcome::Contended),
                    Err(err) => Err(err.into_controller_error()),
                }
            }
            Some(mut lease) => {
                let spec = lease.spec.get_or_insert_with(LeaseSpec::default);
                let current_holder = spec
                    .holder_identity
                    .as_deref()
                    .filter(|holder| !holder.is_empty())
                    .map(str::to_owned);

                match current_holder {
                    // Explicit release (empty holder_identity) -> take over immediately.
                    None => self.take_over(store, &mut lease, wall_clock()).await,
                    Some(ref holder) if holder == &self.holder_identity => {
                        let write_now = wall_clock();
                        spec.renew_time = Some(MicroTime(write_now));
                        spec.lease_duration_seconds = Some(self.lease_duration_secs);
                        match store.replace_lease(&self.lease_name, &lease).await {
                            Ok(_) => {
                                self.observed = None;
                                Ok(LeaseStepOutcome::Renewed)
                            }
                            Err(LeaseStoreError::Conflict) => Ok(LeaseStepOutcome::Contended),
                            Err(err) => Err(err.into_controller_error()),
                        }
                    }
                    Some(holder) => {
                        let key = ObservedLeaseKey {
                            holder: holder.clone(),
                            renew_time: spec.renew_time.as_ref().map(|t| t.0),
                            acquire_time: spec.acquire_time.as_ref().map(|t| t.0),
                            lease_duration_secs: spec.lease_duration_seconds,
                            lease_transitions: spec.lease_transitions,
                        };
                        let effective_ttl_secs = spec
                            .lease_duration_seconds
                            .filter(|&d| d > 0)
                            .unwrap_or(self.lease_duration_secs);
                        let effective_ttl =
                            Duration::from_secs(u64::try_from(effective_ttl_secs).unwrap_or(15));

                        let expired = match &self.observed {
                            Some(obs) if obs.key == key => {
                                mono_now.saturating_duration_since(obs.observed_at) >= effective_ttl
                            }
                            _ => {
                                self.observed = Some(ObservedLease {
                                    key,
                                    observed_at: mono_now,
                                });
                                false
                            }
                        };

                        if expired {
                            self.take_over(store, &mut lease, wall_clock()).await
                        } else {
                            Ok(LeaseStepOutcome::HeldByOther { holder })
                        }
                    }
                }
            }
        }
    }

    async fn take_over<S: LeaseStore>(
        &mut self,
        store: &S,
        lease: &mut Lease,
        write_now: Timestamp,
    ) -> Result<LeaseStepOutcome, ControllerError> {
        let spec = lease.spec.get_or_insert_with(LeaseSpec::default);
        let prev_transitions = spec.lease_transitions.unwrap_or(0);
        spec.holder_identity = Some(self.holder_identity.clone());
        spec.acquire_time = Some(MicroTime(write_now));
        spec.renew_time = Some(MicroTime(write_now));
        spec.lease_duration_seconds = Some(self.lease_duration_secs);
        spec.lease_transitions = Some(prev_transitions.saturating_add(1));

        match store.replace_lease(&self.lease_name, lease).await {
            Ok(_) => {
                self.observed = None;
                Ok(LeaseStepOutcome::Acquired)
            }
            Err(LeaseStoreError::Conflict) => Ok(LeaseStepOutcome::Contended),
            Err(err) => Err(err.into_controller_error()),
        }
    }

    /// Best-effort release of the `Lease` during graceful shutdown if still held by this instance.
    pub async fn release<S: LeaseStore>(
        &mut self,
        store: &S,
        now: Timestamp,
    ) -> Result<bool, ControllerError> {
        let existing = match store.get_lease(&self.lease_name).await {
            Ok(Some(lease)) => lease,
            Ok(None) | Err(LeaseStoreError::Conflict) => return Ok(false),
            Err(err) => return Err(err.into_controller_error()),
        };

        let is_ours = existing
            .spec
            .as_ref()
            .and_then(|s| s.holder_identity.as_deref())
            == Some(self.holder_identity.as_str());
        if !is_ours {
            return Ok(false);
        }

        let mut released = existing;
        let spec = released.spec.get_or_insert_with(LeaseSpec::default);
        spec.holder_identity = None;
        spec.renew_time = Some(MicroTime(now));

        match store.replace_lease(&self.lease_name, &released).await {
            Ok(_) => {
                self.observed = None;
                Ok(true)
            }
            Err(LeaseStoreError::Conflict) => Ok(false),
            Err(err) => Err(err.into_controller_error()),
        }
    }

    fn build_new_lease(&self, now: Timestamp) -> Lease {
        Lease {
            metadata: ObjectMeta {
                name: Some(self.lease_name.clone()),
                namespace: Some(self.namespace.clone()),
                ..ObjectMeta::default()
            },
            spec: Some(LeaseSpec {
                holder_identity: Some(self.holder_identity.clone()),
                lease_duration_seconds: Some(self.lease_duration_secs),
                acquire_time: Some(MicroTime(now)),
                renew_time: Some(MicroTime(now)),
                lease_transitions: Some(0),
                ..LeaseSpec::default()
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use workspace_model::error::ErrorClass;

    #[derive(Clone, Default)]
    struct FakeLeaseStore {
        state: Arc<Mutex<(Option<Lease>, u64)>>,
        forced_error: Arc<Mutex<Option<LeaseStoreError>>>,
    }

    impl FakeLeaseStore {
        fn set_error(&self, err: Option<LeaseStoreError>) {
            *self.forced_error.lock().unwrap() = err;
        }
    }

    impl LeaseStore for FakeLeaseStore {
        async fn get_lease(&self, _name: &str) -> Result<Option<Lease>, LeaseStoreError> {
            if let Some(err) = self.forced_error.lock().unwrap().clone() {
                return Err(err);
            }
            let guard = self.state.lock().unwrap();
            Ok(guard.0.clone())
        }

        async fn create_lease(&self, lease: &Lease) -> Result<Lease, LeaseStoreError> {
            if let Some(err) = self.forced_error.lock().unwrap().clone() {
                return Err(err);
            }
            let mut guard = self.state.lock().unwrap();
            if guard.0.is_some() {
                return Err(LeaseStoreError::Conflict);
            }
            guard.1 += 1;
            let mut created = lease.clone();
            created.metadata.resource_version = Some(guard.1.to_string());
            guard.0 = Some(created.clone());
            Ok(created)
        }

        async fn replace_lease(
            &self,
            _name: &str,
            lease: &Lease,
        ) -> Result<Lease, LeaseStoreError> {
            if let Some(err) = self.forced_error.lock().unwrap().clone() {
                return Err(err);
            }
            let mut guard = self.state.lock().unwrap();
            let Some(existing) = guard.0.as_ref() else {
                return Err(LeaseStoreError::Conflict);
            };
            if existing.metadata.resource_version != lease.metadata.resource_version {
                return Err(LeaseStoreError::Conflict);
            }
            guard.1 += 1;
            let mut updated = lease.clone();
            updated.metadata.resource_version = Some(guard.1.to_string());
            guard.0 = Some(updated.clone());
            Ok(updated)
        }
    }

    #[tokio::test]
    async fn lease_elector_acquires_renews_blocks_peer_takes_over_and_releases() {
        let store = FakeLeaseStore::default();
        let mut node_a = LeaseElector::new("ctrl-ns", "leader-lease", "pod-a", 15);
        let mut node_b = LeaseElector::new("ctrl-ns", "leader-lease", "pod-b", 15);

        let m0 = Instant::now();
        let w0 = Timestamp::from_second(1_700_000_000).unwrap();
        assert_eq!(
            node_a
                .try_acquire_or_renew(&store, m0, || w0)
                .await
                .unwrap(),
            LeaseStepOutcome::Acquired
        );

        let m5 = m0 + Duration::from_secs(5);
        let w5 = Timestamp::from_second(1_700_000_005).unwrap();
        // First observation by node_b starts its local monotonic timer.
        assert_eq!(
            node_b
                .try_acquire_or_renew(&store, m5, || w5)
                .await
                .unwrap(),
            LeaseStepOutcome::HeldByOther {
                holder: "pod-a".to_owned()
            }
        );
        assert_eq!(
            node_a
                .try_acquire_or_renew(&store, m5, || w5)
                .await
                .unwrap(),
            LeaseStepOutcome::Renewed
        );

        // Observing the updated renew_time resets node_b's local observation clock.
        let m10 = m0 + Duration::from_secs(10);
        let w10 = Timestamp::from_second(1_700_000_010).unwrap();
        assert_eq!(
            node_b
                .try_acquire_or_renew(&store, m10, || w10)
                .await
                .unwrap(),
            LeaseStepOutcome::HeldByOther {
                holder: "pod-a".to_owned()
            }
        );

        // After 15s of local monotonic time with no renewal from pod-a, pod-b takes over.
        let m25 = m10 + Duration::from_secs(15);
        let w25 = Timestamp::from_second(1_700_000_025).unwrap();
        assert_eq!(
            node_b
                .try_acquire_or_renew(&store, m25, || w25)
                .await
                .unwrap(),
            LeaseStepOutcome::Acquired
        );
        let stored = store.get_lease("leader-lease").await.unwrap().unwrap();
        assert_eq!(stored.spec.as_ref().unwrap().lease_transitions, Some(1));

        // Explicit release lets pod-a acquire immediately without waiting TTL.
        assert!(node_b.release(&store, w25).await.unwrap());
        assert_eq!(
            node_a
                .try_acquire_or_renew(&store, m25, || w25)
                .await
                .unwrap(),
            LeaseStepOutcome::Acquired
        );
    }

    #[tokio::test]
    async fn lease_elector_tolerates_large_wall_clock_skew_both_directions() {
        let store = FakeLeaseStore::default();
        let mut leader = LeaseElector::new("ctrl-ns", "leader-lease", "leader-skewed", 15);
        let mut follower = LeaseElector::new("ctrl-ns", "leader-lease", "follower-skewed", 15);

        let m0 = Instant::now();
        // Case 1: follower's wall clock is +3600s ahead of leader's wall clock.
        // While leader keeps renewing, follower must NEVER steal the Lease.
        let leader_w0 = Timestamp::from_second(1_700_000_000).unwrap();
        let follower_w0 = Timestamp::from_second(1_700_003_600).unwrap();
        assert_eq!(
            leader
                .try_acquire_or_renew(&store, m0, || leader_w0)
                .await
                .unwrap(),
            LeaseStepOutcome::Acquired
        );

        for step in 1_u64..=5 {
            let m = m0 + Duration::from_secs(step * 5);
            let lw =
                Timestamp::from_second(1_700_000_000 + i64::try_from(step * 5).unwrap()).unwrap();
            let fw =
                Timestamp::from_second(1_700_003_600 + i64::try_from(step * 5).unwrap()).unwrap();
            assert_eq!(
                leader.try_acquire_or_renew(&store, m, || lw).await.unwrap(),
                LeaseStepOutcome::Renewed
            );
            assert_eq!(
                follower
                    .try_acquire_or_renew(&store, m, || fw)
                    .await
                    .unwrap(),
                LeaseStepOutcome::HeldByOther {
                    holder: "leader-skewed".to_owned()
                }
            );
        }

        // Case 2: leader's wall clock jumps +3600s into the future and then leader crashes.
        // Follower must STILL take over after exactly 15s of local monotonic time!
        let m_crash = m0 + Duration::from_secs(30);
        let future_leader_w = Timestamp::from_second(1_700_007_200).unwrap();
        assert_eq!(
            leader
                .try_acquire_or_renew(&store, m_crash, || future_leader_w)
                .await
                .unwrap(),
            LeaseStepOutcome::Renewed
        );
        // Follower observes the +3600s future renewTime at m_crash.
        assert_eq!(
            follower
                .try_acquire_or_renew(&store, m_crash, || follower_w0)
                .await
                .unwrap(),
            LeaseStepOutcome::HeldByOther {
                holder: "leader-skewed".to_owned()
            }
        );
        // 14s later: still held.
        assert_eq!(
            follower
                .try_acquire_or_renew(&store, m_crash + Duration::from_secs(14), || follower_w0)
                .await
                .unwrap(),
            LeaseStepOutcome::HeldByOther {
                holder: "leader-skewed".to_owned()
            }
        );
        // 15s later: follower cleanly takes over despite future wall-clock timestamp.
        assert_eq!(
            follower
                .try_acquire_or_renew(&store, m_crash + Duration::from_secs(15), || follower_w0)
                .await
                .unwrap(),
            LeaseStepOutcome::Acquired
        );
    }

    #[tokio::test]
    async fn lease_elector_classifies_rbac_rejection_as_invalid() {
        let store = FakeLeaseStore::default();
        store.set_error(Some(LeaseStoreError::Rejected {
            operation: "get",
            status_code: 403,
            reason: "Forbidden".to_owned(),
        }));
        let mut elector = LeaseElector::new("ctrl-ns", "leader-lease", "pod-a", 15);
        let err = elector
            .try_acquire_or_renew(&store, Instant::now(), Timestamp::now)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "lease-operation-rejected");
        assert_eq!(err.class(), ErrorClass::Invalid);
    }
}
