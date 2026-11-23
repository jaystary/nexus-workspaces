//! Kubernetes `coordination.k8s.io/v1` `Lease` leader election (`SPEC.md` section 5.6).
//!
//! Feature: WS4a
//!
//! Strictly namespace-scoped (`Api::<Lease>::namespaced`), using optimistic concurrency via
//! `metadata.resource_version` so two replicas can never both acquire leadership simultaneously.

use core::future::Future;

use k8s_openapi::api::coordination::v1::{Lease, LeaseSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta};
use k8s_openapi::jiff::Timestamp;
use kube::Api;
use kube::api::PostParams;

use crate::error::ControllerError;

/// Failure mode returned by a [`LeaseStore`] operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseStoreError {
    /// Optimistic concurrency conflict (`409 Conflict` / `AlreadyExists`).
    Conflict,
    /// API server or transport failure.
    Unavailable(ControllerError),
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
    if let kube::Error::Api(status) = err
        && status.is_conflict()
    {
        return LeaseStoreError::Conflict;
    }
    LeaseStoreError::Unavailable(ControllerError::LeaseOperationFailed { operation })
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
    /// A concurrent `409 Conflict` occurred; retry on the next tick.
    Contended,
}

/// Deterministic `Lease` leader elector operating over a [`LeaseStore`].
#[derive(Debug, Clone)]
pub struct LeaseElector {
    namespace: String,
    lease_name: String,
    holder_identity: String,
    lease_duration_secs: i32,
}

impl LeaseElector {
    /// Creates a new [`LeaseElector`] for `namespace/lease_name` and `holder_identity`.
    #[must_use]
    pub fn new(
        namespace: impl Into<String>,
        lease_name: impl Into<String>,
        holder_identity: impl Into<String>,
        lease_duration_secs: u64,
    ) -> Self {
        let clamped_duration = i32::try_from(lease_duration_secs).unwrap_or(15);
        Self {
            namespace: namespace.into(),
            lease_name: lease_name.into(),
            holder_identity: holder_identity.into(),
            lease_duration_secs: clamped_duration,
        }
    }

    /// Attempts to acquire or renew the `Lease` at timestamp `now`.
    pub async fn try_acquire_or_renew<S: LeaseStore>(
        &self,
        store: &S,
        now: Timestamp,
    ) -> Result<LeaseStepOutcome, ControllerError> {
        let existing = match store.get_lease(&self.lease_name).await {
            Ok(lease) => lease,
            Err(LeaseStoreError::Conflict) => return Ok(LeaseStepOutcome::Contended),
            Err(LeaseStoreError::Unavailable(err)) => return Err(err),
        };

        match existing {
            None => {
                let fresh = self.build_new_lease(now);
                match store.create_lease(&fresh).await {
                    Ok(_) => Ok(LeaseStepOutcome::Acquired),
                    Err(LeaseStoreError::Conflict) => Ok(LeaseStepOutcome::Contended),
                    Err(LeaseStoreError::Unavailable(err)) => Err(err),
                }
            }
            Some(mut lease) => {
                let spec = lease.spec.get_or_insert_with(LeaseSpec::default);
                let current_holder = spec
                    .holder_identity
                    .as_deref()
                    .filter(|holder| !holder.is_empty());

                if current_holder == Some(self.holder_identity.as_str()) {
                    spec.renew_time = Some(MicroTime(now));
                    spec.lease_duration_seconds = Some(self.lease_duration_secs);
                    match store.replace_lease(&self.lease_name, &lease).await {
                        Ok(_) => Ok(LeaseStepOutcome::Renewed),
                        Err(LeaseStoreError::Conflict) => Ok(LeaseStepOutcome::Contended),
                        Err(LeaseStoreError::Unavailable(err)) => Err(err),
                    }
                } else if is_lease_expired(spec, now) {
                    let prev_transitions = spec.lease_transitions.unwrap_or(0);
                    spec.holder_identity = Some(self.holder_identity.clone());
                    spec.acquire_time = Some(MicroTime(now));
                    spec.renew_time = Some(MicroTime(now));
                    spec.lease_duration_seconds = Some(self.lease_duration_secs);
                    spec.lease_transitions = Some(prev_transitions.saturating_add(1));

                    match store.replace_lease(&self.lease_name, &lease).await {
                        Ok(_) => Ok(LeaseStepOutcome::Acquired),
                        Err(LeaseStoreError::Conflict) => Ok(LeaseStepOutcome::Contended),
                        Err(LeaseStoreError::Unavailable(err)) => Err(err),
                    }
                } else {
                    let holder = current_holder.unwrap_or("unknown").to_owned();
                    Ok(LeaseStepOutcome::HeldByOther { holder })
                }
            }
        }
    }

    /// Best-effort release of the `Lease` during graceful shutdown if still held by this instance.
    pub async fn release<S: LeaseStore>(
        &self,
        store: &S,
        now: Timestamp,
    ) -> Result<bool, ControllerError> {
        let existing = match store.get_lease(&self.lease_name).await {
            Ok(Some(lease)) => lease,
            Ok(None) => return Ok(false),
            Err(LeaseStoreError::Conflict) => return Ok(false),
            Err(LeaseStoreError::Unavailable(err)) => return Err(err),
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
            Ok(_) => Ok(true),
            Err(LeaseStoreError::Conflict) => Ok(false),
            Err(LeaseStoreError::Unavailable(err)) => Err(err),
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

fn is_lease_expired(spec: &LeaseSpec, now: Timestamp) -> bool {
    let holder_empty = spec.holder_identity.as_deref().is_none_or(str::is_empty);
    if holder_empty {
        return true;
    }

    let Some(ref renew_time) = spec.renew_time else {
        return true;
    };

    let duration_secs = i64::from(spec.lease_duration_seconds.unwrap_or(0));
    let elapsed_secs = now.as_second().saturating_sub(renew_time.0.as_second());
    elapsed_secs >= duration_secs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct FakeLeaseStore {
        state: Arc<Mutex<(Option<Lease>, u64)>>,
    }

    impl LeaseStore for FakeLeaseStore {
        async fn get_lease(&self, _name: &str) -> Result<Option<Lease>, LeaseStoreError> {
            let guard = self.state.lock().unwrap();
            Ok(guard.0.clone())
        }

        async fn create_lease(&self, lease: &Lease) -> Result<Lease, LeaseStoreError> {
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
        let node_a = LeaseElector::new("ctrl-ns", "leader-lease", "pod-a", 15);
        let node_b = LeaseElector::new("ctrl-ns", "leader-lease", "pod-b", 15);

        let t0 = Timestamp::from_second(1_700_000_000).unwrap();
        assert_eq!(
            node_a.try_acquire_or_renew(&store, t0).await.unwrap(),
            LeaseStepOutcome::Acquired
        );

        let t5 = Timestamp::from_second(1_700_000_005).unwrap();
        assert_eq!(
            node_b.try_acquire_or_renew(&store, t5).await.unwrap(),
            LeaseStepOutcome::HeldByOther {
                holder: "pod-a".to_owned()
            }
        );
        assert_eq!(
            node_a.try_acquire_or_renew(&store, t5).await.unwrap(),
            LeaseStepOutcome::Renewed
        );

        // After TTL expires without renewal, pod-b takes over cleanly and increments transitions.
        let t25 = Timestamp::from_second(1_700_000_025).unwrap();
        assert_eq!(
            node_b.try_acquire_or_renew(&store, t25).await.unwrap(),
            LeaseStepOutcome::Acquired
        );
        let stored = store.get_lease("leader-lease").await.unwrap().unwrap();
        assert_eq!(stored.spec.as_ref().unwrap().lease_transitions, Some(1));

        // Release clears holder_identity so pod-a can immediately acquire without waiting TTL.
        assert!(node_b.release(&store, t25).await.unwrap());
        assert_eq!(
            node_a.try_acquire_or_renew(&store, t25).await.unwrap(),
            LeaseStepOutcome::Acquired
        );
    }
}
