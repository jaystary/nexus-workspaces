//! Kubernetes Secret storage and read-only Stream Namespace discovery (`SPEC.md` §§4.4, 5.6).
//!
//! Feature: WS5
//!
//! Enforces strict scope and RBAC boundaries (`W6`, `W31`, `W37`):
//! - Source access Secrets (`vc-<name>-access`) are strictly read-only (`get_opt` only).
//! - Delivery Secret writes use Server-Side Apply (`Patch::Apply`, `force = false`, field manager
//!   `workspace-controller`), requiring only `create` + `patch` verbs — never `update` (`PUT`).
//! - Under `SPEC.md` §5.6 item (3) (`DeliveryAccessMode::SpecRbacWriteOnly`), the adapter issues
//!   exclusively `apply` (`create`/`patch`) and `delete` calls against `delivery.namespace`, never
//!   `get`, `list`, or `update`.
//! - Zero delete or write operations exist on `Namespace`, `PersistentVolumeClaim`, or
//!   `PersistentVolume`.

use core::future::Future;
use core::str::FromStr;

use k8s_openapi::api::core::v1::{Namespace, Secret};
use kube::Api;
use kube::api::{DeleteParams, ListParams, Patch, PatchParams, Preconditions};
use workspace_model::domain::{DnsLabel, Lifecycle, StreamName};

use crate::delivery::adapter::{DeliveryConfig, DeliveryError, MANAGED_BY_VALUE};

/// Observed runtime state of a declared Stream namespace on the host cluster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamSnapshot {
    pub name: StreamName,
    pub namespace: String,
    pub lifecycle: Lifecycle,
}

/// Abstract Kubernetes Secret persistence boundary for delivery registration.
///
/// Source namespaces (`stream-<name>`) expose read-only access exclusively; all mutations are
/// scoped to `delivery_namespace()`.
pub trait DeliverySecretStore: Send + Sync {
    /// Delivery namespace bound to this store (`W31`).
    fn delivery_namespace(&self) -> &str;

    /// Read-only fetch of a Stream's exported access Secret (`vc-<name>-access`) from
    /// `source_namespace`. Returns `Ok(None)` on `404 Not Found`.
    fn get_source_access_secret(
        &self,
        source_namespace: &str,
        secret_name: &str,
    ) -> impl Future<Output = Result<Option<Secret>, DeliveryError>> + Send;

    /// Reads a Secret by name inside `delivery_namespace()`. Returns `Ok(None)` on `404 Not Found`.
    ///
    /// Called only in [`crate::delivery::DeliveryAccessMode::ClientVerified`]; never invoked under
    /// `SPEC.md` §5.6 write-only RBAC (`SpecRbacWriteOnly`).
    fn get_delivery_secret(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Option<Secret>, DeliveryError>> + Send;

    /// Lists Secrets inside `delivery_namespace()` matching `label_selector`.
    ///
    /// Called only in [`crate::delivery::DeliveryAccessMode::ClientVerified`]; never invoked under
    /// `SPEC.md` §5.6 write-only RBAC (`SpecRbacWriteOnly`).
    fn list_delivery_secrets(
        &self,
        label_selector: &str,
    ) -> impl Future<Output = Result<Vec<Secret>, DeliveryError>> + Send;

    /// Creates or updates a Secret strictly inside `delivery_namespace()` via Kubernetes
    /// Server-Side Apply (`PATCH` with `fieldManager = workspace-controller`, `force = false`).
    ///
    /// Uses exclusively the `create` and `patch` RBAC verbs (`SPEC.md` §5.6 item 3) — zero `get`,
    /// `list`, or `update` verbs — and refuses to overwrite fields owned by another manager
    /// (`409 Conflict`).
    fn apply_delivery_secret(
        &self,
        name: &str,
        secret: &Secret,
    ) -> impl Future<Output = Result<Secret, DeliveryError>> + Send;

    /// Deletes an existing Secret strictly inside `delivery_namespace()`.
    ///
    /// Passes `Preconditions { uid, resource_version }` when supplied (in `ClientVerified` mode)
    /// or performs a VAP-guarded direct delete (in `SpecRbacWriteOnly` mode). Returns `Ok(true)`
    /// when deleted and `Ok(false)` when already absent (`404 Not Found`).
    fn delete_delivery_secret(
        &self,
        name: &str,
        expected_uid: Option<&str>,
        expected_resource_version: Option<&str>,
    ) -> impl Future<Output = Result<bool, DeliveryError>> + Send;
}

/// Read-only discovery boundary for Stream namespaces on the host cluster (`SPEC.md` §5.6).
pub trait StreamDiscovery: Send + Sync {
    /// Lists all active/draining/sleeping/detached Stream namespaces belonging to this
    /// installation.
    fn list_streams(
        &self,
    ) -> impl Future<Output = Result<Vec<StreamSnapshot>, DeliveryError>> + Send;

    /// Fetches the current snapshot for a single Stream, or `Ok(None)` if its namespace is absent,
    /// terminating, or not a valid Stream namespace of this installation.
    fn get_stream(
        &self,
        stream: &StreamName,
    ) -> impl Future<Output = Result<Option<StreamSnapshot>, DeliveryError>> + Send;
}

/// Production [`DeliverySecretStore`] backed by `kube::Client`, strictly bound to one delivery
/// namespace (`W31`).
#[derive(Clone)]
pub struct KubeDeliveryStore {
    client: kube::Client,
    delivery_namespace: DnsLabel,
    delivery_api: Api<Secret>,
}

impl KubeDeliveryStore {
    /// Creates a store whose mutating operations are permanently bound to `delivery_namespace`.
    #[must_use]
    pub fn new(client: kube::Client, delivery_namespace: DnsLabel) -> Self {
        let delivery_api = Api::namespaced(client.clone(), delivery_namespace.as_str());
        Self {
            client,
            delivery_namespace,
            delivery_api,
        }
    }

    fn verify_target_namespace(&self, secret: &Secret) -> Result<(), DeliveryError> {
        let target_ns = secret.metadata.namespace.as_deref().unwrap_or("");
        if target_ns != self.delivery_namespace.as_str() {
            return Err(DeliveryError::ScopeViolation {
                namespace: target_ns.to_owned(),
                expected_namespace: self.delivery_namespace.as_str().to_owned(),
            });
        }
        Ok(())
    }
}

impl DeliverySecretStore for KubeDeliveryStore {
    fn delivery_namespace(&self) -> &str {
        self.delivery_namespace.as_str()
    }

    async fn get_source_access_secret(
        &self,
        source_namespace: &str,
        secret_name: &str,
    ) -> Result<Option<Secret>, DeliveryError> {
        // Read-only Api handle: never exposes create/patch/update/delete against source namespaces.
        let source_api: Api<Secret> = Api::namespaced(self.client.clone(), source_namespace);
        source_api
            .get_opt(secret_name)
            .await
            .map_err(|err| classify_kube_error("get_source_secret", &err))
    }

    async fn get_delivery_secret(&self, name: &str) -> Result<Option<Secret>, DeliveryError> {
        self.delivery_api
            .get_opt(name)
            .await
            .map_err(|err| classify_kube_error("get_delivery_secret", &err))
    }

    async fn list_delivery_secrets(
        &self,
        label_selector: &str,
    ) -> Result<Vec<Secret>, DeliveryError> {
        let params = ListParams::default().labels(label_selector);
        let list = self
            .delivery_api
            .list(&params)
            .await
            .map_err(|err| classify_kube_error("list_delivery_secrets", &err))?;
        Ok(list.items)
    }

    async fn apply_delivery_secret(
        &self,
        name: &str,
        secret: &Secret,
    ) -> Result<Secret, DeliveryError> {
        self.verify_target_namespace(secret)?;
        // Server-Side Apply without `force`: requires ONLY `create` + `patch` (SPEC.md §5.6 item 3)
        // and rejects field conflicts against other managers with 409 Conflict.
        let params = PatchParams::apply(MANAGED_BY_VALUE);
        self.delivery_api
            .patch(name, &params, &Patch::Apply(secret))
            .await
            .map_err(|err| classify_kube_error("apply_delivery_secret", &err))
    }

    async fn delete_delivery_secret(
        &self,
        name: &str,
        expected_uid: Option<&str>,
        expected_resource_version: Option<&str>,
    ) -> Result<bool, DeliveryError> {
        let preconditions = if expected_uid.is_some() || expected_resource_version.is_some() {
            Some(Preconditions {
                uid: expected_uid.map(str::to_owned),
                resource_version: expected_resource_version.map(str::to_owned),
            })
        } else {
            None
        };
        let params = DeleteParams {
            preconditions,
            ..DeleteParams::default()
        };
        match self.delivery_api.delete(name, &params).await {
            Ok(_) => Ok(true),
            Err(kube::Error::Api(status)) if status.is_not_found() => Ok(false),
            Err(err) => Err(classify_kube_error("delete_delivery_secret", &err)),
        }
    }
}

/// Production read-only [`StreamDiscovery`] backed by cluster-scoped `Api<Namespace>` (`SPEC.md`
/// §5.6 item 2: `get`/`list`/`watch` only, filtered in code to Stream-labelled namespaces).
#[derive(Clone)]
pub struct KubeStreamDiscovery {
    namespaces: Api<Namespace>,
    config: DeliveryConfig,
}

impl KubeStreamDiscovery {
    /// Creates a read-only Stream namespace discovery client for `config`.
    #[must_use]
    pub fn new(client: kube::Client, config: DeliveryConfig) -> Self {
        Self {
            namespaces: Api::all(client),
            config,
        }
    }
}

impl StreamDiscovery for KubeStreamDiscovery {
    async fn list_streams(&self) -> Result<Vec<StreamSnapshot>, DeliveryError> {
        let selector = self.config.stream_label_key();
        let list = self
            .namespaces
            .list(&ListParams::default().labels(&selector))
            .await
            .map_err(|err| classify_kube_error("list_stream_namespaces", &err))?;

        let mut snapshots = Vec::new();
        for ns in &list.items {
            if let Some(snapshot) = parse_stream_namespace(&self.config, ns) {
                snapshots.push(snapshot);
            }
        }
        snapshots.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(snapshots)
    }

    async fn get_stream(
        &self,
        stream: &StreamName,
    ) -> Result<Option<StreamSnapshot>, DeliveryError> {
        let ns_name = stream.namespace();
        let maybe_ns = self
            .namespaces
            .get_opt(&ns_name)
            .await
            .map_err(|err| classify_kube_error("get_stream_namespace", &err))?;

        Ok(maybe_ns
            .as_ref()
            .and_then(|ns| parse_stream_namespace(&self.config, ns))
            .filter(|snap| snap.name == *stream))
    }
}

/// Parses and validates a host Kubernetes [`Namespace`] as a [`StreamSnapshot`] (`SPEC.md` §4.4
/// item 1, D3, `W2`, `W31`).
///
/// By `SPEC.md` D3, one installation owns one host cluster, and §4.4 item (1) labels `stream-<name>`
/// with the Stream, its lifecycle, pool, runtime, and `usesKernel` under `labelPrefix`. Rejects
/// (returns `None` with a structured warning) any namespace that:
/// - is terminating (`metadata.deletion_timestamp.is_some()`),
/// - lacks a valid `<labelPrefix>/stream` or `<labelPrefix>/lifecycle` label,
/// - does not have `metadata.name == stream-<stream>`, or
/// - carries a `<labelPrefix>/installation` label belonging to a different installation.
#[must_use]
pub fn parse_stream_namespace(config: &DeliveryConfig, ns: &Namespace) -> Option<StreamSnapshot> {
    if ns.metadata.deletion_timestamp.is_some() {
        return None;
    }

    let labels = ns.metadata.labels.as_ref()?;
    let ns_name = ns.metadata.name.as_deref()?;

    let stream_key = config.stream_label_key();
    let raw_stream = labels.get(&stream_key)?;
    let Ok(stream) = StreamName::parse(raw_stream) else {
        tracing::warn!(
            event = "stream_namespace_ignored",
            reason = "invalid_stream_label",
            namespace = ns_name,
        );
        return None;
    };

    let expected_ns = stream.namespace();
    if ns_name != expected_ns {
        tracing::warn!(
            event = "stream_namespace_ignored",
            reason = "namespace_name_mismatch",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    }

    let inst_key = config.installation_label_key();
    if let Some(found_inst) = labels.get(&inst_key)
        && found_inst != config.installation_name().as_str()
    {
        tracing::warn!(
            event = "stream_namespace_ignored",
            reason = "installation_mismatch",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    }

    let lifecycle_key = config.lifecycle_label_key();
    let Some(raw_lifecycle) = labels.get(&lifecycle_key) else {
        tracing::warn!(
            event = "stream_namespace_ignored",
            reason = "missing_lifecycle_label",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    };
    let Ok(lifecycle) = Lifecycle::from_str(raw_lifecycle) else {
        tracing::warn!(
            event = "stream_namespace_ignored",
            reason = "invalid_lifecycle_label",
            namespace = ns_name,
            stream = %stream,
        );
        return None;
    };

    Some(StreamSnapshot {
        name: stream,
        namespace: expected_ns,
        lifecycle,
    })
}

/// Classifies a `kube::Error` into a typed [`DeliveryError`] without leaking Secret payloads.
pub(crate) fn classify_kube_error(operation: &'static str, err: &kube::Error) -> DeliveryError {
    if let kube::Error::Api(status) = err {
        if status.is_conflict() || status.is_already_exists() || status.code == 412 {
            return DeliveryError::StoreConflict { operation };
        }
        if status.is_forbidden() || status.is_invalid() || status.code == 401 {
            return DeliveryError::StoreRejected {
                operation,
                status_code: status.code,
                reason: status.reason.clone(),
            };
        }
        return DeliveryError::StoreUnavailable {
            operation,
            status_code: Some(status.code),
        };
    }
    DeliveryError::StoreUnavailable {
        operation,
        status_code: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delivery::adapter::DEFAULT_SECRET_NAME_PREFIX;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time};
    use k8s_openapi::jiff::Timestamp;
    use std::collections::BTreeMap;
    use std::time::Duration;

    fn test_config() -> DeliveryConfig {
        DeliveryConfig::new(
            DnsLabel::parse("kestrel-inst", "installationName").unwrap(),
            "ws.kestrel.example",
            DnsLabel::parse("gitops-ns", "deliveryNamespace").unwrap(),
            DEFAULT_SECRET_NAME_PREFIX,
            Duration::from_secs(600),
            Duration::from_secs(15),
        )
        .unwrap()
    }

    fn make_namespace(name: &str, labels: BTreeMap<String, String>) -> Namespace {
        Namespace {
            metadata: ObjectMeta {
                name: Some(name.to_owned()),
                labels: Some(labels),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        }
    }

    #[test]
    fn parse_stream_namespace_accepts_valid_and_rejects_mismatched_or_terminating() {
        let cfg = test_config();

        let mut ok_labels = BTreeMap::new();
        ok_labels.insert(cfg.stream_label_key(), "harbor".to_owned());
        ok_labels.insert(cfg.lifecycle_label_key(), "active".to_owned());
        let ok_ns = make_namespace("stream-harbor", ok_labels.clone());
        let parsed = parse_stream_namespace(&cfg, &ok_ns).unwrap();
        assert_eq!(parsed.name.as_str(), "harbor");
        assert_eq!(parsed.namespace, "stream-harbor");
        assert_eq!(parsed.lifecycle, Lifecycle::Active);

        // Wrong host namespace name (spoofing attempt) -> refused.
        let spoof_ns = make_namespace("other-ns", ok_labels.clone());
        assert!(parse_stream_namespace(&cfg, &spoof_ns).is_none());

        // Different installation label -> refused (W31).
        let mut foreign_labels = ok_labels;
        foreign_labels.insert(cfg.installation_label_key(), "other-inst".to_owned());
        let foreign_ns = make_namespace("stream-harbor", foreign_labels);
        assert!(parse_stream_namespace(&cfg, &foreign_ns).is_none());

        // Terminating namespace -> ignored.
        let mut term_ns = ok_ns;
        term_ns.metadata.deletion_timestamp = Some(Time(Timestamp::now()));
        assert!(parse_stream_namespace(&cfg, &term_ns).is_none());
    }
}
