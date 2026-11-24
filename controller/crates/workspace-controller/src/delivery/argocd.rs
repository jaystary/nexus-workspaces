//! Argo CD implementation of [`DeliveryAdapter`] and strict-YAML kubeconfig extractor (`SPEC.md`
//! §§4.4, 4.6, 5.5, 5.6, 7.3; `W6`, `W18`, `W31`, `W33`).
//!
//! Feature: WS5
//!
//! - Parses exported virtual-cluster kubeconfig Secrets (`vc-<name>-access`) via
//!   `workspace_model::strict_yaml::parse_strict_yaml` (`D20`) without ever logging credentials or
//!   reading local filesystem paths referenced in YAML.
//! - Writes, updates, and deletes `argocd.argoproj.io/secret-type: cluster` Secrets strictly
//!   within `installation.delivery.namespace`, targeting
//!   `https://vc-<name>.stream-<name>.svc:443` with `tlsClientConfig.insecure: false`.
//! - Uses Server-Side Apply (`Patch::Apply`, `force = false`) and `delete` — matching `SPEC.md`
//!   §5.6 item (3) (`create`, `patch`, `delete` — zero `get`, `list`, or `update` in
//!   `DeliveryAccessMode::SpecRbacWriteOnly`), while also supporting client-side ownership checks
//!   and orphan sweeps in `DeliveryAccessMode::ClientVerified`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use serde::Serialize;
use serde_json::{Map, Value};
use workspace_model::domain::StreamName;
use workspace_model::error::Redacted;
use workspace_model::strict_yaml::parse_strict_yaml;

use crate::delivery::adapter::{
    ARGOCD_SECRET_TYPE_CLUSTER_VALUE, ARGOCD_SECRET_TYPE_LABEL_KEY, ClusterAccess, ClusterAuth,
    DeliveryAccessMode, DeliveryAction, DeliveryAdapter, DeliveryConfig, DeliveryError,
    MANAGED_BY_VALUE,
};
use crate::delivery::kube_store::DeliverySecretStore;

/// Maximum permitted kubeconfig YAML byte size in `vc-<name>-access` (1 MiB DoS bound *(Vorschlag)*).
const MAX_KUBECONFIG_BYTES: usize = 1024 * 1024;

/// Key holding the exported kubeconfig YAML inside `vc-<name>-access` (`SPEC.md` §4.4, U6).
pub const KUBECONFIG_SECRET_KEY: &str = "config";

/// Argo CD implementation of [`DeliveryAdapter`] backed by a [`DeliverySecretStore`].
#[derive(Clone)]
pub struct ArgoCdDeliveryAdapter<S> {
    config: DeliveryConfig,
    store: S,
    /// Tracks the last observed server `metadata.resourceVersion` per Stream in
    /// [`DeliveryAccessMode::SpecRbacWriteOnly`] so unchanged Server-Side Apply responses
    /// (`RV_before == RV_after`, zero etcd writes) classify cleanly as [`DeliveryAction::Noop`].
    last_applied_rv: Arc<Mutex<BTreeMap<StreamName, Option<String>>>>,
}

impl<S> ArgoCdDeliveryAdapter<S>
where
    S: DeliverySecretStore,
{
    /// Creates an Argo CD delivery adapter bound to `config` and `store`.
    ///
    /// Fails closed if `store.delivery_namespace()` does not match `config.delivery_namespace()`
    /// (`W31`).
    pub fn new(config: DeliveryConfig, store: S) -> Result<Self, DeliveryError> {
        if store.delivery_namespace() != config.delivery_namespace().as_str() {
            return Err(DeliveryError::ScopeViolation {
                namespace: store.delivery_namespace().to_owned(),
                expected_namespace: config.delivery_namespace().as_str().to_owned(),
            });
        }
        Ok(Self {
            config,
            store,
            last_applied_rv: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }

    /// Borrows the adapter's validated delivery configuration.
    #[must_use]
    pub const fn config(&self) -> &DeliveryConfig {
        &self.config
    }

    /// Borrows the underlying Secret store.
    #[must_use]
    pub const fn store(&self) -> &S {
        &self.store
    }

    fn record_applied_rv(&self, stream: &StreamName, new_rv: Option<String>) -> DeliveryAction {
        let mut guard = self
            .last_applied_rv
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let prev = guard.insert(stream.clone(), new_rv.clone());
        match prev {
            None => DeliveryAction::Created,
            Some(prev_rv) if prev_rv.is_some() && prev_rv == new_rv => DeliveryAction::Noop,
            Some(_) => DeliveryAction::Updated,
        }
    }

    fn clear_applied_rv(&self, stream: &StreamName) {
        let mut guard = self
            .last_applied_rv
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(stream);
    }
}

impl<S> DeliveryAdapter for ArgoCdDeliveryAdapter<S>
where
    S: DeliverySecretStore,
{
    async fn ensure_cluster_registration(
        &self,
        access: &ClusterAccess,
    ) -> Result<DeliveryAction, DeliveryError> {
        let expected_server = DeliveryConfig::virtual_cluster_server_url(&access.stream);
        if access.server != expected_server {
            return Err(DeliveryError::ServerUrlMismatch {
                stream: access.stream.as_str().to_owned(),
            });
        }

        let secret_name = self.config.cluster_secret_name(&access.stream);
        let desired = build_desired_cluster_secret(&self.config, access)?;

        match self.config.access_mode() {
            DeliveryAccessMode::SpecRbacWriteOnly => {
                // Exact SPEC.md §5.6 item (3): Server-Side Apply uses ONLY `create` + `patch`
                // (never `get`, `list`, or `update`). Server returns identical `resourceVersion`
                // on unchanged payloads (zero etcd writes) and rejects conflicting managers (409)
                // or VAP violations (403).
                let applied = self
                    .store
                    .apply_delivery_secret(&secret_name, &desired)
                    .await?;
                Ok(self.record_applied_rv(&access.stream, applied.metadata.resource_version))
            }
            DeliveryAccessMode::ClientVerified => {
                match self.store.get_delivery_secret(&secret_name).await? {
                    None => {
                        self.store
                            .apply_delivery_secret(&secret_name, &desired)
                            .await?;
                        Ok(DeliveryAction::Created)
                    }
                    Some(existing) => {
                        verify_owned_secret(&self.config, &existing, Some(&access.stream))?;
                        if is_secret_in_sync(&existing, &desired) {
                            return Ok(DeliveryAction::Noop);
                        }
                        self.store
                            .apply_delivery_secret(&secret_name, &desired)
                            .await?;
                        Ok(DeliveryAction::Updated)
                    }
                }
            }
        }
    }

    async fn remove_cluster_registration(
        &self,
        stream: &StreamName,
    ) -> Result<DeliveryAction, DeliveryError> {
        let secret_name = self.config.cluster_secret_name(stream);

        match self.config.access_mode() {
            DeliveryAccessMode::SpecRbacWriteOnly => {
                // Exact SPEC.md §5.6 item (3): direct `delete` guarded server-side by the §5.5
                // ValidatingAdmissionPolicy; `404 Not Found` maps to `Noop`.
                let deleted = self
                    .store
                    .delete_delivery_secret(&secret_name, None, None)
                    .await?;
                self.clear_applied_rv(stream);
                Ok(if deleted {
                    DeliveryAction::Deleted
                } else {
                    DeliveryAction::Noop
                })
            }
            DeliveryAccessMode::ClientVerified => {
                let Some(existing) = self.store.get_delivery_secret(&secret_name).await? else {
                    return Ok(DeliveryAction::Noop);
                };

                verify_owned_secret(&self.config, &existing, Some(stream))?;

                let deleted = self
                    .store
                    .delete_delivery_secret(
                        &secret_name,
                        existing.metadata.uid.as_deref(),
                        existing.metadata.resource_version.as_deref(),
                    )
                    .await?;

                Ok(if deleted {
                    DeliveryAction::Deleted
                } else {
                    DeliveryAction::Noop
                })
            }
        }
    }

    async fn list_owned_registrations(&self) -> Result<Vec<StreamName>, DeliveryError> {
        if self.config.access_mode() == DeliveryAccessMode::SpecRbacWriteOnly {
            // SPEC.md §5.6 item (3) intentionally omits `list` on Secrets in `delivery.namespace`;
            // under §4.6 every Stream moves through `detached` before deletion, removing its
            // registration prior to namespace removal.
            return Ok(Vec::new());
        }

        let selector = owned_label_selector(&self.config);
        let secrets = self.store.list_delivery_secrets(&selector).await?;
        let mut streams = BTreeSet::new();
        for secret in &secrets {
            // Defense in depth: re-verify full ownership invariants in code even after API
            // label-selector filtering so unowned Secrets are never treated as orphan candidates.
            if let Ok(stream) = verify_owned_secret(&self.config, secret, None) {
                streams.insert(stream);
            }
        }
        Ok(streams.into_iter().collect())
    }
}

/// Builds the Kubernetes label selector matching delivery cluster Secrets owned by this
/// installation.
#[must_use]
pub fn owned_label_selector(config: &DeliveryConfig) -> String {
    format!(
        "{ARGOCD_SECRET_TYPE_LABEL_KEY}={ARGOCD_SECRET_TYPE_CLUSTER_VALUE},{}={MANAGED_BY_VALUE},{}={}",
        config.managed_by_label_key(),
        config.installation_label_key(),
        config.installation_name().as_str(),
    )
}

/// Verifies every ownership and scope invariant on a candidate Secret in `delivery.namespace`
/// (`W6`, `W31`, `SPEC.md` §5.5).
///
/// Refuses any Secret that:
/// - resides outside `config.delivery_namespace()`,
/// - does not start with `config.secret_name_prefix()`,
/// - lacks `<labelPrefix>/managed-by: workspace-controller`,
/// - lacks `<labelPrefix>/installation: <installation.name>`,
/// - lacks `argocd.argoproj.io/secret-type: cluster`,
/// - lacks a valid `<labelPrefix>/stream` label matching its deterministic Secret name and
///   `expected_stream` (when provided).
pub fn verify_owned_secret(
    config: &DeliveryConfig,
    secret: &Secret,
    expected_stream: Option<&StreamName>,
) -> Result<StreamName, DeliveryError> {
    let secret_name = secret
        .metadata
        .name
        .clone()
        .unwrap_or_else(|| "<unnamed>".to_owned());
    let namespace = secret
        .metadata
        .namespace
        .clone()
        .unwrap_or_else(|| config.delivery_namespace().as_str().to_owned());

    if let Some(ref ns) = secret.metadata.namespace
        && ns != config.delivery_namespace().as_str()
    {
        return Err(DeliveryError::ScopeViolation {
            namespace: ns.clone(),
            expected_namespace: config.delivery_namespace().as_str().to_owned(),
        });
    }

    if !secret_name.starts_with(config.secret_name_prefix()) {
        return Err(DeliveryError::OwnershipViolation {
            secret_name,
            namespace,
            reason: "secret name does not carry configured cluster prefix",
        });
    }

    let Some(labels) = secret.metadata.labels.as_ref() else {
        return Err(DeliveryError::OwnershipViolation {
            secret_name,
            namespace,
            reason: "secret has no labels; missing ownership labels",
        });
    };

    let managed_by_key = config.managed_by_label_key();
    if labels.get(&managed_by_key).map(String::as_str) != Some(MANAGED_BY_VALUE) {
        return Err(DeliveryError::OwnershipViolation {
            secret_name,
            namespace,
            reason: "missing or mismatched managed-by ownership label",
        });
    }

    let installation_key = config.installation_label_key();
    if labels.get(&installation_key).map(String::as_str)
        != Some(config.installation_name().as_str())
    {
        return Err(DeliveryError::OwnershipViolation {
            secret_name,
            namespace,
            reason: "missing or mismatched installation ownership label",
        });
    }

    if labels.get(ARGOCD_SECRET_TYPE_LABEL_KEY).map(String::as_str)
        != Some(ARGOCD_SECRET_TYPE_CLUSTER_VALUE)
    {
        return Err(DeliveryError::OwnershipViolation {
            secret_name,
            namespace,
            reason: "missing or mismatched argocd cluster secret-type label",
        });
    }

    let stream_key = config.stream_label_key();
    let Some(raw_stream) = labels.get(&stream_key) else {
        return Err(DeliveryError::OwnershipViolation {
            secret_name,
            namespace,
            reason: "missing stream ownership label",
        });
    };
    let Ok(label_stream) = StreamName::parse(raw_stream) else {
        return Err(DeliveryError::OwnershipViolation {
            secret_name,
            namespace,
            reason: "invalid stream ownership label value",
        });
    };

    if secret_name != config.cluster_secret_name(&label_stream) {
        return Err(DeliveryError::OwnershipViolation {
            secret_name,
            namespace,
            reason: "secret name does not match its stream ownership label",
        });
    }

    if let Some(target) = expected_stream
        && label_stream != *target
    {
        return Err(DeliveryError::OwnershipViolation {
            secret_name,
            namespace,
            reason: "stream ownership label does not match target stream",
        });
    }

    Ok(label_stream)
}

/// Intentionally omits `Debug` so serialized cluster credentials can never be formatted into logs.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ArgoCdClusterConfig<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    bearer_token: Option<&'a str>,
    tls_client_config: ArgoCdTlsClientConfig<'a>,
}

/// Intentionally omits `Debug` so TLS certificates and private keys can never be logged.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ArgoCdTlsClientConfig<'a> {
    insecure: bool,
    ca_data: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    cert_data: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_data: Option<&'a str>,
}

/// Builds the canonical Argo CD cluster `Secret` for `access` ready for Server-Side Apply.
pub fn build_desired_cluster_secret(
    config: &DeliveryConfig,
    access: &ClusterAccess,
) -> Result<Secret, DeliveryError> {
    let cluster_config = match &access.auth {
        ClusterAuth::ClientCert {
            cert_data,
            key_data,
        } => ArgoCdClusterConfig {
            bearer_token: None,
            tls_client_config: ArgoCdTlsClientConfig {
                insecure: false,
                ca_data: access.ca_data.expose().as_str(),
                cert_data: Some(cert_data.expose().as_str()),
                key_data: Some(key_data.expose().as_str()),
            },
        },
        ClusterAuth::BearerToken { token } => ArgoCdClusterConfig {
            bearer_token: Some(token.expose().as_str()),
            tls_client_config: ArgoCdTlsClientConfig {
                insecure: false,
                ca_data: access.ca_data.expose().as_str(),
                cert_data: None,
                key_data: None,
            },
        },
    };

    let config_json =
        serde_json::to_string(&cluster_config).map_err(|_| DeliveryError::InvalidKubeconfig {
            stream: access.stream.as_str().to_owned(),
            reason: "failed to encode delivery cluster JSON configuration",
        })?;

    let mut labels = BTreeMap::new();
    labels.insert(
        ARGOCD_SECRET_TYPE_LABEL_KEY.to_owned(),
        ARGOCD_SECRET_TYPE_CLUSTER_VALUE.to_owned(),
    );
    labels.insert(config.managed_by_label_key(), MANAGED_BY_VALUE.to_owned());
    labels.insert(config.stream_label_key(), access.stream.as_str().to_owned());
    labels.insert(
        config.installation_label_key(),
        config.installation_name().as_str().to_owned(),
    );

    let mut data = BTreeMap::new();
    data.insert(
        "name".to_owned(),
        ByteString(access.stream.as_str().as_bytes().to_vec()),
    );
    data.insert(
        "server".to_owned(),
        ByteString(access.server.as_bytes().to_vec()),
    );
    data.insert("config".to_owned(), ByteString(config_json.into_bytes()));

    Ok(Secret {
        metadata: ObjectMeta {
            name: Some(config.cluster_secret_name(&access.stream)),
            namespace: Some(config.delivery_namespace().as_str().to_owned()),
            labels: Some(labels),
            ..ObjectMeta::default()
        },
        type_: Some("Opaque".to_owned()),
        data: Some(data),
        ..Secret::default()
    })
}

fn is_secret_in_sync(existing: &Secret, desired: &Secret) -> bool {
    let existing_type = existing.type_.as_deref().unwrap_or("Opaque");
    if existing_type != "Opaque" {
        return false;
    }

    if existing.data != desired.data {
        return false;
    }

    let (Some(existing_labels), Some(desired_labels)) = (
        existing.metadata.labels.as_ref(),
        desired.metadata.labels.as_ref(),
    ) else {
        return false;
    };
    for (k, v) in desired_labels {
        if existing_labels.get(k) != Some(v) {
            return false;
        }
    }

    true
}

/// Extracts and validates [`ClusterAccess`] from a Stream's exported `vc-<name>-access` Secret
/// (`SPEC.md` §4.4 item 2, §7.3, U6).
pub fn extract_cluster_access_from_secret(
    stream: &StreamName,
    secret: &Secret,
) -> Result<ClusterAccess, DeliveryError> {
    let Some(data) = secret.data.as_ref() else {
        return Err(DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "exported access Secret contains no data map",
        });
    };

    let Some(raw_bytes) = data.get(KUBECONFIG_SECRET_KEY) else {
        return Err(DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "exported access Secret is missing required `config` entry",
        });
    };

    if raw_bytes.0.is_empty() {
        return Err(DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "exported kubeconfig `config` entry is empty",
        });
    }
    if raw_bytes.0.len() > MAX_KUBECONFIG_BYTES {
        return Err(DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "exported kubeconfig exceeds maximum allowed size",
        });
    }

    let yaml_text =
        core::str::from_utf8(&raw_bytes.0).map_err(|_| DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "exported kubeconfig is not valid UTF-8",
        })?;

    parse_kubeconfig_yaml(stream, yaml_text)
}

/// Parses an exported Kubernetes kubeconfig YAML document via
/// `workspace_model::strict_yaml::parse_strict_yaml` (`SPEC.md` D20), refusing ambiguous/unsafe
/// YAML features, local file-path credential references, insecure TLS settings, and cross-Stream
/// or cross-installation server URLs (`W31`).
///
/// Error messages never echo raw YAML tokens, certificates, private keys, or bearer tokens.
pub fn parse_kubeconfig_yaml(
    stream: &StreamName,
    yaml_text: &str,
) -> Result<ClusterAccess, DeliveryError> {
    if yaml_text.len() > MAX_KUBECONFIG_BYTES {
        return Err(DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "exported kubeconfig exceeds maximum allowed size",
        });
    }

    let root = parse_strict_yaml(yaml_text).map_err(|_| DeliveryError::InvalidKubeconfig {
        stream: stream.as_str().to_owned(),
        reason: "exported kubeconfig failed strict YAML validation",
    })?;

    let root_map = root
        .as_object()
        .ok_or_else(|| DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig root must be a YAML mapping",
        })?;

    let clusters = parse_named_entries(root_map, "clusters", "cluster", stream)?;
    let users = parse_named_entries(root_map, "users", "user", stream)?;
    let contexts = parse_optional_named_entries(root_map, "contexts", "context", stream)?;

    let current_context = match root_map.get("current-context") {
        None | Some(Value::Null) => None,
        Some(node) => {
            let s = node
                .as_str()
                .ok_or_else(|| DeliveryError::InvalidKubeconfig {
                    stream: stream.as_str().to_owned(),
                    reason: "`current-context` must be a string",
                })?;
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
    };

    let (cluster_map, user_map) =
        resolve_cluster_and_user(&clusters, &users, &contexts, current_context, stream)?;

    // Refuse any local filesystem path credential references in either map independently so a
    // `null` in `cluster` can never mask a file path in `user`.
    for forbidden_file_key in [
        "certificate-authority",
        "client-certificate",
        "client-key",
        "tokenFile",
    ] {
        let in_cluster = cluster_map
            .get(forbidden_file_key)
            .is_some_and(|v| !v.is_null());
        let in_user = user_map
            .get(forbidden_file_key)
            .is_some_and(|v| !v.is_null());
        if in_cluster || in_user {
            return Err(DeliveryError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "file-path credential references are forbidden; inline base64 data is required",
            });
        }
    }

    // Refuse insecure-skip-tls-verify: true unconditionally (parse_strict_yaml already rejects
    // YAML 1.1 plain `yes`/`on` booleans).
    if let Some(insecure_node) = cluster_map.get("insecure-skip-tls-verify") {
        let is_insecure = match insecure_node {
            Value::Bool(b) => *b,
            Value::Null => false,
            _ => {
                return Err(DeliveryError::InvalidKubeconfig {
                    stream: stream.as_str().to_owned(),
                    reason: "`insecure-skip-tls-verify` must be a boolean",
                });
            }
        };
        if is_insecure {
            return Err(DeliveryError::InsecureTlsForbidden {
                stream: stream.as_str().to_owned(),
            });
        }
    }

    let raw_server = cluster_map
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig cluster is missing `server` URL",
        })?;
    let canonical_server = validate_kubeconfig_server_url(stream, raw_server)?;

    let raw_ca = cluster_map
        .get("certificate-authority-data")
        .and_then(Value::as_str)
        .ok_or_else(|| DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig cluster is missing required `certificate-authority-data`",
        })?;
    let canonical_ca =
        canonicalize_std_base64(raw_ca).map_err(|_| DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "`certificate-authority-data` is not valid RFC 4648 base64",
        })?;

    let raw_cert = optional_non_empty_str(user_map, "client-certificate-data", stream)?;
    let raw_key = optional_non_empty_str(user_map, "client-key-data", stream)?;
    let raw_token = optional_non_empty_str(user_map, "token", stream)?;

    let auth = match (raw_cert, raw_key, raw_token) {
        (Some(cert), Some(key), _) => {
            let clean_cert =
                canonicalize_std_base64(cert).map_err(|_| DeliveryError::InvalidKubeconfig {
                    stream: stream.as_str().to_owned(),
                    reason: "`client-certificate-data` is not valid RFC 4648 base64",
                })?;
            let clean_key =
                canonicalize_std_base64(key).map_err(|_| DeliveryError::InvalidKubeconfig {
                    stream: stream.as_str().to_owned(),
                    reason: "`client-key-data` is not valid RFC 4648 base64",
                })?;
            ClusterAuth::ClientCert {
                cert_data: Redacted::new(clean_cert),
                key_data: Redacted::new(clean_key),
            }
        }
        (Some(_), None, _) | (None, Some(_), _) => {
            return Err(DeliveryError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "mTLS requires both `client-certificate-data` and `client-key-data`",
            });
        }
        (None, None, Some(token)) => {
            if token.bytes().any(|b| b.is_ascii_control()) || token.trim().is_empty() {
                return Err(DeliveryError::InvalidKubeconfig {
                    stream: stream.as_str().to_owned(),
                    reason: "bearer token must be non-empty and free of control characters",
                });
            }
            ClusterAuth::BearerToken {
                token: Redacted::new(token.to_owned()),
            }
        }
        (None, None, None) => {
            return Err(DeliveryError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "kubeconfig user must provide client certificate/key or bearer token",
            });
        }
    };

    Ok(ClusterAccess {
        stream: stream.clone(),
        server: canonical_server,
        ca_data: Redacted::new(canonical_ca),
        auth,
    })
}

type JsonMap = Map<String, Value>;
type NamedSectionMap<'a> = BTreeMap<&'a str, &'a JsonMap>;

fn optional_non_empty_str<'a>(
    map: &'a JsonMap,
    key: &'static str,
    stream: &StreamName,
) -> Result<Option<&'a str>, DeliveryError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(node) => {
            let s = node
                .as_str()
                .ok_or_else(|| DeliveryError::InvalidKubeconfig {
                    stream: stream.as_str().to_owned(),
                    reason: "kubeconfig credential field must be a string",
                })?;
            if s.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(s))
            }
        }
    }
}

fn validate_kubeconfig_server_url(
    stream: &StreamName,
    raw_server: &str,
) -> Result<String, DeliveryError> {
    let canonical = DeliveryConfig::virtual_cluster_server_url(stream);
    let default_port_form = format!(
        "https://vc-{}.stream-{}.svc",
        stream.as_str(),
        stream.as_str()
    );
    let trimmed = raw_server.strip_suffix('/').unwrap_or(raw_server);
    if trimmed == canonical || trimmed == default_port_form {
        Ok(canonical)
    } else {
        Err(DeliveryError::ServerUrlMismatch {
            stream: stream.as_str().to_owned(),
        })
    }
}

fn parse_named_entries<'a>(
    root: &'a JsonMap,
    list_key: &'static str,
    inner_key: &'static str,
    stream: &StreamName,
) -> Result<NamedSectionMap<'a>, DeliveryError> {
    let Some(list_node) = root.get(list_key) else {
        return Err(DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig is missing required section",
        });
    };
    parse_named_entry_sequence(list_node, inner_key, stream)
}

fn parse_optional_named_entries<'a>(
    root: &'a JsonMap,
    list_key: &'static str,
    inner_key: &'static str,
    stream: &StreamName,
) -> Result<NamedSectionMap<'a>, DeliveryError> {
    match root.get(list_key) {
        None | Some(Value::Null) => Ok(BTreeMap::new()),
        Some(list_node) => parse_named_entry_sequence(list_node, inner_key, stream),
    }
}

fn parse_named_entry_sequence<'a>(
    list_node: &'a Value,
    inner_key: &'static str,
    stream: &StreamName,
) -> Result<NamedSectionMap<'a>, DeliveryError> {
    let items = list_node
        .as_array()
        .ok_or_else(|| DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig section must be a YAML sequence",
        })?;
    let mut map = BTreeMap::new();
    for item in items {
        let entry = item
            .as_object()
            .ok_or_else(|| DeliveryError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "kubeconfig list entry must be a YAML mapping",
            })?;
        let name = entry
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DeliveryError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "kubeconfig list entry is missing string `name`",
            })?;
        let inner = entry
            .get(inner_key)
            .and_then(Value::as_object)
            .ok_or_else(|| DeliveryError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "kubeconfig list entry is missing nested mapping",
            })?;
        if map.insert(name, inner).is_some() {
            return Err(DeliveryError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "kubeconfig contains duplicate named entries",
            });
        }
    }
    Ok(map)
}

fn resolve_cluster_and_user<'a>(
    clusters: &NamedSectionMap<'a>,
    users: &NamedSectionMap<'a>,
    contexts: &NamedSectionMap<'a>,
    current_context: Option<&str>,
    stream: &StreamName,
) -> Result<(&'a JsonMap, &'a JsonMap), DeliveryError> {
    if let Some(ctx_name) = current_context {
        let ctx = contexts
            .get(ctx_name)
            .ok_or_else(|| DeliveryError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "`current-context` does not match any declared context",
            })?;
        return resolve_from_context(clusters, users, ctx, stream);
    }

    if contexts.len() == 1
        && let Some((_, ctx)) = contexts.iter().next()
    {
        return resolve_from_context(clusters, users, ctx, stream);
    }

    if contexts.is_empty()
        && clusters.len() == 1
        && users.len() == 1
        && let (Some((_, cluster)), Some((_, user))) = (clusters.iter().next(), users.iter().next())
    {
        return Ok((cluster, user));
    }

    Err(DeliveryError::InvalidKubeconfig {
        stream: stream.as_str().to_owned(),
        reason: "kubeconfig context is missing or ambiguous",
    })
}

fn resolve_from_context<'a>(
    clusters: &NamedSectionMap<'a>,
    users: &NamedSectionMap<'a>,
    ctx: &'a JsonMap,
    stream: &StreamName,
) -> Result<(&'a JsonMap, &'a JsonMap), DeliveryError> {
    let cluster_name = ctx
        .get("cluster")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig context is missing `cluster` reference",
        })?;
    let user_name = ctx
        .get("user")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig context is missing `user` reference",
        })?;

    let cluster = clusters
        .get(cluster_name)
        .ok_or_else(|| DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig context references unknown cluster",
        })?;
    let user = users
        .get(user_name)
        .ok_or_else(|| DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig context references unknown user",
        })?;
    Ok((cluster, user))
}

/// Strictly validates an RFC 4648 standard base64 string (stripping ASCII whitespace line-wraps),
/// enforces canonical zero padding bits and non-empty decoded bytes, and returns a clean
/// single-line standard base64 string matching `schemas/contracts/delivery.schema.json`.
pub fn canonicalize_std_base64(raw: &str) -> Result<String, &'static str> {
    let mut clean = Vec::with_capacity(raw.len());
    for b in raw.bytes() {
        if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
            continue;
        }
        clean.push(b);
    }

    if clean.len() < 4 || !clean.len().is_multiple_of(4) {
        return Err("base64 length must be a non-zero multiple of 4");
    }

    let last_chunk_idx = (clean.len() / 4) - 1;
    let (chunks, _) = clean.as_chunks::<4>();
    for (idx, chunk) in chunks.iter().enumerate() {
        if b64_val(chunk[0]).is_none() {
            return Err("invalid base64 character");
        }
        let Some(v1) = b64_val(chunk[1]) else {
            return Err("invalid base64 character");
        };

        if chunk[2] == b'=' {
            if chunk[3] != b'=' || idx != last_chunk_idx || (v1 & 0x0f) != 0 {
                return Err("invalid base64 padding");
            }
        } else {
            let Some(v2) = b64_val(chunk[2]) else {
                return Err("invalid base64 character");
            };
            if chunk[3] == b'=' {
                if idx != last_chunk_idx || (v2 & 0x03) != 0 {
                    return Err("invalid base64 padding");
                }
            } else if b64_val(chunk[3]).is_none() {
                return Err("invalid base64 character");
            }
        }
    }

    String::from_utf8(clean).map_err(|_| "base64 must be ASCII")
}

const fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_std_base64_accepts_wrapped_valid_and_rejects_malformed() {
        // "hello" -> "aGVsbG8="
        assert_eq!(
            canonicalize_std_base64("aGVs\nbG8=\r\n").unwrap(),
            "aGVsbG8="
        );
        // "a" -> "YQ=="
        assert_eq!(canonicalize_std_base64("YQ==").unwrap(), "YQ==");
        // Non-zero pad bits ("YR==" has bit 0 set in low 4 bits) -> rejected.
        assert!(canonicalize_std_base64("YR==").is_err());
        // Wrong length / invalid alphabet / empty -> rejected.
        assert!(canonicalize_std_base64("").is_err());
        assert!(canonicalize_std_base64("abc").is_err());
        assert!(canonicalize_std_base64("aGVsbG8!").is_err());
    }

    #[test]
    fn parse_kubeconfig_yaml_extracts_mtls_and_bearer_and_refuses_unsafe_inputs() {
        let stream = StreamName::parse("harbor").unwrap();
        let mtls_yaml = r#"
apiVersion: v1
kind: Config
current-context: vc
clusters:
  - name: vc
    cluster:
      server: https://vc-harbor.stream-harbor.svc:443
      certificate-authority-data: Q0EtQ0VSVC1WMQ==
contexts:
  - name: vc
    context:
      cluster: vc
      user: vc
users:
  - name: vc
    user:
      client-certificate-data: Q0xJRU5ULUNFUlQtVjE=
      client-key-data: Q0xJRU5ULUtFWS1WMQ==
"#;
        let access = parse_kubeconfig_yaml(&stream, mtls_yaml).unwrap();
        assert_eq!(access.server, "https://vc-harbor.stream-harbor.svc:443");
        assert_eq!(access.ca_data.expose(), "Q0EtQ0VSVC1WMQ==");
        assert!(matches!(access.auth, ClusterAuth::ClientCert { .. }));

        // Bearer token auth works with verified CA.
        let bearer_yaml = r#"
apiVersion: v1
kind: Config
clusters:
  - name: vc
    cluster:
      server: https://vc-harbor.stream-harbor.svc
      certificate-authority-data: Q0EtQ0VSVC1WMQ==
users:
  - name: vc
    user:
      token: "0012345-synthetic-bearer-token"
"#;
        let bearer_access = parse_kubeconfig_yaml(&stream, bearer_yaml).unwrap();
        assert_eq!(
            bearer_access.server,
            "https://vc-harbor.stream-harbor.svc:443"
        );
        assert!(matches!(
            bearer_access.auth,
            ClusterAuth::BearerToken { .. }
        ));

        // Insecure TLS refused (including YAML 1.1 ambiguous `yes` rejected by strict YAML).
        let insecure_yaml = r#"
apiVersion: v1
kind: Config
clusters:
  - name: vc
    cluster:
      server: https://vc-harbor.stream-harbor.svc:443
      insecure-skip-tls-verify: true
      certificate-authority-data: Q0EtQ0VSVC1WMQ==
users:
  - name: vc
    user:
      token: synthetic-token
"#;
        assert_eq!(
            parse_kubeconfig_yaml(&stream, insecure_yaml)
                .unwrap_err()
                .code(),
            "delivery-insecure-tls-forbidden"
        );

        let ambiguous_insecure = insecure_yaml.replace("true", "yes");
        assert_eq!(
            parse_kubeconfig_yaml(&stream, &ambiguous_insecure)
                .unwrap_err()
                .code(),
            "delivery-kubeconfig-invalid"
        );

        // Wrong stream server URL refused (W31).
        let wrong_server = mtls_yaml.replace("harbor", "other");
        assert_eq!(
            parse_kubeconfig_yaml(&stream, &wrong_server)
                .unwrap_err()
                .code(),
            "delivery-server-url-mismatch"
        );

        // File-path credential reference in user map NOT masked by null in cluster map.
        let masked_lfi_yaml = r#"
apiVersion: v1
kind: Config
clusters:
  - name: vc
    cluster:
      server: https://vc-harbor.stream-harbor.svc:443
      certificate-authority-data: Q0EtQ0VSVC1WMQ==
      client-key: null
users:
  - name: vc
    user:
      client-key: /etc/hosts
      token: synthetic-token
"#;
        assert_eq!(
            parse_kubeconfig_yaml(&stream, masked_lfi_yaml)
                .unwrap_err()
                .code(),
            "delivery-kubeconfig-invalid"
        );

        // YAML anchor & undefined alias both refused by strict YAML.
        let anchor_yaml = r#"
apiVersion: v1
kind: Config
clusters:
  - name: &n vc
    cluster:
      server: https://vc-harbor.stream-harbor.svc:443
      certificate-authority-data: Q0EtQ0VSVC1WMQ==
users:
  - name: *n
    user:
      token: synthetic-token
"#;
        assert_eq!(
            parse_kubeconfig_yaml(&stream, anchor_yaml)
                .unwrap_err()
                .code(),
            "delivery-kubeconfig-invalid"
        );
    }
}
