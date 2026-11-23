//! Argo CD implementation of [`DeliveryAdapter`] and hardened kubeconfig extractor (`SPEC.md`
//! §§4.4, 4.6, 5.5, 7.3; `W6`, `W18`, `W31`, `W33`).
//!
//! Feature: WS5
//!
//! - Parses exported virtual-cluster kubeconfig Secrets (`vc-<name>-access`) via `saphyr-parser`
//!   without ever logging credentials or reading local filesystem paths referenced in YAML.
//! - Writes, updates, and deletes `argocd.argoproj.io/secret-type: cluster` Secrets strictly
//!   within `installation.delivery.namespace`, targeting
//!   `https://vc-<name>.stream-<name>.svc:443` with `tlsClientConfig.insecure: false`.
//! - Enforces a strict ownership guard (`<labelPrefix>/managed-by: workspace-controller` AND
//!   `<labelPrefix>/installation: <installation.name>` AND cluster secret-type/stream labels) so
//!   unrelated Secrets can never be overwritten or deleted.

use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use saphyr_parser::{Event, Parser, ScalarStyle};
use serde::Serialize;
use workspace_model::domain::StreamName;
use workspace_model::error::Redacted;

use crate::delivery::adapter::{
    ARGOCD_SECRET_TYPE_CLUSTER_VALUE, ARGOCD_SECRET_TYPE_LABEL_KEY, ClusterAccess, ClusterAuth,
    DeliveryAction, DeliveryAdapter, DeliveryConfig, DeliveryError, MANAGED_BY_VALUE,
};
use crate::delivery::kube_store::DeliverySecretStore;

/// Maximum permitted kubeconfig YAML byte size in `vc-<name>-access` (1 MiB DoS bound).
const MAX_KUBECONFIG_BYTES: usize = 1024 * 1024;

/// Maximum permitted YAML container nesting depth inside an exported kubeconfig.
const MAX_KUBECONFIG_DEPTH: usize = 32;

/// Key holding the exported kubeconfig YAML inside `vc-<name>-access` (`SPEC.md` §4.4, U6).
pub const KUBECONFIG_SECRET_KEY: &str = "config";

/// Argo CD implementation of [`DeliveryAdapter`] backed by a [`DeliverySecretStore`].
#[derive(Clone)]
pub struct ArgoCdDeliveryAdapter<S> {
    config: DeliveryConfig,
    store: S,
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
        Ok(Self { config, store })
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

        match self.store.get_delivery_secret(&secret_name).await? {
            None => {
                self.store.create_delivery_secret(&desired).await?;
                Ok(DeliveryAction::Created)
            }
            Some(existing) => {
                verify_owned_secret(&self.config, &existing, Some(&access.stream))?;
                if is_secret_in_sync(&self.config, &existing, &desired) {
                    return Ok(DeliveryAction::Noop);
                }
                let updated = merge_owned_secret_update(&self.config, &existing, desired);
                self.store
                    .replace_delivery_secret(&secret_name, &updated)
                    .await?;
                Ok(DeliveryAction::Updated)
            }
        }
    }

    async fn remove_cluster_registration(
        &self,
        stream: &StreamName,
    ) -> Result<DeliveryAction, DeliveryError> {
        let secret_name = self.config.cluster_secret_name(stream);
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

        if deleted {
            Ok(DeliveryAction::Deleted)
        } else {
            Ok(DeliveryAction::Noop)
        }
    }

    async fn list_owned_registrations(&self) -> Result<Vec<StreamName>, DeliveryError> {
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

/// Builds the canonical Argo CD cluster `Secret` for `access`.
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

    let fingerprint = compute_secret_fingerprint(
        access.stream.as_str(),
        &access.server,
        config_json.as_bytes(),
    );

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

    let mut annotations = BTreeMap::new();
    annotations.insert(config.fingerprint_annotation_key(), fingerprint);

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
            annotations: Some(annotations),
            ..ObjectMeta::default()
        },
        type_: Some("Opaque".to_owned()),
        data: Some(data),
        ..Secret::default()
    })
}

fn is_secret_in_sync(config: &DeliveryConfig, existing: &Secret, desired: &Secret) -> bool {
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

    let fp_key = config.fingerprint_annotation_key();
    let existing_fp = existing
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(&fp_key));
    let desired_fp = desired
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(&fp_key));

    existing_fp.is_some() && existing_fp == desired_fp
}

fn merge_owned_secret_update(
    config: &DeliveryConfig,
    existing: &Secret,
    desired: Secret,
) -> Secret {
    let mut labels = existing.metadata.labels.clone().unwrap_or_default();
    if let Some(desired_labels) = desired.metadata.labels {
        for (k, v) in desired_labels {
            labels.insert(k, v);
        }
    }

    let mut annotations = existing.metadata.annotations.clone().unwrap_or_default();
    let fp_key = config.fingerprint_annotation_key();
    if let Some(fp_val) = desired
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(&fp_key))
    {
        annotations.insert(fp_key, fp_val.clone());
    }

    Secret {
        metadata: ObjectMeta {
            name: desired.metadata.name,
            namespace: desired.metadata.namespace,
            uid: existing.metadata.uid.clone(),
            resource_version: existing.metadata.resource_version.clone(),
            creation_timestamp: existing.metadata.creation_timestamp.clone(),
            finalizers: existing.metadata.finalizers.clone(),
            labels: Some(labels),
            annotations: Some(annotations),
            ..ObjectMeta::default()
        },
        type_: Some("Opaque".to_owned()),
        data: desired.data,
        ..Secret::default()
    }
}

/// Computes a non-reversible `sha256:<hex>` fingerprint over canonical cluster Secret fields.
fn compute_secret_fingerprint(name: &str, server: &str, config_json: &[u8]) -> String {
    let mut preimage = Vec::with_capacity(name.len() + server.len() + config_json.len() + 2);
    preimage.extend_from_slice(name.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(server.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(config_json);
    format!("sha256:{}", sha256_hex(&preimage))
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

/// Parses an exported Kubernetes kubeconfig YAML document with `saphyr-parser`, refusing
/// ambiguous/unsafe YAML features, local file-path credential references, insecure TLS settings,
/// and cross-Stream or cross-installation server URLs (`W31`).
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

    let root =
        parse_hardened_yaml(yaml_text).map_err(|reason| DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason,
        })?;

    let root_map = root
        .as_mapping()
        .ok_or_else(|| DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig root must be a YAML mapping",
        })?;

    let clusters = parse_named_entries(root_map, "clusters", "cluster", stream)?;
    let users = parse_named_entries(root_map, "users", "user", stream)?;
    let contexts = parse_optional_named_entries(root_map, "contexts", "context", stream)?;

    let current_context = match root_map.get("current-context") {
        None | Some(YamlNode::Null) => None,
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

    // Refuse any local filesystem path references so untrusted kubeconfigs cannot request LFI.
    for forbidden_file_key in [
        "certificate-authority",
        "client-certificate",
        "client-key",
        "tokenFile",
    ] {
        if let Some(node) = cluster_map
            .get(forbidden_file_key)
            .or_else(|| user_map.get(forbidden_file_key))
            && !matches!(node, YamlNode::Null)
        {
            return Err(DeliveryError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "file-path credential references are forbidden; inline base64 data is required",
            });
        }
    }

    // Refuse insecure-skip-tls-verify: true unconditionally.
    if let Some(insecure_node) = cluster_map.get("insecure-skip-tls-verify") {
        let is_insecure = match insecure_node {
            YamlNode::Bool(b) => *b,
            YamlNode::Str(s) => s.eq_ignore_ascii_case("true"),
            YamlNode::Null => false,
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
        .and_then(YamlNode::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig cluster is missing `server` URL",
        })?;
    let canonical_server = validate_kubeconfig_server_url(stream, raw_server)?;

    let raw_ca = cluster_map
        .get("certificate-authority-data")
        .and_then(YamlNode::as_str)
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

fn optional_non_empty_str<'a>(
    map: &'a BTreeMap<String, YamlNode>,
    key: &'static str,
    stream: &StreamName,
) -> Result<Option<&'a str>, DeliveryError> {
    match map.get(key) {
        None | Some(YamlNode::Null) => Ok(None),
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
    root: &'a BTreeMap<String, YamlNode>,
    list_key: &'static str,
    inner_key: &'static str,
    stream: &StreamName,
) -> Result<BTreeMap<&'a str, &'a BTreeMap<String, YamlNode>>, DeliveryError> {
    let Some(list_node) = root.get(list_key) else {
        return Err(DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig is missing required section",
        });
    };
    parse_named_entry_sequence(list_node, inner_key, stream)
}

fn parse_optional_named_entries<'a>(
    root: &'a BTreeMap<String, YamlNode>,
    list_key: &'static str,
    inner_key: &'static str,
    stream: &StreamName,
) -> Result<BTreeMap<&'a str, &'a BTreeMap<String, YamlNode>>, DeliveryError> {
    match root.get(list_key) {
        None | Some(YamlNode::Null) => Ok(BTreeMap::new()),
        Some(list_node) => parse_named_entry_sequence(list_node, inner_key, stream),
    }
}

fn parse_named_entry_sequence<'a>(
    list_node: &'a YamlNode,
    inner_key: &'static str,
    stream: &StreamName,
) -> Result<BTreeMap<&'a str, &'a BTreeMap<String, YamlNode>>, DeliveryError> {
    let items = list_node
        .as_sequence()
        .ok_or_else(|| DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig section must be a YAML sequence",
        })?;
    let mut map = BTreeMap::new();
    for item in items {
        let entry = item
            .as_mapping()
            .ok_or_else(|| DeliveryError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "kubeconfig list entry must be a YAML mapping",
            })?;
        let name = entry
            .get("name")
            .and_then(YamlNode::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DeliveryError::InvalidKubeconfig {
                stream: stream.as_str().to_owned(),
                reason: "kubeconfig list entry is missing string `name`",
            })?;
        let inner = entry
            .get(inner_key)
            .and_then(YamlNode::as_mapping)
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

type YamlMapping = BTreeMap<String, YamlNode>;
type NamedSectionMap<'a> = BTreeMap<&'a str, &'a YamlMapping>;

fn resolve_cluster_and_user<'a>(
    clusters: &NamedSectionMap<'a>,
    users: &NamedSectionMap<'a>,
    contexts: &NamedSectionMap<'a>,
    current_context: Option<&str>,
    stream: &StreamName,
) -> Result<(&'a YamlMapping, &'a YamlMapping), DeliveryError> {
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
    ctx: &'a YamlMapping,
    stream: &StreamName,
) -> Result<(&'a YamlMapping, &'a YamlMapping), DeliveryError> {
    let cluster_name = ctx
        .get("cluster")
        .and_then(YamlNode::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DeliveryError::InvalidKubeconfig {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig context is missing `cluster` reference",
        })?;
    let user_name = ctx
        .get("user")
        .and_then(YamlNode::as_str)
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

enum YamlNode {
    Null,
    Bool(bool),
    Str(String),
    Seq(Vec<YamlNode>),
    Map(BTreeMap<String, YamlNode>),
}

impl YamlNode {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_sequence(&self) -> Option<&[YamlNode]> {
        match self {
            Self::Seq(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    fn as_mapping(&self) -> Option<&BTreeMap<String, YamlNode>> {
        match self {
            Self::Map(map) => Some(map),
            _ => None,
        }
    }
}

enum YamlFrame {
    Seq(Vec<YamlNode>),
    Map {
        entries: BTreeMap<String, YamlNode>,
        pending_key: Option<String>,
    },
}

/// Hardened single-document YAML parser built directly on `saphyr-parser`.
///
/// Refuses `%YAML`/`%TAG` directives, anchors, aliases, explicit tags, merge keys (`<<`),
/// duplicate keys, multiple documents, non-string keys, and excessive container nesting, while
/// returning static error messages that never echo secret scalar contents.
fn parse_hardened_yaml(input: &str) -> Result<YamlNode, &'static str> {
    for raw_line in input.lines() {
        let trimmed = raw_line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("%YAML") || trimmed.starts_with("%TAG") {
            return Err("YAML directives are forbidden in exported kubeconfig");
        }
        break;
    }

    let mut parser = Parser::new_from_str(input);
    let mut stack: Vec<YamlFrame> = Vec::new();
    let mut root: Option<YamlNode> = None;
    let mut doc_count: usize = 0;
    let mut in_document = false;

    for item in &mut parser {
        let (event, _span) = item.map_err(|_| "invalid YAML syntax in exported kubeconfig")?;
        match event {
            Event::Nothing | Event::StreamStart | Event::StreamEnd => {}
            Event::DocumentStart(_) => {
                doc_count = doc_count.saturating_add(1);
                if doc_count > 1 {
                    return Err("multiple YAML documents are forbidden in exported kubeconfig");
                }
                in_document = true;
            }
            Event::DocumentEnd => {
                in_document = false;
            }
            Event::Alias(_) => {
                return Err("YAML aliases are forbidden in exported kubeconfig");
            }
            Event::SequenceStart(anchor_id, tag) => {
                if anchor_id != 0 || tag.is_some() {
                    return Err("YAML anchors and tags are forbidden in exported kubeconfig");
                }
                if expecting_map_key(&stack) {
                    return Err("YAML mapping keys must be strings");
                }
                if stack.len() >= MAX_KUBECONFIG_DEPTH {
                    return Err("kubeconfig YAML nesting exceeds maximum depth");
                }
                stack.push(YamlFrame::Seq(Vec::new()));
            }
            Event::SequenceEnd => {
                let Some(YamlFrame::Seq(items)) = stack.pop() else {
                    return Err("mismatched YAML sequence end");
                };
                attach_yaml_node(&mut stack, &mut root, YamlNode::Seq(items))?;
            }
            Event::MappingStart(anchor_id, tag) => {
                if anchor_id != 0 || tag.is_some() {
                    return Err("YAML anchors and tags are forbidden in exported kubeconfig");
                }
                if expecting_map_key(&stack) {
                    return Err("YAML mapping keys must be strings");
                }
                if stack.len() >= MAX_KUBECONFIG_DEPTH {
                    return Err("kubeconfig YAML nesting exceeds maximum depth");
                }
                stack.push(YamlFrame::Map {
                    entries: BTreeMap::new(),
                    pending_key: None,
                });
            }
            Event::MappingEnd => {
                let Some(YamlFrame::Map {
                    entries,
                    pending_key: None,
                }) = stack.pop()
                else {
                    return Err("mismatched or incomplete YAML mapping");
                };
                attach_yaml_node(&mut stack, &mut root, YamlNode::Map(entries))?;
            }
            Event::Scalar(raw, style, anchor_id, tag) => {
                if anchor_id != 0 || tag.is_some() {
                    return Err("YAML anchors and tags are forbidden in exported kubeconfig");
                }
                if !in_document {
                    return Err("scalar outside YAML document");
                }
                if expecting_map_key(&stack) {
                    if style == ScalarStyle::Plain && raw == "<<" {
                        return Err("YAML merge keys are forbidden in exported kubeconfig");
                    }
                    if raw.is_empty() && style == ScalarStyle::Plain {
                        return Err("empty YAML mapping key is forbidden");
                    }
                    let Some(YamlFrame::Map {
                        entries,
                        pending_key,
                    }) = stack.last_mut()
                    else {
                        return Err("internal YAML parser state error");
                    };
                    if entries.contains_key(raw.as_ref()) {
                        return Err("duplicate YAML mapping key in exported kubeconfig");
                    }
                    *pending_key = Some(raw.into_owned());
                } else {
                    let node = match style {
                        ScalarStyle::Plain => match raw.as_ref() {
                            "" | "null" | "~" => YamlNode::Null,
                            "true" | "True" | "TRUE" => YamlNode::Bool(true),
                            "false" | "False" | "FALSE" => YamlNode::Bool(false),
                            _ => YamlNode::Str(raw.into_owned()),
                        },
                        ScalarStyle::SingleQuoted
                        | ScalarStyle::DoubleQuoted
                        | ScalarStyle::Literal
                        | ScalarStyle::Folded => YamlNode::Str(raw.into_owned()),
                    };
                    attach_yaml_node(&mut stack, &mut root, node)?;
                }
            }
        }
    }

    if !stack.is_empty() {
        return Err("unclosed YAML container in exported kubeconfig");
    }

    root.ok_or("exported kubeconfig contains no YAML document")
}

fn expecting_map_key(stack: &[YamlFrame]) -> bool {
    matches!(
        stack.last(),
        Some(YamlFrame::Map {
            pending_key: None,
            ..
        })
    )
}

fn attach_yaml_node(
    stack: &mut [YamlFrame],
    root: &mut Option<YamlNode>,
    node: YamlNode,
) -> Result<(), &'static str> {
    match stack.last_mut() {
        None => {
            if root.is_some() {
                return Err("multiple YAML root values are forbidden");
            }
            *root = Some(node);
            Ok(())
        }
        Some(YamlFrame::Seq(items)) => {
            items.push(node);
            Ok(())
        }
        Some(YamlFrame::Map {
            entries,
            pending_key,
        }) => {
            let key = pending_key
                .take()
                .ok_or("YAML mapping value without preceding key")?;
            entries.insert(key, node);
            Ok(())
        }
    }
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
        let Some(v0) = b64_val(chunk[0]) else {
            return Err("invalid base64 character");
        };
        let Some(v1) = b64_val(chunk[1]) else {
            return Err("invalid base64 character");
        };
        let _ = v0;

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

/// Pure safe Rust FIPS 180-4 SHA-256 returning a 64-character lowercase hexadecimal digest.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len().saturating_add(72));
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (blocks, _) = padded.as_chunks::<64>();
    for block in blocks {
        let mut w = [0_u32; 64];
        let (words, _) = block.as_chunks::<4>();
        for (i, word) in words.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for word in state {
        for byte in word.to_be_bytes() {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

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

        // Insecure TLS refused.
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

        // Wrong stream server URL refused (W31).
        let wrong_server = mtls_yaml.replace("harbor", "other");
        assert_eq!(
            parse_kubeconfig_yaml(&stream, &wrong_server)
                .unwrap_err()
                .code(),
            "delivery-server-url-mismatch"
        );

        // File-path credential reference refused (no host LFI).
        let lfi_yaml = r#"
apiVersion: v1
kind: Config
clusters:
  - name: vc
    cluster:
      server: https://vc-harbor.stream-harbor.svc:443
      certificate-authority: /etc/hosts
users:
  - name: vc
    user:
      token: synthetic-token
"#;
        assert_eq!(
            parse_kubeconfig_yaml(&stream, lfi_yaml).unwrap_err().code(),
            "delivery-kubeconfig-invalid"
        );

        // YAML anchor refused.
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
