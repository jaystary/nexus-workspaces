//! Read-only Kubernetes Stream discovery and public-CA-only extractor for the connect page
//! (`SPEC.md` §§4.4, 5.6, 5.8, 5.10, `W31`, `WS-UX-1`, `WS-UX-3a`, `WS-UX-4a`).
//!
//! Feature: WS-UX-1, WS-UX-3a, WS-UX-4a
//!
//! Security boundary:
//! - Uses exclusively read-only targeted Kubernetes `get` operations (zero cluster-wide
//!   `Namespace` lists on page load, zero write or delete calls).
//! - Enforces `W31` installation isolation: ignores terminating namespaces, mismatched namespace
//!   names, foreign `<labelPrefix>/installation` values, and `detached` Streams.
//! - Extracts **ONLY** the public virtual API server CA (`clusters[].cluster.certificate-authority-data`)
//!   from `Secret/vc-<name>-access` on demand during `/kubeconfig/<stream>` downloads, never
//!   inspects `users[]`, decodes and validates the PEM via `parse_pem_ca_bundle` (zero
//!   `PRIVATE KEY` markers, valid ASN.1 X.509 `Certificate` blocks), and returns canonical
//!   single-line standard base64.

use core::future::Future;
use core::str::FromStr;
use std::collections::BTreeSet;

use k8s_openapi::api::core::v1::{Namespace, Secret};
use kube::Api;
use serde_json::Value;
use workspace_model::declarations::{
    DesktopCodexMode, DesktopRoutingJudge, DesktopStorageMode, DesktopWorkVolumeMode,
    is_desktop_path_overlapping_terminal,
};
use workspace_model::domain::{AccessMode, Lifecycle, RuntimeKind, StreamName};
use workspace_model::quantities::{is_desktop_work_volume_size, is_dns_label, parse_pem_ca_bundle};
use workspace_model::strict_yaml::parse_strict_yaml;

use crate::connect::links::is_safe_application_path;
use crate::connect::{ConnectConfig, ConnectError};
use crate::gate::client::encode_standard_base64;
use crate::rbac::KUBECONFIG_SECRET_KEY;

/// Maximum permitted byte length of an exported `vc-<name>-access` kubeconfig YAML (`1 MiB`).
const MAX_ACCESS_KUBECONFIG_BYTES: usize = 1024 * 1024;

/// Maximum permitted byte length of namespace portal annotations (`16 KiB`).
const MAX_PORTAL_ANNOTATION_BYTES: usize = 16 * 1024;

/// Maximum number of declared applications or roles parsed from namespace annotations.
const MAX_PORTAL_ENTRIES: usize = 32;

/// One validated browser application entry read from a Stream's host `Namespace` annotations
/// (`SPEC.md` §§5.8, 5.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectStreamApplication {
    pub service: String,
    pub path: String,
}

/// Validated hybrid in-browser desktop metadata read from a Stream's host `Namespace`
/// `<labelPrefix>/terminal-json` annotation (`SPEC.md` §§5.8, 5.10, `WS-UX-4a`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectStreamDesktop {
    pub enabled: bool,
    pub path: String,
    pub codex_mode: DesktopCodexMode,
    pub storage_mode: DesktopStorageMode,
    pub routing_judge: DesktopRoutingJudge,
    pub work_volume_mode: DesktopWorkVolumeMode,
    pub work_volume_size: Option<String>,
}

/// Validated interactive terminal workbench metadata read from a Stream's host `Namespace`
/// annotations (`SPEC.md` §§5.8, 5.10, `WS-UX-3a`, `WS-UX-4a`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectStreamTerminal {
    pub service: String,
    pub path: String,
    pub roles: Vec<String>,
    pub allow_native_attach: bool,
    pub cockpit_split_pane: bool,
    pub desktop: Option<ConnectStreamDesktop>,
}

/// Read-only metadata snapshot of a non-detached Stream belonging to this installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectStreamRecord {
    pub name: StreamName,
    pub namespace: String,
    pub lifecycle: Lifecycle,
    pub access: AccessMode,
    pub runtime: Option<RuntimeKind>,
    pub uses_kernel: bool,
    pub applications: Vec<ConnectStreamApplication>,
    pub application_roles: Vec<String>,
    pub terminal: Option<ConnectStreamTerminal>,
}

/// Strictly read-only storage boundary for the Stream connect page (`SPEC.md` §5.8).
pub trait ConnectStreamStore: Send + Sync {
    /// Fetches a single non-detached Stream belonging to this installation (`Ok(None)` if absent,
    /// terminating, foreign, or detached).
    fn get_stream(
        &self,
        stream: &StreamName,
    ) -> impl Future<Output = Result<Option<ConnectStreamRecord>, ConnectError>> + Send;

    /// Reads and validates ONLY the public X.509 virtual cluster CA (`certificate-authority-data`,
    /// canonical single-line base64) from `Secret/vc-<stream>-access` in `stream-<stream>`.
    ///
    /// Returns `Ok(None)` when the Secret is not yet created (`404 Not Found`). Never returns
    /// client certificates, private keys, or bearer tokens.
    fn get_stream_public_ca_b64(
        &self,
        stream: &StreamName,
    ) -> impl Future<Output = Result<Option<String>, ConnectError>> + Send;
}

/// Production read-only [`ConnectStreamStore`] backed by `kube::Client` (`SPEC.md` §5.6 items 1–2).
#[derive(Clone)]
pub struct KubeConnectStreamStore {
    client: kube::Client,
    namespaces: Api<Namespace>,
    installation_name: String,
    label_prefix: String,
}

impl KubeConnectStreamStore {
    /// Creates a read-only Kubernetes connect store bound strictly to `config`'s installation.
    #[must_use]
    pub fn new(client: kube::Client, config: &ConnectConfig) -> Self {
        Self {
            namespaces: Api::all(client.clone()),
            client,
            installation_name: config.installation_name().as_str().to_owned(),
            label_prefix: config.label_prefix().to_owned(),
        }
    }

    fn stream_label_key(&self) -> String {
        format!("{}/stream", self.label_prefix)
    }

    fn installation_label_key(&self) -> String {
        format!("{}/installation", self.label_prefix)
    }

    fn lifecycle_label_key(&self) -> String {
        format!("{}/lifecycle", self.label_prefix)
    }

    fn access_label_key(&self) -> String {
        format!("{}/access", self.label_prefix)
    }

    fn uses_kernel_label_key(&self) -> String {
        format!("{}/uses-kernel", self.label_prefix)
    }
}

impl ConnectStreamStore for KubeConnectStreamStore {
    async fn get_stream(
        &self,
        stream: &StreamName,
    ) -> Result<Option<ConnectStreamRecord>, ConnectError> {
        let ns_name = stream.namespace();
        let maybe_ns = self
            .namespaces
            .get_opt(&ns_name)
            .await
            .map_err(|err| classify_kube_store_error("get_stream_namespace", &err))?;

        Ok(maybe_ns
            .as_ref()
            .and_then(|ns| {
                parse_connect_stream_namespace(
                    &self.installation_name,
                    &self.stream_label_key(),
                    &self.installation_label_key(),
                    &self.lifecycle_label_key(),
                    &self.access_label_key(),
                    &self.uses_kernel_label_key(),
                    ns,
                )
            })
            .filter(|rec| rec.name == *stream))
    }

    async fn get_stream_public_ca_b64(
        &self,
        stream: &StreamName,
    ) -> Result<Option<String>, ConnectError> {
        let ns_name = stream.namespace();
        let secret_name = format!("vc-{}-access", stream.as_str());
        let secrets: Api<Secret> = Api::namespaced(self.client.clone(), &ns_name);
        let maybe_secret = secrets
            .get_opt(&secret_name)
            .await
            .map_err(|err| classify_kube_store_error("get_stream_access_secret", &err))?;
        let Some(secret) = maybe_secret else {
            return Ok(None);
        };
        let ca_b64 = extract_public_ca_b64_from_access_secret(stream, &secret)?;
        Ok(Some(ca_b64))
    }
}

/// Parses and validates a host [`Namespace`] into a non-detached [`ConnectStreamRecord`].
///
/// Rejects (returns `None`) any namespace that is terminating, detached, lacks required valid
/// Stream/lifecycle/access labels, mismatches `stream-<name>`, or carries a foreign installation
/// label (`W31`).
#[must_use]
pub fn parse_connect_stream_namespace(
    expected_installation: &str,
    stream_key: &str,
    installation_key: &str,
    lifecycle_key: &str,
    access_key: &str,
    uses_kernel_key: &str,
    ns: &Namespace,
) -> Option<ConnectStreamRecord> {
    if ns.metadata.deletion_timestamp.is_some() {
        return None;
    }
    let labels = ns.metadata.labels.as_ref()?;
    let ns_name = ns.metadata.name.as_deref()?;

    let raw_stream = labels.get(stream_key)?;
    let stream = StreamName::parse(raw_stream).ok()?;
    let expected_ns = stream.namespace();
    if ns_name != expected_ns {
        return None;
    }

    // Strict installation ownership check (`W31`): every Stream namespace rendered by
    // `charts/boundary` carries `<labelPrefix>/installation`; reject missing or foreign labels.
    if labels.get(installation_key).map(String::as_str) != Some(expected_installation) {
        return None;
    }

    let lifecycle = Lifecycle::from_str(labels.get(lifecycle_key)?).ok()?;
    if lifecycle == Lifecycle::Detached {
        return None;
    }

    let access = AccessMode::from_str(labels.get(access_key)?).ok()?;
    let runtime = match stream_key
        .strip_suffix("/stream")
        .and_then(|prefix| labels.get(&format!("{prefix}/runtime")))
    {
        Some(raw_rt) => Some(RuntimeKind::from_str(raw_rt).ok()?),
        None => None,
    };
    let uses_kernel = match labels.get(uses_kernel_key).map(String::as_str) {
        Some("true") => true,
        Some("false") | None => false,
        Some(_) => return None,
    };

    let (applications, application_roles) =
        parse_namespace_applications(stream_key, labels, ns.metadata.annotations.as_ref());
    let terminal = parse_namespace_terminal(stream_key, labels, ns.metadata.annotations.as_ref());

    Some(ConnectStreamRecord {
        name: stream,
        namespace: expected_ns,
        lifecycle,
        access,
        runtime,
        uses_kernel,
        applications,
        application_roles,
        terminal,
    })
}

fn parse_namespace_applications(
    stream_key: &str,
    labels: &std::collections::BTreeMap<String, String>,
    annotations: Option<&std::collections::BTreeMap<String, String>>,
) -> (Vec<ConnectStreamApplication>, Vec<String>) {
    let Some(prefix) = stream_key.strip_suffix("/stream") else {
        return (Vec::new(), Vec::new());
    };
    let apps_label_key = format!("{prefix}/applications");
    if labels.get(&apps_label_key).map(String::as_str) != Some("true") {
        return (Vec::new(), Vec::new());
    }
    let Some(anns) = annotations else {
        return (Vec::new(), Vec::new());
    };
    let apps_ann_key = format!("{prefix}/applications-json");
    let roles_ann_key = format!("{prefix}/application-roles-json");
    let (Some(raw_apps), Some(raw_roles)) = (anns.get(&apps_ann_key), anns.get(&roles_ann_key))
    else {
        return (Vec::new(), Vec::new());
    };
    if raw_apps.len() > MAX_PORTAL_ANNOTATION_BYTES || raw_roles.len() > MAX_PORTAL_ANNOTATION_BYTES
    {
        return (Vec::new(), Vec::new());
    }
    let (Ok(apps_val), Ok(roles_val)) = (
        serde_json::from_str::<Value>(raw_apps),
        serde_json::from_str::<Value>(raw_roles),
    ) else {
        return (Vec::new(), Vec::new());
    };
    let (Some(apps_arr), Some(roles_arr)) = (apps_val.as_array(), roles_val.as_array()) else {
        return (Vec::new(), Vec::new());
    };
    if apps_arr.is_empty()
        || roles_arr.is_empty()
        || apps_arr.len() > MAX_PORTAL_ENTRIES
        || roles_arr.len() > MAX_PORTAL_ENTRIES
    {
        return (Vec::new(), Vec::new());
    }

    let mut seen_services = BTreeSet::new();
    let mut seen_paths = BTreeSet::new();
    let mut parsed_apps = Vec::with_capacity(apps_arr.len());
    for item in apps_arr {
        let Some(obj) = item.as_object() else {
            return (Vec::new(), Vec::new());
        };
        if obj.len() != 2 {
            return (Vec::new(), Vec::new());
        }
        let (Some(service), Some(path)) = (
            obj.get("service").and_then(Value::as_str),
            obj.get("path").and_then(Value::as_str),
        ) else {
            return (Vec::new(), Vec::new());
        };
        if !is_valid_app_service_name(service)
            || !is_safe_application_path(path)
            || !seen_services.insert(service.to_owned())
            || !seen_paths.insert(path.to_owned())
        {
            return (Vec::new(), Vec::new());
        }
        parsed_apps.push(ConnectStreamApplication {
            service: service.to_owned(),
            path: path.to_owned(),
        });
    }

    let mut seen_roles = BTreeSet::new();
    let mut parsed_roles = Vec::with_capacity(roles_arr.len());
    for item in roles_arr {
        let Some(role) = item.as_str() else {
            return (Vec::new(), Vec::new());
        };
        if !is_dns_label(role) || !seen_roles.insert(role.to_owned()) {
            return (Vec::new(), Vec::new());
        }
        parsed_roles.push(role.to_owned());
    }

    (parsed_apps, parsed_roles)
}

fn parse_namespace_terminal(
    stream_key: &str,
    labels: &std::collections::BTreeMap<String, String>,
    annotations: Option<&std::collections::BTreeMap<String, String>>,
) -> Option<ConnectStreamTerminal> {
    let prefix = stream_key.strip_suffix("/stream")?;
    let term_label_key = format!("{prefix}/terminal");
    if labels.get(&term_label_key).map(String::as_str) != Some("true") {
        return None;
    }
    let anns = annotations?;
    let term_ann_key = format!("{prefix}/terminal-json");
    let raw_term = anns.get(&term_ann_key)?;
    if raw_term.len() > MAX_PORTAL_ANNOTATION_BYTES {
        return None;
    }
    let val = serde_json::from_str::<Value>(raw_term).ok()?;
    let obj = val.as_object()?;
    let expected_len = if obj.contains_key("desktop") { 10 } else { 9 };
    if obj.len() != expected_len {
        return None;
    }
    let service = obj.get("service").and_then(Value::as_str)?;
    let path = obj.get("path").and_then(Value::as_str)?;
    if !is_valid_app_service_name(service)
        || service == "mcp-ingress"
        || !is_safe_application_path(path)
    {
        return None;
    }
    let roles_arr = obj.get("roles").and_then(Value::as_array)?;
    if roles_arr.is_empty() || roles_arr.len() > MAX_PORTAL_ENTRIES {
        return None;
    }
    let mut seen_roles = BTreeSet::new();
    let mut roles = Vec::with_capacity(roles_arr.len());
    for item in roles_arr {
        let role = item.as_str()?;
        if !is_dns_label(role) || !seen_roles.insert(role.to_owned()) {
            return None;
        }
        roles.push(role.to_owned());
    }
    let max_per_user = obj.get("maxSessionsPerUser").and_then(Value::as_u64)?;
    let max_total = obj.get("maxTotalSessions").and_then(Value::as_u64)?;
    let warm_pool = obj.get("warmPoolSize").and_then(Value::as_u64)?;
    let idle_minutes = obj.get("idleTimeoutMinutes").and_then(Value::as_u64)?;
    if !(1..=workspace_model::MAX_TERMINAL_SESSIONS_PER_USER).contains(&max_per_user)
        || !(1..=workspace_model::MAX_TERMINAL_TOTAL_SESSIONS).contains(&max_total)
        || warm_pool > workspace_model::MAX_TERMINAL_WARM_POOL_SIZE
        || !(workspace_model::MIN_TERMINAL_IDLE_TIMEOUT_MINUTES
            ..=workspace_model::MAX_TERMINAL_IDLE_TIMEOUT_MINUTES)
            .contains(&idle_minutes)
        || max_total < max_per_user
        || warm_pool > max_total
    {
        return None;
    }
    let allow_native_attach = obj.get("allowNativeAttach").and_then(Value::as_bool)?;
    let cockpit_split_pane = obj.get("cockpitSplitPane").and_then(Value::as_bool)?;
    let desktop = match obj.get("desktop") {
        Some(raw_desktop) => Some(parse_namespace_terminal_desktop(path, raw_desktop)?),
        None => None,
    };

    Some(ConnectStreamTerminal {
        service: service.to_owned(),
        path: path.to_owned(),
        roles,
        allow_native_attach,
        cockpit_split_pane,
        desktop,
    })
}

fn parse_namespace_terminal_desktop(
    terminal_path: &str,
    val: &Value,
) -> Option<ConnectStreamDesktop> {
    let obj = val.as_object()?;
    if obj.len() != 6 {
        return None;
    }
    let enabled = obj.get("enabled").and_then(Value::as_bool)?;
    if !enabled {
        return None;
    }
    let path = obj.get("path").and_then(Value::as_str)?;
    if path == "/"
        || !is_safe_application_path(path)
        || is_desktop_path_overlapping_terminal(terminal_path, path)
    {
        return None;
    }
    let codex_mode =
        DesktopCodexMode::from_str(obj.get("codexMode").and_then(Value::as_str)?).ok()?;
    let storage_mode =
        DesktopStorageMode::from_str(obj.get("storageMode").and_then(Value::as_str)?).ok()?;
    let routing_judge =
        DesktopRoutingJudge::from_str(obj.get("routingJudge").and_then(Value::as_str)?).ok()?;
    let wv_obj = obj.get("workVolume").and_then(Value::as_object)?;
    let work_volume_mode =
        DesktopWorkVolumeMode::from_str(wv_obj.get("mode").and_then(Value::as_str)?).ok()?;
    let work_volume_size = match work_volume_mode {
        DesktopWorkVolumeMode::Ephemeral => {
            if wv_obj.len() != 1 {
                return None;
            }
            None
        }
        DesktopWorkVolumeMode::PersistentPerUser => {
            if wv_obj.len() != 2 {
                return None;
            }
            let size = wv_obj.get("size").and_then(Value::as_str)?;
            if !is_desktop_work_volume_size(size) {
                return None;
            }
            Some(size.to_owned())
        }
    };

    Some(ConnectStreamDesktop {
        enabled,
        path: path.to_owned(),
        codex_mode,
        storage_mode,
        routing_judge,
        work_volume_mode,
        work_volume_size,
    })
}

/// Validates RFC 1035 label of 1..=59 chars matching `stream.applications[].service` (`SPEC.md` §5.9).
fn is_valid_app_service_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 59 {
        return false;
    }
    bytes[0].is_ascii_lowercase()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && !bytes[bytes.len() - 1].is_ascii_uppercase()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Extracts and validates **ONLY** the public X.509 virtual cluster CA (`certificate-authority-data`)
/// from a Stream's exported `vc-<name>-access` Secret (`SPEC.md` §§4.4, 5.8).
///
/// Intentionally NEVER reads `users[]`, `client-certificate-data`, `client-key-data`, or `token`.
/// Decodes the base64 CA bytes, verifies valid X.509 `CERTIFICATE` PEM with zero private-key
/// markers via [`parse_pem_ca_bundle`], and re-encodes canonical single-line base64.
pub fn extract_public_ca_b64_from_access_secret(
    stream: &StreamName,
    secret: &Secret,
) -> Result<String, ConnectError> {
    let Some(data) = secret.data.as_ref() else {
        return Err(ConnectError::InvalidPublicCa {
            stream: stream.as_str().to_owned(),
            reason: "exported access Secret contains no data map",
        });
    };
    let Some(raw_bytes) = data.get(KUBECONFIG_SECRET_KEY) else {
        return Err(ConnectError::InvalidPublicCa {
            stream: stream.as_str().to_owned(),
            reason: "exported access Secret is missing `config` key",
        });
    };
    if raw_bytes.0.is_empty() || raw_bytes.0.len() > MAX_ACCESS_KUBECONFIG_BYTES {
        return Err(ConnectError::InvalidPublicCa {
            stream: stream.as_str().to_owned(),
            reason: "exported kubeconfig is empty or exceeds size limit",
        });
    }
    let yaml_text =
        core::str::from_utf8(&raw_bytes.0).map_err(|_| ConnectError::InvalidPublicCa {
            stream: stream.as_str().to_owned(),
            reason: "exported kubeconfig is not valid UTF-8",
        })?;
    extract_public_ca_b64_from_kubeconfig_yaml(stream, yaml_text)
}

/// Parses `yaml_text` with strict YAML (`D20`) and extracts ONLY the validated public X.509 CA
/// bundle as canonical single-line standard base64.
pub fn extract_public_ca_b64_from_kubeconfig_yaml(
    stream: &StreamName,
    yaml_text: &str,
) -> Result<String, ConnectError> {
    if yaml_text.is_empty() || yaml_text.len() > MAX_ACCESS_KUBECONFIG_BYTES {
        return Err(ConnectError::InvalidPublicCa {
            stream: stream.as_str().to_owned(),
            reason: "exported kubeconfig is empty or exceeds size limit",
        });
    }
    let root = parse_strict_yaml(yaml_text).map_err(|_| ConnectError::InvalidPublicCa {
        stream: stream.as_str().to_owned(),
        reason: "exported kubeconfig failed strict YAML parsing",
    })?;
    let root_map = root
        .as_object()
        .ok_or_else(|| ConnectError::InvalidPublicCa {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig root must be a YAML mapping",
        })?;

    let clusters_arr = root_map
        .get("clusters")
        .and_then(Value::as_array)
        .ok_or_else(|| ConnectError::InvalidPublicCa {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig is missing `clusters` list",
        })?;
    if clusters_arr.is_empty() {
        return Err(ConnectError::InvalidPublicCa {
            stream: stream.as_str().to_owned(),
            reason: "kubeconfig `clusters` list is empty",
        });
    }

    // Resolve the target cluster name from `current-context` -> `contexts[]`, or use the single
    // declared cluster entry when there is only one. Never inspect `users[]`.
    let target_cluster_name = resolve_target_cluster_name(root_map);
    let cluster_entry = match target_cluster_name.as_deref() {
        Some(wanted) => clusters_arr
            .iter()
            .find(|item| item.get("name").and_then(Value::as_str) == Some(wanted)),
        None if clusters_arr.len() == 1 => clusters_arr.first(),
        None => None,
    }
    .and_then(|item| item.get("cluster"))
    .and_then(Value::as_object)
    .ok_or_else(|| ConnectError::InvalidPublicCa {
        stream: stream.as_str().to_owned(),
        reason: "unable to resolve active cluster entry in exported kubeconfig",
    })?;

    if cluster_entry
        .get("insecure-skip-tls-verify")
        .and_then(Value::as_bool)
        == Some(true)
    {
        return Err(ConnectError::InvalidPublicCa {
            stream: stream.as_str().to_owned(),
            reason: "insecure-skip-tls-verify is forbidden",
        });
    }
    if cluster_entry
        .get("certificate-authority")
        .is_some_and(|v| !v.is_null())
    {
        return Err(ConnectError::InvalidPublicCa {
            stream: stream.as_str().to_owned(),
            reason: "file-path certificate-authority is forbidden; inline base64 CA data required",
        });
    }

    let raw_ca_b64 = cluster_entry
        .get("certificate-authority-data")
        .and_then(Value::as_str)
        .ok_or_else(|| ConnectError::InvalidPublicCa {
            stream: stream.as_str().to_owned(),
            reason: "cluster entry is missing `certificate-authority-data`",
        })?;

    validate_and_canonicalize_public_ca_b64(stream.as_str(), raw_ca_b64)
}

/// Validates a base64-encoded PEM X.509 CA bundle (rejecting private keys, non-certificate PEM
/// blocks, and malformed DER) and returns canonical single-line standard base64 of the trimmed PEM.
pub fn validate_and_canonicalize_public_ca_b64(
    stream_label: &str,
    raw_ca_b64: &str,
) -> Result<String, ConnectError> {
    let decoded =
        workspace_model::quantities::decode_standard_base64(raw_ca_b64).map_err(|_| {
            ConnectError::InvalidPublicCa {
                stream: stream_label.to_owned(),
                reason: "certificate-authority-data is not valid RFC 4648 base64",
            }
        })?;
    let pem_text = core::str::from_utf8(&decoded).map_err(|_| ConnectError::InvalidPublicCa {
        stream: stream_label.to_owned(),
        reason: "decoded certificate-authority-data is not valid UTF-8 PEM",
    })?;
    parse_pem_ca_bundle(pem_text).map_err(|reason| ConnectError::InvalidPublicCa {
        stream: stream_label.to_owned(),
        reason,
    })?;
    let normalized = format!("{}\n", pem_text.trim().replace("\r\n", "\n"));
    Ok(encode_standard_base64(normalized.as_bytes()))
}

fn resolve_target_cluster_name(root_map: &serde_json::Map<String, Value>) -> Option<String> {
    let current_ctx = root_map
        .get("current-context")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let contexts = root_map.get("contexts").and_then(Value::as_array)?;
    for ctx_item in contexts {
        if ctx_item.get("name").and_then(Value::as_str) == Some(current_ctx) {
            return ctx_item
                .get("context")
                .and_then(|c| c.get("cluster"))
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
    }
    None
}

fn classify_kube_store_error(operation: &'static str, err: &kube::Error) -> ConnectError {
    if let kube::Error::Api(status) = err {
        return ConnectError::StoreUnavailable {
            operation,
            status_code: Some(status.code),
        };
    }
    ConnectError::StoreUnavailable {
        operation,
        status_code: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::ByteString;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use std::collections::BTreeMap;

    // Synthetic self-signed X.509 certificate PEM ("Test Internal CA", Example) for unit testing.
    fn sample_valid_cert_pem() -> String {
        "\
-----BEGIN CERTIFICATE-----
MIIBnjCCAUSgAwIBAgIUExel+ntbpzNpVhh9sgrZTpmszqIwCgYIKoZIzj0EAwIw
LTEZMBcGA1UEAwwQVGVzdCBJbnRlcm5hbCBDQTEQMA4GA1UECgwHRXhhbXBsZTAe
Fw0yNjExMjQyMTExNDdaFw0zNjExMjEyMTExNDdaMC0xGTAXBgNVBAMMEFRlc3Qg
SW50ZXJuYWwgQ0ExEDAOBgNVBAoMB0V4YW1wbGUwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAASmuPJvKoXmpoEVANXMJwtxvAkzrcjVRDa2fBIS3uU+TxHmQXYJxf+r
qVfa7tJV2tBoIzQTPbsOCjG7bx27hkcSo0IwQDAPBgNVHRMBAf8EBTADAQH/MA4G
A1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUO/Oq4X5vv5qM9yHR8wnZrrpiqRkwCgYI
KoZIzj0EAwIDSAAwRQIhAIS+vYcZoZkfUzeO+Y6hOW/Bq8TTjqMGQXEj5TGtyfPX
AiBxrNxUCO3Glx6iPwD/3li9HoZ+R75Y24Ijm/G+HCBhoQ==
-----END CERTIFICATE-----
"
        .to_owned()
    }

    #[test]
    fn extracts_only_public_ca_and_ignores_client_keys_and_tokens() {
        let s = StreamName::parse("orchard").unwrap();
        let ca_pem = sample_valid_cert_pem();
        let ca_b64 = encode_standard_base64(ca_pem.as_bytes());
        let kubeconfig_yaml = format!(
            "apiVersion: v1\nkind: Config\ncurrent-context: vc-orchard\nclusters:\n  - name: vc-orchard\n    cluster:\n      server: https://vc-orchard.stream-orchard.svc:443\n      certificate-authority-data: {ca_b64}\ncontexts:\n  - name: vc-orchard\n    context:\n      cluster: vc-orchard\n      user: vc-orchard\nusers:\n  - name: vc-orchard\n    user:\n      client-certificate-data: ZmFrZS1jZXJ0\n      client-key-data: ZmFrZS1wcml2YXRlLWtleQ==\n      token: secret-token-must-never-leak\n"
        );
        let mut data = BTreeMap::new();
        data.insert(
            KUBECONFIG_SECRET_KEY.to_owned(),
            ByteString(kubeconfig_yaml.into_bytes()),
        );
        let secret = Secret {
            metadata: ObjectMeta {
                name: Some("vc-orchard-access".to_owned()),
                namespace: Some("stream-orchard".to_owned()),
                ..ObjectMeta::default()
            },
            data: Some(data),
            ..Secret::default()
        };

        let extracted = extract_public_ca_b64_from_access_secret(&s, &secret).unwrap();
        assert_eq!(extracted, ca_b64);
    }

    #[test]
    fn rejects_private_key_smuggled_into_ca_data() {
        let s = StreamName::parse("orchard").unwrap();
        let pk_hdr = ["-----BEGIN ", "PRIVATE", " KEY-----"].concat();
        let pk_ftr = ["-----END ", "PRIVATE", " KEY-----"].concat();
        let bad_pem = format!("{pk_hdr}\nMIIBVQ==\n{pk_ftr}\n");
        let bad_b64 = encode_standard_base64(bad_pem.as_bytes());
        let kubeconfig_yaml = format!(
            "apiVersion: v1\nkind: Config\nclusters:\n  - name: vc-orchard\n    cluster:\n      server: https://vc-orchard.stream-orchard.svc:443\n      certificate-authority-data: {bad_b64}\n"
        );
        assert!(extract_public_ca_b64_from_kubeconfig_yaml(&s, &kubeconfig_yaml).is_err());
    }

    #[test]
    fn filters_detached_and_foreign_installation_namespaces() {
        let mut labels = BTreeMap::new();
        labels.insert("ws.kestrel.example/stream".to_owned(), "orchard".to_owned());
        labels.insert(
            "ws.kestrel.example/installation".to_owned(),
            "kestrel-eu".to_owned(),
        );
        labels.insert(
            "ws.kestrel.example/lifecycle".to_owned(),
            "active".to_owned(),
        );
        labels.insert("ws.kestrel.example/access".to_owned(), "gitops".to_owned());
        labels.insert(
            "ws.kestrel.example/uses-kernel".to_owned(),
            "false".to_owned(),
        );

        let mk = |name: &str, lbls: BTreeMap<String, String>| Namespace {
            metadata: ObjectMeta {
                name: Some(name.to_owned()),
                labels: Some(lbls),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        };

        let ok = parse_connect_stream_namespace(
            "kestrel-eu",
            "ws.kestrel.example/stream",
            "ws.kestrel.example/installation",
            "ws.kestrel.example/lifecycle",
            "ws.kestrel.example/access",
            "ws.kestrel.example/uses-kernel",
            &mk("stream-orchard", labels.clone()),
        )
        .unwrap();
        assert_eq!(ok.name.as_str(), "orchard");
        assert_eq!(ok.lifecycle, Lifecycle::Active);
        assert_eq!(ok.access, AccessMode::Gitops);
        assert!(!ok.uses_kernel);

        let mut detached_labels = labels.clone();
        detached_labels.insert(
            "ws.kestrel.example/lifecycle".to_owned(),
            "detached".to_owned(),
        );
        assert!(
            parse_connect_stream_namespace(
                "kestrel-eu",
                "ws.kestrel.example/stream",
                "ws.kestrel.example/installation",
                "ws.kestrel.example/lifecycle",
                "ws.kestrel.example/access",
                "ws.kestrel.example/uses-kernel",
                &mk("stream-orchard", detached_labels),
            )
            .is_none()
        );

        let mut foreign_labels = labels.clone();
        foreign_labels.insert(
            "ws.kestrel.example/installation".to_owned(),
            "other-inst".to_owned(),
        );
        assert!(
            parse_connect_stream_namespace(
                "kestrel-eu",
                "ws.kestrel.example/stream",
                "ws.kestrel.example/installation",
                "ws.kestrel.example/lifecycle",
                "ws.kestrel.example/access",
                "ws.kestrel.example/uses-kernel",
                &mk("stream-orchard", foreign_labels),
            )
            .is_none()
        );

        let mut missing_inst_labels = labels;
        missing_inst_labels.remove("ws.kestrel.example/installation");
        assert!(
            parse_connect_stream_namespace(
                "kestrel-eu",
                "ws.kestrel.example/stream",
                "ws.kestrel.example/installation",
                "ws.kestrel.example/lifecycle",
                "ws.kestrel.example/access",
                "ws.kestrel.example/uses-kernel",
                &mk("stream-orchard", missing_inst_labels),
            )
            .is_none()
        );
    }
}
