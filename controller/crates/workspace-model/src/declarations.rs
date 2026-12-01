//! Typed declaration models and Draft 2020-12 schema-equivalent validators (`SPEC.md` §§4.1–4.3, 5.10, 8.5–8.7).
//!
//! Feature: WS4b, WS-ENT-1, WS-ENT-3, WS-ENT-4, WS-UX-3a, WS-UX-4a
//!
//! Enforces 1-to-1 parity with `schemas/{installation,stream,tombstones}.schema.json` using pure
//! Rust validation with zero external schema-engine crates, attaching exact 1-based `(line, col)`
//! source coordinates from [`SpanMap`].

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::domain::{AccessMode, Lifecycle, PoolKind, RuntimeKind, validate_rfc1035_label};
use crate::quantities::{
    CpuMillicores, ExactBytes, K8sVersion, MAX_BOARD_ITEM, MAX_CONNECT_COMPONENT_CATEGORY_LEN,
    MAX_CONNECT_COMPONENT_DESCRIPTION_LEN, MAX_CONNECT_COMPONENT_LABEL_LEN, MAX_CONNECT_COMPONENTS,
    MAX_CONTROL_PLANE_TOLERATIONS, MAX_CORE_HOST_SERVICE_STREAMS, MAX_CORE_HOST_SERVICES,
    MAX_LOGIN_REDIRECT_URIS, MAX_SAFE_MODEL_TOKENS, MAX_SANDBOXED_INSTANCE_FAMILIES, UrlSchemeKind,
    has_non_zero_sha256_digest, is_adapter_name, is_board_label, is_board_repo, is_cidr,
    is_connect_component_id, is_connect_component_text, is_connect_component_url_syntax,
    is_connect_rights_file, is_desktop_work_volume_size, is_dns_label, is_dns_subdomain,
    is_ec2_instance_family, is_entry_domain, is_factory_name, is_git_revision, is_group_claim,
    is_group_scheme, is_host_service_alias, is_host_service_audience, is_host_service_ref,
    is_https_redirect_uri, is_identity_client_id, is_identity_group_url_template, is_k8s_label_key,
    is_k8s_label_value, is_k8s_taint_value, is_kernel_audience, is_login_redirect_uri,
    is_mcp_scope, is_mcp_subject_dn, is_mcp_vendor_name, is_namespaced_dns_label,
    is_namespaced_service_name, is_namespaced_subdomain, is_oci_chart_ref, is_offer_service_name,
    is_pinned_image_ref, is_pod_security_version, is_provider_name, is_qualified_dns_name,
    is_relative_repo_path, is_rfc1035_service_name, is_spiffe_id, is_status_context,
    is_stream_name, is_trust_domain, is_url_path, is_usage_kind_name, is_valid_url,
    is_workload_subject, parse_pem_ca_bundle, parse_ring_key,
};
use crate::scheduler::{
    CoreSchedulerRuntimeSpec, CoreSchedulerSpec, MAX_SCHEDULER_VIEW_OBJECT_TYPES,
    SchedulerAdapterTarget, SchedulerLifecycle, is_scheduler_object_type,
};
use crate::strict_yaml::{SpanMap, join_index, join_pointer};
use crate::{
    DEFAULT_DESKTOP_PATH, DEFAULT_TERMINAL_IDLE_TIMEOUT_MINUTES,
    DEFAULT_TERMINAL_MAX_SESSIONS_PER_USER, DEFAULT_TERMINAL_MAX_TOTAL_SESSIONS,
    DEFAULT_TERMINAL_PATH, DEFAULT_TERMINAL_WARM_POOL_SIZE, MAX_APPLICATION_SERVICE_NAME_LEN,
    MAX_INTERNAL_GATEWAY_REQUEST_BYTES, MAX_MCP_CLOUD_CONNECTORS, MAX_MCP_CLOUD_REDIRECT_URIS,
    MAX_MCP_MANAGED_REDIRECT_URIS, MAX_SCHEDULER_NAME_LEN, MAX_TERMINAL_IDLE_TIMEOUT_MINUTES,
    MAX_TERMINAL_ROLES, MAX_TERMINAL_SESSIONS_PER_USER, MAX_TERMINAL_TOTAL_SESSIONS,
    MAX_TERMINAL_WARM_POOL_SIZE, MIN_TERMINAL_IDLE_TIMEOUT_MINUTES, WORKSPACE_SCHEMA_VERSION,
};

/// Which declaration tree produced a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TreeSide {
    Base,
    Head,
}

/// Structured diagnostic entry emitted by declaration validation and `workspace-controller check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationFinding {
    pub code: String,
    pub side: TreeSide,
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub rule_ref: String,
    pub message: String,
}

impl ValidationFinding {
    /// Creates a new finding with explicit coordinates and rule reference.
    #[must_use]
    pub fn new(
        code: impl Into<String>,
        side: TreeSide,
        path: impl Into<String>,
        line: usize,
        column: usize,
        rule_ref: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            side,
            path: path.into(),
            line,
            column,
            rule_ref: rule_ref.into(),
            message: message.into(),
        }
    }
}

/// Validated `tombstones.yaml` declaration (`SPEC.md` §§4.1, 4.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TombstonesFile {
    pub tombstones: Vec<String>,
}

/// Validated `streams/<name>.yaml` declaration (`SPEC.md` §§4.1, 4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamFile {
    pub stream: StreamSpec,
}

/// Validated `stream` block inside `streams/<name>.yaml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamSpec {
    pub name: String,
    pub lifecycle: Lifecycle,
    pub size: String,
    pub pool: PoolKind,
    pub runtime: RuntimeKind,
    pub access: AccessMode,
    pub uses_kernel: bool,
    pub data_class: String,
    pub model_tokens_per_day: u64,
    pub delivery: Option<StreamDeliverySpec>,
    pub offers: Vec<OfferSpec>,
    pub reaches: Vec<ReachSpec>,
    /// Applications opened in a browser (`SPEC.md` §5.9); empty when absent.
    pub applications: Vec<ApplicationSpec>,
    /// Roles whose groups may open the applications or MCP/CLI endpoint; empty iff neither
    /// `applications` nor `mcp` is declared (`SPEC.md` §§4.3, 5.7, 5.9).
    pub application_roles: Vec<String>,
    /// Whether `<stream>.<entry.appDomain>` is an isolated First-Party confirmation origin
    /// (`SPEC.md` §§4.3, 5.9, `W5`, `UX-1a`); `false` when omitted.
    pub isolated_confirmation_origin: bool,
    /// Optional MCP/CLI Stream endpoint and OAuth 2.1 trust-tier declaration (`SPEC.md` §§4.3, 5.7, 5.9, `UX-1a`).
    pub mcp: Option<StreamMcpSpec>,
    /// Optional per-Stream interactive TUI & warm-pool terminal workbench contract (`SPEC.md` §§4.3, 5.8, 5.9, 5.10, `WS-UX-3a`).
    pub terminal: Option<StreamTerminalSpec>,
    pub ring: u64,
    /// Issue number of the one epic or task on the board (`SPEC.md` §4.3, D24); required on head
    /// by `check`, admitted absent on base.
    pub board_item: Option<u64>,
    /// Optional zero-egress, ingress-only sandboxed push-broker isolation profile (`SPEC.md` §8.7).
    pub push_broker: Option<PushBrokerSpec>,
}

/// Coding-agent execution placement for `stream.terminal.desktop.codexMode` (`SPEC.md` §5.10, `WS-UX-4a`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DesktopCodexMode {
    Pod,
    Tab,
}

impl DesktopCodexMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pod => "pod",
            Self::Tab => "tab",
        }
    }
}

impl core::str::FromStr for DesktopCodexMode {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pod" => Ok(Self::Pod),
            "tab" => Ok(Self::Tab),
            _ => Err("expected `pod` or `tab`"),
        }
    }
}

/// Browser storage mode for `stream.terminal.desktop.storageMode` (`SPEC.md` §5.10, `WS-UX-4a`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DesktopStorageMode {
    Ephemeral,
    BrowserCache,
}

impl DesktopStorageMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ephemeral => "ephemeral",
            Self::BrowserCache => "browser-cache",
        }
    }
}

impl core::str::FromStr for DesktopStorageMode {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ephemeral" => Ok(Self::Ephemeral),
            "browser-cache" => Ok(Self::BrowserCache),
            _ => Err("expected `ephemeral` or `browser-cache`"),
        }
    }
}

/// Routing judge mode for `stream.terminal.desktop.routingJudge` (`SPEC.md` §5.10, `WS-UX-4a`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DesktopRoutingJudge {
    TableOnly,
    GatewaySystemone,
}

impl DesktopRoutingJudge {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TableOnly => "table-only",
            Self::GatewaySystemone => "gateway-systemone",
        }
    }
}

impl core::str::FromStr for DesktopRoutingJudge {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "table-only" => Ok(Self::TableOnly),
            "gateway-systemone" => Ok(Self::GatewaySystemone),
            _ => Err("expected `table-only` or `gateway-systemone`"),
        }
    }
}

/// Session work-volume persistence mode for `stream.terminal.desktop.workVolume.mode`
/// (`SPEC.md` §5.10, `WS-UX-4a`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DesktopWorkVolumeMode {
    Ephemeral,
    PersistentPerUser,
}

impl DesktopWorkVolumeMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ephemeral => "ephemeral",
            Self::PersistentPerUser => "persistent-per-user",
        }
    }
}

impl core::str::FromStr for DesktopWorkVolumeMode {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ephemeral" => Ok(Self::Ephemeral),
            "persistent-per-user" => Ok(Self::PersistentPerUser),
            _ => Err("expected `ephemeral` or `persistent-per-user`"),
        }
    }
}

/// Validated `stream.terminal.desktop.workVolume` block (`SPEC.md` §§4.3, 5.10, `WS-UX-4a`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopWorkVolumeSpec {
    pub mode: DesktopWorkVolumeMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
}

/// Validated `stream.terminal.desktop` block (`SPEC.md` §§4.3, 5.8, 5.9, 5.10, `WS-UX-4a`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamTerminalDesktopSpec {
    pub enabled: bool,
    pub path: String,
    pub codex_mode: DesktopCodexMode,
    pub storage_mode: DesktopStorageMode,
    pub routing_judge: DesktopRoutingJudge,
    pub work_volume: DesktopWorkVolumeSpec,
}

/// Validated `stream.terminal` block (`SPEC.md` §§4.3, 5.8, 5.9, 5.10, `WS-UX-3a`, `WS-UX-4a`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamTerminalSpec {
    pub namespace: String,
    pub service: String,
    pub port: u16,
    pub path: String,
    pub roles: Vec<String>,
    pub max_sessions_per_user: u64,
    pub max_total_sessions: u64,
    pub warm_pool_size: u64,
    pub idle_timeout_minutes: u64,
    pub allow_native_attach: bool,
    pub cockpit_split_pane: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desktop: Option<StreamTerminalDesktopSpec>,
}

/// Validated `stream.mcp` block (`SPEC.md` §§4.3, 5.7, 5.9, `UX-1a`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamMcpSpec {
    pub namespace: String,
    pub service: String,
    pub port: u16,
    /// Optional operation-specific OAuth 2.1 scopes; `None` defaults to all three (`MCP_ALLOWED_SCOPES`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_scopes: Option<Vec<String>>,
    /// Optional presenter-bound RFC 8705 §3 mTLS managed corporate OAuth client (`stream-<name>-mcp-managed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_client: Option<McpManagedClientSpec>,
    /// Optional opt-in hosted cloud AI connectors (omitted/empty by default, `OD-UX-4`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cloud_connectors: Vec<McpCloudConnectorSpec>,
}

/// Validated `stream.mcp.managedClient` block (`RFC 8705 §3`, `UX-1a`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpManagedClientSpec {
    pub enabled: bool,
    pub redirect_uris: Vec<String>,
    pub subject_dn: String,
}

/// Validated `stream.mcp.cloudConnectors[]` entry (`OD-UX-4`, `UX-1a`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpCloudConnectorSpec {
    pub vendor: String,
    pub redirect_uris: Vec<String>,
}

/// Validated `stream.pushBroker` block (`SPEC.md` §8.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushBrokerSpec {
    pub zero_egress: bool,
    pub ingress_port: u16,
    pub allowed_caller_namespace: String,
    pub allowed_caller_pod_selector: BTreeMap<String, String>,
    pub allowed_caller_spiffe_ids: Vec<String>,
}

/// Validated `stream.delivery` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamDeliverySpec {
    pub repo: String,
    pub path: String,
    pub revision: String,
}

/// Validated `stream.offers[]` item.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OfferSpec {
    pub namespace: String,
    pub service: String,
    pub port: u16,
    pub output_data_class: Option<String>,
}

/// Validated `stream.applications[]` item (`SPEC.md` §§4.3, 5.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationSpec {
    pub namespace: String,
    pub service: String,
    pub port: u16,
    pub path: String,
}

/// Validated `stream.reaches[]` item.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReachSpec {
    pub stream: String,
    pub service: String,
    pub port: u16,
}

/// Validated `installation.yaml` declaration (`SPEC.md` §§4.1, 4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallationFile {
    pub installation: InstallationSpec,
}

/// Validated `installation` block inside `installation.yaml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallationSpec {
    pub name: String,
    pub factory: String,
    pub model_tokens_per_day: u64,
    pub capacity: CapacitySpec,
    pub identity: IdentitySpec,
    pub git: GitSpec,
    pub delivery: DeliverySpec,
    pub controller: ControllerSpec,
    pub registry: RegistrySpec,
    /// Optional core/kernel wiring (`None` for standalone installations where every Stream has `usesKernel: false`).
    pub core: Option<CoreSpec>,
    pub entry: EntrySpec,
    pub host: HostSpec,
    pub storage: StorageSpec,
    pub rings: BTreeMap<u64, RingPin>,
    pub sizes: BTreeMap<String, SizeClass>,
    pub pools: PoolsSpec,
    pub runtimes: RuntimesSpec,
    pub data_classes: Vec<String>,
    pub hosted_model_clearance: String,
    pub declassifications: Vec<DeclassificationSpec>,
    pub snapshots: SnapshotsSpec,
    /// Optional self-service Stream connect page configuration (`SPEC.md` §5.8, `WS-UX-1`).
    pub connect: Option<ConnectSpec>,
    /// Optional board configuration (`SPEC.md` §4.2, D23); `None` means every default.
    pub board: Option<BoardSpec>,
    /// Optional monthly epic budget enforcement switch (`SPEC.md` §§4.2, 9.8, `#137`, `WS-COST-6`).
    pub budgets: Option<InstallationBudgetsSpec>,
    pub label_prefix: String,
}

/// Optional MTD spend ConfigMap coordinates inside `installation.budgets.spendConfigMap`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SpendConfigMapRef {
    pub namespace: Option<String>,
    pub name: Option<String>,
}

/// Validated `installation.budgets` switch (`SPEC.md` §§4.2, 9.8, `#137`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallationBudgetsSpec {
    pub required: bool,
    pub spend_config_map: Option<SpendConfigMapRef>,
}

impl InstallationBudgetsSpec {
    /// Returns the effective namespace holding `mtd.json` (default `kosten`).
    #[must_use]
    pub fn effective_spend_cm_namespace(&self) -> &str {
        self.spend_config_map
            .as_ref()
            .and_then(|r| r.namespace.as_deref())
            .unwrap_or(crate::budgets::DEFAULT_SPEND_CONFIGMAP_NAMESPACE)
    }

    /// Returns the effective ConfigMap name holding `mtd.json` (default `workspace-epic-spend`).
    #[must_use]
    pub fn effective_spend_cm_name(&self) -> &str {
        self.spend_config_map
            .as_ref()
            .and_then(|r| r.name.as_deref())
            .unwrap_or(crate::budgets::DEFAULT_SPEND_CONFIGMAP_NAME)
    }
}

/// Default `installation.board.epicLabel` *(Vorschlag)* (`SPEC.md` §4.2).
pub const DEFAULT_BOARD_EPIC_LABEL: &str = "kind/epic";
/// Default `installation.board.taskLabel` *(Vorschlag)* (`SPEC.md` §4.2).
pub const DEFAULT_BOARD_TASK_LABEL: &str = "kind/task";

/// Validated `installation.board` block (`SPEC.md` §4.2, D23). `None` fields take their defaults:
/// `repo` the declaration repository's own `owner/name`, the labels [`DEFAULT_BOARD_EPIC_LABEL`]
/// and [`DEFAULT_BOARD_TASK_LABEL`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BoardSpec {
    pub repo: Option<String>,
    pub epic_label: Option<String>,
    pub task_label: Option<String>,
}

/// Validated optional installation component entry declared under
/// `installation.connect.components[]` (`SPEC.md` §§4.2, 5.8, `#194`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectComponentSpec {
    pub id: String,
    pub label: String,
    pub url: String,
    pub description: Option<String>,
    pub category: Option<String>,
}

/// Validated `installation.connect` block (`SPEC.md` §§4.2, 5.8, `WS-UX-1`, `#194`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectSpec {
    pub client_id: String,
    pub hostname: Option<String>,
    pub entry_port: Option<u16>,
    pub rights_file: Option<String>,
    pub identity_group_url_template: Option<String>,
    pub components: Vec<ConnectComponentSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapacitySpec {
    pub cpu: CpuMillicores,
    pub memory: ExactBytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityTarget {
    InCluster {
        service: String,
        pod_selector: BTreeMap<String, String>,
    },
    ExternalCidrs(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentitySpec {
    pub issuer: String,
    pub port: u16,
    pub target: IdentityTarget,
    pub admin_url: String,
    pub token_proxy_path: String,
    pub group_claim: String,
    pub group_scheme: String,
    /// The one virtual service account whose token a Stream's client accepts (`None`: default).
    pub workload_subject: Option<String>,
    /// The one virtual service account whose token a Stream's RFC 8693 human token-exchange client
    /// (`stream-<name>-kernel`, `W5`) accepts (`None`: default `system:serviceaccount:default:kernel-exchange`).
    pub kernel_exchange_subject: Option<String>,
    /// The one virtual service account whose token a Stream's RFC 8693 MCP token-exchange client
    /// (`stream-<name>-mcp-kernel`, `W5`, `UX-1a`) accepts (`None`: default `system:serviceaccount:default:mcp-exchange`).
    pub mcp_exchange_subject: Option<String>,
    /// Optional inline PEM-encoded X.509 CA certificate bundle for private-CA issuers.
    pub certificate_authority: Option<String>,
    /// Optional OAuth 2.0 redirect URIs for per-Stream public PKCE login clients (`None`: default
    /// loopback URIs `http://localhost:8000` and `http://localhost:18000`).
    pub login_redirect_uris: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitSpec {
    pub declaration_repo: String,
    pub api_url: String,
    pub provider: String,
    pub status_context: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliverySpec {
    pub namespace: String,
    pub pod_selector: BTreeMap<String, String>,
    pub catalog_sources: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControllerSpec {
    pub namespace: String,
    pub pod_selector: BTreeMap<String, String>,
    pub service_account: String,
    pub identity_client_id: String,
    pub webhook_secret_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrySpec {
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreServiceEndpoint {
    pub service: String,
    pub port: u16,
    pub pod_selector: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayServicePort {
    pub name: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayTokenLimitService {
    pub name: String,
    pub port: u16,
    pub domain: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreGatewayEndpoint {
    pub service: String,
    pub port: u16,
    pub pod_selector: BTreeMap<String, String>,
    pub gateway_name: String,
    pub hosted_backend: String,
    pub self_hosted_backend: String,
    pub identity_backend: String,
    pub identity_token_path: Option<String>,
    pub token_limit_service: GatewayTokenLimitService,
    pub kernel_ext_auth: Option<GatewayServicePort>,
    pub kernel_ext_proc: Option<GatewayServicePort>,
    pub internal_gateway_name: Option<String>,
    pub internal_port: Option<u16>,
    pub internal_max_request_bytes: Option<u64>,
    pub internal_access_log_collector: Option<String>,
}

/// Exact canonical integer CPU usage unit emitted by `workspace-controller` (`SPEC.md` §9).
pub const CANONICAL_CPU_USAGE_UNIT: &str = "mcpu-s";

/// Exact canonical integer memory usage unit emitted by `workspace-controller` (`SPEC.md` §9).
pub const CANONICAL_MEMORY_USAGE_UNIT: &str = "mib-s";

/// Exact canonical integer storage usage unit emitted by `workspace-controller` (`SPEC.md` §9).
pub const CANONICAL_STORAGE_USAGE_UNIT: &str = "gib-h";

/// Exact canonical integer own-pool node usage unit emitted by `workspace-controller` (`SPEC.md` §9).
pub const CANONICAL_OWN_NODE_USAGE_UNIT: &str = "node-s";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageKindSpec {
    pub name: String,
    pub unit: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageKindsSpec {
    pub cpu: UsageKindSpec,
    pub memory: UsageKindSpec,
    pub storage: UsageKindSpec,
    pub own_node: UsageKindSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredAdapterSpec {
    pub name: String,
    pub port: u16,
    pub kind: Option<crate::adapter::AdapterKind>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialGatewaySpec {
    pub service: String,
    pub port: u16,
    pub pod_selector: BTreeMap<String, String>,
    pub gateway_name: String,
    pub spiffe_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreAdaptersSpec {
    pub adapter_chart: String,
    pub spiffe_helper_image: String,
    pub pod_security_version: String,
    pub declared: Vec<DeclaredAdapterSpec>,
    pub credential_gateway: Option<CredentialGatewaySpec>,
    pub node_selector: BTreeMap<String, String>,
    pub tolerations: Vec<K8sToleration>,
}

/// Validated optional host-cluster Service entry declared under `installation.core.hostServices[]`
/// (`SPEC.md` §§4.2, 5.2, 5.7, 7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreHostServiceSpec {
    pub alias: String,
    pub service: String,
    pub port: u16,
    pub pod_labels: BTreeMap<String, String>,
    pub streams: Option<Vec<String>>,
    pub workload_namespace: Option<String>,
    pub audience: Option<String>,
}

impl CoreHostServiceSpec {
    /// Returns true when this host service matches `stream_name` (either `streams` is omitted or
    /// explicitly lists `stream_name`). Callers must additionally check `usesKernel: true` and
    /// non-`pushBroker`.
    #[must_use]
    pub fn applies_to_stream(&self, stream_name: &str) -> bool {
        match self.streams {
            None => true,
            Some(ref allowed) => allowed.iter().any(|s| s == stream_name),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreSpec {
    pub kernel: CoreServiceEndpoint,
    pub gateway: CoreGatewayEndpoint,
    pub telemetry: CoreServiceEndpoint,
    pub kernel_audience: String,
    pub trust_domain: String,
    pub kernel_spiffe_id: String,
    pub controller_spiffe_id: String,
    pub spiffe_trust_bundle_config_map: String,
    pub metrics_query: String,
    pub usage_kinds: UsageKindsSpec,
    pub adapters: Option<CoreAdaptersSpec>,
    pub scheduler_runtime: Option<CoreSchedulerRuntimeSpec>,
    pub schedulers: Vec<CoreSchedulerSpec>,
    pub host_services: Vec<CoreHostServiceSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntrySpec {
    pub gateway: String,
    pub data_plane_namespace: String,
    pub pod_selector: BTreeMap<String, String>,
    pub domain: String,
    pub app_domain: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiServerEgressMode {
    CniEntity,
    Cidrs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostDnsSpec {
    pub namespace: String,
    pub pod_selector: BTreeMap<String, String>,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSpec {
    pub api_server_egress: ApiServerEgressMode,
    pub cni_policy_kind: String,
    pub api_server_cidrs: Vec<String>,
    pub api_server_port: Option<u16>,
    pub dns: HostDnsSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageSpec {
    pub control_plane_class: String,
    pub volume_snapshot_class: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingImages {
    pub vcluster: String,
    pub kubernetes: String,
    pub coredns: String,
    pub rewrite_hosts: Option<String>,
    pub snapshot: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingPin {
    pub vcluster_chart: String,
    pub boundary_chart: String,
    pub kubernetes_version: K8sVersion,
    pub images: RingImages,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPlaneQuota {
    pub cpu: CpuMillicores,
    pub memory: ExactBytes,
    pub storage: ExactBytes,
    pub ephemeral_storage: ExactBytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadsQuota {
    pub cpu: CpuMillicores,
    pub memory: ExactBytes,
    pub storage: ExactBytes,
    pub ephemeral_storage: ExactBytes,
    pub pods: u64,
    pub claims: u64,
    pub objects: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SizeClass {
    pub control_plane: ControlPlaneQuota,
    pub workloads: WorkloadsQuota,
}

/// Kubernetes toleration operator (`SPEC.md` §4.2, `installation.schema.json` `$defs/k8sToleration`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TolerationOperator {
    Equal,
    Exists,
}

/// Kubernetes taint effect (`SPEC.md` §4.2, `installation.schema.json` `$defs/k8sToleration`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TolerationEffect {
    NoSchedule,
    PreferNoSchedule,
    NoExecute,
}

/// Validated Kubernetes toleration entry for `installation.pools.controlPlane.tolerations`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct K8sToleration {
    pub key: String,
    pub operator: TolerationOperator,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub effect: TolerationEffect,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPlanePoolSpec {
    pub node_selector: BTreeMap<String, String>,
    /// Optional non-empty list of 1..=8 unique Kubernetes tolerations applied exclusively to
    /// layer-owned control-plane pods (never synced workload pods); empty when omitted.
    pub tolerations: Vec<K8sToleration>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeSelectorPool {
    pub node_selector: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnPoolSpec {
    pub provisioner: String,
    pub node_class: String,
    pub sandboxed_node_class: String,
    /// Optional non-empty list of 1..=16 unique lowercase EC2 instance family names rendered as a
    /// `karpenter.k8s.aws/instance-family` `In` requirement on `runtime: sandboxed` own `NodePool`s.
    pub sandboxed_instance_families: Option<Vec<String>>,
    /// When `true`, `runtime: sandboxed` own `NodePool`s use the nested-virtualization capacity
    /// floor (`4 CPU / 16Gi`) instead of the bare-metal floor (`96 CPU / 192Gi`); defaults to
    /// `false` when omitted.
    pub sandboxed_nested_virtualization: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolsSpec {
    pub control_plane: ControlPlanePoolSpec,
    pub shared: NodeSelectorPool,
    pub own: OwnPoolSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimesSpec {
    pub allowed: Vec<String>,
    pub sandboxed: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclassificationSpec {
    pub stream: String,
    pub service: String,
    pub output_data_class: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotsSpec {
    pub every_hours: u64,
    pub keep: u64,
}

struct ValidatorCtx<'a> {
    file_path: &'a str,
    side: TreeSide,
    spans: &'a SpanMap,
    findings: Vec<ValidationFinding>,
}

impl<'a> ValidatorCtx<'a> {
    fn new(file_path: &'a str, side: TreeSide, spans: &'a SpanMap) -> Self {
        Self {
            file_path,
            side,
            spans,
            findings: Vec::new(),
        }
    }

    fn err_val(&mut self, pointer: &str, code: &str, rule_ref: &str, message: impl Into<String>) {
        let (line, column) = self.spans.value_span(pointer);
        self.findings.push(ValidationFinding::new(
            code,
            self.side,
            self.file_path,
            line,
            column,
            rule_ref,
            message,
        ));
    }

    fn err_key(&mut self, pointer: &str, code: &str, rule_ref: &str, message: impl Into<String>) {
        let (line, column) = self.spans.key_span(pointer);
        self.findings.push(ValidationFinding::new(
            code,
            self.side,
            self.file_path,
            line,
            column,
            rule_ref,
            message,
        ));
    }

    fn require_object<'v>(
        &mut self,
        val: &'v Value,
        pointer: &str,
    ) -> Option<&'v Map<String, Value>> {
        match val.as_object() {
            Some(map) => Some(map),
            None => {
                self.err_val(
                    pointer,
                    "schema-invalid-type",
                    "schema",
                    format!("`{}` must be a YAML mapping", display_ptr(pointer)),
                );
                None
            }
        }
    }

    fn check_closed_keys(&mut self, obj: &Map<String, Value>, pointer: &str, allowed: &[&str]) {
        for key in obj.keys() {
            if !allowed.contains(&key.as_str()) {
                let key_ptr = join_pointer(pointer, key);
                let safe_key: String = key.escape_debug().collect();
                let rule_ref = if looks_like_w21_forbidden_key(key) {
                    "W21"
                } else {
                    "schema"
                };
                self.err_key(
                    &key_ptr,
                    "schema-unknown-field",
                    rule_ref,
                    format!(
                        "unexpected property `{safe_key}` at `{}` (additionalProperties: false)",
                        display_ptr(pointer)
                    ),
                );
            }
        }
    }

    fn require_field<'v>(
        &mut self,
        obj: &'v Map<String, Value>,
        parent_ptr: &str,
        key: &str,
    ) -> Option<&'v Value> {
        match obj.get(key) {
            Some(v) => Some(v),
            None => {
                self.err_key(
                    parent_ptr,
                    "schema-missing-field",
                    "schema",
                    format!(
                        "missing required property `{key}` at `{}`",
                        display_ptr(parent_ptr)
                    ),
                );
                None
            }
        }
    }

    fn require_string(
        &mut self,
        obj: &Map<String, Value>,
        parent_ptr: &str,
        key: &str,
    ) -> Option<String> {
        let val = self.require_field(obj, parent_ptr, key)?;
        let ptr = join_pointer(parent_ptr, key);
        self.as_string(val, &ptr)
    }

    fn as_string(&mut self, val: &Value, pointer: &str) -> Option<String> {
        match val.as_str() {
            Some(s) => Some(s.to_owned()),
            None => {
                self.err_val(
                    pointer,
                    "schema-invalid-type",
                    "schema",
                    format!("`{}` must be a string", display_ptr(pointer)),
                );
                None
            }
        }
    }

    fn require_const_string(
        &mut self,
        obj: &Map<String, Value>,
        parent_ptr: &str,
        key: &str,
        expected: &str,
    ) -> Option<String> {
        let s = self.require_string(obj, parent_ptr, key)?;
        if s != expected {
            let ptr = join_pointer(parent_ptr, key);
            self.err_val(
                &ptr,
                "schema-invalid-const",
                "schema",
                format!("`{}` must equal `{expected}`", display_ptr(&ptr)),
            );
            return None;
        }
        Some(s)
    }

    fn require_bool(
        &mut self,
        obj: &Map<String, Value>,
        parent_ptr: &str,
        key: &str,
    ) -> Option<bool> {
        let val = self.require_field(obj, parent_ptr, key)?;
        let ptr = join_pointer(parent_ptr, key);
        match val.as_bool() {
            Some(b) => Some(b),
            None => {
                self.err_val(
                    &ptr,
                    "schema-invalid-type",
                    "schema",
                    format!("`{}` must be a boolean", display_ptr(&ptr)),
                );
                None
            }
        }
    }

    fn require_u64_range(
        &mut self,
        obj: &Map<String, Value>,
        parent_ptr: &str,
        key: &str,
        min: u64,
        max: u64,
    ) -> Option<u64> {
        let val = self.require_field(obj, parent_ptr, key)?;
        let ptr = join_pointer(parent_ptr, key);
        self.as_u64_range(val, &ptr, min, max)
    }

    // shortcut: unsigned integer fields (`ring`, `pods`, `claims`, `objects`, `everyHours`,
    // `keep`) are bounded to `u64::MAX` (strict-YAML integers are bounded to `i64::MAX`), which
    // exceeds all practical Kubernetes object counts and ring numbers.
    fn as_u64_range(&mut self, val: &Value, pointer: &str, min: u64, max: u64) -> Option<u64> {
        let Some(num) = val.as_number() else {
            self.err_val(
                pointer,
                "schema-invalid-type",
                "schema",
                format!("`{}` must be an integer", display_ptr(pointer)),
            );
            return None;
        };
        if let Some(u) = num.as_u64() {
            if u < min || u > max {
                self.err_val(
                    pointer,
                    "schema-out-of-range",
                    "schema",
                    format!("`{}` must be between {min} and {max}", display_ptr(pointer)),
                );
                return None;
            }
            return Some(u);
        }
        if num.is_i64() {
            self.err_val(
                pointer,
                "schema-out-of-range",
                "schema",
                format!("`{}` must be between {min} and {max}", display_ptr(pointer)),
            );
            return None;
        }
        self.err_val(
            pointer,
            "schema-invalid-type",
            "schema",
            format!("`{}` must be an integer", display_ptr(pointer)),
        );
        None
    }

    fn require_port(
        &mut self,
        obj: &Map<String, Value>,
        parent_ptr: &str,
        key: &str,
    ) -> Option<u16> {
        let n = self.require_u64_range(obj, parent_ptr, key, 1, 65535)?;
        u16::try_from(n).ok()
    }

    fn require_formatted_string<F>(
        &mut self,
        obj: &Map<String, Value>,
        parent_ptr: &str,
        key: &str,
        predicate: F,
        rule_ref: &str,
        reason: &str,
    ) -> Option<String>
    where
        F: FnOnce(&str) -> bool,
    {
        let s = self.require_string(obj, parent_ptr, key)?;
        let ptr = join_pointer(parent_ptr, key);
        if !predicate(&s) {
            self.err_val(
                &ptr,
                "schema-invalid-format",
                rule_ref,
                format!("`{}` {reason}", display_ptr(&ptr)),
            );
            return None;
        }
        Some(s)
    }

    fn require_cpu(
        &mut self,
        obj: &Map<String, Value>,
        parent_ptr: &str,
        key: &str,
    ) -> Option<CpuMillicores> {
        let s = self.require_string(obj, parent_ptr, key)?;
        let ptr = join_pointer(parent_ptr, key);
        match CpuMillicores::parse(&s) {
            Ok(q) => Some(q),
            Err(msg) => {
                self.err_val(
                    &ptr,
                    "schema-invalid-quantity",
                    "schema",
                    format!("`{}`: {msg}", display_ptr(&ptr)),
                );
                None
            }
        }
    }

    fn require_bytes(
        &mut self,
        obj: &Map<String, Value>,
        parent_ptr: &str,
        key: &str,
    ) -> Option<ExactBytes> {
        let s = self.require_string(obj, parent_ptr, key)?;
        let ptr = join_pointer(parent_ptr, key);
        match ExactBytes::parse(&s) {
            Ok(q) => Some(q),
            Err(msg) => {
                self.err_val(
                    &ptr,
                    "schema-invalid-quantity",
                    "schema",
                    format!("`{}`: {msg}", display_ptr(&ptr)),
                );
                None
            }
        }
    }

    fn validate_k8s_label_map(
        &mut self,
        val: &Value,
        pointer: &str,
    ) -> Option<BTreeMap<String, String>> {
        let map = self.require_object(val, pointer)?;
        if map.is_empty() {
            self.err_val(
                pointer,
                "schema-empty-collection",
                "schema",
                format!("`{}` must contain at least one label", display_ptr(pointer)),
            );
            return None;
        }
        let mut out = BTreeMap::new();
        let mut ok = true;
        for (k, v) in map {
            let entry_ptr = join_pointer(pointer, k);
            if !is_k8s_label_key(k) {
                self.err_key(
                    &entry_ptr,
                    "schema-invalid-format",
                    "schema",
                    format!(
                        "invalid Kubernetes label key at `{}`",
                        display_ptr(&entry_ptr)
                    ),
                );
                ok = false;
            }
            match v.as_str() {
                Some(vs) if is_k8s_label_value(vs) => {
                    out.insert(k.clone(), vs.to_owned());
                }
                Some(_) => {
                    self.err_val(
                        &entry_ptr,
                        "schema-invalid-format",
                        "schema",
                        format!(
                            "invalid Kubernetes label value at `{}`",
                            display_ptr(&entry_ptr)
                        ),
                    );
                    ok = false;
                }
                None => {
                    self.err_val(
                        &entry_ptr,
                        "schema-invalid-type",
                        "schema",
                        format!(
                            "Kubernetes label value at `{}` must be a string",
                            display_ptr(&entry_ptr)
                        ),
                    );
                    ok = false;
                }
            }
        }
        if ok { Some(out) } else { None }
    }

    fn require_k8s_label_map(
        &mut self,
        obj: &Map<String, Value>,
        parent_ptr: &str,
        key: &str,
    ) -> Option<BTreeMap<String, String>> {
        let val = self.require_field(obj, parent_ptr, key)?;
        let ptr = join_pointer(parent_ptr, key);
        self.validate_k8s_label_map(val, &ptr)
    }

    fn validate_unique_string_array<F>(
        &mut self,
        val: &Value,
        pointer: &str,
        min_items: usize,
        mut predicate: F,
        rule_ref: &str,
        item_reason: &str,
    ) -> Option<Vec<String>>
    where
        F: FnMut(&str) -> bool,
    {
        let Some(arr) = val.as_array() else {
            self.err_val(
                pointer,
                "schema-invalid-type",
                "schema",
                format!("`{}` must be a list", display_ptr(pointer)),
            );
            return None;
        };
        if arr.len() < min_items {
            self.err_val(
                pointer,
                "schema-empty-collection",
                "schema",
                format!(
                    "`{}` must contain at least {min_items} item(s)",
                    display_ptr(pointer)
                ),
            );
            return None;
        }
        let mut out = Vec::with_capacity(arr.len());
        let mut seen = BTreeSet::new();
        let mut ok = true;
        for (idx, item) in arr.iter().enumerate() {
            let item_ptr = join_index(pointer, idx);
            let Some(s) = self.as_string(item, &item_ptr) else {
                ok = false;
                continue;
            };
            if !predicate(&s) {
                self.err_val(
                    &item_ptr,
                    "schema-invalid-format",
                    rule_ref,
                    format!("`{}` {item_reason}", display_ptr(&item_ptr)),
                );
                ok = false;
                continue;
            }
            if !seen.insert(s.clone()) {
                self.err_val(
                    &item_ptr,
                    "schema-duplicate-item",
                    rule_ref,
                    format!("duplicate entry at `{}`", display_ptr(&item_ptr)),
                );
                ok = false;
                continue;
            }
            out.push(s);
        }
        if ok { Some(out) } else { None }
    }
}

fn display_ptr(pointer: &str) -> &str {
    if pointer.is_empty() { "$" } else { pointer }
}

fn looks_like_w21_forbidden_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("budget")
        || lower.contains("price")
        || lower.contains("cost")
        || lower.contains("currency")
        || lower.contains("billing")
}

/// Validates a parsed `tombstones.yaml` value against `schemas/tombstones.schema.json`.
#[must_use]
pub fn validate_tombstones_value(
    value: &Value,
    spans: &SpanMap,
    file_path: &str,
    side: TreeSide,
) -> (Option<TombstonesFile>, Vec<ValidationFinding>) {
    let mut ctx = ValidatorCtx::new(file_path, side, spans);
    let Some(root) = ctx.require_object(value, "") else {
        return (None, ctx.findings);
    };
    ctx.check_closed_keys(root, "", &["schema", "tombstones"]);
    let schema_ok = ctx
        .require_const_string(root, "", "schema", WORKSPACE_SCHEMA_VERSION)
        .is_some();
    let tombstones = ctx.require_field(root, "", "tombstones").and_then(|v| {
        ctx.validate_unique_string_array(
            v,
            "/tombstones",
            0,
            is_stream_name,
            "W2",
            "must be a 1..=35 character RFC 1035 Stream name",
        )
    });

    let doc = if schema_ok && ctx.findings.is_empty() {
        tombstones.map(|items| TombstonesFile { tombstones: items })
    } else {
        None
    };
    (doc, ctx.findings)
}

/// Validates a parsed `streams/<name>.yaml` value against `schemas/stream.schema.json`.
#[must_use]
pub fn validate_stream_value(
    value: &Value,
    spans: &SpanMap,
    file_path: &str,
    side: TreeSide,
) -> (Option<StreamFile>, Vec<ValidationFinding>) {
    let mut ctx = ValidatorCtx::new(file_path, side, spans);
    let Some(root) = ctx.require_object(value, "") else {
        return (None, ctx.findings);
    };
    ctx.check_closed_keys(root, "", &["schema", "stream"]);
    let schema_ok = ctx
        .require_const_string(root, "", "schema", WORKSPACE_SCHEMA_VERSION)
        .is_some();

    let stream_opt = ctx
        .require_field(root, "", "stream")
        .and_then(|v| ctx.require_object(v, "/stream"))
        .and_then(|obj| validate_stream_spec(&mut ctx, obj));

    let doc = if schema_ok && ctx.findings.is_empty() {
        stream_opt.map(|stream| StreamFile { stream })
    } else {
        None
    };
    (doc, ctx.findings)
}

fn validate_stream_spec(
    ctx: &mut ValidatorCtx<'_>,
    obj: &Map<String, Value>,
) -> Option<StreamSpec> {
    const STREAM_KEYS: [&str; 20] = [
        "name",
        "lifecycle",
        "size",
        "pool",
        "runtime",
        "access",
        "usesKernel",
        "dataClass",
        "modelTokensPerDay",
        "delivery",
        "offers",
        "reaches",
        "applications",
        "applicationRoles",
        "isolatedConfirmationOrigin",
        "mcp",
        "terminal",
        "ring",
        "boardItem",
        "pushBroker",
    ];
    ctx.check_closed_keys(obj, "/stream", &STREAM_KEYS);

    let name = ctx.require_formatted_string(
        obj,
        "/stream",
        "name",
        is_stream_name,
        "W2",
        "must be a 1..=35 character RFC 1035 label starting with [a-z]",
    );

    let lifecycle = ctx
        .require_string(obj, "/stream", "lifecycle")
        .and_then(|s| match s.parse::<Lifecycle>() {
            Ok(lc) => Some(lc),
            Err(_) => {
                ctx.err_val(
                    "/stream/lifecycle",
                    "schema-invalid-enum",
                    "schema",
                    "`/stream/lifecycle` must be one of active, draining, sleeping, detached",
                );
                None
            }
        });

    let size = ctx.require_formatted_string(
        obj,
        "/stream",
        "size",
        is_dns_label,
        "schema",
        "must be a valid DNS label (1..=63)",
    );

    let pool =
        ctx.require_string(obj, "/stream", "pool")
            .and_then(|s| match s.parse::<PoolKind>() {
                Ok(p) => Some(p),
                Err(_) => {
                    ctx.err_val(
                        "/stream/pool",
                        "schema-invalid-enum",
                        "schema",
                        "`/stream/pool` must be `shared` or `own`",
                    );
                    None
                }
            });

    let runtime = ctx.require_string(obj, "/stream", "runtime").and_then(|s| {
        match s.parse::<RuntimeKind>() {
            Ok(r) => Some(r),
            Err(_) => {
                ctx.err_val(
                    "/stream/runtime",
                    "schema-invalid-enum",
                    "schema",
                    "`/stream/runtime` must be `default` or `sandboxed`",
                );
                None
            }
        }
    });

    let access =
        ctx.require_string(obj, "/stream", "access")
            .and_then(|s| match s.parse::<AccessMode>() {
                Ok(a) => Some(a),
                Err(_) => {
                    ctx.err_val(
                        "/stream/access",
                        "schema-invalid-enum",
                        "schema",
                        "`/stream/access` must be `gitops` or `admin`",
                    );
                    None
                }
            });

    let uses_kernel = ctx.require_bool(obj, "/stream", "usesKernel");

    let data_class = ctx.require_formatted_string(
        obj,
        "/stream",
        "dataClass",
        is_dns_label,
        "schema",
        "must be a valid DNS label (1..=63)",
    );

    let model_tokens_per_day = ctx.require_u64_range(
        obj,
        "/stream",
        "modelTokensPerDay",
        0,
        MAX_SAFE_MODEL_TOKENS,
    );

    let delivery = match obj.get("delivery") {
        Some(v) => validate_stream_delivery(ctx, v),
        None => None,
    };

    let offers = ctx
        .require_field(obj, "/stream", "offers")
        .and_then(|v| validate_offers(ctx, v));

    let reaches = ctx
        .require_field(obj, "/stream", "reaches")
        .and_then(|v| validate_reaches(ctx, v));

    let applications = validate_applications(ctx, obj);

    let isolated_confirmation_origin = match obj.get("isolatedConfirmationOrigin") {
        Some(v) => {
            if !obj.contains_key("applications") {
                ctx.err_key(
                    "/stream/isolatedConfirmationOrigin",
                    "schema-missing-field",
                    "schema",
                    "`/stream/isolatedConfirmationOrigin` requires `/stream/applications`",
                );
            }
            match v.as_bool() {
                Some(b) => Some(b),
                None => {
                    ctx.err_val(
                        "/stream/isolatedConfirmationOrigin",
                        "schema-invalid-type",
                        "schema",
                        "`/stream/isolatedConfirmationOrigin` must be a boolean",
                    );
                    None
                }
            }
        }
        None => Some(false),
    };

    let mcp = match obj.get("mcp") {
        Some(v) => validate_stream_mcp(ctx, v).map(Some),
        None => Some(None),
    };

    let terminal = match obj.get("terminal") {
        Some(v) => validate_stream_terminal(ctx, v).map(Some),
        None => Some(None),
    };

    let ring = ctx.require_u64_range(obj, "/stream", "ring", 0, u64::MAX);

    let board_item = match obj.get("boardItem") {
        Some(_) => ctx
            .require_u64_range(obj, "/stream", "boardItem", 1, MAX_BOARD_ITEM)
            .map(Some),
        None => Some(None),
    };

    let push_broker = match obj.get("pushBroker") {
        Some(v) => validate_push_broker(ctx, v).map(Some),
        None => Some(None),
    };

    let (applications, application_roles) = applications?;
    Some(StreamSpec {
        name: name?,
        lifecycle: lifecycle?,
        size: size?,
        pool: pool?,
        runtime: runtime?,
        access: access?,
        uses_kernel: uses_kernel?,
        data_class: data_class?,
        model_tokens_per_day: model_tokens_per_day?,
        delivery,
        offers: offers?,
        reaches: reaches?,
        applications,
        application_roles,
        isolated_confirmation_origin: isolated_confirmation_origin?,
        mcp: mcp?,
        terminal: terminal?,
        ring: ring?,
        board_item: board_item?,
        push_broker: push_broker?,
    })
}

fn validate_push_broker(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<PushBrokerSpec> {
    let p = "/stream/pushBroker";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(
        obj,
        p,
        &[
            "zeroEgress",
            "ingressPort",
            "allowedCallerNamespace",
            "allowedCallerPodSelector",
            "allowedCallerSpiffeIds",
        ],
    );
    let zero_egress = ctx.require_bool(obj, p, "zeroEgress").and_then(|b| {
        if b {
            Some(true)
        } else {
            ctx.err_val(
                &join_pointer(p, "zeroEgress"),
                "schema-invalid-const",
                "schema",
                "`/stream/pushBroker/zeroEgress` must equal `true`",
            );
            None
        }
    });
    let ingress_port = ctx.require_port(obj, p, "ingressPort");
    let allowed_caller_namespace = ctx
        .require_formatted_string(
            obj,
            p,
            "allowedCallerNamespace",
            is_dns_label,
            "schema",
            "must be a valid DNS label (1..=63)",
        )
        .and_then(|ns| {
            if ns.starts_with(crate::STREAM_NAMESPACE_PREFIX) {
                ctx.err_val(
                    &join_pointer(p, "allowedCallerNamespace"),
                    "push-broker-forbids-stream-caller",
                    "W31",
                    "`/stream/pushBroker/allowedCallerNamespace` must not start with `stream-` (`SPEC.md` §8.7)",
                );
                None
            } else {
                Some(ns)
            }
        });
    let allowed_caller_pod_selector = ctx.require_k8s_label_map(obj, p, "allowedCallerPodSelector");
    let allowed_caller_spiffe_ids = ctx
        .require_field(obj, p, "allowedCallerSpiffeIds")
        .and_then(|v| {
            let list = ctx.validate_unique_string_array(
                v,
                "/stream/pushBroker/allowedCallerSpiffeIds",
                1,
                is_spiffe_id,
                "W31",
                "must be a valid SPIFFE ID (`spiffe://<trustDomain>/<path>`)",
            )?;
            if list.len() > 16 {
                ctx.err_val(
                    "/stream/pushBroker/allowedCallerSpiffeIds",
                    "schema-out-of-range",
                    "schema",
                    "`/stream/pushBroker/allowedCallerSpiffeIds` must contain at most 16 items",
                );
                return None;
            }
            Some(list)
        });
    Some(PushBrokerSpec {
        zero_egress: zero_egress?,
        ingress_port: ingress_port?,
        allowed_caller_namespace: allowed_caller_namespace?,
        allowed_caller_pod_selector: allowed_caller_pod_selector?,
        allowed_caller_spiffe_ids: allowed_caller_spiffe_ids?,
    })
}

/// Validates `stream.applications` and `stream.applicationRoles` (`SPEC.md` §§4.3, 5.7, 5.9):
/// `applicationRoles` is required whenever `applications` or `mcp` is declared and forbidden when
/// neither is declared.
fn validate_applications(
    ctx: &mut ValidatorCtx<'_>,
    obj: &Map<String, Value>,
) -> Option<(Vec<ApplicationSpec>, Vec<String>)> {
    let apps_val = obj.get("applications");
    let mcp_val = obj.get("mcp");
    let roles_val = obj.get("applicationRoles");
    let needs_roles = apps_val.is_some() || mcp_val.is_some();
    if needs_roles && roles_val.is_none() {
        let present = if apps_val.is_some() {
            "/stream/applications"
        } else {
            "/stream/mcp"
        };
        ctx.err_key(
            present,
            "schema-missing-field",
            "schema",
            "`/stream/applicationRoles` is required whenever `/stream/applications` or `/stream/mcp` is declared",
        );
        return None;
    }
    if !needs_roles && roles_val.is_some() {
        ctx.err_key(
            "/stream/applicationRoles",
            "schema-missing-field",
            "schema",
            "`/stream/applicationRoles` requires `/stream/applications` or `/stream/mcp`",
        );
        return None;
    }
    if !needs_roles {
        return Some((Vec::new(), Vec::new()));
    }
    let mut ok = true;
    let ptr = "/stream/applications";
    let mut apps = Vec::new();
    if let Some(apps_val) = apps_val {
        match apps_val.as_array() {
            Some(arr) if !arr.is_empty() => {
                let mut services = BTreeSet::new();
                let mut paths = BTreeSet::new();
                for (idx, item) in arr.iter().enumerate() {
                    let item_ptr = join_index(ptr, idx);
                    let Some(o) = ctx.require_object(item, &item_ptr) else {
                        ok = false;
                        continue;
                    };
                    ctx.check_closed_keys(o, &item_ptr, &["namespace", "service", "port", "path"]);
                    let namespace = ctx.require_formatted_string(
                        o,
                        &item_ptr,
                        "namespace",
                        is_dns_label,
                        "schema",
                        "must be a valid DNS label (1..=63)",
                    );
                    let service = ctx.require_formatted_string(
                        o,
                        &item_ptr,
                        "service",
                        |s| {
                            validate_rfc1035_label(s, MAX_APPLICATION_SERVICE_NAME_LEN).is_ok()
                                && s != "mcp-ingress"
                        },
                        "schema",
                        "must be a 1..=59 character RFC 1035 label starting with [a-z] and not equal to reserved `mcp-ingress`",
                    );
                    let port = ctx.require_port(o, &item_ptr, "port");
                    let path = ctx.require_formatted_string(
                        o,
                        &item_ptr,
                        "path",
                        is_application_path,
                        "schema",
                        "must start and end with `/`, hold only URL-safe segments without `.`/`..`, and not start with `/oauth2/`",
                    );
                    if let (Some(namespace), Some(service), Some(port), Some(path)) =
                        (namespace, service, port, path)
                    {
                        if !services.insert(service.clone()) {
                            ctx.err_val(
                                &join_pointer(&item_ptr, "service"),
                                "schema-duplicate-item",
                                "schema",
                                format!("duplicate application service `{service}`"),
                            );
                            ok = false;
                        }
                        if !paths.insert(path.clone()) {
                            ctx.err_val(
                                &join_pointer(&item_ptr, "path"),
                                "schema-duplicate-item",
                                "schema",
                                format!("duplicate application path `{path}`"),
                            );
                            ok = false;
                        }
                        apps.push(ApplicationSpec {
                            namespace,
                            service,
                            port,
                            path,
                        });
                    } else {
                        ok = false;
                    }
                }
            }
            Some(_) => {
                ctx.err_val(
                    ptr,
                    "schema-empty-collection",
                    "schema",
                    "`/stream/applications` must contain at least 1 item(s)",
                );
                ok = false;
            }
            None => {
                ctx.err_val(
                    ptr,
                    "schema-invalid-type",
                    "schema",
                    "`/stream/applications` must be a list",
                );
                ok = false;
            }
        }
    }
    let roles_val = roles_val?;
    let rptr = "/stream/applicationRoles";
    let mut roles = Vec::new();
    match roles_val.as_array() {
        Some(arr) if !arr.is_empty() => {
            for (idx, item) in arr.iter().enumerate() {
                let item_ptr = join_index(rptr, idx);
                match item.as_str() {
                    Some(r) if matches!(r, "forgejo" | "realm-management") => {
                        ctx.err_val(
                            &item_ptr,
                            "schema-reserved-role",
                            "W15",
                            format!(
                                "`{item_ptr}` must not name reserved identity group segment `{r}` (`SPEC.md` §5.7)"
                            ),
                        );
                        ok = false;
                    }
                    Some(r) if is_dns_label(r) && !roles.iter().any(|x: &String| x == r) => {
                        roles.push(r.to_owned());
                    }
                    _ => {
                        ctx.err_val(
                            &item_ptr,
                            "schema-invalid-format",
                            "schema",
                            format!("`{item_ptr}` must be a unique DNS label"),
                        );
                        ok = false;
                    }
                }
            }
        }
        Some(_) => {
            ctx.err_val(
                rptr,
                "schema-empty-collection",
                "schema",
                "`/stream/applicationRoles` must contain at least 1 item(s)",
            );
            ok = false;
        }
        None => {
            ctx.err_val(
                rptr,
                "schema-invalid-type",
                "schema",
                "`/stream/applicationRoles` must be a list",
            );
            ok = false;
        }
    }
    if ok { Some((apps, roles)) } else { None }
}

/// Strictly parses and validates a JSON-serialized `stream.mcp` annotation payload using the exact
/// same rules as `schemas/stream.schema.json` `$defs/streamMcp`.
pub fn parse_stream_mcp_json(raw: &str) -> Result<StreamMcpSpec, &'static str> {
    let value: Value = serde_json::from_str(raw).map_err(|_| "invalid JSON in mcp-config-json")?;
    let spans = SpanMap::default();
    let mut ctx = ValidatorCtx::new("mcp-config-json", TreeSide::Head, &spans);
    let parsed = validate_stream_mcp(&mut ctx, &value);
    if !ctx.findings.is_empty() {
        return Err("invalid stream.mcp configuration in mcp-config-json");
    }
    parsed.ok_or("invalid stream.mcp configuration in mcp-config-json")
}

fn validate_stream_mcp(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<StreamMcpSpec> {
    let p = "/stream/mcp";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(
        obj,
        p,
        &[
            "namespace",
            "service",
            "port",
            "allowedScopes",
            "managedClient",
            "cloudConnectors",
        ],
    );
    let namespace = ctx.require_formatted_string(
        obj,
        p,
        "namespace",
        |s| is_dns_label(s) && s != "kube-system",
        "schema",
        "must be a valid DNS label (1..=63) other than `kube-system`",
    );
    let service = ctx.require_formatted_string(
        obj,
        p,
        "service",
        |s| {
            validate_rfc1035_label(s, MAX_APPLICATION_SERVICE_NAME_LEN).is_ok()
                && s != "mcp-ingress"
        },
        "schema",
        "must be a 1..=59 character RFC 1035 label starting with [a-z] and not equal to reserved `mcp-ingress`",
    );
    let port = ctx.require_port(obj, p, "port");

    let allowed_scopes = match obj.get("allowedScopes") {
        Some(v) => {
            let sp = join_pointer(p, "allowedScopes");
            ctx.validate_unique_string_array(
                v,
                &sp,
                1,
                is_mcp_scope,
                "W15",
                "must be one of `nexus:mcp:read`, `nexus:mcp:draft`, `nexus:upload`",
            )
            .and_then(|scopes| {
                if scopes.len() > crate::MCP_ALLOWED_SCOPES.len() {
                    ctx.err_val(
                        &sp,
                        "schema-out-of-range",
                        "schema",
                        "`/stream/mcp/allowedScopes` may contain at most 3 scopes",
                    );
                    None
                } else {
                    Some(Some(scopes))
                }
            })
        }
        None => Some(None),
    };

    let managed_client = match obj.get("managedClient") {
        Some(v) => validate_mcp_managed_client(ctx, v).map(Some),
        None => Some(None),
    };

    let cloud_connectors = match obj.get("cloudConnectors") {
        Some(v) => validate_mcp_cloud_connectors(ctx, v),
        None => Some(Vec::new()),
    };

    Some(StreamMcpSpec {
        namespace: namespace?,
        service: service?,
        port: port?,
        allowed_scopes: allowed_scopes?,
        managed_client: managed_client?,
        cloud_connectors: cloud_connectors?,
    })
}

fn validate_mcp_managed_client(
    ctx: &mut ValidatorCtx<'_>,
    val: &Value,
) -> Option<McpManagedClientSpec> {
    let p = "/stream/mcp/managedClient";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(obj, p, &["enabled", "redirectUris", "subjectDn"]);
    let enabled = ctx.require_bool(obj, p, "enabled").and_then(|b| {
        if b {
            Some(true)
        } else {
            ctx.err_val(
                &join_pointer(p, "enabled"),
                "schema-invalid-const",
                "schema",
                "`/stream/mcp/managedClient/enabled` must equal `true`",
            );
            None
        }
    });
    let redirect_uris = ctx.require_field(obj, p, "redirectUris").and_then(|v| {
        let up = join_pointer(p, "redirectUris");
        let uris = ctx.validate_unique_string_array(
            v,
            &up,
            1,
            is_login_redirect_uri,
            "W15",
            "must be an https:// or loopback http:// redirect URI with no wildcards, userinfo, query, fragment, or path traversal",
        )?;
        if uris.len() > MAX_MCP_MANAGED_REDIRECT_URIS {
            ctx.err_val(
                &up,
                "schema-out-of-range",
                "schema",
                format!("`{up}` may contain at most {MAX_MCP_MANAGED_REDIRECT_URIS} redirect URIs"),
            );
            return None;
        }
        Some(uris)
    });
    let subject_dn = ctx.require_formatted_string(
        obj,
        p,
        "subjectDn",
        is_mcp_subject_dn,
        "schema",
        "must be a non-blank X.509 subject DN (1..=256)",
    );
    Some(McpManagedClientSpec {
        enabled: enabled?,
        redirect_uris: redirect_uris?,
        subject_dn: subject_dn?,
    })
}

fn validate_mcp_cloud_connectors(
    ctx: &mut ValidatorCtx<'_>,
    val: &Value,
) -> Option<Vec<McpCloudConnectorSpec>> {
    let p = "/stream/mcp/cloudConnectors";
    let Some(arr) = val.as_array() else {
        ctx.err_val(
            p,
            "schema-invalid-type",
            "schema",
            "`/stream/mcp/cloudConnectors` must be a list",
        );
        return None;
    };
    if arr.is_empty() {
        ctx.err_val(
            p,
            "schema-empty-collection",
            "schema",
            "`/stream/mcp/cloudConnectors` must contain at least 1 item(s)",
        );
        return None;
    }
    if arr.len() > MAX_MCP_CLOUD_CONNECTORS {
        ctx.err_val(
            p,
            "schema-out-of-range",
            "schema",
            format!("`{p}` may contain at most {MAX_MCP_CLOUD_CONNECTORS} entries"),
        );
        return None;
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut seen_vendors = BTreeSet::new();
    let mut ok = true;
    for (idx, item) in arr.iter().enumerate() {
        let ip = join_index(p, idx);
        let Some(obj) = ctx.require_object(item, &ip) else {
            ok = false;
            continue;
        };
        ctx.check_closed_keys(obj, &ip, &["vendor", "redirectUris"]);
        let vendor = ctx.require_formatted_string(
            obj,
            &ip,
            "vendor",
            is_mcp_vendor_name,
            "schema",
            "must be a 1..=20 character RFC 1035 label starting with [a-z]",
        );
        let redirect_uris = ctx.require_field(obj, &ip, "redirectUris").and_then(|v| {
            let up = join_pointer(&ip, "redirectUris");
            let uris = ctx.validate_unique_string_array(
                v,
                &up,
                1,
                is_https_redirect_uri,
                "W15",
                "must be an https:// redirect URI with no http://, wildcards, userinfo, query, fragment, or path traversal",
            )?;
            if uris.len() > MAX_MCP_CLOUD_REDIRECT_URIS {
                ctx.err_val(
                    &up,
                    "schema-out-of-range",
                    "schema",
                    format!(
                        "`{up}` may contain at most {MAX_MCP_CLOUD_REDIRECT_URIS} redirect URIs"
                    ),
                );
                return None;
            }
            Some(uris)
        });
        if let (Some(vendor), Some(redirect_uris)) = (vendor, redirect_uris) {
            if !seen_vendors.insert(vendor.clone()) {
                ctx.err_val(
                    &join_pointer(&ip, "vendor"),
                    "schema-duplicate-item",
                    "schema",
                    format!("duplicate cloud connector vendor `{vendor}`"),
                );
                ok = false;
            } else {
                out.push(McpCloudConnectorSpec {
                    vendor,
                    redirect_uris,
                });
            }
        } else {
            ok = false;
        }
    }
    if ok { Some(out) } else { None }
}

/// Returns `true` when `terminal_path` collides or overlaps with `app_path` (`SPEC.md` §5.10).
///
/// A root browser application (`"/"`) may coexist with a dedicated non-root terminal mount
/// (e.g. `"/terminal/"`) when `isolatedConfirmationOrigin` is false; exact matches,
/// `terminal_path == "/"` beside any application, and non-root prefix nesting are rejected.
#[must_use]
pub fn is_terminal_path_overlapping_app(app_path: &str, terminal_path: &str) -> bool {
    app_path == terminal_path
        || terminal_path == "/"
        || (app_path != "/"
            && (terminal_path.starts_with(app_path) || app_path.starts_with(terminal_path)))
}

/// Returns `true` when `desktop_path` is a valid non-root desktop URL path prefix (`SPEC.md` §§5.9, 5.10).
#[must_use]
pub fn is_desktop_path(s: &str) -> bool {
    s != "/" && is_application_path(s)
}

/// Returns `true` when `desktop_path` collides or overlaps with `terminal_path` (`SPEC.md` §5.10).
///
/// Neither `desktop.path` nor `terminal.path` may be `"/"` when `desktop` is declared, and
/// exact matches or prefix nesting in either direction are rejected.
#[must_use]
pub fn is_desktop_path_overlapping_terminal(terminal_path: &str, desktop_path: &str) -> bool {
    desktop_path == terminal_path
        || desktop_path == "/"
        || terminal_path == "/"
        || desktop_path.starts_with(terminal_path)
        || terminal_path.starts_with(desktop_path)
}

fn validate_stream_terminal_desktop(
    ctx: &mut ValidatorCtx<'_>,
    val: &Value,
) -> Option<StreamTerminalDesktopSpec> {
    let p = "/stream/terminal/desktop";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(
        obj,
        p,
        &[
            "enabled",
            "path",
            "codexMode",
            "storageMode",
            "routingJudge",
            "workVolume",
        ],
    );

    let enabled = match obj.get("enabled") {
        Some(v) => match v.as_bool() {
            Some(b) => Some(b),
            None => {
                ctx.err_val(
                    &join_pointer(p, "enabled"),
                    "schema-invalid-type",
                    "schema",
                    "`/stream/terminal/desktop/enabled` must be a boolean",
                );
                None
            }
        },
        None => Some(false),
    };

    let path = match obj.get("path") {
        Some(v) => {
            let pp = join_pointer(p, "path");
            ctx.as_string(v, &pp).and_then(|s| {
                if is_desktop_path(&s) {
                    Some(s)
                } else {
                    ctx.err_val(
                        &pp,
                        "schema-invalid-format",
                        "schema",
                        "`/stream/terminal/desktop/path` must be a non-root path starting and ending with `/`, <= 256 chars, holding only URL-safe segments without `.`/`..`, and not starting with `/oauth2/`",
                    );
                    None
                }
            })
        }
        None => Some(DEFAULT_DESKTOP_PATH.to_owned()),
    };

    let codex_mode = match obj.get("codexMode") {
        Some(v) => {
            let cp = join_pointer(p, "codexMode");
            ctx.as_string(v, &cp)
                .and_then(|s| match s.parse::<DesktopCodexMode>() {
                    Ok(m) => Some(m),
                    Err(_) => {
                        ctx.err_val(
                            &cp,
                            "schema-invalid-enum",
                            "schema",
                            "`/stream/terminal/desktop/codexMode` must be one of `pod`, `tab`",
                        );
                        None
                    }
                })
        }
        None => Some(DesktopCodexMode::Pod),
    };

    let storage_mode = match obj.get("storageMode") {
        Some(v) => {
            let sp = join_pointer(p, "storageMode");
            ctx.as_string(v, &sp)
                .and_then(|s| match s.parse::<DesktopStorageMode>() {
                    Ok(m) => Some(m),
                    Err(_) => {
                        ctx.err_val(
                            &sp,
                            "schema-invalid-enum",
                            "schema",
                            "`/stream/terminal/desktop/storageMode` must be one of `ephemeral`, `browser-cache`",
                        );
                        None
                    }
                })
        }
        None => Some(DesktopStorageMode::Ephemeral),
    };

    let routing_judge = match obj.get("routingJudge") {
        Some(v) => {
            let rp = join_pointer(p, "routingJudge");
            ctx.as_string(v, &rp)
                .and_then(|s| match s.parse::<DesktopRoutingJudge>() {
                    Ok(m) => Some(m),
                    Err(_) => {
                        ctx.err_val(
                            &rp,
                            "schema-invalid-enum",
                            "schema",
                            "`/stream/terminal/desktop/routingJudge` must be one of `table-only`, `gateway-systemone`",
                        );
                        None
                    }
                })
        }
        None => Some(DesktopRoutingJudge::TableOnly),
    };

    let work_volume = match obj.get("workVolume") {
        Some(v) => validate_desktop_work_volume(ctx, v),
        None => Some(DesktopWorkVolumeSpec {
            mode: DesktopWorkVolumeMode::Ephemeral,
            size: None,
        }),
    };

    Some(StreamTerminalDesktopSpec {
        enabled: enabled?,
        path: path?,
        codex_mode: codex_mode?,
        storage_mode: storage_mode?,
        routing_judge: routing_judge?,
        work_volume: work_volume?,
    })
}

fn validate_desktop_work_volume(
    ctx: &mut ValidatorCtx<'_>,
    val: &Value,
) -> Option<DesktopWorkVolumeSpec> {
    let p = "/stream/terminal/desktop/workVolume";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(obj, p, &["mode", "size"]);

    let mode = ctx.require_string(obj, p, "mode").and_then(|s| {
        match s.parse::<DesktopWorkVolumeMode>() {
            Ok(m) => Some(m),
            Err(_) => {
                ctx.err_val(
                    &join_pointer(p, "mode"),
                    "schema-invalid-enum",
                    "schema",
                    "`/stream/terminal/desktop/workVolume/mode` must be one of `ephemeral`, `persistent-per-user`",
                );
                None
            }
        }
    });

    let size = match (mode, obj.get("size")) {
        (Some(DesktopWorkVolumeMode::PersistentPerUser), Some(v)) => {
            let sp = join_pointer(p, "size");
            ctx.as_string(v, &sp).and_then(|s| {
                if is_desktop_work_volume_size(&s) {
                    Some(Some(s))
                } else {
                    ctx.err_val(
                        &sp,
                        "schema-invalid-format",
                        "schema",
                        "`/stream/terminal/desktop/workVolume/size` must be a valid Kubernetes storage quantity bounded between `1Gi` and `100Gi` inclusive (`SPEC.md` §5.10)",
                    );
                    None
                }
            })
        }
        (Some(DesktopWorkVolumeMode::PersistentPerUser), None) => {
            ctx.err_key(
                p,
                "schema-missing-field",
                "schema",
                "`/stream/terminal/desktop/workVolume/size` is required when `workVolume.mode` is `persistent-per-user` (`SPEC.md` §5.10)",
            );
            None
        }
        (Some(DesktopWorkVolumeMode::Ephemeral), Some(_)) => {
            ctx.err_val(
                &join_pointer(p, "size"),
                "schema-forbidden-field",
                "schema",
                "`/stream/terminal/desktop/workVolume/size` must be omitted when `workVolume.mode` is `ephemeral` (`SPEC.md` §5.10)",
            );
            None
        }
        (Some(DesktopWorkVolumeMode::Ephemeral), None) => Some(None),
        (None, Some(v)) => {
            let sp = join_pointer(p, "size");
            if let Some(s) = ctx.as_string(v, &sp)
                && !is_desktop_work_volume_size(&s)
            {
                ctx.err_val(
                    &sp,
                    "schema-invalid-format",
                    "schema",
                    "`/stream/terminal/desktop/workVolume/size` must be a valid Kubernetes storage quantity bounded between `1Gi` and `100Gi` inclusive (`SPEC.md` §5.10)",
                );
            }
            None
        }
        (None, None) => None,
    };

    Some(DesktopWorkVolumeSpec {
        mode: mode?,
        size: size?,
    })
}

fn validate_stream_terminal(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<StreamTerminalSpec> {
    let p = "/stream/terminal";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(
        obj,
        p,
        &[
            "namespace",
            "service",
            "port",
            "path",
            "roles",
            "maxSessionsPerUser",
            "maxTotalSessions",
            "warmPoolSize",
            "idleTimeoutMinutes",
            "allowNativeAttach",
            "cockpitSplitPane",
            "desktop",
        ],
    );
    let namespace = ctx.require_formatted_string(
        obj,
        p,
        "namespace",
        |s| is_dns_label(s) && s != "kube-system",
        "schema",
        "must be a valid DNS label (1..=63) other than `kube-system`",
    );
    let service = ctx.require_formatted_string(
        obj,
        p,
        "service",
        |s| {
            validate_rfc1035_label(s, MAX_APPLICATION_SERVICE_NAME_LEN).is_ok()
                && s != "mcp-ingress"
        },
        "schema",
        "must be a 1..=59 character RFC 1035 label starting with [a-z] and not equal to reserved `mcp-ingress`",
    );
    let port = ctx.require_port(obj, p, "port");
    let path = match obj.get("path") {
        Some(v) => {
            let pp = join_pointer(p, "path");
            ctx.as_string(v, &pp).and_then(|s| {
                if is_application_path(&s) {
                    Some(s)
                } else {
                    ctx.err_val(
                        &pp,
                        "schema-invalid-format",
                        "schema",
                        "`/stream/terminal/path` must start and end with `/`, hold only URL-safe segments without `.`/`..`, and not start with `/oauth2/`",
                    );
                    None
                }
            })
        }
        None => Some(DEFAULT_TERMINAL_PATH.to_owned()),
    };
    let roles = ctx.require_field(obj, p, "roles").and_then(|v| {
        let rp = join_pointer(p, "roles");
        let items = ctx.validate_unique_string_array(
            v,
            &rp,
            1,
            is_dns_label,
            "schema",
            "must be a valid DNS label (1..=63)",
        )?;
        if items.len() > MAX_TERMINAL_ROLES {
            ctx.err_val(
                &rp,
                "schema-out-of-range",
                "schema",
                format!("`{rp}` may contain at most {MAX_TERMINAL_ROLES} roles"),
            );
            return None;
        }
        let mut roles_ok = true;
        for (idx, role) in items.iter().enumerate() {
            if matches!(role.as_str(), "forgejo" | "realm-management") {
                ctx.err_val(
                    &join_index(&rp, idx),
                    "schema-reserved-role",
                    "W15",
                    format!(
                        "`{}` must not name reserved identity group segment `{role}` (`SPEC.md` §5.7)",
                        join_index(&rp, idx)
                    ),
                );
                roles_ok = false;
            }
        }
        if !roles_ok {
            return None;
        }
        Some(items)
    });
    let max_sessions_per_user = match obj.get("maxSessionsPerUser") {
        Some(v) => ctx.as_u64_range(
            v,
            &join_pointer(p, "maxSessionsPerUser"),
            1,
            MAX_TERMINAL_SESSIONS_PER_USER,
        ),
        None => Some(DEFAULT_TERMINAL_MAX_SESSIONS_PER_USER),
    };
    let max_total_sessions = match obj.get("maxTotalSessions") {
        Some(v) => ctx.as_u64_range(
            v,
            &join_pointer(p, "maxTotalSessions"),
            1,
            MAX_TERMINAL_TOTAL_SESSIONS,
        ),
        None => Some(DEFAULT_TERMINAL_MAX_TOTAL_SESSIONS),
    };
    let warm_pool_size = match obj.get("warmPoolSize") {
        Some(v) => ctx.as_u64_range(
            v,
            &join_pointer(p, "warmPoolSize"),
            0,
            MAX_TERMINAL_WARM_POOL_SIZE,
        ),
        None => Some(DEFAULT_TERMINAL_WARM_POOL_SIZE),
    };
    let idle_timeout_minutes = match obj.get("idleTimeoutMinutes") {
        Some(v) => ctx.as_u64_range(
            v,
            &join_pointer(p, "idleTimeoutMinutes"),
            MIN_TERMINAL_IDLE_TIMEOUT_MINUTES,
            MAX_TERMINAL_IDLE_TIMEOUT_MINUTES,
        ),
        None => Some(DEFAULT_TERMINAL_IDLE_TIMEOUT_MINUTES),
    };
    let allow_native_attach = match obj.get("allowNativeAttach") {
        Some(v) => match v.as_bool() {
            Some(b) => Some(b),
            None => {
                ctx.err_val(
                    &join_pointer(p, "allowNativeAttach"),
                    "schema-invalid-type",
                    "schema",
                    "`/stream/terminal/allowNativeAttach` must be a boolean",
                );
                None
            }
        },
        None => Some(true),
    };
    let cockpit_split_pane = match obj.get("cockpitSplitPane") {
        Some(v) => match v.as_bool() {
            Some(b) => Some(b),
            None => {
                ctx.err_val(
                    &join_pointer(p, "cockpitSplitPane"),
                    "schema-invalid-type",
                    "schema",
                    "`/stream/terminal/cockpitSplitPane` must be a boolean",
                );
                None
            }
        },
        None => Some(true),
    };
    let desktop = match obj.get("desktop") {
        Some(v) => validate_stream_terminal_desktop(ctx, v).map(Some),
        None => Some(None),
    };

    let mut bounds_ok = true;
    if let (Some(per_user), Some(total)) = (max_sessions_per_user, max_total_sessions)
        && total < per_user
    {
        ctx.err_val(
            &join_pointer(p, "maxTotalSessions"),
            "terminal-max-total-below-per-user",
            "schema",
            format!(
                "`/stream/terminal/maxTotalSessions` ({total}) must be >= `maxSessionsPerUser` ({per_user}) (`SPEC.md` §5.10)"
            ),
        );
        bounds_ok = false;
    }
    if let (Some(warm), Some(total)) = (warm_pool_size, max_total_sessions)
        && warm > total
    {
        ctx.err_val(
            &join_pointer(p, "warmPoolSize"),
            "terminal-warm-pool-exceeds-max-total",
            "schema",
            format!(
                "`/stream/terminal/warmPoolSize` ({warm}) must be <= `maxTotalSessions` ({total}) (`SPEC.md` §5.10)"
            ),
        );
        bounds_ok = false;
    }
    if let (Some(term_path), Some(Some(desk))) = (&path, &desktop)
        && is_desktop_path_overlapping_terminal(term_path, &desk.path)
    {
        ctx.err_val(
            "/stream/terminal/desktop/path",
            "terminal-desktop-path-collision",
            "W6",
            format!(
                "`/stream/terminal/desktop/path` `{}` collides or overlaps with `/stream/terminal/path` `{term_path}` (`SPEC.md` §5.10)",
                desk.path
            ),
        );
        bounds_ok = false;
    }
    if !bounds_ok {
        return None;
    }

    Some(StreamTerminalSpec {
        namespace: namespace?,
        service: service?,
        port: port?,
        path: path?,
        roles: roles?,
        max_sessions_per_user: max_sessions_per_user?,
        max_total_sessions: max_total_sessions?,
        warm_pool_size: warm_pool_size?,
        idle_timeout_minutes: idle_timeout_minutes?,
        allow_native_attach: allow_native_attach?,
        cockpit_split_pane: cockpit_split_pane?,
        desktop: desktop?,
    })
}

/// `stream.applications[].path`: `/`-delimited URL-safe segments, never `.` or `..`, never under `/oauth2/`.
fn is_application_path(s: &str) -> bool {
    if s == "/" {
        return true;
    }
    s.len() <= 256
        && s.starts_with('/')
        && s.ends_with('/')
        && !s.starts_with("/oauth2/")
        && s[1..s.len() - 1].split('/').all(|seg| {
            !seg.is_empty()
                && !seg.starts_with('.')
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
        })
}

fn validate_stream_delivery(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<StreamDeliverySpec> {
    let ptr = "/stream/delivery";
    let obj = ctx.require_object(val, ptr)?;
    ctx.check_closed_keys(obj, ptr, &["repo", "path", "revision"]);
    let repo = ctx.require_formatted_string(
        obj,
        ptr,
        "repo",
        |s| is_valid_url(s, UrlSchemeKind::HttpsOnly),
        "W31",
        "must be a valid https:// URL",
    );
    let path = ctx.require_formatted_string(
        obj,
        ptr,
        "path",
        is_relative_repo_path,
        "W31",
        "must be a relative repository path without `..` traversal",
    );
    let revision = ctx.require_formatted_string(
        obj,
        ptr,
        "revision",
        is_git_revision,
        "schema",
        "must be a valid Git revision name",
    );
    Some(StreamDeliverySpec {
        repo: repo?,
        path: path?,
        revision: revision?,
    })
}

fn validate_offers(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<Vec<OfferSpec>> {
    let ptr = "/stream/offers";
    let Some(arr) = val.as_array() else {
        ctx.err_val(
            ptr,
            "schema-invalid-type",
            "schema",
            "`/stream/offers` must be a list",
        );
        return None;
    };
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = BTreeSet::new();
    let mut ok = true;
    for (idx, item) in arr.iter().enumerate() {
        let item_ptr = join_index(ptr, idx);
        let Some(obj) = ctx.require_object(item, &item_ptr) else {
            ok = false;
            continue;
        };
        ctx.check_closed_keys(
            obj,
            &item_ptr,
            &["namespace", "service", "port", "outputDataClass"],
        );
        let namespace = ctx.require_formatted_string(
            obj,
            &item_ptr,
            "namespace",
            is_dns_label,
            "schema",
            "must be a valid DNS label (1..=63)",
        );
        let service = ctx.require_formatted_string(
            obj,
            &item_ptr,
            "service",
            is_offer_service_name,
            "W38",
            "must be a 1..=57 character RFC 1035 label starting with [a-z]",
        );
        let port = ctx.require_port(obj, &item_ptr, "port");
        let output_data_class = match obj.get("outputDataClass") {
            Some(v) => {
                let dc_ptr = join_pointer(&item_ptr, "outputDataClass");
                match ctx.as_string(v, &dc_ptr) {
                    Some(s) if is_dns_label(&s) => Some(s),
                    Some(_) => {
                        ctx.err_val(
                            &dc_ptr,
                            "schema-invalid-format",
                            "schema",
                            format!("`{dc_ptr}` must be a valid DNS label (1..=63)"),
                        );
                        ok = false;
                        None
                    }
                    None => {
                        ok = false;
                        None
                    }
                }
            }
            None => None,
        };

        if let (Some(namespace), Some(service), Some(port)) = (namespace, service, port) {
            let offer = OfferSpec {
                namespace,
                service,
                port,
                output_data_class,
            };
            if !seen.insert(offer.clone()) {
                ctx.err_val(
                    &item_ptr,
                    "schema-duplicate-item",
                    "W38",
                    format!("duplicate offer entry at `{item_ptr}`"),
                );
                ok = false;
            } else {
                out.push(offer);
            }
        } else {
            ok = false;
        }
    }
    if ok { Some(out) } else { None }
}

fn validate_reaches(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<Vec<ReachSpec>> {
    let ptr = "/stream/reaches";
    let Some(arr) = val.as_array() else {
        ctx.err_val(
            ptr,
            "schema-invalid-type",
            "schema",
            "`/stream/reaches` must be a list",
        );
        return None;
    };
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = BTreeSet::new();
    let mut ok = true;
    for (idx, item) in arr.iter().enumerate() {
        let item_ptr = join_index(ptr, idx);
        let Some(obj) = ctx.require_object(item, &item_ptr) else {
            ok = false;
            continue;
        };
        ctx.check_closed_keys(obj, &item_ptr, &["stream", "service", "port"]);
        let stream = ctx.require_formatted_string(
            obj,
            &item_ptr,
            "stream",
            is_stream_name,
            "W38",
            "must be a 1..=35 character RFC 1035 Stream name",
        );
        let service = ctx.require_formatted_string(
            obj,
            &item_ptr,
            "service",
            is_offer_service_name,
            "W38",
            "must be a 1..=57 character RFC 1035 service name",
        );
        let port = ctx.require_port(obj, &item_ptr, "port");

        if let (Some(stream), Some(service), Some(port)) = (stream, service, port) {
            let reach = ReachSpec {
                stream,
                service,
                port,
            };
            if !seen.insert(reach.clone()) {
                ctx.err_val(
                    &item_ptr,
                    "schema-duplicate-item",
                    "W38",
                    format!("duplicate reach entry at `{item_ptr}`"),
                );
                ok = false;
            } else {
                out.push(reach);
            }
        } else {
            ok = false;
        }
    }
    if ok { Some(out) } else { None }
}

/// Validates a parsed `installation.yaml` value against `schemas/installation.schema.json`.
#[must_use]
pub fn validate_installation_value(
    value: &Value,
    spans: &SpanMap,
    file_path: &str,
    side: TreeSide,
) -> (Option<InstallationFile>, Vec<ValidationFinding>) {
    let mut ctx = ValidatorCtx::new(file_path, side, spans);
    let Some(root) = ctx.require_object(value, "") else {
        return (None, ctx.findings);
    };
    ctx.check_closed_keys(root, "", &["schema", "installation"]);
    let schema_ok = ctx
        .require_const_string(root, "", "schema", WORKSPACE_SCHEMA_VERSION)
        .is_some();

    let inst_opt = ctx
        .require_field(root, "", "installation")
        .and_then(|v| ctx.require_object(v, "/installation"))
        .and_then(|obj| validate_installation_spec(&mut ctx, obj));

    let doc = if schema_ok && ctx.findings.is_empty() {
        inst_opt.map(|installation| InstallationFile { installation })
    } else {
        None
    };
    (doc, ctx.findings)
}

fn validate_installation_spec(
    ctx: &mut ValidatorCtx<'_>,
    obj: &Map<String, Value>,
) -> Option<InstallationSpec> {
    const INST_KEYS: [&str; 25] = [
        "name",
        "factory",
        "modelTokensPerDay",
        "capacity",
        "identity",
        "git",
        "delivery",
        "controller",
        "registry",
        "core",
        "entry",
        "host",
        "storage",
        "rings",
        "sizes",
        "pools",
        "runtimes",
        "dataClasses",
        "hostedModelClearance",
        "declassifications",
        "snapshots",
        "connect",
        "board",
        "budgets",
        "labelPrefix",
    ];
    let p = "/installation";
    ctx.check_closed_keys(obj, p, &INST_KEYS);

    let name = ctx.require_formatted_string(
        obj,
        p,
        "name",
        is_dns_label,
        "schema",
        "must be a valid DNS label (1..=63)",
    );
    let factory = ctx.require_formatted_string(
        obj,
        p,
        "factory",
        is_factory_name,
        "W3",
        "must be a valid Factory DNS label (1..=30)",
    );
    let model_tokens_per_day =
        ctx.require_u64_range(obj, p, "modelTokensPerDay", 0, MAX_SAFE_MODEL_TOKENS);
    let capacity = ctx
        .require_field(obj, p, "capacity")
        .and_then(|v| validate_capacity(ctx, v));
    let identity = ctx
        .require_field(obj, p, "identity")
        .and_then(|v| validate_identity(ctx, v));
    let git = ctx
        .require_field(obj, p, "git")
        .and_then(|v| validate_git(ctx, v));
    let delivery = ctx
        .require_field(obj, p, "delivery")
        .and_then(|v| validate_delivery(ctx, v));
    let controller = ctx
        .require_field(obj, p, "controller")
        .and_then(|v| validate_controller(ctx, v));
    let registry = ctx
        .require_field(obj, p, "registry")
        .and_then(|v| validate_registry(ctx, v));
    let core = match obj.get("core") {
        Some(v) => validate_core(ctx, v).map(Some),
        None => Some(None),
    };
    let entry = ctx
        .require_field(obj, p, "entry")
        .and_then(|v| validate_entry(ctx, v));
    let host = ctx
        .require_field(obj, p, "host")
        .and_then(|v| validate_host(ctx, v));
    let storage = ctx
        .require_field(obj, p, "storage")
        .and_then(|v| validate_storage(ctx, v));
    let rings = ctx
        .require_field(obj, p, "rings")
        .and_then(|v| validate_rings(ctx, v));
    let sizes = ctx
        .require_field(obj, p, "sizes")
        .and_then(|v| validate_sizes(ctx, v));
    let pools = ctx
        .require_field(obj, p, "pools")
        .and_then(|v| validate_pools(ctx, v));
    let runtimes = ctx
        .require_field(obj, p, "runtimes")
        .and_then(|v| validate_runtimes(ctx, v));
    let data_classes = ctx.require_field(obj, p, "dataClasses").and_then(|v| {
        let items = ctx.validate_unique_string_array(
            v,
            "/installation/dataClasses",
            1,
            is_dns_label,
            "schema",
            "must be a valid DNS label (1..=63)",
        )?;
        if items.len() > 32 {
            ctx.err_val(
                "/installation/dataClasses",
                "schema-out-of-range",
                "schema",
                "`/installation/dataClasses` must contain at most 32 items (within HTTPRoute 64-match ceiling)",
            );
            return None;
        }
        Some(items)
    });
    let hosted_model_clearance = ctx.require_formatted_string(
        obj,
        p,
        "hostedModelClearance",
        is_dns_label,
        "schema",
        "must be a valid DNS label (1..=63)",
    );
    let declassifications = match obj.get("declassifications") {
        Some(v) => validate_declassifications(ctx, v),
        None => Some(Vec::new()),
    };
    let snapshots = ctx
        .require_field(obj, p, "snapshots")
        .and_then(|v| validate_snapshots(ctx, v));
    let connect = match obj.get("connect") {
        Some(v) => validate_connect(ctx, v).map(Some),
        None => Some(None),
    };
    let board = match obj.get("board") {
        Some(v) => validate_board(ctx, v).map(Some),
        None => Some(None),
    };
    let budgets = match obj.get("budgets") {
        Some(v) => validate_installation_budgets(ctx, v).map(Some),
        None => Some(None),
    };
    let label_prefix = ctx.require_formatted_string(
        obj,
        p,
        "labelPrefix",
        is_qualified_dns_name,
        "schema",
        "must be a qualified DNS name containing at least one dot (3..=253)",
    );

    if let (Some(ident), Some(core_opt)) = (&identity, &core) {
        if core_opt.is_none() {
            if ident.kernel_exchange_subject.is_some() {
                ctx.err_key(
                    "/installation/identity/kernelExchangeSubject",
                    "identity-kernel-exchange-subject-without-core",
                    "W5",
                    "`/installation/identity/kernelExchangeSubject` is only permitted when `installation.core` is present",
                );
            }
            if ident.mcp_exchange_subject.is_some() {
                ctx.err_key(
                    "/installation/identity/mcpExchangeSubject",
                    "identity-mcp-exchange-subject-without-core",
                    "W5",
                    "`/installation/identity/mcpExchangeSubject` is only permitted when `installation.core` is present",
                );
            }
        } else {
            let eff_wl = ident
                .workload_subject
                .as_deref()
                .unwrap_or(crate::quantities::DEFAULT_WORKLOAD_SUBJECT);
            let eff_ke = ident
                .kernel_exchange_subject
                .as_deref()
                .unwrap_or(crate::quantities::DEFAULT_KERNEL_EXCHANGE_SUBJECT);
            let eff_mcp = ident
                .mcp_exchange_subject
                .as_deref()
                .unwrap_or(crate::quantities::DEFAULT_MCP_EXCHANGE_SUBJECT);
            if eff_wl == eff_ke {
                ctx.err_val(
                    "/installation/identity/kernelExchangeSubject",
                    "identity-kernel-exchange-subject-collision",
                    "W5",
                    "effective `installation.identity.kernelExchangeSubject` must differ from `installation.identity.workloadSubject` so Keycloak federated-jwt lookup stays unambiguous",
                );
            }
            if eff_mcp == eff_wl || eff_mcp == eff_ke {
                ctx.err_val(
                    "/installation/identity/mcpExchangeSubject",
                    "identity-mcp-exchange-subject-collision",
                    "W5",
                    "effective `installation.identity.mcpExchangeSubject` must differ from both `workloadSubject` and `kernelExchangeSubject` so Keycloak federated-jwt lookup stays unambiguous",
                );
            }
        }
    }

    Some(InstallationSpec {
        name: name?,
        factory: factory?,
        model_tokens_per_day: model_tokens_per_day?,
        capacity: capacity?,
        identity: identity?,
        git: git?,
        delivery: delivery?,
        controller: controller?,
        registry: registry?,
        core: core?,
        entry: entry?,
        host: host?,
        storage: storage?,
        rings: rings?,
        sizes: sizes?,
        pools: pools?,
        runtimes: runtimes?,
        data_classes: data_classes?,
        hosted_model_clearance: hosted_model_clearance?,
        declassifications: declassifications?,
        snapshots: snapshots?,
        connect: connect?,
        board: board?,
        budgets: budgets?,
        label_prefix: label_prefix?,
    })
}

fn validate_installation_budgets(
    ctx: &mut ValidatorCtx<'_>,
    val: &Value,
) -> Option<InstallationBudgetsSpec> {
    let p = "/installation/budgets";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(obj, p, &["required", "spendConfigMap"]);
    let required = ctx.require_bool(obj, p, "required");
    let spend_config_map = match obj.get("spendConfigMap") {
        Some(v) => {
            let sp = "/installation/budgets/spendConfigMap";
            let s_obj = ctx.require_object(v, sp)?;
            ctx.check_closed_keys(s_obj, sp, &["namespace", "name"]);
            let namespace = match s_obj.get("namespace") {
                Some(_) => ctx
                    .require_formatted_string(
                        s_obj,
                        sp,
                        "namespace",
                        is_dns_label,
                        "schema",
                        "must be a valid DNS label (1..=63)",
                    )
                    .map(Some),
                None => Some(None),
            };
            let name = match s_obj.get("name") {
                Some(_) => ctx
                    .require_formatted_string(
                        s_obj,
                        sp,
                        "name",
                        is_dns_subdomain,
                        "schema",
                        "must be a valid DNS subdomain (1..=253)",
                    )
                    .map(Some),
                None => Some(None),
            };
            Some(Some(SpendConfigMapRef {
                namespace: namespace?,
                name: name?,
            }))
        }
        None => Some(None),
    };
    Some(InstallationBudgetsSpec {
        required: required?,
        spend_config_map: spend_config_map?,
    })
}

fn validate_board(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<BoardSpec> {
    let p = "/installation/board";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(obj, p, &["repo", "epicLabel", "taskLabel"]);
    let mut optional = |key: &str, predicate: fn(&str) -> bool, reason: &str| match obj.get(key) {
        Some(_) => ctx
            .require_formatted_string(obj, p, key, predicate, "schema", reason)
            .map(Some),
        None => Some(None),
    };
    let repo = optional(
        "repo",
        is_board_repo,
        "must be `owner/name` of a repository",
    );
    let label_reason =
        "must be 1..=64 printable ASCII characters without leading or trailing space";
    let epic_label = optional("epicLabel", is_board_label, label_reason);
    let task_label = optional("taskLabel", is_board_label, label_reason);
    // With one label for both kinds no issue carries exactly one of them, so every read would refuse.
    let effective = |set: &Option<Option<String>>, default: &str| match set {
        Some(Some(label)) => label.clone(),
        _ => default.to_owned(),
    };
    if effective(&epic_label, DEFAULT_BOARD_EPIC_LABEL)
        == effective(&task_label, DEFAULT_BOARD_TASK_LABEL)
    {
        ctx.err_val(
            p,
            "board-labels-equal",
            "W56",
            "`installation.board.epicLabel` and `taskLabel` must differ (defaults `kind/epic`, `kind/task`)",
        );
    }
    Some(BoardSpec {
        repo: repo?,
        epic_label: epic_label?,
        task_label: task_label?,
    })
}

fn validate_connect(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<ConnectSpec> {
    let p = "/installation/connect";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(
        obj,
        p,
        &[
            "clientId",
            "hostname",
            "entryPort",
            "rightsFile",
            "identityGroupUrlTemplate",
            "components",
        ],
    );
    let client_id = ctx.require_formatted_string(
        obj,
        p,
        "clientId",
        is_identity_client_id,
        "schema",
        "must match ^[A-Za-z0-9._:@/-]+$ (1..=128)",
    );
    let hostname = match obj.get("hostname") {
        Some(v) => {
            let ptr = join_pointer(p, "hostname");
            match v.as_str() {
                Some(s) if is_qualified_dns_name(s) => Some(Some(s.to_owned())),
                Some(_) => {
                    ctx.err_val(
                        &ptr,
                        "schema-invalid-format",
                        "schema",
                        "`/installation/connect/hostname` must be a qualified DNS name (3..=253)",
                    );
                    None
                }
                None => {
                    ctx.err_val(
                        &ptr,
                        "schema-invalid-type",
                        "schema",
                        "`/installation/connect/hostname` must be a string",
                    );
                    None
                }
            }
        }
        None => Some(None),
    };
    let entry_port = match obj.get("entryPort") {
        Some(_) => ctx.require_port(obj, p, "entryPort").map(Some),
        None => Some(None),
    };
    let rights_file = match obj.get("rightsFile") {
        Some(v) => {
            let ptr = join_pointer(p, "rightsFile");
            match v.as_str() {
                Some(s) if is_connect_rights_file(s) => Some(Some(s.to_owned())),
                Some(_) => {
                    ctx.err_val(
                        &ptr,
                        "schema-invalid-format",
                        "schema",
                        "`/installation/connect/rightsFile` must match `enterprise/<enterprise>.yaml`",
                    );
                    None
                }
                None => {
                    ctx.err_val(
                        &ptr,
                        "schema-invalid-type",
                        "schema",
                        "`/installation/connect/rightsFile` must be a string",
                    );
                    None
                }
            }
        }
        None => Some(None),
    };
    let identity_group_url_template = match obj.get("identityGroupUrlTemplate") {
        Some(v) => {
            let ptr = join_pointer(p, "identityGroupUrlTemplate");
            match v.as_str() {
                Some(s) if is_identity_group_url_template(s) => Some(Some(s.to_owned())),
                Some(_) => {
                    ctx.err_val(
                        &ptr,
                        "schema-invalid-format",
                        "W18",
                        "`/installation/connect/identityGroupUrlTemplate` must be a valid https:// URL template with optional {factory}, {stream}, {role}, {group} placeholders",
                    );
                    None
                }
                None => {
                    ctx.err_val(
                        &ptr,
                        "schema-invalid-type",
                        "schema",
                        "`/installation/connect/identityGroupUrlTemplate` must be a string",
                    );
                    None
                }
            }
        }
        None => Some(None),
    };

    let components = match obj.get("components") {
        Some(v) => validate_connect_components(ctx, v),
        None => Some(Vec::new()),
    };

    Some(ConnectSpec {
        client_id: client_id?,
        hostname: hostname?,
        entry_port: entry_port?,
        rights_file: rights_file?,
        identity_group_url_template: identity_group_url_template?,
        components: components?,
    })
}

fn validate_connect_components(
    ctx: &mut ValidatorCtx<'_>,
    val: &Value,
) -> Option<Vec<ConnectComponentSpec>> {
    let p = "/installation/connect/components";
    let Some(arr) = val.as_array() else {
        ctx.err_val(
            p,
            "schema-invalid-type",
            "schema",
            "`/installation/connect/components` must be an array",
        );
        return None;
    };
    if arr.len() > MAX_CONNECT_COMPONENTS {
        ctx.err_val(
            p,
            "schema-max-items",
            "schema",
            format!(
                "`/installation/connect/components` must contain at most {MAX_CONNECT_COMPONENTS} entries"
            ),
        );
        return None;
    }

    let mut out = Vec::with_capacity(arr.len());
    let mut ok = true;
    for (idx, item) in arr.iter().enumerate() {
        let item_ptr = join_index(p, idx);
        let Some(item_obj) = ctx.require_object(item, &item_ptr) else {
            ok = false;
            continue;
        };
        ctx.check_closed_keys(
            item_obj,
            &item_ptr,
            &["id", "label", "url", "description", "category"],
        );
        let id = ctx.require_formatted_string(
            item_obj,
            &item_ptr,
            "id",
            is_connect_component_id,
            "schema",
            "must be a lowercase RFC 1035 label (1..=45 characters) free of secret markers",
        );
        let label = ctx.require_formatted_string(
            item_obj,
            &item_ptr,
            "label",
            |s| is_connect_component_text(s, MAX_CONNECT_COMPONENT_LABEL_LEN),
            "schema",
            "must be 1..=64 printable ASCII characters without leading or trailing space or secret markers",
        );
        let url = ctx.require_formatted_string(
            item_obj,
            &item_ptr,
            "url",
            is_connect_component_url_syntax,
            "schema",
            "must be a valid multi-label DNS https:// URL (host <= 253 chars) without quotes, query, fragment, whitespace, userinfo, or secret markers",
        );
        let description = match item_obj.get("description") {
            Some(dv) => {
                let dptr = join_pointer(&item_ptr, "description");
                match dv.as_str() {
                    Some(s)
                        if is_connect_component_text(s, MAX_CONNECT_COMPONENT_DESCRIPTION_LEN) =>
                    {
                        Some(Some(s.to_owned()))
                    }
                    Some(_) => {
                        ctx.err_val(
                            &dptr,
                            "schema-invalid-format",
                            "schema",
                            format!(
                                "`{dptr}` must be 1..={MAX_CONNECT_COMPONENT_DESCRIPTION_LEN} printable ASCII characters without leading or trailing space or secret markers"
                            ),
                        );
                        None
                    }
                    None => {
                        ctx.err_val(
                            &dptr,
                            "schema-invalid-type",
                            "schema",
                            format!("`{dptr}` must be a string"),
                        );
                        None
                    }
                }
            }
            None => Some(None),
        };
        let category = match item_obj.get("category") {
            Some(cv) => {
                let cptr = join_pointer(&item_ptr, "category");
                match cv.as_str() {
                    Some(s) if is_connect_component_text(s, MAX_CONNECT_COMPONENT_CATEGORY_LEN) => {
                        Some(Some(s.to_owned()))
                    }
                    Some(_) => {
                        ctx.err_val(
                            &cptr,
                            "schema-invalid-format",
                            "schema",
                            format!(
                                "`{cptr}` must be 1..={MAX_CONNECT_COMPONENT_CATEGORY_LEN} printable ASCII characters without leading or trailing space or secret markers"
                            ),
                        );
                        None
                    }
                    None => {
                        ctx.err_val(
                            &cptr,
                            "schema-invalid-type",
                            "schema",
                            format!("`{cptr}` must be a string"),
                        );
                        None
                    }
                }
            }
            None => Some(None),
        };

        if let (Some(id), Some(label), Some(url), Some(description), Some(category)) =
            (id, label, url, description, category)
        {
            out.push(ConnectComponentSpec {
                id,
                label,
                url,
                description,
                category,
            });
        } else {
            ok = false;
        }
    }
    if ok { Some(out) } else { None }
}

fn validate_capacity(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<CapacitySpec> {
    let p = "/installation/capacity";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(obj, p, &["cpu", "memory"]);
    let cpu = ctx.require_cpu(obj, p, "cpu");
    let memory = ctx.require_bytes(obj, p, "memory");
    Some(CapacitySpec {
        cpu: cpu?,
        memory: memory?,
    })
}

fn validate_identity(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<IdentitySpec> {
    let p = "/installation/identity";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(
        obj,
        p,
        &[
            "issuer",
            "service",
            "port",
            "podSelector",
            "egressCidrs",
            "adminUrl",
            "tokenProxyPath",
            "groupClaim",
            "groupScheme",
            "workloadSubject",
            "kernelExchangeSubject",
            "mcpExchangeSubject",
            "certificateAuthority",
            "loginRedirectUris",
        ],
    );
    let issuer = ctx.require_formatted_string(
        obj,
        p,
        "issuer",
        |s| is_valid_url(s, UrlSchemeKind::HttpsOnly),
        "W31",
        "must be a valid https:// URL",
    );
    let port = ctx.require_port(obj, p, "port");
    let admin_url = ctx.require_formatted_string(
        obj,
        p,
        "adminUrl",
        |s| is_valid_url(s, UrlSchemeKind::HttpsOnly),
        "W31",
        "must be a valid https:// URL",
    );
    let token_proxy_path = ctx.require_formatted_string(
        obj,
        p,
        "tokenProxyPath",
        is_url_path,
        "schema",
        "must be a clean URL path starting with `/`",
    );
    let group_claim = ctx.require_formatted_string(
        obj,
        p,
        "groupClaim",
        is_group_claim,
        "schema",
        "must match allowed group claim identifier syntax (1..=128)",
    );
    let group_scheme = ctx.require_formatted_string(
        obj,
        p,
        "groupScheme",
        is_group_scheme,
        "schema",
        "must contain `{factory}`, `{stream}`, and `{role}` placeholders with valid path chars",
    );

    let workload_subject = if obj.contains_key("workloadSubject") {
        ctx.require_formatted_string(
            obj,
            p,
            "workloadSubject",
            is_workload_subject,
            "schema",
            "must be `system:serviceaccount:<namespace>:<name>` outside `kube-system`",
        )
        .map(Some)
    } else {
        Some(None)
    };

    let kernel_exchange_subject = if obj.contains_key("kernelExchangeSubject") {
        ctx.require_formatted_string(
            obj,
            p,
            "kernelExchangeSubject",
            is_workload_subject,
            "schema",
            "must be `system:serviceaccount:<namespace>:<name>` outside `kube-system`",
        )
        .map(Some)
    } else {
        Some(None)
    };

    let mcp_exchange_subject = if obj.contains_key("mcpExchangeSubject") {
        ctx.require_formatted_string(
            obj,
            p,
            "mcpExchangeSubject",
            is_workload_subject,
            "schema",
            "must be `system:serviceaccount:<namespace>:<name>` outside `kube-system`",
        )
        .map(Some)
    } else {
        Some(None)
    };

    let certificate_authority = match obj.get("certificateAuthority") {
        Some(v) => {
            let ptr = join_pointer(p, "certificateAuthority");
            match ctx.as_string(v, &ptr) {
                Some(s) => match parse_pem_ca_bundle(&s) {
                    Ok(_) => Some(Some(s)),
                    Err(reason) => {
                        ctx.err_val(
                            &ptr,
                            "schema-invalid-format",
                            "W15",
                            format!("`{ptr}` {reason}"),
                        );
                        None
                    }
                },
                None => None,
            }
        }
        None => Some(None),
    };

    let login_redirect_uris = match obj.get("loginRedirectUris") {
        Some(v) => {
            let ptr = join_pointer(p, "loginRedirectUris");
            match ctx.validate_unique_string_array(
                v,
                &ptr,
                1,
                is_login_redirect_uri,
                "W15",
                "must be an https:// or loopback http:// redirect URI with no wildcards, userinfo, query, fragment, or path traversal",
            ) {
                Some(uris) if uris.len() > MAX_LOGIN_REDIRECT_URIS => {
                    ctx.err_val(
                        &ptr,
                        "schema-out-of-range",
                        "W15",
                        format!("`{ptr}` may contain at most {MAX_LOGIN_REDIRECT_URIS} redirect URIs"),
                    );
                    None
                }
                Some(uris) => Some(Some(uris)),
                None => None,
            }
        }
        None => Some(None),
    };

    let has_service = obj.contains_key("service");
    let has_selector = obj.contains_key("podSelector");
    let has_cidrs = obj.contains_key("egressCidrs");

    let service = obj.get("service").and_then(|v| {
        let ptr = join_pointer(p, "service");
        let s = ctx.as_string(v, &ptr)?;
        if !is_namespaced_service_name(&s) {
            ctx.err_val(
                &ptr,
                "schema-invalid-format",
                "schema",
                "`/installation/identity/service` must be `<namespace>/<rfc1035-service>`",
            );
            return None;
        }
        Some(s)
    });
    let pod_selector = obj
        .get("podSelector")
        .and_then(|v| ctx.validate_k8s_label_map(v, &join_pointer(p, "podSelector")));
    let egress_cidrs = obj.get("egressCidrs").and_then(|v| {
        ctx.validate_unique_string_array(
            v,
            &join_pointer(p, "egressCidrs"),
            1,
            is_cidr,
            "schema",
            "must be a valid IPv4 or IPv6 CIDR",
        )
    });

    let target = match (has_service, has_selector, has_cidrs) {
        (true, true, false) => Some(IdentityTarget::InCluster {
            service: service?,
            pod_selector: pod_selector?,
        }),
        (false, false, true) => Some(IdentityTarget::ExternalCidrs(egress_cidrs?)),
        _ => {
            ctx.err_key(
                p,
                "schema-identity-target-invalid",
                "schema",
                "`/installation/identity` must set either (`service` and `podSelector`) OR `egressCidrs`, never both or partial",
            );
            None
        }
    };

    Some(IdentitySpec {
        issuer: issuer?,
        port: port?,
        target: target?,
        admin_url: admin_url?,
        token_proxy_path: token_proxy_path?,
        group_claim: group_claim?,
        group_scheme: group_scheme?,
        workload_subject: workload_subject?,
        kernel_exchange_subject: kernel_exchange_subject?,
        mcp_exchange_subject: mcp_exchange_subject?,
        certificate_authority: certificate_authority?,
        login_redirect_uris: login_redirect_uris?,
    })
}

fn validate_git(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<GitSpec> {
    let p = "/installation/git";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(
        obj,
        p,
        &["declarationRepo", "apiUrl", "provider", "statusContext"],
    );
    let declaration_repo = ctx.require_formatted_string(
        obj,
        p,
        "declarationRepo",
        |s| is_valid_url(s, UrlSchemeKind::HttpsOnly),
        "W31",
        "must be a valid https:// URL",
    );
    let api_url = ctx.require_formatted_string(
        obj,
        p,
        "apiUrl",
        |s| is_valid_url(s, UrlSchemeKind::HttpsOnly),
        "W31",
        "must be a valid https:// URL",
    );
    let provider = ctx.require_formatted_string(
        obj,
        p,
        "provider",
        is_provider_name,
        "schema",
        "must match `^[a-z][a-z0-9-]{0,31}$`",
    );
    let status_context = ctx.require_formatted_string(
        obj,
        p,
        "statusContext",
        is_status_context,
        "schema",
        "must match allowed commit-status context syntax (1..=63)",
    );
    Some(GitSpec {
        declaration_repo: declaration_repo?,
        api_url: api_url?,
        provider: provider?,
        status_context: status_context?,
    })
}

fn validate_delivery(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<DeliverySpec> {
    let p = "/installation/delivery";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(obj, p, &["namespace", "podSelector", "catalogSources"]);
    let namespace = ctx.require_formatted_string(
        obj,
        p,
        "namespace",
        is_dns_label,
        "schema",
        "must be a valid DNS label (1..=63)",
    );
    let pod_selector = ctx.require_k8s_label_map(obj, p, "podSelector");
    let catalog_sources = ctx.require_field(obj, p, "catalogSources").and_then(|v| {
        ctx.validate_unique_string_array(
            v,
            "/installation/delivery/catalogSources",
            0,
            |s| is_valid_url(s, UrlSchemeKind::HttpsOrOci),
            "W31",
            "must be a valid https:// or oci:// URL",
        )
    });
    Some(DeliverySpec {
        namespace: namespace?,
        pod_selector: pod_selector?,
        catalog_sources: catalog_sources?,
    })
}

fn validate_controller(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<ControllerSpec> {
    let p = "/installation/controller";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(
        obj,
        p,
        &[
            "namespace",
            "podSelector",
            "serviceAccount",
            "identityClientId",
            "webhookSecretName",
        ],
    );
    let namespace = ctx.require_formatted_string(
        obj,
        p,
        "namespace",
        is_dns_label,
        "schema",
        "must be a valid DNS label (1..=63)",
    );
    let pod_selector = ctx.require_k8s_label_map(obj, p, "podSelector");
    let service_account = ctx.require_formatted_string(
        obj,
        p,
        "serviceAccount",
        is_dns_subdomain,
        "schema",
        "must be a valid DNS subdomain (1..=253)",
    );
    let identity_client_id = ctx.require_formatted_string(
        obj,
        p,
        "identityClientId",
        is_identity_client_id,
        "schema",
        "must match allowed identity client id syntax (1..=128)",
    );
    let webhook_secret_name = ctx.require_formatted_string(
        obj,
        p,
        "webhookSecretName",
        is_dns_subdomain,
        "schema",
        "must be a valid DNS subdomain (1..=253)",
    );
    Some(ControllerSpec {
        namespace: namespace?,
        pod_selector: pod_selector?,
        service_account: service_account?,
        identity_client_id: identity_client_id?,
        webhook_secret_name: webhook_secret_name?,
    })
}

fn validate_registry(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<RegistrySpec> {
    let p = "/installation/registry";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(obj, p, &["url"]);
    let url = ctx.require_formatted_string(
        obj,
        p,
        "url",
        |s| is_valid_url(s, UrlSchemeKind::HttpsOrOci),
        "W31",
        "must be a valid https:// or oci:// URL",
    );
    Some(RegistrySpec { url: url? })
}

fn validate_gateway_service_port(
    ctx: &mut ValidatorCtx<'_>,
    val: &Value,
    pointer: &str,
) -> Option<GatewayServicePort> {
    let obj = ctx.require_object(val, pointer)?;
    ctx.check_closed_keys(obj, pointer, &["name", "port"]);
    let name = ctx.require_formatted_string(
        obj,
        pointer,
        "name",
        is_rfc1035_service_name,
        "schema",
        "must be a valid RFC 1035 Service name (1..=63)",
    );
    let port = ctx.require_port(obj, pointer, "port");
    Some(GatewayServicePort {
        name: name?,
        port: port?,
    })
}

fn validate_gateway_token_limit_service(
    ctx: &mut ValidatorCtx<'_>,
    val: &Value,
    pointer: &str,
) -> Option<GatewayTokenLimitService> {
    let obj = ctx.require_object(val, pointer)?;
    ctx.check_closed_keys(obj, pointer, &["name", "port", "domain"]);
    let name = ctx.require_formatted_string(
        obj,
        pointer,
        "name",
        is_rfc1035_service_name,
        "schema",
        "must be a valid RFC 1035 Service name (1..=63)",
    );
    let port = ctx.require_port(obj, pointer, "port");
    let domain = ctx.require_formatted_string(
        obj,
        pointer,
        "domain",
        is_dns_label,
        "schema",
        "must be a valid DNS label (1..=63)",
    );
    Some(GatewayTokenLimitService {
        name: name?,
        port: port?,
        domain: domain?,
    })
}

fn validate_core_gateway(
    ctx: &mut ValidatorCtx<'_>,
    val: &Value,
    pointer: &str,
) -> Option<CoreGatewayEndpoint> {
    let obj = ctx.require_object(val, pointer)?;
    ctx.check_closed_keys(
        obj,
        pointer,
        &[
            "service",
            "port",
            "podSelector",
            "gatewayName",
            "hostedBackend",
            "selfHostedBackend",
            "identityBackend",
            "identityTokenPath",
            "tokenLimitService",
            "kernelExtAuth",
            "kernelExtProc",
            "internalGatewayName",
            "internalPort",
            "internalMaxRequestBytes",
            "internalAccessLogCollector",
        ],
    );
    let service = ctx.require_formatted_string(
        obj,
        pointer,
        "service",
        is_namespaced_service_name,
        "schema",
        "must be `<namespace>/<rfc1035-service>`",
    );
    let port = ctx.require_port(obj, pointer, "port");
    let pod_selector = ctx.require_k8s_label_map(obj, pointer, "podSelector");

    let gateway_name = ctx.require_formatted_string(
        obj,
        pointer,
        "gatewayName",
        is_rfc1035_service_name,
        "schema",
        "must be an RFC 1035 label (1..=63)",
    );
    let hosted_backend = ctx.require_formatted_string(
        obj,
        pointer,
        "hostedBackend",
        is_rfc1035_service_name,
        "schema",
        "must be an RFC 1035 label (1..=63)",
    );
    let self_hosted_backend = ctx.require_formatted_string(
        obj,
        pointer,
        "selfHostedBackend",
        is_rfc1035_service_name,
        "schema",
        "must be an RFC 1035 label (1..=63)",
    );
    let identity_backend = ctx.require_formatted_string(
        obj,
        pointer,
        "identityBackend",
        is_rfc1035_service_name,
        "schema",
        "must be an RFC 1035 label (1..=63)",
    );

    let mut opt_ok = true;
    let identity_token_path = match obj.get("identityTokenPath") {
        Some(v) => {
            let ptr = join_pointer(pointer, "identityTokenPath");
            match ctx.as_string(v, &ptr) {
                Some(s) if is_url_path(&s) => Some(s),
                Some(_) => {
                    ctx.err_val(
                        &ptr,
                        "schema-invalid-format",
                        "schema",
                        format!(
                            "`{}` must be a clean URL path starting with `/` without `.` or `..` segments",
                            display_ptr(&ptr)
                        ),
                    );
                    opt_ok = false;
                    None
                }
                None => {
                    opt_ok = false;
                    None
                }
            }
        }
        None => None,
    };

    let token_limit_service = match obj.get("tokenLimitService") {
        Some(v) => validate_gateway_token_limit_service(
            ctx,
            v,
            &join_pointer(pointer, "tokenLimitService"),
        ),
        None => {
            let ptr = join_pointer(pointer, "tokenLimitService");
            ctx.err_val(
                &ptr,
                "schema-missing-field",
                "schema",
                format!("missing required field `{}`", display_ptr(&ptr)),
            );
            None
        }
    };
    let kernel_ext_auth = match obj.get("kernelExtAuth") {
        Some(v) => {
            let parsed =
                validate_gateway_service_port(ctx, v, &join_pointer(pointer, "kernelExtAuth"));
            if parsed.is_none() {
                opt_ok = false;
            }
            parsed
        }
        None => None,
    };
    let kernel_ext_proc = match obj.get("kernelExtProc") {
        Some(v) => {
            let parsed =
                validate_gateway_service_port(ctx, v, &join_pointer(pointer, "kernelExtProc"));
            if parsed.is_none() {
                opt_ok = false;
            }
            parsed
        }
        None => None,
    };
    let internal_gateway_name = match obj.get("internalGatewayName") {
        Some(v) => {
            let ptr = join_pointer(pointer, "internalGatewayName");
            match ctx.as_string(v, &ptr) {
                Some(s) if is_rfc1035_service_name(&s) => Some(s),
                Some(_) => {
                    ctx.err_val(
                        &ptr,
                        "schema-invalid-format",
                        "schema",
                        format!("`{}` must be an RFC 1035 label (1..=63)", display_ptr(&ptr)),
                    );
                    opt_ok = false;
                    None
                }
                None => {
                    opt_ok = false;
                    None
                }
            }
        }
        None => None,
    };
    let internal_port = match obj.get("internalPort") {
        Some(v) => {
            let ptr = join_pointer(pointer, "internalPort");
            match ctx
                .as_u64_range(v, &ptr, 1, 65535)
                .and_then(|n| u16::try_from(n).ok())
            {
                Some(p) => Some(p),
                None => {
                    opt_ok = false;
                    None
                }
            }
        }
        None => None,
    };
    let internal_max_request_bytes = match obj.get("internalMaxRequestBytes") {
        Some(v) => {
            let ptr = join_pointer(pointer, "internalMaxRequestBytes");
            match ctx.as_u64_range(v, &ptr, 1, MAX_INTERNAL_GATEWAY_REQUEST_BYTES) {
                Some(n) => Some(n),
                None => {
                    opt_ok = false;
                    None
                }
            }
        }
        None => None,
    };
    let internal_access_log_collector = match obj.get("internalAccessLogCollector") {
        Some(v) => {
            let ptr = join_pointer(pointer, "internalAccessLogCollector");
            match ctx.as_string(v, &ptr) {
                Some(s) if is_valid_url(&s, UrlSchemeKind::HttpOrHttps) => Some(s),
                Some(_) => {
                    ctx.err_val(
                        &ptr,
                        "schema-invalid-format",
                        "W31",
                        format!(
                            "`{}` must be a valid http:// or https:// URL",
                            display_ptr(&ptr)
                        ),
                    );
                    opt_ok = false;
                    None
                }
                None => {
                    opt_ok = false;
                    None
                }
            }
        }
        None => None,
    };

    if !opt_ok {
        return None;
    }

    Some(CoreGatewayEndpoint {
        service: service?,
        port: port?,
        pod_selector: pod_selector?,
        gateway_name: gateway_name?,
        hosted_backend: hosted_backend?,
        self_hosted_backend: self_hosted_backend?,
        identity_backend: identity_backend?,
        identity_token_path,
        token_limit_service: token_limit_service?,
        kernel_ext_auth,
        kernel_ext_proc,
        internal_gateway_name,
        internal_port,
        internal_max_request_bytes,
        internal_access_log_collector,
    })
}

fn validate_core_endpoint(
    ctx: &mut ValidatorCtx<'_>,
    val: &Value,
    pointer: &str,
) -> Option<CoreServiceEndpoint> {
    let obj = ctx.require_object(val, pointer)?;
    ctx.check_closed_keys(obj, pointer, &["service", "port", "podSelector"]);
    let service = ctx.require_formatted_string(
        obj,
        pointer,
        "service",
        is_namespaced_service_name,
        "schema",
        "must be `<namespace>/<rfc1035-service>`",
    );
    let port = ctx.require_port(obj, pointer, "port");
    let pod_selector = ctx.require_k8s_label_map(obj, pointer, "podSelector");
    Some(CoreServiceEndpoint {
        service: service?,
        port: port?,
        pod_selector: pod_selector?,
    })
}

fn validate_usage_kind(
    ctx: &mut ValidatorCtx<'_>,
    val: &Value,
    pointer: &str,
    expected_unit: &str,
) -> Option<UsageKindSpec> {
    let obj = ctx.require_object(val, pointer)?;
    ctx.check_closed_keys(obj, pointer, &["name", "unit"]);
    let name = ctx.require_formatted_string(
        obj,
        pointer,
        "name",
        is_usage_kind_name,
        "schema",
        "must match `^[a-z][a-z0-9._-]{0,63}$`",
    );
    let unit = ctx.require_string(obj, pointer, "unit").and_then(|u| {
        if u == expected_unit {
            Some(u)
        } else {
            let unit_ptr = join_pointer(pointer, "unit");
            ctx.err_val(
                &unit_ptr,
                "schema-invalid-const",
                "schema",
                format!(
                    "`{}` must equal canonical emitted unit `{expected_unit}`, got `{u}` (`SPEC.md` §9)",
                    display_ptr(&unit_ptr)
                ),
            );
            None
        }
    });
    Some(UsageKindSpec {
        name: name?,
        unit: unit?,
    })
}

fn validate_core_adapters(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<CoreAdaptersSpec> {
    let p = "/installation/core/adapters";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(
        obj,
        p,
        &[
            "adapterChart",
            "spiffeHelperImage",
            "podSecurityVersion",
            "declared",
            "credentialGateway",
            "nodeSelector",
            "tolerations",
        ],
    );
    let adapter_chart = ctx.require_formatted_string(
        obj,
        p,
        "adapterChart",
        |s| is_oci_chart_ref(s) && has_non_zero_sha256_digest(s),
        "W31",
        "must be an oci:// chart reference pinned by explicit semver and non-zero @sha256 digest",
    );
    let spiffe_helper_image = ctx.require_formatted_string(
        obj,
        p,
        "spiffeHelperImage",
        |s| is_pinned_image_ref(s) && has_non_zero_sha256_digest(s),
        "W31",
        "must be a pinned OCI image reference with non-zero @sha256 digest",
    );
    let pod_security_version = ctx.require_formatted_string(
        obj,
        p,
        "podSecurityVersion",
        is_pod_security_version,
        "schema",
        "must match `^v1\\.(?:29|[3-9][0-9])$` (`SPEC.md` §8.5)",
    );

    let declared = ctx.require_field(obj, p, "declared").and_then(|v| {
        let dp = "/installation/core/adapters/declared";
        let Some(arr) = v.as_array() else {
            ctx.err_val(
                dp,
                "schema-invalid-type",
                "schema",
                "`/installation/core/adapters/declared` must be a list",
            );
            return None;
        };
        let mut out = Vec::with_capacity(arr.len());
        let mut seen = BTreeSet::new();
        let mut ok = true;
        for (idx, item) in arr.iter().enumerate() {
            let ip = join_index(dp, idx);
            let Some(item_obj) = ctx.require_object(item, &ip) else {
                ok = false;
                continue;
            };
            let before = ctx.findings.len();
            ctx.check_closed_keys(item_obj, &ip, &["name", "port", "kind"]);
            if ctx.findings.len() > before {
                ok = false;
            }
            let name = ctx.require_formatted_string(
                item_obj,
                &ip,
                "name",
                is_adapter_name,
                "W2",
                "must be a 1..=45 character RFC 1035 adapter name (`SPEC.md` §8.5)",
            );
            let port = ctx
                .require_u64_range(item_obj, &ip, "port", 1024, 65535)
                .and_then(|n| u16::try_from(n).ok());
            let mut kind_ok = true;
            let kind = match item_obj.get("kind") {
                Some(kv) => {
                    let kp = join_pointer(&ip, "kind");
                    match ctx.as_string(kv, &kp) {
                        Some(s) => match crate::adapter::AdapterKind::parse(&s) {
                            Some(k) => Some(k),
                            None => {
                                ctx.err_val(
                                    &kp,
                                    "schema-invalid-enum",
                                    "schema",
                                    format!(
                                        "`{kp}` must be one of `reference-pg`, `schema-pg`, `schema-pg-rds`, or `gateway`, got `{s}` (`SPEC.md` §8.5)"
                                    ),
                                );
                                kind_ok = false;
                                None
                            }
                        },
                        None => {
                            kind_ok = false;
                            None
                        }
                    }
                }
                None => None,
            };
            match (name, port, kind_ok) {
                (Some(n), Some(pt), true) => {
                    if !seen.insert(n.clone()) {
                        ctx.err_val(
                            &join_pointer(&ip, "name"),
                            "schema-duplicate-item",
                            "W38",
                            format!("duplicate declared adapter `{n}` in `installation.core.adapters.declared`"),
                        );
                        ok = false;
                    } else {
                        out.push(DeclaredAdapterSpec {
                            name: n,
                            port: pt,
                            kind,
                        });
                    }
                }
                _ => ok = false,
            }
        }
        if ok { Some(out) } else { None }
    });

    let mut opt_ok = true;
    let credential_gateway = match obj.get("credentialGateway") {
        Some(v) => {
            let cgw_p = "/installation/core/adapters/credentialGateway";
            let parsed = validate_credential_gateway(ctx, v, cgw_p);
            if parsed.is_none() {
                opt_ok = false;
            }
            parsed
        }
        None => None,
    };

    let node_selector = ctx.require_k8s_label_map(obj, p, "nodeSelector");

    let tolerations = match obj.get("tolerations") {
        Some(v) => {
            match validate_control_plane_tolerations(
                ctx,
                v,
                "/installation/core/adapters/tolerations",
            ) {
                Some(tols) => tols,
                None => {
                    opt_ok = false;
                    Vec::new()
                }
            }
        }
        None => Vec::new(),
    };

    if !opt_ok {
        return None;
    }

    Some(CoreAdaptersSpec {
        adapter_chart: adapter_chart?,
        spiffe_helper_image: spiffe_helper_image?,
        pod_security_version: pod_security_version?,
        declared: declared?,
        credential_gateway,
        node_selector: node_selector?,
        tolerations,
    })
}

fn validate_credential_gateway(
    ctx: &mut ValidatorCtx<'_>,
    val: &Value,
    pointer: &str,
) -> Option<CredentialGatewaySpec> {
    let obj = ctx.require_object(val, pointer)?;
    ctx.check_closed_keys(
        obj,
        pointer,
        &["service", "port", "podSelector", "gatewayName", "spiffeId"],
    );
    let service = ctx.require_formatted_string(
        obj,
        pointer,
        "service",
        is_namespaced_service_name,
        "schema",
        "must be `<namespace>/<rfc1035-service>`",
    );
    let port = ctx.require_port(obj, pointer, "port");
    let pod_selector = ctx.require_k8s_label_map(obj, pointer, "podSelector");
    let gateway_name = ctx.require_formatted_string(
        obj,
        pointer,
        "gatewayName",
        is_rfc1035_service_name,
        "schema",
        "must be an RFC 1035 label (1..=63)",
    );
    let mut opt_ok = true;
    let spiffe_id = match obj.get("spiffeId") {
        Some(v) => {
            let ptr = join_pointer(pointer, "spiffeId");
            match ctx.as_string(v, &ptr) {
                Some(s) if is_spiffe_id(&s) => Some(s),
                Some(_) => {
                    ctx.err_val(
                        &ptr,
                        "schema-invalid-format",
                        "W31",
                        format!(
                            "`{ptr}` must be a valid SPIFFE ID (`spiffe://<trustDomain>/<path>`)"
                        ),
                    );
                    opt_ok = false;
                    None
                }
                None => {
                    opt_ok = false;
                    None
                }
            }
        }
        None => None,
    };
    if !opt_ok {
        return None;
    }
    Some(CredentialGatewaySpec {
        service: service?,
        port: port?,
        pod_selector: pod_selector?,
        gateway_name: gateway_name?,
        spiffe_id,
    })
}

fn validate_core(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<CoreSpec> {
    let p = "/installation/core";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(
        obj,
        p,
        &[
            "kernel",
            "gateway",
            "telemetry",
            "kernelAudience",
            "trustDomain",
            "kernelSpiffeId",
            "controllerSpiffeId",
            "spiffeTrustBundleConfigMap",
            "metricsQuery",
            "usageKinds",
            "adapters",
            "schedulerRuntime",
            "schedulers",
            "hostServices",
        ],
    );
    let kernel = ctx
        .require_field(obj, p, "kernel")
        .and_then(|v| validate_core_endpoint(ctx, v, "/installation/core/kernel"));
    let gateway = ctx
        .require_field(obj, p, "gateway")
        .and_then(|v| validate_core_gateway(ctx, v, "/installation/core/gateway"));
    let telemetry = ctx
        .require_field(obj, p, "telemetry")
        .and_then(|v| validate_core_endpoint(ctx, v, "/installation/core/telemetry"));
    let kernel_audience = ctx
        .require_formatted_string(
            obj,
            p,
            "kernelAudience",
            is_kernel_audience,
            "schema",
            "must match allowed audience syntax (1..=256)",
        )
        .and_then(|aud| {
            if aud.starts_with("stream-") {
                ctx.err_val(
                    &join_pointer(p, "kernelAudience"),
                    "schema-d19-kernel-audience-stream-prefix",
                    "D19",
                    "`/installation/core/kernelAudience` must never start with `stream-` (`D19`)",
                );
                None
            } else {
                Some(aud)
            }
        });
    let trust_domain = ctx.require_formatted_string(
        obj,
        p,
        "trustDomain",
        is_trust_domain,
        "schema",
        "must be a valid SPIFFE trust domain (1..=255)",
    );
    let kernel_spiffe_id = ctx.require_formatted_string(
        obj,
        p,
        "kernelSpiffeId",
        is_spiffe_id,
        "W31",
        "must be a valid SPIFFE ID (`spiffe://<trustDomain>/<path>`)",
    );
    let controller_spiffe_id = ctx.require_formatted_string(
        obj,
        p,
        "controllerSpiffeId",
        is_spiffe_id,
        "W31",
        "must be a valid SPIFFE ID (`spiffe://<trustDomain>/<path>`)",
    );
    let spiffe_trust_bundle_config_map = ctx.require_formatted_string(
        obj,
        p,
        "spiffeTrustBundleConfigMap",
        is_namespaced_subdomain,
        "schema",
        "must be `<namespace>/<name>`",
    );
    let metrics_query = ctx.require_formatted_string(
        obj,
        p,
        "metricsQuery",
        |s| is_valid_url(s, UrlSchemeKind::HttpOrHttps),
        "W31",
        "must be a valid http:// or https:// URL",
    );
    let usage_kinds = ctx.require_field(obj, p, "usageKinds").and_then(|v| {
        let uk_p = "/installation/core/usageKinds";
        let uk_obj = ctx.require_object(v, uk_p)?;
        ctx.check_closed_keys(uk_obj, uk_p, &["cpu", "memory", "storage", "ownNode"]);
        let cpu = ctx.require_field(uk_obj, uk_p, "cpu").and_then(|x| {
            validate_usage_kind(
                ctx,
                x,
                "/installation/core/usageKinds/cpu",
                CANONICAL_CPU_USAGE_UNIT,
            )
        });
        let memory = ctx.require_field(uk_obj, uk_p, "memory").and_then(|x| {
            validate_usage_kind(
                ctx,
                x,
                "/installation/core/usageKinds/memory",
                CANONICAL_MEMORY_USAGE_UNIT,
            )
        });
        let storage = ctx.require_field(uk_obj, uk_p, "storage").and_then(|x| {
            validate_usage_kind(
                ctx,
                x,
                "/installation/core/usageKinds/storage",
                CANONICAL_STORAGE_USAGE_UNIT,
            )
        });
        let own_node = ctx.require_field(uk_obj, uk_p, "ownNode").and_then(|x| {
            validate_usage_kind(
                ctx,
                x,
                "/installation/core/usageKinds/ownNode",
                CANONICAL_OWN_NODE_USAGE_UNIT,
            )
        });
        Some(UsageKindsSpec {
            cpu: cpu?,
            memory: memory?,
            storage: storage?,
            own_node: own_node?,
        })
    });

    let mut adapters_ok = true;
    let adapters = match obj.get("adapters") {
        Some(v) => {
            let parsed = validate_core_adapters(ctx, v);
            if parsed.is_none() {
                adapters_ok = false;
            }
            parsed
        }
        None => None,
    };
    let mut scheduler_runtime_ok = true;
    let scheduler_runtime = match obj.get("schedulerRuntime") {
        Some(v) => {
            let parsed = validate_core_scheduler_runtime(ctx, v);
            if parsed.is_none() {
                scheduler_runtime_ok = false;
            }
            parsed
        }
        None => None,
    };
    let mut schedulers_ok = true;
    let schedulers = match obj.get("schedulers") {
        Some(v) => match validate_core_schedulers(ctx, v) {
            Some(list) => list,
            None => {
                schedulers_ok = false;
                Vec::new()
            }
        },
        None => Vec::new(),
    };
    if !schedulers.is_empty() && scheduler_runtime.is_none() && scheduler_runtime_ok {
        ctx.err_val(
            "/installation/core/schedulers",
            "schema-missing-field",
            "W38",
            "`/installation/core/schedulerRuntime` is required whenever `/installation/core/schedulers` is non-empty (`SPEC.md` §8.6)",
        );
        scheduler_runtime_ok = false;
    }
    let mut host_services_ok = true;
    let host_services = match obj.get("hostServices") {
        Some(v) => match validate_core_host_services(ctx, v, kernel_audience.as_deref()) {
            Some(list) => list,
            None => {
                host_services_ok = false;
                Vec::new()
            }
        },
        None => Vec::new(),
    };
    if !adapters_ok || !scheduler_runtime_ok || !schedulers_ok || !host_services_ok {
        return None;
    }

    Some(CoreSpec {
        kernel: kernel?,
        gateway: gateway?,
        telemetry: telemetry?,
        kernel_audience: kernel_audience?,
        trust_domain: trust_domain?,
        kernel_spiffe_id: kernel_spiffe_id?,
        controller_spiffe_id: controller_spiffe_id?,
        spiffe_trust_bundle_config_map: spiffe_trust_bundle_config_map?,
        metrics_query: metrics_query?,
        usage_kinds: usage_kinds?,
        adapters,
        scheduler_runtime,
        schedulers,
        host_services,
    })
}

fn validate_core_host_services(
    ctx: &mut ValidatorCtx<'_>,
    val: &Value,
    kernel_audience: Option<&str>,
) -> Option<Vec<CoreHostServiceSpec>> {
    let p = "/installation/core/hostServices";
    let Some(arr) = val.as_array() else {
        ctx.err_val(
            p,
            "schema-invalid-type",
            "schema",
            "`/installation/core/hostServices` must be a list",
        );
        return None;
    };
    if arr.len() > MAX_CORE_HOST_SERVICES {
        ctx.err_val(
            p,
            "schema-out-of-range",
            "schema",
            format!("`/installation/core/hostServices` must contain at most {MAX_CORE_HOST_SERVICES} items"),
        );
        return None;
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut seen_aliases = BTreeSet::new();
    let mut seen_audiences = BTreeSet::new();
    let mut ok = true;
    for (idx, item) in arr.iter().enumerate() {
        let ip = join_index(p, idx);
        let Some(item_obj) = ctx.require_object(item, &ip) else {
            ok = false;
            continue;
        };
        let before = ctx.findings.len();
        ctx.check_closed_keys(
            item_obj,
            &ip,
            &[
                "alias",
                "service",
                "port",
                "podLabels",
                "streams",
                "workloadNamespace",
                "audience",
            ],
        );
        if ctx.findings.len() > before {
            ok = false;
        }
        let alias = ctx
            .require_formatted_string(
                item_obj,
                &ip,
                "alias",
                is_host_service_alias,
                "schema",
                "must be a 1..=32 character lowercase label (^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$) distinct from `gateway`, `telemetry`, and `kernel`",
            )
            .and_then(|a| {
                if !seen_aliases.insert(a.clone()) {
                    ctx.err_val(
                        &join_pointer(&ip, "alias"),
                        "host-service-duplicate-alias",
                        "U9",
                        format!("duplicate host service alias `{a}` in `/installation/core/hostServices`"),
                    );
                    None
                } else {
                    Some(a)
                }
            });
        let service = ctx.require_formatted_string(
            item_obj,
            &ip,
            "service",
            is_host_service_ref,
            "W9",
            "must be `<namespace>/<serviceName>` (DNS-1123 namespace, RFC 1035 service name) outside `default` and reserved prefixes (`kube-*`, `stream-*`, `adapter-*`, `scheduler-*`)",
        );
        let port = ctx.require_port(item_obj, &ip, "port");
        let pod_labels = ctx
            .require_field(item_obj, &ip, "podLabels")
            .and_then(|v| ctx.validate_k8s_label_map(v, &join_pointer(&ip, "podLabels")));

        let mut streams_ok = true;
        let streams = match item_obj.get("streams") {
            Some(v) => {
                let sp = join_pointer(&ip, "streams");
                match v.as_array() {
                    Some(list)
                        if !list.is_empty() && list.len() <= MAX_CORE_HOST_SERVICE_STREAMS =>
                    {
                        let mut parsed = Vec::with_capacity(list.len());
                        let mut seen = BTreeSet::new();
                        for (sidx, sv) in list.iter().enumerate() {
                            let sip = join_index(&sp, sidx);
                            if let Some(s) = ctx.as_string(sv, &sip) {
                                if !is_stream_name(&s) {
                                    ctx.err_val(
                                        &sip,
                                        "schema-invalid-format",
                                        "schema",
                                        format!("`{sip}` must be a valid Stream name (1..=35 character RFC 1035 label)"),
                                    );
                                    streams_ok = false;
                                } else if !seen.insert(s.clone()) {
                                    ctx.err_val(
                                        &sip,
                                        "schema-duplicate-item",
                                        "schema",
                                        format!("`{sp}` contains duplicate Stream `{s}`"),
                                    );
                                    streams_ok = false;
                                } else {
                                    parsed.push(s);
                                }
                            } else {
                                streams_ok = false;
                            }
                        }
                        if streams_ok { Some(parsed) } else { None }
                    }
                    Some(_) => {
                        ctx.err_val(
                            &sp,
                            "schema-out-of-range",
                            "schema",
                            format!("`{sp}` must contain 1..={MAX_CORE_HOST_SERVICE_STREAMS} unique Stream names when present"),
                        );
                        streams_ok = false;
                        None
                    }
                    None => {
                        ctx.err_val(
                            &sp,
                            "schema-invalid-type",
                            "schema",
                            format!("`{sp}` must be a list of Stream names"),
                        );
                        streams_ok = false;
                        None
                    }
                }
            }
            None => None,
        };

        let mut workload_ns_ok = true;
        let workload_namespace = match item_obj.get("workloadNamespace") {
            Some(v) => {
                let wp = join_pointer(&ip, "workloadNamespace");
                match ctx.as_string(v, &wp) {
                    Some(s) if is_dns_label(&s) && s != "kube-system" => Some(s),
                    Some(_) => {
                        ctx.err_val(
                            &wp,
                            "schema-invalid-format",
                            "schema",
                            format!("`{wp}` must be a valid RFC 1123 DNS label (1..=63) distinct from `kube-system`"),
                        );
                        workload_ns_ok = false;
                        None
                    }
                    None => {
                        workload_ns_ok = false;
                        None
                    }
                }
            }
            None => None,
        };

        let mut audience_ok = true;
        let audience = match item_obj.get("audience") {
            Some(v) => {
                let ap = join_pointer(&ip, "audience");
                match ctx.as_string(v, &ap) {
                    Some(s) if !is_host_service_audience(&s) => {
                        ctx.err_val(
                            &ap,
                            "schema-d19-host-service-audience",
                            "D19",
                            format!("`{ap}` must be 1..=256 visible ASCII characters, never starting with `stream-` and never `forgejo` or a built-in Keycloak client (`D19`)"),
                        );
                        audience_ok = false;
                        None
                    }
                    Some(s) if kernel_audience == Some(s.as_str()) => {
                        ctx.err_val(
                            &ap,
                            "host-service-audience-collision",
                            "D19",
                            format!("`{ap}` (`{s}`) must be distinct from `installation.core.kernelAudience` (`D19`)"),
                        );
                        audience_ok = false;
                        None
                    }
                    Some(s) if !seen_audiences.insert(s.clone()) => {
                        ctx.err_val(
                            &ap,
                            "host-service-duplicate-audience",
                            "D19",
                            format!("duplicate host service audience `{s}` in `/installation/core/hostServices` (`D19`)"),
                        );
                        audience_ok = false;
                        None
                    }
                    Some(s) => Some(s),
                    None => {
                        audience_ok = false;
                        None
                    }
                }
            }
            None => None,
        };

        match (alias, service, port, pod_labels) {
            (Some(alias), Some(service), Some(port), Some(pod_labels))
                if streams_ok && workload_ns_ok && audience_ok =>
            {
                out.push(CoreHostServiceSpec {
                    alias,
                    service,
                    port,
                    pod_labels,
                    streams,
                    workload_namespace,
                    audience,
                });
            }
            _ => {
                ok = false;
            }
        }
    }
    if ok { Some(out) } else { None }
}

fn validate_core_scheduler_runtime(
    ctx: &mut ValidatorCtx<'_>,
    val: &Value,
) -> Option<CoreSchedulerRuntimeSpec> {
    let p = "/installation/core/schedulerRuntime";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(
        obj,
        p,
        &[
            "schedulerChart",
            "spiffeHelperImage",
            "podSecurityVersion",
            "nodeSelector",
            "tolerations",
        ],
    );
    let scheduler_chart = ctx.require_formatted_string(
        obj,
        p,
        "schedulerChart",
        |s| is_oci_chart_ref(s) && has_non_zero_sha256_digest(s),
        "W31",
        "must be an oci:// chart reference pinned by explicit semver and non-zero @sha256 digest",
    );
    let spiffe_helper_image = ctx.require_formatted_string(
        obj,
        p,
        "spiffeHelperImage",
        |s| is_pinned_image_ref(s) && has_non_zero_sha256_digest(s),
        "W31",
        "must be a pinned OCI image reference with non-zero @sha256 digest",
    );
    let pod_security_version = ctx.require_formatted_string(
        obj,
        p,
        "podSecurityVersion",
        is_pod_security_version,
        "schema",
        "must match `^v1\\.(?:29|[3-9][0-9])$` (`SPEC.md` §8.6)",
    );
    let node_selector = ctx.require_k8s_label_map(obj, p, "nodeSelector");
    let mut opt_ok = true;
    let tolerations = match obj.get("tolerations") {
        Some(v) => {
            match validate_control_plane_tolerations(
                ctx,
                v,
                "/installation/core/schedulerRuntime/tolerations",
            ) {
                Some(tols) => tols,
                None => {
                    opt_ok = false;
                    Vec::new()
                }
            }
        }
        None => Vec::new(),
    };
    if !opt_ok {
        return None;
    }
    Some(CoreSchedulerRuntimeSpec {
        scheduler_chart: scheduler_chart?,
        spiffe_helper_image: spiffe_helper_image?,
        pod_security_version: pod_security_version?,
        node_selector: node_selector?,
        tolerations,
    })
}

fn validate_core_schedulers(
    ctx: &mut ValidatorCtx<'_>,
    val: &Value,
) -> Option<Vec<CoreSchedulerSpec>> {
    let p = "/installation/core/schedulers";
    let Some(arr) = val.as_array() else {
        ctx.err_val(
            p,
            "schema-invalid-type",
            "schema",
            "`/installation/core/schedulers` must be a list",
        );
        return None;
    };
    if arr.len() > 32 {
        ctx.err_val(
            p,
            "schema-out-of-range",
            "schema",
            "`/installation/core/schedulers` must contain at most 32 items",
        );
        return None;
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut seen_names = BTreeSet::new();
    let mut ok = true;
    for (idx, item) in arr.iter().enumerate() {
        let ip = join_index(p, idx);
        let Some(item_obj) = ctx.require_object(item, &ip) else {
            ok = false;
            continue;
        };
        let before = ctx.findings.len();
        ctx.check_closed_keys(
            item_obj,
            &ip,
            &[
                "name",
                "lifecycle",
                "bindings",
                "readBindings",
                "startCapabilities",
                "projectCapabilities",
                "viewObjectTypes",
                "adapters",
            ],
        );
        if ctx.findings.len() > before {
            ok = false;
        }
        let name = ctx.require_formatted_string(
            item_obj,
            &ip,
            "name",
            |s| validate_rfc1035_label(s, MAX_SCHEDULER_NAME_LEN).is_ok(),
            "W2",
            "must be a 1..=45 character RFC 1035 scheduler name (`SPEC.md` §8.6)",
        );
        let lifecycle = match item_obj.get("lifecycle") {
            Some(v) => {
                let lc_ptr = join_pointer(&ip, "lifecycle");
                match ctx.as_string(v, &lc_ptr) {
                    Some(s) => match s.parse::<SchedulerLifecycle>() {
                        Ok(lc) => Some(lc),
                        Err(_) => {
                            ctx.err_val(
                                &lc_ptr,
                                "schema-invalid-enum",
                                "schema",
                                format!("`{lc_ptr}` must be `active` or `disabled`"),
                            );
                            None
                        }
                    },
                    None => None,
                }
            }
            None => Some(SchedulerLifecycle::Active),
        };
        let bindings = ctx.require_field(item_obj, &ip, "bindings").and_then(|v| {
            let bp = join_pointer(&ip, "bindings");
            let list = ctx.validate_unique_string_array(
                v,
                &bp,
                1,
                is_dns_label,
                "schema",
                "must be a valid DNS label (1..=63)",
            )?;
            if list.len() > 16 {
                ctx.err_val(
                    &bp,
                    "schema-out-of-range",
                    "schema",
                    format!("`{bp}` must contain at most 16 items"),
                );
                return None;
            }
            Some(list)
        });
        let read_bindings = match item_obj.get("readBindings") {
            None => Some(Vec::new()),
            Some(v) => {
                let rbp = join_pointer(&ip, "readBindings");
                ctx.validate_unique_string_array(
                    v,
                    &rbp,
                    0,
                    is_dns_label,
                    "schema",
                    "must be a valid DNS label (1..=63)",
                )
                .and_then(|list| {
                    if list.len() > 16 {
                        ctx.err_val(
                            &rbp,
                            "schema-out-of-range",
                            "schema",
                            format!("`{rbp}` must contain at most 16 items"),
                        );
                        None
                    } else {
                        Some(list)
                    }
                })
            }
        };
        let start_capabilities = ctx
            .require_field(item_obj, &ip, "startCapabilities")
            .and_then(|v| {
                let cp = join_pointer(&ip, "startCapabilities");
                let list = ctx.validate_unique_string_array(
                    v,
                    &cp,
                    1,
                    is_dns_label,
                    "schema",
                    "must be a valid DNS label (1..=63)",
                )?;
                if list.len() > 16 {
                    ctx.err_val(
                        &cp,
                        "schema-out-of-range",
                        "schema",
                        format!("`{cp}` must contain at most 16 items"),
                    );
                    return None;
                }
                Some(list)
            });
        let project_capabilities = match item_obj.get("projectCapabilities") {
            None => Some(Vec::new()),
            Some(v) => {
                let pcp = join_pointer(&ip, "projectCapabilities");
                ctx.validate_unique_string_array(
                    v,
                    &pcp,
                    0,
                    is_dns_label,
                    "schema",
                    "must be a valid DNS label (1..=63)",
                )
                .and_then(|list| {
                    if list.len() > 16 {
                        ctx.err_val(
                            &pcp,
                            "schema-out-of-range",
                            "schema",
                            format!("`{pcp}` must contain at most 16 items"),
                        );
                        None
                    } else {
                        Some(list)
                    }
                })
            }
        };
        let view_object_types = match item_obj.get("viewObjectTypes") {
            None => Some(None),
            Some(v) => {
                let vp = join_pointer(&ip, "viewObjectTypes");
                ctx.validate_unique_string_array(
                    v,
                    &vp,
                    0,
                    is_scheduler_object_type,
                    "schema",
                    "must match `^[A-Za-z][A-Za-z0-9_-]*:[A-Za-z][A-Za-z0-9_-]*$` (3..=96 chars)",
                )
                .and_then(|list| {
                    if list.len() > MAX_SCHEDULER_VIEW_OBJECT_TYPES {
                        ctx.err_val(
                            &vp,
                            "schema-out-of-range",
                            "schema",
                            format!(
                                "`{vp}` must contain at most {MAX_SCHEDULER_VIEW_OBJECT_TYPES} items"
                            ),
                        );
                        None
                    } else {
                        Some(Some(list))
                    }
                })
            }
        };
        let adapters = ctx.require_field(item_obj, &ip, "adapters").and_then(|v| {
            let ap = join_pointer(&ip, "adapters");
            let Some(a_arr) = v.as_array() else {
                ctx.err_val(
                    &ap,
                    "schema-invalid-type",
                    "schema",
                    format!("`{ap}` must be a list"),
                );
                return None;
            };
            if a_arr.is_empty() || a_arr.len() > 32 {
                ctx.err_val(
                    &ap,
                    "schema-out-of-range",
                    "schema",
                    format!("`{ap}` must contain between 1 and 32 adapter target(s)"),
                );
                return None;
            }
            let mut targets = Vec::with_capacity(a_arr.len());
            let mut seen_adapters = BTreeSet::new();
            let mut a_ok = true;
            for (a_idx, a_item) in a_arr.iter().enumerate() {
                let aip = join_index(&ap, a_idx);
                let Some(a_obj) = ctx.require_object(a_item, &aip) else {
                    a_ok = false;
                    continue;
                };
                let ab = ctx.findings.len();
                ctx.check_closed_keys(a_obj, &aip, &["name", "port"]);
                if ctx.findings.len() > ab {
                    a_ok = false;
                }
                let a_name = ctx.require_formatted_string(
                    a_obj,
                    &aip,
                    "name",
                    is_adapter_name,
                    "W2",
                    "must be a 1..=45 character RFC 1035 adapter name",
                );
                let a_port = ctx
                    .require_u64_range(a_obj, &aip, "port", 1024, 65535)
                    .and_then(|n| u16::try_from(n).ok());
                match (a_name, a_port) {
                    (Some(an), Some(pt)) => {
                        if !seen_adapters.insert(an.clone()) {
                            ctx.err_val(
                                &join_pointer(&aip, "name"),
                                "schema-duplicate-item",
                                "W38",
                                format!("duplicate target adapter `{an}` at `{aip}`"),
                            );
                            a_ok = false;
                        } else {
                            targets.push(SchedulerAdapterTarget { name: an, port: pt });
                        }
                    }
                    _ => a_ok = false,
                }
            }
            if a_ok { Some(targets) } else { None }
        });

        match (
            name,
            lifecycle,
            bindings,
            read_bindings,
            start_capabilities,
            project_capabilities,
            view_object_types,
            adapters,
        ) {
            (Some(n), Some(lc), Some(b), Some(rb), Some(sc), Some(pc), Some(vot), Some(ad)) => {
                if !seen_names.insert(n.clone()) {
                    ctx.err_val(
                        &join_pointer(&ip, "name"),
                        "schema-duplicate-item",
                        "W38",
                        format!("duplicate scheduler `{n}` in `installation.core.schedulers`"),
                    );
                    ok = false;
                } else {
                    out.push(CoreSchedulerSpec {
                        name: n,
                        lifecycle: lc,
                        bindings: b,
                        read_bindings: rb,
                        start_capabilities: sc,
                        project_capabilities: pc,
                        view_object_types: vot,
                        adapters: ad,
                    });
                }
            }
            _ => ok = false,
        }
    }
    if ok { Some(out) } else { None }
}

fn validate_entry(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<EntrySpec> {
    let p = "/installation/entry";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(
        obj,
        p,
        &[
            "gateway",
            "dataPlaneNamespace",
            "podSelector",
            "domain",
            "appDomain",
        ],
    );
    let gateway = ctx.require_formatted_string(
        obj,
        p,
        "gateway",
        is_namespaced_dns_label,
        "schema",
        "must be `<namespace>/<name>` with DNS labels",
    );
    let data_plane_namespace = ctx.require_formatted_string(
        obj,
        p,
        "dataPlaneNamespace",
        is_dns_label,
        "schema",
        "must be a valid DNS label (1..=63)",
    );
    let pod_selector = ctx.require_k8s_label_map(obj, p, "podSelector");
    let domain = ctx.require_formatted_string(
        obj,
        p,
        "domain",
        is_entry_domain,
        "schema",
        "must be a qualified DNS domain bounded at 214 characters",
    );
    let app_domain = match obj.get("appDomain") {
        Some(v) => {
            let ap = join_pointer(p, "appDomain");
            match ctx.as_string(v, &ap) {
                Some(s) if is_entry_domain(&s) => Some(s),
                Some(_) => {
                    ctx.err_val(
                        &ap,
                        "schema-invalid-format",
                        "schema",
                        format!("`{ap}` must be a qualified DNS domain bounded at 214 characters"),
                    );
                    return None;
                }
                None => return None,
            }
        }
        None => None,
    };
    Some(EntrySpec {
        gateway: gateway?,
        data_plane_namespace: data_plane_namespace?,
        pod_selector: pod_selector?,
        domain: domain?,
        app_domain,
    })
}

fn validate_host(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<HostSpec> {
    let p = "/installation/host";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(
        obj,
        p,
        &[
            "apiServerEgress",
            "cniPolicyKind",
            "apiServerCidrs",
            "apiServerPort",
            "dns",
        ],
    );
    let mode = ctx
        .require_string(obj, p, "apiServerEgress")
        .and_then(|s| match s.as_str() {
            "cniEntity" => Some(ApiServerEgressMode::CniEntity),
            "cidrs" => Some(ApiServerEgressMode::Cidrs),
            _ => {
                ctx.err_val(
                    "/installation/host/apiServerEgress",
                    "schema-invalid-enum",
                    "schema",
                    "`/installation/host/apiServerEgress` must be `cniEntity` or `cidrs`",
                );
                None
            }
        });
    let cni_policy_kind = ctx.require_const_string(obj, p, "cniPolicyKind", "CiliumNetworkPolicy");
    let cidrs_opt = obj.get("apiServerCidrs").and_then(|v| {
        ctx.validate_unique_string_array(
            v,
            "/installation/host/apiServerCidrs",
            0,
            is_cidr,
            "schema",
            "must be a valid IPv4 or IPv6 CIDR",
        )
    });
    let cidrs_present = obj.contains_key("apiServerCidrs");
    let port_present = obj.contains_key("apiServerPort");
    let port_opt = obj.get("apiServerPort").and_then(|v| {
        let n = ctx.as_u64_range(v, "/installation/host/apiServerPort", 1, 65535)?;
        u16::try_from(n).ok()
    });
    let dns = ctx.require_field(obj, p, "dns").and_then(|v| {
        let dns_p = "/installation/host/dns";
        let dns_obj = ctx.require_object(v, dns_p)?;
        ctx.check_closed_keys(dns_obj, dns_p, &["namespace", "podSelector", "port"]);
        let namespace = ctx.require_formatted_string(
            dns_obj,
            dns_p,
            "namespace",
            is_dns_label,
            "schema",
            "must be a valid DNS label (1..=63)",
        );
        let pod_selector = ctx.require_k8s_label_map(dns_obj, dns_p, "podSelector");
        let port = ctx.require_port(dns_obj, dns_p, "port");
        Some(HostDnsSpec {
            namespace: namespace?,
            pod_selector: pod_selector?,
            port: port?,
        })
    });

    let mode = mode?;
    let (api_server_cidrs, api_server_port) = match mode {
        ApiServerEgressMode::Cidrs => {
            let cidrs = if !cidrs_present {
                ctx.err_key(
                    p,
                    "schema-missing-field",
                    "schema",
                    "`/installation/host/apiServerCidrs` is required when `apiServerEgress` is `cidrs`",
                );
                None
            } else {
                cidrs_opt.and_then(|list| {
                    if list.is_empty() {
                        ctx.err_val(
                            "/installation/host/apiServerCidrs",
                            "schema-empty-collection",
                            "schema",
                            "`/installation/host/apiServerCidrs` must be non-empty when `apiServerEgress` is `cidrs`",
                        );
                        None
                    } else {
                        Some(list)
                    }
                })
            };
            let port = if !port_present {
                ctx.err_key(
                    p,
                    "schema-missing-field",
                    "schema",
                    "`/installation/host/apiServerPort` is required when `apiServerEgress` is `cidrs`",
                );
                None
            } else {
                port_opt
            };
            (cidrs?, Some(port?))
        }
        ApiServerEgressMode::CniEntity => {
            let cidrs = if cidrs_present {
                cidrs_opt.and_then(|list| {
                    if !list.is_empty() {
                        ctx.err_val(
                            "/installation/host/apiServerCidrs",
                            "schema-host-egress-invalid",
                            "schema",
                            "`/installation/host/apiServerCidrs` must be omitted or empty when `apiServerEgress` is `cniEntity`",
                        );
                        None
                    } else {
                        Some(list)
                    }
                })
            } else {
                Some(Vec::new())
            };
            if port_present {
                ctx.err_val(
                    "/installation/host/apiServerPort",
                    "schema-host-egress-invalid",
                    "schema",
                    "`/installation/host/apiServerPort` must be omitted when `apiServerEgress` is `cniEntity`",
                );
                return None;
            }
            (cidrs?, None)
        }
    };

    Some(HostSpec {
        api_server_egress: mode,
        cni_policy_kind: cni_policy_kind?,
        api_server_cidrs,
        api_server_port,
        dns: dns?,
    })
}

fn validate_storage(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<StorageSpec> {
    let p = "/installation/storage";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(obj, p, &["controlPlaneClass", "volumeSnapshotClass"]);
    let control_plane_class = ctx.require_formatted_string(
        obj,
        p,
        "controlPlaneClass",
        is_dns_subdomain,
        "schema",
        "must be a valid DNS subdomain (1..=253)",
    );
    let volume_snapshot_class = ctx.require_formatted_string(
        obj,
        p,
        "volumeSnapshotClass",
        is_dns_subdomain,
        "schema",
        "must be a valid DNS subdomain (1..=253)",
    );
    Some(StorageSpec {
        control_plane_class: control_plane_class?,
        volume_snapshot_class: volume_snapshot_class?,
    })
}

fn validate_rings(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<BTreeMap<u64, RingPin>> {
    let p = "/installation/rings";
    let obj = ctx.require_object(val, p)?;
    if obj.is_empty() {
        ctx.err_val(
            p,
            "schema-empty-collection",
            "W40",
            "`/installation/rings` must declare at least one ring",
        );
        return None;
    }
    let mut rings = BTreeMap::new();
    let mut ok = true;
    for (ring_key, ring_val) in obj {
        let rp = join_pointer(p, ring_key);
        let Ok(ring_id) = parse_ring_key(ring_key) else {
            ctx.err_key(
                &rp,
                "schema-invalid-format",
                "W40",
                format!(
                    "ring key at `{rp}` must be a canonical non-negative integer (`0`, `1`, ...)"
                ),
            );
            ok = false;
            continue;
        };
        if let Some(pin) = validate_ring_pin(ctx, ring_val, &rp) {
            rings.insert(ring_id, pin);
        } else {
            ok = false;
        }
    }
    if ok { Some(rings) } else { None }
}

fn validate_ring_pin(ctx: &mut ValidatorCtx<'_>, val: &Value, pointer: &str) -> Option<RingPin> {
    let obj = ctx.require_object(val, pointer)?;
    ctx.check_closed_keys(
        obj,
        pointer,
        &[
            "vclusterChart",
            "boundaryChart",
            "kubernetesVersion",
            "images",
        ],
    );
    let vcluster_chart = ctx.require_formatted_string(
        obj,
        pointer,
        "vclusterChart",
        is_oci_chart_ref,
        "W40",
        "must be an oci:// chart reference pinned by explicit semver and @sha256 digest",
    );
    let boundary_chart = ctx.require_formatted_string(
        obj,
        pointer,
        "boundaryChart",
        is_oci_chart_ref,
        "W40",
        "must be an oci:// chart reference pinned by explicit semver and @sha256 digest",
    );
    let kubernetes_version = ctx
        .require_string(obj, pointer, "kubernetesVersion")
        .and_then(|s| {
            let vp = join_pointer(pointer, "kubernetesVersion");
            match K8sVersion::parse(&s) {
                Ok(v) => Some(v),
                Err(msg) => {
                    ctx.err_val(
                        &vp,
                        "schema-invalid-version",
                        "W40",
                        format!("`{vp}`: {msg}"),
                    );
                    None
                }
            }
        });
    let images = ctx.require_field(obj, pointer, "images").and_then(|v| {
        let ip = join_pointer(pointer, "images");
        let iobj = ctx.require_object(v, &ip)?;
        ctx.check_closed_keys(
            iobj,
            &ip,
            &[
                "vcluster",
                "kubernetes",
                "coredns",
                "rewriteHosts",
                "snapshot",
            ],
        );
        let vcluster = ctx.require_formatted_string(
            iobj,
            &ip,
            "vcluster",
            is_pinned_image_ref,
            "W40",
            "must be a digest-pinned image reference (`<host>/<repo>[:tag]@sha256:...`)",
        );
        let kubernetes = ctx.require_formatted_string(
            iobj,
            &ip,
            "kubernetes",
            is_pinned_image_ref,
            "W40",
            "must be a digest-pinned image reference (`<host>/<repo>[:tag]@sha256:...`)",
        );
        let coredns = ctx.require_formatted_string(
            iobj,
            &ip,
            "coredns",
            is_pinned_image_ref,
            "W40",
            "must be a digest-pinned image reference (`<host>/<repo>[:tag]@sha256:...`)",
        );
        // Optional images: absent is `Some(None)`, an invalid value is `None`.
        let mut optional_pinned = |key: &str| -> Option<Option<String>> {
            let Some(rv) = iobj.get(key) else {
                return Some(None);
            };
            let rwp = join_pointer(&ip, key);
            let s = ctx.as_string(rv, &rwp)?;
            if !is_pinned_image_ref(&s) {
                ctx.err_val(
                    &rwp,
                    "schema-invalid-format",
                    "W40",
                    format!(
                        "`{rwp}` must be a digest-pinned image reference (`<host>/<repo>[:tag]@sha256:...`)"
                    ),
                );
                return None;
            }
            Some(Some(s))
        };
        let rewrite_hosts = optional_pinned("rewriteHosts")?;
        let snapshot = optional_pinned("snapshot")?;
        Some(RingImages {
            vcluster: vcluster?,
            kubernetes: kubernetes?,
            coredns: coredns?,
            rewrite_hosts,
            snapshot,
        })
    });

    Some(RingPin {
        vcluster_chart: vcluster_chart?,
        boundary_chart: boundary_chart?,
        kubernetes_version: kubernetes_version?,
        images: images?,
    })
}

fn validate_sizes(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<BTreeMap<String, SizeClass>> {
    let p = "/installation/sizes";
    let obj = ctx.require_object(val, p)?;
    if obj.is_empty() {
        ctx.err_val(
            p,
            "schema-empty-collection",
            "schema",
            "`/installation/sizes` must declare at least one size class",
        );
        return None;
    }
    let mut sizes = BTreeMap::new();
    let mut ok = true;
    for (size_key, size_val) in obj {
        let sp = join_pointer(p, size_key);
        if !is_dns_label(size_key) {
            ctx.err_key(
                &sp,
                "schema-invalid-format",
                "schema",
                format!("size class key at `{sp}` must be a valid DNS label (1..=63)"),
            );
            ok = false;
            continue;
        }
        if let Some(sc) = validate_size_class(ctx, size_val, &sp) {
            sizes.insert(size_key.clone(), sc);
        } else {
            ok = false;
        }
    }
    if ok { Some(sizes) } else { None }
}

fn validate_size_class(
    ctx: &mut ValidatorCtx<'_>,
    val: &Value,
    pointer: &str,
) -> Option<SizeClass> {
    let obj = ctx.require_object(val, pointer)?;
    ctx.check_closed_keys(obj, pointer, &["controlPlane", "workloads"]);
    let control_plane = ctx
        .require_field(obj, pointer, "controlPlane")
        .and_then(|v| {
            let cp = join_pointer(pointer, "controlPlane");
            let cobj = ctx.require_object(v, &cp)?;
            ctx.check_closed_keys(cobj, &cp, &["cpu", "memory", "storage", "ephemeralStorage"]);
            let cpu = ctx.require_cpu(cobj, &cp, "cpu");
            let memory = ctx.require_bytes(cobj, &cp, "memory");
            let storage = ctx.require_bytes(cobj, &cp, "storage");
            let ephemeral_storage = ctx.require_bytes(cobj, &cp, "ephemeralStorage");
            Some(ControlPlaneQuota {
                cpu: cpu?,
                memory: memory?,
                storage: storage?,
                ephemeral_storage: ephemeral_storage?,
            })
        });
    let workloads = ctx.require_field(obj, pointer, "workloads").and_then(|v| {
        let wp = join_pointer(pointer, "workloads");
        let wobj = ctx.require_object(v, &wp)?;
        ctx.check_closed_keys(
            wobj,
            &wp,
            &[
                "cpu",
                "memory",
                "storage",
                "ephemeralStorage",
                "pods",
                "claims",
                "objects",
            ],
        );
        let cpu = ctx.require_cpu(wobj, &wp, "cpu");
        let memory = ctx.require_bytes(wobj, &wp, "memory");
        let storage = ctx.require_bytes(wobj, &wp, "storage");
        let ephemeral_storage = ctx.require_bytes(wobj, &wp, "ephemeralStorage");
        let pods = ctx.require_u64_range(wobj, &wp, "pods", 1, u64::MAX);
        let claims = ctx.require_u64_range(wobj, &wp, "claims", 1, u64::MAX);
        let objects = ctx.require_u64_range(wobj, &wp, "objects", 1, u64::MAX);
        Some(WorkloadsQuota {
            cpu: cpu?,
            memory: memory?,
            storage: storage?,
            ephemeral_storage: ephemeral_storage?,
            pods: pods?,
            claims: claims?,
            objects: objects?,
        })
    });
    Some(SizeClass {
        control_plane: control_plane?,
        workloads: workloads?,
    })
}

fn validate_control_plane_tolerations(
    ctx: &mut ValidatorCtx<'_>,
    val: &Value,
    pointer: &str,
) -> Option<Vec<K8sToleration>> {
    let Some(arr) = val.as_array() else {
        ctx.err_val(
            pointer,
            "schema-invalid-type",
            "schema",
            format!(
                "`{pointer}` must be a list of 1..={MAX_CONTROL_PLANE_TOLERATIONS} tolerations"
            ),
        );
        return None;
    };
    if arr.is_empty() {
        ctx.err_val(
            pointer,
            "schema-empty-collection",
            "schema",
            format!("`{pointer}` must contain at least one toleration when present"),
        );
        return None;
    }
    let mut ok = true;
    if arr.len() > MAX_CONTROL_PLANE_TOLERATIONS {
        ctx.err_val(
            pointer,
            "schema-out-of-range",
            "schema",
            format!("`{pointer}` may contain at most {MAX_CONTROL_PLANE_TOLERATIONS} tolerations"),
        );
        ok = false;
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = BTreeSet::new();
    for (idx, item) in arr.iter().enumerate() {
        let ip = join_index(pointer, idx);
        let Some(obj) = ctx.require_object(item, &ip) else {
            ok = false;
            continue;
        };
        let findings_before = ctx.findings.len();
        ctx.check_closed_keys(obj, &ip, &["key", "operator", "value", "effect"]);
        if ctx.findings.len() > findings_before {
            ok = false;
        }
        let key = ctx.require_formatted_string(
            obj,
            &ip,
            "key",
            is_k8s_label_key,
            "schema",
            "must be a non-empty valid Kubernetes taint key (1..=317)",
        );
        let operator = ctx.require_string(obj, &ip, "operator").and_then(|s| {
            let op_ptr = join_pointer(&ip, "operator");
            match s.as_str() {
                "Equal" => Some(TolerationOperator::Equal),
                "Exists" => Some(TolerationOperator::Exists),
                _ => {
                    ctx.err_val(
                        &op_ptr,
                        "schema-invalid-enum",
                        "schema",
                        format!("`{op_ptr}` must be `Equal` or `Exists`"),
                    );
                    None
                }
            }
        });
        let effect = ctx.require_string(obj, &ip, "effect").and_then(|s| {
            let eff_ptr = join_pointer(&ip, "effect");
            match s.as_str() {
                "NoSchedule" => Some(TolerationEffect::NoSchedule),
                "PreferNoSchedule" => Some(TolerationEffect::PreferNoSchedule),
                "NoExecute" => Some(TolerationEffect::NoExecute),
                _ => {
                    ctx.err_val(
                        &eff_ptr,
                        "schema-invalid-enum",
                        "schema",
                        format!(
                            "`{eff_ptr}` must be `NoSchedule`, `PreferNoSchedule`, or `NoExecute`"
                        ),
                    );
                    None
                }
            }
        });
        let has_value = obj.contains_key("value");
        let parsed_value = match obj.get("value") {
            Some(v) => {
                let val_ptr = join_pointer(&ip, "value");
                match ctx.as_string(v, &val_ptr) {
                    Some(s) if is_k8s_taint_value(&s) => Some(Some(s)),
                    Some(_) => {
                        ctx.err_val(
                            &val_ptr,
                            "schema-invalid-format",
                            "schema",
                            format!(
                                "`{val_ptr}` must be a non-empty valid Kubernetes taint value (1..=63)"
                            ),
                        );
                        None
                    }
                    None => None,
                }
            }
            None => Some(None),
        };

        let mut op_val_ok = true;
        if let Some(op) = operator {
            match op {
                TolerationOperator::Equal if !has_value => {
                    ctx.err_key(
                        &ip,
                        "schema-missing-field",
                        "schema",
                        format!(
                            "missing required property `value` at `{ip}` when `operator` is `Equal`"
                        ),
                    );
                    op_val_ok = false;
                }
                TolerationOperator::Exists if has_value => {
                    let val_ptr = join_pointer(&ip, "value");
                    ctx.err_val(
                        &val_ptr,
                        "schema-toleration-invalid",
                        "schema",
                        format!("`{val_ptr}` must be omitted when `operator` is `Exists`"),
                    );
                    op_val_ok = false;
                }
                _ => {}
            }
        }

        if let (Some(key), Some(operator), Some(effect), Some(value), true) =
            (key, operator, effect, parsed_value, op_val_ok)
        {
            let entry = K8sToleration {
                key,
                operator,
                value,
                effect,
            };
            if !seen.insert(entry.clone()) {
                ctx.err_val(
                    &ip,
                    "schema-duplicate-item",
                    "schema",
                    format!("duplicate controlPlane toleration entry at `{ip}`"),
                );
                ok = false;
            } else {
                out.push(entry);
            }
        } else {
            ok = false;
        }
    }
    if ok { Some(out) } else { None }
}

fn validate_pools(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<PoolsSpec> {
    let p = "/installation/pools";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(obj, p, &["controlPlane", "shared", "own"]);
    let control_plane = ctx.require_field(obj, p, "controlPlane").and_then(|v| {
        let cp = "/installation/pools/controlPlane";
        let cobj = ctx.require_object(v, cp)?;
        ctx.check_closed_keys(cobj, cp, &["nodeSelector", "tolerations"]);
        let node_selector = ctx.require_k8s_label_map(cobj, cp, "nodeSelector");
        let tolerations = match cobj.get("tolerations") {
            Some(tv) => {
                validate_control_plane_tolerations(ctx, tv, &join_pointer(cp, "tolerations"))
            }
            None => Some(Vec::new()),
        };
        Some(ControlPlanePoolSpec {
            node_selector: node_selector?,
            tolerations: tolerations?,
        })
    });
    let shared = ctx.require_field(obj, p, "shared").and_then(|v| {
        let sp = "/installation/pools/shared";
        let sobj = ctx.require_object(v, sp)?;
        ctx.check_closed_keys(sobj, sp, &["nodeSelector"]);
        let node_selector = ctx.require_k8s_label_map(sobj, sp, "nodeSelector")?;
        Some(NodeSelectorPool { node_selector })
    });
    let own = ctx.require_field(obj, p, "own").and_then(|v| {
        let op = "/installation/pools/own";
        let oobj = ctx.require_object(v, op)?;
        ctx.check_closed_keys(
            oobj,
            op,
            &[
                "provisioner",
                "nodeClass",
                "sandboxedNodeClass",
                "sandboxedInstanceFamilies",
                "sandboxedNestedVirtualization",
            ],
        );
        let provisioner = ctx.require_const_string(oobj, op, "provisioner", "karpenter");
        let node_class = ctx.require_formatted_string(
            oobj,
            op,
            "nodeClass",
            is_dns_subdomain,
            "schema",
            "must be a valid DNS subdomain (1..=253)",
        );
        let sandboxed_node_class = ctx.require_formatted_string(
            oobj,
            op,
            "sandboxedNodeClass",
            is_dns_subdomain,
            "schema",
            "must be a valid DNS subdomain (1..=253)",
        );
        let sandboxed_instance_families = match oobj.get("sandboxedInstanceFamilies") {
            Some(v) => {
                let ptr = join_pointer(op, "sandboxedInstanceFamilies");
                let too_many = v
                    .as_array()
                    .is_some_and(|arr| arr.len() > MAX_SANDBOXED_INSTANCE_FAMILIES);
                if too_many {
                    ctx.err_val(
                        &ptr,
                        "schema-out-of-range",
                        "schema",
                        format!(
                            "`{ptr}` may contain at most {MAX_SANDBOXED_INSTANCE_FAMILIES} EC2 instance families"
                        ),
                    );
                }
                let items = ctx.validate_unique_string_array(
                    v,
                    &ptr,
                    1,
                    is_ec2_instance_family,
                    "schema",
                    "must be a 2..=16 character lowercase EC2 instance family name (`^[a-z][a-z0-9]{1,15}$`)",
                );
                if too_many { None } else { items.map(Some) }
            }
            None => Some(None),
        };
        let sandboxed_nested_virtualization = match oobj.get("sandboxedNestedVirtualization") {
            Some(v) => {
                let ptr = join_pointer(op, "sandboxedNestedVirtualization");
                match v.as_bool() {
                    Some(b) => Some(b),
                    None => {
                        ctx.err_val(
                            &ptr,
                            "schema-invalid-type",
                            "schema",
                            format!("`{ptr}` must be a boolean"),
                        );
                        None
                    }
                }
            }
            None => Some(false),
        };
        Some(OwnPoolSpec {
            provisioner: provisioner?,
            node_class: node_class?,
            sandboxed_node_class: sandboxed_node_class?,
            sandboxed_instance_families: sandboxed_instance_families?,
            sandboxed_nested_virtualization: sandboxed_nested_virtualization?,
        })
    });
    Some(PoolsSpec {
        control_plane: control_plane?,
        shared: shared?,
        own: own?,
    })
}

fn validate_runtimes(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<RuntimesSpec> {
    let p = "/installation/runtimes";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(obj, p, &["allowed", "sandboxed"]);
    let allowed = ctx.require_field(obj, p, "allowed").and_then(|v| {
        ctx.validate_unique_string_array(
            v,
            "/installation/runtimes/allowed",
            1,
            is_dns_subdomain,
            "schema",
            "must be a valid DNS subdomain (1..=253)",
        )
    });
    let sandboxed = ctx.require_formatted_string(
        obj,
        p,
        "sandboxed",
        is_dns_subdomain,
        "schema",
        "must be a valid DNS subdomain (1..=253)",
    );
    Some(RuntimesSpec {
        allowed: allowed?,
        sandboxed: sandboxed?,
    })
}

fn validate_declassifications(
    ctx: &mut ValidatorCtx<'_>,
    val: &Value,
) -> Option<Vec<DeclassificationSpec>> {
    let p = "/installation/declassifications";
    let Some(arr) = val.as_array() else {
        ctx.err_val(
            p,
            "schema-invalid-type",
            "schema",
            "`/installation/declassifications` must be a list",
        );
        return None;
    };
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = BTreeSet::new();
    let mut ok = true;
    for (idx, item) in arr.iter().enumerate() {
        let ip = join_index(p, idx);
        let Some(obj) = ctx.require_object(item, &ip) else {
            ok = false;
            continue;
        };
        ctx.check_closed_keys(obj, &ip, &["stream", "service", "outputDataClass"]);
        let stream = ctx.require_formatted_string(
            obj,
            &ip,
            "stream",
            is_stream_name,
            "W38",
            "must be a 1..=35 character RFC 1035 Stream name",
        );
        let service = ctx.require_formatted_string(
            obj,
            &ip,
            "service",
            is_offer_service_name,
            "W38",
            "must be a 1..=57 character RFC 1035 service name",
        );
        let output_data_class = ctx.require_formatted_string(
            obj,
            &ip,
            "outputDataClass",
            is_dns_label,
            "W38",
            "must be a valid DNS label (1..=63)",
        );
        if let (Some(stream), Some(service), Some(output_data_class)) =
            (stream, service, output_data_class)
        {
            let entry = DeclassificationSpec {
                stream,
                service,
                output_data_class,
            };
            if !seen.insert(entry.clone()) {
                ctx.err_val(
                    &ip,
                    "schema-duplicate-item",
                    "W38",
                    format!("duplicate declassification entry at `{ip}`"),
                );
                ok = false;
            } else {
                out.push(entry);
            }
        } else {
            ok = false;
        }
    }
    if ok { Some(out) } else { None }
}

fn validate_snapshots(ctx: &mut ValidatorCtx<'_>, val: &Value) -> Option<SnapshotsSpec> {
    let p = "/installation/snapshots";
    let obj = ctx.require_object(val, p)?;
    ctx.check_closed_keys(obj, p, &["everyHours", "keep"]);
    let every_hours = ctx.require_u64_range(obj, p, "everyHours", 1, u64::MAX);
    let keep = ctx.require_u64_range(obj, p, "keep", 1, u64::MAX);
    Some(SnapshotsSpec {
        every_hours: every_hours?,
        keep: keep?,
    })
}
