//! Pure declaration and runtime configuration model for the workspace controller.
//!
//! Feature: WS4a, WS4b, WS-ENT-2, WS-ENT-1, WS-ENT-3, WS-ENT-4, WS-COST-6, WS-UX-3a, WS-UX-4a
//!
//! This crate is intentionally free of Kubernetes client, async runtime, and network I/O
//! dependencies so declaration parsing and validation remain deterministic and offline-testable.

#![forbid(unsafe_code)]
// shortcut: crate-wide `unexpected_cfgs` allow because rustc rejects item-level `#[allow]` on a
// `#[cfg(kani)]` item itself and `Cargo.toml` is frozen; replace with `[lints.rust] check-cfg = ['cfg(kani)']`
// in `controller/Cargo.toml` once Cargo manifest edits are in scope.
#![allow(
    unexpected_cfgs,
    reason = "Kani verification harnesses are gated behind #[cfg(kani)] without editing Cargo.toml"
)]

pub mod adapter;
pub mod budgets;
pub mod canonical;
pub mod config;
pub mod declarations;
pub mod domain;
pub mod enterprise;
pub mod error;
pub mod quantities;
pub mod scheduler;
pub mod strict_yaml;
pub mod u18;
pub mod validate;

#[cfg(kani)]
mod kani_proofs;

/// Schema version shared by workspace layer declarations (`SPEC.md` section 4.1).
pub const WORKSPACE_SCHEMA_VERSION: &str = "workspaces/v1";

/// Maximum length of a Stream name (`SPEC.md` section 4.3).
///
/// `kube-dns-x-kube-system-x-vc-` (28 bytes) plus 35 bytes fills Kubernetes's 63-byte DNS label
/// limit without name hashing, and `vc-<name>` (38 bytes) stays inside StatefulSet's 52-byte
/// `controller-revision-hash` limit.
pub const MAX_STREAM_NAME_LEN: usize = 35;

/// Maximum length of a binding adapter name (`SPEC.md` section 8.5, W1).
///
/// `adapter-<name>` stays `<= 53` bytes and `ClusterSPIFFEID` `workspace-adapter-<name>` stays
/// within Kubernetes's 63-byte label limit.
pub const MAX_ADAPTER_NAME_LEN: usize = 45;

/// Maximum length of a dedicated non-stream scheduler name (`SPEC.md` section 8.6).
///
/// `scheduler-<name>` stays `<= 55` bytes and `ClusterSPIFFEID` `workspace-scheduler-<name>`
/// stays within Kubernetes's 63-byte label limit.
pub const MAX_SCHEDULER_NAME_LEN: usize = 45;

/// Default TCP port for the internal `kernel-mtls` Gateway listener (`SPEC.md` section 8.7).
pub const DEFAULT_INTERNAL_GATEWAY_PORT: u16 = 9443;

/// Maximum fail-closed request buffer cap (8 MiB) on the internal `kernel-mtls` Gateway listener
/// (`SPEC.md` section 8.7).
pub const MAX_INTERNAL_GATEWAY_REQUEST_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum length of an offered Service name (`SPEC.md` section 4.3).
///
/// `offer-` (6 bytes) plus 57 bytes fills Kubernetes's 63-byte DNS label limit.
pub const MAX_OFFER_SERVICE_NAME_LEN: usize = 57;

/// Maximum length of an application's Service name (`SPEC.md` sections 4.3, 5.9).
///
/// `app-` (4 bytes) plus 59 bytes fills Kubernetes's 63-byte DNS label limit.
pub const MAX_APPLICATION_SERVICE_NAME_LEN: usize = 59;

/// Maximum length of an MCP cloud-connector vendor name (`SPEC.md` sections 4.3, 5.7, `UX-1a`).
///
/// `stream-<35>-mcp-cloud-<20>` stays well inside the 128-character identity client ID contract.
pub const MAX_MCP_VENDOR_NAME_LEN: usize = 20;

/// Operation-specific optional OAuth 2.1 scopes admitted for `stream.mcp.allowedScopes` (`UX-1a`).
pub const MCP_ALLOWED_SCOPES: [&str; 3] = ["nexus:mcp:read", "nexus:mcp:draft", "nexus:upload"];

/// Maximum number of entries in `stream.mcp.managedClient.redirectUris` (`stream.schema.json`).
pub const MAX_MCP_MANAGED_REDIRECT_URIS: usize = 16;

/// Maximum number of entries in `stream.mcp.cloudConnectors` (`stream.schema.json`).
pub const MAX_MCP_CLOUD_CONNECTORS: usize = 8;

/// Maximum number of entries in `stream.mcp.cloudConnectors[].redirectUris` (`stream.schema.json`).
pub const MAX_MCP_CLOUD_REDIRECT_URIS: usize = 8;

/// Default URL path prefix for `stream.terminal.path` (`SPEC.md` §§4.3, 5.10, `WS-UX-3a`).
pub const DEFAULT_TERMINAL_PATH: &str = "/terminal/";

/// Maximum number of roles in `stream.terminal.roles` (`stream.schema.json`, `WS-UX-3a`).
pub const MAX_TERMINAL_ROLES: usize = 32;

/// Default `stream.terminal.maxSessionsPerUser` (`SPEC.md` §5.10, `WS-UX-3a`).
pub const DEFAULT_TERMINAL_MAX_SESSIONS_PER_USER: u64 = 4;

/// Maximum `stream.terminal.maxSessionsPerUser` (`SPEC.md` §5.10, `WS-UX-3a`).
pub const MAX_TERMINAL_SESSIONS_PER_USER: u64 = 8;

/// Default `stream.terminal.maxTotalSessions` (`SPEC.md` §5.10, `WS-UX-3a`).
pub const DEFAULT_TERMINAL_MAX_TOTAL_SESSIONS: u64 = 16;

/// Maximum `stream.terminal.maxTotalSessions` (`SPEC.md` §5.10, `WS-UX-3a`).
pub const MAX_TERMINAL_TOTAL_SESSIONS: u64 = 64;

/// Default `stream.terminal.warmPoolSize` (`SPEC.md` §5.10, `WS-UX-3a`).
pub const DEFAULT_TERMINAL_WARM_POOL_SIZE: u64 = 3;

/// Maximum `stream.terminal.warmPoolSize` (`SPEC.md` §5.10, `WS-UX-3a`).
pub const MAX_TERMINAL_WARM_POOL_SIZE: u64 = 8;

/// Minimum `stream.terminal.idleTimeoutMinutes` (`SPEC.md` §5.10, `WS-UX-3a`).
pub const MIN_TERMINAL_IDLE_TIMEOUT_MINUTES: u64 = 5;

/// Default `stream.terminal.idleTimeoutMinutes` (`SPEC.md` §5.10, `WS-UX-3a`).
pub const DEFAULT_TERMINAL_IDLE_TIMEOUT_MINUTES: u64 = 60;

/// Maximum `stream.terminal.idleTimeoutMinutes` (`SPEC.md` §5.10, `WS-UX-3a`).
pub const MAX_TERMINAL_IDLE_TIMEOUT_MINUTES: u64 = 1440;

/// Fixed TCP PTY port admitted strictly from `component: terminal-broker` to
/// `component: terminal-session` pods (`SPEC.md` §5.10, `WS-UX-3a`).
pub const TERMINAL_SESSION_PTY_PORT: u16 = 7682;

/// Default URL path prefix for `stream.terminal.desktop.path` (`SPEC.md` §§4.3, 5.10, `WS-UX-4a`).
pub const DEFAULT_DESKTOP_PATH: &str = "/desktop/";

/// Minimum permitted byte size (`1Gi`) for `stream.terminal.desktop.workVolume.size` (`WS-UX-4a`).
pub const MIN_DESKTOP_WORK_VOLUME_BYTES: u128 = 1u128 << 30;

/// Maximum permitted byte size (`100Gi`) for `stream.terminal.desktop.workVolume.size` (`WS-UX-4a`).
pub const MAX_DESKTOP_WORK_VOLUME_BYTES: u128 = 100u128 << 30;

/// Maximum length of a Factory name (`SPEC.md` section 4.2).
pub const MAX_FACTORY_NAME_LEN: usize = 30;

/// Standard RFC 1123 DNS label maximum length in Kubernetes.
pub const MAX_DNS_LABEL_LEN: usize = 63;

/// Prefix prepended to a Stream name to form its host namespace (`SPEC.md` section 2).
pub const STREAM_NAMESPACE_PREFIX: &str = "stream-";

/// Prefix prepended to a binding adapter name to form its host namespace (`SPEC.md` section 8.5).
pub const ADAPTER_NAMESPACE_PREFIX: &str = "adapter-";

/// Prefix prepended to a dedicated non-stream scheduler name to form its host namespace
/// (`SPEC.md` section 8.6).
pub const SCHEDULER_NAMESPACE_PREFIX: &str = "scheduler-";

/// Prefix prepended to a Stream name to form its vCluster release name (`SPEC.md` section 4.4).
pub const VCLUSTER_RELEASE_PREFIX: &str = "vc-";

/// Prefix prepended to an offered Service name on the host (`SPEC.md` section 4.3).
pub const OFFER_SERVICE_PREFIX: &str = "offer-";

/// Prefix prepended to a Stream name to form its host-side CoreDNS Service (`SPEC.md` section 4.4).
pub const COREDNS_SERVICE_PREFIX: &str = "kube-dns-x-kube-system-x-vc-";

/// Local Task label value placed on layer-owned non-synced pods (`SPEC.md` section 2, D14).
pub const LOCAL_OPERATIONAL_TASK_LABEL: &str = "betrieb";

/// Standing kernel Task prefix for Stream-level host metering (`SPEC.md` section 2, D14, D18).
pub const STANDING_TASK_PREFIX: &str = "betrieb/";
