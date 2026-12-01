//! Replaceable Zentrale identity service adapter trait (`SPEC.md` §7.1, `W16`, `W18`).
//!
//! Feature: WS6

use core::future::Future;

use workspace_model::declarations::{McpCloudConnectorSpec, McpManagedClientSpec};
use workspace_model::domain::StreamName;

use crate::identity::jwks::PublicJwks;
use crate::identity::{IdentityError, StreamSaIssuer};

/// Maximum length of a rendered per-Stream client identifier (`schemas/contracts/identity.schema.json`).
pub const MAX_CLIENT_ID_LEN: usize = 128;

/// Placeholder token replaced by a Stream's validated name inside [`StreamClientIdTemplate`].
pub const STREAM_PLACEHOLDER: &str = "{stream}";

/// Default universal template mapping a Stream to its identity client identifier (`W7`, *(Vorschlag)*).
pub const DEFAULT_STREAM_CLIENT_ID_TEMPLATE: &str = "stream-{stream}";

/// Suffix appended to a Stream's workload client identifier to derive its public PKCE human login
/// client identifier (`stream-<name>-login`, `SPEC.md` §§5.7, 7.1, `D19`, `W15`).
pub const LOGIN_CLIENT_SUFFIX: &str = "-login";

/// Suffix appended to a Stream's workload client identifier to derive its confidential RFC 8693
/// human token-exchange client identifier for `<core.kernelAudience>` (`stream-<name>-kernel`,
/// `SPEC.md` §§5.7, 7.1, `D19`, `W5`).
pub const KERNEL_EXCHANGE_CLIENT_SUFFIX: &str = "-kernel";

/// Suffix appended to a Stream's workload client identifier to derive its public PKCE application
/// login client identifier (`stream-<name>-apps`, `SPEC.md` §§5.7, 5.9).
pub const APPS_CLIENT_SUFFIX: &str = "-apps";

/// Suffix appended to a Stream's workload client identifier to derive its public loopback PKCE
/// MCP/CLI client identifier (`stream-<name>-mcp`, `SPEC.md` §§5.7, 5.9, `UX-1a`).
pub const MCP_CLIENT_SUFFIX: &str = "-mcp";

/// Suffix appended to a Stream's workload client identifier to derive its presenter-bound RFC 8705
/// §3 mTLS managed corporate client identifier (`stream-<name>-mcp-managed`, `UX-1a`).
pub const MCP_MANAGED_CLIENT_SUFFIX: &str = "-mcp-managed";

/// Suffix appended to a Stream's workload client identifier to derive its dedicated MCP/CLI RFC
/// 8693 kernel token-exchange client identifier (`stream-<name>-mcp-kernel`, `UX-1a`).
pub const MCP_KERNEL_EXCHANGE_CLIENT_SUFFIX: &str = "-mcp-kernel";

/// Prefix appended to a Stream's workload client identifier before `<vendor>` for opt-in hosted
/// cloud AI connector clients (`stream-<name>-mcp-cloud-<vendor>`, `UX-1a`).
pub const MCP_CLOUD_CLIENT_PREFIX: &str = "-mcp-cloud-";

/// Prefix appended to a Stream's workload client identifier before `<alias>` for dedicated
/// host-service RFC 8693 token-exchange clients (`stream-<name>-host-<alias>`, `SPEC.md` §§5.7,
/// 7.1, `D19`).
pub const HOST_SERVICE_EXCHANGE_CLIENT_PREFIX: &str = "-host-";

/// Longest built-in per-Stream client suffix reserved unconditionally by `workspace-controller`
/// (`-mcp-cloud-` (11) + 20-char vendor = 31 bytes). Host-service exchange clients (`-host-<alias>`)
/// are additionally checked against [`MAX_CLIENT_ID_LEN`] when `hostServiceAudiences` are configured,
/// preserving the full 62-char custom-template budget when `core.hostServices` is absent.
const MAX_RESERVED_CLIENT_SUFFIX_LEN: usize =
    MCP_CLOUD_CLIENT_PREFIX.len() + workspace_model::MAX_MCP_VENDOR_NAME_LEN;

/// Validated template mapping a [`StreamName`] to a Stream-exclusive client identifier (`W7`, `W16`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamClientIdTemplate(String);

impl StreamClientIdTemplate {
    /// Parses and validates a client-id template.
    ///
    /// The template must contain `{stream}` AND a non-empty static prefix or suffix so distinct
    /// Streams always map to distinct client IDs and cannot collide with built-in identity-service
    /// clients (such as `admin-cli` or `broker`). Static characters must be ASCII alphanumeric or
    /// one of `.`, `_`, `-`, `:`.
    pub fn parse(raw: &str) -> Result<Self, IdentityError> {
        if !raw.contains(STREAM_PLACEHOLDER) {
            return Err(IdentityError::InvalidConfig {
                field: "clientIdTemplate",
                reason: "must contain `{stream}` placeholder so every Stream gets a distinct client id",
            });
        }
        // Reject multiple placeholders or stray braces.
        let stripped = raw.replacen(STREAM_PLACEHOLDER, "", 1);
        if stripped.is_empty() {
            return Err(IdentityError::InvalidConfig {
                field: "clientIdTemplate",
                reason: "must include a non-empty static prefix or suffix around `{stream}`",
            });
        }
        if stripped.contains('{') || stripped.contains('}') {
            return Err(IdentityError::InvalidConfig {
                field: "clientIdTemplate",
                reason: "must contain exactly one `{stream}` placeholder and no other braces",
            });
        }
        if !stripped
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
        {
            return Err(IdentityError::InvalidConfig {
                field: "clientIdTemplate",
                reason: "static characters must be ASCII alphanumeric or one of '.', '_', '-', ':'",
            });
        }
        // Verify even a 35-char Stream name stays within the 128-char contract limit across the
        // workload client (`stream-<name>`), login client (`stream-<name>-login`), and kernel
        // token-exchange client (`stream-<name>-kernel`).
        if stripped.len() + workspace_model::MAX_STREAM_NAME_LEN + MAX_RESERVED_CLIENT_SUFFIX_LEN
            > MAX_CLIENT_ID_LEN
        {
            return Err(IdentityError::InvalidConfig {
                field: "clientIdTemplate",
                reason: "rendered client id (or paired -login/-kernel client id) may exceed 128 characters for a 35-character Stream name",
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Renders the workload client identifier for `stream`.
    #[must_use]
    pub fn render(&self, stream: &StreamName) -> String {
        self.0.replacen(STREAM_PLACEHOLDER, stream.as_str(), 1)
    }

    /// Renders the paired public PKCE human login client identifier (`<workload>-login`) for `stream`.
    #[must_use]
    pub fn render_login(&self, stream: &StreamName) -> String {
        format!("{}{LOGIN_CLIENT_SUFFIX}", self.render(stream))
    }

    /// Renders the paired confidential RFC 8693 human token-exchange client identifier
    /// (`<workload>-kernel`) for `stream` (`W5`, `D19`).
    #[must_use]
    pub fn render_kernel_exchange(&self, stream: &StreamName) -> String {
        format!("{}{KERNEL_EXCHANGE_CLIENT_SUFFIX}", self.render(stream))
    }

    /// Renders the paired public PKCE application login client identifier (`<workload>-apps`) for
    /// `stream` (`SPEC.md` §§5.7, 5.9).
    #[must_use]
    pub fn render_apps(&self, stream: &StreamName) -> String {
        format!("{}{APPS_CLIENT_SUFFIX}", self.render(stream))
    }

    /// Renders the public loopback PKCE MCP/CLI client identifier (`<workload>-mcp`, `UX-1a`).
    #[must_use]
    pub fn render_mcp(&self, stream: &StreamName) -> String {
        format!("{}{MCP_CLIENT_SUFFIX}", self.render(stream))
    }

    /// Renders the presenter-bound RFC 8705 §3 mTLS managed corporate MCP client identifier
    /// (`<workload>-mcp-managed`, `UX-1a`).
    #[must_use]
    pub fn render_mcp_managed(&self, stream: &StreamName) -> String {
        format!("{}{MCP_MANAGED_CLIENT_SUFFIX}", self.render(stream))
    }

    /// Renders the dedicated MCP/CLI RFC 8693 kernel token-exchange client identifier
    /// (`<workload>-mcp-kernel`, `UX-1a`).
    #[must_use]
    pub fn render_mcp_kernel_exchange(&self, stream: &StreamName) -> String {
        format!("{}{MCP_KERNEL_EXCHANGE_CLIENT_SUFFIX}", self.render(stream))
    }

    /// Renders an opt-in hosted cloud AI connector client identifier
    /// (`<workload>-mcp-cloud-<vendor>`, `UX-1a`).
    #[must_use]
    pub fn render_mcp_cloud(&self, stream: &StreamName, vendor: &str) -> String {
        format!("{}{MCP_CLOUD_CLIENT_PREFIX}{vendor}", self.render(stream))
    }

    /// Renders the prefix `<workload>-mcp-cloud-` used to discover owned cloud connector clients.
    #[must_use]
    pub fn render_mcp_cloud_prefix(&self, stream: &StreamName) -> String {
        format!("{}{MCP_CLOUD_CLIENT_PREFIX}", self.render(stream))
    }

    /// Renders a dedicated host-service RFC 8693 token-exchange client identifier
    /// (`<workload>-host-<alias>`, `SPEC.md` §§5.7, 7.1, `D19`).
    #[must_use]
    pub fn render_host_service_exchange(&self, stream: &StreamName, alias: &str) -> String {
        format!(
            "{}{HOST_SERVICE_EXCHANGE_CLIENT_PREFIX}{alias}",
            self.render(stream)
        )
    }

    /// Renders the prefix `<workload>-host-` used to discover owned host-service exchange clients.
    #[must_use]
    pub fn render_host_service_exchange_prefix(&self, stream: &StreamName) -> String {
        format!(
            "{}{HOST_SERVICE_EXCHANGE_CLIENT_PREFIX}",
            self.render(stream)
        )
    }

    /// Worst-case byte length of `<workload>-host-<alias>` across any valid 35-character Stream name.
    #[must_use]
    pub fn max_rendered_host_service_client_id_len(&self, alias: &str) -> usize {
        self.0
            .len()
            .saturating_sub(STREAM_PLACEHOLDER.len())
            .saturating_add(workspace_model::MAX_STREAM_NAME_LEN)
            .saturating_add(HOST_SERVICE_EXCHANGE_CLIENT_PREFIX.len())
            .saturating_add(alias.len())
    }

    /// Borrows the raw template string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for StreamClientIdTemplate {
    fn default() -> Self {
        Self(DEFAULT_STREAM_CLIENT_ID_TEMPLATE.to_owned())
    }
}

/// Desired MCP/CLI OAuth 2.1 registration inputs for one Stream (`SPEC.md` §§5.7, 5.9, `UX-1a`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamMcpRegistration {
    /// Stream-scoped `stream.applicationRoles` reconciled as canonical `/{factory}/{stream}/{role}`
    /// Realm Groups (skipping OpenTofu-owned platform bootstrap roles `admin`/`gitops`/`lead`) and
    /// emitted via `oidc-group-membership-mapper` into `applicationRoles` (unified with Web
    /// `stream-<name>-apps`, `#209`).
    pub application_roles: Vec<String>,
    /// Stream's declared `stream.dataClass` (upper clearance for managed corporate mTLS clients).
    pub data_class: String,
    /// Optional operation-specific scopes attached as optional client scopes on the Stream's MCP
    /// clients (never default scopes).
    pub allowed_scopes: Vec<String>,
    /// Optional presenter-bound RFC 8705 §3 mTLS managed corporate client (`stream-<name>-mcp-managed`).
    pub managed_client: Option<McpManagedClientSpec>,
    /// Optional opt-in hosted cloud AI connectors (`stream-<name>-mcp-cloud-<vendor>`).
    pub cloud_connectors: Vec<McpCloudConnectorSpec>,
}

/// Outcome of an idempotent Stream static JWKS registration or rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpsertOutcome {
    /// A new per-Stream client static JWKS registration was created.
    Created,
    /// An existing per-Stream client static JWKS registration was updated (e.g., key rotation).
    Updated,
    /// Existing registration already matched the fetched public JWKS (zero admin writes).
    Unchanged,
}

/// Outcome of removing a Stream's static JWKS registration (`detached` lifecycle, `SPEC.md` §4.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteOutcome {
    /// Existing registration was deleted cleanly.
    Deleted,
    /// Registration was already absent (idempotent no-op).
    NotFound,
}

/// Replaceable Zentrale identity service adapter behind the `SPEC.md` §7.1 contract (`W18`).
///
/// Replacing the identity service changes only the installation configuration and the
/// implementation of this trait; declaration schemas and reconciliation logic stay unchanged.
pub trait IdentityAdapter: Send + Sync {
    /// Registers or rotates the Stream's static public JWKS bound **exclusively** to that Stream's
    /// clients and unique issuer `https://sa.<stream>.<entry.domain>` (`W16`), reconciling the
    /// workload client (`stream-<name>`), virtual-API PKCE login client (`stream-<name>-login`),
    /// and — exclusively when `uses_kernel` is `true` and the installation defines
    /// `core.kernelAudience` (`W5`, `D19`) — the dedicated RFC 8693 human token-exchange client
    /// (`stream-<name>-kernel`, removing any owned stale `-kernel` client when `uses_kernel` is
    /// `false` or in standalone mode), and — exclusively when `applications` is `true` — the public
    /// PKCE application login client (`stream-<name>-apps`, `SPEC.md` §5.9, removing an owned
    /// stale one otherwise).
    ///
    /// Implementations must be idempotent: when the already-registered JWKS, issuer, and clients
    /// match, return [`UpsertOutcome::Unchanged`] without issuing mutating admin writes. Existing
    /// clients not owned by this controller for `(stream, issuer)` must be refused fail-closed.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit per-capability identity flags prevent omitting required stream registration inputs"
    )]
    fn upsert_stream_client_jwks(
        &self,
        stream: &StreamName,
        issuer: &StreamSaIssuer,
        jwks: &PublicJwks,
        uses_kernel: bool,
        applications: bool,
        isolated_confirmation_origin: bool,
        application_roles: &[String],
        mcp: Option<&StreamMcpRegistration>,
    ) -> impl Future<Output = Result<UpsertOutcome, IdentityError>> + Send;

    /// Removes the Stream's identity registration cleanly (`detached` lifecycle, `SPEC.md` §4.6),
    /// verifying ownership against both `stream` and `issuer` so two installations sharing a realm
    /// (e.g., during a §10.4 Stream move) cannot delete each other's registration.
    ///
    /// Must treat an already-absent registration (`404 Not Found`) as [`DeleteOutcome::NotFound`].
    fn delete_stream_client_jwks(
        &self,
        stream: &StreamName,
        issuer: &StreamSaIssuer,
    ) -> impl Future<Output = Result<DeleteOutcome, IdentityError>> + Send;

    /// Read-only probe returning whether the Stream currently has an active identity registration
    /// owned by this installation's `issuer` (supports `detached` live-absence verification in
    /// `SPEC.md` §4.6).
    fn has_stream_client_jwks(
        &self,
        stream: &StreamName,
        issuer: &StreamSaIssuer,
    ) -> impl Future<Output = Result<bool, IdentityError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_id_template_validates_placeholder_prefix_and_renders_distinct_ids() {
        let tmpl = StreamClientIdTemplate::parse("stream-{stream}-workload").unwrap();
        let a = StreamName::parse("alpha").unwrap();
        let b = StreamName::parse("beta").unwrap();
        assert_eq!(tmpl.render(&a), "stream-alpha-workload");
        assert_eq!(tmpl.render(&b), "stream-beta-workload");
        assert_ne!(tmpl.render(&a), tmpl.render(&b));

        // Bare `{stream}` refused so no Stream can collide with built-in clients like `admin-cli`.
        assert_eq!(
            StreamClientIdTemplate::parse("{stream}")
                .unwrap_err()
                .code(),
            "identity-config-invalid"
        );
        assert_eq!(
            StreamClientIdTemplate::parse("static-global-client")
                .unwrap_err()
                .code(),
            "identity-config-invalid"
        );
        assert_eq!(
            StreamClientIdTemplate::parse("stream-{stream}-{other}")
                .unwrap_err()
                .code(),
            "identity-config-invalid"
        );
        assert_eq!(
            StreamClientIdTemplate::parse("stream/{stream}")
                .unwrap_err()
                .code(),
            "identity-config-invalid"
        );
        let too_long = format!("{}-{{stream}}", "x".repeat(100));
        assert_eq!(
            StreamClientIdTemplate::parse(&too_long).unwrap_err().code(),
            "identity-config-invalid"
        );
    }
}
