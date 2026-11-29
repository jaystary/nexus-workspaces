//! Self-service read-only Stream connect page subsystem (`SPEC.md` §§5.8, 5.10, `WS-UX-1`, `WS-UX-3a`, `WS-UX-4a`).
//!
//! Feature: WS-UX-1, WS-UX-3a, WS-UX-4a
//!
//! Runs behind a co-located `oauth2-proxy` (`v7.15.6`) sidecar container on a loopback-only
//! internal read-only HTTP port (`127.0.0.1:<connect.controllerPort>`, default `8082`). Lists
//! ONLY Streams authorized by the caller's verified `X-Forwarded-Groups` claim, generates
//! zero-secret `kubectl oidc-login` kubeconfigs targeting `stream-<name>-login` (`D19`), and
//! renders per-Stream links to Keycloak groups and the declaration repository's `main` rights
//! file without listing members or joining data.

pub mod authz;
pub mod html;
pub mod kubeconfig;
pub mod links;
pub mod server;
pub mod store;

use core::fmt;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read as _;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use workspace_model::MAX_FACTORY_NAME_LEN;
use workspace_model::config::ControllerConfig;
use workspace_model::domain::DnsLabel;
use workspace_model::error::ErrorClass;
use workspace_model::quantities::{
    MAX_CA_BUNDLE_BYTES, MAX_CONNECT_COMPONENT_CATEGORY_LEN, MAX_CONNECT_COMPONENT_DESCRIPTION_LEN,
    MAX_CONNECT_COMPONENT_LABEL_LEN, MAX_CONNECT_COMPONENTS, UrlSchemeKind,
    is_connect_component_id, is_connect_component_text, is_connect_rights_file, is_dns_label,
    is_entry_domain, is_identity_group_url_template, is_provider_name, is_valid_url,
    parse_pem_ca_bundle_with_limit, url_has_path_traversal,
};

use crate::connect::kubeconfig::DEFAULT_CONNECT_ENTRY_PORT;
use crate::connect::links::normalize_declaration_repo_web_url;
use crate::connect::server::ConnectServer;
use crate::connect::store::KubeConnectStreamStore;
use crate::delivery::adapter::validate_dns_subdomain;
use crate::gate::client::encode_standard_base64;
use crate::rbac::validate_group_scheme;

pub use authz::{
    CallerAuthError, CallerIdentity, HEADER_FORWARDED_EMAIL, HEADER_FORWARDED_GROUPS,
    HEADER_FORWARDED_PREFERRED_USERNAME, HEADER_FORWARDED_USER, MAX_GROUPS_HEADER_LEN,
    extract_caller_identity, is_stream_app_authorized, is_stream_authorized,
    is_stream_terminal_authorized, match_stream_and_role_from_group_token,
    match_stream_from_group_token, parse_groups_header_value, render_stream_group,
};
pub use html::{
    CONNECT_HTML_CSP, ConnectPageView, StreamConnectCard, escape_html, render_connect_page_html,
};
pub use kubeconfig::{
    contains_forbidden_secret_marker, render_stream_kubeconfig_yaml, stream_connect_command,
    stream_entry_host, stream_kubeconfig_filename, stream_login_client_id, stream_server_url,
};
pub use links::{
    AppLaunchLink, ConnectComponentLink, DesktopLaunchLink, RightsFileLink, TerminalLaunchLink,
    build_account_console_url, build_app_launch_url, build_desktop_launch_url,
    build_identity_group_url, build_rights_file_link, build_sign_out_url, is_safe_application_path,
    validate_connect_component_url, validate_safe_https_link,
};
pub use store::{
    ConnectStreamApplication, ConnectStreamDesktop, ConnectStreamRecord, ConnectStreamStore,
    ConnectStreamTerminal, extract_public_ca_b64_from_access_secret,
    extract_public_ca_b64_from_kubeconfig_yaml, parse_connect_stream_namespace,
    validate_and_canonicalize_public_ca_b64,
};

/// Typed errors for the self-service Stream connect page subsystem (never carry secret bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectError {
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    BindFailed,
    InvalidPublicCa {
        stream: String,
        reason: &'static str,
    },
    StoreUnavailable {
        operation: &'static str,
        status_code: Option<u16>,
    },
}

impl ConnectError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig { .. } => "connect-config-invalid",
            Self::BindFailed => "connect-bind-failed",
            Self::InvalidPublicCa { .. } => "connect-public-ca-invalid",
            Self::StoreUnavailable { .. } => "connect-store-unavailable",
        }
    }

    #[must_use]
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::InvalidConfig { .. } | Self::InvalidPublicCa { .. } => ErrorClass::Invalid,
            Self::BindFailed | Self::StoreUnavailable { .. } => ErrorClass::Unavailable,
        }
    }
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid connect page configuration `{field}`: {reason}")
            }
            Self::BindFailed => f.write_str("failed to bind connect HTTP listener"),
            Self::InvalidPublicCa { stream, reason } => {
                write!(f, "invalid public CA for stream `{stream}`: {reason}")
            }
            Self::StoreUnavailable {
                operation,
                status_code: Some(code),
            } => write!(
                f,
                "Kubernetes connect store `{operation}` unavailable (HTTP {code})"
            ),
            Self::StoreUnavailable {
                operation,
                status_code: None,
            } => write!(f, "Kubernetes connect store `{operation}` unavailable"),
        }
    }
}

impl core::error::Error for ConnectError {}

/// Maximum permitted byte length of `WORKSPACE_CONTROLLER_CONNECT_COMPONENTS_JSON` (`48 KiB`).
pub const MAX_CONNECT_COMPONENTS_JSON_BYTES: usize = 48 * 1024;

/// Validated universal configuration for the read-only Stream connect page (`SPEC.md` §5.8, `W7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectConfig {
    listen_addr: SocketAddr,
    installation_name: DnsLabel,
    factory_name: DnsLabel,
    label_prefix: String,
    group_scheme: String,
    identity_issuer: String,
    entry_domain: String,
    app_domain: Option<String>,
    entry_port: u16,
    connect_hostname: String,
    connect_client_id: Option<String>,
    git_declaration_repo: String,
    git_provider: String,
    rights_file: Option<String>,
    identity_group_url_template: Option<String>,
    identity_ca_b64: Option<String>,
    components: Vec<ConnectComponentLink>,
}

impl ConnectConfig {
    /// Constructs and strictly validates a [`ConnectConfig`].
    #[allow(
        clippy::too_many_arguments,
        reason = "constructor mirrors explicit installation.yaml connect fields without hidden defaults"
    )]
    pub fn new(
        listen_addr: SocketAddr,
        installation_name: DnsLabel,
        factory_name: DnsLabel,
        label_prefix: impl Into<String>,
        group_scheme: impl Into<String>,
        identity_issuer: impl Into<String>,
        entry_domain: impl Into<String>,
        entry_port: u16,
        connect_hostname: Option<String>,
        git_declaration_repo: impl Into<String>,
        git_provider: impl Into<String>,
        rights_file: Option<String>,
        identity_group_url_template: Option<String>,
        identity_ca_pem: Option<&str>,
    ) -> Result<Self, ConnectError> {
        if !listen_addr.ip().is_loopback() {
            return Err(ConnectError::InvalidConfig {
                field: "connectListenAddr",
                reason: "must bind a loopback address (127.0.0.1 or [::1]) so only the co-located oauth2-proxy sidecar can reach the connect listener",
            });
        }

        if factory_name.as_str().len() > MAX_FACTORY_NAME_LEN {
            return Err(ConnectError::InvalidConfig {
                field: "factory",
                reason: "must be a DNS label of 1..=30 characters",
            });
        }

        let label_prefix = label_prefix.into();
        validate_dns_subdomain(&label_prefix).map_err(|reason| ConnectError::InvalidConfig {
            field: "labelPrefix",
            reason,
        })?;

        let group_scheme = group_scheme.into();
        validate_group_scheme(&group_scheme).map_err(|reason| ConnectError::InvalidConfig {
            field: "groupScheme",
            reason,
        })?;

        let identity_issuer = identity_issuer
            .into()
            .trim()
            .trim_end_matches('/')
            .to_owned();
        if !is_valid_url(&identity_issuer, UrlSchemeKind::HttpsOnly)
            || url_has_path_traversal(&identity_issuer)
            || identity_issuer.contains('\'')
        {
            return Err(ConnectError::InvalidConfig {
                field: "identityIssuer",
                reason: "must be a valid https:// issuer URL without quotes, userinfo, query, fragment, or path traversal",
            });
        }

        let entry_domain = entry_domain.into().trim().to_ascii_lowercase();
        if !is_entry_domain(&entry_domain) {
            return Err(ConnectError::InvalidConfig {
                field: "entryDomain",
                reason: "must be a valid qualified DNS entry domain (<= 214 chars)",
            });
        }

        if entry_port == 0 {
            return Err(ConnectError::InvalidConfig {
                field: "connectEntryPort",
                reason: "must be between 1 and 65535",
            });
        }

        let connect_hostname = match connect_hostname {
            Some(raw) => {
                let host = raw.trim().to_ascii_lowercase();
                let suffix = format!(".{entry_domain}");
                let valid = host
                    .strip_suffix(&suffix)
                    .is_some_and(|label| !label.contains('.') && is_dns_label(label));
                if !valid || host.len() > 253 {
                    return Err(ConnectError::InvalidConfig {
                        field: "connectHostname",
                        reason: "must equal <dnsLabel>.<entry.domain>",
                    });
                }
                host
            }
            None => format!("connect.{entry_domain}"),
        };

        let git_declaration_repo = git_declaration_repo.into().trim().to_owned();
        if normalize_declaration_repo_web_url(&git_declaration_repo).is_none() {
            return Err(ConnectError::InvalidConfig {
                field: "gitDeclarationRepo",
                reason: "must be a valid https:// declaration repository URL",
            });
        }

        let git_provider = git_provider.into().trim().to_ascii_lowercase();
        if !is_provider_name(&git_provider) {
            return Err(ConnectError::InvalidConfig {
                field: "gitProvider",
                reason: "must match ^[a-z][a-z0-9-]{0,31}$",
            });
        }

        let rights_file = match rights_file {
            Some(rf) => {
                let trimmed = rf.trim().to_owned();
                if !is_connect_rights_file(&trimmed) {
                    return Err(ConnectError::InvalidConfig {
                        field: "connectRightsFile",
                        reason: "must match enterprise/<enterprise>.yaml",
                    });
                }
                Some(trimmed)
            }
            None => None,
        };

        let identity_group_url_template = match identity_group_url_template {
            Some(tpl) => {
                let trimmed = tpl.trim().to_owned();
                if !is_identity_group_url_template(&trimmed) {
                    return Err(ConnectError::InvalidConfig {
                        field: "connectIdentityGroupUrlTemplate",
                        reason: "must be a valid https:// URL template",
                    });
                }
                Some(trimmed)
            }
            None => None,
        };

        let identity_ca_b64 = match identity_ca_pem {
            Some(pem) => {
                parse_pem_ca_bundle_with_limit(pem, MAX_CA_BUNDLE_BYTES).map_err(|reason| {
                    ConnectError::InvalidConfig {
                        field: "identityCaBundle",
                        reason,
                    }
                })?;
                let normalized = format!("{}\n", pem.trim().replace("\r\n", "\n"));
                Some(encode_standard_base64(normalized.as_bytes()))
            }
            None => None,
        };

        Ok(Self {
            listen_addr,
            installation_name,
            factory_name,
            label_prefix,
            group_scheme,
            identity_issuer,
            entry_domain,
            app_domain: None,
            entry_port,
            connect_hostname,
            connect_client_id: None,
            git_declaration_repo,
            git_provider,
            rights_file,
            identity_group_url_template,
            identity_ca_b64,
            components: Vec::new(),
        })
    }

    /// Loads optional [`ConnectConfig`] from [`ControllerConfig`] and environment variables.
    ///
    /// Returns `Ok(None)` when `WORKSPACE_CONTROLLER_CONNECT_LISTEN_ADDR` is unset/empty (zero
    /// impact on standalone or existing deployments). Fails closed if any partial connect-specific
    /// env var is set without `WORKSPACE_CONTROLLER_CONNECT_LISTEN_ADDR` or if any required field
    /// is missing or invalid.
    pub fn from_controller_config_and_env<F>(
        controller: &ControllerConfig,
        env_lookup: F,
    ) -> Result<Option<Self>, ConnectError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let non_empty = |key: &str| -> Option<String> {
            env_lookup(key).and_then(|raw| {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                }
            })
        };

        let Some(raw_listen) = non_empty("WORKSPACE_CONTROLLER_CONNECT_LISTEN_ADDR") else {
            const CONNECT_ONLY_ENVS: &[&str] = &[
                "WORKSPACE_CONTROLLER_CONNECT_HOSTNAME",
                "WORKSPACE_CONTROLLER_CONNECT_ENTRY_PORT",
                "WORKSPACE_CONTROLLER_CONNECT_CLIENT_ID",
                "WORKSPACE_CONTROLLER_CONNECT_RIGHTS_FILE",
                "WORKSPACE_CONTROLLER_CONNECT_IDENTITY_GROUP_URL_TEMPLATE",
                "WORKSPACE_CONTROLLER_CONNECT_COMPONENTS_JSON",
            ];
            if CONNECT_ONLY_ENVS.iter().any(|k| non_empty(k).is_some()) {
                return Err(ConnectError::InvalidConfig {
                    field: "connectListenAddr",
                    reason: "connect tuning environment variables are set without WORKSPACE_CONTROLLER_CONNECT_LISTEN_ADDR",
                });
            }
            return Ok(None);
        };

        let listen_addr =
            raw_listen
                .parse::<SocketAddr>()
                .map_err(|_| ConnectError::InvalidConfig {
                    field: "connectListenAddr",
                    reason: "must be a valid ip:port socket address",
                })?;

        let installation_name = match controller.installation_name.clone() {
            Some(name) => name,
            None => {
                let raw = non_empty("WORKSPACE_CONTROLLER_INSTALLATION_NAME").ok_or(
                    ConnectError::InvalidConfig {
                        field: "installationName",
                        reason: "must be configured when connect endpoint is enabled",
                    },
                )?;
                DnsLabel::parse(&raw, "installationName").map_err(|_| {
                    ConnectError::InvalidConfig {
                        field: "installationName",
                        reason: "must be a valid lowercase RFC 1123 DNS label",
                    }
                })?
            }
        };

        let raw_factory =
            non_empty("WORKSPACE_CONTROLLER_FACTORY_NAME").ok_or(ConnectError::InvalidConfig {
                field: "factory",
                reason: "WORKSPACE_CONTROLLER_FACTORY_NAME is required when connect endpoint is enabled",
            })?;
        let factory_name =
            DnsLabel::parse(&raw_factory, "factory").map_err(|_| ConnectError::InvalidConfig {
                field: "factory",
                reason: "must be a valid lowercase RFC 1123 DNS label (1..=30 characters)",
            })?;

        let label_prefix =
            non_empty("WORKSPACE_CONTROLLER_LABEL_PREFIX").ok_or(ConnectError::InvalidConfig {
                field: "labelPrefix",
                reason: "WORKSPACE_CONTROLLER_LABEL_PREFIX is required when connect endpoint is enabled",
            })?;
        let group_scheme =
            non_empty("WORKSPACE_CONTROLLER_GROUP_SCHEME").ok_or(ConnectError::InvalidConfig {
                field: "groupScheme",
                reason: "WORKSPACE_CONTROLLER_GROUP_SCHEME is required when connect endpoint is enabled",
            })?;
        let identity_issuer =
            non_empty("WORKSPACE_CONTROLLER_IDENTITY_ISSUER").ok_or(
                ConnectError::InvalidConfig {
                    field: "identityIssuer",
                    reason: "WORKSPACE_CONTROLLER_IDENTITY_ISSUER is required when connect endpoint is enabled",
                },
            )?;
        let entry_domain =
            non_empty("WORKSPACE_CONTROLLER_ENTRY_DOMAIN").ok_or(ConnectError::InvalidConfig {
                field: "entryDomain",
                reason: "WORKSPACE_CONTROLLER_ENTRY_DOMAIN is required when connect endpoint is enabled",
            })?;
        let git_declaration_repo = non_empty("WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO").ok_or(
            ConnectError::InvalidConfig {
                field: "gitDeclarationRepo",
                reason: "WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO is required when connect endpoint is enabled",
            },
        )?;
        let git_provider =
            non_empty("WORKSPACE_CONTROLLER_GIT_PROVIDER").unwrap_or_else(|| "forgejo".to_owned());

        let entry_port =
            match non_empty("WORKSPACE_CONTROLLER_CONNECT_ENTRY_PORT") {
                Some(raw) => raw.parse::<u16>().ok().filter(|&p| p >= 1).ok_or(
                    ConnectError::InvalidConfig {
                        field: "connectEntryPort",
                        reason: "must be an integer between 1 and 65535",
                    },
                )?,
                None => DEFAULT_CONNECT_ENTRY_PORT,
            };

        let connect_hostname = non_empty("WORKSPACE_CONTROLLER_CONNECT_HOSTNAME");
        let rights_file = non_empty("WORKSPACE_CONTROLLER_CONNECT_RIGHTS_FILE");
        let identity_group_url_template =
            non_empty("WORKSPACE_CONTROLLER_CONNECT_IDENTITY_GROUP_URL_TEMPLATE");

        let identity_ca_pem = match non_empty("WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE") {
            Some(path) => Some(read_bounded_ca_file(Path::new(&path))?),
            None => non_empty("WORKSPACE_CONTROLLER_IDENTITY_CA_PEM"),
        };

        let components = match non_empty("WORKSPACE_CONTROLLER_CONNECT_COMPONENTS_JSON") {
            Some(raw_json) => parse_connect_components_json(&raw_json)?,
            None => Vec::new(),
        };

        let cfg = Self::new(
            listen_addr,
            installation_name,
            factory_name,
            label_prefix,
            group_scheme,
            identity_issuer,
            entry_domain,
            entry_port,
            connect_hostname,
            git_declaration_repo,
            git_provider,
            rights_file,
            identity_group_url_template,
            identity_ca_pem.as_deref(),
        )?
        .with_connect_client_id(non_empty("WORKSPACE_CONTROLLER_CONNECT_CLIENT_ID"))?
        .with_app_domain(non_empty("WORKSPACE_CONTROLLER_APP_DOMAIN"))?
        .with_components(components)?;
        Ok(Some(cfg))
    }

    /// Configures optional `installation.entry.appDomain` for Unified Portal browser application
    /// launch links (`SPEC.md` §§5.8, 5.9). Fails closed if invalid or overlapping `entry.domain`.
    pub fn with_app_domain(mut self, app_domain: Option<String>) -> Result<Self, ConnectError> {
        self.app_domain = match app_domain {
            Some(raw) => {
                let normalized = raw.trim().to_ascii_lowercase();
                if !is_entry_domain(&normalized) {
                    return Err(ConnectError::InvalidConfig {
                        field: "appDomain",
                        reason: "must be a valid qualified DNS app domain (<= 214 chars)",
                    });
                }
                let overlaps = normalized == self.entry_domain
                    || normalized.ends_with(&format!(".{}", self.entry_domain))
                    || self.entry_domain.ends_with(&format!(".{normalized}"));
                if overlaps {
                    return Err(ConnectError::InvalidConfig {
                        field: "appDomain",
                        reason: "installation.entry.appDomain must not equal or overlap installation.entry.domain",
                    });
                }
                Some(normalized)
            }
            None => None,
        };
        Ok(self)
    }

    /// Configures `installation.connect.clientId` for browser RP-Initiated Logout links
    /// (`/oauth2/sign_out?rd=<issuer>/protocol/openid-connect/logout?...`, `SPEC.md` §5.8).
    pub fn with_connect_client_id(
        mut self,
        client_id: Option<String>,
    ) -> Result<Self, ConnectError> {
        self.connect_client_id = match client_id {
            Some(raw) => {
                let trimmed = raw.trim().to_owned();
                if trimmed.is_empty()
                    || trimmed.len() > 256
                    || !trimmed
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                {
                    return Err(ConnectError::InvalidConfig {
                        field: "connectClientId",
                        reason: "must match ^[A-Za-z0-9._-]{1,256}$",
                    });
                }
                Some(trimmed)
            }
            None => None,
        };
        Ok(self)
    }

    /// Configures optional installation-level components surfaced on the Connect Portal and its
    /// left sidebar (`SPEC.md` §5.8, `#194`). Fails closed on duplicate IDs, >16 items, invalid
    /// text, or unsafe URLs.
    pub fn with_components(
        mut self,
        components: Vec<ConnectComponentLink>,
    ) -> Result<Self, ConnectError> {
        self.components = validate_connect_components_list(components)?;
        Ok(self)
    }

    #[must_use]
    pub fn components(&self) -> &[ConnectComponentLink] {
        &self.components
    }

    #[must_use]
    pub const fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    #[must_use]
    pub const fn installation_name(&self) -> &DnsLabel {
        &self.installation_name
    }

    #[must_use]
    pub const fn factory_name(&self) -> &DnsLabel {
        &self.factory_name
    }

    #[must_use]
    pub fn label_prefix(&self) -> &str {
        &self.label_prefix
    }

    #[must_use]
    pub fn group_scheme(&self) -> &str {
        &self.group_scheme
    }

    #[must_use]
    pub fn identity_issuer(&self) -> &str {
        &self.identity_issuer
    }

    #[must_use]
    pub fn entry_domain(&self) -> &str {
        &self.entry_domain
    }

    #[must_use]
    pub fn app_domain(&self) -> Option<&str> {
        self.app_domain.as_deref()
    }

    #[must_use]
    pub const fn entry_port(&self) -> u16 {
        self.entry_port
    }

    #[must_use]
    pub fn connect_hostname(&self) -> &str {
        &self.connect_hostname
    }

    #[must_use]
    pub fn connect_client_id(&self) -> Option<&str> {
        self.connect_client_id.as_deref()
    }

    #[must_use]
    pub fn git_declaration_repo(&self) -> &str {
        &self.git_declaration_repo
    }

    #[must_use]
    pub fn git_provider(&self) -> &str {
        &self.git_provider
    }

    #[must_use]
    pub fn rights_file(&self) -> Option<&str> {
        self.rights_file.as_deref()
    }

    #[must_use]
    pub fn identity_group_url_template(&self) -> Option<&str> {
        self.identity_group_url_template.as_deref()
    }

    #[must_use]
    pub fn identity_ca_b64(&self) -> Option<&str> {
        self.identity_ca_b64.as_deref()
    }
}

/// Parses and strictly validates `WORKSPACE_CONTROLLER_CONNECT_COMPONENTS_JSON` (`SPEC.md` §5.8,
/// `#194`): bounded JSON array (`<= 16` items, `<= 48 KiB`), closed object keys
/// (`id`, `label`, `url`, optional `description`, optional `category`), unique RFC 1035 `id`s,
/// trimmed printable ASCII text, and strictly validated multi-label DNS `https://` URLs.
pub fn parse_connect_components_json(raw: &str) -> Result<Vec<ConnectComponentLink>, ConnectError> {
    if raw.len() > MAX_CONNECT_COMPONENTS_JSON_BYTES {
        return Err(ConnectError::InvalidConfig {
            field: "connectComponents",
            reason: "WORKSPACE_CONTROLLER_CONNECT_COMPONENTS_JSON exceeds 48 KiB limit",
        });
    }
    let parsed: serde_json::Value =
        serde_json::from_str(raw).map_err(|_| ConnectError::InvalidConfig {
            field: "connectComponents",
            reason: "WORKSPACE_CONTROLLER_CONNECT_COMPONENTS_JSON must be valid JSON",
        })?;
    let Some(arr) = parsed.as_array() else {
        return Err(ConnectError::InvalidConfig {
            field: "connectComponents",
            reason: "WORKSPACE_CONTROLLER_CONNECT_COMPONENTS_JSON must be a JSON array",
        });
    };
    if arr.len() > MAX_CONNECT_COMPONENTS {
        return Err(ConnectError::InvalidConfig {
            field: "connectComponents",
            reason: "installation.connect.components must contain at most 16 entries",
        });
    }

    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(obj) = item.as_object() else {
            return Err(ConnectError::InvalidConfig {
                field: "connectComponents",
                reason: "every component entry must be a JSON object",
            });
        };
        if obj.keys().any(|k| {
            !matches!(
                k.as_str(),
                "id" | "label" | "url" | "description" | "category"
            )
        }) {
            return Err(ConnectError::InvalidConfig {
                field: "connectComponents",
                reason: "component entry contains an unexpected key",
            });
        }
        let Some(id) = obj.get("id").and_then(serde_json::Value::as_str) else {
            return Err(ConnectError::InvalidConfig {
                field: "connectComponents",
                reason: "component entry requires string field `id`",
            });
        };
        let Some(label) = obj.get("label").and_then(serde_json::Value::as_str) else {
            return Err(ConnectError::InvalidConfig {
                field: "connectComponents",
                reason: "component entry requires string field `label`",
            });
        };
        let Some(url) = obj.get("url").and_then(serde_json::Value::as_str) else {
            return Err(ConnectError::InvalidConfig {
                field: "connectComponents",
                reason: "component entry requires string field `url`",
            });
        };
        let description = match obj.get("description") {
            Some(v) => {
                let Some(s) = v.as_str() else {
                    return Err(ConnectError::InvalidConfig {
                        field: "connectComponents",
                        reason: "component field `description` must be a string when present",
                    });
                };
                Some(s.to_owned())
            }
            None => None,
        };
        let category = match obj.get("category") {
            Some(v) => {
                let Some(s) = v.as_str() else {
                    return Err(ConnectError::InvalidConfig {
                        field: "connectComponents",
                        reason: "component field `category` must be a string when present",
                    });
                };
                Some(s.to_owned())
            }
            None => None,
        };
        out.push(ConnectComponentLink {
            id: id.to_owned(),
            label: label.to_owned(),
            url: url.to_owned(),
            description,
            category,
        });
    }
    validate_connect_components_list(out)
}

fn validate_connect_components_list(
    components: Vec<ConnectComponentLink>,
) -> Result<Vec<ConnectComponentLink>, ConnectError> {
    if components.len() > MAX_CONNECT_COMPONENTS {
        return Err(ConnectError::InvalidConfig {
            field: "connectComponents",
            reason: "installation.connect.components must contain at most 16 entries",
        });
    }
    let mut seen_ids = BTreeSet::new();
    for comp in &components {
        if !is_connect_component_id(&comp.id) {
            return Err(ConnectError::InvalidConfig {
                field: "connectComponents",
                reason: "component `id` must be a 1..=45 char lowercase RFC 1035 label",
            });
        }
        if !seen_ids.insert(comp.id.as_str()) {
            return Err(ConnectError::InvalidConfig {
                field: "connectComponents",
                reason: "component `id` values must be unique",
            });
        }
        if !is_connect_component_text(&comp.label, MAX_CONNECT_COMPONENT_LABEL_LEN) {
            return Err(ConnectError::InvalidConfig {
                field: "connectComponents",
                reason: "component `label` must be 1..=64 trimmed printable ASCII characters",
            });
        }
        if validate_connect_component_url(&comp.url).is_none() {
            return Err(ConnectError::InvalidConfig {
                field: "connectComponents",
                reason: "component `url` must be a strictly validated multi-label DNS https:// URL",
            });
        }
        if let Some(ref desc) = comp.description
            && !is_connect_component_text(desc, MAX_CONNECT_COMPONENT_DESCRIPTION_LEN)
        {
            return Err(ConnectError::InvalidConfig {
                field: "connectComponents",
                reason: "component `description` must be 1..=160 trimmed printable ASCII characters",
            });
        }
        if let Some(ref cat) = comp.category
            && !is_connect_component_text(cat, MAX_CONNECT_COMPONENT_CATEGORY_LEN)
        {
            return Err(ConnectError::InvalidConfig {
                field: "connectComponents",
                reason: "component `category` must be 1..=32 trimmed printable ASCII characters",
            });
        }
    }
    Ok(components)
}

fn read_bounded_ca_file(path: &Path) -> Result<String, ConnectError> {
    let file = File::open(path).map_err(|_| ConnectError::InvalidConfig {
        field: "identityCaBundleFile",
        reason: "unable to open configured identity CA bundle file",
    })?;
    let meta = file.metadata().map_err(|_| ConnectError::InvalidConfig {
        field: "identityCaBundleFile",
        reason: "unable to inspect identity CA bundle file metadata",
    })?;
    if !meta.file_type().is_file() || meta.len() > MAX_CA_BUNDLE_BYTES as u64 {
        return Err(ConnectError::InvalidConfig {
            field: "identityCaBundleFile",
            reason: "identity CA bundle must be a regular file <= 65536 bytes",
        });
    }
    let mut raw = Vec::new();
    let limit = (MAX_CA_BUNDLE_BYTES as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut raw)
        .map_err(|_| ConnectError::InvalidConfig {
            field: "identityCaBundleFile",
            reason: "unable to read identity CA bundle file",
        })?;
    if raw.len() > MAX_CA_BUNDLE_BYTES {
        return Err(ConnectError::InvalidConfig {
            field: "identityCaBundleFile",
            reason: "identity CA bundle file exceeds 65536 bytes",
        });
    }
    String::from_utf8(raw).map_err(|_| ConnectError::InvalidConfig {
        field: "identityCaBundleFile",
        reason: "identity CA bundle file is not valid UTF-8 PEM",
    })
}

/// Starts the in-cluster read-only connect HTTP listener backed by [`KubeConnectStreamStore`].
pub async fn start_kube_connect_server(
    client: kube::Client,
    config: ConnectConfig,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<ConnectServer, ConnectError> {
    start_kube_connect_server_with_budget_cache(
        client,
        config,
        crate::budget::BudgetStatusCache::new(),
        shutdown_rx,
    )
    .await
}

/// Starts the in-cluster read-only connect HTTP listener with a shared [`crate::budget::BudgetStatusCache`].
pub async fn start_kube_connect_server_with_budget_cache(
    client: kube::Client,
    config: ConnectConfig,
    budget_cache: crate::budget::BudgetStatusCache,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<ConnectServer, ConnectError> {
    let store = Arc::new(KubeConnectStreamStore::new(client, &config));
    ConnectServer::start_with_budget_cache(config, store, budget_cache, shutdown_rx).await
}

/// Gracefully stops an optional running [`ConnectServer`] within `timeout`.
pub async fn stop_connect_server(
    handle: Option<(watch::Sender<bool>, ConnectServer)>,
    timeout: Duration,
) {
    if let Some((stop_tx, server)) = handle {
        let _ = stop_tx.send(true);
        server.join(timeout).await;
    }
}
