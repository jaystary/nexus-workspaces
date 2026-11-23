//! Typed runtime configuration loader for `workspace-controller`.
//!
//! Feature: WS4a
//!
//! Configuration is universal (`W7`): no installation, Factory, or Stream name is hardcoded in
//! code or defaults. Every installation-specific identifier is supplied via YAML configuration or
//! environment variables, and sensitive fields are wrapped in [`Redacted`].

use core::fmt;
use core::str::FromStr;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::domain::DnsLabel;
use crate::error::{ModelError, Redacted};
use crate::strict_yaml::parse_strict_yaml;

/// Default Kubernetes `Lease` object name within the controller's namespace (`SPEC.md` §5.6).
pub const DEFAULT_LEASE_NAME: &str = "workspace-controller-leader";

/// Default Lease TTL in seconds (`15s`).
pub const DEFAULT_LEASE_DURATION_SECS: u64 = 15;

/// Default Lease renewal cadence in seconds (`5s`).
pub const DEFAULT_LEASE_RENEW_INTERVAL_SECS: u64 = 5;

/// Default health/readiness probe bind address.
pub const DEFAULT_PROBE_LISTEN_ADDR: &str = "0.0.0.0:8081";

/// Default bounded graceful shutdown drain window in seconds.
pub const DEFAULT_SHUTDOWN_GRACE_SECS: u64 = 15;

/// Default OpenTelemetry `service.name` resource attribute.
pub const DEFAULT_OTEL_SERVICE_NAME: &str = "workspace-controller";

/// Maximum permitted Lease duration in seconds.
pub const MAX_LEASE_DURATION_SECS: u64 = 300;

/// Minimum permitted Lease duration in seconds.
pub const MIN_LEASE_DURATION_SECS: u64 = 3;

/// Maximum permitted graceful shutdown grace period in seconds.
pub const MAX_SHUTDOWN_GRACE_SECS: u64 = 120;

/// Four operational log levels (`nexus_v2/REPORT.md` section 3.10 rule 9).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
}

impl LogLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LogLevel {
    type Err = ModelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "error" => Ok(Self::Error),
            "warn" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            _ => Err(ModelError::ConfigInvalid {
                field: "logLevel",
                reason: "must be one of error, warn, info, or debug",
            }),
        }
    }
}

/// Runtime configuration for `workspace-controller serve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ControllerConfig {
    pub namespace: DnsLabel,
    pub lease_name: DnsLabel,
    pub holder_identity: String,
    pub lease_duration_secs: u64,
    pub lease_renew_interval_secs: u64,
    pub probe_listen_addr: SocketAddr,
    pub shutdown_grace_secs: u64,
    pub log_level: LogLevel,
    pub otel_endpoint: Option<String>,
    pub otel_service_name: String,
    pub otel_headers: Redacted<Vec<(String, String)>>,
    pub installation_name: Option<DnsLabel>,
    pub webhook_hmac_secret: Option<Redacted<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawFileConfig {
    namespace: Option<String>,
    lease_name: Option<String>,
    holder_identity: Option<String>,
    lease_duration_secs: Option<u64>,
    lease_renew_interval_secs: Option<u64>,
    probe_listen_addr: Option<String>,
    shutdown_grace_secs: Option<u64>,
    log_level: Option<String>,
    otel_endpoint: Option<String>,
    otel_service_name: Option<String>,
    otel_headers: Option<Redacted<String>>,
    installation_name: Option<String>,
    webhook_hmac_secret: Option<Redacted<String>>,
}

impl ControllerConfig {
    /// Loads and validates [`ControllerConfig`] from optional strict-YAML content and an
    /// environment variable lookup closure.
    ///
    /// Environment variables override file values when present and non-empty:
    /// - `WORKSPACE_CONTROLLER_NAMESPACE` (fallback: `POD_NAMESPACE`)
    /// - `WORKSPACE_CONTROLLER_LEASE_NAME`
    /// - `WORKSPACE_CONTROLLER_HOLDER_IDENTITY` (fallbacks: `POD_NAME`, `HOSTNAME`)
    /// - `WORKSPACE_CONTROLLER_LEASE_DURATION_SECS`
    /// - `WORKSPACE_CONTROLLER_LEASE_RENEW_INTERVAL_SECS`
    /// - `WORKSPACE_CONTROLLER_PROBE_ADDR`
    /// - `WORKSPACE_CONTROLLER_SHUTDOWN_GRACE_SECS`
    /// - `WORKSPACE_CONTROLLER_LOG_LEVEL`
    /// - `WORKSPACE_CONTROLLER_INSTALLATION_NAME`
    /// - `WORKSPACE_CONTROLLER_WEBHOOK_HMAC_SECRET`
    /// - `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` (fallback: `OTEL_EXPORTER_OTLP_ENDPOINT`)
    /// - `OTEL_SERVICE_NAME`
    /// - `OTEL_EXPORTER_OTLP_HEADERS`
    pub fn from_yaml_and_env<F>(yaml: Option<&str>, env_lookup: F) -> Result<Self, ModelError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let file_cfg = match yaml {
            Some(content) => {
                let value = parse_strict_yaml(content)?;
                if !matches!(value, Value::Object(_)) {
                    return Err(ModelError::ConfigInvalid {
                        field: "root",
                        reason: "controller configuration YAML must be a mapping",
                    });
                }
                serde_json::from_value::<RawFileConfig>(value).map_err(|_| {
                    ModelError::ConfigInvalid {
                        field: "root",
                        reason: "controller configuration contains unknown or wrongly typed fields",
                    }
                })?
            }
            None => RawFileConfig::default(),
        };

        let non_empty_env = |key: &str| -> Option<String> {
            env_lookup(key).and_then(|v| {
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                }
            })
        };

        let raw_namespace = non_empty_env("WORKSPACE_CONTROLLER_NAMESPACE")
            .or_else(|| non_empty_env("POD_NAMESPACE"))
            .or(file_cfg.namespace)
            .ok_or(ModelError::ConfigInvalid {
                field: "namespace",
                reason: "must be configured via WORKSPACE_CONTROLLER_NAMESPACE, POD_NAMESPACE, or config file",
            })?;
        let namespace = DnsLabel::parse(&raw_namespace, "namespace")?;

        let raw_lease_name = non_empty_env("WORKSPACE_CONTROLLER_LEASE_NAME")
            .or(file_cfg.lease_name)
            .unwrap_or_else(|| DEFAULT_LEASE_NAME.to_owned());
        let lease_name = DnsLabel::parse(&raw_lease_name, "leaseName")?;

        let holder_identity = non_empty_env("WORKSPACE_CONTROLLER_HOLDER_IDENTITY")
            .or_else(|| non_empty_env("POD_NAME"))
            .or_else(|| non_empty_env("HOSTNAME"))
            .or(file_cfg.holder_identity)
            .ok_or(ModelError::ConfigInvalid {
                field: "holderIdentity",
                reason: "must be configured via WORKSPACE_CONTROLLER_HOLDER_IDENTITY, POD_NAME, HOSTNAME, or config file",
            })?;
        if holder_identity.len() > 253 || holder_identity.bytes().any(|b| b.is_ascii_control()) {
            return Err(ModelError::ConfigInvalid {
                field: "holderIdentity",
                reason: "must be 1..=253 printable characters",
            });
        }

        let lease_duration_secs = parse_u64_override(
            non_empty_env("WORKSPACE_CONTROLLER_LEASE_DURATION_SECS"),
            file_cfg.lease_duration_secs,
            DEFAULT_LEASE_DURATION_SECS,
            "leaseDurationSecs",
        )?;
        if !(MIN_LEASE_DURATION_SECS..=MAX_LEASE_DURATION_SECS).contains(&lease_duration_secs) {
            return Err(ModelError::ConfigInvalid {
                field: "leaseDurationSecs",
                reason: "must be between 3 and 300 seconds",
            });
        }

        let lease_renew_interval_secs = parse_u64_override(
            non_empty_env("WORKSPACE_CONTROLLER_LEASE_RENEW_INTERVAL_SECS"),
            file_cfg.lease_renew_interval_secs,
            DEFAULT_LEASE_RENEW_INTERVAL_SECS,
            "leaseRenewIntervalSecs",
        )?;
        if lease_renew_interval_secs == 0 || lease_renew_interval_secs >= lease_duration_secs {
            return Err(ModelError::ConfigInvalid {
                field: "leaseRenewIntervalSecs",
                reason: "must be >= 1 and strictly less than leaseDurationSecs",
            });
        }

        let raw_probe_addr = non_empty_env("WORKSPACE_CONTROLLER_PROBE_ADDR")
            .or(file_cfg.probe_listen_addr)
            .unwrap_or_else(|| DEFAULT_PROBE_LISTEN_ADDR.to_owned());
        let probe_listen_addr =
            raw_probe_addr
                .parse::<SocketAddr>()
                .map_err(|_| ModelError::ConfigInvalid {
                    field: "probeListenAddr",
                    reason: "must be a valid ip:port socket address",
                })?;

        let shutdown_grace_secs = parse_u64_override(
            non_empty_env("WORKSPACE_CONTROLLER_SHUTDOWN_GRACE_SECS"),
            file_cfg.shutdown_grace_secs,
            DEFAULT_SHUTDOWN_GRACE_SECS,
            "shutdownGraceSecs",
        )?;
        if !(1..=MAX_SHUTDOWN_GRACE_SECS).contains(&shutdown_grace_secs) {
            return Err(ModelError::ConfigInvalid {
                field: "shutdownGraceSecs",
                reason: "must be between 1 and 120 seconds",
            });
        }

        let log_level = match non_empty_env("WORKSPACE_CONTROLLER_LOG_LEVEL").or(file_cfg.log_level)
        {
            Some(raw) => raw.parse::<LogLevel>()?,
            None => LogLevel::default(),
        };

        let otel_endpoint = non_empty_env("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
            .or_else(|| non_empty_env("OTEL_EXPORTER_OTLP_ENDPOINT"))
            .or_else(|| {
                file_cfg
                    .otel_endpoint
                    .filter(|value| !value.trim().is_empty())
            });
        if let Some(ref endpoint) = otel_endpoint
            && !endpoint.starts_with("http://")
            && !endpoint.starts_with("https://")
        {
            return Err(ModelError::ConfigInvalid {
                field: "otelEndpoint",
                reason: "must start with http:// or https://",
            });
        }

        let otel_service_name = non_empty_env("OTEL_SERVICE_NAME")
            .or(file_cfg.otel_service_name)
            .unwrap_or_else(|| DEFAULT_OTEL_SERVICE_NAME.to_owned());
        if otel_service_name.is_empty() || otel_service_name.len() > 128 {
            return Err(ModelError::ConfigInvalid {
                field: "otelServiceName",
                reason: "must be 1..=128 characters",
            });
        }

        let raw_headers = non_empty_env("OTEL_EXPORTER_OTLP_HEADERS")
            .or_else(|| file_cfg.otel_headers.map(|h| h.expose().clone()));
        let otel_headers = match raw_headers {
            Some(header_str) => Redacted::new(parse_otlp_headers(&header_str)?),
            None => Redacted::new(Vec::new()),
        };

        let installation_name = match non_empty_env("WORKSPACE_CONTROLLER_INSTALLATION_NAME")
            .or(file_cfg.installation_name)
        {
            Some(raw) => Some(DnsLabel::parse(&raw, "installationName")?),
            None => None,
        };

        let webhook_hmac_secret = non_empty_env("WORKSPACE_CONTROLLER_WEBHOOK_HMAC_SECRET")
            .map(Redacted::new)
            .or(file_cfg.webhook_hmac_secret);

        Ok(Self {
            namespace,
            lease_name,
            holder_identity,
            lease_duration_secs,
            lease_renew_interval_secs,
            probe_listen_addr,
            shutdown_grace_secs,
            log_level,
            otel_endpoint,
            otel_service_name,
            otel_headers,
            installation_name,
            webhook_hmac_secret,
        })
    }
}

fn parse_u64_override(
    env_val: Option<String>,
    file_val: Option<u64>,
    default: u64,
    field: &'static str,
) -> Result<u64, ModelError> {
    if let Some(raw) = env_val {
        return raw.parse::<u64>().map_err(|_| ModelError::ConfigInvalid {
            field,
            reason: "must be a non-negative integer",
        });
    }
    Ok(file_val.unwrap_or(default))
}

fn parse_otlp_headers(raw: &str) -> Result<Vec<(String, String)>, ModelError> {
    let mut pairs = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            return Err(ModelError::ConfigInvalid {
                field: "otelHeaders",
                reason: "each header must use key=value syntax",
            });
        };
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() || value.is_empty() {
            return Err(ModelError::ConfigInvalid {
                field: "otelHeaders",
                reason: "header key and value must be non-empty",
            });
        }
        pairs.push((key.to_owned(), value.to_owned()));
    }
    Ok(pairs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn loads_config_from_strict_yaml_and_env_overrides_while_redacting_secrets() {
        let yaml = r#"
namespace: controller-ns
leaseName: custom-lease
holderIdentity: controller-0
leaseDurationSecs: 20
leaseRenewIntervalSecs: 5
probeListenAddr: "127.0.0.1:8090"
shutdownGraceSecs: 10
logLevel: warn
installationName: example-inst
webhookHmacSecret: "planted-hmac-secret-value-112233"
"#;
        let mut env = BTreeMap::new();
        env.insert(
            "WORKSPACE_CONTROLLER_LOG_LEVEL".to_owned(),
            "debug".to_owned(),
        );
        env.insert(
            "OTEL_EXPORTER_OTLP_HEADERS".to_owned(),
            "authorization=Bearer planted-otel-secret-445566".to_owned(),
        );

        let cfg = ControllerConfig::from_yaml_and_env(Some(yaml), |k| env.get(k).cloned()).unwrap();
        assert_eq!(cfg.namespace.as_str(), "controller-ns");
        assert_eq!(cfg.lease_name.as_str(), "custom-lease");
        assert_eq!(cfg.holder_identity, "controller-0");
        assert_eq!(cfg.log_level, LogLevel::Debug);
        assert_eq!(cfg.probe_listen_addr.to_string(), "127.0.0.1:8090");
        assert_eq!(
            cfg.installation_name.as_ref().map(DnsLabel::as_str),
            Some("example-inst")
        );
        assert_eq!(
            cfg.webhook_hmac_secret
                .as_ref()
                .map(|s| s.expose().as_str()),
            Some("planted-hmac-secret-value-112233")
        );

        let debug_repr = format!("{cfg:?}");
        let json_repr = serde_json::to_string(&cfg).unwrap();
        assert!(!debug_repr.contains("planted-hmac-secret-value-112233"));
        assert!(!debug_repr.contains("planted-otel-secret-445566"));
        assert!(!json_repr.contains("planted-hmac-secret-value-112233"));
        assert!(!json_repr.contains("planted-otel-secret-445566"));
        assert!(debug_repr.contains("[REDACTED]"));
        assert!(json_repr.contains("[REDACTED]"));
    }

    #[test]
    fn rejects_invalid_lease_timing_and_missing_namespace() {
        let missing_ns = ControllerConfig::from_yaml_and_env(None, |_| None);
        assert_eq!(missing_ns.unwrap_err().code(), "config-invalid");

        let bad_timing = r#"
namespace: controller-ns
holderIdentity: controller-0
leaseDurationSecs: 10
leaseRenewIntervalSecs: 10
"#;
        let err = ControllerConfig::from_yaml_and_env(Some(bad_timing), |_| None).unwrap_err();
        assert_eq!(err.code(), "config-invalid");

        let bad_endpoint = r#"
namespace: controller-ns
holderIdentity: controller-0
otelEndpoint: "ftp://collector.invalid:4318"
"#;
        let ep_err = ControllerConfig::from_yaml_and_env(Some(bad_endpoint), |_| None).unwrap_err();
        assert_eq!(ep_err.code(), "config-invalid");
    }
}
