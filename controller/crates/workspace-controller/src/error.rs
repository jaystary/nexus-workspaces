//! Typed errors for `workspace-controller` (`nexus_v2/REPORT.md` section 3.10).
//!
//! Feature: WS4a

use core::fmt;
use workspace_model::error::{ErrorClass, ModelError};

/// Unified typed error for `workspace-controller`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControllerError {
    CliUsage { detail: &'static str },
    Model(ModelError),
    DirectoryNotFound { label: &'static str },
    Io { context: &'static str },
    ProbeBindFailed,
    KubernetesConfigFailed,
    LeaseOperationFailed { operation: &'static str },
    RuntimeInitFailed,
}

impl ControllerError {
    /// Stable machine-readable code for logs and structured output.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::CliUsage { .. } => "cli-usage",
            Self::Model(err) => err.code(),
            Self::DirectoryNotFound { .. } => "directory-not-found",
            Self::Io { .. } => "io-error",
            Self::ProbeBindFailed => "probe-bind-failed",
            Self::KubernetesConfigFailed => "kube-config-failed",
            Self::LeaseOperationFailed { .. } => "lease-operation-failed",
            Self::RuntimeInitFailed => "runtime-init-failed",
        }
    }

    /// Error class separating non-retryable input errors from retryable external/port failures.
    #[must_use]
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::CliUsage { .. } | Self::DirectoryNotFound { .. } => ErrorClass::Invalid,
            Self::Model(err) => err.class(),
            Self::Io { .. }
            | Self::ProbeBindFailed
            | Self::KubernetesConfigFailed
            | Self::LeaseOperationFailed { .. }
            | Self::RuntimeInitFailed => ErrorClass::Unavailable,
        }
    }
}

impl From<ModelError> for ControllerError {
    fn from(value: ModelError) -> Self {
        Self::Model(value)
    }
}

impl fmt::Display for ControllerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CliUsage { detail } => write!(f, "invalid CLI arguments: {detail}"),
            Self::Model(err) => err.fmt(f),
            Self::DirectoryNotFound { label } => {
                write!(
                    f,
                    "required directory `{label}` does not exist or is not a directory"
                )
            }
            Self::Io { context } => write!(f, "I/O failure during {context}"),
            Self::ProbeBindFailed => f.write_str("failed to bind HTTP health probe listener"),
            Self::KubernetesConfigFailed => {
                f.write_str("failed to initialize Kubernetes client configuration")
            }
            Self::LeaseOperationFailed { operation } => {
                write!(f, "Kubernetes Lease operation `{operation}` failed")
            }
            Self::RuntimeInitFailed => f.write_str("failed to initialize async controller runtime"),
        }
    }
}

impl core::error::Error for ControllerError {}
