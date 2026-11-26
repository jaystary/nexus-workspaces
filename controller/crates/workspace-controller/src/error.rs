//! Typed errors for `workspace-controller` (`nexus_v2/REPORT.md` section 3.10).
//!
//! Feature: WS4a, WS4b

use core::fmt;
use workspace_model::error::{ErrorClass, ModelError};

/// Unified typed error for `workspace-controller`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControllerError {
    CliUsage {
        detail: &'static str,
    },
    Model(ModelError),
    ConfigFileNotFound,
    U18MatrixFileNotFound,
    InvalidHostK8sMinor,
    DirectoryNotFound {
        label: &'static str,
    },
    Io {
        context: &'static str,
    },
    ProbeBindFailed,
    KubernetesConfigFailed,
    LeaseOperationRejected {
        operation: &'static str,
        status_code: u16,
        reason: String,
    },
    LeaseOperationFailed {
        operation: &'static str,
        status_code: Option<u16>,
    },
    LeaseOperationTimedOut {
        operation: &'static str,
    },
    LeaderUncleanDrainFenced,
    RuntimeInitFailed,
}

impl ControllerError {
    /// Stable machine-readable code for logs and structured output.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::CliUsage { .. } => "cli-usage",
            Self::Model(err) => err.code(),
            Self::ConfigFileNotFound => "config-file-not-found",
            Self::U18MatrixFileNotFound => "u18-matrix-file-not-found",
            Self::InvalidHostK8sMinor => "invalid-host-k8s-minor",
            Self::DirectoryNotFound { .. } => "directory-not-found",
            Self::Io { .. } => "io-error",
            Self::ProbeBindFailed => "probe-bind-failed",
            Self::KubernetesConfigFailed => "kube-config-failed",
            Self::LeaseOperationRejected { .. } => "lease-operation-rejected",
            Self::LeaseOperationFailed { .. } => "lease-operation-failed",
            Self::LeaseOperationTimedOut { .. } => "lease-operation-timed-out",
            Self::LeaderUncleanDrainFenced => "leader-unclean-drain-fenced",
            Self::RuntimeInitFailed => "runtime-init-failed",
        }
    }

    /// Error class separating non-retryable input/RBAC errors from retryable external/port failures.
    #[must_use]
    pub const fn class(&self) -> ErrorClass {
        match self {
            Self::CliUsage { .. }
            | Self::ConfigFileNotFound
            | Self::U18MatrixFileNotFound
            | Self::InvalidHostK8sMinor
            | Self::DirectoryNotFound { .. }
            | Self::LeaseOperationRejected { .. } => ErrorClass::Invalid,
            Self::Model(err) => err.class(),
            Self::Io { .. }
            | Self::ProbeBindFailed
            | Self::KubernetesConfigFailed
            | Self::LeaseOperationFailed { .. }
            | Self::LeaseOperationTimedOut { .. }
            | Self::LeaderUncleanDrainFenced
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
            Self::ConfigFileNotFound => f.write_str("configuration file does not exist"),
            Self::U18MatrixFileNotFound => {
                f.write_str("U18 compatibility matrix file does not exist")
            }
            Self::InvalidHostK8sMinor => f.write_str(
                "`--host-k8s-minor` must have canonical MAJOR.MINOR format (e.g. `1.35`)",
            ),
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
            Self::LeaseOperationRejected {
                operation,
                status_code,
                reason,
            } => write!(
                f,
                "Kubernetes Lease operation `{operation}` rejected ({status_code} {reason})"
            ),
            Self::LeaseOperationFailed {
                operation,
                status_code: Some(code),
            } => write!(
                f,
                "Kubernetes Lease operation `{operation}` failed with HTTP {code}"
            ),
            Self::LeaseOperationFailed {
                operation,
                status_code: None,
            } => write!(f, "Kubernetes Lease operation `{operation}` failed"),
            Self::LeaseOperationTimedOut { operation } => {
                write!(f, "Kubernetes Lease operation `{operation}` timed out")
            }
            Self::LeaderUncleanDrainFenced => f.write_str(
                "leader worker drain did not complete cleanly; fenced without releasing Lease",
            ),
            Self::RuntimeInitFailed => f.write_str("failed to initialize async controller runtime"),
        }
    }
}

impl core::error::Error for ControllerError {}
