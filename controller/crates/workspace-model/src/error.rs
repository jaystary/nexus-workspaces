//! Typed errors and secret-redacting wrappers for `workspace-model`.
//!
//! Feature: WS4a, WS4b
//!
//! Error handling follows `nexus_v2/REPORT.md` section 3.10: every error is a typed value with a
//! stable machine-readable code and an explicit error class (`Invalid` vs `Unavailable`), and
//! secret values are wrapped so they are never emitted in `Debug`, `Display`, or serialized logs.

use core::fmt;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Classification separating non-retryable input errors from retryable external/port failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ErrorClass {
    /// Input violates a declared schema, syntax, or precondition; callers must not retry blindly.
    Invalid,
    /// An external port or runtime dependency could not answer; callers fail closed and may retry.
    Unavailable,
}

impl ErrorClass {
    /// Stable lowercase identifier for logs and machine-readable responses.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Unavailable => "unavailable",
        }
    }
}

impl fmt::Display for ErrorClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reason a candidate DNS label was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsLabelReason {
    Empty,
    TooLong { max: usize },
    InvalidCharacter,
    InvalidBoundary,
    InvalidLeadingLetter,
}

impl fmt::Display for DnsLabelReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("must not be empty"),
            Self::TooLong { max } => write!(f, "exceeds maximum length of {max} characters"),
            Self::InvalidCharacter => {
                f.write_str("may contain only lowercase ASCII letters, digits, and '-'")
            }
            Self::InvalidBoundary => {
                f.write_str("must start and end with a lowercase ASCII letter or digit")
            }
            Self::InvalidLeadingLetter => {
                f.write_str("must start with a lowercase ASCII letter (RFC 1035 label)")
            }
        }
    }
}

/// Specific violation encountered while reading a strict-YAML declaration (`SPEC.md` D20).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StrictYamlErrorKind {
    Syntax,
    EmptyDocument,
    MultiDocumentForbidden,
    AnchorForbidden,
    AliasForbidden,
    TagForbidden,
    MergeKeyForbidden,
    DuplicateKey,
    NonStringKey,
    AmbiguousScalar,
    UnsupportedNumber,
    NestingLimitExceeded,
    KeyLengthLimitExceeded,
    NodeLimitExceeded,
    SpanBytesLimitExceeded,
}

impl StrictYamlErrorKind {
    /// Stable machine-readable error code for this strict-YAML failure kind.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Syntax => "yaml-syntax-error",
            Self::EmptyDocument => "yaml-empty-document",
            Self::MultiDocumentForbidden => "yaml-multi-document-forbidden",
            Self::AnchorForbidden => "yaml-anchor-forbidden",
            Self::AliasForbidden => "yaml-alias-forbidden",
            Self::TagForbidden => "yaml-tag-forbidden",
            Self::MergeKeyForbidden => "yaml-merge-key-forbidden",
            Self::DuplicateKey => "yaml-duplicate-key",
            Self::NonStringKey => "yaml-non-string-key",
            Self::AmbiguousScalar => "yaml-ambiguous-scalar",
            Self::UnsupportedNumber => "yaml-unsupported-number",
            Self::NestingLimitExceeded => "yaml-nesting-limit-exceeded",
            Self::KeyLengthLimitExceeded => "yaml-key-length-limit-exceeded",
            Self::NodeLimitExceeded => "yaml-node-limit-exceeded",
            Self::SpanBytesLimitExceeded => "yaml-span-bytes-limit-exceeded",
        }
    }
}

/// Unified typed error for `workspace-model`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelError {
    InvalidDnsLabel {
        field: &'static str,
        reason: DnsLabelReason,
    },
    InvalidStreamName {
        reason: DnsLabelReason,
    },
    InvalidOfferServiceName {
        reason: DnsLabelReason,
    },
    InvalidEnumValue {
        field: &'static str,
    },
    StrictYaml {
        kind: StrictYamlErrorKind,
        line: usize,
        column: usize,
        detail: String,
    },
    ConfigInvalid {
        field: &'static str,
        reason: &'static str,
    },
}

impl ModelError {
    /// Stable machine-readable code for logs, reports, and API contracts.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidDnsLabel { .. } => "invalid-dns-label",
            Self::InvalidStreamName { .. } => "invalid-stream-name",
            Self::InvalidOfferServiceName { .. } => "invalid-offer-service-name",
            Self::InvalidEnumValue { .. } => "invalid-enum-value",
            Self::StrictYaml { kind, .. } => kind.code(),
            Self::ConfigInvalid { .. } => "config-invalid",
        }
    }

    /// Error class (`Invalid` for all pure model/parsing validation errors).
    #[must_use]
    pub const fn class(&self) -> ErrorClass {
        ErrorClass::Invalid
    }
}

impl fmt::Display for ModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDnsLabel { field, reason } => {
                write!(f, "invalid DNS label for `{field}`: {reason}")
            }
            Self::InvalidStreamName { reason } => write!(f, "invalid stream name: {reason}"),
            Self::InvalidOfferServiceName { reason } => {
                write!(f, "invalid offer service name: {reason}")
            }
            Self::InvalidEnumValue { field } => {
                write!(f, "invalid enumerated value for `{field}`")
            }
            Self::StrictYaml {
                kind,
                line,
                column,
                detail,
            } => write!(
                f,
                "strict YAML error ({}) at {line}:{column}: {detail}",
                kind.code()
            ),
            Self::ConfigInvalid { field, reason } => {
                write!(f, "invalid configuration field `{field}`: {reason}")
            }
        }
    }
}

impl core::error::Error for ModelError {}

/// Wrapper that prevents secret values from appearing in `Debug`, `Display`, or JSON serialization.
///
/// Callers must invoke [`Redacted::expose`] explicitly when passing a secret to a sink that needs
/// the raw value.
#[derive(Clone, PartialEq, Eq)]
pub struct Redacted<T>(T);

impl<T> Redacted<T> {
    /// Wraps a sensitive value so accidental formatting or serialization redacts it.
    #[must_use]
    pub const fn new(inner: T) -> Self {
        Self(inner)
    }

    /// Explicitly accesses the wrapped sensitive value.
    #[must_use]
    pub const fn expose(&self) -> &T {
        &self.0
    }
}

impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T> Serialize for Redacted<T> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str("[REDACTED]")
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Redacted<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        T::deserialize(deserializer).map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_never_leaks_secret_in_debug_display_or_json() {
        let planted = "planted-secret-token-9f8e7d6c";
        let secret = Redacted::new(planted.to_owned());

        assert_eq!(secret.expose(), planted);
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(serde_json::to_string(&secret).unwrap(), "\"[REDACTED]\"");
        assert!(!format!("{secret:?}").contains(planted));
        assert!(!format!("{secret}").contains(planted));
    }

    #[test]
    fn model_error_codes_and_classes_are_stable() {
        let err = ModelError::InvalidStreamName {
            reason: DnsLabelReason::Empty,
        };
        assert_eq!(err.code(), "invalid-stream-name");
        assert_eq!(err.class(), ErrorClass::Invalid);
    }
}
