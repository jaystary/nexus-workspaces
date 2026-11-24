//! Bootstrap crate proving the Rust workspace toolchain, lints, tests, and dependency checks.
//!
//! Feature: WS0b

use core::fmt;

/// Schema version shared by workspace layer declarations (`SPEC.md` section 4.1).
pub const WORKSPACE_SCHEMA_VERSION: &str = "workspaces/v1";

/// Maximum length of a Stream name so `stream-<name>` fits within Kubernetes' 63-character
/// DNS label limit (`SPEC.md` section 4.3).
pub const MAX_STREAM_NAME_LEN: usize = 56;

/// Prefix prepended to a Stream name to form its host namespace (`SPEC.md` section 2).
pub const STREAM_NAMESPACE_PREFIX: &str = "stream-";

/// Reason a candidate Stream name is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidStreamName {
    Empty,
    TooLong,
    InvalidCharacter,
    InvalidBoundary,
}

impl fmt::Display for InvalidStreamName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("stream name must not be empty"),
            Self::TooLong => write!(f, "stream name exceeds {MAX_STREAM_NAME_LEN} characters"),
            Self::InvalidCharacter => {
                f.write_str("stream name may contain only lowercase ASCII letters, digits, and '-'")
            }
            Self::InvalidBoundary => {
                f.write_str("stream name must start and end with a lowercase ASCII letter or digit")
            }
        }
    }
}

impl core::error::Error for InvalidStreamName {}

/// Validates a Stream name against the DNS-label rules of `SPEC.md` section 4.3.
pub fn validate_stream_name(name: &str) -> Result<(), InvalidStreamName> {
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return Err(InvalidStreamName::Empty);
    }
    if bytes.len() > MAX_STREAM_NAME_LEN {
        return Err(InvalidStreamName::TooLong);
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(InvalidStreamName::InvalidCharacter);
    }
    let first_ok = bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let last_ok = bytes
        .last()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if !(first_ok && last_ok) {
        return Err(InvalidStreamName::InvalidBoundary);
    }
    Ok(())
}

/// Formats the host namespace name (`stream-<name>`) for a validated Stream name.
pub fn stream_namespace(name: &str) -> Result<String, InvalidStreamName> {
    validate_stream_name(name)?;
    let mut namespace = String::with_capacity(STREAM_NAMESPACE_PREFIX.len() + name.len());
    namespace.push_str(STREAM_NAMESPACE_PREFIX);
    namespace.push_str(name);
    Ok(namespace)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_stream_names_and_formats_namespace() {
        assert_eq!(WORKSPACE_SCHEMA_VERSION, "workspaces/v1");
        assert_eq!(stream_namespace("alpha").unwrap(), "stream-alpha");
        assert_eq!(stream_namespace("a1-b2").unwrap(), "stream-a1-b2");
        let max_len = "a".repeat(MAX_STREAM_NAME_LEN);
        let ns = stream_namespace(&max_len).unwrap();
        assert_eq!(ns.len(), 63);
        assert_eq!(ns, format!("stream-{max_len}"));
    }

    #[test]
    fn rejects_invalid_stream_names() {
        assert_eq!(validate_stream_name(""), Err(InvalidStreamName::Empty));
        let too_long = "a".repeat(MAX_STREAM_NAME_LEN + 1);
        assert_eq!(
            validate_stream_name(&too_long),
            Err(InvalidStreamName::TooLong)
        );
        assert_eq!(
            validate_stream_name("Upper"),
            Err(InvalidStreamName::InvalidCharacter)
        );
        assert_eq!(
            validate_stream_name("bad_name"),
            Err(InvalidStreamName::InvalidCharacter)
        );
        assert_eq!(
            validate_stream_name("-leading"),
            Err(InvalidStreamName::InvalidBoundary)
        );
        assert_eq!(
            validate_stream_name("trailing-"),
            Err(InvalidStreamName::InvalidBoundary)
        );
    }
}
