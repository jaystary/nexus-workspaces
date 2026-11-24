//! Typed domain primitives for workspace declarations (`SPEC.md` sections 4.2 and 4.3).
//!
//! Feature: WS4a, WS4b

use core::fmt;
use core::str::FromStr;
use serde::{Deserialize, Deserializer, Serialize, de};

use crate::error::{DnsLabelReason, ModelError};
use crate::{
    COREDNS_SERVICE_PREFIX, MAX_DNS_LABEL_LEN, MAX_OFFER_SERVICE_NAME_LEN, MAX_STREAM_NAME_LEN,
    OFFER_SERVICE_PREFIX, STANDING_TASK_PREFIX, STREAM_NAMESPACE_PREFIX, VCLUSTER_RELEASE_PREFIX,
};

/// Validates a lowercase RFC 1123 DNS label bounded by `max_len` bytes.
pub fn validate_dns_label(value: &str, max_len: usize) -> Result<(), DnsLabelReason> {
    let bytes = value.as_bytes();
    if bytes.is_empty() {
        return Err(DnsLabelReason::Empty);
    }
    if bytes.len() > max_len {
        return Err(DnsLabelReason::TooLong { max: max_len });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(DnsLabelReason::InvalidCharacter);
    }
    let first_ok = bytes
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let last_ok = bytes
        .last()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if !(first_ok && last_ok) {
        return Err(DnsLabelReason::InvalidBoundary);
    }
    Ok(())
}

/// Validates a lowercase RFC 1035 DNS label (must start with `[a-z]`) bounded by `max_len` bytes.
pub fn validate_rfc1035_label(value: &str, max_len: usize) -> Result<(), DnsLabelReason> {
    validate_dns_label(value, max_len)?;
    if !value.as_bytes().first().is_some_and(u8::is_ascii_lowercase) {
        return Err(DnsLabelReason::InvalidLeadingLetter);
    }
    Ok(())
}

/// Validated lowercase RFC 1123 DNS label (1..=63 characters).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct DnsLabel(String);

impl DnsLabel {
    /// Parses a standard Kubernetes DNS label (1..=63 lowercase alphanumeric or `-`).
    pub fn parse(value: &str, field: &'static str) -> Result<Self, ModelError> {
        validate_dns_label(value, MAX_DNS_LABEL_LEN)
            .map_err(|reason| ModelError::InvalidDnsLabel { field, reason })?;
        Ok(Self(value.to_owned()))
    }

    /// Borrows the validated label string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DnsLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for DnsLabel {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw, "dnsLabel").map_err(de::Error::custom)
    }
}

/// Validated Stream name (RFC 1035 label of 1..=35 characters, `SPEC.md` section 4.3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct StreamName(String);

impl StreamName {
    /// Parses a Stream name enforcing the 1..=35 character RFC 1035 label rule.
    pub fn parse(value: &str) -> Result<Self, ModelError> {
        validate_rfc1035_label(value, MAX_STREAM_NAME_LEN)
            .map_err(|reason| ModelError::InvalidStreamName { reason })?;
        Ok(Self(value.to_owned()))
    }

    /// Borrows the validated Stream name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the Stream's host namespace (`stream-<name>`).
    #[must_use]
    pub fn namespace(&self) -> String {
        let mut out = String::with_capacity(STREAM_NAMESPACE_PREFIX.len() + self.0.len());
        out.push_str(STREAM_NAMESPACE_PREFIX);
        out.push_str(&self.0);
        out
    }

    /// Returns the Stream's vCluster Helm release / StatefulSet name (`vc-<name>`).
    #[must_use]
    pub fn vcluster_release(&self) -> String {
        let mut out = String::with_capacity(VCLUSTER_RELEASE_PREFIX.len() + self.0.len());
        out.push_str(VCLUSTER_RELEASE_PREFIX);
        out.push_str(&self.0);
        out
    }

    /// Returns the host-side CoreDNS Service name (`kube-dns-x-kube-system-x-vc-<name>`).
    #[must_use]
    pub fn coredns_service(&self) -> String {
        let mut out = String::with_capacity(COREDNS_SERVICE_PREFIX.len() + self.0.len());
        out.push_str(COREDNS_SERVICE_PREFIX);
        out.push_str(&self.0);
        out
    }

    /// Returns the Stream's standing kernel Task identifier (`betrieb/<name>`).
    #[must_use]
    pub fn standing_task(&self) -> String {
        let mut out = String::with_capacity(STANDING_TASK_PREFIX.len() + self.0.len());
        out.push_str(STANDING_TASK_PREFIX);
        out.push_str(&self.0);
        out
    }
}

impl fmt::Display for StreamName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for StreamName {
    type Err = ModelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for StreamName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(de::Error::custom)
    }
}

/// Validated offered Service name (RFC 1035 label of 1..=57 characters, `SPEC.md` section 4.3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct OfferServiceName(String);

impl OfferServiceName {
    /// Parses an offered Service name enforcing the 1..=57 character RFC 1035 label rule.
    pub fn parse(value: &str) -> Result<Self, ModelError> {
        validate_rfc1035_label(value, MAX_OFFER_SERVICE_NAME_LEN)
            .map_err(|reason| ModelError::InvalidOfferServiceName { reason })?;
        Ok(Self(value.to_owned()))
    }

    /// Borrows the validated Service name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the host Service name (`offer-<service>`).
    #[must_use]
    pub fn host_service_name(&self) -> String {
        let mut out = String::with_capacity(OFFER_SERVICE_PREFIX.len() + self.0.len());
        out.push_str(OFFER_SERVICE_PREFIX);
        out.push_str(&self.0);
        out
    }
}

impl fmt::Display for OfferServiceName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for OfferServiceName {
    type Err = ModelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for OfferServiceName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(de::Error::custom)
    }
}

/// Declared lifecycle state of a Stream (`SPEC.md` sections 4.3 and 4.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lifecycle {
    Active,
    Draining,
    Sleeping,
    Detached,
}

impl Lifecycle {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Draining => "draining",
            Self::Sleeping => "sleeping",
            Self::Detached => "detached",
        }
    }
}

impl fmt::Display for Lifecycle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Lifecycle {
    type Err = ModelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "active" => Ok(Self::Active),
            "draining" => Ok(Self::Draining),
            "sleeping" => Ok(Self::Sleeping),
            "detached" => Ok(Self::Detached),
            _ => Err(ModelError::InvalidEnumValue { field: "lifecycle" }),
        }
    }
}

/// Member access role inside a Stream's virtual cluster (`SPEC.md` D13, section 4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessMode {
    Gitops,
    Admin,
}

impl AccessMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gitops => "gitops",
            Self::Admin => "admin",
        }
    }
}

impl fmt::Display for AccessMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AccessMode {
    type Err = ModelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "gitops" => Ok(Self::Gitops),
            "admin" => Ok(Self::Admin),
            _ => Err(ModelError::InvalidEnumValue { field: "access" }),
        }
    }
}

/// Node placement pool axis of a Stream (`SPEC.md` D15, sections 4.3 and 5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PoolKind {
    Shared,
    Own,
}

impl PoolKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::Own => "own",
        }
    }
}

impl fmt::Display for PoolKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PoolKind {
    type Err = ModelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "shared" => Ok(Self::Shared),
            "own" => Ok(Self::Own),
            _ => Err(ModelError::InvalidEnumValue { field: "pool" }),
        }
    }
}

/// Workload runtime axis of a Stream (`SPEC.md` D15, sections 4.3 and 5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeKind {
    Default,
    Sandboxed,
}

impl RuntimeKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Sandboxed => "sandboxed",
        }
    }
}

impl fmt::Display for RuntimeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RuntimeKind {
    type Err = ModelError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "default" => Ok(Self::Default),
            "sandboxed" => Ok(Self::Sandboxed),
            _ => Err(ModelError::InvalidEnumValue { field: "runtime" }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_name_enforces_35_char_spec_v3_limit_and_derived_names() {
        let max_name = "a".repeat(MAX_STREAM_NAME_LEN);
        let parsed = StreamName::parse(&max_name).unwrap();
        assert_eq!(parsed.namespace().len(), 42);
        assert_eq!(parsed.vcluster_release().len(), 38);
        assert_eq!(parsed.coredns_service().len(), 63);
        assert_eq!(parsed.standing_task(), format!("betrieb/{max_name}"));

        let too_long = "a".repeat(MAX_STREAM_NAME_LEN + 1);
        assert_eq!(
            StreamName::parse(&too_long),
            Err(ModelError::InvalidStreamName {
                reason: DnsLabelReason::TooLong {
                    max: MAX_STREAM_NAME_LEN
                }
            })
        );
        assert_eq!(
            StreamName::parse(""),
            Err(ModelError::InvalidStreamName {
                reason: DnsLabelReason::Empty
            })
        );
        assert_eq!(
            StreamName::parse("Upper"),
            Err(ModelError::InvalidStreamName {
                reason: DnsLabelReason::InvalidCharacter
            })
        );
        assert_eq!(
            StreamName::parse("-leading"),
            Err(ModelError::InvalidStreamName {
                reason: DnsLabelReason::InvalidBoundary
            })
        );
        assert_eq!(
            StreamName::parse("trailing-"),
            Err(ModelError::InvalidStreamName {
                reason: DnsLabelReason::InvalidBoundary
            })
        );
        assert_eq!(
            StreamName::parse("1stream"),
            Err(ModelError::InvalidStreamName {
                reason: DnsLabelReason::InvalidLeadingLetter
            })
        );
        // Dots are explicitly excluded by RFC 1123/1035 DNS-label rules so dot-delimited
        // single-segment kernel usage keys (`host-usage.<factory>.<stream>.<hour>Z`) stay unambiguous.
        assert_eq!(
            StreamName::parse("a.b"),
            Err(ModelError::InvalidStreamName {
                reason: DnsLabelReason::InvalidCharacter
            })
        );
        assert_eq!(
            validate_dns_label("fac.a", 30),
            Err(DnsLabelReason::InvalidCharacter)
        );
    }

    #[test]
    fn offer_service_name_enforces_57_char_limit() {
        let max_svc = "s".repeat(MAX_OFFER_SERVICE_NAME_LEN);
        let parsed = OfferServiceName::parse(&max_svc).unwrap();
        assert_eq!(parsed.host_service_name().len(), 63);

        let too_long = "s".repeat(MAX_OFFER_SERVICE_NAME_LEN + 1);
        assert_eq!(
            OfferServiceName::parse(&too_long),
            Err(ModelError::InvalidOfferServiceName {
                reason: DnsLabelReason::TooLong {
                    max: MAX_OFFER_SERVICE_NAME_LEN
                }
            })
        );
        assert_eq!(
            OfferServiceName::parse("9svc"),
            Err(ModelError::InvalidOfferServiceName {
                reason: DnsLabelReason::InvalidLeadingLetter
            })
        );
    }

    #[test]
    fn domain_enums_round_trip_serde_and_from_str() {
        assert_eq!("active".parse::<Lifecycle>().unwrap(), Lifecycle::Active);
        assert_eq!(
            "draining".parse::<Lifecycle>().unwrap(),
            Lifecycle::Draining
        );
        assert_eq!(
            "sleeping".parse::<Lifecycle>().unwrap(),
            Lifecycle::Sleeping
        );
        assert_eq!(
            "detached".parse::<Lifecycle>().unwrap(),
            Lifecycle::Detached
        );
        assert!("deleted".parse::<Lifecycle>().is_err());

        assert_eq!("gitops".parse::<AccessMode>().unwrap(), AccessMode::Gitops);
        assert_eq!("admin".parse::<AccessMode>().unwrap(), AccessMode::Admin);
        assert!("viewer".parse::<AccessMode>().is_err());

        assert_eq!("shared".parse::<PoolKind>().unwrap(), PoolKind::Shared);
        assert_eq!("own".parse::<PoolKind>().unwrap(), PoolKind::Own);
        assert!("dedicated".parse::<PoolKind>().is_err());

        assert_eq!(
            "default".parse::<RuntimeKind>().unwrap(),
            RuntimeKind::Default
        );
        assert_eq!(
            "sandboxed".parse::<RuntimeKind>().unwrap(),
            RuntimeKind::Sandboxed
        );
        assert!("privileged".parse::<RuntimeKind>().is_err());
    }
}
