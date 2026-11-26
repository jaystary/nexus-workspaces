//! Pure declaration and runtime configuration model for the workspace controller.
//!
//! Feature: WS4a, WS4b, WS-ENT-2, WS-ENT-1, WS-COST-6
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

/// Maximum length of an offered Service name (`SPEC.md` section 4.3).
///
/// `offer-` (6 bytes) plus 57 bytes fills Kubernetes's 63-byte DNS label limit.
pub const MAX_OFFER_SERVICE_NAME_LEN: usize = 57;

/// Maximum length of an application's Service name (`SPEC.md` sections 4.3, 5.9).
///
/// `app-` (4 bytes) plus 59 bytes fills Kubernetes's 63-byte DNS label limit.
pub const MAX_APPLICATION_SERVICE_NAME_LEN: usize = 59;

/// Maximum length of a Factory name (`SPEC.md` section 4.2).
pub const MAX_FACTORY_NAME_LEN: usize = 30;

/// Standard RFC 1123 DNS label maximum length in Kubernetes.
pub const MAX_DNS_LABEL_LEN: usize = 63;

/// Prefix prepended to a Stream name to form its host namespace (`SPEC.md` section 2).
pub const STREAM_NAMESPACE_PREFIX: &str = "stream-";

/// Prefix prepended to a binding adapter name to form its host namespace (`SPEC.md` section 8.5).
pub const ADAPTER_NAMESPACE_PREFIX: &str = "adapter-";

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
