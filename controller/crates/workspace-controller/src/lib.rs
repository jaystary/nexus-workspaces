//! Single Rust controller binary and runtime library (`SPEC.md` D9, D11, §14.2).
//!
//! Feature: WS4a, WS5, WS6, WS7, WS8a, WS8b, WS8c, WS-UX-1, WS-COST-6
//!
//! Defines zero custom resources (`W8`), zero hardcoded installation/Factory/Stream names (`W7`),
//! and zero model clients (`AGENTS.md` rule 4).

#![forbid(unsafe_code)]
// shortcut: crate-wide `unexpected_cfgs` allow because rustc rejects item-level `#[allow]` on a
// `#[cfg(kani)]` item itself and `Cargo.toml` is frozen; replace with `[lints.rust] check-cfg = ['cfg(kani)']`
// in `controller/Cargo.toml` once Cargo manifest edits are in scope.
#![allow(
    unexpected_cfgs,
    reason = "Kani verification harnesses are gated behind #[cfg(kani)] without editing Cargo.toml"
)]

pub mod budget;
pub mod check;
pub mod cli;
pub mod connect;
pub mod delivery;
pub mod error;
pub mod gate;
pub mod git;
pub mod identity;
pub mod kernel_transport;
pub mod leader;
pub mod lifecycle;
pub mod logging;
pub mod metering;
pub mod probes;
pub mod quiesce;
pub mod rbac;
pub mod serve;
pub mod telemetry;

#[cfg(kani)]
mod kani_proofs;
