//! Single Rust controller binary and runtime library (`SPEC.md` D9, D11, §14.2).
//!
//! Feature: WS4a, WS6
//!
//! Defines zero custom resources (`W8`), zero hardcoded installation/Factory/Stream names (`W7`),
//! and zero model clients (`AGENTS.md` rule 4).

#![forbid(unsafe_code)]

pub mod check;
pub mod cli;
pub mod error;
pub mod identity;
pub mod leader;
pub mod logging;
pub mod probes;
pub mod serve;
pub mod telemetry;
