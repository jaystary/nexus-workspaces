//! Structured JSON logging on `stderr` via `tracing-subscriber` (`REPORT.md` §3.10 rules 8–10).
//!
//! Feature: WS4a

use std::io;

use opentelemetry::trace::TraceContextExt;
use tracing::Subscriber;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use workspace_model::config::LogLevel;

/// Returns the active OpenTelemetry trace id as a 32-hex string, or `""` when no span is active.
#[must_use]
pub fn active_trace_id() -> String {
    let cx = opentelemetry::Context::current();
    let span_ref = cx.span();
    let sc = span_ref.span_context();
    if sc.is_valid() {
        sc.trace_id().to_string()
    } else {
        String::new()
    }
}

/// Returns the active OpenTelemetry span id as a 16-hex string, or `""` when no span is active.
#[must_use]
pub fn active_span_id() -> String {
    let cx = opentelemetry::Context::current();
    let span_ref = cx.span();
    let sc = span_ref.span_context();
    if sc.is_valid() {
        sc.span_id().to_string()
    } else {
        String::new()
    }
}

/// Builds a structured JSON `tracing` subscriber writing one JSON object per line to `writer`.
///
/// Enforces the four-level policy (`error`, `warn`, `info`, `debug`) directly from [`LogLevel`]
/// without reading `RUST_LOG`, preventing uncontrolled `trace` output from third-party libraries.
pub fn build_json_subscriber<W>(level: LogLevel, writer: W) -> impl Subscriber + Send + Sync
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    let filter = EnvFilter::new(level.as_str());

    let json_layer = tracing_subscriber::fmt::layer()
        .json()
        .with_writer(writer)
        .with_target(true)
        .with_level(true)
        .with_current_span(false)
        .with_span_list(false)
        .flatten_event(true);

    tracing_subscriber::registry().with(filter).with(json_layer)
}

/// Initializes the global structured JSON logger on standard error.
///
/// Safe to call multiple times: if a global subscriber is already installed, the call is a no-op.
pub fn init_stderr_json_logging(level: LogLevel) {
    let subscriber = build_json_subscriber(level, io::stderr);
    let _ = tracing::subscriber::set_global_default(subscriber);
}
