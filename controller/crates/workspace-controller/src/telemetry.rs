//! Direct OpenTelemetry SDK tracing with graceful Mode C degradation (`REPORT.md` §3.10 rule 10).
//!
//! Feature: WS4a
//!
//! Uses `opentelemetry`, `opentelemetry_sdk`, and `opentelemetry-otlp` directly without the
//! `tracing-opentelemetry` bridge. When `OTEL_EXPORTER_OTLP_ENDPOINT` is unset or the collector is
//! unreachable, the controller runs identically without blocking or panicking.

use std::collections::HashMap;
use std::time::Duration;

use opentelemetry::global;
use opentelemetry::trace::{SpanKind, TraceContextExt, Tracer, TracerProvider};
use opentelemetry::{Context, KeyValue};
use opentelemetry_otlp::{Protocol, SpanExporter, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::runtime::Tokio as OtelTokioRuntime;
use opentelemetry_sdk::trace::SdkTracerProvider;
use opentelemetry_sdk::trace::span_processor_with_async_runtime::BatchSpanProcessor;
use workspace_model::config::ControllerConfig;

/// Bounded export timeout for OTLP HTTP requests so an unreachable collector never stalls drain.
const OTLP_EXPORT_TIMEOUT: Duration = Duration::from_secs(3);

/// Bounded shutdown flush timeout during `SIGTERM` graceful drain.
const TELEMETRY_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Lifecycle handle for the direct OpenTelemetry tracer provider.
pub struct TelemetryGuard {
    provider: SdkTracerProvider,
    export_enabled: bool,
}

impl TelemetryGuard {
    /// Initializes direct OpenTelemetry tracing from `config`.
    ///
    /// - When `config.otel_endpoint` is `None`, installs a local non-exporting `SdkTracerProvider`
    ///   (Mode C graceful operation with zero network egress).
    /// - When `config.otel_endpoint` is `Some`, configures an async Tokio OTLP HTTP exporter. If
    ///   exporter setup fails, degrades cleanly to Mode C with a structured warning.
    pub fn init(config: &ControllerConfig) -> Self {
        let mut resource_builder =
            Resource::builder().with_service_name(config.otel_service_name.clone());
        if let Some(ref installation) = config.installation_name {
            resource_builder = resource_builder.with_attribute(KeyValue::new(
                "workspace.installation",
                installation.as_str().to_owned(),
            ));
        }
        let resource = resource_builder.build();

        let (provider, export_enabled) = match config.otel_endpoint.as_deref() {
            None => {
                tracing::info!(
                    event = "telemetry_disabled_mode_c",
                    reason = "otel_endpoint_unset",
                    service_name = %config.otel_service_name,
                );
                let provider = SdkTracerProvider::builder().with_resource(resource).build();
                (provider, false)
            }
            Some(endpoint) => match build_otlp_exporter(endpoint, config) {
                Ok(exporter) => {
                    let processor = BatchSpanProcessor::builder(exporter, OtelTokioRuntime).build();
                    let provider = SdkTracerProvider::builder()
                        .with_resource(resource)
                        .with_span_processor(processor)
                        .build();
                    tracing::info!(
                        event = "telemetry_initialized",
                        service_name = %config.otel_service_name,
                        export_enabled = true,
                    );
                    (provider, true)
                }
                Err(_) => {
                    tracing::warn!(
                        event = "telemetry_degraded_mode_c",
                        error_code = "telemetry-exporter-init-failed",
                        service_name = %config.otel_service_name,
                        export_enabled = false,
                    );
                    let provider = SdkTracerProvider::builder().with_resource(resource).build();
                    (provider, false)
                }
            },
        };

        global::set_tracer_provider(provider.clone());

        Self {
            provider,
            export_enabled,
        }
    }

    /// Returns whether OTLP span export was enabled.
    #[must_use]
    pub const fn export_enabled(&self) -> bool {
        self.export_enabled
    }

    /// Creates a tracer scoped to `workspace-controller` from this provider.
    #[must_use]
    pub fn tracer(&self) -> opentelemetry_sdk::trace::SdkTracer {
        self.provider.tracer("workspace-controller")
    }

    /// Starts an OpenTelemetry span carrying optional `task_id` and `stream` attributes and
    /// executes `f` inside that span's active [`Context`].
    pub fn in_operation_span<F, R>(
        &self,
        operation: &'static str,
        task_id: Option<&str>,
        stream: Option<&str>,
        f: F,
    ) -> R
    where
        F: FnOnce(&Context) -> R,
    {
        let tracer = self.tracer();
        let mut attrs = Vec::with_capacity(2);
        if let Some(task) = task_id {
            attrs.push(KeyValue::new("workspace.task_id", task.to_owned()));
        }
        if let Some(stream_name) = stream {
            attrs.push(KeyValue::new("workspace.stream", stream_name.to_owned()));
        }
        let span = tracer
            .span_builder(operation)
            .with_kind(SpanKind::Internal)
            .with_attributes(attrs)
            .start(&tracer);
        let cx = Context::current_with_span(span);
        let _guard = cx.clone().attach();
        f(&cx)
    }

    /// Flushes and shuts down the tracer provider within a bounded timeout.
    pub async fn shutdown(self) {
        let provider = self.provider;
        let result = tokio::time::timeout(
            TELEMETRY_SHUTDOWN_TIMEOUT,
            tokio::task::spawn_blocking(move || {
                provider.shutdown_with_timeout(TELEMETRY_SHUTDOWN_TIMEOUT)
            }),
        )
        .await;

        match result {
            Ok(Ok(Ok(()))) => {
                tracing::info!(event = "telemetry_shutdown_complete");
            }
            Ok(Ok(Err(_))) => {
                tracing::warn!(
                    event = "telemetry_shutdown_degraded",
                    error_code = "telemetry-shutdown-failed",
                );
            }
            Ok(Err(_)) | Err(_) => {
                tracing::warn!(
                    event = "telemetry_shutdown_timed_out",
                    error_code = "telemetry-shutdown-timeout",
                );
            }
        }
    }
}

fn build_otlp_exporter(
    endpoint: &str,
    config: &ControllerConfig,
) -> Result<SpanExporter, opentelemetry_otlp::ExporterBuildError> {
    let mut builder = SpanExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(endpoint)
        .with_timeout(OTLP_EXPORT_TIMEOUT);

    let headers: HashMap<String, String> = config.otel_headers.expose().iter().cloned().collect();
    if !headers.is_empty() {
        builder = builder.with_headers(headers);
    }

    builder.build()
}
