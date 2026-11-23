# Controller workspace

Cargo workspace for the workspace layer's single Rust controller (`SPEC.md` D9, D11, D20, and section 14).

## Layout

- `crates/workspace-model/`: pure library crate containing typed domain primitives (`StreamName`, `OfferServiceName`, `Lifecycle`, `AccessMode`, `PoolKind`, `RuntimeKind`), typed errors and `Redacted<T>`, the strict-YAML subset reader built on `saphyr-parser` (D20), and the typed `ControllerConfig` loader. Strictly zero Kubernetes, async runtime, or network dependencies.
- `crates/workspace-controller/`: single Rust controller binary (`workspace-controller`) with `check` and `serve` subcommands, structured JSON logging on `stderr`, direct OpenTelemetry SDK tracing with Mode C graceful degradation, HTTP `/healthz` and `/readyz` probes, namespace-scoped `coordination.k8s.io/v1` `Lease` leader election, and bounded `SIGTERM`/`SIGINT` graceful drain.

## Usage

Offline declaration check (zero network):

```sh
workspace-controller check --base <base-dir> --head <head-dir> [--format json|text]
```

In-cluster controller runtime:

```sh
workspace-controller serve [--config <path>]
```

## Configuration

All installation-specific values come from strict-YAML configuration or environment variables (`W7` — no hardcoded installation, Factory, or Stream names):

- `WORKSPACE_CONTROLLER_NAMESPACE` (fallback: `POD_NAMESPACE`): controller namespace for `Lease` leader election (required)
- `WORKSPACE_CONTROLLER_HOLDER_IDENTITY` (fallbacks: `POD_NAME`, `HOSTNAME`): unique replica identity for `Lease` acquisition (required)
- `WORKSPACE_CONTROLLER_LEASE_NAME` (default: `workspace-controller-leader`)
- `WORKSPACE_CONTROLLER_LEASE_DURATION_SECS` (default: `15`, range `3..=300`)
- `WORKSPACE_CONTROLLER_LEASE_RENEW_INTERVAL_SECS` (default: `5`, strictly less than lease duration)
- `WORKSPACE_CONTROLLER_PROBE_ADDR` (default: `0.0.0.0:8081`)
- `WORKSPACE_CONTROLLER_SHUTDOWN_GRACE_SECS` (default: `15`, range `1..=120`)
- `WORKSPACE_CONTROLLER_LOG_LEVEL` (default: `info`; `error`, `warn`, `info`, or `debug`)
- `WORKSPACE_CONTROLLER_INSTALLATION_NAME` (optional DNS label attached as an OTel resource attribute)
- `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` / `OTEL_EXPORTER_OTLP_ENDPOINT` (optional; unset = Mode C without export)
- `OTEL_SERVICE_NAME` (default: `workspace-controller`)
- `OTEL_EXPORTER_OTLP_HEADERS` (optional `k=v,...`, redacted in logs and `Debug`)

## Operating in Mode C

No model or external telemetry collector is required on the operating path (`SPEC.md` section 11):

- When `OTEL_EXPORTER_OTLP_ENDPOINT` is unset, `workspace-controller serve` installs a local non-exporting tracer provider and performs zero telemetry network I/O.
- When an OTLP endpoint is configured but unreachable, exporter failures never block leadership acquisition, `/healthz`/`/readyz` probes, or bounded `SIGTERM` shutdown drain.

## Rules

- Toolchain is pinned in `../rust-toolchain.toml` (`1.99.1`, Rust edition `2024`).
- `unsafe_code` is forbidden across the workspace.
- Outside tests, Clippy denies `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `unreachable`, `exit`, `dbg_macro`, `print_stdout`, `print_stderr`, and `allow_attributes_without_reason`.
- Every external dependency must be pinned with exact `=` syntax and recorded in `../deps.txt`.
- No custom resources (`W8`), no hardcoded installation/Factory/Stream names (`W7`), and no model client crates (`AGENTS.md` rule 4).
