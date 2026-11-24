# Controller workspace

Cargo workspace for the workspace layer's single Rust controller (`SPEC.md` D9, D11, D20, and section 14).

## Layout

- `crates/workspace-model/`: pure library crate containing typed domain primitives (`StreamName`, `OfferServiceName`, `Lifecycle`, `AccessMode`, `PoolKind`, `RuntimeKind`), typed errors and `Redacted<T>`, the strict-YAML subset reader with `SpanMap` coordinates built on `saphyr-parser` (D20), exact integer resource quantities and format validators, the `U18` Kubernetes compatibility matrix, Draft 2020-12 schema-equivalent declaration validators, cross-Stream/PR-diff validation (`WS4b`), and the typed `ControllerConfig` loader. Strictly zero Kubernetes, async runtime, or network dependencies.
- `crates/workspace-controller/`: single Rust controller binary (`workspace-controller`) with `check` and `serve` subcommands, structured JSON logging on `stderr`, direct OpenTelemetry SDK tracing with Mode C graceful degradation, HTTP `/healthz` and `/readyz` probes, namespace-scoped `coordination.k8s.io/v1` `Lease` leader election (clock-skew-safe observed-record algorithm), and bounded `SIGTERM`/`SIGINT` graceful drain.

## Usage

Offline declaration check (zero network; exit `0` valid, `1` declaration findings, `2` CLI/tool error):

```sh
workspace-controller check --base <base-dir> --head <head-dir> [--format json|text] [--u18-matrix <path>] [--host-k8s-minor <X.Y>]
```

In-cluster controller runtime:

```sh
workspace-controller serve [--config <path>]
```

## Configuration

All installation-specific values come from strict-YAML configuration or environment variables (`W7` — no hardcoded installation, Factory, or Stream names):

- `WORKSPACE_CONTROLLER_NAMESPACE` > file `namespace` > `POD_NAMESPACE`: controller namespace for `Lease` leader election (required)
- `WORKSPACE_CONTROLLER_HOLDER_IDENTITY` > `POD_NAME` > file `holderIdentity` > `HOSTNAME`: unique replica identity for `Lease` acquisition (required)
- `WORKSPACE_CONTROLLER_LEASE_NAME` (default: `workspace-controller-leader`)
- `WORKSPACE_CONTROLLER_LEASE_DURATION_SECS` (default: `15`, range `3..=300`)
- `WORKSPACE_CONTROLLER_LEASE_RENEW_INTERVAL_SECS` (default: `5`, must leave `>= 2s` margin before lease duration)
- `WORKSPACE_CONTROLLER_PROBE_ADDR` (default: `0.0.0.0:8081`; supports IPv4 or IPv6 `SocketAddr`)
- `WORKSPACE_CONTROLLER_SHUTDOWN_GRACE_SECS` (default: `15`, range `1..=120`)
- `WORKSPACE_CONTROLLER_LOG_LEVEL` (default: `info`; `error`, `warn`, `info`, or `debug`; `RUST_LOG` is intentionally ignored to enforce the four-level policy)
- `WORKSPACE_CONTROLLER_INSTALLATION_NAME` (optional DNS label attached as an OTel resource attribute)
- `WORKSPACE_CONTROLLER_WEBHOOK_HMAC_SECRET` (optional redacted secret placeholder for inbound webhook verification)
- `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` (used verbatim) / `OTEL_EXPORTER_OTLP_ENDPOINT` (base `http://` URL; `/v1/traces` appended automatically; unset = Mode C without export)
- `OTEL_SERVICE_NAME` (default: `workspace-controller`)
- `OTEL_EXPORTER_OTLP_HEADERS` (optional W3C baggage `k=v,...` with percent-decoding, redacted in logs and `Debug`)

## Probes and Leader Election

- `GET /healthz`: returns `200 OK` while the controller process is alive (`503` after drain completes).
- `GET /readyz`: returns `200 OK` with `{"status":"ready","leader":true|false}` once connected to the Kubernetes API server (decoupled from leadership so `RollingUpdate` Deployments do not deadlock), and `503 Service Unavailable` during startup, API/RBAC failures, or `SIGTERM` drain.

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
