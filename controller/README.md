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
- `WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE`, `WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE`, `WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE`, `WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID`, `WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID` (required whenever any kernel subsystem is enabled; kernel Client API connections strictly enforce TLS 1.3 SPIFFE X.509-SVID mTLS over `https://` with zero `Authorization` header, and retired pre-`N51a` Bearer env vars `WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE`, `WORKSPACE_CONTROLLER_KERNEL_BEARER_TOKEN_FILE`, `WORKSPACE_CONTROLLER_KERNEL_CA_BUNDLE_FILE`, and `WORKSPACE_CONTROLLER_KERNEL_CALLER_SUBJECT` are refused fail-closed at startup in both kernel and standalone modes)
- `WORKSPACE_CONTROLLER_KERNEL_KEY_LIST_FILE` (mandatory whenever kernel `POST /v1/gate` is enabled; JSON Cell `KeyList` validated strictly against weak/small-order Ed25519 keys via `ed25519-dalek`; receipt `key` binding automatically uses `WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID`)

## Probes, Metrics, TLS, and Leader Election

- `GET /healthz`: returns `200 OK` while the controller process is alive (`503` after drain completes).
- `GET /readyz`: returns `200 OK` with `{"status":"ready","leader":true|false}` once connected to the Kubernetes API server and free of persistent metering `401`/`403` authentication or authorization configuration errors (decoupled from leadership so `RollingUpdate` Deployments do not deadlock), and `503 Service Unavailable` during startup, API/RBAC failures, `SIGTERM` drain, or active leader metering `401`/`403` credential/right errors (`{"status":"not-ready","leader":...,"reason":"metering-auth-config-error"}`).
  - **Service routing note:** `/readyz` gates Kubernetes Service endpoint membership for the Pod. If a single Kubernetes `Service` selects on this Pod for both readiness and inbound Git Gate webhook delivery, a metering `401`/`403` configuration error on the leader removes that Pod from Service endpoints (stopping webhook delivery to it) until the credential or kernel right is fixed (any non-`401`/non-`403` HTTP kernel response clears readiness) or leadership steps down to a standby replica. Run at least two replicas so standby pods keep serving webhooks, or expose the webhook listener behind a dedicated health check if webhook traffic must stay isolated from leader metering readiness.
- `GET /metrics`: exposes Prometheus text exposition metrics including `workspace_metering_auth_config_error_total` (counter for persistent `401`/`403` metering errors), `workspace_metering_auth_config_healthy` (gauge `1` healthy / `0` degraded), and `workspace_metering_invalid_response_total` (counter for malformed HTTP `200` metering kernel responses kept buffered without stalling later hours).
- **TLS protocol versions:** kernel SPIFFE X.509-SVID mTLS connections strictly enforce TLS 1.3 only (`rustls` + `aws-lc-rs`, zero `ring`). External HTTPS clients to Forgejo (`git.apiUrl`) and Keycloak/OIDC use `rustls` safe default protocol versions (TLS 1.3 and TLS 1.2) so servers offering TLS 1.2 remain compatible.

## Metering Replay and Restart Semantics

- Completed UTC hours are booked under deterministic single-segment idempotency key `host-usage.<factory>.<stream>.<YYYY-MM-DDTHH>Z` (`POST /v1/usage-append`; no `/`, matching `nexus_v2` `kernel-core` segment rules).
- Only explicit payload rejections (`400 usage-kind-unknown`, `400 node-request-invalid`) and real key conflicts (`400` or `409` `journal-key-conflict-digest`) drop a bucket; transient outages, unrecognized `400`/`409` codes (`node-call-unknown`, `journal-stale`, `usage-overflow`, opaque `409`), malformed `200` bodies or receipt-key mismatches (which increment `workspace_metering_invalid_response_total` without tripping the pass circuit for later hours), `3xx`/`404`/`5xx`, and all `401`/`403` refusals keep the bucket buffered for retry. Persistent `401` codes (anything other than transient `*-expired` / `*-early` rotation codes) and all `403` refusals (`usage-denied`, `stream-denied`, etc.) immediately increment `workspace_metering_auth_config_error_total` and degrade `/readyz` to `503` until any subsequent non-`401`/non-`403` HTTP kernel reply arrives or leadership steps down to standby.
- **Restart conflict semantics:** if a controller restart recomputes a different `used` total for an already-committed UTC hour (or reuses a key under another Factory/Stream), `kernel-node` refuses the conflicting write with `400` or `409` `journal-key-conflict-digest` and the controller logs the conflict and drops the conflicting retry so the first committed value in the journal stands.

## Live Kernel Binary Verification

`make pre-ci` stays strictly offline (CI runners have no private `nexus_v2` repository clone). To verify ALL five controller kernel calls (`POST /v1/gate` via `#140` forge facts, `POST /v1/usage-append` `#138`, `POST /v1/stream-open`, `/v1/stream-quiesce`, `/v1/stream-resume` `#139`) end-to-end over real TLS 1.3 SPIFFE X.509-SVID mTLS (`#137`) against the handed-over `nexus_v2` release binaries pinned in `fixtures/kernel-contract/kernel-pin.json` (auto-discovered at `/opt/nexus-kernel/<pinned_commit>/`, or overridden via `KERNEL_HANDOVER_DIR` / `NEXUS_LIVE_*`) and verify all binary and upstream `openapi.json` SHA-256 digests fail-closed:

```sh
# Uses /opt/nexus-kernel/<pinned_commit>/ automatically when present:
make verify-kernel-live

# Or point to an explicit handover directory:
KERNEL_HANDOVER_DIR=/opt/nexus-kernel/<commit> make verify-kernel-live
```

For full dual-plane (Standalone + Kernel-Integrated) k3s + vCluster verification, run `make e2e-sandbox` (see `../harness/README.md` for workflow `e2e-*` namespace prefix enforcement vs manual build-server slot namespaces `E2E_NAMESPACE=agentN`).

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
