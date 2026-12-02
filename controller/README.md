# Controller workspace

Cargo workspace for the workspace layer's single Rust controller (`SPEC.md` D9, D11, D20, and section 14).

## Layout

- `crates/workspace-model/`: pure library crate containing typed domain primitives (`StreamName`, `OfferServiceName`, `Lifecycle`, `AccessMode`, `PoolKind`, `RuntimeKind`), typed errors and `Redacted<T>`, the strict-YAML subset reader with `SpanMap` coordinates built on `saphyr-parser` (D20; 4 MiB node/span budget scoped to `kernel/enterprise.generated.yaml`), exact integer resource quantities and format validators, the `U18` Kubernetes compatibility matrix, Draft 2020-12 schema-equivalent declaration validators (including N63a bitemporal `accounts[].units[]` windows, reserved `forgejo`/`realm-management` stream role rejection under `W15`, and optional `adapter.catalogBundleConfigMap.key`), cross-Stream/PR-diff validation (`WS4b`), and the typed `ControllerConfig` loader. Strictly zero Kubernetes, async runtime, or network dependencies.
- `crates/workspace-controller/`: single Rust controller binary (`workspace-controller`) with `check` and `serve` subcommands, structured JSON logging on `stderr`, direct OpenTelemetry SDK tracing with Mode C graceful degradation, HTTP `/healthz` and `/readyz` probes, namespace-scoped `coordination.k8s.io/v1` `Lease` leader election (clock-skew-safe observed-record algorithm), OIDC client reconciliation (unified Web + MCP `oidc-group-membership-mapper` with `full.path=true`, `preferred_username` protocol mapper on `stream-<name>-apps`), additive canonical `/{factory}/{stream}/{role}` Keycloak Realm Group reconciliation under existing base-owned `/{factory}/{stream}` parents (`identity::groups`, active when `identity.groupScheme` is `/{factory}/{stream}/{role}`, reading strictly each non-detached Stream namespace's `<labelPrefix>/application-roles-json` when apps/MCP are declared and optional `<labelPrefix>/terminal-json` when terminals are declared under Keycloak 26.8.2 FGAP v2 with zero `enterprise.yaml` reads and client-side refusal of `forgejo`, `realm-management`, and platform roles `admin`/`gitops`/`lead`), and bounded `SIGTERM`/`SIGINT` graceful drain.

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
- `WORKSPACE_CONTROLLER_IDENTITY_RECONCILE_GROUPS` (default: `true`; toggles additive reconciliation of non-platform canonical `/{factory}/{stream}/{role}` Keycloak Realm Groups under existing base-owned `/{factory}/{stream}` parents from non-detached Stream namespace role annotations — `<labelPrefix>/application-roles-json` when apps/MCP are declared and `<labelPrefix>/terminal-json` when terminals are declared — under Keycloak 26.8.2 FGAP v2 without reading `enterprise.yaml`; skipped with a warning unless `identity.groupScheme` is exactly `/{factory}/{stream}/{role}`, and group errors or malformed role annotations stay non-blocking to vCluster JWKS rotation)
- `WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE`, `WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE`, `WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE`, `WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID`, `WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID` (required whenever any kernel subsystem is enabled; kernel Client API connections strictly enforce TLS 1.3 SPIFFE X.509-SVID mTLS over `https://` with zero `Authorization` header, and retired pre-`N51a` Bearer env vars `WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE`, `WORKSPACE_CONTROLLER_KERNEL_BEARER_TOKEN_FILE`, `WORKSPACE_CONTROLLER_KERNEL_CA_BUNDLE_FILE`, and `WORKSPACE_CONTROLLER_KERNEL_CALLER_SUBJECT` are refused fail-closed at startup in both kernel and standalone modes)
- `WORKSPACE_CONTROLLER_KERNEL_KEY_LIST_FILE` (mandatory whenever kernel `POST /v1/gate` is enabled; JSON Cell `KeyList` validated strictly against weak/small-order Ed25519 keys via `ed25519-dalek`; receipt `key` binding automatically uses `WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID`)

## Probes, Metrics, TLS, and Leader Election

- `GET /healthz`: returns `200 OK` while the controller process is alive (`503` after drain completes).
- `GET /readyz`: returns `200 OK` with `{"status":"ready","leader":true|false}` once connected to the Kubernetes API server and free of persistent metering `401`/`403` authentication or authorization configuration errors (decoupled from leadership so `RollingUpdate` Deployments do not deadlock), and `503 Service Unavailable` during startup, API/RBAC failures, `SIGTERM` drain, or active leader metering `401`/`403` credential/right errors (`{"status":"not-ready","leader":...,"reason":"metering-auth-config-error"}`).
  - **Service routing note:** `/readyz` gates Kubernetes Service endpoint membership for the Pod. If a single Kubernetes `Service` selects on this Pod for both readiness and inbound Git Gate webhook delivery, a metering `401`/`403` configuration error on the leader removes that Pod from Service endpoints (stopping webhook delivery to it) until the credential or kernel right is fixed (any non-`401`/non-`403` HTTP kernel response clears readiness) or leadership steps down to a standby replica. Run at least two replicas so standby pods keep serving webhooks, or expose the webhook listener behind a dedicated health check if webhook traffic must stay isolated from leader metering readiness.
- `GET /metrics`: exposes Prometheus text exposition metrics including `workspace_metering_auth_config_error_total` (counter for persistent `401`/`403` metering errors), `workspace_metering_auth_config_healthy` (gauge `1` healthy / `0` degraded), and `workspace_metering_invalid_response_total` (counter for malformed HTTP `200` metering kernel responses kept buffered without stalling later hours).
- **TLS protocol versions:** kernel SPIFFE X.509-SVID mTLS connections strictly enforce TLS 1.3 only (`rustls` + `aws-lc-rs`, zero `ring`). External HTTPS clients to Forgejo (`git.apiUrl`) and Keycloak/OIDC use `rustls` safe default protocol versions (TLS 1.3 and TLS 1.2) so servers offering TLS 1.2 remain compatible.

## Metering Replay and Restart Semantics

- Completed UTC hours are booked under deterministic single-segment idempotency key `host-usage.<factory>.<stream>.<YYYY-MM-DDTHH>Z` (`POST /v1/usage-append`; no `/`, matching `nexus_v2` `kernel-core` segment rules) in the exact canonical integer units emitted by `metering/metrics.rs` and enforced across schema, `check`, `charts/installation`, and `serve`: `cpu.unit = "mcpu-s"` (millicore-seconds), `memory.unit = "mib-s"` (MiB-seconds), `storage.unit = "gib-h"` (GiB-hours), and `ownNode.unit = "node-s"` (active own-pool node-seconds).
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

## Container Image and Helm Deployment

`controller/Containerfile` builds a reproducible non-root distroless OCI image for `workspace-controller` (`SPEC.md` §5.6, `WS-INST-1`):

- **Base images (digest-pinned and recorded in `../deps.txt`):**
  - Builder: `rust:1.99.1-slim-trixie@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7` (matches `../rust-toolchain.toml`; `aws-lc-sys 0.47.0` compiles via its static `CcBuilder` using the image's bundled C toolchain with zero `apt-get` calls or extra packages).
  - Runtime: `gcr.io/distroless/cc-debian13:nonroot@sha256:cb87acc574abe719b6e5c547384defa2f7b1f24af9605d3f618cf852495d8be2` (Debian 13 glibc + libgcc, no shell, no package manager).
- **Runtime hardening:** `USER 65532:65532`, read-only root filesystem, `ENTRYPOINT ["/usr/local/bin/workspace-controller"]`, `CMD ["serve"]`.
- **Reproducible local/build-host archive (outside offline `make pre-ci`):**

```sh
make controller-image   # Docker BuildKit OCI archive with SOURCE_DATE_EPOCH + rewrite-timestamp=true
```

`charts/installation` deploys `workspace-controller` in `installation.controller.namespace` with `replicas: 2` (active/standby Lease leader election + `PodDisruptionBudget` `minAvailable: 1`), `restricted` Pod/Container security context, `ClusterIP` `Service` (`webhook` port `8080`, `metrics`/`probes` port `8081`), least-privilege RBAC (`SPEC.md` §5.6 items 2–4: zero `cluster-admin`, zero wildcards, zero cluster-wide Secret access, write-only delivery Secrets bounded by VAP; paired with per-Stream namespace-scoped `Role`/`RoleBinding` `workspace-controller` in `charts/boundary` under `SPEC.md` §5.6 item 1 granting `secrets` `get`/`watch` strictly on `resourceNames: ["vc-<name>-access"]`, `pods` `get`/`list`/`watch`/`delete`, and `persistentvolumeclaims` `get`/`list`/`watch` across standalone and kernel-integrated Streams), and default-deny + strictly explicit-peer `NetworkPolicy` / `CiliumNetworkPolicy` (never emitting default-open ingress rules; populate `controller.networkPolicy.webhookIngressFrom` to admit inbound Git webhooks and `metricsIngressFrom` for extra Prometheus scrapers; DNS egress lives exclusively in `CiliumNetworkPolicy` L7 DNS inspection). Chart rendering fails closed if `controller.image.digest` (or `controller.spire.helperImage.digest` in kernel `spiffe-helper` mode) is empty, all-zero, or does not match `^sha256:[0-9a-f]{64}$`.

- **Standalone mode (`installation.core` absent):** mounts only the read-only `installation.controller.webhookSecretName` Secret (`/var/run/nexus/webhook-secrets`) and projected OIDC ServiceAccount token (`/var/run/secrets/tokens/controller-jwt`, `audience: <installation.identity.issuer>`, `expirationSeconds: 600` in `600..=900`). Zero `WORKSPACE_CONTROLLER_KERNEL_*`, `WORKSPACE_CONTROLLER_SPIFFE_*`, `WORKSPACE_CONTROLLER_METRICS_*`, `WORKSPACE_CONTROLLER_USAGE_KINDS_JSON`, or `OTEL_EXPORTER_OTLP_ENDPOINT` environment variables, zero `spiffe-helper` sidecar or ConfigMap, zero SPIRE CSI or Cell key-list mounts, zero `ClusterSPIFFEID`, zero `spire.spiffe.io` RBAC rules, and zero `core.*` NetworkPolicy rules are rendered; standalone detached-prune inspection skips `spire.spiffe.io/v1alpha1 ClusterSPIFFEID` queries to match standalone RBAC.
- **Kernel-integrated mode (`installation.core` present):** additionally delivers rotating X.509-SVID PEMs via either `controller.spire.mode: spiffe-helper` (default: `csi.spiffe.io` read-only Workload API socket mounted solely into a `restricted`-hardened digest-pinned `spiffe-helper` sidecar writing `svid.pem`/`svid.key`/`bundle.pem` into an in-memory `emptyDir` mounted read-only on `workspace-controller`) or `controller.spire.mode: csi-files` (`spiffe.csi.cert-manager.io`, rejecting bare `csi.spiffe.io`), mounts the Cell key-list ConfigMap (`/var/run/nexus/kernel-keys/key-list.json`), sets all `WORKSPACE_CONTROLLER_KERNEL_*` (SPIFFE mTLS only, never retired Bearer/auth-mode vars), `WORKSPACE_CONTROLLER_SPIFFE_*`, `WORKSPACE_CONTROLLER_METRICS_QUERY_URL` (supporting both `http://` and TLS `https://` via `rustls` + `aws-lc-rs`, with optional `controller.caBundles.metricsConfigMap` -> `WORKSPACE_CONTROLLER_METRICS_CA_BUNDLE_FILE`), `WORKSPACE_CONTROLLER_USAGE_KINDS_JSON`, and `OTEL_EXPORTER_OTLP_ENDPOINT` (`http://` to `core.telemetry`) variables, renders the controller `ClusterSPIFFEID` matching `installation.core.controllerSpiffeId`, and opens egress to `core.kernel`, `core.telemetry`, and `core.metricsQuery` (`toServices` for in-cluster `*.svc` endpoints, `toFQDNs` for external hosts). Custom `controller.caBundles.identityConfigMap` configures `WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE` and, unless `controller.gitTokenSecret.name` is set, `WORKSPACE_CONTROLLER_OIDC_CA_BUNDLE_FILE`.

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
