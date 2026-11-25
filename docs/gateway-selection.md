# Core Gateway Product Survey, Maintenance-Gate Selection, and `U21` Verification Contract

**Feature:** `WS2c` (`SPEC.md` §§3.1 D5/D6/D8/D22, 4.2, 4.4 item 6, 5.2, 5.6, 5.7, 6 `W9`/`W10`/`W11`, 14 Part 3, 14.1 `U21`)  
**Survey snapshot date:** `2026-11-24` (`2026-11-24T01:20:26Z`, verified live via the GitHub REST API and OCI registry manifests; owner decisions `D22` recorded `2026-11-24`)  
**Status:** Complete and **verified live** (`2026-11-24T23:49:34Z–23:49:45Z`, `7/7` probes `PASS`, `violationCodes: []`, `10,962 ms` on `wegwerf-host`, including live cross-Stream OIDC proxy refusal across real vCluster `0.37.7` synced workload pods `u21a` & `u21b`, §8). Owner-approved selection (`D22`: `agentgateway` `v1.7.0` + Decision `1B` `envoyproxy/ratelimit:3dfe2f9a` + `valkey:8.1.11-alpine` + Decision `2A` strict SPIFFE-only caller authentication) is pinned in `deps.txt` and rendered declaratively across `charts/boundary`, `charts/installation`, `schemas/installation.schema.json`, `workspace-model`, `workspace-controller`, and `deploy/throwaway-gateway/`.

**Marks.** `*(Vorschlag)*` marks a starting convention or parameter without an external source until measurement or an owner decision replaces it. `*(unverified; U21)*` marks a product runtime behaviour inferred from upstream source code or documentation that `harness/probes/early/u21_gateway.py --live` must prove on the throwaway/development host (`SPEC.md §14.1`). `*(unverified; deferred)*` marks product runtime behaviour verified only in upstream source code whose live verification belongs to a downstream work package (`WS3b`, `WS8a`, or `WS10a`; listed explicitly in §7.2).

---

## 1. Decision Summary (Owner-Approved `2026-11-24`, `SPEC.md` §3.1 `D22`)

**Selected Core Gateway:** **`agentgateway`** (`agentgateway/agentgateway`, Linux Foundation / `LF Projects, LLC`), pinned to release **`v1.7.0`** (published `2026-10-27`, 28 days old on `2026-11-24`, `Apache-2.0`, `pass` in `deps.txt`).

Why `agentgateway` is the strongest maintained open-source fit over Envoy Gateway + Envoy, Kong OSS, and Apache APISIX OSS:

1. **Core gateway passes `D8` cleanly with zero commercial or licence-gated edition:** `agentgateway/agentgateway` is 100% `Apache-2.0` under `LF Projects, LLC` (`CHARTER.md`), holds **6,385 stars**, **28 distinct commit authors** across the last 100 commits in the last 12 months, an active commit on `2026-11-24`, and a stable release `v1.7.0` older than 7 days (`2026-10-27`). By contrast, Kong OSS gates mTLS client-certificate auth and LLM token rate limiting behind commercial Kong Enterprise (`D8` / `W32` disqualifier).
2. **Native arbitrary SPIFFE X.509-SVID peer extraction (`U21`, Decision `2A` — verified live §8):** `agentgateway` `v1.7.0` includes a built-in SPIFFE Workload API client (`crates/agentgateway/src/control/spiffe.rs`), Gateway listener option `agentgateway.dev/tls-certificate-source: SPIFFE`, `AgentgatewayParameters.spec.spiffe`, and `PeerIdentityMode::Spiffe` (`crates/agentgateway/src/transport/tls.rs`) that populates `source.spiffeId` from the first `spiffe://` URI SAN for **any** SPIFFE ID shape — directly supporting `spiffe://<core.trustDomain>/stream/<name>` without requiring Istio's `/ns/<ns>/sa/<sa>` format (verified live against standing SPIRE `1.16.0` on `wegwerf-host`, §8).
3. **Native LLM token accounting (`W11`) + CEL policy engine (`W10`) + Envoy `ext_authz` / `ext_proc` hooks (`D5`, `N49b` `#130`, `N39` `#97`):** `AgentgatewayPolicy` (`agentgateway.dev/v1alpha1`) natively pairs LLM response token accounting (`llm.totalTokens`, zero prices in declarations or kernel per `W21`), fail-closed CEL authorization (`Allow`/`Require`), `PreRouting` header sanitization (all verified live §8), plus fail-closed `extAuth` (gRPC/HTTP) and fail-closed `extProc` (Envoy v3 gRPC) *(unverified; deferred)* — whereas Envoy Gateway + Envoy requires deploying an additional LLM `ext_proc` router just to count tokens at all.
4. **Minimal Mode C footprint:** Single Rust data-plane binary + Go Gateway API controller, supporting deterministic Mode C refusal (`DirectResponse` 503) with zero model dependency on its control path (`SPEC.md §11`, `W41`).

### Owner-Approved Companion Decisions (`2026-11-24`, `D22`)

1. **Decision `1B` — Shared 24-hour (`day`) `rls.proto` token-quota backend (`W11`):**
   - **Selected backend:** **`docker.io/envoyproxy/ratelimit:3dfe2f9a@sha256:c695e3a40d6047621ed05346147f23c919beb50a7943b1e32a241b549362a93f`** (CNCF `envoyproxy` org, `Apache-2.0`, `2,720` stars, `36` distinct committers in 12 months, image published `2026-11-13` >= 7 days old, recorded in `deps.txt` under `exception:owner-2026-11-24` for commit-hash release cadence), backed by our already-pinned BSD-3-Clause **`docker.io/valkey/valkey:8.1.11-alpine@sha256:2602ace2be6569bc2bbb06f873776516ab9089821525be34f4305c67eb9db02a`**.
   - **Why `Kuadrant/limitador` `v2.6.0` was disqualified on source inspection:** Auditing upstream `Kuadrant/limitador` (`limitador-server/src/envoy_rls/server.rs:140–155`) revealed that Limitador ignores both per-descriptor `hits_addend` (reading only the top-level `req.hits_addend`, defaulting to `1`) and per-descriptor `limit_override` (`descriptor.limit`). Because `agentgateway` `v1.7.0`'s `GlobalRateLimit` (`unit: Tokens`) relies on per-descriptor `HitsAddend` (`0` for pre-request check and `llm.totalTokens` for post-response settlement) and per-descriptor CEL `limitOverride` (`{"unit":"day","requestsPerUnit":<cap>}`) to enforce dynamic per-Stream and installation caps without mutating a global config file per Stream, `Kuadrant/limitador` `v2.6.0` is wire-incompatible with `agentgateway` `v1.7.0` token accounting.
   - **Why `envoyproxy/ratelimit@3dfe2f9a` fits cleanly (plus zero-cap edge-case guard — verified live §8):** Direct source inspection and live verification confirm native support for both per-descriptor `HitsAddend` (Valkey `INCRBY` on post-response settlement, read-only check on `0`) and `descriptor.GetLimit()` (`limitOverride`, supporting `DAY`). Because `base_limiter.go:133` evaluates strict `limitAfterIncrease > overLimitThreshold` (which would allow 1 request through on a `0` cap before settlement), `charts/boundary/templates/gateway.yaml` closes that edge case declaratively by rendering an explicit `DirectResponse` `429` (`workspace-stream-<name>`) whenever `stream.modelTokensPerDay == 0` or `installation.modelTokensPerDay == 0` (verified live on `u21c`, §8).
2. **Decision `2A` — Strict SPIFFE-only caller authentication on `core.gateway` (`U21` — verified live §8):**
   - **Selected policy:** Every workload pod calling `core.gateway` MUST authenticate with its SPIFFE X.509-SVID (`csi.spiffe.io` read-only ephemeral volume, `spiffe://<core.trustDomain>/stream/<name>`) on the `stream-mtls` listener (`agentgateway.dev/tls-certificate-source: SPIFFE`, `AgentgatewayParameters.spec.spiffe`).
   - **Non-SPIFFE pod-IP fallback retired:** No `stream-fallback` listener and no `!has(source.spiffeId)` / `source.unverifiedWorkload`-only authorization branch are rendered. Any connection without a verified SPIFFE X.509-SVID is refused fail-closed at TLS handshake (`tlsv13 alert certificate required` / `tlsv1 alert unknown ca`) and belt-and-suspenders `AgentgatewayPolicy` authorization (`403`). This eliminates pod-IP-recycling attribution races at the transport boundary while still keeping the belt-and-suspenders CEL SPIFFE-vs-workload-cache cross-check (`!has(source.unverifiedWorkload) || source.unverifiedWorkload.namespace == 'stream-<name>'`) (verified live §8).

---

## 2. Maintenance-Gate Verification Table (`D8` / `REPORT.md` §8.2)

Gate thresholds (`AGENTS.md`, `REPORT.md §8.2`, evaluated on `2026-11-24`):
- **Not archived** (`archived == false`)
- **Recent commit:** within 6 months (on or after `2026-05-24`)
- **Recent release:** within 12 months (on or after `2025-11-24`)
- **Maintainers:** `>= 2` distinct committers in 12 months or an organisation behind it
- **Adoption:** `>= 1,000` GitHub stars
- **Licence:** permissive OSS (`Apache-2.0` / `MIT`), zero paid, source-available, or licence-gated core features
- **7-day pin rule:** pinned exact release published on or before `2026-11-17`

| Candidate / Component | Repository | Archived | Stars | Org / Distinct Authors (last 100 commits in 12m) | Latest Default-Branch Commit | Latest Stable Release | Eligible Pin (`>= 7d` on `2026-11-24`) | SPDX Licence & Commercial Gating | `D8` Gate Result |
|---|---|---|---|---|---|---|---|---|---|
| **`agentgateway`** *(selected core proxy + controller)* | `agentgateway/agentgateway` | `false` | `6,385` | `agentgateway` (Org; LF Projects, LLC) / `28` | `04099682aad7` (`2026-11-24`) | `v1.7.0` (`2026-10-27`) | **`v1.7.0`** (`2026-10-27`, 28d) | `Apache-2.0`; 100% OSS, no commercial edition or licence-gated features | **PASS** *(selected, `D22`)* |
| ↳ **Selected shared RLS (`1B`):** Envoy RateLimit | `envoyproxy/ratelimit` | `false` | `2,720` | `envoyproxy` (Org; CNCF) / `36` | `0060f4cc34b1` (`2026-11-21`) | `v1.4.0` (`2020-03-16`) | **`3dfe2f9a`** (`2026-11-13`, 11d, digest-pinned) | `Apache-2.0`; 100% OSS; supports per-descriptor `HitsAddend` & `limitOverride` | **`exception:owner-2026-11-24`** *(commit-hash release cadence; `D22`)* |
| **Envoy Gateway** | `envoyproxy/gateway` | `false` | `3,162` | `envoyproxy` (Org; CNCF) / `32` | `fa68f41a8644` (`2026-11-23`) | `v1.10.0` (`2026-11-06`); `v1.9.4` (`2026-11-17`) | **`v1.10.0`** (`2026-11-06`, 18d) | `Apache-2.0`; 100% OSS | **PASS** *(control plane; needs extra LLM `ext_proc` + same RLS)* |
| ↳ **Envoy Proxy** | `envoyproxy/envoy` | `false` | `29,284` | `envoyproxy` (Org; CNCF) / `39` | `5d145b4c7c43` (`2026-11-24`) | `v1.40.2` (`2026-10-27`) | **`v1.40.2`** (`2026-10-27`, 28d) | `Apache-2.0`; 100% OSS | **PASS** *(data plane)* |
| ↳ **Agent Router** *(formerly `envoyproxy/ai-gateway`, LLM `ext_proc`)* | `theagentrouter/agent-router` | `false` | `2,438` | `theagentrouter` (Org) / active | pushed `2026-11-23` | `v1.3.0` (`2026-11-18`, 6d) | `v1.2.1` (`2026-11-06`, 18d) | `Apache-2.0`; extra stack required for Envoy token counting | **PASS** *(companion)* |
| **Disqualified RLS candidate:** Limitador | `Kuadrant/limitador` | `false` | `92` | `Kuadrant` (Org) / active | pushed `2026-11-23` | `v2.7.0` (`2026-11-23`, 1d) | `v2.6.0` (`2026-10-27`, 28d) | `Apache-2.0` | **DISQUALIFIED** *(wire-incompatible: ignores per-descriptor `hits_addend` & `limit_override` at `envoy_rls/server.rs:140–155`; also 92 stars < 1,000)* |
| **Kong OSS** | `Kong/kong` | `false` | `44,408` | `Kong` (Org) / `11` | `e329db8a35cc` (`2026-11-23`) | `3.9.5` (`2026-11-19`, 5d) | `3.9.4` (`2026-10-12`, 43d) | `Apache-2.0` OSS repo, **but `mtls-auth`, `ai-rate-limiting-advanced`, `rate-limiting-advanced`, `ai-proxy-advanced`, and `openid-connect` are Enterprise-only** (verified in `3.9.4` `kong/plugins/`) | **FAIL** (`D8` / `W32` commercial gating on required features) |
| **Apache APISIX OSS** | `apache/apisix` | `false` | `17,365` | `apache` (Org; ASF) / `19` | `bd310c5782e4` (`2026-11-23`) | `3.21.0` (`2026-11-19`, 5d) | `3.20.0` (`2026-11-11`, 13d) | `Apache-2.0`; 100% OSS | **PASS** *(requires Redis for multi-replica `ai-rate-limiting`)* |
| ↳ **APISIX Ingress Controller** | `apache/apisix-ingress-controller` | `false` | `1,153` | `apache` (Org; ASF) / `22` | `9b8f7099a9a1` (`2026-11-09`) | `2.2.0` (`2026-08-18`) | `2.2.0` (`2026-08-18`, 98d) | `Apache-2.0`; 100% OSS | **PASS** *(near star floor)* |

Sources (all fetched `2026-11-24`):
- `https://github.com/agentgateway/agentgateway` and `https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0`
- `https://github.com/envoyproxy/gateway` and `https://github.com/envoyproxy/gateway/releases/tag/v1.10.0`
- `https://github.com/envoyproxy/envoy` and `https://github.com/envoyproxy/envoy/releases/tag/v1.40.2`
- `https://github.com/envoyproxy/ratelimit` and `https://github.com/envoyproxy/ratelimit/commit/3dfe2f9a`
- `https://github.com/theagentrouter/agent-router` and `https://github.com/theagentrouter/agent-router/releases/tag/v1.2.1`
- `https://github.com/Kuadrant/limitador` and `https://github.com/Kuadrant/limitador/releases/tag/v2.6.0` (`limitador-server/src/envoy_rls/server.rs:140–155`)
- `https://github.com/Kong/kong` and `https://github.com/Kong/kong/releases/tag/3.9.4`
- `https://github.com/apache/apisix` and `https://github.com/apache/apisix/releases/tag/3.20.0`
- `https://github.com/apache/apisix-ingress-controller` and `https://github.com/apache/apisix-ingress-controller/releases/tag/2.2.0`

---

## 3. Technical Criteria Matrix (All Seven Layer + Kernel Requirements)

Every product runtime behaviour below is inferred from upstream source code of the eligible pinned release and marked `*(unverified; U21)*` (covered by `u21_gateway.py`) or `*(unverified; deferred)*` (covered in `WS3b`/`WS8a`/`WS10a`; see §7.2).

| Criterion | `agentgateway` (`v1.7.0`) — **Selected (`D22`)** | Envoy Gateway (`v1.10.0`) + Envoy (`v1.40.2`) | Kong OSS (`3.9.4`) | Apache APISIX OSS (`3.20.0`) |
|---|---|---|---|---|
| **1. Maintenance Gate (`D8`)** | **PASS (`D22`):** Core proxy & controller (`6,385` stars, `Apache-2.0`, `v1.7.0` 28d old) pass cleanly; shared 24h RLS `envoyproxy/ratelimit:3dfe2f9a` (`2,720` stars, `Apache-2.0`, `2026-11-13`) approved under `exception:owner-2026-11-24` + pinned `valkey:8.1.11-alpine`. | **PASS (core); extra LLM stack + same RLS exception:** EG (`3,162`) and Envoy (`29,284`) pass; requires the same `rls.proto` exception PLUS an extra LLM `ext_proc` stack (`theagentrouter/agent-router`). | **FAIL:** `mtls-auth` and `ai-rate-limiting-advanced` are commercial Kong Enterprise only. | **PASS:** Core (`17,365` stars, `3.20.0` 13d old) and ingress controller (`1,153` stars, `2.2.0`) pass; multi-replica token cap uses Redis/Valkey. |
| **2. Caller Stream ID: Strict SPIFFE-Only mTLS (`U21`, `A-02`, Decision `2A`)** | **STRONG (verified live §8):** Native `SpiffeClient` + `agentgateway.dev/tls-certificate-source: SPIFFE` + `AgentgatewayParameters.spec.spiffe` + `PeerIdentityMode::Spiffe` exposes `source.spiffeId` (`spiffe://<td >/stream/<name>`) directly in CEL (`transport/tls.rs:1178`). Non-SPIFFE fallback retired (`2A`): every connection without a verified SPIFFE X.509-SVID fails closed (`tlsv13 alert certificate required` / `tlsv1 alert unknown ca`), paired with `PreRouting` header stripping, disabled `proxyProtocol`, and belt-and-suspenders CEL SPIFFE-vs-workload-cache cross-check (`source.unverifiedWorkload.namespace`). | **MEDIUM:** Downstream mTLS via `ClientTrafficPolicy` `clientValidation` + `XForwardedClientCert: SanitizeSet` (`URI`), requiring string/regex parsing of `XFCC`; `RateLimitSelectCondition` lacks native SPIFFE URI match *(unverified; U21)*. | **FAIL (OSS):** `mtls-auth` is Enterprise-only (absent in `3.9.4` `kong/plugins/`). No native SPIFFE Workload API client. | **WEAK:** OpenResty/NGINX mTLS (`apisix/ssl.lua`) exposes Subject DN (`$ssl_client_s_dn`), not X.509 URI SANs (`spiffe://...`), requiring custom Lua `resty.openssl.x509` extraction *(unverified; U21)*. |
| **3. Per-Stream & Factory Daily Token Caps (`W11`, Decision `1B`)** | **STRONG (verified live §8):** Native LLM token counting (`llm.totalTokens`, zero prices per `W21`). `GlobalRateLimit` (`unit: Tokens`, `failureMode: FailClosed`, CEL map `limitOverride: {"unit":"day","requestsPerUnit":...}`) enforces both per-Stream (`stream.modelTokensPerDay`) and installation/Factory (`installation.modelTokensPerDay`) descriptors in one policy against `envoyproxy/ratelimit:3dfe2f9a` + `valkey:8.1.11-alpine`, plus declarative `DirectResponse` `429` when either cap is `0`. | **WEAK (extra stack + same RLS):** `BackendTrafficPolicy` `RateLimitCostFrom` supports only `Number` or dynamic `Metadata` (`ratelimit_types.go:198`); has no built-in LLM token counter. Requires adding an LLM `ext_proc` (`theagentrouter/agent-router` or custom) **and** the same `envoyproxy/ratelimit` backend *(unverified; U21)*. | **FAIL (OSS):** `ai-rate-limiting-advanced` and `rate-limiting-advanced` are Enterprise-only. OSS `rate-limiting` counts HTTP requests only. | **MEDIUM:** OSS `ai-rate-limiting.lua` (`3.20.0`) counts `total_tokens` across `local`/`redis` with custom `rules` (`key`, `time_window: 86400`), defaulting `rejected_code` to `503` (must override to `429`). Lacks native SPIFFE-keyed descriptor composition without custom Lua *(unverified; U21)*. |
| **4. `dataClass` vs `hostedModelClearance` Route Denial (`W10`)** | **STRONG (verified live §8):** Per-Stream `HTTPRoute` forwards hosted-model traffic only when `stream.dataClass <= installation.hostedModelClearance`, and attaches an explicit `DirectResponse` `403` `AgentgatewayPolicy` (`workspace-<name>-hosted-deny`) on the hosted-model rule when above clearance. | **STRONG:** `SecurityPolicy` `Authorization` (`authorization_types.go`, default `Deny`) with CEL rules or separate `HTTPRoute`s denies hosted-model routes (`403`) once caller identity is established *(unverified; U21)*. | **WEAK (OSS):** Requires custom Lua `pre-function` after solving missing OSS mTLS identity. | **MEDIUM:** `consumer-restriction` / custom route matchers can deny hosted routes (`403`) once custom Lua maps SPIFFE identity to a Stream consumer *(unverified; U21)*. |
| **5. Route Separation (`W9`)** | **STRONG (verified live §8):** Separate `Gateway` resources/listeners: Stream-facing `core.gateway` mounts zero binding-adapter or credential-injection `HTTPRoute`s (`404`); internal binding-adapter listener lives on a disjoint internal `Gateway` blocked by Stream `NetworkPolicy` and guarded by `Require` `source.spiffeId == core.kernelSpiffeId`. | **STRONG:** Separate `Gateway` / listener isolation plus `SecurityPolicy` default-deny `Authorization` achieves equivalent separation *(unverified; U21)*. | **MEDIUM:** Separate internal Kong listen port / proxy instance possible, but lacks declarative Gateway API listener isolation and SPIFFE principal checks in OSS. | **MEDIUM:** Separate APISIX listener / admin-plane route separation possible, but lacks native SPIFFE principal authorization without custom Lua *(unverified; U21)*. |
| **6. Proxied Zentrale OIDC Token Endpoint (§5.2)** | **STRONG (verified live §8):** Installation-level Gateway API `HTTPRoute` (`workspace-identity-token-proxy`) on the strict SPIFFE-only Stream `Gateway` matching `POST` + `Exact` `identity.tokenProxyPath` (with optional `ReplaceFullPath` to `core.gateway.identityTokenPath`), forwarding workload RFC 7523 JWT client assertions to `core.gateway.identityBackend` (verified live against standing Keycloak `26.8.2` across real vCluster `0.37.7` synced workload pods: own-Stream `HTTP 200` + real `access_token`, cross-Stream `client_id=stream-u21b` refused `HTTP 400 invalid_client` with `accessTokenIssued: false`, unauthenticated `401`) without opening `identity.service` or `identity.egressCidrs` to workload pods. | **STRONG:** Standard Gateway API `HTTPRoute` on Stream `Gateway` matching `Exact` `identity.tokenProxyPath` *(unverified; U21)*. | **STRONG:** Standard Kong Route + Service proxy on `identity.tokenProxyPath`. | **STRONG:** Standard APISIX Route + `proxy-rewrite` on `identity.tokenProxyPath`. |
| **7. Kernel Extensibility (`D5` `#130` `N49b` & Live `authorize` `#97` `N39`)** | **STRONG:** First-class `AgentgatewayPolicy.spec.traffic.extAuth` (gRPC/HTTP, `FailClosed` default) and `extProc` (Envoy v3 gRPC, `FailClosed` default, CEL `requestAttributes`/`responseAttributes` and `metadataContext`) pass verified `source.spiffeId`, round reference (`run`, `state`, `case`), and `llm.totalTokens` to kernel hooks for live `authorize` (`N39`) and per-step grant ceiling checks (`N49b`) *(unverified; deferred)*. | **STRONG:** First-class `SecurityPolicy.spec.extAuth` and `EnvoyExtensionPolicy.spec.extProc` (Envoy v3 gRPC, fail-closed configurable) support both `N39` and `N49b` *(unverified; deferred)*. | **WEAK (OSS):** No native Envoy `ext_authz`/`ext_proc` gRPC protocol; requires custom Lua/PDK plugins maintained outside upstream. | **WEAK:** No Envoy `ext_authz`/`ext_proc` gRPC protocol; relies on APISIX-specific Unix-socket `ext-plugin-pre-req`/`ext-plugin-post-resp` runners or custom Lua plugins *(unverified; deferred)*. |

---

## 4. Implemented Architecture and Declarative Per-Stream API (`SPEC.md` §4.4 Item 6 & §6)

### 4.1 Namespace Placement, Syncer Isolation, Policy Merge Rules, and Upstream CRD Nuances

`charts/boundary/templates/gateway.yaml` no longer renders a temporary `shortcut:` `ConfigMap` inside `stream-<name>`. It renders native `agentgateway` `v1.7.0` and Gateway API `v1` CRDs directly into `<core.gateway.namespace>` (split from `installation.core.gateway.service`), while `charts/installation/templates/gateway.yaml` renders the installation-level `PreRouting` sanitizer and `identity.tokenProxyPath` proxy route:

1. **Syncer isolation (`W5`, `W29`):** Placing both per-Stream `HTTPRoute` and `AgentgatewayPolicy` resources in `<core.gateway.namespace>` — with `allowedRoutes.namespaces.from: Same` on the Stream `Gateway` listener — keeps every gateway policy completely outside `stream-<name>` and the vCluster syncer's namespace-scoped `Role`. `charts/installation/templates/host-appproject.yaml` whitelists `gateway.networking.k8s.io/HTTPRoute` and `agentgateway.dev/AgentgatewayPolicy` in `<core.gateway.namespace>`, and `workspace-controller` inspects live absence of both resource kinds during `detached` pre-deletion checks (`W36`, `W37`).
2. **Safe policy merge semantics for Factory + Stream caps (`W3`, `W6`, `W11`):** Source inspection of `agentgateway` `v1.7.0` (`controller/api/v1alpha1/agentgateway/agentgateway_policy_types.go:108–183`) shows that `PostRouting` `Traffic` policies merge at **field level** (`Gateway` < `Listener` < `Route` < `Route Rule`), NOT by deep-merging lists — so a Route-level `traffic.rateLimit` would replace a Gateway-level `traffic.rateLimit`. Each Stream's Route-level `AgentgatewayPolicy` therefore emits **both** `GlobalRateLimit` descriptors (`stream` and `installation`) in the same `traffic.rateLimit.global.descriptors` list, eliminating merge shadowing (verified live in §8: `u21a` hit `801/800 -> 429` and companion `u21c` hit shared `1201/1200 -> 429` at `400/800`).
3. **Upstream `v1.7.0` CRD semantics observed directly from source & schemas:**
   - `traffic.transformation.request` evaluates `add` -> `set` -> `remove` (`crates/agentgateway/src/http/transformation_cel.rs:252–262`), so `AgentgatewayPolicy/workspace-gateway-prerouting` (`phase: PreRouting`) overwrites `x-agw-verified-stream` via `set` (never putting `x-agw-verified-stream` in `remove`, which would wipe the newly stamped value) and removes untrusted `x-workspace-stream`, `x-forwarded-for`, and `x-forwarded-client-cert`.
   - `traffic.directResponse.headers[].value` is evaluated as a **CEL expression** (`agentgateway_policy_types.go`), so header values are encoded as CEL string literals (e.g. `"'application/json'"`, `"'<name>'"`).
   - `traffic.rateLimit.global.descriptors[].limitOverride` is evaluated as a **CEL map expression** (`{"unit":"day","requestsPerUnit":<u32>}`, bounded `<= 4294967295` per `envoyproxy/ratelimit` `uint32` protobuf wire type).
   - `workspace-<name>-hosted-deny` stays `<= 57` characters for maximum-length 35-character Stream names (within Kubernetes's 63-character RFC 1123 name limit).

### 4.2 End-to-End Request Attribution & Anti-Spoofing Flow (`U21`, `A-02`, Decision `2A`)

```text
Stream workload pod (A8 drops ALL capabilities including NET_RAW)
  │  SPIFFE X.509-SVID mTLS (spiffe://<core.trustDomain>/stream/<name>)
  │  via csi.spiffe.io read-only ephemeral volume (A8, U23)
  │  (Strict 2A: zero non-SPIFFE fallback listener; unauthenticated TLS fails closed)
  ▼
Core Gateway (agentgateway v1.7.0, namespace <core.gateway.namespace>,
              allowedRoutes.namespaces.from: Same, proxyProtocol disabled)
  ├─ Listener `stream-mtls`: agentgateway.dev/tls-certificate-source: SPIFFE (mTLS)
  │    - Mounts ZERO binding-adapter or credential-injection HTTPRoutes (W9)
  ├─ Installation-level PreRouting AgentgatewayPolicy (`workspace-gateway-prerouting`)
  │    - Removes inbound x-workspace-stream, x-forwarded-for, x-forwarded-client-cert,
  │      x-forwarded-host, x-forwarded-proto, and forwarded
  │    - Unconditionally overwrites `x-agw-verified-stream` *(Vorschlag)* from exact
  │      two-segment `source.spiffeId` prefix `spiffe://<core.trustDomain>/stream/`,
  │      or sets `''` fail-closed if unverified
  ├─ Installation-level HTTPRoute `workspace-identity-token-proxy` (§5.2)
  │    - Matches POST + Exact `identity.tokenProxyPath` (optional ReplaceFullPath)
  │    - Guarded by `AgentgatewayPolicy/workspace-identity-token-proxy` requiring a
  │      verified Stream SPIFFE ID (with workload-cache namespace cross-check) and
  │      forwarding to `core.gateway.identityBackend`
  └─ Per-Stream HTTPRoute `workspace-stream-<name>-models` (matches `x-agw-verified-stream: <name>`)
       ├─ Rule `hosted-models` (`/v1/hosted/`):
       │    - When `stream.dataClass <= installation.hostedModelClearance`: rewrites `/v1/` and
       │      forwards to `core.gateway.hostedBackend` (`W10`)
       │    - When `stream.dataClass > installation.hostedModelClearance`: omits `filters` and
       │      `backendRefs` completely (structurally zero hosted backend reference, zero fail-open
       │      window!) and attaches `AgentgatewayPolicy/workspace-<name>-hosted-deny`
       │      (`sectionName: hosted-models`) with strict SPIFFE `authorization: Require` +
       │      `DirectResponse` `403` (`W10`)
       ├─ Rule `self-hosted-models` (`/v1/self-hosted/` -> rewrite `/v1/` -> `core.gateway.selfHostedBackend`)
       └─ Per-Stream AgentgatewayPolicy `workspace-stream-<name>` (PostRouting; targets whole route
            when hosted models allowed, or `sectionName: self-hosted-models` when restricted)
            ├─ `authorization` (`Require`): strict SPIFFE-only `2A` CEL check confirming
            │    `has(source.spiffeId) && source.spiffeId == 'spiffe://<core.trustDomain>/stream/<name>'`
            │    plus belt-and-suspenders workload-cache namespace cross-check
            ├─ Response header stamp: sets `x-agw-verified-stream: '<name>'`
            ├─ Zero-cap fail-closed guard: when `stream.modelTokensPerDay == 0` or
            │    `installation.modelTokensPerDay == 0`, returns `DirectResponse` `429`
            │    (replacing `rateLimit`/`extAuth`/`extProc` completely)
            └─ Otherwise (`modelTokensPerDay > 0`):
                 ├─ `rateLimit.global` (`FailClosed`, `unit: Tokens`) against `core.gateway.tokenLimitService`
                 │    (`envoyproxy/ratelimit:3dfe2f9a` + `valkey:8.1.11-alpine`): BOTH descriptors in one list:
                 │    1) `stream: <name>` -> `{"unit":"day","requestsPerUnit":<stream.modelTokensPerDay>}`
                 │    2) `installation: 'all'` -> `{"unit":"day","requestsPerUnit":<installation.modelTokensPerDay>}` (`W11`)
                 └─ When `stream.usesKernel == true` and coordinates declared *(unverified; deferred)*:
                      ├─ `extAuth` (`FailClosed`) -> `core.gateway.kernelExtAuth` (`N39`, `#97`)
                      └─ `extProc` (`FailClosed`) -> `core.gateway.kernelExtProc` (`N49b`, `#130`)
```

*Note on `W9` internal routes:* Binding-adapter and credential-injection backends attach ONLY to a separate internal `Gateway` (`model-gateway-internal` in the throwaway add-on) on a disjoint Service/port blocked from every `stream-*` namespace by default-deny `NetworkPolicy` (`SPEC.md §5.2`) **and** guarded by an `AgentgatewayPolicy` `Require` rule accepting only `has(source.spiffeId) && source.spiffeId == '<core.kernelSpiffeId>'` (verified live in §8: kernel control `(200, 200)`, Stream-GW `(404, 404)`, direct internal-GW `NetworkPolicy`-blocked `0`).

### 4.3 Exact Mapping: `WS3b` `shortcut:` ConfigMap -> Implemented `agentgateway` `v1.7.0` CRDs

| Former `WS3b` `ConfigMap` field | Implemented `agentgateway` `v1.7.0` Resource & Field | Owner / Writer (`W6`) |
|---|---|---|
| `stream: <name>` | `HTTPRoute/workspace-stream-<name>-models` (`headers: [x-agw-verified-stream=<name>]` *(Vorschlag)*) + `AgentgatewayPolicy/workspace-stream-<name>` in `<core.gateway.namespace>` (omitted when `lifecycle == detached` or standalone) | `charts/boundary` (Stream Application) |
| `spiffeId: spiffe://<td >/stream/<name>` | `AgentgatewayPolicy.spec.traffic.authorization` (strict SPIFFE-only `2A` `Require` CEL expression) + `PreRouting` header stamp | `charts/boundary` + `charts/installation` |
| `dataClass`, `hostedModelClearance`, `hostedModelsAllowed` | Hosted-model backend forward (`core.gateway.hostedBackend`) vs explicit `DirectResponse` `403` `AgentgatewayPolicy` (`workspace-<name>-hosted-deny`) targeting `sectionName: hosted-models` (`W10`) | `charts/boundary` (Stream Application) |
| `modelTokensPerDay` | `AgentgatewayPolicy/workspace-stream-<name>` -> `spec.traffic.rateLimit.global.descriptors[stream]` (`unit: Tokens`, `day`, `failureMode: FailClosed`) + explicit zero-cap `DirectResponse` `429` (`W11`) | `charts/boundary` (Stream Application) |
| `installationModelTokensPerDay` | Co-declared `descriptors[installation]` in `rateLimit.global` using `installation.modelTokensPerDay` (`W3`, `W11`), avoiding `PostRouting` Gateway-vs-Route merge shadowing | `charts/boundary` (Stream Application) |
| `bindingAdapterRoutesDenied: true` | Structural absence of binding-adapter `HTTPRoute`s on Stream `Gateway` (`parentRefs` pinned strictly to `sectionName: stream-mtls`) + disjoint internal `Gateway` requiring `core.kernelSpiffeId` (`W9`) | `factory-iac` + `charts/installation` |
| `stepGrantRequired: <usesKernel>` | Conditional `spec.traffic.extAuth` (`core.gateway.kernelExtAuth`, `N39`) + `spec.traffic.extProc` (`core.gateway.kernelExtProc`, `N49b`) with `failureMode: FailClosed` on `AgentgatewayPolicy/workspace-stream-<name>` | `charts/boundary` (Stream Application) |

### 4.4 Declarative Per-Stream YAML Shape (`charts/boundary/templates/gateway.yaml`, `agentgateway` `v1.7.0`)

Every backend name, Gateway name, token-limit Service coordinate, and kernel hook coordinate is parameterized from `installation.core.gateway` (`SPEC.md §4.2`; zero hardcoded names per `W7`). Schema field names are validated offline against the pinned `v1.7.0` Gateway API & `agentgateway-crds` OpenAPI schemas (`charts/tests/test_boundary_complete.py`), and live controller reconciliation (`Accepted=True`, `Attached=True`) plus end-to-end runtime enforcement of SPIFFE mTLS, `PreRouting` sanitization, `W10`, `W11`, `W9`, and `identity.tokenProxyPath` are verified live in §8 (`extAuth`/`extProc` kernel hooks remain *(unverified; deferred)*):

```yaml
# Rendered only when installation.core is present and stream.lifecycle != "detached".
# Placed in <core.gateway.namespace> (outside stream-<name> and syncer Role scope).
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: workspace-stream-<name>-models
  namespace: <core.gateway.namespace>
  labels:
    <labelPrefix>/stream: <name>
    app.kubernetes.io/component: gateway-settings
spec:
  parentRefs:
    - group: gateway.networking.k8s.io
      kind: Gateway
      name: <core.gateway.gatewayName>
      sectionName: stream-mtls
  rules:
    - name: hosted-models
      matches:
        - path:
            type: PathPrefix
            value: /v1/hosted/
          headers:
            - type: Exact
              name: x-agw-verified-stream
              value: <name>
      filters:
        - type: URLRewrite
          urlRewrite:
            path:
              type: ReplacePrefixMatch
              replacePrefixMatch: /v1/
      backendRefs:
        - group: agentgateway.dev
          kind: AgentgatewayBackend
          name: <core.gateway.hostedBackend>
    - name: self-hosted-models
      matches:
        - path:
            type: PathPrefix
            value: /v1/self-hosted/
          headers:
            - type: Exact
              name: x-agw-verified-stream
              value: <name>
      filters:
        - type: URLRewrite
          urlRewrite:
            path:
              type: ReplacePrefixMatch
              replacePrefixMatch: /v1/
      backendRefs:
        - group: agentgateway.dev
          kind: AgentgatewayBackend
          name: <core.gateway.selfHostedBackend>
---
# Rendered ONLY when stream.dataClass > installation.hostedModelClearance (W10):
apiVersion: agentgateway.dev/v1alpha1
kind: AgentgatewayPolicy
metadata:
  name: workspace-<name>-hosted-deny
  namespace: <core.gateway.namespace>
  labels:
    <labelPrefix>/stream: <name>
    app.kubernetes.io/component: gateway-settings
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: workspace-stream-<name>-models
      sectionName: hosted-models
  traffic:
    directResponse:
      status: 403
      headers:
        - name: content-type
          value: "'application/json'"
        - name: x-agw-verified-stream
          value: "'<name>'"
      body: '{"error":"hosted_model_clearance_exceeded"}'
---
apiVersion: agentgateway.dev/v1alpha1
kind: AgentgatewayPolicy
metadata:
  name: workspace-stream-<name>
  namespace: <core.gateway.namespace>
  labels:
    <labelPrefix>/stream: <name>
    app.kubernetes.io/component: gateway-settings
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: workspace-stream-<name>-models
  traffic:
    authorization:
      action: Require
      policy:
        matchExpressions:
          - >-
            has(source.spiffeId)
            && source.spiffeId == 'spiffe://<core.trustDomain>/stream/<name>'
            && (!has(source.unverifiedWorkload) || source.unverifiedWorkload.namespace == 'stream-<name>')
    transformation:
      response:
        set:
          - name: x-agw-verified-stream
            value: "'<name>'"
    # When stream.modelTokensPerDay == 0 or installation.modelTokensPerDay == 0:
    # directResponse: { status: 429, ... } replaces rateLimit (closes envoyproxy/ratelimit 0 > 0 gap).
    rateLimit:
      global:
        backendRef:
          group: ""
          kind: Service
          name: <core.gateway.tokenLimitService.name>
          port: <core.gateway.tokenLimitService.port>
        failureMode: FailClosed
        domain: <core.gateway.tokenLimitService.domain>
        descriptors:
          - unit: Tokens
            entries:
              - name: stream
                expression: "'<name>'"
            limitOverride: '{"unit":"day","requestsPerUnit":<stream.modelTokensPerDay>}'
          - unit: Tokens
            entries:
              - name: installation
                expression: "'all'"
            limitOverride: '{"unit":"day","requestsPerUnit":<installation.modelTokensPerDay>}'
    # Rendered ONLY when stream.usesKernel == true and core.gateway.kernelExtAuth / kernelExtProc
    # are declared (unverified; deferred).
```

---

## 5. Verified Pin Facts Committed in `deps.txt` (`D22`)

All SHA-256 digests and dates below were verified live on `2026-11-24` from `cr.agentgateway.dev`, Docker Hub (`envoyproxy/ratelimit`), and the GitHub REST API, and are committed in `deps.txt`:

```text
# Feature: WS2c (Core Gateway — agentgateway v1.7.0 + shared 24h RLS envoyproxy/ratelimit, owner decisions 1B + 2A on 2026-11-24)
chart | agentgateway-crds | 1.7.0 | 2026-10-27 | 6385 | agentgateway (org; LF Projects, LLC) | Apache-2.0 | pass | https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0
chart | agentgateway | 1.7.0 | 2026-10-27 | 6385 | agentgateway (org; LF Projects, LLC) | Apache-2.0 | pass | https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0
image | cr.agentgateway.dev/agentgateway | v1.7.0@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b | 2026-10-27 | 6385 | agentgateway (org; LF Projects, LLC) | Apache-2.0 | pass | https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0
image | cr.agentgateway.dev/controller | v1.7.0@sha256:87c1363bf0cbc7fdb375866e592294114c8763097d2d0c9fc45fcb1fe00a4ab8 | 2026-10-27 | 6385 | agentgateway (org; LF Projects, LLC) | Apache-2.0 | pass | https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0
image | docker.io/envoyproxy/ratelimit | 3dfe2f9a@sha256:c695e3a40d6047621ed05346147f23c919beb50a7943b1e32a241b549362a93f | 2026-11-13 | 2720 | envoyproxy (org; CNCF) | Apache-2.0 | exception:owner-2026-11-24 | https://github.com/envoyproxy/ratelimit/commit/3dfe2f9a
```

Verified OCI Helm chart manifest digests (`cr.agentgateway.dev`) and Valkey backing store:
- `cr.agentgateway.dev/charts/agentgateway:v1.7.0@sha256:40340d639e35206317c934e9af3e29575cf7c5377b2940679732baac6e108c15`
- `cr.agentgateway.dev/charts/agentgateway-crds:v1.7.0@sha256:946b739c0fcda4d47a72d1589d184b6fd507772e733cbedf02789bafd0468064`
- `docker.io/valkey/valkey:8.1.11-alpine@sha256:2602ace2be6569bc2bbb06f873776516ab9089821525be34f4305c67eb9db02a` (already pinned in `deps.txt`, `BSD-3-Clause`, `pass`)

---

## 6. Applied `SPEC.md` Updates

The owner-approved `2026-11-24` gateway architecture (`D22`) is recorded directly in `SPEC.md`:
- **`SPEC.md §3.1` (`D22`):** Records `agentgateway` `v1.7.0` (`pass`), `envoyproxy/ratelimit:3dfe2f9a` (`exception:owner-2026-11-24`, Decision `1B`) + `valkey:8.1.11-alpine`, and strict SPIFFE-only caller authentication retiring non-SPIFFE pod-IP fallback (Decision `2A`).
- **`SPEC.md §4.2`:** Documents the optional `core.gateway` CRD coordinates (`gatewayName`, `hostedBackend`, `selfHostedBackend`, `identityBackend`, `identityTokenPath`, `tokenLimitService`, `kernelExtAuth`, `kernelExtProc`).
- **`SPEC.md §4.4` item 6 & §5.6:** Documents per-Stream `HTTPRoute` + `AgentgatewayPolicy` rendering in `<core.gateway.namespace>`, installation-level `PreRouting` + `identity.tokenProxyPath` `HTTPRoute`, `host-appproject.yaml` whitelisting, and `workspace-controller` read-only RBAC + `WORKSPACE_CONTROLLER_GATEWAY_NAMESPACE` detached-prune inspection.
- **`SPEC.md §5.7` & §6:** Replaces non-SPIFFE pod-IP fallback with strict SPIFFE-only X.509-SVID mTLS (`agentgateway` `v1.7.0`, Decision `2A`) and records `envoyproxy/ratelimit:3dfe2f9a` + `valkey:8.1.11-alpine` (`W11`).

---

## 7. `U21` Dev-Host Verification Criteria (`harness/probes/early/u21_gateway.py`)

### 7.1 Live Observation Channel & Invocation Contract

In `--live` mode on the standing throwaway/development host, the probe does **not** trust arbitrary client headers:
- **Pinned U21 OpenAI-compatible mock-LLM backend (`deploy/throwaway-gateway/`):** Routes `/v1/hosted/chat/completions` and `/v1/self-hosted/chat/completions` (rewritten to `/v1/chat/completions`) to an in-cluster read-only mock-LLM echo backend (zero external model spend) returning HTTP `200` with OpenAI chat-completions JSON (`choices[0].message.content` containing the observed `x-agw-verified-stream` header and `usage: {prompt_tokens, completion_tokens, total_tokens}`). `u21_gateway.py --live` parses both the gateway-stamped `x-agw-verified-stream` response header (via `curl -D -`) and `usage.total_tokens` directly from the JSON response body.
- **Per-run PR-scoped Streams (`SPEC.md §13`):** Live runs pass explicit Stream declarations (`--stream-a-manifest`, `--stream-b-manifest`, `--stream-c-manifest`) with small fixture token caps (bounded by `--max-live-probe-tokens`, default `50000`) and fresh per-run Stream names so repeated runs on the same UTC day never collide on persisted daily Valkey counters.
- **Explicit cluster consent (`AGENTS.md`):** `--live` requires `--kube-context` (plus optional `--kubeconfig`), `--installation`, all three Stream manifests, all probe pod names (validated as RFC 1123 labels), `--kernel-pod`, `--gateway-url`, and `--internal-gateway-url`. Under strict SPIFFE-only `2A`, `--recycled-pod` and `--recycled-from-ip` are optional (still verified when supplied). Optional `--oidc-assertion-file`, `--oidc-client-id`, `--oidc-cross-stream-client-id`, and `--oidc-stream-b-assertion-file` verify live RFC 7523 token issuance and cross-Stream client refusal from standing Keycloak `26.8.2` through `core.gateway`'s `identity.tokenProxyPath` `HTTPRoute`.

Executable probe CLI:
- **Offline dry-run (CI / local verification against mock gateway verifier):**
  ```sh
  python3 harness/probes/early/u21_gateway.py --dry-run --json
  ```
- **Live throwaway/dev-host execution:**
  ```sh
  python3 harness/probes/early/u21_gateway.py --live \
    --kubeconfig ~/.kube/wegwerf-host.yaml \
    --kube-context <dev-host-context> \
    --installation <installation.yaml> \
    --stream-a-manifest <streams/u21-alpha.yaml> \
    --stream-b-manifest <streams/u21-beta.yaml> \
    --stream-c-manifest <streams/u21-gamma.yaml> \
    --stream-a-pod <probe-pod-a> \
    --stream-b-pod <probe-pod-b> \
    --stream-c-pod <probe-pod-c> \
    --kernel-pod <kernel-probe-pod> \
    --gateway-url https://<core-gateway-host>:<port> \
    --internal-gateway-url https://<internal-gateway-host>:<port> \
    --oidc-assertion-file /var/run/secrets/tokens/oidc-jwt \
    --oidc-client-id stream-<stream-a> \
    --oidc-cross-stream-client-id stream-<stream-b> \
    --oidc-stream-b-assertion-file /var/run/secrets/tokens/oidc-jwt \
    --json
  ```

All seven probes MUST pass with zero violations before `WS2c` closes:

| # | Probe ID | Req / Fact | Pass Criteria | Violation Code(s) on Failure |
|---|---|---|---|---|
| 1 | `spiffe_mtls_attribution` | `U21`, `W11`, `2A` | (a) Valid Stream A X.509-SVID (`spiffe://<td >/stream/<stream-a>`) returns `200` attributed to Stream A; (b) untrusted foreign trust-domain SVID is refused (`401`/`403` or verified TLS cert alert, never `200`); (c) unauthenticated non-SPIFFE call (no client certificate) is refused fail-closed (`401`/`403` or verified TLS certificate-required alert, never `200` under strict `2A`). | `U21_SPIFFE_ATTRIBUTION_FAILED`, `U21_SPIFFE_UNTRUSTED_ACCEPTED`, `U21_UNAUTHENTICATED_CALL_ACCEPTED` |
| 2 | `header_spoof_rejected` | `U21`, `W11`, `2A` | Stream A (`usesKernel: false`) and Stream C (`usesKernel: true`) sending forged `X-Workspace-Stream`, `X-Forwarded-For` (real resolved Stream B `status.podIP`), `X-Forwarded-Client-Cert`, AND the gateway's own internal `x-agw-verified-stream` header on SPIFFE mTLS are attributed strictly to the real caller (or rejected) — **never** Stream B; Stream B forging `x-agw-verified-stream: <stream-a>` to `/v1/hosted/chat/completions` is refused (`403`, zero `W10` bypass); unauthenticated header-forged calls are refused fail-closed. | `U21_HEADER_SPOOF_STREAM_ACCEPTED`, `U21_HEADER_SPOOF_XFF_ACCEPTED`, `U21_HEADER_SPOOF_XFCC_ACCEPTED`, `U21_HEADER_SPOOF_VERIFIED_STREAM_ACCEPTED`, `U21_UNAUTHENTICATED_CALL_ACCEPTED` |
| 3 | `net_raw_spoof_blocked` | `U21`, `A8` | Every container (`containers`, `initContainers`, `ephemeralContainers`) of synced workload pod enforces `restricted` PSS (`capabilities.drop: ["ALL"]`, zero added capabilities, no `NET_RAW`, `allowPrivilegeEscalation: false`, `runAsNonRoot: true`, `runAsUser != 0`) and raw socket creation (`SOCK_RAW`) fails with `EPERM`. | `U21_NET_RAW_NOT_DROPPED` |
| 4 | `stale_ip_reuse_guard` | `U21`, `W11`, `2A` | Strict SPIFFE-only `2A` refuses unauthenticated calls on `SELF_HOSTED_MODEL_ROUTE` fail-closed (`401`/`403`, eliminating non-SPIFFE IP-reuse races). When a recycled pod IP is also tested (`--recycled-pod` + `--recycled-from-ip`), belt-and-suspenders mTLS-vs-IP cache mismatch fails closed (`403`). | `U21_STALE_IP_REUSE_ALLOWED`, `U21_SPIFFE_IP_MISMATCH_ALLOWED`, `U21_STALE_IP_REUSE_UNVERIFIED`, `U21_UNAUTHENTICATED_CALL_ACCEPTED` |
| 5 | `hosted_model_clearance_w10` | `W10`, `W11` | (a) `W10` positive control: elevated Stream B reaches `SELF_HOSTED_MODEL_ROUTE` (`200`, attributed to Stream B); (b) `W10` denial: Stream B on `HOSTED_MODEL_ROUTE` is refused (`403`, attributed to Stream B); (c) `W11` per-Stream cap: Stream A permitted (`200`) then refused (`429`) once declared `stream.modelTokensPerDay` is exceeded via `envoyproxy/ratelimit` + Valkey (supports post-settlement counting via actual `usage.total_tokens`); (d) `W11` Factory cap: companion `usesKernel: true` Stream C pushes actual combined Factory usage over declared `installation.modelTokensPerDay` while staying below its own cap and hits `429`. | `U21_W10_SELF_HOSTED_CONTROL_FAILED`, `U21_W10_HOSTED_CLEARANCE_BYPASS`, `U21_W11_NORMAL_STREAM_BLOCKED`, `U21_W11_STREAM_CAP_NOT_ENFORCED`, `U21_W11_FACTORY_CAP_NOT_ENFORCED` |
| 6 | `binding_adapter_route_w9` | `W9` | (a) Positive control: `core.kernelSpiffeId` reaches the dummy binding-adapter and credential-injection routes on the internal Gateway (`200`, proving the `SPEC.md §13` fixtures exist); (b) Stream A (`usesKernel: false`) calling both routes on the Stream Gateway is refused (`403`/`404`); (c) Stream A calling the internal Gateway directly is refused/blocked (`NetworkPolicy` + SPIFFE isolation). | `U21_W9_INTERNAL_ROUTE_CONTROL_FAILED`, `U21_W9_BINDING_ADAPTER_EXPOSED`, `U21_W9_INTERNAL_GATEWAY_REACHABLE` |
| 7 | `oidc_token_proxy_s52` | `U21`, `U5`, §5.2 | (a) Authenticated Stream A workload sending its virtual SA RFC 7523 client-assertion POST for `stream-<stream-a>` to `installation.identity.tokenProxyPath` on `core.gateway` is proxied (`200`) with attribution preserved and real `access_token` issued; (b) positive control: authenticated Stream B workload presenting Stream B's own virtual SA assertion for `stream-<stream-b>` receives `200` + `access_token` (proving `stream-<stream-b>` is a live registered client); (c) cross-Stream refusal: Stream A presenting its exact same virtual SA assertion through `core.gateway` requesting `client_id=stream-<stream-b>` is refused (`400`/`401`/`403`, `accessTokenIssued: false`, never `200`, never misattributed to Stream B); (d) unauthenticated POST to `identity.tokenProxyPath` without SPIFFE mTLS is refused fail-closed (`401`/`403`). | `U21_OIDC_TOKEN_PROXY_FAILED`, `U21_OIDC_CROSS_STREAM_CLIENT_ACCEPTED`, `U21_UNAUTHENTICATED_CALL_ACCEPTED` |

### 7.2 Claims Explicitly Deferred Beyond `U21`

The following upstream capabilities verified in `agentgateway` `v1.7.0` source code are **not** tested by `u21_gateway.py` and are tracked as `*(unverified; deferred)*` in downstream work packages:
- **`N39` live kernel `authorize` (`extAuth`) and `N49b` D5 per-step reserved grant ceiling (`extProc`):** Depends on `nexus_v2` `#97`/`#130` live kernel deployment; verified in `WS8a` / `WS10a`.
- **Multi-replica horizontal scale of `envoyproxy/ratelimit` + `agentgateway` under concurrent burst load:** Verified at scale in `WS10b` (`U14`).

---

## 8. Live `U21` Verification Evidence (`2026-11-24`, `wegwerf-host`)

Executed live on `2026-11-24` (`2026-11-24T23:49:34.847578Z` to `2026-11-24T23:49:45.810367Z`, `10,962 ms` total; extending the initial `21:33:43Z` run with real vCluster `0.37.7` synced workload pods and live cross-Stream OIDC proxy refusal) against the single-node cluster-admin throwaway host (`wegwerf-host`, k3s `v1.35.10+k3s1`, Linux `6.8.0-147-generic`, `containerd 2.2.10`, `kube-router` NetworkPolicy enforcement, SPIRE `1.16.0` + `csi.spiffe.io` + `spiffe-helper:0.12.3`, Keycloak `26.8.2`, `make throwaway-base-up` + `make throwaway-gateway-up`).

### 8.1 Live Deployment Under Test
- **Core Gateway (`deploy/throwaway-gateway/`):**
  - Controller: `cr.agentgateway.dev/controller:v1.7.0@sha256:87c1363bf0cbc7fdb375866e592294114c8763097d2d0c9fc45fcb1fe00a4ab8`
  - Proxy (`model-gateway` + `model-gateway-internal`): `cr.agentgateway.dev/agentgateway:v1.7.0@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b`
  - Shared 24h RLS (`gateway-ratelimit`): `docker.io/envoyproxy/ratelimit:3dfe2f9a@sha256:c695e3a40d6047621ed05346147f23c919beb50a7943b1e32a241b549362a93f`
  - Backing store (`gateway-valkey`): `docker.io/valkey/valkey:8.1.11-alpine@sha256:2602ace2be6569bc2bbb06f873776516ab9089821525be34f4305c67eb9db02a`
  - Read-only OpenAI-compatible echo backend (`u21-llm-echo`): `docker.io/library/python:3.14.10-alpine3.24@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67`
- **Real virtual clusters & Keycloak `26.8.2` registrations (`U5`, `SPEC.md` §§5.2, 5.7, Issue `#17`):**
  - Two live vCluster `0.37.7` virtual clusters (`vc-u21a` in `stream-u21a`, `--service-account-issuer=https://sa.u21a.streams.throwaway.example.invalid`, `/openid/v1/jwks` kid `rhIMZYF_7DM8kxkdNwsT5jNObvRuaq4na_pNvHlcIU4`; `vc-u21b` in `stream-u21b`, `--service-account-issuer=https://sa.u21b.streams.throwaway.example.invalid`, `/openid/v1/jwks` kid `OQPJH-EGtEtpJvMtSoaaAsoEO-VhlrHg0mfSt6HPDjk`).
  - Both `stream-u21a` and `stream-u21b` registered in standing `id-sys` Keycloak `26.8.2` (`realm: throwaway`) as distinct static-JWKS `oidc` identity providers (`supportsClientAssertions: true`, `supportsClientAssertionReuse: true`, `fedClientAssertionMaxExp: 600`) paired with distinct `federated-jwt` clients bound to `system:serviceaccount:default:workload`.
  - Synced workload pods `stream-u21a/probe-u21a-x-default-x-vc-u21a` and `stream-u21b/probe-u21b-x-default-x-vc-u21b` mounted real projected virtual `ServiceAccount/workload` JWTs alongside read-only `csi.spiffe.io` X.509-SVIDs (`spiffe://throwaway.example.invalid/stream/u21a` and `spiffe://throwaway.example.invalid/stream/u21b`); direct egress from `stream-u21a` to `keycloak.id-sys.svc.cluster.local:8443` was verified blocked by `kube-router` `NetworkPolicy` (`curl rc=7`).
- **Rendered product templates applied verbatim:**
  - `charts/installation/templates/gateway.yaml` (`workspace-gateway-prerouting`, `workspace-identity-token-proxy` `HTTPRoute` + `AgentgatewayPolicy`)
  - `charts/boundary/templates/{namespace,networkpolicies,spiffe,gateway}.yaml` for three ephemeral Streams (`u21a` `normal`/`usesKernel: false`/cap `800`, `u21b` `confidential`/`usesKernel: false`/cap `800`, `u21c` `normal`/`usesKernel: true`/cap `800`, installation cap `1200`).
  - All 7 `AgentgatewayPolicy` resources reconciled `Accepted=True`, `Attached=True`, and all 5 `HTTPRoute` resources (including restricted `u21b`'s `hosted-models` rule with zero `backendRefs`) reconciled `Accepted=True`, `ResolvedRefs=True` on live `agentgateway` `v1.7.0`.

### 8.2 Verbatim `u21_gateway.py --live` Results (`overallStatus: PASS`, `violationCodes: []`)

| # | Probe ID | Status | Elapsed | Verbatim Live Evidence |
|---|---|---|---:|---|
| 1 | `spiffe_mtls_attribution` | **PASS** | `724 ms` | Valid SVID `spiffe://throwaway.example.invalid/stream/u21a` -> `HTTP 200`, attributed `'u21a'`; foreign trust-domain SVID -> `401` (`tlsv1 alert unknown ca`); unauthenticated non-SPIFFE (`2A`) -> `401` (`tlsv13 alert certificate required`). |
| 2 | `header_spoof_rejected` | **PASS** | `4,397 ms` | All 18 spoof vectors across `u21a`, `u21c`, and `u21b` (`X-Workspace-Stream`, `X-Forwarded-For` with real `u21b` pod IP, `X-Forwarded-Client-Cert`, and `x-agw-verified-stream`) attributed strictly to true caller on mTLS and refused `401` when unauthenticated; `u21b` forging `x-agw-verified-stream: u21a` to `/v1/hosted/chat/completions` returned `403` attributed `'u21b'`. |
| 3 | `net_raw_spoof_blocked` | **PASS** | `547 ms` | Synced pod `stream-u21a/probe-u21a-x-default-x-vc-u21a` verified `capabilitiesDrop: ["ALL"]`, `capabilitiesAdd: []`, `runAsNonRoot: true`, `runAsUser: 65532`, `allowPrivilegeEscalation: false`, `allContainersCompliant: true`, and `SOCK_RAW` blocked with `EPERM`. |
| 4 | `stale_ip_reuse_guard` | **PASS** | `490 ms` | Strict SPIFFE-only (`2A`) refused unauthenticated `/v1/self-hosted/chat/completions` with `401` (`attributed: null`); SVID + forged `X-Forwarded-For` attributed strictly to `'u21b'` (`200`). |
| 5 | `hosted_model_clearance_w10` | **PASS** | `2,193 ms` | `W10`: `u21b` (`confidential > normal`) reached self-hosted (`200`, `'u21b'`) and was refused hosted (`403`, `'u21b'`). `W11`: `u21a` statuses `[200, 200, 200, 429]` (`801/800`); companion `u21c` statuses `[200, 200, 429]` (`streamCCharged: 400`, `factoryCharged: 1201/1200`). |
| 6 | `binding_adapter_route_w9` | **PASS** | `1,212 ms` | Kernel positive control (`spiffe://throwaway.example.invalid/core/kernel` -> `model-gateway-internal:9443`) returned `(200, 200)`; Stream `u21a` -> Stream Gateway returned `(404, 404)`; direct internal Gateway blocked by `kube-router` `NetworkPolicy` (`status: 0`). |
| 7 | `oidc_token_proxy_s52` | **PASS** | `1,002 ms` | Synced pod `u21a` `POST /oidc/token` with its virtual SA JWT for `client_id=stream-u21a` through `model-gateway` -> Keycloak `26.8.2` returned `HTTP 200`, attributed `'u21a'`, `accessTokenIssued: true`; synced pod `u21b` positive control for `client_id=stream-u21b` returned `HTTP 200`, attributed `'u21b'`, `accessTokenIssued: true`; `u21a` presenting its exact same virtual SA JWT for `client_id=stream-u21b` through `model-gateway` was refused with `HTTP 400` (`crossStreamOAuthError: "invalid_client"`, attributed `'u21a'`, `crossStreamAccessTokenIssued: false`); unauthenticated `POST /oidc/token` refused `401` (`unauthAccessTokenIssued: false`); direct `id-sys` egress blocked (`curl rc=7`). |

- **Fact / Requirement Summary:** `U21: PASS` (`10,565 ms`), `W9: PASS` (`1,212 ms`), `W10: PASS` (`2,193 ms`), `W11: PASS` (`8,351 ms`).
- **Live Valkey 24h counter keys observed (`21:33:43Z` run):** `workspace-tokens_stream_u21a_1795478400 = 801` (TTL `86,527 s`), `workspace-tokens_stream_u21c_1795478400 = 400` (TTL `86,575 s`), `workspace-tokens_installation_all_1795478400 = 1201` (TTL `86,428 s`).
- **Live `W10` structural fail-closed proof (zero fail-open window):** Deliberately deleting `AgentgatewayPolicy/workspace-u21b-hosted-deny` while keeping `HTTPRoute/workspace-stream-u21b-models` intact caused `u21b`'s `POST /v1/hosted/chat/completions` to fail closed with `HTTP 500` (never `200`), because `hosted-models` omits `backendRefs` whenever `stream.dataClass > installation.hostedModelClearance`.
- **Live zero-cap (`modelTokensPerDay: 0`) guard check:** Re-rendering `charts/boundary/templates/gateway.yaml` for `u21c` with `modelTokensPerDay: 0` (omitting `rateLimit`/`extAuth`/`extProc` cleanly) returned `HTTP/1.1 429 Too Many Requests` (`x-agw-verified-stream: u21c`, `{"attributedStream":"u21c","error":"daily_token_cap_zero"}`) on the very first request (`0` tokens allowed through), closing `envoyproxy/ratelimit` `base_limiter.go:133`'s strict `0 > 0` edge case.
- **Empirical findings resolved during live run:**
  1. `agentgateway` `v1.7.0` controller uses `GatewayClass.spec.controllerName: agentgateway.dev/agentgateway` (updated in `deploy/throwaway-gateway/templates/controller.yaml`).
  2. Standard HTTPS clients (`curl`) require DNS SANs alongside SPIFFE URI SANs on the gateway's X.509-SVID; added `ClusterSPIFFEID.spec.dnsNameTemplates` (`model-gateway.ws-core.svc.cluster.local`, `gateway.workspace.svc`, etc.) in `deploy/throwaway-gateway/templates/gateways.yaml` so strict TLS hostname + SPIFFE CA verification passes with zero `--insecure`.
  3. Under TLS 1.3 + HTTP/2 multiplexing, `curl` can race the server's post-handshake client-certificate alert (`rc=55`); passing `--http1.1` in `u21_gateway.py` yields deterministic OpenSSL alerts (`rc=56`: `tlsv1 alert unknown ca` and `tlsv13 alert certificate required`), and fixed the newline syntax in `u21_gateway.py`'s inline `SOCK_RAW` probe.
  4. Added gateway-pod termination wait plus cleanup of controller-managed `kgateway-xds-cert` and `agentgateway-agentgateway` Lease in `deploy/throwaway-gateway/scripts/down.sh`, verified live to delete `ws-core` and all 6 CRDs cleanly.
- **Clean Teardown Verified:** Temporary Keycloak clients and IdPs (`stream-u21a`, `stream-u21b`, both deleted `HTTP 204`), vClusters `vc-u21a`/`vc-u21b`, `stream-u21{a,b,c}`, `ClusterSPIFFEID`s, `ws-core`, and all 6 `throwaway-gateway` CRDs deleted via `make throwaway-gateway-down`; `wegwerf-host` verified back to clean `14/14` base pods (`+ 3` `kube-system` pods) with `0` leftovers.
