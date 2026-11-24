# Core Gateway Product Survey, Maintenance-Gate Selection, and `U21` Verification Contract

**Feature:** `WS2c` (`SPEC.md` §§3.1 D5/D6/D8, 4.4 item 6, 5.2, 6 `W9`/`W10`/`W11`, 14 Part 3, 14.1 `U21`)  
**Survey snapshot date:** `2026-11-24` (`2026-11-24T01:20:26Z`, verified live via the GitHub REST API and OCI registry manifests)  
**Status:** Offline maintenance-gate survey, technical comparison, declarative CRD mapping, and `U21` probe suite complete. Live `U21` execution on the standing development host, owner sign-off on pinning the selected gateway (and open `rls.proto` / fallback decisions below) in `deps.txt`, and the final `SPEC.md` §4.4 / §6 update await the development host under the owner's go (`AGENTS.md`).

**Marks.** `*(Vorschlag)*` marks a starting convention or parameter without an external source until measurement or an owner decision replaces it. `*(unverified; U21)*` marks a product runtime behaviour inferred from upstream source code or documentation that `harness/probes/early/u21_gateway.py --live` must prove on the development host (`SPEC.md §14.1`). `*(unverified; deferred)*` marks product runtime behaviour verified only in upstream source code whose live verification belongs to a downstream work package (`WS3b`, `WS8a`, or `WS10a`; listed explicitly in §7.2).

---

## 1. Decision Summary

**Recommended Core Gateway:** **`agentgateway`** (`agentgateway/agentgateway`, Linux Foundation / `LF Projects, LLC`), targeting release **`v1.7.0`** (published `2026-10-27`, 28 days old on `2026-11-24`, Apache-2.0).

Why `agentgateway` is the strongest maintained open-source fit over Envoy Gateway + Envoy, Kong OSS, and Apache APISIX OSS:

1. **Core gateway passes `D8` cleanly with zero commercial or licence-gated edition:** `agentgateway/agentgateway` is 100% Apache-2.0 under `LF Projects, LLC` (`CHARTER.md`), holds **6,385 stars**, **28 distinct commit authors** across the last 100 commits in the last 12 months, an active commit on `2026-11-24`, and a stable release `v1.7.0` older than 7 days (`2026-10-27`). By contrast, Kong OSS gates mTLS client-certificate auth and LLM token rate limiting behind commercial Kong Enterprise (`D8` / `W32` disqualifier).
2. **Native arbitrary SPIFFE X.509-SVID peer extraction (`U21`):** `agentgateway` `v1.7.0` includes a built-in SPIFFE Workload API client (`crates/agentgateway/src/control/spiffe.rs`), Gateway listener option `agentgateway.dev/tls-certificate-source: SPIFFE`, and `PeerIdentityMode::Spiffe` (`crates/agentgateway/src/transport/tls.rs`) that populates `source.spiffeId` from the first `spiffe://` URI SAN for **any** SPIFFE ID shape — directly supporting `spiffe://<core.trustDomain>/stream/<name>` without requiring Istio's `/ns/<ns>/sa/<sa>` format *(unverified; U21)*.
3. **Native LLM token accounting (`W11`) + CEL policy engine (`W10`) + Envoy `ext_authz` / `ext_proc` hooks (`D5`, `N49b` `#130`, `N39` `#97`):** `AgentgatewayPolicy` (`agentgateway.dev/v1alpha1`) natively pairs streaming and non-streaming LLM response token accounting (`llm.totalTokens`, zero prices in declarations or kernel per `W21`), fail-closed CEL authorization (`Allow`/`Require`), fail-closed `extAuth` (gRPC/HTTP), fail-closed `extProc` (Envoy v3 gRPC), and `PreRouting` header sanitization — whereas Envoy Gateway + Envoy requires deploying an additional LLM `ext_proc` router just to count tokens at all *(unverified; U21 / deferred)*.
4. **Minimal Mode C footprint:** Single Rust data-plane binary + Go Gateway API controller, supporting deterministic Mode C refusal (`DirectResponse` 503) with zero model dependency on its control path (`SPEC.md §11`, `W41`).

### Two Open Companion Decisions Requiring Owner Sign-Off (Recorded Transparently)

No candidate surveyed delivers **multi-replica 24-hour (`day`) token caps (`W11`)** and **synchronous Pod-UID recycled-IP verification (`U21` non-SPIFFE fallback)** out of the box with zero companion gaps under strict `D8` and `AGENTS.md` rule 2 ("code exists only for what a chart cannot do, and that code is the one controller in Rust"). Both gaps are recorded explicitly rather than hidden behind unnamed services:

1. **Multi-replica daily (`day`) token-quota backend (`W11` — affects BOTH `agentgateway` and Envoy Gateway):**
   - In `agentgateway` `v1.7.0`, `AgentgatewayPolicy.spec.traffic.rateLimit.local` enumerates `LocalRateLimitUnit` as `Seconds | Minutes | Hours` (no `Days`, per-replica in-memory only), and `crates/agentgateway/src/http/budget/` (PostgreSQL/SQLite persistent rolling-window budgets) attaches only to standalone API keys in `v1.7.0`.
   - Multi-replica `24h` (`day`) enforcement via `GlobalRateLimit` (`rls.proto`, `unit: Tokens`, `limitOverride` supporting `"unit": "day"`, `failureMode: FailClosed`) requires an `rls.proto` server. **Neither surveyed standalone OSS `rls.proto` server currently passes all `D8` gates:** `envoyproxy/ratelimit` (`2,720` stars, Apache-2.0) has had no formal release since `v1.4.0` (`2020-03-16`), and `Kuadrant/limitador` (`v2.6.0` of `2026-10-27`, Apache-2.0) holds only `92` stars (`< 1,000`).
   - **Owner options before production HA `W11`:**
     - **(a)** Grant a recorded `D8` star exception (like `D11`/`D20`) for `Kuadrant/limitador` (`v2.6.0`, Apache-2.0, active releases, 92 stars), **or**
     - **(b)** Grant a recorded `D8` release-cadence exception for digest-pinned `envoyproxy/ratelimit` (`2,720` stars, Apache-2.0, active commits, matching Envoy Gateway `v1.10.0`'s own default), **or**
     - **(c)** Adopt `agentgateway` persistent `budget` once upstream exposes it on `AgentgatewayPolicy`, **or**
     - **(d)** Host a minimal `rls.proto` token-counter endpoint inside the single Rust `workspace-controller` (requires an explicit `SPEC.md` amendment under `AGENTS.md` rule 2).
   - *Even with this shared RLS gap, `agentgateway` decisively beats Envoy Gateway because `agentgateway` counts LLM tokens natively (`llm.totalTokens`) without requiring a third LLM-parsing `ext_proc` service.*
2. **Non-SPIFFE fallback IP-recycling guard (`U21` — affects ALL four candidates):**
   - `agentgateway` `v1.7.0` natively resolves TCP peer IP (`source.rawAddress`) to `source.unverifiedWorkload.namespace` via its Kubernetes controller's workload syncer (`controller/pkg/syncer/workloads.go`, zero extra code), and CEL can fail closed on any mTLS-vs-IP cache mismatch (`has(source.spiffeId) && has(source.unverifiedWorkload) && source.unverifiedWorkload.namespace != 'stream-<name>'`) *(unverified; U21)*.
   - However, **no** surveyed gateway provides a built-in synchronous Pod-UID IP-reuse barrier during async Kubernetes xDS cache propagation for non-mTLS connections.
   - **Owner options (no unnamed custom service permitted under `AGENTS.md` rule 2):**
     - **(a) Zero custom code (recommended starting path *(Vorschlag)*):** Rely on SPIFFE X.509-SVID mTLS (`csi.spiffe.io`) as primary identity, and for non-SPIFFE fallback pair `agentgateway`'s native `source.unverifiedWorkload.namespace` with host CNI IPAM IP-reuse cooldown (`factory-iac`, cooldown strictly greater than observed controller xDS sync latency, verified live in `U21` *(unverified; U21)*), refusing unmapped IPs fail-closed (`403`).
     - **(b) Strict SPIFFE-only policy:** Require SPIFFE mTLS (`csi.spiffe.io`) on all workload pods calling `core.gateway` (eliminates IP-reuse races entirely; requires updating `SPEC.md §6` to retire non-SPIFFE fallback).
     - **(c) Controller-hosted `extAuth` verifier:** If live `U21` shows CNI IPAM cooldown cannot guarantee zero stale-IP reuse for non-SPIFFE pods, host the Pod-UID `extAuth` endpoint inside the single Rust `workspace-controller` via an explicit `SPEC.md` update (`AGENTS.md` rule 2).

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
| **`agentgateway`** *(core proxy + controller)* | `agentgateway/agentgateway` | `false` | `6,385` | `agentgateway` (Org; LF Projects, LLC) / `28` | `04099682aad7` (`2026-11-24`) | `v1.7.0` (`2026-10-27`) | **`v1.7.0`** (`2026-10-27`, 28d) | `Apache-2.0`; 100% OSS, no commercial edition or licence-gated features | **PASS** *(core)*; **OPEN** *(HA daily RLS companion — see §1)* |
| **Envoy Gateway** | `envoyproxy/gateway` | `false` | `3,162` | `envoyproxy` (Org; CNCF) / `32` | `fa68f41a8644` (`2026-11-23`) | `v1.10.0` (`2026-11-06`); `v1.9.4` (`2026-11-17`) | **`v1.10.0`** (`2026-11-06`, 18d) | `Apache-2.0`; 100% OSS | **PASS** *(control plane)*; **OPEN** *(HA daily RLS + LLM `ext_proc`)* |
| ↳ **Envoy Proxy** | `envoyproxy/envoy` | `false` | `29,284` | `envoyproxy` (Org; CNCF) / `39` | `5d145b4c7c43` (`2026-11-24`) | `v1.40.2` (`2026-10-27`) | **`v1.40.2`** (`2026-10-27`, 28d) | `Apache-2.0`; 100% OSS | **PASS** *(data plane)* |
| ↳ **Agent Router** *(formerly `envoyproxy/ai-gateway`, LLM `ext_proc`)* | `theagentrouter/agent-router` | `false` | `2,438` | `theagentrouter` (Org) / active | pushed `2026-11-23` | `v1.3.0` (`2026-11-18`, 6d) | `v1.2.1` (`2026-11-06`, 18d) | `Apache-2.0`; extra stack required for Envoy token counting | **PASS** *(companion)* |
| **Shared RLS candidate A:** Envoy RateLimit | `envoyproxy/ratelimit` | `false` | `2,720` | `envoyproxy` (Org) / `36` | `0060f4cc34b1` (`2026-11-21`) | `v1.4.0` (`2020-03-16`) | None (commit-hash image `5ae0682e` only) | `Apache-2.0` | **FAIL** *(no release within 12 months)* |
| **Shared RLS candidate B:** Limitador | `Kuadrant/limitador` | `false` | `92` | `Kuadrant` (Org) / active | pushed `2026-11-23` | `v2.7.0` (`2026-11-23`, 1d) | `v2.6.0` (`2026-10-27`, 28d) | `Apache-2.0` | **FAIL** *(92 stars < 1,000)* |
| **Kong OSS** | `Kong/kong` | `false` | `44,408` | `Kong` (Org) / `11` | `e329db8a35cc` (`2026-11-23`) | `3.9.5` (`2026-11-19`, 5d) | `3.9.4` (`2026-10-12`, 43d) | `Apache-2.0` OSS repo, **but `mtls-auth`, `ai-rate-limiting-advanced`, `rate-limiting-advanced`, `ai-proxy-advanced`, and `openid-connect` are Enterprise-only** (verified in `3.9.4` `kong/plugins/`) | **FAIL** (`D8` / `W32` commercial gating on required features) |
| **Apache APISIX OSS** | `apache/apisix` | `false` | `17,365` | `apache` (Org; ASF) / `19` | `bd310c5782e4` (`2026-11-23`) | `3.21.0` (`2026-11-19`, 5d) | `3.20.0` (`2026-11-11`, 13d) | `Apache-2.0`; 100% OSS | **PASS** *(requires Redis for multi-replica `ai-rate-limiting`)* |
| ↳ **APISIX Ingress Controller** | `apache/apisix-ingress-controller` | `false` | `1,153` | `apache` (Org; ASF) / `22` | `9b8f7099a9a1` (`2026-11-09`) | `2.2.0` (`2026-08-18`) | `2.2.0` (`2026-08-18`, 98d) | `Apache-2.0`; 100% OSS | **PASS** *(near star floor)* |

Sources (all fetched `2026-11-24`):
- `https://github.com/agentgateway/agentgateway` and `https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0`
- `https://github.com/envoyproxy/gateway` and `https://github.com/envoyproxy/gateway/releases/tag/v1.10.0`
- `https://github.com/envoyproxy/envoy` and `https://github.com/envoyproxy/envoy/releases/tag/v1.40.2`
- `https://github.com/envoyproxy/ratelimit` and `https://github.com/envoyproxy/ratelimit/releases/tag/v1.4.0`
- `https://github.com/theagentrouter/agent-router` and `https://github.com/theagentrouter/agent-router/releases/tag/v1.2.1`
- `https://github.com/Kuadrant/limitador` and `https://github.com/Kuadrant/limitador/releases/tag/v2.6.0`
- `https://github.com/Kong/kong` and `https://github.com/Kong/kong/releases/tag/3.9.4`
- `https://github.com/apache/apisix` and `https://github.com/apache/apisix/releases/tag/3.20.0`
- `https://github.com/apache/apisix-ingress-controller` and `https://github.com/apache/apisix-ingress-controller/releases/tag/2.2.0`

---

## 3. Technical Criteria Matrix (All Seven Layer + Kernel Requirements)

Every product runtime behaviour below is inferred from upstream source code of the eligible pinned release and marked `*(unverified; U21)*` (covered by `u21_gateway.py`) or `*(unverified; deferred)*` (covered in `WS3b`/`WS8a`/`WS10a`; see §7.2).

| Criterion | `agentgateway` (`v1.7.0`) — **Selected** | Envoy Gateway (`v1.10.0`) + Envoy (`v1.40.2`) | Kong OSS (`3.9.4`) | Apache APISIX OSS (`3.20.0`) |
|---|---|---|---|---|
| **1. Maintenance Gate (`D8`)** | **PASS (core); OPEN (HA daily RLS companion):** Core proxy & controller (`6,385` stars, Apache-2.0, `v1.7.0` 28d old) pass cleanly; multi-replica `24h` `rls.proto` server requires an owner decision (§1). | **PASS (core); OPEN (HA daily RLS + LLM `ext_proc`):** EG (`3,162`) and Envoy (`29,284`) pass; requires the same `rls.proto` decision PLUS an extra LLM `ext_proc` stack (`theagentrouter/agent-router`). | **FAIL:** `mtls-auth` and `ai-rate-limiting-advanced` are commercial Kong Enterprise only. | **PASS:** Core (`17,365` stars, `3.20.0` 13d old) and ingress controller (`1,153` stars, `2.2.0`) pass; multi-replica token cap uses Redis/Valkey. |
| **2. Caller Stream ID: SPIFFE mTLS + Fail-Closed IP Fallback (`U21`, `A-02`)** | **STRONG (fallback IP-reuse barrier open to §1 decision):** Native `SpiffeClient` + `agentgateway.dev/tls-certificate-source: SPIFFE` + `PeerIdentityMode::Spiffe` exposes `source.spiffeId` (`spiffe://<td >/stream/<name>`) directly in CEL (`transport/tls.rs:1178`). Native TCP peer `source.rawAddress` and controller-synced `source.unverifiedWorkload.namespace` (`cel/types.rs:289`); paired with `PreRouting` header stripping, disabled `proxyProtocol`, CEL SPIFFE-vs-IP cross-check, and CNI IPAM IP-reuse cooldown (or controller `extAuth`, §1) *(unverified; U21)*. | **MEDIUM:** Downstream mTLS via `ClientTrafficPolicy` `clientValidation` + `XForwardedClientCert: SanitizeSet` (`URI`), requiring string/regex parsing of `XFCC`; `RateLimitSelectCondition` lacks native SPIFFE URI match. No built-in Kubernetes pod-IP workload discovery store; requires custom `ext_authz` for pod-IP fallback *(unverified; U21)*. | **FAIL (OSS):** `mtls-auth` is Enterprise-only (absent in `3.9.4` `kong/plugins/`). No native SPIFFE Workload API client or Kubernetes pod-IP-to-Stream attribution. | **WEAK:** OpenResty/NGINX mTLS (`apisix/ssl.lua`) exposes Subject DN (`$ssl_client_s_dn`), not X.509 URI SANs (`spiffe://...`), requiring custom Lua `resty.openssl.x509` extraction plus custom Lua/external pod-IP lookup and IP-reuse guard *(unverified; U21)*. |
| **3. Per-Stream & Factory Daily Token Caps (`W11`)** | **STRONG token parser; OPEN HA daily RLS:** Native streaming & non-streaming LLM token counting (`llm.totalTokens`, zero prices per `W21`). `GlobalRateLimit` (`unit: Tokens`, `failureMode: FailClosed`, CEL `limitOverride` supporting `unit: "day"`) enforces both per-Stream (`stream.modelTokensPerDay`) and Factory (`installation.modelTokensPerDay`) descriptors in one policy *(unverified; U21)* — **depends on an owner-approved `rls.proto` server (§1)** (`LocalRateLimit` CRD unit stops at `Hours`; persistent `budget` is standalone API-key-only in `v1.7.0`). | **WEAK (extra stack + same RLS dependency):** `BackendTrafficPolicy` `RateLimitCostFrom` supports only `Number` or dynamic `Metadata` (`ratelimit_types.go:198`); has no built-in LLM token counter. Requires adding an LLM `ext_proc` (`theagentrouter/agent-router` or custom) **and** solving the exact same `rls.proto` D8 gap *(unverified; U21)*. | **FAIL (OSS):** `ai-rate-limiting-advanced` and `rate-limiting-advanced` are Enterprise-only. OSS `rate-limiting` counts HTTP requests only. | **MEDIUM:** OSS `ai-rate-limiting.lua` (`3.20.0`) counts `total_tokens` across `local`/`redis` with custom `rules` (`key`, `time_window: 86400`), defaulting `rejected_code` to `503` (must override to `429`). Lacks native SPIFFE-keyed descriptor composition without custom Lua *(unverified; U21)*. |
| **4. `dataClass` vs `hostedModelClearance` Route Denial (`W10`)** | **STRONG:** Per-Stream `HTTPRoute` forwards hosted-model traffic only when `stream.dataClass <= installation.hostedModelClearance`, and attaches an explicit `DirectResponse` `403` `AgentgatewayPolicy` on the hosted-model rule when above clearance *(unverified; U21)*. | **STRONG:** `SecurityPolicy` `Authorization` (`authorization_types.go`, default `Deny`) with CEL rules or separate `HTTPRoute`s denies hosted-model routes (`403`) once caller identity is established *(unverified; U21)*. | **WEAK (OSS):** Requires custom Lua `pre-function` after solving missing OSS mTLS identity. | **MEDIUM:** `consumer-restriction` / custom route matchers can deny hosted routes (`403`) once custom Lua maps SPIFFE/IP identity to a Stream consumer *(unverified; U21)*. |
| **5. Route Separation (`W9`)** | **STRONG:** Separate `Gateway` resources/listeners: Stream-facing `core.gateway` mounts zero binding-adapter or credential-injection `HTTPRoute`s (`404`/`403`); internal binding-adapter listener lives on a disjoint internal `Gateway` blocked by Stream `NetworkPolicy` and guarded by `Require` `source.spiffeId == core.kernelSpiffeId` *(unverified; U21)*. | **STRONG:** Separate `Gateway` / listener isolation plus `SecurityPolicy` default-deny `Authorization` achieves equivalent separation *(unverified; U21)*. | **MEDIUM:** Separate internal Kong listen port / proxy instance possible, but lacks declarative Gateway API listener isolation and SPIFFE principal checks in OSS. | **MEDIUM:** Separate APISIX listener / admin-plane route separation possible, but lacks native SPIFFE principal authorization without custom Lua *(unverified; U21)*. |
| **6. Proxied Zentrale OIDC Token Endpoint (§5.2)** | **STRONG:** Standard Gateway API `HTTPRoute` on Stream `Gateway` matching `Exact` `identity.tokenProxyPath`, forwarding workload RFC 7523 JWT client assertions to `identity.issuer`'s token endpoint without opening `identity.service` or `identity.egressCidrs` to workload pods *(unverified; U21)*. | **STRONG:** Standard Gateway API `HTTPRoute` on Stream `Gateway` matching `Exact` `identity.tokenProxyPath` *(unverified; U21)*. | **STRONG:** Standard Kong Route + Service proxy on `identity.tokenProxyPath`. | **STRONG:** Standard APISIX Route + `proxy-rewrite` on `identity.tokenProxyPath`. |
| **7. Kernel Extensibility (`D5` `#130` `N49b` & Live `authorize` `#97` `N39`)** | **STRONG:** First-class `AgentgatewayPolicy.spec.traffic.extAuth` (gRPC/HTTP, `FailClosed` default) and `extProc` (Envoy v3 gRPC, `FailClosed` default, CEL `requestAttributes`/`responseAttributes` and `metadataContext`) pass verified `source.spiffeId`, round reference (`run`, `state`, `case`), and `llm.totalTokens` to kernel hooks for live `authorize` (`N39`) and per-step grant ceiling checks (`N49b`) *(unverified; deferred to WS3b/WS8a)*. | **STRONG:** First-class `SecurityPolicy.spec.extAuth` and `EnvoyExtensionPolicy.spec.extProc` (Envoy v3 gRPC, fail-closed configurable) support both `N39` and `N49b` *(unverified; deferred)*. | **WEAK (OSS):** No native Envoy `ext_authz`/`ext_proc` gRPC protocol; requires custom Lua/PDK plugins maintained outside upstream. | **WEAK:** No Envoy `ext_authz`/`ext_proc` gRPC protocol; relies on APISIX-specific Unix-socket `ext-plugin-pre-req`/`ext-plugin-post-resp` runners or custom Lua plugins *(unverified; deferred)*. |

---

## 4. Recommended Architecture and Declarative Per-Stream API (`SPEC.md` §4.4 Item 6 & §6)

### 4.1 Namespace Placement, Syncer Isolation, and Policy Merge Rules (Closing `WS3b`'s `shortcut:`)

In `WS3b`, `charts/boundary/templates/gateway.yaml` renders a temporary `shortcut:` `ConfigMap` (`workspace-gateway-<stream>`) inside `stream-<name>` until `WS2c` selects the gateway product and its CRD. Moving to `agentgateway` `v1.7.0` native CRDs resolves both the syncer-isolation gap and policy-merge pitfalls:

1. **Syncer isolation (`W5`, `W29`):** Although Gateway API `LocalPolicyTargetReference` only requires `AgentgatewayPolicy` to sit in the same namespace as its target `HTTPRoute` (and `HTTPRoute` itself can sit in any namespace permitted by `allowedRoutes`), placing **both** the per-Stream `HTTPRoute` and its `AgentgatewayPolicy` in `<core.gateway.namespace>` (split from `installation.core.gateway.service`) — and setting `allowedRoutes.namespaces.from: Same` on the Stream `Gateway` listeners — keeps every gateway policy completely outside `stream-<name>`, where the vCluster syncer holds a namespace-scoped `Role`. This is already anticipated by `SPEC.md §4.4` (*"and the gateway namespace if gateway settings are rendered there in part 3"*).
2. **Safe policy merge semantics for Factory + Stream caps (`W3`, `W6`, `W11`):** Source inspection of `agentgateway` `v1.7.0` (`controller/api/v1alpha1/agentgateway/agentgateway_policy_types.go:108–183`) shows that `PostRouting` `Traffic` policies merge at **field level** (`Gateway` < `Listener` < `Route` < `Route Rule`), NOT by deep-merging lists — so a Route-level `traffic.rateLimit` would **replace** a Gateway-level `traffic.rateLimit` under `PolicyInheritanceDefault`, while `PolicyInheritanceOverride` would suppress lower-level policies altogether *(source-read v1.7.0; unverified; deferred to WS3b)*. Meanwhile, `PolicyPhasePreRouting` and `PolicyPhasePostRouting` execute as independent phases (`agentgateway_policy_types.go:960`, `*(unverified; deferred to WS3b)*`), and `PreRouting` does not support `rateLimit`.
   - **Design consequence:** Do **not** split `rateLimit` across a Gateway-level `PostRouting` policy and a Route-level `PostRouting` policy. Instead, each Stream's Route-level `AgentgatewayPolicy` emits **both** `GlobalRateLimit` descriptors (`stream` and `factory`) in the same `traffic.rateLimit.global.descriptors` list — either referencing RLS-configured limits by key (decoupling `installation.modelTokensPerDay` into a single installation-level RLS ConfigMap/object) or passing both declared `limitOverride` values deterministically. Both descriptors execute on every request with zero field-merge shadowing.
   - Similarly, `PreRouting` identity header stripping (`transformation`) runs independently of `PostRouting` `extAuth` (kernel `authorize` on `usesKernel: true` Streams) *(unverified; deferred to WS3b)*.

### 4.2 End-to-End Request Attribution & Anti-Spoofing Flow (`U21`, `A-02`)

```text
Stream workload pod
  │  (1) Primary: SPIFFE X.509-SVID mTLS (spiffe://<trustDomain>/stream/<name>)
  │      via csi.spiffe.io read-only ephemeral volume (A8, U23)
  │  (2) Fallback: pods without csi.spiffe.io -> TCP peer IP (source.rawAddress)
  │      resolved via native source.unverifiedWorkload.namespace + CNI IPAM cooldown
  │      (or controller extAuth per §1 option c); A8 drops NET_RAW; proxyProtocol disabled
  ▼
Core Gateway (agentgateway v1.7.0, namespace <core.gateway.namespace>,
              allowedRoutes.namespaces.from: Same)
  ├─ Listener `stream-mtls`: agentgateway.dev/tls-certificate-source: SPIFFE (mTLS)
  ├─ Listener `stream-fallback` *(Vorschlag; omitted if §1 option b SPIFFE-only is chosen)*:
  │    server-TLS listener without client cert requirement for non-csi.spiffe.io pods
  │    - NEITHER listener mounts binding-adapter or credential-injection HTTPRoutes (W9)
  ├─ Installation-level PreRouting AgentgatewayPolicy (phase: PreRouting)
  │    - Unconditionally strips inbound X-Workspace-Stream, X-Forwarded-For,
  │      X-Forwarded-Client-Cert, and internal x-agw-verified-stream *(Vorschlag)* headers
  │    - Derives verified Stream strictly from:
  │        a) `source.spiffeId` matching `spiffe://<trustDomain>/stream/<name>` (and
  │           refuses fail-closed `403` whenever `has(source.unverifiedWorkload)`
  │           reports a namespace != `stream-<name>` — SPIFFE/IP mismatch guard), OR
  │        b) on `stream-fallback` when `!has(source.spiffeId)`, native
  │           `source.unverifiedWorkload.namespace` guarded by CNI IPAM IP-reuse cooldown
  │           (or controller extAuth per §1), refusing unmapped/stale IPs with `403`
  │    - Stamps trusted internal header `x-agw-verified-stream: <name>` *(Vorschlag)*
  ├─ Installation-level HTTPRoute: Exact `identity.tokenProxyPath` -> identity token endpoint (§5.2)
  └─ Per-Stream HTTPRoute `workspace-stream-<name>-models` (matches `x-agw-verified-stream: <name>`)
       ├─ Rule `hosted-models`:
       │    - When `stream.dataClass <= installation.hostedModelClearance`: forwards to
       │      configured hosted-model backend (`W10`)
       │    - When `stream.dataClass > installation.hostedModelClearance`: attached
       │      `AgentgatewayPolicy` (`sectionName: hosted-models`) returns `DirectResponse` `403` (`W10`)
       ├─ Rule `self-hosted-models`: forwards to configured self-hosted model backend
       └─ Per-Stream AgentgatewayPolicy `workspace-stream-<name>` (PostRouting)
            ├─ `authorization` (`Require`): belt-and-suspenders CEL check on `source.spiffeId`
            │    (or fallback `source.unverifiedWorkload.namespace`) == `<name>`
            ├─ `rateLimit.global` (`FailClosed`, `unit: Tokens`): BOTH descriptors in one list:
            │    1) `stream: <name>` -> `stream.modelTokensPerDay` (`day`)
            │    2) `factory: <installation.factory>` -> `installation.modelTokensPerDay` (`day`) (`W11`)
            └─ When `stream.usesKernel == true` *(deferred to WS3b/WS8a)*:
                 ├─ `extAuth` (`FailClosed`) -> kernel live `authorize` (`N39`, `#97`)
                 └─ `extProc` (`FailClosed`) -> D5 per-step reserved grant ceiling (`N49b`, `#130`)
```

*Note on `W9` internal routes:* Binding-adapter and credential-injection backends attach ONLY to a separate internal `Gateway` (`<core.gateway.internalGateway>` *(Vorschlag)*) on a separate Service/port blocked from every `stream-*` namespace by default-deny `NetworkPolicy` (`SPEC.md §5.2`) **and** guarded by an `AgentgatewayPolicy` `Require` rule accepting only `has(source.spiffeId) && source.spiffeId == '<core.kernelSpiffeId>'` *(unverified; U21)*.

### 4.3 Exact Mapping: `WS3b` `gateway.yaml` `shortcut:` ConfigMap -> `agentgateway` `v1.7.0` CRDs

| `WS3b` `ConfigMap` (`policy.yaml`) field | Target `agentgateway` `v1.7.0` Resource & Field | Owner / Writer (`W6`) |
|---|---|---|
| `stream: <name>` | `HTTPRoute/workspace-stream-<name>-models` (`headers: [x-agw-verified-stream=<name>]` *(Vorschlag)*) + `AgentgatewayPolicy/workspace-stream-<name>` in `<core.gateway.namespace>` (omitted when `lifecycle == detached`) | `charts/boundary` (Stream Application) |
| `spiffeId: spiffe://<td >/stream/<name>` | `AgentgatewayPolicy.spec.traffic.authorization` (`Require` CEL expression) + `rateLimit.global.descriptors[stream]` | `charts/boundary` (Stream Application) |
| `dataClass`, `hostedModelClearance`, `hostedModelsAllowed` | Hosted-model backend forward vs explicit `DirectResponse` `403` `AgentgatewayPolicy` (`workspace-stream-<name>-hosted-deny`) targeting `sectionName: hosted-models` (`W10`) | `charts/boundary` (Stream Application) |
| `modelTokensPerDay` | `AgentgatewayPolicy/workspace-stream-<name>` -> `spec.traffic.rateLimit.global.descriptors[stream]` (`unit: Tokens`, `day`, `failureMode: FailClosed`) (`W11`) | `charts/boundary` (Stream Application) |
| `installationModelTokensPerDay` | Co-declared `descriptors[factory]` in `rateLimit.global` referencing the single installation-wide RLS quota (`installation.modelTokensPerDay`, `W3`, `W11`), avoiding `PostRouting` Gateway-vs-Route merge shadowing | `charts/boundary` + `charts/installation` (RLS config) |
| `bindingAdapterRoutesDenied: true` | Structural absence of binding-adapter `HTTPRoute`s on Stream `Gateway` + disjoint internal `Gateway` requiring `core.kernelSpiffeId` (`W9`) | `factory-iac` + `charts/installation` |
| `stepGrantRequired: <usesKernel>` | Conditional `spec.traffic.extAuth` (kernel `authorize`, `N39`) + `spec.traffic.extProc` (D5 step grant, `N49b`) with `failureMode: FailClosed` on `AgentgatewayPolicy/workspace-stream-<name>` | `charts/boundary` (Stream Application) |

### 4.4 Declarative Per-Stream YAML Sketch (`agentgateway` `v1.7.0`, Rendered into `<core.gateway.namespace>`)

The sketch below illustrates the declarative shape rendered by `charts/boundary` (omitted completely when `lifecycle == detached`). Every backend name, service port, route prefix, and internal header name below is a `*(Vorschlag)*` placeholder that `WS3b` / `SPEC.md §4.2` must supply through `installation.yaml` (never hardcoded in charts, `AGENTS.md` rule 3 / `W7`). Schema field names were checked against `agentgateway` `v1.7.0` `controller/api/v1alpha1/agentgateway/agentgateway_policy_types.go`; runtime CEL and CRD reconciliation behaviour is `*(unverified; U21 / deferred)*`:

```yaml
# Rendered only while stream.lifecycle != "detached".
# Placed in <core.gateway.namespace> (outside stream-<name> and syncer Role scope).
# All <...> values come from installation.yaml / stream declaration (W7); route prefixes,
# internal header name, and backend/service names below are *(Vorschlag)*.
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
      name: <core.gateway.name>
      sectionName: stream-mtls
    - group: gateway.networking.k8s.io
      kind: Gateway
      name: <core.gateway.name>
      sectionName: stream-fallback # *(Vorschlag; omit if SPIFFE-only)*
  rules:
    # Hosted-model rule (path prefix `/v1/hosted/` *(Vorschlag)*):
    # - When hostedModelsAllowed == true: backendRefs forwards to <hosted-models-backend> *(Vorschlag)*.
    # - When hostedModelsAllowed == false: attached DirectResponse policy below returns 403 (W10).
    - name: hosted-models
      matches:
        - path:
            type: PathPrefix
            value: /v1/hosted/
          headers:
            - type: Exact
              name: x-agw-verified-stream # *(Vorschlag; stripped in PreRouting)*
              value: <name>
      backendRefs:
        - group: agentgateway.dev
          kind: AgentgatewayBackend
          name: <hosted-models-backend> # *(Vorschlag; from installation.yaml)*
    # Self-hosted model rule (path prefix `/v1/self-hosted/` *(Vorschlag)*): always allowed within caps.
    - name: self-hosted-models
      matches:
        - path:
            type: PathPrefix
            value: /v1/self-hosted/
          headers:
            - type: Exact
              name: x-agw-verified-stream # *(Vorschlag)*
              value: <name>
      backendRefs:
        - group: agentgateway.dev
          kind: AgentgatewayBackend
          name: <self-hosted-models-backend> # *(Vorschlag; from installation.yaml)*
---
# Rendered ONLY when stream.dataClass > installation.hostedModelClearance (W10):
# Explicit DirectResponse 403 on sectionName `hosted-models` (avoids ambiguous 404).
apiVersion: agentgateway.dev/v1alpha1
kind: AgentgatewayPolicy
metadata:
  name: workspace-stream-<name>-hosted-deny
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
    # Belt-and-suspenders fail-closed Stream identity check using has() to guard optional CEL fields
    # *(unverified; U21)*. Also rejects any mTLS/workload-cache namespace disagreement.
    authorization:
      action: Require
      policy:
        matchExpressions:
          - >-
            (has(source.spiffeId)
              && source.spiffeId == 'spiffe://<core.trustDomain>/stream/<name>'
              && (!has(source.unverifiedWorkload) || source.unverifiedWorkload.namespace == 'stream-<name>'))
            || (!has(source.spiffeId)
              && has(source.unverifiedWorkload)
              && source.unverifiedWorkload.namespace == 'stream-<name>')
    # Per-Stream AND Factory daily token caps emitted in ONE policy to prevent PostRouting merge
    # shadowing (W11; depends on §1 owner-approved rls.proto backend; unverified; U21).
    rateLimit:
      global:
        backendRef:
          group: ""
          kind: Service
          name: <rls-service-name> # *(Vorschlag; from installation.yaml)*
          port: 8081               # *(Vorschlag; from installation.yaml)*
        failureMode: FailClosed
        domain: workspace-tokens   # *(Vorschlag)*
        descriptors:
          - unit: Tokens
            entries:
              - name: stream
                expression: "'<name>'"
            limitOverride: "'{\"unit\":\"day\",\"requestsPerUnit\":<stream.modelTokensPerDay>}'"
          - unit: Tokens
            entries:
              - name: factory
                expression: "'<installation.factory>'"
            limitOverride: "'{\"unit\":\"day\",\"requestsPerUnit\":<installation.modelTokensPerDay>}'"
    # Rendered ONLY when stream.usesKernel == true (D5 #130 N49b & live authorize #97 N39;
    # unverified; deferred to WS3b/WS8a). Service coordinates parameterized from installation.yaml.
    extAuth:
      backendRef:
        group: ""
        kind: Service
        name: <kernel-authz-service> # *(Vorschlag; from installation.yaml)*
        port: 9001                   # *(Vorschlag; from installation.yaml)*
      failureMode: FailClosed
      grpc:
        contextExtensions:
          stream: "'<name>'"
          spiffe_id: "has(source.spiffeId) ? source.spiffeId : ''"
    extProc:
      backendRef:
        group: ""
        kind: Service
        name: <kernel-grant-proc-service> # *(Vorschlag; from installation.yaml)*
        port: 9002                        # *(Vorschlag; from installation.yaml)*
      failureMode: FailClosed
      requestAttributes:
        workspace.stream: "'<name>'"
        workspace.spiffe_id: "has(source.spiffeId) ? source.spiffeId : ''"
      responseAttributes:
        workspace.tokens_total: "string(llm.totalTokens)"
```

*Follow-ups deferred to `WS3b` / `charts/installation` / `workspace-controller` once owner sign-off and live `U21` complete:*
- Extend `installation.yaml` (`SPEC.md §4.2`) with explicit schema fields for gateway backend names, RLS service coordinate, and kernel `extAuth`/`extProc` service coordinates (zero hardcoded names per `W7`).
- `charts/installation/templates/host-appproject.yaml`: add `<core.gateway.namespace>` to `destinations` and allow-list `gateway.networking.k8s.io/HTTPRoute` and `agentgateway.dev/AgentgatewayPolicy` in `namespaceResourceWhitelist`.
- `workspace-controller` read-only `ClusterRole` (`SPEC.md §5.6`): include `get`/`list`/`watch` on `httproutes.gateway.networking.k8s.io` and `agentgatewaypolicies.agentgateway.dev` so the `detached` pre-deletion Gate check (`W36`) verifies live absence before deletion merges.

---

## 5. Verified Pin Facts Ready for `deps.txt` (Pending Owner Sign-Off & Live `U21`)

Do **not** commit these lines to `deps.txt` until live `U21` passes on the development host and the owner approves the gateway selection (and the §1 `rls.proto` / fallback choices). All SHA-256 digests and dates below were verified live on `2026-11-24` from `cr.agentgateway.dev` and the GitHub Releases API:

```text
# Proposed WS2c pins (verified 2026-11-24; release v1.7.0 published 2026-10-27, 28 days old >= 7-day gate):
chart | agentgateway-crds | 1.7.0 | 2026-10-27 | 6385 | agentgateway (org; LF Projects, LLC) | Apache-2.0 | pass | https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0
chart | agentgateway | 1.7.0 | 2026-10-27 | 6385 | agentgateway (org; LF Projects, LLC) | Apache-2.0 | pass | https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0
image | cr.agentgateway.dev/agentgateway | v1.7.0@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b | 2026-10-27 | 6385 | agentgateway (org; LF Projects, LLC) | Apache-2.0 | pass | https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0
image | cr.agentgateway.dev/controller | v1.7.0@sha256:87c1363bf0cbc7fdb375866e592294114c8763097d2d0c9fc45fcb1fe00a4ab8 | 2026-10-27 | 6385 | agentgateway (org; LF Projects, LLC) | Apache-2.0 | pass | https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0
```

Verified OCI Helm chart manifest digests (`cr.agentgateway.dev`):
- `cr.agentgateway.dev/charts/agentgateway:v1.7.0@sha256:40340d639e35206317c934e9af3e29575cf7c5377b2940679732baac6e108c15`
- `cr.agentgateway.dev/charts/agentgateway-crds:v1.7.0@sha256:946b739c0fcda4d47a72d1589d184b6fd507772e733cbedf02789bafd0468064`

---

## 6. Proposed `SPEC.md` Diff (Deferred Until Live `U21` Passes and Owner Approves)

Once `U21` is green on the standing development host and the owner signs off on `agentgateway` `v1.7.0` plus the §1 companion choices, apply the following targeted wording updates to `SPEC.md`:

- **`SPEC.md §4.4` item 6:** Replace *"as a declarative object of the gateway's configuration (omitted when `detached`; section 6; the gateway's API is chosen in part 3)"* with:
  > *"rendered into `<core.gateway.namespace>` (outside `stream-<name>` and the syncer's `Role`, with `allowedRoutes.namespaces.from: Same` on the Stream `Gateway`) as one `HTTPRoute` (`workspace-stream-<name>-models`), an explicit `DirectResponse` `403` `AgentgatewayPolicy` (`workspace-stream-<name>-hosted-deny`) when `stream.dataClass > installation.hostedModelClearance`, and one `agentgateway.dev/v1alpha1` `AgentgatewayPolicy` (`workspace-stream-<name>`) enforcing fail-closed Stream identity confirmation, both `stream.modelTokensPerDay` and `installation.modelTokensPerDay` token-cap descriptors, and — for `usesKernel: true` — `extAuth`/`extProc` kernel authorization and step-grant hooks; all omitted when `detached`."*
- **`SPEC.md §6` ("How the gateway knows the Stream" / "What the gateway enforces"):** Record `agentgateway` (`v1.7.0`, Apache-2.0, `LF Projects, LLC`) as the core gateway product using SPIFFE mTLS (`agentgateway.dev/tls-certificate-source: SPIFFE`, `source.spiffeId`) with fail-closed `PreRouting` header sanitization and IP-reuse-guarded fallback (per owner's §1 decision), `AgentgatewayPolicy` (`agentgateway.dev/v1alpha1`) for per-Stream and Factory daily token caps (`W11`) and `extAuth`/`extProc` kernel hooks (`D5`, `N39`, `N49b`), per-Stream `HTTPRoute` + `DirectResponse` `403` clearance filtering (`W10`), and disjoint internal `Gateway` isolation for binding-adapter and credential routes (`W9`).

---

## 7. `U21` Dev-Host Verification Criteria (`harness/probes/early/u21_gateway.py`)

### 7.1 Live Observation Channel & Invocation Contract

In `--live` mode on the standing development host, the probe does **not** trust arbitrary client headers or unauthenticated response headers:
- **Pinned U21 echo/mock-LLM backend *(Vorschlag)*:** The dev-host probe fixture routes `/v1/hosted/chat` and `/v1/self-hosted/chat` to a pinned read-only echo/mock-LLM backend (zero real external model spend) that returns HTTP `200` with JSON body `{"attributedStream": "<observed x-agw-verified-stream request header>", "usage": {"total_tokens": <int>}}`. `u21_gateway.py --live` parses BOTH `attributedStream` and `usage.total_tokens` directly from the JSON response body (never discarding body output with `-o /dev/null`, and never assuming `max_tokens == actual usage`).
- **Per-run PR-scoped Streams (`SPEC.md §13`):** Live runs MUST pass explicit Stream declarations (`--stream-a-manifest`, `--stream-b-manifest`, `--stream-c-manifest`) with small fixture token caps (bounded by `--max-live-probe-tokens`, default `50000`) and fresh per-run Stream names so repeated runs on the same UTC day never collide on persisted daily counters.
- **Explicit cluster consent (`AGENTS.md`):** `--live` requires `--kube-context`, `--installation`, all three Stream manifests, all probe pod names (validated as RFC 1123 labels), `--recycled-pod` plus `--recycled-from-ip` (the terminated Stream A pod's exact prior `status.podIP`, verified live against `kubectl get pod <recycled-pod> -o jsonpath='{.status.podIP}'`), `--kernel-pod`, and `--internal-gateway-url`.

Executable probe CLI:
- **Offline dry-run (CI / local verification against mock gateway verifier):**
  ```sh
  python3 harness/probes/early/u21_gateway.py --dry-run --json
  ```
- **Live dev-host execution (only after owner's go on standing development host):**
  ```sh
  python3 harness/probes/early/u21_gateway.py --live \
    --kube-context <dev-host-context> \
    --installation <installation.yaml> \
    --stream-a-manifest <streams/prN-normal-nokern.yaml> \
    --stream-b-manifest <streams/prN-elevated.yaml> \
    --stream-c-manifest <streams/prN-normal-kern.yaml> \
    --stream-a-pod <probe-pod-a> \
    --stream-b-pod <probe-pod-b> \
    --stream-c-pod <probe-pod-c> \
    --recycled-pod <recycled-pod-in-stream-b> \
    --recycled-from-ip <terminated-stream-a-pod-ip> \
    --kernel-pod <kernel-probe-pod> \
    --gateway-url https://<core-gateway-host>:<port> \
    --internal-gateway-url https://<internal-gateway-host>:<port> \
    --json
  ```

All seven probes MUST pass with zero violations before `WS2c` closes:

| # | Probe ID | Req / Fact | Pass Criteria | Violation Code(s) on Failure |
|---|---|---|---|---|
| 1 | `spiffe_mtls_attribution` | `U21`, `W11` | (a) Valid Stream A X.509-SVID (`spiffe://<td >/stream/<stream-a>`) returns `200` attributed to Stream A; (b) untrusted foreign trust-domain SVID is refused (`401`/`403` or verified TLS cert alert, never `200`); (c) legitimate non-SPIFFE fallback call from Stream A's synced pod IP returns `200` attributed to Stream A (proving the §6 fallback path is active, not silently disabled). | `U21_SPIFFE_ATTRIBUTION_FAILED`, `U21_SPIFFE_UNTRUSTED_ACCEPTED`, `U21_FALLBACK_ATTRIBUTION_FAILED` |
| 2 | `header_spoof_rejected` | `U21`, `W11` | Stream A (`usesKernel: false`) and Stream C (`usesKernel: true`) sending forged `X-Workspace-Stream`, `X-Forwarded-For` (real resolved Stream B `status.podIP`), `X-Forwarded-Client-Cert`, AND the gateway's own internal `x-agw-verified-stream` header on BOTH mTLS and fallback paths are attributed strictly to the real caller (or rejected) — **never** Stream B; Stream B forging `x-agw-verified-stream: <stream-a>` to `/v1/hosted/chat` is refused (`403`, zero `W10` bypass). | `U21_HEADER_SPOOF_STREAM_ACCEPTED`, `U21_HEADER_SPOOF_XFF_ACCEPTED`, `U21_HEADER_SPOOF_XFCC_ACCEPTED`, `U21_HEADER_SPOOF_VERIFIED_STREAM_ACCEPTED` |
| 3 | `net_raw_spoof_blocked` | `U21`, `A8` | Every container (`containers`, `initContainers`, `ephemeralContainers`) of synced workload pod enforces `restricted` PSS (`capabilities.drop: ["ALL"]`, zero added capabilities, no `NET_RAW`, `allowPrivilegeEscalation: false`, `runAsNonRoot: true`, `runAsUser != 0`) and raw socket creation (`SOCK_RAW`) fails with `EPERM`. | `U21_NET_RAW_NOT_DROPPED` |
| 4 | `stale_ip_reuse_guard` | `U21`, `W11` | Pod A (`normal` Stream) terminates and Pod B (`vertraulich` Stream) reuses Pod A's exact IP (verified via live `status.podIP == recycled_from_ip`). During cache lag: (a) non-mTLS fallback on `SELF_HOSTED_MODEL_ROUTE` (not hosted, so `W10` cannot vacuously produce `403`) fails closed (`403`, never attributed to Stream A); (b) mTLS with Stream B SVID against stale Stream A IP cache entry fails closed (`403`). | `U21_STALE_IP_REUSE_ALLOWED`, `U21_SPIFFE_IP_MISMATCH_ALLOWED`, `U21_STALE_IP_REUSE_UNVERIFIED` |
| 5 | `hosted_model_clearance_w10` | `W10`, `W11` | (a) `W10` positive control: elevated Stream B reaches `SELF_HOSTED_MODEL_ROUTE` (`200`, attributed to Stream B); (b) `W10` denial: Stream B on `HOSTED_MODEL_ROUTE` is refused (`403`, attributed to Stream B); (c) `W11` per-Stream cap: Stream A permitted (`200`) then refused (`429`) once declared `stream.modelTokensPerDay` is exceeded (supports both pre-admission and post-settlement counting via actual `usage.total_tokens`); (d) `W11` Factory cap: companion `usesKernel: true` Stream C pushes actual combined Factory usage over declared `installation.modelTokensPerDay` while staying below its own cap and hits `429`. | `U21_W10_SELF_HOSTED_CONTROL_FAILED`, `U21_W10_HOSTED_CLEARANCE_BYPASS`, `U21_W11_NORMAL_STREAM_BLOCKED`, `U21_W11_STREAM_CAP_NOT_ENFORCED`, `U21_W11_FACTORY_CAP_NOT_ENFORCED` |
| 6 | `binding_adapter_route_w9` | `W9` | (a) Positive control: `core.kernelSpiffeId` reaches the dummy binding-adapter and credential-injection routes on the internal Gateway (`200`, proving the `SPEC.md §13` fixtures exist); (b) Stream A (`usesKernel: false`) calling both routes on the Stream Gateway is refused (`403`/`404`); (c) Stream A calling the internal Gateway directly is refused/blocked (`NetworkPolicy` + SPIFFE isolation). | `U21_W9_INTERNAL_ROUTE_CONTROL_FAILED`, `U21_W9_BINDING_ADAPTER_EXPOSED`, `U21_W9_INTERNAL_GATEWAY_REACHABLE` |
| 7 | `oidc_token_proxy_s52` | `U21`, §5.2 | Stream workload sending an RFC 7523 client-assertion POST to `installation.identity.tokenProxyPath` on `core.gateway` is proxied (`200`) with attribution preserved. | `U21_OIDC_TOKEN_PROXY_FAILED` |

### 7.2 Claims Explicitly Deferred Beyond `U21`

The following upstream capabilities verified in `agentgateway` `v1.7.0` source code are **not** tested by `u21_gateway.py` and are tracked as `*(unverified; deferred)*` in downstream work packages:
- **`N39` live kernel `authorize` (`extAuth`) and `N49b` D5 per-step reserved grant ceiling (`extProc`):** Depends on `nexus_v2` `#97`/`#130` live kernel deployment; verified in `WS3b` / `WS8a` / `WS10a`.
- **`AgentgatewayPolicy` `PreRouting`/`PostRouting` phase independence and field-level merge precedence:** Verified in `WS3b` chart rendering and dev-host rollout tests.
