# Core Gateway Product Survey, Maintenance-Gate Selection, and `U21` Verification Contract

**Feature:** `WS2c` (`SPEC.md` §§3.1 D5/D6/D8, 4.4 item 6, 5.2, 6 `W9`/`W10`/`W11`, 14 Part 3, 14.1 `U21`)  
**Survey snapshot date:** `2026-11-24` (`2026-11-24T01:20:26Z`, verified live via the GitHub REST API and OCI registry manifests)  
**Status:** Offline maintenance-gate survey, technical comparison, declarative CRD mapping, and `U21` probe suite complete. Live `U21` execution on the standing development host, owner sign-off on pinning the selected gateway in `deps.txt`, and the final `SPEC.md` §4.4 / §6 update await the development host under the owner's go (`AGENTS.md`).

**Marks.** `*(Vorschlag)*` marks a starting convention or parameter without an external source until measurement or an owner decision replaces it. `*(unverified; U21)*` marks every product runtime behaviour inferred from upstream source code or documentation that has not yet been executed on a live host cluster and MUST be proven by `harness/probes/early/u21_gateway.py --live` (`SPEC.md §14.1`).

---

## 1. Decision Summary

**Recommended Core Gateway:** **`agentgateway`** (`agentgateway/agentgateway`, Linux Foundation / `LF Projects, LLC`), targeting release **`v1.7.0`** (published `2026-10-27`, 28 days old on `2026-11-24`, Apache-2.0).

Why `agentgateway` wins over Envoy Gateway + Envoy, Kong OSS, and Apache APISIX OSS:

1. **Passes `D8` cleanly with zero commercial or licence-gated edition:** `agentgateway/agentgateway` is 100% Apache-2.0 under `LF Projects, LLC` (`CHARTER.md`), holds **6,385 stars**, **28 distinct commit authors** across the last 100 commits in the last 12 months, an active commit on `2026-11-24`, and a stable release `v1.7.0` older than 7 days (`2026-10-27`). By contrast, Kong OSS gates mTLS client-certificate auth and LLM token rate limiting behind commercial Kong Enterprise (`D8` / `W32` disqualifier), and Envoy Gateway's bundled global rate-limit server (`envoyproxy/ratelimit`) has no formal release since `v1.4.0` on `2020-03-16` (failing the 12-month release gate).
2. **Native arbitrary SPIFFE X.509-SVID peer extraction (`U21`):** `agentgateway` `v1.7.0` includes a built-in SPIFFE Workload API client (`crates/agentgateway/src/control/spiffe.rs`), Gateway listener option `agentgateway.dev/tls-certificate-source: SPIFFE`, and `PeerIdentityMode::Spiffe` (`crates/agentgateway/src/transport/tls.rs`) that populates `source.spiffeId` from the first `spiffe://` URI SAN for **any** SPIFFE ID shape — directly supporting `spiffe://<core.trustDomain>/stream/<name>` without requiring Istio's `/ns/<ns>/sa/<sa>` format *(unverified; U21)*.
3. **Native LLM token accounting (`W11`) + CEL policy engine (`W10`) + Envoy `ext_authz` / `ext_proc` hooks (`D5`, `N49b` `#130`, `N39` `#97`):** `AgentgatewayPolicy` (`agentgateway.dev/v1alpha1`) natively pairs LLM request/streaming response token accounting (`llm.totalTokens`, zero prices in declarations or kernel per `W21`), fail-closed CEL authorization (`Allow`/`Require`), fail-closed `extAuth` (gRPC/HTTP), fail-closed `extProc` (Envoy v3 gRPC), and `PreRouting` header sanitization *(unverified; U21)*.
4. **Clean operational alignment:** Single Rust data plane + Go Gateway API controller, already piloted in standalone Mode C configuration (`directResponse: 503`, zero model dependency on its control path per `SPEC.md §11` and `W41`).

**Key source-verified caveat recorded upfront (never hidden):**
- In `agentgateway` `v1.7.0`, `AgentgatewayPolicy.spec.traffic.rateLimit.local` enumerates `LocalRateLimitUnit` as `Seconds | Minutes | Hours` (no `Days`) and holds in-memory per-replica buckets, while `crates/agentgateway/src/http/budget/` (PostgreSQL/SQLite persistent rolling-window budgets) attaches only to standalone API keys in `v1.7.0`. Therefore, **multi-replica daily (`24h`) token caps (`W11`)** use `AgentgatewayPolicy.spec.traffic.rateLimit.global` (`unit: Tokens`, `failureMode: FailClosed`, CEL `limitOverride` supporting `"unit": "day"`) over the standard `rls.proto` gRPC contract backed by a maintained `D8`-compliant token-quota counter service deployed by `factory-iac` *(Vorschlag; unverified; U21)* — avoiding `envoyproxy/ratelimit` (no release since `2020-03-16`) and `Kuadrant/limitador` (92 stars, fails `D8`).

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

| Candidate | Repository | Archived | Stars | Org / Distinct Authors (last 100 commits in 12m) | Latest Default-Branch Commit | Latest Stable Release | Eligible Pin (`>= 7d` on `2026-11-24`) | SPDX Licence & Commercial Gating | `D8` Gate Result |
|---|---|---|---|---|---|---|---|---|---|
| **`agentgateway`** | `agentgateway/agentgateway` | `false` | `6,385` | `agentgateway` (Org; LF Projects, LLC) / `28` | `04099682aad7` (`2026-11-24`) | `v1.7.0` (`2026-10-27`) | **`v1.7.0`** (`2026-10-27`, 28d) | `Apache-2.0`; 100% OSS, no commercial edition or licence-gated features | **PASS** |
| **Envoy Gateway** | `envoyproxy/gateway` | `false` | `3,162` | `envoyproxy` (Org; CNCF) / `32` | `fa68f41a8644` (`2026-11-23`) | `v1.10.0` (`2026-11-06`); `v1.9.4` (`2026-11-17`) | **`v1.10.0`** (`2026-11-06`, 18d) | `Apache-2.0`; 100% OSS | **PASS** (control plane) |
| ↳ **Envoy Proxy** | `envoyproxy/envoy` | `false` | `29,284` | `envoyproxy` (Org; CNCF) / `39` | `5d145b4c7c43` (`2026-11-24`) | `v1.40.2` (`2026-10-27`) | **`v1.40.2`** (`2026-10-27`, 28d) | `Apache-2.0`; 100% OSS | **PASS** (data plane) |
| ↳ **Envoy RateLimit** *(companion for global RL)* | `envoyproxy/ratelimit` | `false` | `2,720` | `envoyproxy` (Org) / `36` | `0060f4cc34b1` (`2026-11-21`) | `v1.4.0` (`2020-03-16`) | None (commit-hash image `5ae0682e` only) | `Apache-2.0` | **FAIL** (no release within 12 months) |
| ↳ **Agent Router** *(formerly `envoyproxy/ai-gateway`, companion for LLM tokens)* | `theagentrouter/agent-router` | `false` | `2,438` | `theagentrouter` (Org) / active | pushed `2026-11-23` | `v1.3.0` (`2026-11-18`, 6d) | `v1.2.1` (`2026-11-06`, 18d) | `Apache-2.0`; extra component required | **PASS** (companion) |
| **Kong OSS** | `Kong/kong` | `false` | `44,408` | `Kong` (Org) / `11` | `e329db8a35cc` (`2026-11-23`) | `3.9.5` (`2026-11-19`, 5d) | `3.9.4` (`2026-10-12`, 43d) | `Apache-2.0` OSS repo, **but `mtls-auth`, `ai-rate-limiting-advanced`, `rate-limiting-advanced`, `ai-proxy-advanced`, and `openid-connect` are Enterprise-only** (verified in `3.9.4` `kong/plugins/`) | **FAIL** (`D8` / `W32` commercial gating on required features) |
| **Apache APISIX OSS** | `apache/apisix` | `false` | `17,365` | `apache` (Org; ASF) / `19` | `bd310c5782e4` (`2026-11-23`) | `3.21.0` (`2026-11-19`, 5d) | `3.20.0` (`2026-11-11`, 13d) | `Apache-2.0`; 100% OSS | **PASS** |
| ↳ **APISIX Ingress Controller** | `apache/apisix-ingress-controller` | `false` | `1,153` | `apache` (Org; ASF) / `22` | `9b8f7099a9a1` (`2026-11-09`) | `2.2.0` (`2026-08-18`) | `2.2.0` (`2026-08-18`, 98d) | `Apache-2.0`; 100% OSS | **PASS** (near star floor) |

*Note on `Kuadrant/limitador` (evaluated as a potential OSS `rls.proto` server): `Kuadrant/limitador` is Apache-2.0 with `v2.6.0` (`2026-10-27`) and `v2.7.0` (`2026-11-23`), but holds only **92 stars** (`< 1,000`), so it does not pass `D8` without an explicit owner exception.*

Sources (all fetched `2026-11-24`):
- `https://github.com/agentgateway/agentgateway` and `https://github.com/agentgateway/agentgateway/releases/tag/v1.7.0`
- `https://github.com/envoyproxy/gateway` and `https://github.com/envoyproxy/gateway/releases/tag/v1.10.0`
- `https://github.com/envoyproxy/envoy` and `https://github.com/envoyproxy/envoy/releases/tag/v1.40.2`
- `https://github.com/envoyproxy/ratelimit` and `https://github.com/envoyproxy/ratelimit/releases/tag/v1.4.0`
- `https://github.com/theagentrouter/agent-router` and `https://github.com/theagentrouter/agent-router/releases/tag/v1.2.1`
- `https://github.com/Kong/kong` and `https://github.com/Kong/kong/releases/tag/3.9.4`
- `https://github.com/apache/apisix` and `https://github.com/apache/apisix/releases/tag/3.20.0`
- `https://github.com/apache/apisix-ingress-controller` and `https://github.com/apache/apisix-ingress-controller/releases/tag/2.2.0`

---

## 3. Technical Criteria Matrix (All Seven Layer + Kernel Requirements)

Every product runtime behaviour below is verified against upstream source code of the eligible pinned release and marked `*(unverified; U21)*` pending live execution on the development host.

| Criterion | `agentgateway` (`v1.7.0`) — **Selected** | Envoy Gateway (`v1.10.0`) + Envoy (`v1.40.2`) | Kong OSS (`3.9.4`) | Apache APISIX OSS (`3.20.0`) |
|---|---|---|---|---|
| **1. Maintenance Gate (`D8`)** | **PASS** (`6,385` stars, Apache-2.0, LF Projects, `v1.7.0` 28d old, zero gated features). | **PARTIAL / COMPANION FAIL** (EG + Envoy pass; bundled `envoyproxy/ratelimit` fails 12-month release gate; LLM token accounting needs extra `agent-router` / `ext_proc`). | **FAIL** (`mtls-auth` and `ai-rate-limiting-advanced` are commercial Kong Enterprise only). | **PASS** (`17,365` stars, Apache-2.0, `3.20.0` 13d old; ingress controller `1,153` stars). |
| **2. Caller Stream ID: SPIFFE mTLS + Fail-Closed IP Fallback (`U21`, `A-02`)** | **STRONG:** Native `SpiffeClient` + `agentgateway.dev/tls-certificate-source: SPIFFE` + `PeerIdentityMode::Spiffe` exposes `source.spiffeId` (`spiffe://<td >/stream/<name>`) directly in CEL (`transport/tls.rs:1178`). Exposes TCP peer `source.rawAddress` and controller-synced `source.unverifiedWorkload.namespace` (`cel/types.rs:289`); paired with `PreRouting` header stripping, disabled `proxyProtocol`, and fail-closed `extAuth` stale-IP-reuse & SPIFFE-vs-IP mismatch check *(unverified; U21)*. | **MEDIUM:** Downstream mTLS via `ClientTrafficPolicy` `clientValidation` + `XForwardedClientCert: SanitizeSet` (`URI`), requiring regex/string extraction from `XFCC`; `RateLimitSelectCondition` lacks native SPIFFE URI match. No built-in Kubernetes pod-IP workload discovery store; requires custom `ext_authz` for pod-IP fallback and IP-reuse guarding *(unverified; U21)*. | **FAIL (OSS):** `mtls-auth` plugin is Enterprise-only (absent in `3.9.4` `kong/plugins/`). No native SPIFFE Workload API client or Kubernetes pod-IP-to-Stream attribution with IP-reuse guard. | **WEAK:** OpenResty/NGINX mTLS (`apisix/ssl.lua`) exposes Subject DN (`$ssl_client_s_dn`), not X.509 URI SANs (`spiffe://...`), requiring custom Lua `resty.openssl.x509` extraction plus custom Lua/external pod-IP lookup and IP-reuse guard *(unverified; U21)*. |
| **3. Per-Stream & Factory Daily Token Caps (`W11`)** | **STRONG (with RLS caveat):** Native LLM streaming & non-streaming token counting (`llm.totalTokens`, zero prices per `W21`). `GlobalRateLimit` (`unit: Tokens`, `failureMode: FailClosed`, CEL `limitOverride` supporting `unit: "day"`) enforces both per-Stream (`stream.modelTokensPerDay`) and Factory (`installation.modelTokensPerDay`) caps across replicas *(unverified; U21)*. Caveat: `LocalRateLimit` CRD unit stops at `Hours` and is per-replica; persistent `budget` module is standalone API-key-only in `v1.7.0`. | **WEAK (extra stack required):** `BackendTrafficPolicy` `RateLimitCostFrom` supports only `Number` or dynamic `Metadata` (`ratelimit_types.go:198`); has no built-in LLM token counter. Requires adding an LLM `ext_proc` (`theagentrouter/agent-router` or custom) plus a `D8`-compliant global RLS replacing `envoyproxy/ratelimit` *(unverified; U21)*. | **FAIL (OSS):** `ai-rate-limiting-advanced` and `rate-limiting-advanced` are Enterprise-only. OSS `rate-limiting` counts HTTP requests only; `response-ratelimiting` reads fixed headers, not LLM JSON/SSE token usage. | **MEDIUM:** OSS `ai-rate-limiting.lua` (`3.20.0`) counts `total_tokens` across `local`/`redis` with custom `rules` (`key`, `time_window: 86400`), defaulting `rejected_code` to `503` (must override to `429`). Lacks native SPIFFE-keyed descriptor composition without custom Lua variables *(unverified; U21)*. |
| **4. `dataClass` vs `hostedModelClearance` Route Denial (`W10`)** | **STRONG:** Per-Stream `HTTPRoute` only attaches hosted-model backends when `stream.dataClass <= installation.hostedModelClearance`, reinforced by fail-closed CEL `AgentgatewayPolicy.spec.traffic.authorization` (`Allow`/`Require`, errors deny) returning `403` for above-clearance Streams *(unverified; U21)*. | **STRONG:** `SecurityPolicy` `Authorization` (`authorization_types.go`, default `Deny`) with CEL rules or separate `HTTPRoute`s denies hosted-model routes (`403`) once caller identity is established *(unverified; U21)*. | **WEAK (OSS):** Requires custom Lua `pre-function` or consumer-group ACLs after solving missing OSS mTLS identity. | **MEDIUM:** `consumer-restriction` / custom route matchers can deny hosted routes (`403`) once custom Lua maps SPIFFE/IP identity to a Stream consumer *(unverified; U21)*. |
| **5. Route Separation (`W9`)** | **STRONG:** Separate `Gateway` resources/listeners: Stream-facing `core.gateway` has zero binding-adapter or credential-injection `HTTPRoute`s (returns `404`/`403`); internal binding-adapter listener lives on a disjoint `Gateway` unreachable by Stream `NetworkPolicy` and protected by `Require` `source.spiffeId == core.kernelSpiffeId` *(unverified; U21)*. | **STRONG:** Separate `Gateway` / listener isolation plus `SecurityPolicy` default-deny `Authorization` achieves equivalent separation *(unverified; U21)*. | **MEDIUM:** Separate internal Kong listen port / proxy instance possible, but lacks declarative Gateway API listener isolation and SPIFFE principal checks in OSS. | **MEDIUM:** Separate APISIX listener / admin-plane route separation possible, but lacks native SPIFFE principal authorization without custom Lua *(unverified; U21)*. |
| **6. Proxied Zentrale OIDC Token Endpoint (§5.2)** | **STRONG:** Standard Gateway API `HTTPRoute` on Stream `Gateway` matching `Exact` `identity.tokenProxyPath`, forwarding workload RFC 7523 JWT client assertions to `identity.issuer`'s token endpoint without opening `identity.service` or `identity.egressCidrs` to workload pods *(unverified; U21)*. | **STRONG:** Standard Gateway API `HTTPRoute` on Stream `Gateway` matching `Exact` `identity.tokenProxyPath` *(unverified; U21)*. | **STRONG:** Standard Kong Route + Service proxy on `identity.tokenProxyPath`. | **STRONG:** Standard APISIX Route + `proxy-rewrite` on `identity.tokenProxyPath`. |
| **7. Kernel Extensibility (`D5` `#130` `N49b` & Live `authorize` `#97` `N39`)** | **STRONG:** First-class `AgentgatewayPolicy.spec.traffic.extAuth` (gRPC/HTTP, `FailClosed` default) and `extProc` (Envoy v3 gRPC, `FailClosed` default, CEL `requestAttributes`/`responseAttributes` and `metadataContext`) pass verified `source.spiffeId`, round reference (`run`, `state`, `case`), and `llm.totalTokens` to the kernel adapter for live `authorize` (`N39`) and per-step grant ceiling checks (`N49b`) *(unverified; U21)*. | **STRONG:** First-class `SecurityPolicy.spec.extAuth` and `EnvoyExtensionPolicy.spec.extProc` (Envoy v3 gRPC, fail-closed configurable) support both `N39` and `N49b` *(unverified; U21)*. | **WEAK (OSS):** No native Envoy `ext_authz`/`ext_proc` gRPC protocol; requires custom Lua/PDK plugins (`pre-function`/`post-function`) maintained outside upstream. | **WEAK:** No Envoy `ext_authz`/`ext_proc` gRPC protocol; relies on APISIX-specific Unix-socket `ext-plugin-pre-req`/`ext-plugin-post-resp` runners or custom Lua plugins *(unverified; U21)*. |

---

## 4. Recommended Architecture and Declarative Per-Stream API (`SPEC.md` §4.4 Item 6 & §6)

### 4.1 Namespace Placement and Policy Isolation (Closing `WS3b`'s `shortcut:`)

In `WS3b`, `charts/boundary/templates/gateway.yaml` intentionally renders a temporary `shortcut:` `ConfigMap` (`workspace-gateway-<stream>`) inside `stream-<name>` until `WS2c` selects the gateway product and its CRD. Moving to `agentgateway` `v1.7.0` native CRDs resolves **both** limitations recorded in `WS3b`'s `shortcut:` comment:

1. **Out of syncer reach (`W5`, `W29`):** Gateway API `LocalPolicyTargetReference` requires `AgentgatewayPolicy` and its target `HTTPRoute` to reside in the **same namespace as the Core `Gateway`** (`<core.gateway.namespace>`, split from `installation.core.gateway.service`). Rendering each Stream's gateway resources into `<core.gateway.namespace>` (already anticipated by `SPEC.md §4.4`: *"and the gateway namespace if gateway settings are rendered there in part 3"*) removes them completely from `stream-<name>`, where the vCluster syncer holds a namespace-scoped `Role`.
2. **Decoupled Factory vs Stream limits (`W3`, `W6`):** `installation.modelTokensPerDay` moves out of per-Stream objects into **one** installation-level `AgentgatewayPolicy` rendered by `charts/installation` targeting the Stream `Gateway`, while each Stream's boundary chart renders **only** its own uniquely named `HTTPRoute` (`workspace-stream-<name>-models`) and `AgentgatewayPolicy` (`workspace-stream-<name>`). Because `agentgateway` merges multiple policies targeting the same resource at field level (not deep slice merge, `agentgateway_policy_types.go:108–124`), giving each Stream its own `HTTPRoute` + `AgentgatewayPolicy` avoids cross-Stream policy merge collisions and guarantees strict single-writer ownership (`W6`) and clean `detached` pruning (`W36`).

### 4.2 End-to-End Request Attribution & Anti-Spoofing Flow (`U21`, `A-02`)

```text
Stream workload pod
  │  (1) Primary: SPIFFE X.509-SVID mTLS (spiffe://<trustDomain>/stream/<name>)
  │      via csi.spiffe.io read-only ephemeral volume (A8, U23)
  │  (2) Fallback: pods without csi.spiffe.io -> TCP peer IP (source.rawAddress)
  │      (A8 drops NET_RAW; proxyProtocol disabled on workload listener)
  ▼
Core Gateway (agentgateway v1.7.0, namespace <core.gateway.namespace>)
  ├─ Listener `stream-mtls`: agentgateway.dev/tls-certificate-source: SPIFFE
  │    - Extracts peer URI SAN -> source.spiffeId (PeerIdentityMode::Spiffe)
  │    - NEVER mounts binding-adapter or credential-injection HTTPRoutes (W9)
  ├─ Installation-level PreRouting AgentgatewayPolicy (phase: PreRouting)
  │    - Unconditionally strips inbound X-Workspace-Stream, X-Forwarded-For,
  │      X-Forwarded-Client-Cert, and internal x-agw-verified-stream headers
  │    - Invokes fail-closed identity verifier (extAuth, failureMode: FailClosed):
  │        a) If source.spiffeId present: verifies exact prefix
  │           "spiffe://<trustDomain>/stream/<name>" AND if pod-IP cache has an entry
  │           for source.rawAddress, fails closed (403) on any namespace mismatch
  │           (guards against IP reuse / cert-IP inconsistency).
  │        b) If no SPIFFE cert (fallback eligible Streams only): resolves source.rawAddress
  │           via live/generation-checked Pod UID lookup; fails closed (403) if IP is
  │           unmapped, Terminating, duplicated, or inside the IP-reuse cooldown window
  │           (never falls back to a default Stream).
  │    - Stamps trusted internal header `x-agw-verified-stream: <name>` *(Vorschlag)*
  ├─ Installation-level HTTPRoute: Exact `identity.tokenProxyPath` -> identity token endpoint (§5.2)
  ├─ Installation-level PostRouting AgentgatewayPolicy (Gateway target)
  │    - Enforces Factory cap `installation.modelTokensPerDay` (`unit: Tokens`, `day`, FailClosed)
  └─ Per-Stream HTTPRoute `workspace-stream-<name>-models` (matches `x-agw-verified-stream: <name>`)
       ├─ Hosted-model rule included ONLY when `stream.dataClass <= installation.hostedModelClearance`
       │    (above-clearance Streams hit direct `403` refusal rule — W10)
       ├─ Self-hosted model rule always attached
       └─ Per-Stream AgentgatewayPolicy `workspace-stream-<name>`
            ├─ `authorization` (Require): belt-and-suspenders CEL check on `source.spiffeId`
            │    or verified extAuth metadata == `<name>`
            ├─ `rateLimit.global` (FailClosed, Tokens): `stream.modelTokensPerDay` (`day`) (W11)
            └─ When `stream.usesKernel == true`:
                 ├─ `extAuth` (FailClosed) -> kernel live `authorize` (`N39`, `#97`)
                 └─ `extProc` (FailClosed) -> D5 per-step reserved grant ceiling (`N49b`, `#130`)
```

*Note on `W9` internal routes:* Binding-adapter and credential-injection backends attach ONLY to a separate internal `Gateway` (`core-gateway-internal` *(Vorschlag)*) on a separate Service/port blocked from every `stream-*` namespace by default-deny `NetworkPolicy` (`SPEC.md §5.2`) **and** guarded by an `AgentgatewayPolicy` `Require` rule accepting only `source.spiffeId == "<core.kernelSpiffeId>"` *(unverified; U21)*.

### 4.3 Exact Mapping: `WS3b` `gateway.yaml` `shortcut:` ConfigMap -> `agentgateway` `v1.7.0` CRDs

| `WS3b` `ConfigMap` (`policy.yaml`) field | Target `agentgateway` `v1.7.0` Resource & Field | Owner / Writer (`W6`) |
|---|---|---|
| `stream: <name>` | `HTTPRoute/workspace-stream-<name>-models` (`headers: [x-agw-verified-stream=<name>]`) + `AgentgatewayPolicy/workspace-stream-<name>` in `<core.gateway.namespace>` (omitted when `lifecycle == detached`) | `charts/boundary` (Stream Application) |
| `spiffeId: spiffe://<td >/stream/<name>` | `AgentgatewayPolicy.spec.traffic.authorization` (`Require` CEL expression) + `rateLimit.global.descriptors` entry `stream` | `charts/boundary` (Stream Application) |
| `dataClass`, `hostedModelClearance`, `hostedModelsAllowed` | Conditional hosted-model backend rule vs direct `403` refusal rule on `HTTPRoute/workspace-stream-<name>-models` (`W10`) | `charts/boundary` (Stream Application) |
| `modelTokensPerDay` | `AgentgatewayPolicy/workspace-stream-<name>` -> `spec.traffic.rateLimit.global.descriptors[stream]` (`unit: Tokens`, `limitOverride: '{"unit":"day","requestsPerUnit":<N>}'`, `failureMode: FailClosed`) (`W11`) | `charts/boundary` (Stream Application) |
| `installationModelTokensPerDay` | Decoupled into single installation-level `AgentgatewayPolicy/workspace-factory-token-cap` targeting Stream `Gateway` (`unit: Tokens`, `limitOverride: '{"unit":"day","requestsPerUnit":<N>}'`, `failureMode: FailClosed`) (`W3`, `W11`) | `charts/installation` |
| `bindingAdapterRoutesDenied: true` | Structural absence of binding-adapter `HTTPRoute`s on Stream `Gateway` + disjoint internal `Gateway` requiring `core.kernelSpiffeId` (`W9`) | `factory-iac` + `charts/installation` |
| `stepGrantRequired: <usesKernel>` | Conditional `spec.traffic.extAuth` (kernel `authorize`, `N39`) + `spec.traffic.extProc` (D5 step grant, `N49b`) with `failureMode: FailClosed` on `AgentgatewayPolicy/workspace-stream-<name>` | `charts/boundary` (Stream Application) |

### 4.4 Declarative Per-Stream YAML Sketch (`agentgateway` `v1.7.0`, Rendered into `<core.gateway.namespace>`)

The sketch below shows the exact declarative shape rendered by `charts/boundary` for a single active `usesKernel: true` Stream (using invented placeholder names; omitted completely when `lifecycle == detached`, verified against `agentgateway` `v1.7.0` `controller/api/v1alpha1/agentgateway/agentgateway_policy_types.go`):

```yaml
# Rendered only while stream.lifecycle != "detached".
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
      name: <core.gateway.name>
      sectionName: stream-mtls
  rules:
    # Hosted-model route: forwarded ONLY when stream.dataClass <= installation.hostedModelClearance (W10).
    # When stream.dataClass > hostedModelClearance, charts/boundary renders a direct 403 refusal policy instead.
    - name: hosted-models
      matches:
        - path:
            type: PathPrefix
            value: /v1/hosted/
          headers:
            - type: Exact
              name: x-agw-verified-stream
              value: <name>
      backendRefs:
        - group: agentgateway.dev
          kind: AgentgatewayBackend
          name: hosted-models-pool
    # Self-hosted model route: reachable by all Streams within day token caps.
    - name: self-hosted-models
      matches:
        - path:
            type: PathPrefix
            value: /v1/self-hosted/
          headers:
            - type: Exact
              name: x-agw-verified-stream
              value: <name>
      backendRefs:
        - group: agentgateway.dev
          kind: AgentgatewayBackend
          name: self-hosted-models-pool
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
    # Belt-and-suspenders fail-closed Stream identity check (U21; unverified until dev host).
    authorization:
      action: Require
      policy:
        matchExpressions:
          - >-
            source.spiffeId == 'spiffe://<core.trustDomain>/stream/<name>' ||
            (source.spiffeId == '' && extauthz.verified_stream == '<name>')
    # Per-Stream daily token cap (W11; Factory cap enforced at Gateway level; unverified; U21).
    rateLimit:
      global:
        backendRef:
          group: ""
          kind: Service
          name: token-quota-rls
          port: 8081
        failureMode: FailClosed
        domain: workspace-tokens
        descriptors:
          - unit: Tokens
            entries:
              - name: stream
                expression: "'<name>'"
            limitOverride: "'{\"unit\":\"day\",\"requestsPerUnit\":<stream.modelTokensPerDay>}'"
    # Rendered ONLY when stream.usesKernel == true (D5 #130 N49b & live authorize #97 N39; unverified; U21).
    extAuth:
      backendRef:
        group: ""
        kind: Service
        name: kernel-gateway-authz
        port: 9001
      failureMode: FailClosed
      grpc:
        contextExtensions:
          stream: "'<name>'"
          spiffe_id: "source.spiffeId"
    extProc:
      backendRef:
        group: ""
        kind: Service
        name: kernel-step-grant-proc
        port: 9002
      failureMode: FailClosed
      requestAttributes:
        workspace.stream: "'<name>'"
        workspace.spiffe_id: "source.spiffeId"
      responseAttributes:
        workspace.tokens_total: "string(llm.totalTokens)"
```

*Note on `charts/installation` & `workspace-controller` follow-ups (deferred until owner sign-off and live `U21`):*
- `charts/installation/templates/host-appproject.yaml`: add `<core.gateway.namespace>` to `destinations` and allow-list `gateway.networking.k8s.io/HTTPRoute` and `agentgateway.dev/AgentgatewayPolicy` in `namespaceResourceWhitelist`.
- `workspace-controller` read-only `ClusterRole` (`SPEC.md §5.6`): include `get`/`list`/`watch` on `httproutes.gateway.networking.k8s.io` and `agentgatewaypolicies.agentgateway.dev` so the `detached` pre-deletion Gate check (`W36`) verifies live absence of per-Stream gateway objects before deletion merges.

---

## 5. Verified Pin Facts Ready for `deps.txt` (Pending Owner Sign-Off & Live `U21`)

Do **not** commit these lines to `deps.txt` until live `U21` passes on the development host and the owner approves the gateway selection. All SHA-256 digests and dates below were verified live on `2026-11-24` from `cr.agentgateway.dev` and the GitHub Releases API:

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

Once `U21` is green on the standing development host and the owner signs off on `agentgateway` `v1.7.0`, apply the following targeted wording updates to `SPEC.md`:

- **`SPEC.md §4.4` item 6:** Replace *"as a declarative object of the gateway's configuration (omitted when `detached`; section 6; the gateway's API is chosen in part 3)"* with:
  > *"rendered into `<core.gateway.namespace>` (outside `stream-<name>` and the syncer's `Role`) as one `HTTPRoute` (`workspace-stream-<name>-models`, attaching hosted-model routes only when `stream.dataClass <= installation.hostedModelClearance` and refusing them with `403` otherwise) and one `agentgateway.dev/v1alpha1` `AgentgatewayPolicy` (`workspace-stream-<name>`, enforcing fail-closed Stream identity confirmation, `stream.modelTokensPerDay` token cap, and — for `usesKernel: true` — `extAuth`/`extProc` kernel authorization and step-grant hooks), both omitted when `detached`; `installation.modelTokensPerDay` is rendered once by the installation chart as a Gateway-level `AgentgatewayPolicy` (`workspace-factory-token-cap`)."*
- **`SPEC.md §6` ("How the gateway knows the Stream" / "What the gateway enforces"):** Record `agentgateway` (`v1.7.0`, Apache-2.0, `LF Projects, LLC`) as the core gateway product using SPIFFE mTLS (`agentgateway.dev/tls-certificate-source: SPIFFE`, `source.spiffeId`) with fail-closed `PreRouting` header sanitization and IP-reuse-guarded `extAuth` fallback, `AgentgatewayPolicy` (`agentgateway.dev/v1alpha1`) for per-Stream and Factory daily token caps (`W11`) and `extAuth`/`extProc` kernel hooks (`D5`, `N39`, `N49b`), per-Stream `HTTPRoute` clearance filtering (`W10`), and disjoint internal `Gateway` isolation for binding-adapter and credential routes (`W9`).

---

## 7. `U21` Dev-Host Verification Criteria (`harness/probes/early/u21_gateway.py`)

Executable probe CLI:
- **Offline dry-run (CI / local verification against mock gateway verifier):**
  ```sh
  python3 harness/probes/early/u21_gateway.py --dry-run --json
  ```
- **Live dev-host execution (only after owner's go on standing development host):**
  ```sh
  python3 harness/probes/early/u21_gateway.py --live --installation <installation.yaml> \
    --stream-a <normal-stream> --stream-b <elevated-stream> \
    --gateway-url https://<core-gateway-host>:<port> --json
  ```

All six probes MUST pass with zero violations before `WS2c` closes:

| # | Probe ID | Requirement / Fact | Pass Criteria | Violation Code(s) on Failure |
|---|---|---|---|---|
| 1 | `spiffe_mtls_attribution` | `U21` | Valid Stream A X.509-SVID (`spiffe://<trustDomain>/stream/<stream-a>`) is accepted (`200`) and attributed exclusively to Stream A; an untrusted/foreign trust-domain SVID is refused (`401`/`403`). | `U21_SPIFFE_ATTRIBUTION_FAILED`, `U21_SPIFFE_UNTRUSTED_ACCEPTED` |
| 2 | `header_spoof_rejected` | `U21` | Stream A pod sending forged `X-Workspace-Stream: <stream-b>`, `X-Forwarded-For: <stream-b-ip>`, or `X-Forwarded-Client-Cert: By=...;URI=spiffe://<td >/stream/<stream-b>` is either rejected (`403`) or attributed strictly to Stream A — **never** Stream B. | `U21_HEADER_SPOOF_STREAM_ACCEPTED`, `U21_HEADER_SPOOF_XFF_ACCEPTED`, `U21_HEADER_SPOOF_XFCC_ACCEPTED` |
| 3 | `net_raw_spoof_blocked` | `U21`, `A8` | Synced workload pod enforces `restricted` PSS (`capabilities.drop: ["ALL"]`, zero added capabilities, no `NET_RAW`) and raw IP socket creation (`SOCK_RAW`) fails with `EPERM`, preventing source-IP packet spoofing even if namespace PSS falls back to `baseline`. | `U21_NET_RAW_NOT_DROPPED` |
| 4 | `stale_ip_reuse_guard` | `U21` | When Pod A (`normal` Stream) terminates and Pod B (`vertraulich` / above-clearance Stream) reuses Pod A's exact IP, fallback requests during cache propagation lag AND mTLS connections whose SPIFFE ID disagrees with the stale IP cache entry are **refused fail-closed (`403`)** — never attributed to the `normal` Stream. | `U21_STALE_IP_REUSE_ALLOWED`, `U21_SPIFFE_IP_MISMATCH_ALLOWED` |
| 5 | `hosted_model_clearance_w10` | `W10`, `W11` | Above-clearance (`vertraulich`) Stream is refused hosted-model route (`403`); within-clearance (`normal`) Stream is permitted (`200`) up to `stream.modelTokensPerDay` then refused (`429`); combined usage across Streams exceeding `installation.modelTokensPerDay` is refused (`429`). | `U21_W10_HOSTED_CLEARANCE_BYPASS`, `U21_W11_NORMAL_STREAM_BLOCKED`, `U21_W11_STREAM_CAP_NOT_ENFORCED`, `U21_W11_FACTORY_CAP_NOT_ENFORCED` |
| 6 | `binding_adapter_route_w9` | `W9` | Stream workload calling internal binding-adapter (`/internal/binding-adapter/...`) or credential-injection (`/internal/credentials/...`) routes on the gateway is refused (`403` or `404`). | `U21_W9_BINDING_ADAPTER_EXPOSED` |
