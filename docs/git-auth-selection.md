# Git API OIDC Bearer JWT Authentication (`#92`, `WS8a`, `U24`)

Date: 2026-11-27
Status: Decided and verified live against digest-pinned `quay.io/keycloak/keycloak:26.8.2` and `codeberg.org/forgejo/forgejo:17.0.1-rootless` over strict HTTPS (`make verify-git-jwt-live`).

## 1. Problem Statement (`U24`)

`SPEC.md` §§7.2 and 14.1 (`U24`) require both `workspace-controller` (reading declaration PRs/board issues and posting `<git.statusContext>/check` and `<git.statusContext>/gate` statuses) and the kernel `code` fact reader (`K6`) to authenticate to `git.apiUrl` with a short-lived identity-service Bearer JWT obtained via RFC 7523 (`federated-jwt`), with **zero static personal access tokens (PATs)** and **zero static OIDC client secrets**.

On 2026-11-24 (`docs/probe-results/early-probe.md` Finding 4), the early probe registered Keycloak `26.8.2` only as a browser SSO `openidConnect` OAuth2 auth source (`forgejo admin auth add-oauth`) and sent an unscoped Keycloak Bearer JWT to Forgejo `17.0.1` `/api/v1`. Forgejo returned `HTTP 401` (`RS256 key with kid ... not found / access token does not exist`), which led to opening `#92` to check:
1. Whether Forgejo `17.0.1` or a newer release natively validates external OIDC Bearer JWTs on `/api/v1`;
2. What reverse-proxy candidates exist under `D8` (`ENABLE_REVERSE_PROXY_AUTHENTICATION_API = true`) if Forgejo did not; and
3. How to wire and verify zero-PAT Bearer JWT authentication end-to-end.

## 2. Empirical Source & Live Finding: Native Forgejo `17.0.1` `AuthorizedIntegration`

Inspecting the upstream Forgejo `v17.0.1` (and `v17.0.2`, released `2026-11-18`) source code (`services/auth/method/authorized_integration.go`, `services/auth/authorized_integration.go`, `routers/api/shared/middleware.go`, `cmd/admin_user_generate_authorized_integration.go`) revealed that **stock Forgejo `17.0.1` — already pinned in `deps.txt` — already ships native external OIDC Bearer JWT verification on `/api/v1` via Authorized Integrations**.

Why the 2026-11-24 early probe saw `401`:
- `forgejo admin auth add-oauth` registers a browser SSO login provider only; it is never consulted by the API Bearer middleware.
- API external JWT authentication is registered separately in `routers/api/shared/middleware.go` (`buildAuthGroup()`) via `auth.AuthorizedIntegration` and configured per technical account via `forgejo admin user create-authorized-integration` (and the `[authorized_integration]` section in `app.ini`).

### Exact Forgejo `17.0.1` Security & Protocol Contract

Verified in Forgejo `v17.0.1` source and live container execution (`make verify-git-jwt-live`):

1. **HTTPS-only issuer & same-host JWKS (`services/auth/authorized_integration.go`):**
   - `issuer` MUST use `https://` (`http://` is rejected).
   - `jwks_uri` discovered from `<issuer>/.well-known/openid-configuration` MUST share the exact same host as `issuer`, and HTTP redirects are disabled.
   - Cluster-internal/private identity hosts (such as `keycloak.id-sys.svc.cluster.local`) require explicit allow-listing in Forgejo's configuration (explicit `ALLOWED_DOMAINS` overrides `ALLOW_LOCALNETWORKS`, so `ALLOW_LOCALNETWORKS=false` keeps all other local/private hosts blocked):
     - `FORGEJO__authorized_integration__ALLOW_LOCALNETWORKS=false`
     - `FORGEJO__authorized_integration__ALLOWED_DOMAINS=<identity-host>[,...]`
   - Private CAs are trusted via `SSL_CERT_FILE` (mounted in `deploy/throwaway-host/templates/forgejo.yaml` at `/etc/git-ca/ca.pem` from the standing Git/identity CA bundle, or via `SSL_CERT_DIR`).
2. **Exact single-string `aud` claim (`services/auth/method/authorized_integration.go:88`):**
   - `forgejo admin user create-authorized-integration` generates a unique per-integration audience string `u:<uid>:<uuid>` (for example, `u:2:...`).
   - Forgejo requires `len(claims.Audience) == 1` and exact string equality with the stored audience.
   - On Keycloak `26.8.2`, configuring the controller client with `fullScopeAllowed: false`, `defaultClientScopes: ["basic"]`, and an optional client scope (e.g. `forgejo-api`) carrying an `oidc-audience-mapper` (`included.custom.audience = u:<uid>:<uuid>`, `access.token.claim = true`) emits an access token whose `aud` claim is that single exact string — strictly disjoint from `kc-admin-api` (which carries `realm-management` roles and no Forgejo audience).
3. **Claim equality & least-privilege repository/scope confinement:**
   - `--claim-eq azp=<controller.identityClientId>` pins the integration to the exact OIDC client (`azp` claim), refusing tokens minted for any other client even if they carry the Forgejo audience.
   - `--scope write:repository,read:issue,write:issue` limits the token to repository and issue API scopes (excluding organization, admin, notification, package, and user-management scopes; note `write:repository` permits repository writes allowed to the technical user, not exclusively tree/status operations).
   - `--repo <owner>/<declaration-repo>` (plus the board repository when `installation.board.repo` differs from `git.declarationRepo`) confines the Bearer JWT to the named private repositories; under Forgejo v17 token-scope semantics, Forgejo rejects calls to unlisted **private** repositories with `HTTP 404` even if the underlying Forgejo technical user is a collaborator there (unlisted public repositories retain read-only access).

## 3. Reverse-Proxy Candidate Survey (`D8` Maintenance Gate)

Because Forgejo `17.0.1` verifies external OIDC Bearer JWTs natively on `/api/v1` with per-integration audience, claim, scope, and repository enforcement, **no reverse proxy is added**. For completeness under `#92` and `D8` (not archived, commit within 6 months, release within 12 months, release age >= 7 days, >= 2 maintainers or organization, >= 1,000 stars), the reverse-proxy alternatives using Forgejo `ENABLE_REVERSE_PROXY_AUTHENTICATION_API = true` were surveyed on 2026-11-27:

| Candidate | Licence | Latest release (>= 7d) | Stars (2026-11-27) | D8 Gate | Assessment vs. native `AuthorizedIntegration` |
|---|---|---|---|---|---|
| **Forgejo native `AuthorizedIntegration`** (`codeberg.org/forgejo/forgejo`) | `GPL-3.0-or-later` | `17.0.1` (`2026-10-26`, pinned) / `17.0.2` (`2026-11-18`) | 5,868 (Codeberg org) | **Pass (already pinned)** | **Selected.** Zero extra hops or pods, zero `X-WEBAUTH-USER` spoofing surface, native per-integration `aud` + `--claim-eq` + `--scope` + `--repo` least privilege, direct `iss`/JWKS verification. |
| `agentgateway/agentgateway` | `Apache-2.0` | `v1.7.0` (`2026-10-27`, pinned) | 6,463 (Linux Foundation / CNCF org) | Pass (already pinned) | Rejected: `ENABLE_REVERSE_PROXY_AUTHENTICATION_API` grants full Forgejo user privileges without `--repo`/`--scope` reduction, adds a proxy hop in front of Forgejo, and introduces an `X-WEBAUTH-USER` header trust boundary that must be sealed by NetworkPolicy. |
| `oauth2-proxy/oauth2-proxy` | `MIT` | `v7.15.6` (`2026-11-05`, pinned) | 15,411 (org) | Pass (already pinned) | Rejected: primarily browser-session proxy; `--skip-jwt-bearer-tokens` still relies on Forgejo `X-WEBAUTH-USER` without per-integration repo/scope confinement and adds another sidecar/hop. |
| `envoyproxy/envoy` | `Apache-2.0` | `v1.40.2` (`2026-10-27`) | 29,303 (CNCF graduated) | Pass | Rejected: although Envoy supports declarative `claim_to_headers`, deploying it solely in front of Forgejo adds a heavy runtime dependency, an extra network hop, and an `X-WEBAUTH-USER` trusted-header boundary without per-integration `--repo`/`--scope` reduction that Forgejo `17.0.1` already enforces natively. |

## 4. Architecture & Configuration

### Controller (`workspace-controller` + `charts/installation`)

1. `workspace-controller` already supports RFC 7523 client-assertion OIDC token exchange (`OidcClientAssertionTokenProvider`) with optional scope (`WORKSPACE_CONTROLLER_OIDC_SCOPE`, passed to both `PrGatePipeline` and `BudgetReconciler`).
2. `charts/installation` exposes optional `controller.oidcScope` (default `""`):
   - Validated fail-closed at Helm render time (`<= 256` chars, space-separated OAuth2 scope tokens, **refuses `kc-admin-api`** so the Git Bearer token can never carry Keycloak Admin API roles, and **mutually exclusive with `controller.gitTokenSecret.name`**).
   - Renders `WORKSPACE_CONTROLLER_OIDC_SCOPE` when non-empty.
3. `workspace-controller` enforces the same `kc-admin-api` refusal in Rust at startup (`PrGatePipeline` / env validation) as defense in depth.
4. `controller.gitTokenSecret` remains supported strictly as an explicit opt-in fallback for deployments without an OIDC-capable Git API; zero static PATs are needed on Forgejo `17.0.1+`.
5. On the kernel side (`nexus_v2` `K6` fact reader), external-IdP RFC 7523 Bearer JWT acquisition remains *(unverified)* (`SPEC.md` §14.1, tracked in `#162`; `deploy/throwaway-host/scripts/render-core.py` still passes `secrets.forgeToken`). Once `nexus_v2` wires RFC 7523 acquisition, Forgejo `AuthorizedIntegration` provides the target verification path for a second technical integration (e.g. `--claim-eq azp=<kernel-client-id> --scope read:repository,read:issue --repo <owner>/<declaration-repo>`).

### Forgejo (`deploy/throwaway-host`)

`deploy/throwaway-host/templates/forgejo.yaml` configures:
- `FORGEJO__authorized_integration__ALLOW_LOCALNETWORKS` (`false`, so only the explicitly allow-listed Keycloak hosts are reachable)
- `FORGEJO__authorized_integration__ALLOWED_DOMAINS` (default `keycloak.<identity-ns>.svc.cluster.local,keycloak.<identity-ns>.svc`, validated as a comma-separated list of lowercase DNS hostnames)

and trusts the standing identity CA bundle so Forgejo can validate `https://keycloak.<identity-ns>.svc.cluster.local:8443/realms/<realm>` OIDC discovery and JWKS over strict TLS.

## 5. Live Verification (`make verify-git-jwt-live`)

`make verify-git-jwt-live` runs `harness/verify-git-jwt-live.sh` against digest-pinned `quay.io/keycloak/keycloak:26.8.2` and `codeberg.org/forgejo/forgejo:17.0.1-rootless` over strict HTTPS with an ephemeral CA and zero static PATs or static client secrets, executing the Rust integration test `forgejo_keycloak_live_rfc7523_bearer_jwt_reads_repo_and_posts_statuses`:

- **Positive controls (real `OidcClientAssertionTokenProvider` + real `ForgejoGitAdapter`):**
  - Exchanges an ephemeral RS256 SA client-assertion JWT at Keycloak `26.8.2` (`federated-jwt`, `scope=forgejo-api`, zero client secret) for a short-lived Bearer JWT carrying single `aud = u:<uid>:<uuid>` and `azp = workspace-controller`.
  - Reads authoritative PR metadata (`fetch_pull_request_metadata`), non-recursive declaration trees (`fetch_pull_request_trees`), and board issue labels (`fetch_board_issue`).
  - Publishes `<git.statusContext>/check` (`success`) and `<git.statusContext>/gate` (`success`) commit statuses (`HTTP 200/201`) and verifies both read back from Forgejo `/api/v1`.
- **Negative controls (all fail closed):**
  - Token minted without `forgejo-api` scope (missing `aud`) -> Forgejo `HTTP 401`.
  - Token minted for a second client `wrong-client` carrying the verified `forgejo-api` audience (`aud == expected`, `azp == "wrong-client"`) -> Forgejo `HTTP 401`.
  - Valid `workspace-controller` `forgejo-api` token calling an out-of-scope same-repo endpoint (`GET /api/v1/repos/<repo>/notifications`, excluded by `--scope write:repository,read:issue,write:issue`) -> Forgejo `HTTP 403`.
  - Valid `workspace-controller` `forgejo-api` token reading sibling private repo `fg-admin/other-secret` (even with collaborator access) -> Forgejo `HTTP 404` (`--repo` confinement).
  - Controller `OidcClientAssertionTokenProvider` rejects `kc-admin-api` / `realm-management` tokens locally before transmission; directly presenting that verified `kc-admin-api` token (which gets `HTTP 200` on Keycloak Admin API) to Forgejo `/api/v1` -> Forgejo `HTTP 401`.
  - Controller `forgejo-api` token presented to the same Keycloak Admin API URL -> Keycloak `HTTP 401`/`403`.
