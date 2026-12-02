# Authentication

How people and programs prove who they are in an installation. For the rules behind this, see [`SPEC.md` §5.7](../../SPEC.md#57-identity-per-stream), [`§5.8`](../../SPEC.md#58-self-service-stream-connect-page-ws-ux-1), [`§5.9`](../../SPEC.md#59-applications-opened-in-a-browser-122), [`§6`](../../SPEC.md#6-a-stream-without-the-kernel-and-with-it), and [`§7.1`](../../SPEC.md#71-identity).

## The picture

- An installation has one identity service. In the reference setup it is Keycloak.
- A Stream has no local accounts. Its API server trusts only that identity service.
- **People** log in at the identity service and get a short token for one Stream.
- **Workloads** trade a token of their Stream for a token of the identity service.
- **Inside the installation**, when it has a core (kernel, gateway, telemetry), a Stream's pods can also get a SPIFFE identity for mTLS.

## People

A person logs in at the identity service and sends the token to the Stream's API at `https://<stream>.<entry.domain>`. The API server accepts the token only if all of the following hold:

| Claim | Rule |
|---|---|
| `iss` | `identity.issuer` |
| `aud` | contains `stream-<stream>` |
| `exp`, `iat` | both present, at most 900 s apart |
| `sub` | not empty; the user name becomes `oidc:<sub>` |
| `human` | absent or `true` |
| the group claim (`identity.groupClaim`) | lists the person's groups; none may start with `system:` |

Membership is one group per Stream, named by `identity.groupScheme`. With `/{factory}/{stream}/{role}`, Factory `nordwerk` and Stream `alpha`, the group is:

- `/nordwerk/alpha/admin` if the Stream has `access: admin`. Members are cluster administrators of the virtual cluster.
- `/nordwerk/alpha/gitops` if the Stream has `access: gitops`. Members get the read-only rules of Kubernetes' `view` role, which leave out Secrets; changes go through Git.

The installation base writes the three groups of every Stream (`admin`, `gitops`, `lead`): of the Streams its manifest pre-declares, and of every Stream whose namespace delivery renders, so a Stream declared by pull request gets them at the next apply of its identity unit; a Stream's groups go only once it is off that list and its namespace is gone. The controller never writes platform groups (`admin`, `gitops`, `lead`) or `/forgejo`; it additively reconciles only non-platform application and terminal role groups under `/{factory}/{stream}/{role}` from `<labelPrefix>/application-roles-json` and `<labelPrefix>/terminal-json` under Keycloak FGAP v2. Only the group that `access` names is bound inside. The lead group may read its Stream's groups and their members in the identity service and has no right inside the Stream. A realm administrator decides who is in which group (`SPEC.md` §5.7).

For each awake Stream, the controller creates and reconciles a public PKCE (`S256`) login client `stream-<stream>-login` with redirect URIs from `installation.identity.loginRedirectUris` (default `http://localhost:8000` and `http://localhost:18000`), `fullScopeAllowed: false`, a 900 s token lifespan, and three protocol mappers emitting `aud: stream-<stream>`, full group paths in `identity.groupClaim`, and `human: true`. A kubeconfig using the `kubectl oidc-login` plugin looks like this:

```yaml
users:
  - name: alpha
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1
        command: kubectl
        args:
          - oidc-login
          - get-token
          - --oidc-issuer-url=https://id.nordwerk.example.org/realms/nordwerk
          - --oidc-client-id=stream-alpha-login
```

**Workspace-first Connect Portal (optional, [`SPEC.md` §5.8](../../SPEC.md#58-self-service-stream-connect-page-ws-ux-1)).** When `installation.connect` is configured, `charts/installation` runs `oauth2-proxy` `v7.15.6` as a hardened sidecar container inside `Deployment/workspace-controller` forwarding over pod loopback (`127.0.0.1`) to a strictly read-only connect listener on `workspace-controller` (default `https://connect.<entry.domain>/`). The installation base provisions confidential client `installation.connect.clientId` with canonical `baseUrl` `https://<connect.hostname>[:<entryPort>]/`, redirect URI `/oauth2/callback`, post-logout redirect URI `/`, and PKCE `S256`. After upfront sign-in, the strictly zero-JavaScript portal (`CSP: default-src 'none'`, collapsible left Nexus Sidebar rail with Workspace Picker, native `popover="auto"` identity menu, and RP-Initiated Logout) renders **only** the non-detached Streams the caller's verified `X-Forwarded-Groups` grant access to — promoting **Open Desktop** (`/desktop/`), **Open Terminal** (`/terminal/`), and declared browser app links, showing optional **Installation Components** (`installation.connect.components[]`, solely when the caller holds at least one authorized Stream group in the installation), displaying read-only epic budget status when `installation.budgets` is active, and collapsing the downloadable zero-secret `kubectl oidc-login` kubeconfig (`stream-<stream>-login`) and read-only group/rights links inside a `<details>` drawer strictly for `admin`/`gitops` callers. The portal lists no members and never serves tokens, private keys, or client certificates.

**Browser applications, hardened `oauth2-proxy` error recovery, and RFC 8693 token exchange ([`SPEC.md` §§5.7, 5.9](../../SPEC.md#59-applications-opened-in-a-browser-122)).** For Streams declaring `stream.applications` or `stream.terminal`, `charts/boundary` renders an isolated per-Stream `Deployment/apps-login` (`oauth2-proxy` `v7.15.6`, cookie `__Host-ws_app`, `--cookie-expire=15m`) and `workspace-controller` reconciles public PKCE client `stream-<stream>-apps` with canonical `baseUrl` `https://<stream>.<entry.appDomain>[:<entryPort>]/` (keeping `rootUrl`/`adminUrl` empty and keeping `baseUrl` empty on all non-browser clients, with idempotent drift repair), locked to `defaultClientScopes: ["basic"]` while attaching `app-preferred-username` (`oidc-usermodel-property-mapper` mapping `username` -> `preferred_username` across ID token, access token, and userinfo for display identity and Git-author attribution only, keeping `sub` and groups/roles authoritative and relying on `editUsernameAllowed: false` on the realm). Both `charts/installation` (Connect Portal) and `charts/boundary` (`apps-login`) bundle an identical dark-mode, zero-JavaScript, zero-external-URL, CSP-hardened `error.html` (`files/oauth2-proxy-error.html`), mounted read-only (`0444`) at `/etc/oauth2-proxy/templates` via `--custom-templates-dir=/etc/oauth2-proxy/templates` (rolled via `checksum/oauth2-proxy-templates`), paired with `--cookie-csrf-expire=15m` (matching the `15m` session cookie lifetime), `--cookie-csrf-per-request=true`, and `--approval-prompt=auto` (measured on pinned `v7.15.6`). When no declared application, terminal, or desktop mounts at `/`, `HTTPRoute/apps-login` adds a loop-free Gateway API `Exact /` `302` `RequestRedirect` to the first application/desktop/terminal path so `baseUrl` and `error.html`'s primary **"Continue / Sign in again"** button (`/`) recover cleanly in one click.

**With the kernel (`core.kernelAudience`), `core.hostServices[]`, and MCP/CLI (`stream.mcp`).**
- A person calling the kernel API directly needs a token with `aud: core.kernelAudience`; the boundary chart refuses a Stream whose audience equals the kernel's.
- For `usesKernel: true` Streams, `workspace-controller` reconciles dedicated confidential `federated-jwt` RFC 8693 token-exchange client `stream-<stream>-kernel` (`identity.kernelExchangeSubject`, emitting `aud: <core.kernelAudience>`, `roles`, `human: true`, and `nexus_channel: "first-party"` when `stream.isolatedConfirmationOrigin: true`), plus one dedicated `stream-<stream>-host-<alias>` client per matching `installation.core.hostServices[]` entry carrying `audience` (strictly single-audience, never carrying `core.kernelAudience` or `nexus_channel`).
- For Streams declaring `stream.mcp`, the controller reconciles distinct OAuth 2.1 trust-tier clients (`stream-<stream>-mcp`, optional mTLS `stream-<stream>-mcp-managed`, optional `stream-<stream>-mcp-cloud-<vendor>`, and `stream-<stream>-mcp-kernel` bound to `identity.mcpExchangeSubject`) with optional operation scopes (`nexus:mcp:read`, `nexus:mcp:draft`, `nexus:upload`) and canonical `/{factory}/{stream}/{role}` Realm Group claims (`applicationRoles` on MCP frontend clients, `roles` on `stream-<stream>-mcp-kernel`, unified with `stream-<stream>-apps` and `stream-<stream>-kernel`). See [`SPEC.md` §5.7](../../SPEC.md#57-identity-per-stream).

## Workloads at the identity service

A pod gets a token of the identity service in two calls. Before each later exchange it asks its own Stream API for a fresh token of its own service account. It then presents that token as a client assertion (RFC 7523).

```sh
SA=/var/run/secrets/kubernetes.io/serviceaccount
ISSUER=https://id.nordwerk.example.org/realms/nordwerk          # identity.issuer
# 1. A fresh token from the Stream's own API (TokenRequest), for the issuer, 600 s.
FRESH=$(curl -s --cacert $SA/ca.crt \
  --connect-to kubernetes.default.svc:443:$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT \
  -H "Authorization: Bearer $(cat $SA/token)" -H 'Content-Type: application/json' \
  -d '{"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{"audiences":["'$ISSUER'"],"expirationSeconds":600}}' \
  "https://kubernetes.default.svc/api/v1/namespaces/$(cat $SA/namespace)/serviceaccounts/workload/token" \
  | jq -r .status.token)
# 2. Trade it at the token endpoint for a token of the identity service.
curl -s "$TOKEN_ENDPOINT" \
  -d grant_type=client_credentials -d client_id=stream-alpha \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  --data-urlencode client_assertion="$FRESH"
```

These are the calls the host proof's workload makes (`harness/probes/identity_host/workload.py`), written here with `curl`.

- **The fresh token** has `iss` `https://sa.<stream>.<entry.domain>`, `sub` `system:serviceaccount:default:workload`, `aud` `[identity.issuer]` and a lifetime of 600 s.
- **The answer** is a token of the identity service with `iss` `identity.issuer` and `azp` `stream-alpha`.
- **The token endpoint:** in an installation with `core.gateway` (`agentgateway` `v1.7.0`, [`../gateway-selection.md`](../gateway-selection.md)), the pod reaches it over SPIFFE mTLS through `core.gateway` at `identity.tokenProxyPath` (verified live in `docs/gateway-selection.md` §8). The standalone identity host proof (`make probe-identity-host`) calls Keycloak's endpoint, `<identity.issuer>/protocol/openid-connect/token`, directly.

Only the service account named by `identity.workloadSubject` (default `system:serviceaccount:default:workload`) can exchange, and only as its own Stream's client. A token is accepted again until it is 600 s old, so a retry within that time can reuse it.

**Why the mounted token is not enough.** On vCluster (observed on `0.37.7`, default ring `0.38.0`), the token mounted into a pod is issued for ten years and never refreshed. The identity service refuses any assertion older than 600 s, so the mounted token works only in the pod's first ten minutes.

**The rule that allows step 1** is a Role in the pod's namespace inside the Stream, bound to the pod's service account. Without it the API answers 403:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: workload-token-request, namespace: default}
rules:
  - apiGroups: [""]
    resources: [serviceaccounts/token]
    resourceNames: [workload]
    verbs: [create]
```

Add a RoleBinding of this Role to the service account `workload`. With `access: admin`, the Stream's administrators apply both. With `access: gitops`, they go into the Stream's Git and delivery applies them. The installation adds nothing for this.

## Workloads inside the installation

When the installation has a `core` (the kernel, the gateway, telemetry), each Stream's pods can get one SPIFFE identity: `spiffe://<core.trustDomain>/stream/<stream>`. The identity names the Stream, not the single workload.

A pod asks for it with a read-only CSI volume. The host's admission rules allow no other CSI driver:

```yaml
volumes:
  - name: spiffe
    csi: {driver: csi.spiffe.io, readOnly: true}
```

The pod uses it for strict SPIFFE X.509-SVID mTLS to `core.gateway` (`agentgateway` `v1.7.0`, `D22`) and the kernel. Non-SPIFFE pod-IP fallback on `core.gateway` is retired: connections without a verified SPIFFE X.509-SVID fail closed at the TLS handshake. The Stream's control plane and its DNS pod never get the identity.

## What an administrator sets up

In `installation.yaml`:

| Field | What it is for |
|---|---|
| `identity.issuer` | the issuer every Stream trusts and workloads assert to |
| `identity.adminUrl` | the admin API where the controller registers each Stream |
| `identity.groupClaim`, `identity.groupScheme` | the claim with a person's groups, and how a Stream's group is named |
| `identity.tokenProxyPath` | the path on `core.gateway` that leads workloads to the token endpoint |
| `identity.workloadSubject`, `identity.kernelExchangeSubject`, `identity.mcpExchangeSubject` | pairwise-distinct virtual ServiceAccount subjects for workload assertions, first-party kernel exchange, and MCP kernel exchange |
| `identity.certificateAuthority` | optional inline PEM X.509 CA bundle trusted by Stream virtual API servers and `workspace-controller` for private-CA issuers |
| `identity.loginRedirectUris` | optional OAuth 2.0 redirect URIs (`https://` or loopback `http://`) for each Stream's `stream-<stream>-login` PKCE client |
| `entry.appDomain` | optional wildcard app domain serving `<stream>.<entry.appDomain>` browser apps, `/terminal/`, `/desktop/`, and `<stream>-mcp.<entry.appDomain>` |
| `connect` | optional zero-JS Connect Portal behind `oauth2-proxy` (`clientId`, optional `hostname`, `entryPort`, `rightsFile`, `identityGroupUrlTemplate`, `components`; [`SPEC.md` §5.8](../../SPEC.md#58-self-service-stream-connect-page-ws-ux-1)) |
| `controller.identityClientId` | the controller's own client at the identity service |
| `core.kernelAudience`, `core.trustDomain`, `core.hostServices` | the kernel's token audience, SPIFFE trust domain, and optional host-service bridges with per-service RFC 8693 exchange audiences |

In a Stream's declaration, `access` (`admin` or `gitops`) chooses the role, `usesKernel` whether the kernel takes part, and optional `applications`/`applicationRoles`, `terminal`, `isolatedConfirmationOrigin`, and `mcp` declare browser, terminal, and MCP/CLI authentication surfaces. The installation chart's `controller.identityResyncSeconds` (default 3600) sets how often the controller re-reads every Stream.

The controller then works on its own:

- **Registration.** For each awake Stream it reads the public keys at `/openid/v1/jwks` and registers them at the identity service, reconciling canonical non-platform `/{factory}/{stream}/{role}` Realm Groups from `<labelPrefix>/application-roles-json` under Keycloak FGAP v2 (never mutating `/forgejo`, `realm-management`, or OpenTofu-owned platform roles `admin`/`gitops`/`lead`), `stream-<stream>` (workload client), `stream-<stream>-login` (virtual-API PKCE client), and as declared `stream-<stream>-apps` (with canonical `baseUrl`), `stream-<stream>-kernel`, `stream-<stream>-host-<alias>`, and `stream-<stream>-mcp*` (unified onto canonical Realm Groups via `oidc-group-membership-mapper`). It never reads a private key. On Keycloak 26.8+, set the realm attribute `allowedProtocolMapperTypesForClientAdministrators` to `oidc-audience-mapper,oidc-group-membership-mapper,oidc-hardcoded-claim-mapper,oidc-usermodel-property-mapper` (keeping `editUsernameAllowed: false`) and grant the controller SA `manage-clients`, `manage-identity-providers`, and `query-groups` (plus FGAP v2 `view` on `/<factory>` and `view`+`manage` on each Stream's `/<factory>/<stream>` parent group; zero `manage-users`, zero `manage-realm`).
- **Re-reading.** It re-reads within about 10 s when a Stream wakes or detaches, its access Secret changes, or its control plane restarts. A sleeping Stream keeps its registration; detaching removes it.
- **Its own identity.** The controller uses its own service-account token as a client assertion, so it holds no password for the identity service.

## Rotating a Stream's signing key

Do it in three steps, so that no token is refused in between:

1. **Publish.** Give the API server the new public key beside the old one for checking tokens, and keep signing with the old key. The control plane restarts, and the controller registers both keys.
2. **Switch.** Once the Stream's entry at the identity service lists both key ids, sign with the new key.
3. **Retire.** At least 600 s later, make the new key the Stream's only key. The controller then removes the old key id.

Never publish and switch in one step: tokens signed before the controller's next read are refused.

The Stream declaration has no field for a second key yet. The host proof applies these steps with the vCluster chart's values `controlPlane.distro.k8s.apiServer.extraArgs` and `controlPlane.statefulSet.persistence.addVolumes`.

## What is proven where

| Path | Status |
|---|---|
| A workload's exchange: own Stream accepted, other Stream refused | live, `make probe-identity-host` |
| Fresh token by TokenRequest: 403 without the Role, accepted with it; mounted token refused after 600 s | live, `make probe-identity-host` |
| Registration, re-reading, sleep, detach, rotation in three steps, and the refusal after a two-step rotation | live, `make probe-identity-host` |
| The controller's own identity (Git token without admin rights, admin token with them) | live, `make probe-identity-host` |
| The identity adapter's calls against a real Keycloak (including canonical `baseUrl`, `stream-<stream>-apps`, `stream-<stream>-kernel`, `stream-<stream>-host-<alias>`, and `stream-<stream>-mcp*`) | live, `make verify-identity-live` |
| Canonical `/{factory}/{stream}/{role}` Realm Group reconciliation, Keycloak `26.8.2` FGAP v2 least privilege, unified Web + MCP `oidc-group-membership-mapper`, and hardened offboarding session revocation | live + offline, `make verify-identity-live` and AWS EKS rollout verification ([`../probe-results/identity-realm-groups.md`](../probe-results/identity-realm-groups.md)) |
| A workload's exchange through `core.gateway` (`agentgateway` `v1.7.0`, SPIFFE mTLS, cross-Stream refusal) | live, `U21` verified on throwaway host ([`../gateway-selection.md`](../gateway-selection.md)) |
| People logging in to a Stream's API | live, PKCE S256 login on Keycloak 26.8.2 (`stream-<stream>-login`) + vCluster `AuthenticationConfiguration` (`issuer.certificateAuthority`) verified on the throwaway host |
| A Stream's group bound to its role inside | written by the controller and tested offline |
| Connect Portal kubeconfig + dark `oauth2-proxy` `error.html` recovery + `baseUrl` | chart, controller, and probe offline tests in `make pre-ci`; live host step in `make probe-identity-host` (`U27`, *(unverified)* live) |
| The kernel's second token for people | the boundary chart checks that the two audiences differ; not proven live here |
| The SPIFFE identity per Stream | rendered by `charts/boundary`, tested offline, and verified live against `agentgateway` in `U21` ([`../gateway-selection.md`](../gateway-selection.md)) |
