# Authentication

How people and programs prove who they are in an installation. For the rules behind this, see `SPEC.md`, sections 5.7, 6 and 7.1.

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

The installation base writes the three groups of every Stream (`admin`, `gitops`, `lead`): of the Streams its manifest pre-declares, and of every Stream whose namespace delivery renders, so a Stream declared by pull request gets them at the next apply of its identity unit; a Stream's groups go only once it is off that list and its namespace is gone. The controller writes no group. Only the group that `access` names is bound inside. The lead group may read its Stream's groups and their members in the identity service and has no right inside the Stream. A realm administrator decides who is in which group (`SPEC.md` §5.7).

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

**Self-service Stream connect page (optional, `SPEC.md` §5.8).** When `installation.connect` is configured, `charts/installation` runs `oauth2-proxy` as a sidecar container inside `Deployment/workspace-controller` forwarding over pod loopback (`127.0.0.1`) to a strictly read-only connect listener on `workspace-controller` (default `https://connect.<entry.domain>`). After browser login, a person sees only the non-detached Streams their verified groups grant access to, with a copy-ready `kubectl` command, a downloadable zero-secret `kubectl oidc-login` kubeconfig targeting `stream-<stream>-login`, and read-only links to the Stream's group in the identity service and its rights file at `main` of `git.declarationRepo`. The page lists no members and never serves tokens, private keys, or client certificates.

**With the kernel**, a person needs a second token from the same identity service, with `aud` set to `core.kernelAudience`, for the kernel's API. The boundary chart refuses to render a Stream whose audience equals the kernel's.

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
- **The token endpoint:** in an installation, the pod reaches it through `core.gateway` at `identity.tokenProxyPath`. That gateway route is still being chosen. The host proof calls Keycloak's endpoint, `<identity.issuer>/protocol/openid-connect/token`, directly.

Only the service account named by `identity.workloadSubject` (default `system:serviceaccount:default:workload`) can exchange, and only as its own Stream's client. A token is accepted again until it is 600 s old, so a retry within that time can reuse it.

**Why the mounted token is not enough.** On vCluster 0.37.7 the token mounted into a pod is issued for ten years and never refreshed. The identity service refuses any assertion older than 600 s, so the mounted token works only in the pod's first ten minutes.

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

The pod uses it for mTLS to the gateway and the kernel. A pod without the volume is to be known at the gateway by its source address; that path belongs to the gateway that is still being chosen. The Stream's control plane and its DNS pod never get the identity.

## What an administrator sets up

In `installation.yaml`:

| Field | What it is for |
|---|---|
| `identity.issuer` | the issuer every Stream trusts and workloads assert to |
| `identity.adminUrl` | the admin API where the controller registers each Stream |
| `identity.groupClaim`, `identity.groupScheme` | the claim with a person's groups, and how a Stream's group is named |
| `identity.tokenProxyPath` | the path on `core.gateway` that leads workloads to the token endpoint |
| `identity.workloadSubject` | the one service account per Stream that may exchange |
| `identity.certificateAuthority` | optional inline PEM X.509 CA bundle trusted by Stream virtual API servers and `workspace-controller` for private-CA issuers |
| `identity.loginRedirectUris` | optional OAuth 2.0 redirect URIs (`https://` or loopback `http://`) for each Stream's `stream-<stream>-login` PKCE client |
| `connect` | optional self-service Stream connect page behind `oauth2-proxy` (`clientId`, optional `hostname`, `entryPort`, `rightsFile`, `identityGroupUrlTemplate`, `components`; `SPEC.md` §5.8) |
| `controller.identityClientId` | the controller's own client at the identity service |
| `core.kernelAudience`, `core.trustDomain` | the kernel's token audience and the SPIFFE trust domain |

In a Stream's declaration, `access` (`admin` or `gitops`) chooses the role, and `usesKernel` whether the kernel takes part. The installation chart's `controller.identityResyncSeconds` (default 3600) sets how often the controller re-reads every Stream.

The controller then works on its own:

- **Registration.** For each awake Stream it reads the public keys at `/openid/v1/jwks` and registers them at the identity service, with a confidential workload client `stream-<stream>` bound to the Stream's issuer and a public PKCE login client `stream-<stream>-login` scoped to `aud: stream-<stream>`. It never reads a private key. On Keycloak 26.8+, set the realm attribute `allowedProtocolMapperTypesForClientAdministrators` to `oidc-audience-mapper,oidc-group-membership-mapper,oidc-hardcoded-claim-mapper` so the controller reconciles `stream-<stream>-login`'s protocol mappers with least-privilege `manage-clients` + `manage-identity-providers` (no `manage-realm` role).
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
| The identity adapter's calls against a real Keycloak | live, `make verify-identity-live` |
| A workload's exchange through `core.gateway` | open: the gateway route is still being chosen |
| People logging in to a Stream's API | live, PKCE S256 login on Keycloak 26.8.2 (`stream-<stream>-login`) + vCluster `AuthenticationConfiguration` (`issuer.certificateAuthority`) verified on the throwaway host |
| A Stream's group bound to its role inside | written by the controller and tested offline |
| A person in the access group gets a kubeconfig from the connect page and lists the Stream's namespaces; a person outside gets 404 for it and 403 at the Stream's API | a step of `make probe-identity-host`, not yet run on a host |
| The kernel's second token for people | the boundary chart checks that the two audiences differ; not proven live here |
| The SPIFFE identity per Stream | rendered by the boundary chart and tested offline; not proven live |
