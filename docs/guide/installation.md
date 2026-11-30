# Describe an installation

`installation.yaml` describes the one host cluster and its base: where each shared service is, how the host is laid out, and the classes Streams choose from. It is written once by the installation's operator and changed only by pull request (with the kernel, Risk Class 3, the Gate's highest grade). The layer installs none of the services it names.

Two complete, valid examples: [`examples/first-stream/installation.yaml`](examples/first-stream/installation.yaml) (the throwaway base, without the kernel) and [`../../fixtures/nordwerk/installation.yaml`](../../fixtures/nordwerk/installation.yaml) (an invented production-like installation with the kernel). The schema is [`../../schemas/installation.schema.json`](../../schemas/installation.schema.json); every object refuses unknown keys. The snippets below are excerpts of the first-stream example.

## What the operator provides

Before the layer is installed, the host cluster must offer: Kubernetes with CEL admission policies and API Priority and Fairness; a network plugin that enforces network policies (Cilium, because `host.cniPolicyKind: CiliumNetworkPolicy` and `host.apiServerEgress: cniEntity` are Cilium rules); a pool of nodes for control planes and one for workloads; a StorageClass with `Retain` for control-plane volumes and a VolumeSnapshotClass; a Gateway API controller with TLS passthrough for the entry; and the shared services below. [`../host-prerequisites.md`](../host-prerequisites.md) lists every point, and `python3 harness/preflight.py` checks them read-only.

## The installation itself

```yaml
installation:
  name: throwaway-host          # the installation's name
  factory: throwaway            # the one Factory: 1 to 30 characters, no dots
  modelTokensPerDay: 10000000   # the daily token cap all Streams share at core.gateway (W11)
  capacity: {cpu: "10", memory: 24Gi}   # cap on the sum of the Streams' workload quotas, checked by `check`
  labelPrefix: ws.throwaway.example.invalid   # prefix of the layer's labels
```

- `sizes`: the size classes Streams pick with `size`, each with `controlPlane` (`cpu`, `memory`, `storage`, `ephemeralStorage`) and `workloads` (the same plus `pods`, `claims`, `objects`). `cpu` and `memory` become the Stream's ResourceQuota for both requests and limits; for `small` in the first-stream example, workloads get `requests.cpu: 2` and `limits.cpu: 2`. The first-stream example declares only `small`; the fixture declares `small`, `medium` and `large`. All are starting values, not measurements. To give a Stream more room, change its `size` by pull request, or add a class here first.
- `dataClasses`: the ordered data classes, lowest first, e.g. `[public, normal, confidential]`. `hostedModelClearance`: the highest class a hosted model may receive.
- `declassifications` (optional): `{stream, service, outputDataClass}` entries that allow one offer to return data below its Stream's class.
- `snapshots`: `{everyHours, keep}` for `admin` Streams, e.g. 24 and 7.

## Identity

```yaml
  identity:
    issuer: https://keycloak.id-sys.svc.cluster.local:8443/realms/master   # the OIDC issuer
    service: id-sys/keycloak         # in-cluster: Service and pod selector ...
    podSelector: {app.kubernetes.io/name: keycloak}
    port: 8443                       # ... or, for an external issuer, egressCidrs instead
    adminUrl: https://keycloak.id-sys.svc.cluster.local:8443/admin/realms/master
    tokenProxyPath: /oidc/token      # path on the model gateway that forwards workloads to the token endpoint
    groupClaim: groups               # the token claim with the person's groups
    groupScheme: /{factory}/{stream}/{role}   # must contain all three placeholders
```

Exactly one of `service` with `podSelector`, or `egressCidrs`, is set: it opens the control planes' path to the issuer. `adminUrl` is the identity service's admin API, where the controller registers each Stream's public keys and clients. Optional fields under `identity` include `workloadSubject` (default `system:serviceaccount:default:workload`), `kernelExchangeSubject`, `mcpExchangeSubject`, `certificateAuthority` (inline PEM CA bundle for private-CA issuers), and `loginRedirectUris` (PKCE redirect URIs for `stream-<stream>-login`). Keycloak is the reference identity product; what another product must offer is in [`concepts.md`](concepts.md#shared-services-core-and-the-core-block).

## Git

```yaml
  git:
    declarationRepo: https://forgejo.git-sys.svc.cluster.local:3000/throwaway/declarations.git
    apiUrl: https://forgejo.git-sys.svc.cluster.local:3000/api/v1
    provider: forgejo          # the API dialect; forgejo is the only one built
    statusContext: workspace   # statuses <statusContext>/check and <statusContext>/gate
```

The board is the repository whose issues Streams name in `boardItem`. `board` is optional; each field has a default:

```yaml
  board:
    repo: throwaway/declarations   # default: owner/name of git.declarationRepo, any repository at git.apiUrl
    epicLabel: kind/epic           # default kind/epic
    taskLabel: kind/task           # default kind/task
```

The controller reads the issue with its Git credential (either mode), so that account needs read on the board repository's issues (a token: scope `read:issue`). A change of `board` makes the next check read every Stream's item again. The two labels must differ; `check` refuses equal ones (`board-labels-equal`).

## Delivery

```yaml
  delivery:
    namespace: argocd-sys
    podSelector: {app.kubernetes.io/name: argocd-application-controller}
    catalogSources: [oci://oci-registry.registry-sys.svc.cluster.local:5000/catalog]
```

`podSelector` names the application controller, which may reach each control plane's API. `catalogSources` are the read-only sources every Stream may install from, besides its own `delivery.repo`.

## Registry and rings

`registry.url` is the OCI mirror for the layer's charts and images. `rings` maps a ring number (`"0"`, `"1"`, ...) to pinned versions: `vclusterChart` and `boundaryChart` (OCI references with version and digest), `kubernetesVersion` (the virtual cluster's Kubernetes), and `images` with the digests of `vcluster`, `kubernetes`, `coredns` and optionally `rewriteHosts` and `snapshot`. Every reference must lie under `registry.url`; see ring `"0"` of the first-stream example. `check` and the charts read these references but nothing pulls them in that example, so its `boundaryChart` digest `sha256:000…001` is a placeholder, and `throwaway-images.yaml` points the images at upstream for the test host. In a real installation the operator mirrors each chart and image into `registry.url` and pins the mirrored digests; [`../../charts/pins/vcluster-ring-defaults.yaml`](../../charts/pins/vcluster-ring-defaults.yaml) holds the upstream pins and says how the vCluster chart, which upstream ships only as an archive, is mirrored.

`rewriteHosts` is optional. `snapshot` (an image with `python3`) is required for every ring that carries an `admin` Stream. A ring's Kubernetes version never goes down.

## The controller

```yaml
  controller:
    namespace: ws-ctrl-standalone
    podSelector: {app.kubernetes.io/name: workspace-controller}
    serviceAccount: workspace-controller-sa
    identityClientId: workspace-controller   # its client at the identity service
    webhookSecretName: git-webhook-hmac      # Secret with the Git webhook keys
```

## The host

- `host.apiServerEgress`: how control planes reach the host API server, `cniEntity` (a Cilium entity rule) or `cidrs` (with `apiServerCidrs` and `apiServerPort`). `host.cniPolicyKind` is `CiliumNetworkPolicy`. `host.dns` names the host's DNS Service.
- `storage.controlPlaneClass` (a StorageClass with `Retain`) and `storage.volumeSnapshotClass` (with `deletionPolicy: Delete`). On the test host the example's `csi-hostpath-snapclass` exists only after `make throwaway-snapshots-up` (see [`operations.md`](operations.md)); a `gitops` Stream never uses it.
- `pools.controlPlane` (`nodeSelector` plus optional `tolerations`, `1..=8` distinct entries `{key, operator, value?, effect}` applied exclusively to layer-owned control-plane pods — vCluster StatefulSet, host-side CoreDNS Deployment, and `admin` snapshot CronJob/`PreSync` Job — so they schedule onto tainted control-plane nodes without ever being added to synced workload pods), `pools.shared.nodeSelector`, and `pools.own` (`provisioner: karpenter`, `nodeClass`, `sandboxedNodeClass`, plus optional `sandboxedInstanceFamilies` and `sandboxedNestedVirtualization`, defaulting to omitted/`false` and applying only to `runtime: sandboxed` `pool: own` `NodePool`s) for Streams with a node pool of their own, created by Karpenter (a Kubernetes node autoscaler).
- `runtimes.allowed` (runtime classes pods may name) and `runtimes.sandboxed`.
- `entry`: the Gateway API Gateway (`namespace/name`), its data-plane namespace and pod selector, `domain` (each Stream's API is served at `<name>.<domain>`), and optional `appDomain` (wildcard app domain for `<name>.<appDomain>` browser apps, `/terminal/`, `/desktop/`, and `<name>-mcp.<appDomain>`).
- `connect` (optional, [`SPEC.md` §5.8](../../SPEC.md#58-self-service-stream-connect-page-ws-ux-1)): enables the zero-JS Connect Portal sidecar (`oauth2-proxy` `v7.15.6` with dark zero-JS `error.html`, `15m` CSRF expiry, `--approval-prompt=auto`, and canonical `baseUrl` on `connect.clientId`) with optional `hostname`, `entryPort`, `rightsFile`, `identityGroupUrlTemplate`, and `components[]` (up to 16 declared installation component launch links).
- `budgets` (optional, [`SPEC.md` §9.8](../../SPEC.md#98-monthly-epic-budgets-and-enforcement-137-d27)): wires `budgets.yaml` monthly epic caps and read-only MTD spend `ConfigMap` (`spendConfigMap`) into controller enforcement.

## The `core` block (only with the kernel)

`core` is left out entirely in an installation without the kernel; then every Stream must set `usesKernel: false`. With the kernel it names the kernel, model gateway (`agentgateway` `v1.7.0` CRD coordinates, [`../gateway-selection.md`](../gateway-selection.md)) and telemetry Services (each `service`, `port`, `podSelector`), `kernelAudience` (the audience of people's tokens for the kernel), the SPIFFE `trustDomain`, `kernelSpiffeId`, `controllerSpiffeId`, `spiffeTrustBundleConfigMap`, `metricsQuery` (a Prometheus query URL), `usageKinds` with fixed units `mcpu-s`, `mib-s`, `gib-h` and `node-s`, and optional `adapters` (W1 isolated binding adapters, [`SPEC.md` §8.5](../../SPEC.md#85-isolated-runtime-placement-for-enterprise-binding-adapters-w1-104-nw-1-149-and-nexus_iac49)), `schedulerRuntime`/`schedulers` (non-stream schedulers, [`SPEC.md` §8.6](../../SPEC.md#86-dedicated-non-stream-schedulers-and-layer-2-start-authority-150-ws-ent-3)), and `hostServices[]` (up to 16 host Services replicated into `usesKernel: true` Streams under `workspace/<alias>` with optional per-service RFC 8693 exchange audiences). See [`with-the-kernel.md`](with-the-kernel.md).

## Bringing an installation up

Nothing in this repository bootstraps a production installation; the operator decides how. What it takes, in order:

1. A host cluster that passes `python3 harness/preflight.py`, with the shared services running.
2. The layer's charts and the ring's charts and images mirrored into `registry.url`, and their digests pinned in `installation.yaml`.
3. A declaration repository at `git.declarationRepo` holding `installation.yaml`, `tombstones.yaml` and `streams/`, with branch protection that requires the status `<git.statusContext>/check` (with the kernel, `<git.statusContext>/gate`). Who may approve and merge is set there, in the Git service, by its administrators.
4. `charts/installation` applied once by the operator, rendered from that `installation.yaml`. It writes the ApplicationSet that reads the declaration repository; from then on, Argo CD applies each Stream's charts from Git.
5. The controller's client and the Stream groups created at the identity service by its administrators, and the webhook Secret `controller.webhookSecretName` created (see [`operations.md`](operations.md)).

Argo CD applying one Stream's Application, with its snapshot hook, has run on the test host; the ApplicationSet writing those Applications from the declaration repository has not yet been tried live.

## Reference

[`SPEC.md`](../../SPEC.md): [section 4.2](../../SPEC.md#42-the-installation-configuration) (every field), [section 7](../../SPEC.md#7-the-contracts-of-the-zentrale-services) (the contracts each service must meet), and [section 15](../../SPEC.md#15-not-in-scope-and-not-checked) (what is not in scope).
