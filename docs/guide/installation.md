# Describe an installation

`installation.yaml` describes the one host cluster and its base: where each shared service is, how the host is laid out, and the classes Streams choose from. It is written once by the installation's operator and changed only by pull request (with the kernel, Risk Class 3). The layer installs none of the services it names.

Two complete, valid examples: [`examples/first-stream/installation.yaml`](examples/first-stream/installation.yaml) (the throwaway base, without the kernel) and [`../../fixtures/nordwerk/installation.yaml`](../../fixtures/nordwerk/installation.yaml) (an invented production-like installation with the kernel). The schema is [`../../schemas/installation.schema.json`](../../schemas/installation.schema.json); every object refuses unknown keys. The snippets below are excerpts of the first-stream example.

## What the operator provides

Before the layer is installed, the host cluster must offer: Kubernetes with CEL admission policies and API Priority and Fairness; a network plugin that enforces network policies (Cilium, for the DNS filter); a pool of nodes for control planes and one for workloads; a StorageClass with `Retain` for control-plane volumes and a VolumeSnapshotClass; a Gateway API controller with TLS passthrough for the entry; and the shared services below. [`../host-prerequisites.md`](../host-prerequisites.md) lists every point, and `python3 harness/preflight.py` checks them read-only.

## The installation itself

```yaml
installation:
  name: throwaway-host          # the installation's name
  factory: throwaway            # the one Factory: 1 to 30 characters, no dots
  modelTokensPerDay: 10000000   # the daily token cap all Streams share
  capacity: {cpu: "10", memory: 24Gi}   # cap on the sum of all Streams' workload quotas
  labelPrefix: ws.throwaway.example.invalid   # prefix of the layer's labels
```

- `sizes`: the size classes Streams pick with `size`, each with `controlPlane` (`cpu`, `memory`, `storage`, `ephemeralStorage`) and `workloads` (the same plus `pods`, `claims`, `objects`). The `small`, `medium` and `large` values in the examples are starting values, not measurements.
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
    tokenProxyPath: /oidc/token      # the gateway path workloads use to reach the token endpoint
    groupClaim: groups               # the token claim with the person's groups
    groupScheme: /{factory}/{stream}/{role}   # must contain all three placeholders
```

Exactly one of `service` with `podSelector`, or `egressCidrs`, is set: it opens the control planes' path to the issuer. `adminUrl` is where the controller registers each Stream's public keys. `workloadSubject` (optional, default `system:serviceaccount:default:workload`) is the one service account inside a Stream whose token the identity service accepts. The address is that of the installation's own identity service; Keycloak is the product of the reference setup.

## Git

```yaml
  git:
    declarationRepo: https://forgejo.git-sys.svc.cluster.local:3000/throwaway/declarations.git
    apiUrl: https://forgejo.git-sys.svc.cluster.local:3000/api/v1
    provider: forgejo          # the API dialect
    statusContext: workspace   # statuses <statusContext>/check and <statusContext>/gate
```

## Delivery

```yaml
  delivery:
    namespace: argocd-sys
    podSelector: {app.kubernetes.io/name: argocd-application-controller}
    catalogSources: [oci://oci-registry.registry-sys.svc.cluster.local:5000/catalog]
```

`podSelector` names the application controller, which may reach each control plane's API. `catalogSources` are the read-only sources every Stream may install from, besides its own `delivery.repo`.

## Registry and rings

`registry.url` is the OCI mirror for the layer's charts and images. `rings` maps a ring number (`"0"`, `"1"`, ...) to pinned versions: `vclusterChart` and `boundaryChart` (OCI references with version and digest), `kubernetesVersion` (the virtual cluster's Kubernetes), and `images` with the digests of `vcluster`, `kubernetes`, `coredns` and optionally `rewriteHosts` and `snapshot`. Every reference must lie under `registry.url`; see ring `"0"` of the first-stream example.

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
- `storage.controlPlaneClass` (a StorageClass with `Retain`) and `storage.volumeSnapshotClass` (with `deletionPolicy: Delete`).
- `pools.controlPlane.nodeSelector`, `pools.shared.nodeSelector`, and `pools.own` (`provisioner: karpenter`, `nodeClass`, `sandboxedNodeClass`).
- `runtimes.allowed` (runtime classes pods may name) and `runtimes.sandboxed`.
- `entry`: the Gateway API Gateway (`namespace/name`), its data-plane namespace and pod selector, and `domain`: each Stream's API is served at `<name>.<domain>`.

## The core (only with the kernel)

`core` is left out entirely in an installation without the kernel; then every Stream must set `usesKernel: false`. With the kernel it names the kernel, gateway and telemetry Services (each `service`, `port`, `podSelector`), `kernelAudience` (the audience of people's tokens for the kernel), the SPIFFE `trustDomain`, `kernelSpiffeId`, `controllerSpiffeId`, `spiffeTrustBundleConfigMap`, `metricsQuery` (a Prometheus query URL), and `usageKinds` with fixed units `mcpu-s`, `mib-s`, `gib-h` and `node-s`. See [`with-the-kernel.md`](with-the-kernel.md).

## Reference

`SPEC.md` section 4.2 (every field), section 7 (the contracts each service must meet) and section 15 (what is not in scope).
