# Host Cluster Prerequisites and Base Composition Contract

This document defines the universal, machine-checkable prerequisite contract that **any** host environment — a lightweight **namespace-scoped Kubernetes sandbox** (`namespace-sandbox`), a standing development host (`standing-dev-host`), a throwaway probe host (`throwaway-probe-host`, `SPEC.md §13`), or a production installation (`production-host`) — must satisfy before `nexus-workspaces` workloads or verification checks run on top of it.

Host cluster bootstrap and cloud infrastructure provisioning are outside `nexus-workspaces` (`SPEC.md §15`) and belong to `factory-iac`. Every prerequisite below pairs with an executable, strictly read-only check in [`harness/preflight-checks.yaml`](../harness/preflight-checks.yaml), validated against [`harness/preflight-checks.schema.json`](../harness/preflight-checks.schema.json) by [`harness/preflight.py`](../harness/preflight.py).

**Marks & Spec Alignment.** This contract aligns with `SPEC.md` v3 (delivered by dependency `WS0a`, including `A8`, `U23`, `U24`, and `§4.2` fields). `*(Vorschlag)*` marks a starting value without an external source until measurement or an owner decision replaces it. `*(unverified)*` marks a product or host fact derived from documentation or code that the cloud harness (`SPEC.md §13`, `§14.1`) must confirm live.

**Probe Parameter Provenance.** Placeholders in `harness/preflight-checks.yaml` come from two sources:
1. **`installation.yaml` fields (`SPEC.md §4.2`):** `runtimes.sandboxed`, `storage.controlPlaneClass`, `storage.volumeSnapshotClass`, `core.metricsQuery`, `identity.issuer`, `git.apiUrl`, `delivery.namespace`, `registry.url`, plus `namespace`/`name` parts split from `SPEC.md §4.2` `namespace/name` coordinates (`entry.gateway`, `core.gateway.service`, `core.telemetry.service`, `core.kernel.service`, `core.spiffeTrustBundleConfigMap` -> `core.trustRoot.namespace`).
2. **Harness / host runtime context parameters (outside `installation.yaml`):** `host.clusterName`, `host.curExportArn`, `host.internalCaBundlePath`, `core.trustRoot.caBundlePath`, `core.kernel.deployment`, `node.name`, and `sandbox.namespace`.

---

## 1. Universal Composition Boundary

An installation consists of one host cluster hosting one Factory (`SPEC.md §3.1` D3, D10). Hard tenant separation is a second installation. Nothing in this contract names a particular installation, Factory, Stream, or cloud account: every installation-specific coordinate arrives through `installation.yaml` (`SPEC.md §4.2`).

| Layer | Authoritative Owner | Scope |
|---|---|---|
| Cloud network, host Kubernetes cluster, node pools, CNI, Karpenter, Kata runtime, Gateway API controller, storage/snapshot classes, cost export, Core and Zentrale service deployments | `factory-iac` | Prerequisites verified by this contract |
| Rust `kernel-node` container image, OpenAPI specification, and client crate | Kernel repository (`nexus_v2`) | Deployed into the host cluster as a Core service (`N52a`–`N52c`) |
| Installation chart (`ValidatingAdmissionPolicy` A1–A8, PriorityClasses, APF PriorityLevel, ApplicationSet), boundary chart, vCluster values, `workspace-controller`, and cloud harness | `nexus-workspaces` | Installed on top of a host that passes every preflight check |

---

## 2. Host Cluster Prerequisites

### 2.1 Kubernetes Control Plane and API Capabilities

- **Version compatibility window (`k8s-version-window`, `U18` *(unverified)*):** The host Kubernetes minor version must lie within the compatibility matrix of the pinned open-source vCluster release declared in `installation.yaml` `rings` (`SPEC.md §4.2`, `§10.3`) — starting window `1.33`–`1.37` *(Vorschlag; matches `SPEC.md §14.2` `k8s-openapi` support, above GA APF in `1.29` and GA CEL `ValidatingAdmissionPolicy` in `1.30`)*. Host upgrades wait until every active ring's vCluster pin supports the target host minor version.
- **CEL `ValidatingAdmissionPolicy` GA (`k8s-cel-vap-ga`, `U18` *(unverified)*, `W22`, `W25`):** `admissionregistration.k8s.io/v1` must expose `ValidatingAdmissionPolicy` and `ValidatingAdmissionPolicyBinding` so host admission rules `A1`–`A8` (`SPEC.md §5.5`) run inside `kube-apiserver` without an external webhook.
- **API Priority and Fairness GA (`k8s-apf-ga`, `U18` *(unverified)*, `W28`):** `flowcontrol.apiserver.k8s.io/v1` must expose `PriorityLevelConfiguration` and `FlowSchema` so all vCluster syncers share one bounded priority level with per-Stream flow isolation (`SPEC.md §5.6`).
- **Pod Security Admission (`k8s-pod-security-admission`, `U7` *(unverified)*):** Built-in `PodSecurity` admission must be active on `kube-apiserver` (configuration verified via namespace labels; live enforcement verified by early probe `U7`). Stream namespaces enforce `pod-security.kubernetes.io/enforce: restricted` *(Vorschlag)* (`SPEC.md §5.3`). If `U7` proves that the vCluster control plane cannot run under `restricted`, the namespace label may fall back to `baseline` **only** while CEL policy `A8` enforces `restricted` on every synced workload pod so Linux capabilities (including `NET_RAW`) remain dropped for all tenant workloads (`SPEC.md §6`).
- **Private API endpoint and cloud-IAM break-glass (`k8s-private-endpoint-breakglass`, `W41`):** The host Kubernetes API must restrict access to private VPC endpoints (`endpointPrivateAccess: true`, `endpointPublicAccess: false` on AWS EKS *(Vorschlag)*) and support cloud-provider IAM authentication (`API` access mode) for an incident-assumed break-glass role with zero standing human admin bindings (`SPEC.md §3.1` D16, `§10.2` *(Vorschlag)*). Break-glass must work while the Zentrale OIDC identity service is down.

### 2.2 Node Configuration and Kubelet Hardening

- **Kubelet `podPidsLimit` (`kubelet-pod-pids-limit`, `W30`):** Every worker node that can run Stream workloads (`shared` and `own` pools) must enforce kubelet `podPidsLimit` at a positive integer at or below `4096` *(Vorschlag)* (`SPEC.md §5.4`, `§12`; never `-1` or `0`). Exact host-operator readback command:

  ```sh
  kubectl get --raw "/api/v1/nodes/{{node.name}}/proxy/configz" | jq -e '.kubeletconfig.podPidsLimit'
  ```

  **Privilege warning:** `nodes/proxy` `GET` is a high-privilege host-operator capability (on clusters without fine-grained kubelet authorization, `nodes/proxy` `GET` can reach kubelet debug/exec websocket endpoints) and is therefore **not** an ordinary least-privilege read. It must NEVER be granted to vCluster syncers, workloads, or `workspace-controller`; use an isolated break-glass/preflight host-operator principal only, supplemented by IaC launch-template and `EC2NodeClass` `NodeConfig` inspection.

- **IMDSv2 hop limit 1 (`node-imds-hop-limit`, `U8`):** Every host EC2 node (managed node groups and Karpenter `EC2NodeClass` launch templates) must enforce `HttpTokens: required` and `HttpPutResponseHopLimit: 1` so synced workload pods cannot retrieve host node IAM credentials via EC2 instance metadata (`SPEC.md §5.2`, `§5.6`).

### 2.3 CNI and Host `NetworkPolicy` Enforcement

- **Ingress and egress `NetworkPolicy` enforcement (`cni-network-policy-enforcement`, `U8` *(unverified)*, `W26`):** The host CNI must enforce both ingress and egress Kubernetes `NetworkPolicy` rules on 100% of nodes, including default-deny egress in Stream namespaces (`SPEC.md §5.2`).
- **CNI policy kind (`host.cniPolicyKind`), `host.dns`, and `kube-apiserver` egress contract (`cni-apiserver-egress-contract`, `U8` *(unverified)*, `W26`):** `SPEC.md §4.2` and `§5.2` require the host CNI to provide a namespace-scoped L7/DNS-capable policy resource (`host.cniPolicyKind`, e.g., `CiliumNetworkPolicy` *(Vorschlag)*) in **both** `host.apiServerEgress` modes (`cniEntity` and `cidrs`):
  - **Control-plane hostname-scoped DNS filtering (`host.dns`):** In both modes, control-plane DNS egress to `host.dns` (`namespace`, `podSelector`, `port`) is rendered exclusively via `host.cniPolicyKind` filtered to `identity.issuer`'s hostname (never via a plain port-level Kubernetes `NetworkPolicy` that would bypass DNS filtering), preventing `access: admin` tenants from using external webhook URLs for DNS exfiltration. `host.dns` is otherwise opened only to host-side CoreDNS (resolving `vc-<name>.stream-<name>.svc`), and never to synced workload pods.
  - **`kube-apiserver` egress for control planes and `admin` snapshot jobs:** Because standard Kubernetes `NetworkPolicy` cannot match dynamic API server IPs by identity, the host must satisfy **one** of the two `host.apiServerEgress` modes declared in `installation.yaml` (`SPEC.md §4.2`):
    1. **Entity-based CNI selector (`host.apiServerEgress: cniEntity`):** `host.cniPolicyKind` renders `toEntities: [kube-apiserver]` (`host.apiServerCidrs` empty or omitted), **or**
    2. **Stable documented CIDRs (`host.apiServerEgress: cidrs` with `host.apiServerCidrs`):** Standard `NetworkPolicy` `ipBlock` rules rendered from non-empty deterministic host API endpoint CIDRs exported by `factory-iac` into `installation.yaml` covering all `default/kubernetes` endpoint IPs and the cluster API service IP (still requiring `host.cniPolicyKind` + `host.dns` for `identity.issuer` DNS filtering).

  Imperative CronJobs that patch floating endpoint IPs into `NetworkPolicy` objects violate the single-writer invariant and are prohibited.

### 2.4 Compute, Karpenter Node Pools, and Kata Runtime

- **Karpenter v1 provisioner (`karpenter-crds-and-controller`, `U15`, `W22`):** Karpenter (`karpenter.sh/v1` `NodePool`, `NodeClaim`, and `karpenter.k8s.aws/v1` `EC2NodeClass`) is the v1 autoscaler *(Vorschlag)* (`SPEC.md §4.2`). Its CRDs must be Established and its controller Available with scoped IAM permissions for cluster-owned `NodePool` provisioning, tagging, and termination.
- **Dedicated `controlPlane` and `shared` pools (`node-pools-controlplane-and-shared`, `W22`, `W30`):**
  - `pools.controlPlane`: At least one Ready node carrying `pools.controlPlane.nodeSelector`, tainted (`NoSchedule`) against workload pods so no tenant workload shares a node with vCluster SQLite state or signing keys (`SPEC.md §5.4`).
  - `pools.shared`: Workload pool carrying `pools.shared.nodeSelector`, disjoint from core, Zentrale, GPU, `controlPlane`, and `own` Stream pools, with `podPidsLimit` enforced.
  - Consolidation: Autoscaled `own` pools must support `WhenEmpty` consolidation so sleeping or idle `pool: own` Streams scale to zero nodes (`SPEC.md §4.6`, `§5.4`).
- **Karpenter `EC2NodeClass` pair (`karpenter-ec2nodeclasses-default-and-sandboxed`, `U13`, `U15` *(unverified)*, `W30`):** Both `EC2NodeClass` objects referenced in `installation.yaml` — `pools.own.nodeClass` (`default` runtime) and `pools.own.sandboxedNodeClass` (bare-metal or virtualization-capable instances for Kata) — must report `Ready=True` and apply KMS root encryption, IMDSv2 hop limit `1`, kubelet `podPidsLimit` (`4096` *(Vorschlag)*), and cost-allocation tags.
- **Kata Containers `RuntimeClass` (`kata-runtimeclass-and-virtualization`, `U15` *(unverified)*):** The `RuntimeClass` named in `installation.yaml` `runtimes.sandboxed` (Kata Containers with Cloud Hypervisor `kata-clh-runtime-rs` *(Vorschlag)*) must be registered with:
  - `scheduling.nodeSelector` selecting virtualization-capable host nodes (bare-metal or KVM nested-virtualization enabled, `/dev/kvm` available),
  - explicit pod `overhead` reservations (matching the hypervisor/shim footprint),
  - guest seccomp enabled (`disable_guest_seccomp = false`), and
  - a Ready Kata installer DaemonSet on matching nodes.

### 2.5 Entry and Gateway API (`TLSRoute` Passthrough)

- **Gateway API Experimental CRDs (`gateway-api-experimental-crds`, `U22` *(unverified)*):** `SPEC.md §4.4` exposes each virtual API server at `<name>.<entry.domain>` via vCluster's `controlPlane.tlsRoute`. Standard-channel Gateway API does **not** include `TLSRoute`; therefore, the host must install digest-pinned **Experimental-channel** Gateway API CRDs (at least 7 days old) exposing `Gateway` (`v1`), `GatewayClass` (`v1`), and `TLSRoute` (`v1alpha2` or `v1alpha3`) *(Vorschlag)*.
- **Entry Gateway with TLS passthrough (`entry-gateway-tls-passthrough`, `U22` *(unverified)*):** A maintained open-source Gateway controller must serve `entry.gateway` with `Programmed=True` and a listener configured with `protocol: TLS`, `tls.mode: Passthrough`, wildcard hostname `*.<entry.domain>`, and `allowedRoutes.namespaces` permitting Stream namespaces. Passthrough ensures each virtual API server terminates its own TLS and observes the caller's OIDC bearer token unchanged.

### 2.6 Storage, Snapshots, and Cost Allocation

- **EBS CSI driver with snapshotter (`storage-ebs-csi-driver`, `U13`, `U16` *(unverified)*):** `aws-ebs-csi-driver` controller and node pods must be Ready, run the `csi-snapshotter` sidecar, hold scoped IAM permissions for KMS-encrypted volume and EBS snapshot lifecycle actions, and propagate cluster/namespace cost-allocation tags onto created EBS volumes (`SPEC.md §9`, `§10.1`).
- **Encrypted `gp3` `StorageClass` (`storage-encrypted-gp3-class`, `U13`, `U16`):** The `StorageClass` named by `storage.controlPlaneClass` must specify `provisioner: ebs.csi.aws.com`, `reclaimPolicy: Retain`, `volumeBindingMode: WaitForFirstConsumer`, `parameters.type: gp3`, `parameters.encrypted: "true"`, an explicit KMS key ID, and `allowVolumeExpansion: true`.
- **`VolumeSnapshotClass` (`storage-volume-snapshot-class`, `U16` *(unverified)*, `W39`):** `snapshot.storage.k8s.io/v1` CRDs (`VolumeSnapshot`, `VolumeSnapshotContent`, `VolumeSnapshotClass`) must be Established and the `VolumeSnapshotClass` named by `storage.volumeSnapshotClass` must specify `driver: ebs.csi.aws.com` and `deletionPolicy: Delete` so `snapshots.keep` pruning deletes underlying cloud snapshots without leaks while `admin` Stream scheduled snapshots, `PreSync` pre-upgrade snapshots, and cross-zone/cross-host restores succeed (`SPEC.md §4.2`, `§10.1`, `§10.3`, `§10.4`; `storage.controlPlaneClass` `StorageClass` retains `reclaimPolicy: Retain`).
- **Cost-allocation tags and SCAD (`cost-allocation-tags-and-scad`, `U13` *(unverified)*, `W13`):** AWS Split Cost Allocation Data (`aws:eks:namespace`), hourly CUR 2.0 export (`INCLUDE_SPLIT_COST_ALLOCATION_DATA=TRUE`), Karpenter instance tags (`karpenter.sh/nodepool` plus Stream/installation tags), and EBS volume tags must be active so pod compute, own-pool nodes, and volumes attribute to Streams without workload cooperation (`SPEC.md §9`).

### 2.7 Core Services (Must Survive Full Zentrale Outage — `W41`)

Core services are non-replaceable parts of an installation that must continue operating when every Zentrale service is down (`SPEC.md §2`, `§3.1` D6, `§10.2`).

- **SPIRE trust root (`core-spire-server-and-agent`, `U23` *(unverified)*, `W17`, `W41`):** SPIRE server StatefulSet (encrypted persistent PVC, `rebootstrap_mode = "never"`), SPIRE agent DaemonSet (Ready on every node), and published public trust bundle `ConfigMap` (`spire-bundle`) operating with zero Zentrale dependency.
- **SPIFFE ephemeral CSI driver (`core-spire-csi-driver`, `U23` *(unverified)*, `W17`):** `CSIDriver/csi.spiffe.io` supporting `Ephemeral` mounts with the kubelet plugin directory locked to mode `0700` so synced workload pods mount the Workload API socket without `hostPath` privileges.
- **SPIRE Controller Manager (`core-spire-controller-manager-crd`, `U23` *(unverified)*, `W17`):** SPIRE Controller Manager reconciling `clusterspiffeids.spire.spiffe.io` (`ClusterSPIFFEID` CRD) so the boundary chart declaratively issues `spiffe://<trustDomain>/stream/<name>` *(Vorschlag)* only to synced pods (`vcluster.loft.sh/managed-by: vc-<name>`) in `stream-<name>`, never to the control-plane pod, host-side CoreDNS, or snapshot jobs (`SPEC.md §4.4`, `§5.7`).
- **Core Gateway (`core-gateway-service`, `U21` *(unverified)*, `W9`, `W10`, `W11`, `W41`):** Maintained open-source Gateway service (product selected in `WS2c`) enforcing:
  1. Caller attribution via SPIFFE X.509-SVID mTLS or fail-closed pod-IP-to-namespace mapping guarded against pod-IP recycling and `NET_RAW` spoofing (`U21` *(unverified)*),
  2. Stream and Factory (`installation.modelTokensPerDay`) day token caps (`W11`),
  3. `hostedModelClearance` enforcement (`W10`),
  4. Isolation of binding-adapter and credential-injection routes (`W9`),
  5. Per-step entitlement grants (`SPEC.md §3.1` D5) and live authorization checks, and
  6. Proxying the Zentrale OIDC token endpoint for workload client assertions (`SPEC.md §5.2` *(Vorschlag)*).
- **Telemetry and metrics query (`core-otel-collector-service`, `W13`, `W41`):** OTel Collector ingesting OTLP traces/metrics and deriving Stream identity exclusively from the sending pod's IP (`k8sattributes` processor, never trusting sender-written attributes *(Vorschlag)*; `SPEC.md §5.2`), paired with the Prometheus-compatible `core.metricsQuery` endpoint (`SPEC.md §4.2`, `§9`) for `workspace-controller` hourly host-usage reporting.
- **Host scaling ceiling alerts (`core-host-ceiling-alerts`, `W41`, `W42`):** Loaded alerting rules covering all six `SPEC.md §10.5` host ceilings *(Vorschlag; ceilings calibrated in `U14`)*:
  1. Delivery controller memory usage and sync lag,
  2. Host API server watch latency,
  3. Control-plane share of host capacity,
  4. Free pod IP addresses per host subnet,
  5. Count of `own` node pools and share of their nodes below 50% utilization, and
  6. Active Stream count.
- **Rust `kernel-node` Deployment (`core-kernel-node-deployment`, `core-kernel-node-readyz`, `W41`):** Deployed from the kernel repository (`nexus_v2` `N52a`–`N52c`) by immutable SHA-256 digest from the OCI mirror over TLS-enforced PostgreSQL (`sslmode=verify-full` or `verify-ca`), providing unauthenticated `/healthz` and `/readyz` probes, `SIGTERM` graceful shutdown (`N52a`), OTLP span export (`N52b`), SPIFFE mTLS + OIDC edge authentication, and blob storage (`PgBlobs` on dev/throwaway hosts; S3 via `N52d` on production hosts).

### 2.8 Zentrale Services (Replaceable Behind `SPEC.md §7` Contracts)

- **Identity — Keycloak >= 26.6 (`zentrale-identity-oidc-rfc7523`, `U5` *(unverified)*, `W15`, `W16`):** Serves OIDC discovery and JWKS over verified HTTPS; issues separate audience-scoped human tokens (`aud: stream-<name>` *(Vorschlag)* for virtual clusters and `aud: <core.kernelAudience>` for the kernel Client API, 15-minute TTL *(Vorschlag)*) carrying group claims matching `groupScheme`; accepts RFC 7523 JWT client assertions (10-minute TTL *(Vorschlag)*) against per-Stream static JWKS bound to named clients with zero static client secrets (`U5` *(unverified)*); exposes its admin API to `workspace-controller` via the controller's own service-account client assertion (`SPEC.md §7.1`).
- **Git — Forgejo (`zentrale-git-forgejo-contract`, `U24` *(unverified)*, `W35`):** Serves HTTPS remotes with OIDC login; hosts the declaration repository with branch protection requiring the Gate commit status; allowlists `workspace-controller`'s internal Service hostname for HMAC-SHA256 webhook delivery; supports commit-status writes authenticated with identity-service tokens rather than static personal access tokens (`SPEC.md §7.2`, `U24` *(unverified)*).
- **Delivery — Argo CD (`zentrale-delivery-argocd-capabilities`, `U11` *(unverified)*, `U17` *(unverified)*, `W19`, `W37`):** Application controller, repo-server, and ApplicationSet controller Available; supports Matrix generator combining two Git files children with `pathParamPrefix`, Go templates with `templatePatch`, multi-source Applications, `PreSync` sync hooks, non-cascading deletion (`PreserveResourcesOnDeletion`), and host RBAC scoped to installation and Stream boundary resource kinds (`SPEC.md §4.4`, `§7.3`, `§10.3`).
- **OCI Registry Mirror (`zentrale-oci-registry-mirror`, `U8`, `W32`):** OCI Distribution v2 mirror reachable from host nodes for digest-pinned pulls of core, Zentrale, vCluster, and boundary images and Helm charts (every pinned artifact at least 7 days old, `REPORT §8.2`), with zero network path from Stream workload pods (`SPEC.md §7.4`).

### 2.9 CI Harness Runner Topology (`SPEC.md §13`)

- **Standing development host serialization (`ci-harness-runner-topology`):** The standing development host cluster must provision:
  - dedicated namespace `workspace-ci`,
  - `coordination.k8s.io/v1` Lease `workspace-dev-host` *(Vorschlag)* in `workspace-ci` to serialize pull requests that modify shared host-level objects (admission policies, priority classes, cluster-scoped objects, controller),
  - minimal harness runner RBAC scoped to the development host's declaration fixtures and preflight readbacks, and
  - private cluster reachability (in-cluster or VPC-peered runner, zero public API exposure), strictly isolated from any existing platform cluster.
- **Throwaway probe hosts (`SPEC.md §13`, `§14` Part 10):** Built from the exact same `factory-iac` host profile as a standing development host and production installation, reachable privately by the harness, and torn down after the run (retaining only state and KMS keys where required by the IaC lifecycle).

---

## 3. Namespace-Scoped Kubernetes Sandbox Profile (`namespace-sandbox`)

Before provisioning a full cloud `factory-iac` host cluster, local-adjacent development and CI smoke verification can run inside a **namespace-scoped Kubernetes sandbox slot** on a shared single-cluster k3s/Kubernetes environment. This profile carries strictly namespace-scoped RBAC (no cluster-wide role creation or namespace creation rights) and never substitutes for full host verification (`standing-dev-host`, `throwaway-probe-host`, `production-host`).

### 3.1 Verified Baseline Toolset

| Component | Verified Baseline | Notes |
|---|---|---|
| Host Kubernetes / k3s | `1.35.10` | Exposes GA `admissionregistration.k8s.io/v1` (`ValidatingAdmissionPolicy`) and `flowcontrol.apiserver.k8s.io/v1` (APF); checked via `k8s-version-window` |
| `helm` | `3.22.1` | Chart linting, template rendering, and vCluster packaging; checked via `sandbox-helm-cli-version` |
| `vcluster` (open-source) | `0.37.7` | Active pin prior to `2026-11-24`; `0.38.0` (released `2026-11-17`) qualifies under the 7-day rule from `2026-11-24` (`SPEC.md §14`); checked via `sandbox-vcluster-cli-version` |

### 3.2 Namespace-Scoped vCluster Invocation Contract

Because a sandbox slot holds namespace-scoped RBAC only (`sandbox-namespace-rbac-boundary`), creating a virtual cluster inside a sandbox namespace MUST disable cluster-scoped RBAC rendering and skip namespace creation:

```yaml
rbac:
  clusterRole:
    enabled: false
```

Standard non-interactive lifecycle smoke test contract:

```sh
vcluster create <name> -n <sandbox-namespace> --connect=false --create-namespace=false -f <values-file>
vcluster connect <name> -n <sandbox-namespace> -- kubectl get ns
vcluster delete <name> -n <sandbox-namespace>
kubectl get pods,pvc -n <sandbox-namespace>
```

Every smoke test must delete temporary virtual clusters and confirm zero leftover pods or PVCs remain in `<sandbox-namespace>`.

### 3.3 Namespace Sandbox Constraints (`sandbox-namespace-quotas-and-psa`)

| Constraint | Baseline Value | Enforcement Purpose |
|---|---|---|
| Pod Security Admission | `pod-security.kubernetes.io/enforce: baseline` (`warn: restricted` recommended) | Blocks privileged containers and host namespace escapes while allowing namespace-scoped vCluster smoke tests |
| CPU quota | `8` requests / `16` limits | Bounds compute per sandbox slot |
| Memory quota | `8 GiB` (`8Gi`) requests / `12 GiB` (`12Gi`) limits | Bounds memory per sandbox slot |
| Object count quotas | `100` pods, `20` PVCs | Prevents runaway pod or volume-claim proliferation |
| Storage quota | `200 GiB` (`200Gi`) `requests.storage` | Bounds persistent volume consumption |
| Restricted service types | `services.nodeports: 0`, `services.loadbalancers: 0` | Prohibits `NodePort` and `LoadBalancer` Services inside the sandbox |
| Container `LimitRange` defaults | `defaultRequest: 100m` CPU / `256Mi` memory; `default: 2` CPU / `2Gi` memory *(Vorschlag)* | Ensures pods omitting explicit requests still pass quota admission |

### 3.4 Verification Boundary: Namespace Sandbox vs Full `factory-iac` Host

| Capability Area | Verifiable in `namespace-sandbox` | Requires Full Cluster-Scoped `factory-iac` Host |
|---|---|---|
| Kubernetes API reachability & version floor | Yes (`k8s-version-window`, verified `1.35.10`) | Yes (plus EKS private endpoint & IAM break-glass `W41`) |
| Namespace `ResourceQuota`, `LimitRange`, `NodePort`/`LoadBalancer` denial & PSA `baseline` | Yes (`sandbox-namespace-quotas-and-psa`) | Yes (plus Stream `restricted` enforcement `U7` and CEL `A8`) |
| Namespace-scoped RBAC confinement & vCluster `create`/`connect`/`delete` smoke lifecycle | Yes (`sandbox-namespace-rbac-boundary`, `rbac.clusterRole.enabled: false` + `--create-namespace=false`) | Yes (full syncer `ClusterRole` `U20` + `W29` + multi-Stream isolation) |
| Local `helm` (`3.22.1`) and open-source `vcluster` (`0.37.7` / `0.38.0+`) CLI readiness | Yes (`sandbox-helm-cli-version`, `sandbox-vcluster-cli-version`) | CI runner image / host harness pin |
| Cluster-scoped CEL `ValidatingAdmissionPolicy` (`A1`–`A8`) & APF (`FlowSchema`, `PriorityLevelConfiguration`) | **Skipped** (requires cluster-scoped write/enforce) | Required (`k8s-cel-vap-ga`, `k8s-apf-ga`, `WS3a`) |
| Node inspection, kubelet `/proxy/configz` (`podPidsLimit`), EC2 IMDSv2 hop limit `1` | **Skipped** (no cluster `nodes` access) | Required (`kubelet-pod-pids-limit`, `node-imds-hop-limit`, `W30`, `U8`) |
| CNI `NetworkPolicy` ingress/egress, `host.cniPolicyKind` + `host.dns` DNS filtering, & `kube-apiserver` entity / `host.apiServerCidrs` | **Skipped** (no host CNI or node-level probe) | Required (`cni-network-policy-enforcement`, `cni-apiserver-egress-contract`, `U8`, `W26`) |
| Karpenter v1 (`NodePool`, `EC2NodeClass` default/sandboxed), `controlPlane`/`shared` pools, Kata `RuntimeClass` | **Skipped** (cluster-scoped & bare-metal/KVM nodes) | Required (`U15`, `W22`, `W30`) |
| Gateway API Experimental CRDs (`TLSRoute`) & TLS passthrough controller | **Skipped** (cluster-scoped CRDs & entry Gateway) | Required (`gateway-api-experimental-crds`, `entry-gateway-tls-passthrough`, `U22`) |
| EBS CSI `csi-snapshotter`, KMS `Retain` `gp3` `StorageClass`, `Delete` `VolumeSnapshotClass`, AWS SCAD / CUR 2.0 | **Skipped** (cloud storage & billing APIs) | Required (`U13`, `U16`, `W13`, `W39`) |
| Core services (SPIRE + `csi.spiffe.io` + `ClusterSPIFFEID`, Core Gateway, OTel pod-IP collector, ceiling alerts, Rust `kernel-node`) | **Skipped** (cluster-scoped core deployment) | Required (`U21`, `U23`, `W13`, `W17`, `W41`, `W42`) |
| Zentrale services (Keycloak >= 26.6 RFC 7523, Forgejo, Argo CD, OCI mirror) & `workspace-ci` Lease | **Skipped** (full host installation & runner topology) | Required (`U5`, `U11`, `U17`, `U24`, `W15`, `W16`, `W19`, `W32`, `W35`, `W37`) |

### 3.5 Read-Only Preflight CLI (`harness/preflight.py`)

[`harness/preflight.py`](../harness/preflight.py) provides strictly read-only verification of this contract without mutating any cluster object (requires Python 3.11+ stdlib plus `PyYAML` `6.0.1+` and `jsonschema` `4.10.3+` for Draft 2020-12 validation, matching the repository rule checker in `WS0b`):

- **Offline catalog validation (standalone command wired into `make pre-ci` once `WS0b` adds the repository `Makefile`):**
  ```sh
  python3 harness/preflight.py --dry-run
  ```
  Validates `harness/preflight-checks.yaml` against `harness/preflight-checks.schema.json` (Draft 2020-12), enforces unique IDs, `readOnly: true`, strict read-only command allowlists (blocking mutating verbs, shell redirections, kubectl impersonation flags, curl mutating flags, and AWS secret-read actions), parameter-placeholder parity, `unverified: true` on all `U*` checks, required `U*`/`W*` coverage, and 1-to-1 documentation traceability parity.
- **Live namespace-sandbox preflight:**
  ```sh
  python3 harness/preflight.py --profile namespace-sandbox
  ```
  Runs the five read-only sandbox checks (`kubectl get --raw /version`, fail-closed `kubectl get resourcequota,limitrange` + `kubectl get namespace` PSA check, `kubectl auth can-i --list` plus 9 namespace and 12 cluster-scoped `--all-namespaces` `can-i` probes, `helm version --short`, and date-gated `vcluster --version`) against the active `kubectl` namespace context and explicitly marks all 31 cluster-scoped `factory-iac` checks as `SKIPPED`.

---

## 4. Requirement and Fact Traceability Table

Every host assumption (`U7, U8, U13, U15, U16, U18, U21, U22, U23, U24, W13, W17, W30, W41, W42`) maps 1-to-1 to explicit read-only check IDs in [`harness/preflight-checks.yaml`](../harness/preflight-checks.yaml). Note: `U23` and `U24` extend the early probe matrix (`SPEC.md §14.1`, tracked in `WS0a`).

| Req / Fact | Source | Host Prerequisite Covered | Preflight Check ID(s) |
|---|---|---|---|
| `U7` | `SPEC.md §5.3`, `§14.1` | Host Pod Security Admission enforces `restricted` *(Vorschlag)* (or namespace `baseline` + CEL `A8` `restricted` on synced pods) | `k8s-pod-security-admission` |
| `U8` | `SPEC.md §4.2`, `§5.2`, `§5.6`, `§14.1` | CNI ingress/egress `NetworkPolicy`, `host.cniPolicyKind` + `host.dns` hostname-scoped `identity.issuer` DNS filtering (both modes), `kube-apiserver` entity or stable `host.apiServerCidrs`, IMDSv2 hop limit 1, registry blocked from workloads | `node-imds-hop-limit`, `cni-network-policy-enforcement`, `cni-apiserver-egress-contract`, `zentrale-oci-registry-mirror` |
| `U13` | `SPEC.md §9`, `§14.1` | Namespace SCAD (`aws:eks:namespace`), Karpenter node-pool tags, and EBS CSI volume tags propagate to billing | `karpenter-ec2nodeclasses-default-and-sandboxed`, `storage-ebs-csi-driver`, `storage-encrypted-gp3-class`, `cost-allocation-tags-and-scad` |
| `U15` | `SPEC.md §5.4`, `§14.1` | Karpenter v1, bare-metal/virtualization-capable `sandboxedNodeClass`, and Kata `RuntimeClass` with KVM and guest seccomp | `karpenter-crds-and-controller`, `karpenter-ec2nodeclasses-default-and-sandboxed`, `kata-runtimeclass-and-virtualization` |
| `U16` | `SPEC.md §4.2`, `§10.1`, `§10.3`, `§10.4`, `§14.1` | EBS CSI `csi-snapshotter`, encrypted `Retain` `gp3` `StorageClass`, and `deletionPolicy: Delete` `VolumeSnapshotClass` for consistent restore and leak-free `snapshots.keep` pruning | `storage-ebs-csi-driver`, `storage-encrypted-gp3-class`, `storage-volume-snapshot-class` |
| `U18` | `SPEC.md §4.2`, `§10.3`, `§14.1` | Host Kubernetes minor version in vCluster compatibility window with CEL `ValidatingAdmissionPolicy` GA and APF GA | `k8s-version-window`, `k8s-cel-vap-ga`, `k8s-apf-ga` |
| `U21` | `SPEC.md §6`, `§14.1`, `WS2c` | Core Gateway identifies callers via SPIFFE mTLS or guarded pod-IP mapping and enforces caps, clearance, and route isolation | `core-gateway-service` |
| `U22` | `SPEC.md §4.4`, `§14.1` | Digest-pinned Gateway API Experimental CRDs (`TLSRoute`) and programmed `entry.gateway` with TLS passthrough | `gateway-api-experimental-crds`, `entry-gateway-tls-passthrough` |
| `U23` | `SPEC.md §4.4`, `§5.7` (`WS0a`) | SPIRE server/agent, `csi.spiffe.io` ephemeral `CSIDriver`, and SPIRE Controller Manager (`ClusterSPIFFEID` CRD) | `core-spire-server-and-agent`, `core-spire-csi-driver`, `core-spire-controller-manager-crd` |
| `U24` | `SPEC.md §7.2` (`WS0a`) | Git service (Forgejo) webhooks, branch protection, and non-static OIDC/identity-service commit-status authentication | `zentrale-git-forgejo-contract` |
| `W13` | `SPEC.md §9`, `§12` | Workload-independent Stream cost attribution via SCAD/CUR 2.0, node/volume tags, and OTel pod-IP telemetry | `cost-allocation-tags-and-scad`, `core-otel-collector-service` |
| `W17` | `SPEC.md §5.7`, `§12` | Trust root issues `spiffe://<trustDomain>/stream/<name>` strictly to synced pods via `ClusterSPIFFEID`, never control planes | `core-spire-server-and-agent`, `core-spire-csi-driver`, `core-spire-controller-manager-crd` |
| `W30` | `SPEC.md §5.4`, `§12` | Kubelet `podPidsLimit` (`4096` *(Vorschlag)*) on all workload node pools (`shared` and Karpenter `own`) | `kubelet-pod-pids-limit`, `node-pools-controlplane-and-shared`, `karpenter-ec2nodeclasses-default-and-sandboxed` |
| `W41` | `SPEC.md §10.2`, `§12` | Core services (SPIRE, Gateway, Telemetry, ceiling alerts, `kernel-node`) and cloud-IAM break-glass operate while Zentrale is down | `k8s-private-endpoint-breakglass`, `core-spire-server-and-agent`, `core-gateway-service`, `core-otel-collector-service`, `core-host-ceiling-alerts`, `core-kernel-node-deployment`, `core-kernel-node-readyz` |
| `W42` | `SPEC.md §10.5`, `§12` | Host telemetry measures and alerts on all six section 10.5 scaling ceilings | `core-host-ceiling-alerts` |

Additional supporting checks in `harness/preflight-checks.yaml` covering Zentrale, CI harness, and namespace-sandbox contracts:

| Check ID | Scope | Additional `U*`/`W*` / Spec Mapping |
|---|---|---|
| `zentrale-identity-oidc-rfc7523` | Zentrale Identity (Keycloak >= 26.6, RFC 7523 static JWKS, separate audiences) | `U5`, `W15`, `W16` (`SPEC.md §5.7`, `§7.1`) |
| `zentrale-delivery-argocd-capabilities` | Zentrale Delivery (Argo CD Matrix, multi-source, `PreSync`, non-cascading deletion, host RBAC) | `U11`, `U17`, `W19`, `W37` (`SPEC.md §4.4`, `§7.3`, `§10.3`) |
| `ci-harness-runner-topology` | Standing dev-host `workspace-ci` namespace, `workspace-dev-host` Lease, private runner reachability | `SPEC.md §13` |
| `sandbox-namespace-quotas-and-psa` | Namespace sandbox `ResourceQuota` bounds (`8`/`16` CPU, `8Gi`/`12Gi` memory, `100` pods, `20` PVCs, `200Gi` storage, `0` NodePort/LoadBalancer) and Pod Security `baseline` | `SPEC.md §5.1`, `§5.3`, `§13` |
| `sandbox-namespace-rbac-boundary` | Namespace sandbox RBAC confinement (namespace vCluster verbs present, zero cluster-wide permissions, requiring `rbac.clusterRole.enabled: false` + `--create-namespace=false`) | `SPEC.md §5.6`, `§13` |
| `sandbox-helm-cli-version` | Open-source `helm` CLI readiness (verified baseline `3.22.1`) | `SPEC.md §4.4`, `§13` |
| `sandbox-vcluster-cli-version` | Open-source `vcluster` CLI readiness (verified baseline `0.37.7`, `0.38.0` eligible from `2026-11-24`) | `SPEC.md §13`, `§14`, `WS0c` |

---

## 5. Delta Checklist for `factory-iac` (Before Train 2 Opens)

Comparing this contract against the existing platform IaC snapshot inspected for `WS0c` (`sfa/infra/cell/eks.tf`, `sfa/infra/kata/README.md`, `sfa/infra/spire/README.md`, `sfa/tools/ausrollen/ausserhalb-iac.md` — re-verified when `factory-iac` extracts the workspace-host profile) highlights 13 concrete gaps that `factory-iac` must supply before Train 2 (`WS2a`–`WS2c`) begins cloud verification. None of these items modifies any existing production cluster.

- [ ] **1. Kubelet `podPidsLimit` on all workload pools (`W30`):** Existing managed EKS launch templates omit AL2023 `NodeConfig` user data for `podPidsLimit`. Add `kubelet.config.podPidsLimit: 4096` *(Vorschlag)* to every workload managed launch template and Karpenter `EC2NodeClass`, verifiable via `/proxy/configz`.
- [ ] **2. CNI DNS filtering (`host.cniPolicyKind` + `host.dns`) and declarative `kube-apiserver` egress without imperative CIDR patching (`U8`):** Existing AWS VPC CNI setup lacks hostname-scoped DNS policies and relies on an imperative endpoint-patching CronJob for floating API server IPs. Deploy a CNI providing `host.cniPolicyKind` (e.g., Cilium `CiliumNetworkPolicy` *(Vorschlag)*) in **both** `cniEntity` and `cidrs` modes to filter control-plane egress to `host.dns` strictly to `identity.issuer`'s hostname, configure either `kube-apiserver` entity selectors (`cniEntity`) or deterministic `host.apiServerCidrs` (`cidrs`) in `installation.yaml`, and retire the patching CronJob.
- [ ] **3. Unconditional Karpenter v1 with `default` and Kata `sandboxedNodeClass` (`U15`, `W22`, `W30`):** Existing IaC gates Karpenter to a CI pool on permanent clusters only and runs Kata Containers on a static managed x86 node group with nested virtualization. Provision Karpenter unconditionally on workspace hosts, define Ready `default` and bare-metal/virtualization-capable `sandboxedNodeClass` `EC2NodeClass` objects, add host-labelled/tainted `controlPlane` and `shared` pools with `WhenEmpty` consolidation, and target the Kata DaemonSet and `RuntimeClass` (`disable_guest_seccomp = false`) at Kata-capable nodes.
- [ ] **4. Gateway API Experimental CRDs and `TLSRoute` passthrough controller (`U22`):** Existing platform IaC installs neither Gateway API CRDs nor a Gateway controller. Add digest-pinned Experimental-channel Gateway API CRDs (including `TLSRoute`) and a maintained open-source Gateway controller serving `entry.gateway` with TLS `Passthrough`.
- [ ] **5. EBS CSI `csi-snapshotter` and `deletionPolicy: Delete` `VolumeSnapshotClass` (`U16`, `W39`):** Existing EBS CSI addon sets `sidecars.snapshotter.forceEnable = false`, its IAM permissions boundary omits snapshot create/tag/delete actions, and no `VolumeSnapshot` CRDs or `VolumeSnapshotClass` exist. Enable `csi-snapshotter`, extend the scoped IAM boundary, install `snapshot.storage.k8s.io/v1` CRDs, and declare a `deletionPolicy: Delete` `VolumeSnapshotClass` (so `snapshots.keep` pruning deletes underlying cloud snapshots without leaks; `storage.controlPlaneClass` `StorageClass` keeps `reclaimPolicy: Retain`).
- [ ] **6. Universal cost-allocation tags and CUR 2.0 projection (`U13`, `W13`):** Existing CUR 2.0 SQL export and EBS `extraVolumeTags` use legacy platform tag keys and omit `karpenter.sh/nodepool` and PVC namespace tag propagation. Align CUR 2.0/SCAD projections, Karpenter node tags, and EBS volume tags to universal installation/Stream keys without hardcoding installation names.
- [ ] **7. SPIRE Controller Manager and `ClusterSPIFFEID` CRD (`U23`, `W17`):** Existing SPIRE deployment installs server, agent, and `csi.spiffe.io` CSI driver, but manages workload entries manually without SPIRE Controller Manager. Deploy SPIRE Controller Manager and establish `clusterspiffeids.spire.spiffe.io` so `charts/boundary` declaratively registers per-Stream SVIDs.
- [ ] **8. Core Gateway service (`U21`, `W9`, `W10`, `W11`, `W41`):** Existing model/egress gateways are bound to legacy per-window/tenant flows. Deploy the open-source Gateway selected in `WS2c` as a core service with SPIFFE mTLS/guarded pod-IP attribution, Stream and Factory day caps, `hostedModelClearance`, binding-adapter route separation, D5 step-grant enforcement, live authorization checks, and OIDC token-endpoint proxying.
- [ ] **9. Telemetry pod-IP Stream enrichment and six ceiling alerts (`W13`, `W42`):** Existing observability stack lacks OTel `k8sattributes` pod-IP-only Stream enrichment (stripping untrusted client attributes), a declared Prometheus-compatible metrics query endpoint for hourly controller usage, and alert rules for all six `SPEC.md §10.5` host ceilings. Add all three to the core telemetry deployment.
- [ ] **10. Rust `kernel-node` Deployment over TLS PostgreSQL (`W41`, `nexus_v2` `N52a`–`N52c`):** Existing platform IaC has no Rust `kernel-node` Deployment. Deploy the digest-pinned `kernel-node` container backed by TLS-enforced PostgreSQL (`sslmode=verify-full`), `/healthz` and `/readyz` probes, `SIGTERM` graceful shutdown, OTLP span export, SPIFFE mTLS + OIDC edge auth, and blob storage (`PgBlobs` on dev/throwaway hosts; S3 via `N52d` in production).
- [ ] **11. Keycloak RFC 7523 static JWKS and non-static Forgejo status auth (`U5`, `U24`):** Existing Keycloak (>= 26.6) and Forgejo deployments have not verified per-Stream external-issuer static JWKS client assertions (`U5`), allowlist only legacy internal webhook hosts, and rely on static bootstrapped tokens for commit statuses (`U24`). Configure RFC 7523 client auth, controller service-account admin auth, `workspace-controller` webhook allowlisting, and non-static commit-status auth.
- [ ] **12. Argo CD host RBAC scope for workspace objects (`U11`, `U17`, `W19`, `W37`):** Existing Argo CD controller `ClusterRole` omits workspace installation and boundary resource kinds (`ValidatingAdmissionPolicy`, `FlowSchema`, `PriorityLevelConfiguration`, `NodePool`, `ClusterSPIFFEID`, `TLSRoute`, `VolumeSnapshot`, and the namespace-scoped `host.cniPolicyKind` resource). Extend the controller `ClusterRole` cleanly for workspace host clusters.
- [ ] **13. Isolated CI harness runner topology (`SPEC.md §13`):** Existing CI runners block in-cluster API access and live on an existing platform cluster. Provision a separate standing development host (and throwaway probe host profile) with namespace `workspace-ci`, Lease `workspace-dev-host`, minimal harness RBAC, and private runner connectivity.
