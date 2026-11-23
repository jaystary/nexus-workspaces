# The workspace layer: specification

Version 3 of 2026-11-23. Nothing is built. The owner's decisions are in section 3.1; nothing is open.

**Marks.** *(Vorschlag)* marks a value or a form without a source; it is the starting value until a measurement or the owner replaces it. *(unverified)* marks a fact about a product that comes from its documentation, its code or an inference and was not tried; each such fact carries an id `U1` to `U24`, and the harness of section 13 tries every one (section 14.1). A product fact settled from source names the file, as "vCluster 0.38.0 `config/config.go`"; there a field tagged `product:"pro"` is licence-gated. "REPORT §x" is a section of `REPORT.md` in the kernel repository; what this text says the kernel does rests on the section cited.

**Sources.** The owner's decisions of 2026-11-23 (section 3.1, D1 to D21); the research "Workspaces: a Stream is a virtual cluster, the Factory is a grouping" of 2026-11-23 and an independent review of it with twelve findings; the compute decision of 2026-11-23; a second review, of version 1 of this text, with twelve findings; a pre-flight audit of version 2 against the kernel's source, open kernel requirements and host prerequisites; and the kernel's REPORT. All findings of these reviews are taken in. None of these sources is in this repository.

## 1. What the layer is

The workspace layer gives each team's area of work its own Kubernetes API on a shared host cluster, inside a boundary the team cannot change.

1. One area of work, a Stream, is one virtual cluster of the open-source vCluster edition in one namespace of the host cluster.
2. For each Stream the layer writes that namespace, the virtual control plane, a boundary on the host (quota, network, pod security, node placement, admission), an identity registration, a delivery registration and a way in.
3. Its only inputs are files in Git with a schema: one per Stream and one for the installation, which names the installation's one Factory.
4. A delivery service renders them into one Application per Stream; one small controller in Rust does what a chart cannot: it checks the files at a pull request, registers identities, hands access to delivery, keeps the members' role inside each virtual cluster, removes pods when a Stream sleeps, and talks to the kernel.
5. A Stream installs whatever applications it wants. An application may use the kernel (the Rust kernel of the kernel repository: journal, Gate, Task budget, authority) and need not.
6. Nothing on the layer's paths needs a model.

What it is not: no platform for agents, capabilities or knowledge, which are applications in Streams; no scheduler and no budget, because the host places and the kernel holds the entitlement; no self-service portal; nothing that spans host clusters; no boundary between tenants that do not trust each other, which is a second installation; and not the conversion of the existing platform.

## 2. Terms

- **Host cluster.** The Kubernetes cluster whose nodes run every pod of an installation.
- **Installation.** One deployment of this layer on one host cluster, with its core, its Zentrale services, its one Factory and one installation configuration. Hard separation is a second installation, and nothing spans installations until a need is shown (D3).
- **Virtual cluster.** A Kubernetes API server with its own state that runs as pods in one host namespace. Its syncer copies the pods, services and volume claims created inside it to the host, where the host scheduler places them. In this layer it is always the open-source edition of vCluster.
- **Stream.** A team's unit of work and of runtime: exactly one virtual cluster in exactly one host namespace of one installation, declared in one file.
- **Workspace.** The objects the layer writes on the host for one Stream (section 4.4). "Stream" names the unit; "workspace" names what the layer builds for it.
- **Factory.** An organisational grouping of Streams that carries shared responsibility, caps and reporting. It is no runtime object and owns no cluster, namespace or workload (D1). An installation holds exactly one, named in its configuration (D10).
- **Task.** The smallest unit of work; every pod, model call, commit and span carries its id (REPORT §3.6, Invariant 1). Applications that use the kernel work under Tasks in the kernel (for a capability run, `Begin` derives the capability's standing Task, REPORT §3.3). Every Stream also has a standing Task `betrieb/<stream>` *(Vorschlag)* in the kernel — distinct per Stream because the kernel's usage balance keys by `(task, kind)` — which carries what no other Task names (D14, D18); on the host, the layer marks its own non-synced pods with the local Task label `betrieb` so the value stays within Kubernetes's 63-character label limit, and the controller books them together with unlabelled pods under `betrieb/<stream>` (section 9).
- **Core.** The shared services of an installation that are not replaceable and keep working while every Zentrale service is down: the kernel; the gateway, which carries egress and model routes and is the one place where credentials are set; the trust root, one SPIFFE trust domain and the server that issues its identities; and operations, which is this layer's controller, telemetry and the cost ledger (D6).
- **Zentrale service.** A shared service of an installation that is reached through a stated contract and can be replaced: identity (an OIDC issuer), Git (a remote with webhooks), delivery (a GitOps writer) and registry (an OCI registry) (D6). The Zentrale is the set of these four; it is not a virtual cluster (D7).
- **Application.** Anything a Stream installs into its virtual cluster. Whatever knows agents, capabilities, knowledge stores or judges is an application, and the layer knows nothing of it.
- **Declaration.** A YAML file in the installation's declaration repository, checked against a JSON Schema.
- **Gate.** The kernel's call that judges a change against declared rules and records the result (REPORT §3.3). The kernel computes the change's Risk Class, 0 to 3; an unknown object is Class 2 (REPORT §3.3, `Classify`).

## 3. Decisions

### 3.1 Decided

- **D1** (owner, 2026-11-23). The Factory is an organisational grouping and not a runtime object; a Stream is one virtual cluster of the open-source vCluster edition that fills itself with whatever applications it wants, and an application can but need not integrate with the kernel.
- **D2** (owner, 2026-11-23). This is a new repository and a new, thin layer, built after the kernel is complete; converting the existing platform comes after that and is not specified here.
- **D3** (owner, 2026-11-23). The Cell is not a concept of this layer: one installation is one host cluster, hard separation is a second installation, and nothing spans installations until a need is shown.
- **D4** (owner, 2026-11-23). The departure from the earlier rule "a Factory is a virtual cluster" is confirmed.
- **D5** (owner, 2026-11-23). Compute is no kernel object: the kernel holds the entitlement (a Task budget, reserved before a metered step), the host holds capacity and placement, and the gateway enforces the grant the kernel hands out.
- **D6** (owner, 2026-11-23). The shared services of an installation form two sets, the core, which is not replaceable and works while the other set is down, and the Zentrale services, each behind a stated contract and replaceable; whatever knows agents, capabilities, knowledge stores or judges is an application in a Stream that the others reach over an allowed network path.
- **D7** (owner, 2026-11-23). The Zentrale is not itself a virtual cluster, because a virtual cluster needs identity and delivery to exist first.
- **D8** (owner, 2026-11-23). Only maintained open-source parts are used, with no commercial platform edition and no licence-gated feature, and an existing maintained solution comes before an own design.
- **D9** (owner, 2026-11-23). Declarative first: code exists only for what a chart cannot do, and that code is one small controller in Rust that uses the kernel's client.
- **D10** (owner, 2026-11-23). One Factory per installation, for now. The installation configuration names it; there is no Factory file, a Stream file names no Factory, and the grouping is the installation. A second Factory is a second installation until the owner asks for more; then the Factory file, a declaration of each Stream's Factory that the kernel loads, and one kernel deployment serving several Factories would come back.
- **D11** (owner, 2026-11-23). The controller uses `kube` with the type crate it requires, `k8s-openapi`, although that crate is below the star threshold of the maintenance gate (section 14.2), as `cel-rust` was accepted for the kernel (REPORT §4.3).
- **D12** (owner, 2026-11-23). The five shared namespace groups of the existing design are sorted by part:

| Former group | Part | Goes to |
|---|---|---|
| `gateways` | model gateway, tool gateway, egress proxy | core: the gateway |
| `gateways` | SPIFFE identity (SPIRE) | core: the trust root |
| `stellwerk` | risk classifier, Gates, signatures, evidence store, stop switch | core: the kernel (REPORT §3.1 lists risk class, Gate, journal with evidence chain, stop and mode) |
| `betrieb` | monitoring | core: operations (telemetry) |
| `betrieb` | GitOps controller, rollout and rollback | Zentrale: delivery |
| `betrieb` | autoscaling | the host cluster |
| `betrieb` | incident agents, runbooks | application in a Stream |
| `kontext` | repositories | Zentrale: Git |
| `kontext` | traces | core: operations (telemetry) |
| `kontext` | event log, lakehouse catalogue, knowledge graph, text indexes, decision register | application in a Stream (knowledge stores); decision records of models are kernel journal records (REPORT §7.3) |
| `pruefung` | twins, mocks, test fleet, replay and shadow comparison, adversarial helpers | application in a Stream; the replay export is kernel, the parity run is not (REPORT §6.4) |
| `pruefung` | GPU pool for self-hosted models | host capacity (a node pool); the models are reached through the gateway |

- **D13** (owner, 2026-11-23). A field `access` per Stream: `gitops` by default, where members read the Kubernetes API and change it through GitOps as on the existing platform, and `admin` where a team needs a cluster of its own. For both, network policies written inside are not synced (section 5.2).
- **D14** (owner, 2026-11-23). A pod without a Task label counts under the Stream's standing Task (`betrieb/<stream>` in the kernel, local pod label `betrieb` for layer-owned pods; section 9) in a Stream that does not use the kernel and for the pods the layer itself writes; in a Stream that uses the kernel host admission refuses a workload pod without a Task label or labelled `betrieb` (rule A5), so that a missing Task id is never hidden there.
- **D15** (owner, 2026-11-23). Node classes are two axes, a pool (`shared`, or `own` through the host's node autoscaler) and a runtime (`default` or `sandboxed`), both enforced by host admission (section 5.4). Private nodes are licence-gated and excluded by D8.
- **D16** (owner, 2026-11-23). Break-glass on the host cluster is an administrator role that nobody holds standing, granted per incident on the owner's word, each use recorded at the incident's issue and written back into the declarations afterwards (section 10.2).
- **D17** (owner, 2026-11-23). The kernel's witness, which cosigns its signed checkpoints and which the REPORT places at the Zentrale (REPORT §1.2, O11), does not run on the host cluster of the kernel it witnesses, because one compromise of that host would then forge both signatures. Until a second place exists, an installation's checkpoints are signed without an independent witness; that is a limit of version 1.
- **D18** (owner, 2026-11-23). The host cost of every Stream goes into the kernel journal as usage under its standing Task `betrieb/<stream>` (requirement K3, section 9), also for a Stream that does not otherwise use the kernel; usage that a Task of an application already carries is never booked there as well. The objection weighed against it: the cost ledger could read the same host sources directly, without a new kernel call and without kernel records for Streams that do not use the kernel.
- **D19** (owner, 2026-11-23). Same OIDC issuer for people, separate audience-scoped tokens: a token for a Stream's virtual API server carries `aud: stream-<name>`, and a token for the kernel's Client API carries `aud: <core.kernelAudience>` (sections 6 and 7.1). This matches the kernel node's single-audience validation (`edge.rs`) and prevents a token presented to an `access: admin` Stream's virtual API server from being replayed against the kernel or another Stream.
- **D20** (owner, 2026-11-23). The controller's `check` command uses `saphyr-parser` to parse YAML declarations in the strict subset (refusing anchors, aliases, tags, merge keys, duplicate keys, multiple documents and plain scalars typed differently by YAML 1.1 and 1.2), admitted under the maintenance-gate exception already granted for the kernel's declaration converter (REPORT §1.2 O37, §11.3 item 39; section 14.2).
- **D21** (owner, 2026-11-23). Pull-request Gate classification of declarations works at file level, matching the kernel's file-path Git fact provider (K6) without adding YAML diff parsing to the kernel: changes to `streams/<name>.yaml` carry a Risk Class 2 floor, `installation.yaml` carries Risk Class 3, and `tombstones.yaml` carries Risk Class 3 (section 4.3).

Two points of the research follow from D1 and need no decision: there is no Factory object on the host, and a Stream that does not use the kernel is allowed. The existing platform's running Factory and its draft for project spaces are outside this text by D2.

### 3.2 Open

None. A technical choice is made in the text as *(Vorschlag)* with its reason, or named as the first step of the part that needs it (section 14).

## 4. The model

### 4.1 Files

The declaration repository of an installation holds `installation.yaml`, `streams/<stream>.yaml` and `tombstones.yaml` *(Vorschlag)*. Each file carries `schema: workspaces/v1` *(Vorschlag)*, keeps its content under one key named after its kind (`installation`, `stream`), so that the generator of section 4.4 joins two files without a clash of names, and is checked against its JSON Schema. A Stream file's name equals its `stream.name`, so two Streams of one installation cannot share a name. `tombstones.yaml` lists every Stream name ever deleted; it only grows.

### 4.2 The installation configuration

| Field | Type | Content |
|---|---|---|
| `name` | DNS label | the installation's name |
| `factory` | DNS label, 1 to 30 characters *(Vorschlag)* | the one Factory (D10); it enters group paths and the kernel's chain names |
| `modelTokensPerDay` | integer ≥ 0 | the day cap at the gateway that all Streams share, which is the Factory's |
| `capacity` | `{cpu, memory}` | the cap on the sum of the Streams' workload quotas, checked at the pull request |
| `identity` | `{issuer: URL, adminUrl: URL, tokenProxyPath: string, groupClaim: string, groupScheme: string}` | the identity service: OIDC issuer, admin API URL for static key-set management (section 7.1), path on `core.gateway` that proxies workload RFC 7523 assertions to the token endpoint *(Vorschlag)*, group claim name, and `groupScheme` building group paths, e.g. `/{factory}/{stream}/{role}` *(Vorschlag)* |
| `git` | `{declarationRepo: URL, apiUrl: URL, provider: string, statusContext: string}` | the declaration repository, Git API base URL, API dialect behind section 7.2 (e.g. `forgejo` *(Vorschlag)*), and commit-status prefix (e.g. `workspace`, yielding `<statusContext>/check` and `<statusContext>/gate` *(Vorschlag)*) |
| `delivery` | `{namespace: string, podSelector: map, catalogSources: [URL]}` | the delivery service's namespace, pod selector of its application controller for host NetworkPolicies (section 5.2), and the read-only sources every Stream may use |
| `controller` | `{namespace: string, podSelector: map, serviceAccount: string}` | the workspace controller's namespace, pod selector for host NetworkPolicies (section 5.2), and ServiceAccount |
| `registry` | `{url: URL}` | the OCI registry mirror |
| `core` | `{kernel, gateway, telemetry: {service: namespace/name, port: 1..65535, podSelector: map}; kernelAudience: string; trustDomain: string; kernelSpiffeId: string; controllerSpiffeId: string; spiffeTrustBundleConfigMap: namespace/name; metricsQuery: URL; usageKinds: {cpu, memory, storage, ownNode: {name: string, unit: string}}}` | the core Services, target ports and pod selectors for replicated Services and host NetworkPolicies (section 5.2); `kernelAudience` for human kernel Client API tokens (D19); SPIFFE trust domain, kernel and controller SPIFFE ids, and trust-bundle ConfigMap *(Vorschlag)* (K2); `metricsQuery` endpoint read hourly for pod CPU/memory (section 9, separate from OTLP ingest on `core.telemetry`); and `usageKinds` mapping host resource kinds to the kernel's declared usage kinds and integer units (section 9) |
| `entry` | `{gateway: a Gateway API Gateway as namespace/name, dataPlaneNamespace: string, podSelector: map, domain: string}` | the way in (section 4.4) and the entry Gateway data-plane namespace and pod selector for host NetworkPolicies (section 5.2) |
| `host` | `{apiServerEgress: cniEntity \| cidrs, apiServerCidrs: [CIDR]}` | how control-plane egress to the host API server is rendered (section 5.2, U8): native CNI `kube-apiserver` entity selector or explicit `apiServerCidrs` |
| `storage` | `{controlPlaneClass: string, volumeSnapshotClass: string}` | host StorageClass (with `Retain` reclaim policy) for each Stream's SQLite control-plane volume and `VolumeSnapshotClass` for `admin` Stream snapshots (sections 4.4, 10.1, 10.3) |
| `rings` | map of ring number to `{vclusterChart, boundaryChart: OCI ref with version/digest; kubernetesVersion: string; images: {vcluster, kubernetes, coredns: image@sha256; rewriteHosts: image@sha256, optional}}` | the pinned charts, virtual Kubernetes version and up to four container image digests of each ring (`rewriteHosts` omitted when disabled; sections 4.4, 10.3) |
| `sizes` | map of class name to `{controlPlane: {cpu, memory, storage, ephemeralStorage}, workloads: {cpu, memory, storage, ephemeralStorage, pods, claims, objects}}` | quotas per size class |
| `pools` | `{controlPlane: {nodeSelector}, shared: {nodeSelector}, own: {provisioner: karpenter, nodeClass, sandboxedNodeClass}}` | the pool that runs every control plane and no workload, the shared pool, and how an own pool is made; Karpenter is the only provisioner of version 1 *(Vorschlag)* |
| `runtimes` | `{allowed: [string], sandboxed: string}` | runtime classes pods may name and the sandboxed one (Kata *(Vorschlag)*) |
| `dataClasses` | ordered list of class names | the kernel's classes (REPORT §3.9.5) |
| `hostedModelClearance` | a class name | the highest class a hosted model may receive: `normal` (owner's decision of 2026-11-22, REPORT §3.9.5) |
| `snapshots` | `{everyHours: int, keep: int}` | control-plane snapshots of `admin` Streams: 24 and 7 *(Vorschlag)* |
| `labelPrefix` | DNS name | prefix of the layer's labels: `workspace.example.org` *(Vorschlag)* |

First size classes *(Vorschlag; to be replaced by measurement, U14)*. `objects` caps the count of each of Services, Secrets and ConfigMaps and leaves room for the control plane's own; control-plane `ephemeralStorage` starts at 2 GiB *(Vorschlag)* for all three classes.

| Class | Control plane (requests) | Workloads (requests) | Storage | Ephemeral storage | Pods | Objects |
|---|---|---|---|---|---|---|
| `small` | 0.5 CPU, 1 GiB, 5 GiB volume | 2 CPU, 4 GiB | 20 GiB | 10 GiB | 30 | 50 |
| `medium` | 1 CPU, 2 GiB, 5 GiB volume | 8 CPU, 16 GiB | 100 GiB | 40 GiB | 100 | 200 |
| `large` | 1 CPU, 2 GiB, 10 GiB volume | 32 CPU, 64 GiB | 500 GiB | 160 GiB | 300 | 600 |

The control-plane values lie between the existing platform's test clusters (0.3 CPU and 576 MiB, unmeasured) and the first review's estimate for an active Stream (0.5 to 1 CPU and 1 to 2 GiB); neither was measured.

### 4.3 The Stream declaration

| Field (under `stream`) | Type and allowed values | Meaning | Change constraints |
|---|---|---|---|
| `name` | DNS label, 1 to 56 characters (`stream-` and 56 characters fill the 63 of a namespace name) | host namespace `stream-<name>` | never changes |
| `lifecycle` | `active`, `draining`, `sleeping`, `detached` | section 4.6 | state machine (section 4.6) |
| `size` | a class of `sizes` | quotas | capacity sum checked |
| `pool` | `shared`, `own` | pool axis (section 5.4) | — |
| `runtime` | `default`, `sandboxed` | runtime axis (section 5.4) | — |
| `access` | `gitops`, `admin` | role of members inside (D13) | `admin` to `gitops` refused (section 5.7) |
| `usesKernel` | boolean | path to the kernel, rule A5, `draining` | — |
| `dataClass` | a class of `dataClasses` | the gateway's clearance check | checked across `offers` and `reaches` |
| `modelTokensPerDay` | integer ≥ 0 | the Stream's day cap at the gateway | — |
| `delivery` | `{repo: URL, path: string, revision: string}`, optional | the root of the Stream's own delivery | — |
| `offers` | list of `{namespace: DNS label, service: DNS label (1 to 57 characters; offer-<service> fills the 63 of a host Service name), port: 1..65535, outputDataClass: a class of dataClasses (optional, defaults to the Stream's dataClass)}` | Services inside that other Streams may reach | `service` unique across `offers`; `outputDataClass <= dataClass` |
| `reaches` | list of `{stream: name, service: DNS label (1 to 57 characters), port: 1..65535}` | offers of other Streams this Stream uses | `<stream>-<service>` ≤ 63 chars and unique across `reaches` |
| `ring` | a ring of `rings` | version ring (section 10.3) | a ring with a lower Kubernetes version refused |

Every default, constraint and class choice in this section except the 56- and 57-character name bounds (derived from Kubernetes's 63-character DNS label limit) is *(Vorschlag)*. By D21, pull-request Gate risk classification works at file level (matching the kernel's file-path Git fact provider, K6, without YAML diff parsing in the kernel): any pull request touching `streams/<name>.yaml` carries a Risk Class 2 floor, and any pull request touching `installation.yaml` or `tombstones.yaml` (including Stream deletion, section 4.6) carries Risk Class 3 *(Vorschlag)*. The classes are rule content of the Factory's Gate bundle, which the kernel loads (REPORT §3.1, universal rule 2); the layer holds no class in its code.

A path between two Streams exists only when one `reaches` what the other `offers` (matching `service` and `port`). `check` enforces: (1) unique `service` across a Stream's `offers` so two virtual namespaces cannot collide on the host Service `offer-<service>`, and `len(service) <= 57`; (2) `<stream>-<service>` at most 63 characters and unique across a Stream's `reaches` so no two reaches collide in `workspace`; (3) bidirectional data-class safety, permitting a reach only when `reaching.dataClass <= offering.dataClass` (requests do not flow down to a lower data class) and the offer's effective `outputDataClass` (defaulting to `offering.dataClass`, and required to be `<= offering.dataClass`) is `<= reaching.dataClass` (responses do not leak higher-class data back to a lower-class Stream, e.g. one with hosted-model access; when `outputDataClass` is omitted both Streams must have equal `dataClass`, while an explicit lower `outputDataClass` declares an intentional declassification boundary matching REPORT §3.9.5). A path from a Stream without the kernel to one with it is allowed: what the reached application then does passes its own Gate. An example with invented names:

```yaml
schema: workspaces/v1
stream:
  name: lagerplanung
  lifecycle: active
  size: small
  pool: shared
  runtime: default
  access: gitops
  usesKernel: true
  dataClass: normal
  modelTokensPerDay: 2000000
  delivery: {repo: "https://git.example.org/nordwerk/lagerplanung.git", path: deploy, revision: main}
  offers: [{namespace: lager, service: lager-api, port: 8080}]
  reaches: []
  ring: 1
```

### 4.4 What a Stream is rendered into

An ApplicationSet of the delivery service with Go templates makes one Application per Stream file. Its generator is a Matrix of two Git files generators, `streams/*.yaml` and `installation.yaml`; each has its own `pathParamPrefix`, which the Argo CD documentation requires when both children of a Matrix are Git generators, and the kind keys of section 4.1 keep the files' fields apart. The template's `templatePatch` writes the values, because plain templating yields only strings. The Application has two sources: the vCluster chart from the mirrored chart repository at the ring's `vclusterChart`, with values made from the Stream and the installation; and the layer's boundary chart at the ring's `boundaryChart`, with both files as values (Argo CD documentation: Matrix and Git generators, Go template, `templatePatch`, multiple sources; the parameters as stated are U11). The Application syncs with pruning. It writes:

1. **The namespace** `stream-<name>`, labelled with the Stream, its lifecycle, its pool, its runtime and `usesKernel` (under `labelPrefix`), with the Pod Security labels of section 5.3, and the only object marked so that delivery never prunes or deletes it (`Prune=false,Delete=false`).
2. **The virtual control plane** (the vCluster source): all open-source container images pinned by digest from `rings[stream.ring].images` (`vcluster`, `kubernetes`, `coredns`, and `rewriteHosts` only if enabled; disabled if its initContainer conflicts with `restricted`, U1, U7); upstream phone-home telemetry disabled (`telemetry.enabled: false`); a StatefulSet with one replica while `active` or `draining` and none otherwise (U2); its state in embedded SQLite on one volume of class `storage.controlPlaneClass`, as the existing platform runs it; syncing pods, services, volume claims and what pods mount, never network policies; priority class `workspace-control-plane`, node selector `pools.controlPlane.nodeSelector` and the layer's local Task label `betrieb`; node sync off, so the virtual cluster shows stand-in nodes; and a unique per-Stream service-account issuer `--service-account-issuer=https://sa.<name>.<entry.domain>` *(Vorschlag)* so each Stream's workload tokens identify that Stream alone (section 5.7, U4, U5). Virtual DNS uses embedded CoreDNS (`controlPlane.coredns.embedded: true`, subject to U10/U19) with `controlPlane.coredns.overwriteConfig` (no forwarder) so DNS runs inside the control-plane pod on `pools.controlPlane` and an awake, idle `pool: own` Stream runs zero workload pods and scales its own pool to zero; if U10/U19 shows embedded CoreDNS cannot carry `overwriteConfig`, a separate CoreDNS Deployment runs on `pools.controlPlane.nodeSelector` with priority class `workspace-control-plane` and local Task label `betrieb` rather than as a synced workload pod. Every synced pod gets the pool's node selector (`sync.fromHost.nodes.selector.labels`, which the pod syncer copies into each host pod), the own pool's toleration (`sync.toHost.pods.enforceTolerations`), the sandboxed runtime class where the Stream is `sandboxed` (`sync.toHost.pods.runtimeClassName`), the priority class `workspace-workload` (`sync.toHost.pods.priorityClassName`), and the host `csi.spiffe.io` ephemeral volume mount for the SPIRE Workload API socket (U23); the host's runtime classes are shown inside (`sync.fromHost.runtimeClasses`). The names of section 5.2 come from `networking.replicateServices`. Cluster-scoped syncer RBAC (`rbac.clusterRole`) is rendered only while `lifecycle != detached` so detaching prunes `ClusterRole` and `ClusterRoleBinding`. None of these options is licence-gated in vCluster 0.38.0 `config/config.go`; that they act as stated is U10. The chart's `policies` block is not used, so every host boundary object has the boundary chart as its one writer.
3. **The boundary** (the boundary chart, section 5): three ResourceQuotas, a LimitRange, the NetworkPolicies, a `FlowSchema` (omitted when `detached`), for `pool: own` one Karpenter `NodePool` (omitted when `detached`), and for `access: admin` the snapshot schedule and `PreSync` hook Job with a dedicated namespace-scoped ServiceAccount and minimal host Role/RoleBinding (reading the Stream's StatefulSet, creating and reading `VolumeSnapshot` objects in `stream-<name>`, and only what the consistent SQLite backup requires; sections 5.6, 10.1, 10.3).
4. **The identity configuration**: the virtual API server's structured authentication configuration, which trusts `identity.issuer`, requires `aud: stream-<name>` (D19) and reads `identity.groupClaim`; and one `ClusterSPIFFEID` (omitted when `detached`) issuing `spiffe://<core.trustDomain>/stream/<name>` exclusively to pods in `stream-<name>` carrying `vcluster.loft.sh/managed-by: <name>` (never the control plane; section 5.7, U23).
5. **The delivery registration**: one `AppProject` for the Stream in `delivery.namespace` (omitted when `detached`) admitting only `stream.delivery.repo` and `delivery.catalogSources` as sources and only the Stream's in-cluster virtual API URL `https://vc-<name>.stream-<name>.svc:443` *(Vorschlag)* as destination (section 7.3); and, while `active` or `draining` and with `delivery` set, one root `Application` targeting that URL, without the finalizer that cascades a deletion into the target (U17).
6. **The gateway settings**: the Stream's `modelTokensPerDay` and `dataClass` as a declarative object of the gateway's configuration (omitted when `detached`; section 6; the gateway's API is chosen in part 3).
7. **The entry**: the control plane's API at `<name>.<entry.domain>` through a Gateway API `TLSRoute` with TLS passthrough attached to `entry.gateway`, which the vCluster chart renders itself (`controlPlane.tlsRoute`, vCluster 0.38.0 `chart/templates/tlsroute.yaml`, omitted when `detached`) *(Vorschlag; U22)*. Passthrough lets the virtual API server terminate its own TLS and see the caller's token unchanged.

The controller writes what a chart cannot: the delivery service's registration of the virtual cluster, the issuer registration at the identity service (`identity.adminUrl`), the members' role and binding inside the virtual cluster (section 5.7), the removal of host pods when a Stream sleeps, and its calls to the kernel (section 8). The installation chart writes the objects that serve all Streams: the admission policies `A1` to `A8` (section 5.5), the priority classes `workspace-control-plane` and `workspace-workload`, the syncers' API priority level, the host-level `AppProject` scoping the ApplicationSet's allowed sources (`git.declarationRepo` and the mirrored chart repository), target namespaces (`stream-*`, `delivery.namespace`) and allow-listed cluster-scoped kinds (`Namespace`, `NodePool`, `FlowSchema`, `ClusterRole`, `ClusterRoleBinding`, `ClusterSPIFFEID`), and the ApplicationSet.

### 4.5 What the tenant can and cannot change

**Can.** Everything inside its virtual cluster that its role allows: namespaces, custom resources, workloads, role bindings, services of type `ClusterIP`, volume claims within quota, and network policies, which stay inside because they are never synced. With `access: admin` members are cluster administrators of the virtual cluster; with `gitops` they read, and the root Application writes.

**Can propose.** Any field of its declaration, by pull request; the Gate decides by class.

**Cannot.** Anything on the host: quota, limit range, host network policies, Pod Security level, pool, runtime class, admission rules, control-plane version and configuration, identity and delivery registration, gateway caps, the namespace, and the members' role inside. What a tenant creates inside reaches the host only as a synced pod, service or volume claim, which host admission and quota judge.

### 4.6 Lifecycle

| | `active`, `draining` | `sleeping` | `detached` |
|---|---|---|---|
| Control-plane replicas | 1 | 0 | 0 |
| Workload pods on the host | as the Stream runs them | none; the controller removes them | none |
| Own pool | nodes as needed | node pool kept, no node | node pool removed |
| Identity registration | yes | yes, so that waking is quick | removed |
| Delivery: cluster registration, root Application, project | yes, yes, yes | removed, removed, kept | removed, removed, removed |
| Gateway settings, `ClusterSPIFFEID`, `FlowSchema`, entry, syncer `ClusterRole`/`ClusterRoleBinding` | yes | yes | removed |
| Namespace, quotas, limit range, policies, volumes, services, virtual state | kept | kept | kept |

`draining` renders like `active`; in a Stream that uses the kernel the kernel refuses new runs (`Begin`, `Fork` of ended runs and cross-Stream `Use`, K5) while it lasts. Transitions, each a change of the Stream file that merges only after an open Gate result:

- A new file creates the Stream `active`, or `sleeping` when it receives a Stream moved from another installation (section 10.4).
- `active` to `draining` and back. Merging `draining` makes the controller quiesce the Stream in the kernel; merging `active`, also by waking or attaching, makes it lift the quiesce (K5). The controller repeats each call until the kernel confirms it.
- `draining` to `sleeping` or `detached`. The Gate check only reads: it passes when the Stream is `draining` at the merge base and the kernel's `stream-open` query (K4) confirms `quiesced == true` together with zero open runs, holds and timers for it; if `quiesced` is false, any run, hold or timer is open, or the kernel cannot answer, the check fails and the Stream stays `draining` until quiesce is active and open work ends or the Stream is set back to `active`. A Stream without the kernel may also go from `active` directly.
- `sleeping` to `active` wakes the Stream; `sleeping` to `detached` detaches it; `detached` to `active` attaches it again.
- Deletion is no state. It starts from `detached`, after delivery has pruned every cluster-scoped and cross-namespace object of the Stream: one pull request removes the Stream file and adds the name to `tombstones.yaml`, Class 3 (D21) *(Vorschlag)*, with the owner's go. Before that deletion pull request passes, the controller's read-only Gate check verifies live on the host that all cluster-scoped and cross-namespace objects of the Stream (`NodePool`, `FlowSchema`, `ClusterSPIFFEID`, syncer `ClusterRole` and `ClusterRoleBinding`, `TLSRoute`, gateway settings, delivery `AppProject` and delivery cluster registration) are already absent; if any remains because delivery has not yet finished syncing `detached`, the check refuses until pruning completes. Delivery then removes the Application and keeps its resources. The runbook verifies absence of those objects again and removes what is left — the namespace with its quotas, limit range, policies, services and secrets, the scaled-down control plane, the volume claims and the retained volumes: an administrator sets the deletion label and deletes the namespace and the retained volumes by its commands (rule A6). The name is never used again in this installation.
- `check` refuses any other change of `lifecycle` and the removal of a file whose Stream is not `detached` at the merge base or whose name is not added to `tombstones.yaml` in the same pull request.

Going to sleep: delivery renders zero replicas and drops the root Application; the controller removes the virtual cluster's registration at delivery (for Argo CD the Secret labelled `argocd.argoproj.io/secret-type: cluster`, Argo CD declarative-setup documentation), so delivery does not keep calling a stopped API server; it waits until no control-plane pod runs and deletes the host pods that carry the syncer's label for this virtual cluster (U3), which end within the grace period that rule A7 caps; the autoscaler then empties an own pool. Without that deletion the synced pods would run on, orphaned, because a scaled-down control plane does not stop them. Waking: delivery renders one replica, the controller registers the cluster again, and the syncer recreates the pods from the virtual state. A pod inside that no controller owned is gone after a sleep, so state belongs in volumes or outside. A Stream wakes by its declaration only, never on connection.

## 5. The boundary

Everything in this section is written on the host by the boundary chart, the vCluster values or the installation chart, and nothing of it can be changed or weakened from inside a workspace (W5).

### 5.1 Quota

Three ResourceQuotas per namespace, because a quota scoped by priority class can count only pod resources (Kubernetes documentation, resource quotas):

1. Scope `PriorityClass In [workspace-control-plane]`: the control plane's CPU, memory and ephemeral storage, requests and limits, and two pods (the control plane and a snapshot job).
2. Scope `PriorityClass NotIn [workspace-control-plane]`, which also matches a pod without a priority class (Kubernetes source `pkg/quota/v1/evaluator/core/pods.go`, `podMatchesSelector`): the workloads' CPU, memory and ephemeral storage, requests and limits, and `pods`.
3. No scope: `requests.storage` and `persistentvolumeclaims` of control plane and workloads together; `services`, `secrets` and `configmaps` up to `objects`; `services.loadbalancers` and `services.nodeports` 0.

So a full workload quota cannot keep the control plane from restarting or upgrading, rule A3 keeps workloads off the control plane's class, and no Stream exhausts the host's service addresses or its store with synced objects. A LimitRange gives defaults, so a pod without requests still counts. Queueing and borrowing between Streams are not provided; quota is the hard cap until they are needed.

### 5.2 Network

A NetworkPolicy denies all ingress and egress of every pod in the namespace; further policies allow these paths and no others (with every core, delivery, controller and entry port and pod selector taken from `installation.yaml`, W7):

| From | To | When |
|---|---|---|
| workload pods | workload pods of the same Stream | always |
| workload pods | their own control plane, on its API port only (U19) | always |
| workload pods | `core.gateway`, on `core.gateway.port` | always |
| workload pods | `core.telemetry`, on `core.telemetry.port` (OTLP) | always *(Vorschlag)* |
| workload pods | `core.kernel`, on `core.kernel.port` (Client API) | `usesKernel: true` |
| workload pods of a reaching Stream | the offered port on the workload pods of the offering Stream carrying `vcluster.loft.sh/namespace: <offer.namespace>` | the one `reaches`, the other `offers` |
| the control plane | the host API server (`host.apiServerEgress` CNI entity or `host.apiServerCidrs`, U8) | always |
| `delivery`, `controller` and `entry` data-plane pods (by their configured namespaces and `podSelector`s) | the control plane's API port | always |

A workload pod is a pod with the syncer's label (U3); the control plane is the pod without it, and a label a tenant can set never decides. Each policy selects its target pods by that label, so no row opens the control plane beyond its API port: policies add up, and a connection is allowed when any policy allows it (Kubernetes documentation, network policies). Control-plane egress to the host API server uses the host CNI's native `kube-apiserver` entity selector when `host.apiServerEgress` is `cniEntity`, or `ipBlock` rules rendered from `host.apiServerCidrs` when `host.apiServerEgress` is `cidrs` (U8); workload pods receive no egress rule to the host API server in either mode. Denied in particular: the host API server from workload pods (U8); the host's DNS, and everything outside the installation except through `core.gateway`; the registry, because the host's nodes pull images, and Git, because delivery reads it for a Stream; the identity service, which a workload reaches only through `core.gateway`'s route at `identity.tokenProxyPath` *(Vorschlag)*, because a network policy works on addresses and ports and cannot limit a path; binding adapters and the gateway's credential routes (REPORT §5.2); every other Stream except the offered namespace and port of a declared offer. Network policies written inside a virtual cluster are never synced to the host, for every Stream, because a chart a Stream installs could otherwise carry an allow rule that opens what the host closed. The price is that a Stream cannot segment traffic inside itself. Telemetry takes a span's Stream from the sending pod's address, never from an attribute the sender writes *(Vorschlag)*.

**Names.** A pod reaches every destination of the table by a name inside its own virtual cluster, made by vCluster's open-source `networking.replicateServices`; the licence-gated `resolveDNS` is not used (vCluster 0.38.0 `config/config.go`). `fromHost` makes a Service inside whose endpoint is the address of a host Service; `toHost` makes a host Service in the Stream's namespace that selects the host pods behind a Service inside (vCluster 0.38.0 `pkg/controllers/servicesync/servicesync.go`). The layer renders, in the reserved virtual namespace `workspace`: `gateway`, `telemetry` and, with `usesKernel`, `kernel` from `core.{gateway,telemetry,kernel}.service`; for each offer, a host Service `offer-<service>` in the offering Stream's namespace (`len(service) <= 57` and unique across `offers`, section 4.3); for each reach, `<stream>-<service>` from that host Service (`len <= 63` and unique across `reaches`, section 4.3). The virtual DNS runs embedded in the control plane (section 4.4) and answers for its own zone only: by default CoreDNS forwards every other name to the host's DNS (vCluster 0.38.0 `pkg/coredns/coredns.go`), so the layer gives it a Corefile without a forward, and since no policy opens the host's DNS, an administrator inside who changes it gains nothing. The option `fallbackHostCluster` would open the host's whole DNS zone and is not used. All of this is U9.

### 5.3 Pod security

The namespace enforces the Pod Security level `restricted` *(Vorschlag)*. If the control plane itself cannot run under `restricted` (U7) and the namespace Pod Security label must fall back to `baseline`, host admission rule A8 still enforces the `restricted` workload profile on every synced workload pod (including dropping `ALL` capabilities such as `NET_RAW`), so a namespace fallback never weakens workload isolation. Where vCluster's `rewriteHosts` initContainer conflicts with `restricted`, it is disabled and omitted from `rings[ring].images` (U7).

### 5.4 Node classes: two axes

**Pool.** `shared` runs the Stream on the installation's common pool and separates nothing on the node. `own` gives the Stream a node pool of its own, with a taint and a label naming the Stream; the vCluster values set the matching node selector and toleration on every synced pod (U10), and rule A1 refuses a pod without that selector. An own pool scales to zero when it is empty. Every control plane (including embedded CoreDNS, or the fallback CoreDNS Deployment, section 4.4) runs on `pools.controlPlane.nodeSelector`, which takes no workload pod: an own pool can then be empty while its Stream is awake and idle, and no tenant's pod shares a node with a control plane's state and keys. The price is at least one node for control planes in every installation.

**Runtime.** `sandboxed` runs every workload pod under the sandboxed runtime class (U15), set by the vCluster values and enforced by rule A2. `default` lets a pod name a class of `runtimes.allowed`; on the shared pool that includes the sandboxed one, so a Stream can mix ordinary pods and micro-VM sandboxes for foreign code. The sandboxed class needs nodes that can run it, on AWS bare-metal instances with the runtime installed (U15); its RuntimeClass names their label in its scheduling node selector, which Kubernetes merges into each pod that names the class and refuses on conflict (Kubernetes documentation, runtime class). The shared pool holds such nodes, and the own pool of a `sandboxed` Stream is made from `pools.own.sandboxedNodeClass`; the own pool of a `default` Stream runs no sandboxed pod (rule A2).

A node selector is a placement mechanism and not a security boundary; host admission makes it one. Even on an own pool the Stream shares the host's network, the control-plane pool and the core with others, so tenants that must share nothing run in a second installation (D3). Shared nodes also leave interference: disk and network load, connection tracking, image pulls, ephemeral storage that evicts neighbours, and process ids. The quota on ephemeral storage, an own pool, and the kubelet's per-pod process limit `podPidsLimit` *(Vorschlag: 4,096)* on every node that runs a Stream's pods reduce it; that limit is a prerequisite of the host, read back by the harness (W30). GPU workloads use device-plugin resources only, because syncing dynamic resource claims is licence-gated.

### 5.5 Admission rules on the host

The installation chart writes ValidatingAdmissionPolicies in CEL, which Kubernetes evaluates itself without a webhook. They apply to namespaces that carry the Stream label and read their parameters from the namespace's labels:

- **A1 Placement, an allow-list by pool.** A pod with the syncer's label carries the node selector of its Stream's pool, `pools.shared.nodeSelector` or the label of the Stream's own pool, and no `spec.nodeName`; every other pod of the namespace, the control plane and the layer's jobs, carries `pools.controlPlane.nodeSelector`. A pod's node selector and its node affinity must both hold (Kubernetes documentation, assigning pods to nodes), so nothing a tenant adds widens that, and each pool's label is set on its nodes by the host alone: a pod of the shared pool never lands on a node of the core, the Zentrale, a GPU pool, the control-plane pool or another Stream's pool.
- **A2 Runtime.** In a Stream with `runtime: sandboxed` every pod with the syncer's label names the sandboxed runtime class; in any other Stream a pod names no class or one of `runtimes.allowed`, and in an own pool not the sandboxed one.
- **A3 Priority.** A pod with the syncer's label names the priority class `workspace-workload`; only a pod without it may name `workspace-control-plane`; no pod of the namespace names another class.
- **A4 Services.** No `externalIPs`, no type `ExternalName`, `LoadBalancer` or `NodePort`.
- **A5 Task label** (D14). In a Stream with `usesKernel: true` a pod with the syncer's label carries `<labelPrefix>/task` matching the allowed Task-id syntax *(Vorschlag)* and never equal to `betrieb`, so no workload pod can hide behind the Stream's standing Task or bypass kernel metering; the layer's own non-synced pods (the control plane and snapshot jobs) carry the local Task label `betrieb` from the chart values.
- **A6 Namespace guard.** Deleting a namespace with the Stream label is refused unless the namespace carries the deletion label `<labelPrefix>/deletion-approved`, which an administrator sets only in the deletion step of section 4.6.
- **A7 Grace period.** A pod with the syncer's label sets `terminationGracePeriodSeconds` to at most 30 *(Vorschlag)*, so that a sleep or a detach ends in bounded time.
- **A8 Workload pod security and CSI allow-list.** Every pod with the syncer's label satisfies the Kubernetes `restricted` Pod Security checks (non-root, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]` with no added capabilities, `seccompProfile` `RuntimeDefault` or `Localhost`, and no `hostNetwork`, `hostPID`, `hostIPC` or `hostPath`), even if the namespace Pod Security label falls back to `baseline` (section 5.3); and any ephemeral CSI volume (`spec.volumes[].csi`) on a synced pod may name only the driver `csi.spiffe.io`, so a tenant administrator cannot mount any other host CSI driver.

### 5.6 Protection of the host API server

Workload pods cannot reach the host API server (section 5.2) and hold no credential for it (U8). A syncer may do what its Role allows in its own namespace and, through the ClusterRole the vCluster chart renders for these values (omitted while `detached`), get, list and watch Services and Endpoints in every namespace (for `replicateServices.fromHost`) and RuntimeClasses (for `sync.fromHost.runtimeClasses`); it reads no nodes, storage classes or CSI objects, which the chart grants only with real node sync or the virtual scheduler, neither of them used (vCluster 0.38.0 `chart/templates/clusterrole.yaml`). The price is that a control plane can read the host's map of Services and their addresses, though no Secret. That the syncer works with exactly these permissions, and that volume claims name host storage classes it cannot read, is U20. API Priority and Fairness gives all syncers one shared priority level, with one FlowSchema per Stream that matches its syncer's service account and tells flows apart by user, so one Stream's churn queues behind its own requests *(Vorschlag; shares and queue lengths measured)*.

For `access: admin` Streams, the scheduled snapshot CronJob and `PreSync` hook Job run under their own namespace-scoped ServiceAccount and Role limited to reading the Stream's StatefulSet, creating and reading `VolumeSnapshot` objects in `stream-<name>`, and only what the consistent SQLite backup step requires (sections 10.1, 10.3). The workspace controller's host RBAC narrows Secret reads in `stream-*` namespaces by explicit `resourceNames` (the exported-access Secret and signing-key Secret) rather than wildcard cluster Secret reads, holds zero `delete` verbs on `Namespace`, `PersistentVolumeClaim` or `PersistentVolume` (W37), and coordinates multiple replicas via Kubernetes Lease leader election *(Vorschlag)*.

### 5.7 Identity per Stream

**People.** The virtual API server trusts `identity.issuer` through its structured authentication configuration, requiring `aud: stream-<name>` (D19); there are no local accounts. Inside, one ClusterRoleBinding `workspace-members` binds the Stream's groups to the ClusterRole `workspace-members`, which the controller writes and reconciles: for `admin` its rules are those of `cluster-admin`, for `gitops` it aggregates the `view` roles. A binding's `roleRef` cannot be changed after it is created (Kubernetes documentation, RBAC), so the role changes in place and the binding never; its group subjects change in place too. Taking `admin` away would not undo what an administrator made inside, such as further bindings or service accounts with rights, and would leave rights that the declaration no longer grants; so `check` refuses `admin` to `gitops`, and a team that gives up administration moves to a new `gitops` Stream filled from Git *(Vorschlag)*.

**Workloads at the identity service.** Each Stream's virtual API server uses its own unique `--service-account-issuer=https://sa.<name>.<entry.domain>` *(Vorschlag)* (section 4.4). A workload presents its virtual service-account token as a client assertion (RFC 7523), through `core.gateway`'s route at `identity.tokenProxyPath`. The controller registers that issuer with `identity.adminUrl` as a static public key set, read from the host namespace with a check that no private key material is ever read or sent (U4, U5), so the identity service needs no network path to the virtual API server and the registration holds while the Stream sleeps. The issuer is bound to that Stream's clients only, so a Stream's administrator cannot assert as a client of another Stream. No static client secret exists.

**Workloads inside the installation.** Through one `ClusterSPIFFEID` per Stream (section 4.4), the trust root issues one SPIFFE identity per Stream, `spiffe://<core.trustDomain>/stream/<name>` *(Vorschlag)*, only to pods in `stream-<name>` that carry `vcluster.loft.sh/managed-by: <name>`, never to the control plane; synced pods fetch their SVID through the host `csi.spiffe.io` ephemeral volume mounted into them (the sole CSI driver rule A8 allows; U23). Identities per workload inside a Stream are not offered: an administrator inside can name service accounts freely, and their host names are cut at 63 characters. `access: admin` and `usesKernel: true` combine *(Vorschlag)*: the SPIFFE identity names the Stream and not a workload, so whatever any pod of the Stream may do at the kernel the Stream may do, and an administrator inside gains nothing that a workload of the Stream lacks.

**Cloud credentials** for a workload are not provided by this layer (section 15).

## 6. A Stream without the kernel and with it

| | Without the kernel | With the kernel |
|---|---|---|
| People | login with an OIDC token of the identity service scoped to `aud: stream-<name>`; groups map to the role inside | same identity issuer, separate audience-scoped tokens (D19): `aud: stream-<name>` for the virtual API server, and `aud: <core.kernelAudience>` as the edge token of the kernel's Client API (REPORT §5.4) |
| Workloads | service-account token as client assertion; SPIFFE identity per Stream | the same; inside the trust domain every call to the kernel is checked live against the authority relation (REPORT §5.4) |
| Task | the Stream's standing Task `betrieb/<stream>` for every pod | a Task per piece of work; for a capability run `Begin` derives the capability's standing Task `c-<capability>` (REPORT §3.3), and host admission refuses workload pods without an application Task label or labelled `betrieb` (rule A5) |
| Limit | capacity: quota and the node pool; tokens: its own and the installation's day caps | in addition the entitlement: the Task budget, reserved before a metered step and handed to the gateway as the step's grant (D5) |
| Model calls | through the gateway only, under day caps and data class | the same, plus the grant per step |
| Effects on enterprise systems | none: no path to a binding adapter | only through the Gate and a binding adapter that verifies the Gate's receipt and admits the kernel alone (REPORT §5.2) |
| Gate and evidence | none for what runs inside; only the Stream's declaration changes pass the Gate | every effect passes the Gate and leaves a signed record (REPORT §3.3) |
| Questions to people | none | `Ask` opens a Hold, a question a run waits on until a person with the named role answers (REPORT §3.3) |
| Cost | host usage under `betrieb/<stream>` (section 9) | in addition per Task and step as usage records (REPORT §3.2, §3.3) |
| Stop and sleep | sleep or detach by declaration | in addition `Stop` of a run or of the Factory (REPORT §3.3); sleep only after `draining` once `quiesced == true` with no open run, hold or timer (K4, K5) |

**How the gateway knows the Stream.** Primarily by SPIFFE X.509 mTLS (`spiffe://<core.trustDomain>/stream/<name>`); where a caller does not present a SPIFFE identity, the gateway identifies the Stream fail-closed from the call's source identity (CNI identity or pod-IP-to-namespace lookup guarded against pod-IP reuse, refusing unmapped or ambiguous source addresses rather than failing open *(Vorschlag; U21)*). Rule A8 enforces `restricted` (dropping `ALL` capabilities including `NET_RAW`) on every synced workload pod even if the namespace Pod Security label falls back to `baseline`, so a pod cannot spoof another pod's address. A Service of the gateway per Stream would not tell callers apart, because a network policy selects pods and ports and cannot target a Service by name (Kubernetes documentation, network policies) and the Service's address is rewritten before the gateway sees the call; a port per Stream is not used.

**What the gateway enforces for every Stream.** (1) The Stream's day cap in tokens and the installation's, which is the Factory's; a call over a cap is refused. (2) The data class: a route to a hosted model is refused for a Stream whose `dataClass` is above `hostedModelClearance`, which is `normal` (owner's decision of 2026-11-22: nothing classed `vertraulich` or higher goes to a hosted model, REPORT §3.9.5). (3) The separation of routes: the routes where credentials are set for binding adapters are not reachable by any Stream (REPORT §2.2, §8.1). For a Stream that uses the kernel the gateway also enforces the grant of each step (D5).

What follows: a Stream that does not use the kernel can compute within its quota and call a model within its caps and its data class; it cannot cause an effect on an enterprise system, and it cannot send data above a sink's clearance through the gateway. It has no live cap on money: capacity over time and tokens per day bound it, and an alarm of the cost ledger is no hard limit.

## 7. The contracts of the Zentrale services

Replacing a Zentrale service changes the installation configuration, the objects the layer renders and the controller's adapter for that service; it re-renders every workspace and restarts a control plane whose configuration changed. It changes neither the declaration schema nor the model of this layer. An application that binds itself to a product's particulars, such as the issuer string of one identity product, follows the replacement; an application that uses only the contract below does not. Intervals below are *(Vorschlag)*; part 1 writes each contract as a JSON Schema beside the declaration schemas.

### 7.1 Identity

**Requires.** OIDC discovery and key sets at `identity.issuer`. Tokens for people from the same issuer, separately audience-scoped (D19): tokens for a Stream's virtual API server carry `iss`, `aud: stream-<name>` *(Vorschlag)*, `sub`, `exp` and the group claim with the paths of `identity.groupScheme`; tokens for the kernel's Client API edge carry `iss`, `aud: <core.kernelAudience>`, `sub`, `exp`, `nbf`, `roles` and `human` (kernel node code, `edge.rs`). A token endpoint (reached by workloads through `core.gateway` at `identity.tokenProxyPath`) that accepts a JWT client assertion (RFC 7523) from an issuer registered with a static key set and bound to named clients. An administrative interface (`identity.adminUrl`) through which the controller registers, rotates and removes an issuer's public key set and its clients, reached with the controller's own service-account token as a client assertion, so that the controller holds no static secret. Rotation: tokens for people live 15 minutes and client assertions 10 minutes; the controller re-reads a Stream's signing keys every hour and whenever their host Secret changes. The kernel pins the identity service's key set by digest (kernel node code), so rotating that key set uses a dual-key overlap window *(Vorschlag)* while the kernel's pinned `edge.keys` input updates, avoiding drops on in-flight sessions. Keycloak, the existing platform's product, supports client authentication with Kubernetes service-account tokens since 26.6; with the key set of a virtual cluster it was never tried (U5). Who is a member of a Stream's groups, and until when, is kept in the identity service; the kernel's own memberships with their validity window (REPORT §1.2, O27) are kernel declarations, and keeping the two in step is not this layer's task.

**Replacing changes** the issuer and claim mapping in every virtual API server's authentication configuration, the controller's registration adapter and the kernel's edge configuration (REPORT §5.4). A product that does not accept client assertions from a registered external issuer cannot replace this one without losing the workload path. **Does not change** the declarations, the boundary or the SPIFFE path, which belongs to the core.

### 7.2 Git

**Requires.** A remote over HTTPS with login through the identity service; the declaration repository (`git.declarationRepo`) served by an API at `git.apiUrl` matching the declared dialect `git.provider`; webhooks on push and pull request to the controller, signed with HMAC-SHA256 over the body with a secret per hook, rotated every 90 days (supporting dual-secret overlap during rotation); commit statuses under `<git.statusContext>/check` and `<git.statusContext>/gate` that the controller writes with a token of the identity service (U24), and branch protection that makes the Gate status required before a merge; repositories for Streams' delivery roots, which their teams own. The controller takes a webhook as a trigger only and reads base and head from Git itself, so a forged or repeated webhook causes at most one more check. The facts the kernel's Gate reads for a declaration change come from `git.apiUrl` under this same contract without a static secret, verifying the author/origin of the `check` status so an unprivileged committer cannot forge a passing check (K6).

**Replacing changes** repository URLs, `git.apiUrl` and `git.provider` in `installation.yaml`, the webhook/status adapter of the controller and the kernel's fact provider. **Does not change** the schema, the charts or the boundary.

### 7.3 Delivery

**Requires.** Syncing Git and chart sources into a target cluster through a registration that the controller writes, renews and removes; for Argo CD a Secret labelled `argocd.argoproj.io/secret-type: cluster` in `delivery.namespace` targeting the fixed in-cluster virtual API URL convention `https://vc-<name>.stream-<name>.svc:443` *(Vorschlag)*. The registration carries the virtual cluster's exported access (U6), which the controller re-reads every 10 minutes and whenever it changes; its certificate lives as long as the control plane issues it, and the registration is removed while the Stream sleeps or is detached. One host-level `AppProject` (rendered by the installation chart, section 4.4) bounding the ApplicationSet's host writes, and one `AppProject` per Stream that admits only that Stream's sources and `delivery.catalogSources`, and only `https://vc-<name>.stream-<name>.svc:443` as destination. A generator that joins each Stream file with the installation file into one Application with two sources (section 4.4); keeping resources when a generated Application is removed; per-object marks that forbid pruning and deletion; generated Applications without cascading deletion into the target; a hook that runs before a sync and stops it when it fails (Argo CD `PreSync`, documentation on sync phases). The product of the existing platform is Argo CD: one instance per installation by default. One application controller watches every registered virtual cluster, so the number of active Streams per installation has a ceiling to be measured (U14). An instance per Stream, or delivery pulled from inside a Stream, waits until a tenant must administer its own.

**Replacing changes** the ApplicationSet, the project rendering and the controller's registration adapter. **Does not change** the charts' objects or the declarations.

### 7.4 Registry

**Requires.** The OCI distribution interface; pulls by the host's nodes by digest, and no path from any Stream; the layer's and the core's images and charts mirrored and pinned by digest. A Stream's private images are not separated from other Streams in version 1: the registry is readable by every node of the installation *(Vorschlag; known limit)*. The product is chosen with the base through the maintenance gate.

**Replacing changes** image and chart references in the installation configuration. **Does not change** anything else.

## 8. The kernel boundary

### 8.1 What the layer calls

| Call | When | Source |
|---|---|---|
| `Gate` with a change of kind `code` | on every pull request against the declaration repository; the controller is a pull-request gate client, and the Gate check only reads | REPORT §3.3: `Gate` for the kind `code` is in the Client API, a pull-request gate client calls it |
| `stream-open`: whether a Stream is quiesced (`quiesced: bool`) and its open runs, holds and timers | in the Gate check that takes a Stream from `draining` to `sleeping` or `detached` | new: K4 |
| `stream-quiesce` and `stream-resume`: quiesce a Stream; lift its quiesce | after `draining` merges; after `active` merges | new: K5 |
| outside-a-run usage under a Stream's standing Task `betrieb/<stream>` | every hour *(Vorschlag)* | new: K3 (D18) |

The layer calls nothing else: no `Begin`, no `SetMode`, no `Stop`, and no run step, which no client reaches (REPORT §3.3).

### 8.2 One Factory, and names

An installation holds one Factory (D10). The kernel node loads one Gate bundle, one set of authority declarations, one installed set and one edge issuer (read in the kernel node's code), and that is exactly what an installation needs: the Factory's Gate bundle judges every change of the declaration repository, and the installation's identity service is the edge issuer. The kernel names a Factory and a Stream only as strings: `RunId { factory, stream, capability, run }`, and `SetMode` and `Stop` take a Factory (REPORT §3.2, §3.3). It treats a chain name as an opaque key, and the scheme of chain names is a declaration of the layer that owns the content (REPORT §3.2, decided by the owner on 2026-11-22); the scheme of the first deployment puts the Factory in chain names (`evidenz/<factory>`, `verbrauch/<factory>/<task>`). The `Stream` kind that the kernel loads by digest (REPORT §3.2) is a declaration of the kernel and not this layer's file; the layer writes no kernel declaration. The kernel holds no Kubernetes client and runs as an ordinary workload in no workspace (REPORT §2.4, §3.7, §8.1). Compute is no kernel object (D5). Its witness runs elsewhere, or not yet (D17).

### 8.3 What the kernel has to offer that it does not offer today

These are requirements on the kernel; none of them is built. A kernel that serves several Factories (the former K1) is not needed under D10.

- **K2.** The Client API admits a workload of the installation by its SPIFFE X.509-SVID over a dual-auth TLS listener (accepting either mTLS X.509-SVID or an OIDC edge token scoped to `core.kernelAudience`, never both, and presenting the kernel's server SVID `core.kernelSpiffeId`), so that a core service can call the kernel while the identity service is down. It tells the layer's controller (`core.controllerSpiffeId`, e.g. `spiffe://<core.trustDomain>/workspace-controller` *(Vorschlag)*) from a Stream (`spiffe://<core.trustDomain>/stream/<name>`): only the controller may call `Gate` for declaration changes, K3, K4 and K5, and a Stream's SPIFFE identity acts and reads (`project`, `fold`, `records`, `link`, `mode`) only within its own Stream. The REPORT names an OIDC edge token for the Client API (REPORT §5.4).
- **K3** (D18). A Client API call appends usage of declared kinds (`core.usageKinds`) for a Task (`betrieb/<stream>`) from outside a run, idempotent by deterministic key (`host-usage/<stream>/<YYYY-MM-DDTHH>Z` *(Vorschlag)*); today `Meter` is a run step that no client reaches (REPORT §3.3), and the existing `VerbrauchGemeldetV1` record requires `run` and `step >= 1`, so K3 introduces a journal usage record form (`VerbrauchGemeldet` without `run` and `step`) and a declared usage chain scheme without `{run}` while leaving `kern.verbrauch_saldo` keyed by `(task, art)`. This layer is the first user of such a call.
- **K4.** A Client API query (`stream-open`), scoped by `(factory, stream)`, returns `quiesced: bool` alongside the counts of open runs, holds and timers of that Stream.
- **K5.** A Client API call (`stream-quiesce`), scoped by `(factory, stream)` on a declared quiesce chain (`{factory}`, `{stream}`), quiesces a Stream, after which the kernel refuses new `Begin` runs, `Fork` of ended runs and cross-Stream `Use` targeting that Stream; a matching call (`stream-resume`) lifts the quiesce. Both are idempotent and journalled, so no run begins between the answer of K4 (`quiesced == true`) and the sleep, and a woken or attached Stream runs again.
- **K6.** The fact provider for the kind `code` exists: the kernel reads the facts of a declaration change (changed file paths, approvals, signatures and the author-verified `<git.statusContext>/check` status) from `git.apiUrl` under the contract of section 7.2 without a static secret and never runs a rule on a fact the caller only claims. File-path facts match file-level Risk Class classification per D21 (`streams/<name>.yaml` Class 2 floor; `installation.yaml` and `tombstones.yaml` Class 3) without YAML diff parsing in the kernel. The REPORT leaves this port open (REPORT §3.5, fact readers).
- **K7.** A standalone Rust client of the Client API exists outside the kernel crates for the controller to use, kept in step with the Client API's OpenAPI description across K2 to K6 (including SPIFFE mTLS transport, outside-a-run usage, quiesce/open queries and `Gate` of kind `code`). The Client API's transport is a set of routes with an OpenAPI description (REPORT §3.3), and the existing factory's client is written in Go (REPORT §6.4).

The usage kinds for host resources (`core.usageKinds`), each Stream's standing Task (`betrieb/<stream>`), and the file-level Gate rules and classes for declaration changes (D21) are declarations of the installation, not kernel code (REPORT §3.1).

## 9. Cost

| What | Host source | Attributed to | Needs the workload |
|---|---|---|---|
| CPU and memory of pods, control plane included | on AWS, split cost allocation data with the namespace tag `aws:eks:namespace`; live, `core.metricsQuery` per namespace | Stream through the namespace | no |
| Nodes of an own pool, idle capacity included | the node pool's tag on its instances (U13) | Stream | no |
| Volumes: control plane and workload claims | tags the storage driver writes on each volume (U13) | Stream through the namespace | no |
| Model tokens | gateway usage per Stream; for a kernel Stream also usage records per Task and step | Stream; Task | no |
| Pods per Task inside a Stream | the pod's `<labelPrefix>/task` label, if the workload sets it | Task | yes, optional |

The binding total is the cloud provider's bill, and usage records are the key of the split (REPORT §11.3 item 43, the owner's decision). Every hour *(Vorschlag)* the controller reads pod CPU and memory from `core.metricsQuery` and host volume and own-pool node usage from the host API, converts them to integer quantities in the declared units of `core.usageKinds`, and books them under each Stream's standing Task `betrieb/<stream>` *(Vorschlag)* (K3, D18) — distinct per Stream because the kernel's balance table `kern.verbrauch_saldo` keys by `(task, art)` — using the deterministic UTC-hour idempotency key `host-usage/<stream>/<YYYY-MM-DDTHH>Z` *(Vorschlag)* with a bounded backfill window *(Vorschlag: 24 hours)* so hours missed during a controller or kernel outage replay under the exact same key once service returns (section 10.2). This books the control plane, layer-owned pods carrying the local label `betrieb`, workload pods without a Task label, the volumes and an own pool's nodes; any pod whose `<labelPrefix>/task` label names an application Task (present and not `betrieb`) is excluded and never booked there as well (and in `usesKernel: true` Streams, rule A5 forbids workload pods from carrying `betrieb` or omitting the label, preventing unbilled compute shadows). No price enters the kernel.

**Not covered.** Idle capacity of the shared pool; network transfer (NAT, between zones, out of the installation); cloud resources an application creates for itself; the core, the Zentrale services and the host cluster's fixed fees, which count for the installation as a whole; and on a host outside AWS everything except the telemetry estimate. The namespace tag arrives on the bill about a day later.

## 10. Operations

### 10.1 Failure and restore of a workspace's state

A workspace's state is the virtual API state in SQLite on one zonal volume (`storage.controlPlaneClass`) behind one replica, the workload volumes and the files in Git. A Stream with `access: gitops` rebuilds its virtual state from Git through delivery after a loss. A Stream with `access: admin` holds state no file has, so the layer snapshots its control-plane volume via `storage.volumeSnapshotClass` every `snapshots.everyHours` while the Stream is awake and keeps `snapshots.keep` of them; an unchanged `sleeping` Stream keeps its last snapshot and skips redundant periodic snapshots until it wakes again (W39). Every scheduled or pre-upgrade snapshot produces a consistent SQLite backup (using an online SQLite backup such as `sqlite3 .backup` / `vcluster snapshot` to staging or a brief control-plane quiesce before taking the `VolumeSnapshot`), never a raw copy of a live SQLite file with an active write-ahead log (tested under active writes in U16). The snapshot CronJob runs on `pools.controlPlane.nodeSelector` with priority class `workspace-control-plane`, local Task label `betrieb`, and its dedicated minimal namespace-scoped host RBAC (sections 4.4, 5.6). Restore: sleep the Stream, replace the volume from the snapshot, wake it (U16); the loss of a zone is a restore into another zone. Workload volumes are the application's duty; the layer does not snapshot them *(Vorschlag)*. A crashed control plane restarts under its own quota. A namespace deleted by mistake is prevented by rule A6 and by delivery's marks.

### 10.2 When a Zentrale service or the core is down

| Down | Keeps working | Stops |
|---|---|---|
| identity | running workloads, the SPIFFE path, the kernel (K2), sessions until their tokens expire | new logins, new client assertions; a control plane that starts in this time may not accept tokens until identity returns (U12) |
| Git | everything that runs | declaration changes, delivery syncs, and with them sleep and wake |
| delivery | everything that runs | changes of rendered objects |
| registry | running pods | pods whose image is not cached on their node, and with them a wake |
| kernel | every workspace; Streams without the kernel entirely | Gate checks and so every declaration merge; usage reports wait in the controller and are sent later by key |
| gateway | compute inside Streams | model calls, egress and effects |
| trust root | identities issued, until they expire | new identities |
| controller | everything that runs (multiple replicas coordinate via Lease leader election *(Vorschlag)*) | registrations, rotation, quiesce and lift, usage reports; a Stream sent to sleep keeps its pods until the controller returns, which costs and loses nothing |
| telemetry, cost ledger | everything | cost data for the gap; the bill still arrives |

An outage stops what cannot be undone, and what can be undone runs on. Break-glass (D16) authenticates at the host through the cloud provider's identity and not through the identity service (on EKS an access entry for a role assumed per incident *(Vorschlag)*), so it works while identity is down; whatever it changes is written back into the declarations afterwards, because delivery otherwise undoes it.

### 10.3 Upgrades and version skew

A Stream's `ring` picks the vCluster chart, the boundary chart, the pinned image digests (`rings[ring].images`) and the virtual Kubernetes version that the ring pins in the installation configuration. Ring 0 holds the harness's and other canary Streams *(Vorschlag)*. An upgrade is a pull request on a ring's pins, ring by ring; ring 1 follows ring 0 after seven days without a finding *(Vorschlag)*. `check` refuses a lower `kubernetesVersion` for a ring and the move of a Stream to a ring with a lower one, because a virtual API state does not go back a version. An `admin` Stream gets a fresh, consistent snapshot before its control plane changes: the boundary chart renders a `PreSync` hook Job (running on `pools.controlPlane.nodeSelector` with priority class `workspace-control-plane`, local Task label `betrieb`, and its minimal namespace-scoped ServiceAccount and Role, section 5.6) that compares the rendered control-plane version and image digests against the running StatefulSet and, when they differ, takes a consistent SQLite online backup or briefly quiesces SQLite before creating a `VolumeSnapshot` via `storage.volumeSnapshotClass` (never a raw copy of a live SQLite file; section 10.1, U16), and a failed hook stops the sync *(Vorschlag)*. A control-plane upgrade makes the Stream's API unavailable while its one replica restarts; its workloads keep running on the host. A virtual Kubernetes version is admitted only where the pinned vCluster release supports it on the host's version (U18), and an upgrade of the host waits until every ring's pin supports the new host version. A pull request that changes a ring's virtual Kubernetes minor version lists the APIs that version removes and asks the leads of every affected Stream for review *(Vorschlag)*.

### 10.4 Moving a Stream to another installation

A Stream moves only to another installation, which is also how it changes its Factory (D10). The Stream goes to `draining` and then to `sleeping`, which needs no open run, hold or timer (K4); its control-plane volume is snapshotted while the control plane is stopped, never copied as a live SQLite file, and so are its workload volumes. The Stream is declared in the target installation in `sleeping`, under the same name if it is free there; there the workload volumes are restored, and for an `admin` Stream the control-plane volume from the snapshot (U16), while a `gitops` Stream starts with an empty control plane that delivery fills from Git. It is registered with the target's identity service and trust domain, which gives new SPIFFE identities; then it wakes, its endpoints move, and in the source it is detached and deleted with the owner's go. Its name stays tombstoned in the source. Journals do not move; old chains and evidence stay in the source's kernel, read-only.

### 10.5 When a second installation is due

An installation is split when a measured ceiling is reached: the delivery controller's memory or sync lag; the host API server's watch latency; the share of capacity that control planes take; the free pod addresses of the host's subnets (on AWS, with the VPC network plugin); the number of own node pools and the share of their nodes under half used; or the number of active Streams found workable *(Vorschlag; the ceilings are measured, U14)*. A tenant that must share nothing with others gets a second installation at once (D3), and so does a second Factory (D10).

## 11. The decision layer

Nothing on the layer's path needs a model. Rendering, `check`, admission, the lifecycle and every job of the controller are deterministic, so the layer works in Mode C, the operating mode in which no model is reachable, as the REPORT requires of the kernel (REPORT §3.6, Invariants 5 and 8).

A model may propose. An agent application or a decision model may open a pull request on a declaration, for a larger size or for sleep, as it proposes code; the Gate judges it like any other change. Inside a Stream that uses the kernel, `AgentStep` asks the `Advisor`, `DecisionAsk` asks the `Estimator` for a typed answer, and `Ask` opens a Hold for a person (REPORT §3.3, §3.5). Whether a Stream has been idle for its declared window is a deterministic rule over telemetry and the journal, not a question for a model; such a rule may open a pull request that proposes sleep, and it waits until sleeping by hand becomes a burden. Workspace lifecycle as a kind of change of its own in the kernel waits for a need; the pull request through the Gate gives class and evidence now.

## 12. Requirements

Proof: **M** a check of the rendered manifests or the schema, **C** a test of the controller (against a local API server, the identity service in a container, or a kernel node), **H** a run of the harness of section 13 on the development host.

- **W1.** A Stream is exactly one virtual cluster of the open-source vCluster edition in exactly one host namespace of exactly one installation. *M*
- **W2.** A Stream's name is unique within its installation, equals its file name, is never used again once tombstoned, and names its host namespace `stream-<name>`. *C, M*
- **W3.** An installation holds one Factory, named in its configuration; the charts render no Factory object, and the Factory appears on the host only as the installation's day cap at the gateway. *M*
- **W4.** For a Stream the layer writes on the host exactly the objects of section 4.4 and the snapshots of section 10.1; besides them, the control plane makes its own pod, volume claim, Secrets and Leases, and every other object in the namespace is made by the syncer from objects inside the virtual cluster. *M, H*
- **W5.** No member of a Stream, also not an administrator inside, can change or weaken the Stream's host boundary from inside the workspace, including `restricted` workload pod security and `csi.spiffe.io`-only CSI confinement under rule A8. *H*
- **W6.** Each object the layer writes has exactly one writer: the Stream's Application through delivery, the installation chart, or one named job of the controller. The charts' only inputs are the declarations; the controller's jobs also read the host objects, Git, the identity service and the kernel as sections 4.6, 5.7 and 8 name them. *M, C*
- **W7.** No name of a particular installation, Factory or Stream stands in the charts or the controller, and two renders with disjoint invented names differ only where their inputs differ. *M*
- **W8.** The layer defines no custom resource, and inside a virtual cluster it writes and reads only the members' role and its binding. *M, C*
- **W9.** A Stream that does not use the kernel reaches no binding adapter and no credential route of the gateway. *H*
- **W10.** The gateway refuses a route to a hosted model for a Stream whose `dataClass` is above `hostedModelClearance`. *H*
- **W11.** A Stream reaches a model only through the gateway, which knows the Stream by its SPIFFE identity or fail-closed source identity, and the Stream's and the installation's day caps apply whether or not it uses the kernel. *H*
- **W12.** (D14.) A host pod without a Task label counts under the Stream's standing Task `betrieb/<stream>` only if the Stream does not use the kernel or the layer wrote the pod, and in a Stream that uses the kernel host admission refuses a workload pod without a valid application Task label or labelled `betrieb` (rule A5). *M, H*
- **W13.** Cost per Stream is attributed from host sources that need nothing from the workload: the namespace for pod compute, the node pool for own nodes, volume tags for volumes, and the gateway and the kernel for models. *H, read on the bill*
- **W14.** (D18.) The controller books each Stream's host usage under its standing Task `betrieb/<stream>` every hour, idempotently by UTC-hour key, and never books there what a pod labelled with an application's Task uses. *C*
- **W15.** People log in to a workspace only with an audience-scoped token of the identity service (`aud: stream-<name>`, D19); the Stream's groups get the role that `access` names through one binding of fixed name to a role the controller keeps; `check` refuses `admin` to `gitops`. *C, H*
- **W16.** A workload authenticates to the identity service with its virtual service-account token and no static client secret, and the identity service accepts a Stream's unique issuer only for that Stream's clients. *C, H*
- **W17.** The trust root issues a Stream's SPIFFE identity only to pods its syncer created in its namespace (mounted via `csi.spiffe.io`, the sole CSI driver rule A8 permits) and never to its control plane. *H*
- **W18.** Replacing a Zentrale service changes the installation configuration and the rendered objects and leaves the declaration schema unchanged. *M (two renders with two configurations)*
- **W19.** One delivery instance per installation serves its Streams by default, with one project per Stream that admits only that Stream's sources and the installation's catalogue sources and only that Stream's virtual cluster as destination. *M*
- **W20.** No workspace's render contains the kernel, and a Stream reaches it only by its name inside and only with `usesKernel: true`. *M*
- **W21.** The declarations hold no Task budget and no price, and the only limits they set are capacity quotas and the gateway's day caps. *M (schema)*
- **W22.** Host admission enforces each Stream's pool as an allow-list, its runtime class, the workload priority class and no node name, so that a pod of the shared pool lands on no node of the core, the Zentrale, a GPU pool, the control-plane pool or another Stream's pool. *H*
- **W23.** A workload pod cannot use the control plane's quota, a full workload quota does not keep the control plane from restarting, and the unscoped quota caps storage, claims, Services, Secrets and ConfigMaps and admits no load balancer and no node port. *M, H*
- **W24.** Network policies written inside a virtual cluster are never synced to the host. *M, H*
- **W25.** Host admission refuses external IPs and services of type `ExternalName`, `LoadBalancer` and `NodePort`. *H*
- **W26.** A Stream's pods reach only the destinations of section 5.2: its control plane only on the API port, and in particular not the host API server, the host's DNS, the registry, Git, the identity service except through the gateway, another Stream except the offered namespace and port of a declared offer, or anything outside the installation except through the gateway. *H*
- **W27.** A Stream's pods resolve only names of their own virtual cluster, including the names of section 5.2. *H*
- **W28.** Each Stream's syncer is limited by one API priority level that all syncers share, with flows told apart by Stream. *M*
- **W29.** Each syncer's host permissions are those of its namespace and the cluster-wide reading of Services, Endpoints and RuntimeClasses, and nothing else. *M, H*
- **W30.** Every node that runs a Stream's pods limits process ids per pod, and host admission refuses a synced pod whose termination grace period exceeds the cap of rule A7. *H*
- **W31.** The charts and the controller of an installation reach no API server and no service of another installation. *M, C*
- **W32.** No paid, proprietary, source-available or licence-server-gated edition of any product is on the layer's operating path. *M (image repositories and values), H (the control plane runs without a licence)*
- **W33.** A Stream sleeps and wakes only through its declaration, and a sleeping Stream has no control-plane pod, no workload pod, no own node and no registration at delivery on the host and keeps its namespace, boundary, volumes, services and virtual state. *C, H*
- **W34.** A Stream that uses the kernel goes to sleep or detaches only from `draining`, after the kernel confirms `quiesced == true` and reports no open run, hold or timer for it, and merging `active` lifts the quiesce. *C, H*
- **W35.** Creating, resizing, draining, sleeping, waking, detaching and deleting a workspace are changes of its declaration that merge only after an open Gate result; the Gate check only reads, and no model is on that path. *C, H*
- **W36.** Detaching keeps the namespace, the volumes and the virtual state, removes the registrations and the workload pods, and prunes every cluster-scoped and cross-namespace object of the Stream (verified absent live before the deletion pull request merges); deleting what is left is a separate step with the owner's go after which the name stays tombstoned. *C, H*
- **W37.** No delivery sync, no prune and no removal of a declaration deletes a Stream's namespace, a volume or an object inside its virtual cluster. *M, H*
- **W38.** A rule that spans Streams (offers and reaches that match, bidirectional data-class flow along reaches, the capacity sum, the length and uniqueness of offer/reach names) is checked at the pull request over the whole declaration set, never by admission inside one workspace. *C*
- **W39.** The control-plane volume of every awake `admin` Stream has a consistent snapshot that restores and is no older than `snapshots.everyHours` (unchanged `sleeping` Streams keep their last snapshot), and a fresh consistent one before its control plane changes. *H*
- **W40.** A Stream's versions are those its ring pins; they change by a pull request on the ring's pins or by moving the Stream to another ring, and `check` refuses a lower virtual Kubernetes version for a ring or a Stream. *M, C*
- **W41.** With every Zentrale service down, the running pods of every workspace keep running, the core keeps serving, and no rendered object changes; a pod whose image is not cached may not start. *H (outage drill)*
- **W42.** The measures of section 10.5 are measured on every installation, and an alarm fires when one reaches its ceiling. *H*

## 13. How the layer is developed

Once the base exists — a host cluster with the core and the Zentrale services, the charts and the ApplicationSet — every feature is proven in the cloud, on one standing development host cluster built from the same infrastructure code as an installation. Its own declaration repository and its own Gate bundle let the harness delete its Streams without the owner's go; nothing else differs.

**Fixture matrix.** The Streams of a run combine `access` (`gitops`, `admin`), pool (`shared`, `own`), runtime (`default`, `sandboxed`), data class (`normal` and one above `hostedModelClearance`), with and without the kernel, and one `offers` and `reaches` pair; the `admin` Stream installs an unrelated public chart and has a snapshot interval of minutes. A dummy binding adapter and a credential route stand at the gateway, so that W9 can be refused. *(Vorschlag: six Streams cover these combinations.)*

**Per pull request.** The harness renders the pull request's declarations, rolls the matrix's Streams out at once under names that carry the pull request's number (`pr<number>-<fixture>`), runs the checks of every H requirement the change touches against them, reads back and times what it measures, and then removes them through `detached` and the deletion step, so the removal path runs each time.

**Host-level changes.** Admission policies, priority classes, cluster-scoped objects, the controller, and the core and Zentrale services are shared by all Streams of a host and cannot be isolated per Stream. A pull request whose diff touches such an object either takes the development host alone, one at a time, serialised by the Lease `workspace-dev-host` in the host's namespace `workspace-ci` *(Vorschlag)*, which it holds while no other run's Streams exist and which other runs wait for; or it runs on a second throwaway host cluster built from the same infrastructure code and removed afterwards. Which way a change takes is decided by which objects its diff touches: the harness reads the rendered diff and takes the lock when a host-level object changes, and a throwaway host when the core or a Zentrale service changes *(Vorschlag)*. The outage drill (W41) and the load measurement (U14) run on a throwaway host.

**Cost.** What the standing host costs is to be measured. Its bound is the installation's day cap at the gateway, which caps its model tokens; the cost ledger reports the rest as for any installation.

The early probe of section 14, part 2, is the harness's first use; every later part is proven through it.

## 14. Parts

The pieces to build, in order. Each work package below maps to one issue of this repository (`WS0a` to `WS10b`).

1. **Schemas and a skeleton chart.** First step: pin the newest open-source vCluster release that is at least seven days old (`0.38.0`, released 2026-11-17, qualifies from 2026-11-24; prior to 2026-11-24 the eligible pin is `0.37.7`), its up to four container image digests (`vcluster`, `kubernetes`, `coredns`, and `rewriteHosts` if enabled), and the virtual Kubernetes versions it supports (U18). The JSON Schemas of the three declaration files and of the contracts of section 7; the boundary chart's namespace, quotas, limit range and network policies; the vCluster values; the host-level `AppProject` and ApplicationSet. Proof: M for W1, W3, W7, W18, W19, W20, W21, W23, W24, W32 and W37.
2. **The harness, and the early probe.** The fixture matrix, the per-pull-request run, the lock and the throwaway host of section 13. Its first use is the early probe, which tries on the development host the facts the rest builds on: U1 to U11 and U19 to U24. Proof: each of them tried and recorded, and the spec changed where one fails, before part 3.
3. **The remaining charts.** First step: a survey of maintained open-source gateway products under the maintenance gate (D8), covering day caps (W11), `dataClass` clearance (W10), binding-adapter route separation (W9), SPIFFE and fail-closed source identity (U21), OIDC token-endpoint proxying (section 5.2), per-step grants (D5) and live `authorize` hooks, which fixes the gateway's declarative API per Stream. Then the identity configuration, the delivery registration, the gateway settings, the entry, and the installation chart (admission policies `A1` to `A8`, priority classes, the syncers' priority level). Proof: M for W4, W6, W8, W18 to W20, W28, W29, W31, W37 and W40; H for W4, W5, W9 to W12, W17, W22 to W27, W29, W30 and W37.
4. **Controller: `check`.** The binary and its first command, reading strict YAML with `saphyr-parser` (D20) over the declaration set at base and head of a pull request: schemas, names equal to file names, tombstones, allowed lifecycle transitions, `access`, ring versions, the capacity sum, matching `offers` and `reaches`, bidirectional data-class flow along reaches, and length and uniqueness of offer/reach names. Proof: C with one fixture per refusal for W2, W15, W38 and W40.
5. **Controller: delivery access.** Reads the virtual cluster's exported access from the host namespace (U6), writes and renews the registration at delivery targeting `https://vc-<name>.stream-<name>.svc:443`, and removes it while the Stream sleeps or is detached. Proof: C against a local API server; H for W33.
6. **Controller: identity registration.** Reads the virtual cluster's public signing keys from the host namespace (U4), registers them at `identity.adminUrl` for `https://sa.<name>.<entry.domain>` bound to the Stream's clients, rotates and removes them. Proof: C against the identity service in a container, and H, for W16.
7. **Controller: lifecycle and members' role.** Writes and reconciles the members' role and binding inside; removes the synced host pods once the control plane has stopped, never deletes a namespace, claim or volume, reports what it removed, and verifies live absence of cluster-scoped and cross-namespace objects for `detached` Streams before deletion. Proof: C and H for W8, W15, W33, W36 and W37.
8. **Controller: kernel link.** The pull-request gate client (`Gate` of kind `code`), the hourly usage under `betrieb/<stream>` by deterministic UTC-hour key, quiesce and lift, and the `stream-open` (`quiesced == true`) activity check. Needs K2 to K7. Proof: C against a kernel node, and H, for W14, W34 and W35.
9. **Snapshots of `admin` Streams.** The mechanism chosen through the maintenance gate (D8), the schedule (skipping unchanged `sleeping` Streams), the consistent SQLite `PreSync` hook with minimal host RBAC, and the restore drill. Proof: H for W39 with one restore under active writes (U16).
10. **The full probe.** The whole matrix on a throwaway host: every H requirement read back with times measured, the outage drill for W41, the ceilings of W42 and U14, the bill for W13, and U12 to U18.

| ID | Package | Part | Depends on | Acceptance proof |
|---|---|---|---|---|
| `WS0a` | Spec v3: close pre-flight audit blockers, record D19–D21, and add feature ID table | Pre-flight | — | every pre-flight blocker and contradiction resolved in `SPEC.md`; every field used in §§4.4–10 declared in §4.2 or §4.3 |
| `WS0b` | Repository skeleton, build/lint guards, `make pre-ci` and offline CI workflow | Pre-flight | `WS0a` | `make pre-ci` and `cargo deny check` green; planted hardcoded-name, unpinned-dep and lint violations fail |
| `WS0c` | Host cluster prerequisites and base composition contract | Pre-flight | `WS0a` | every host assumption (`U7`, `U8`, `U13`, `U15`, `U16`, `U18`, `U21`–`U23`, `W13`, `W17`, `W30`, `W41`, `W42`) mapped to a checkable preflight spec |
| `WS1a` | Pin vCluster OSS (`0.38.0` from 2026-11-24; `0.37.7` prior), four image digests and `U18` matrix | 1 | `WS0a`, `WS0b` | maintenance gate and ≥ 7-day age rule satisfied; M for `W32` rejects planted licence-gated key or commercial repo |
| `WS1b` | JSON Schemas for declarations (§4.1–4.3) and Zentrale contracts (§7) | 1 | `WS0a`, `WS0b` | two disjoint valid fixture sets pass; negative fixtures catch every schema invariant (M for `W1`–`W3`, `W18`, `W21`) |
| `WS1c` | Boundary chart skeleton (namespace, quotas, LimitRange, NetworkPolicies) and vCluster values template | 1 | `WS1a`, `WS1b` | M for `W1`, `W3`, `W7`, `W20`, `W21`, `W23`, `W24`, `W32` across all four lifecycle states and two disjoint vocabularies |
| `WS1d` | Argo CD `ApplicationSet` (Matrix + `templatePatch` + multi-source) and host-level `AppProject` | 1 | `WS1b`, `WS1c` | M for `W1`, `W19`, `W37`; `preserveResourcesOnDeletion` set and cascading finalizer absent |
| `WS2a` | Cloud harness: 6-Stream fixture matrix, PR scoping, `workspace-dev-host` Lease and throwaway dispatch | 2 | `WS0c`, `WS1c`, `WS1d` | offline tests for PR name length, diff routing, Lease contention and leak detection; preflight dry-run green |
| `WS2b` | Early probe execution (`U1`–`U11`, `U19`–`U20`, `U22`–`U24`) and spec feedback loop | 2 | `WS1a`, `WS2a` | every early-probe fact recorded with timings on the dev host; failed assumptions fixed in `SPEC.md` and re-run green |
| `WS2c` | Gateway product survey under maintenance gate (D8), API selection and `U21` verification | 3 | `WS0a`, `WS0c`, `WS2a` | survey passes D8 and all seven criteria; `U21` passes on dev host including spoofing and IP-reuse negative tests |
| `WS3a` | Installation chart: CEL `ValidatingAdmissionPolicies` (`A1`–`A8`), PriorityClasses and syncer APF | 3 | `WS1d`, `WS2b` | M for `W6`, `W8`, `W28`, `W31`, `W37`; H penetration suite from an `admin` virtual cluster refuses every `A1`–`A8` bypass (`W5`, `W12`, `W22`, `W25`, `W30`) |
| `WS3b` | Remaining boundary objects: OIDC auth, `ClusterSPIFFEID`, delivery, gateway, `TLSRoute`, `NodePool`, `FlowSchema` | 3 | `WS1c`, `WS2b`, `WS2c`, `WS3a` | M for `W4`, `W6`, `W8`, `W18`–`W20`, `W28`, `W29`, `W31`, `W37`, `W40`; H for `W4`, `W5`, `W9`–`W12`, `W17`, `W22`–`W27`, `W29`, `W30`, `W37` |
| `WS4a` | Rust controller skeleton (`kube`, `k8s-openapi` D11, config, JSON stderr logs, OTel, Lease leader election) | 4 | `WS0b`, `WS1b` | `make pre-ci` and `cargo deny check` green; pure model crate has no `kube`/network deps; clean `SIGTERM` drain |
| `WS4b` | Controller `check` command (`saphyr-parser` D20, schemas, lifecycle, `access`, rings, capacity, `offers`/`reaches`) | 4 | `WS1b`, `WS4a` | C with positive and negative fixtures for every refusal of `W2`, `W15`, `W38`, `W40` across two disjoint vocabularies |
| `WS5` | Controller: delivery access reconciler | 5 | `WS2b`, `WS3b`, `WS4a` | C against local API server (create, renew, remove on sleep/detach); H for `W33` |
| `WS6` | Controller: identity service adapter and virtual SA static-JWKS registration | 6 | `WS2b`, `WS3b`, `WS4a` | C against containerised identity service (own client accepted, foreign Stream refused, rotation, detach cleanup); H for `W16` |
| `WS7` | Controller: lifecycle synced-pod cleanup, detached-prune verification and virtual `workspace-members` RBAC | 7 | `WS2b`, `WS3a`, `WS3b`, `WS4a` | C and H for `W8`, `W15`, `W33`, `W36`, `W37`; zero delete verbs on `Namespace`, `PersistentVolumeClaim` or `PersistentVolume` |
| `WS8a` | Controller: Git webhook listener, PR Gate client (`Gate` kind `code`) and commit statuses | 8 | `WS2b`, `WS4a`, `WS4b`, K2, K6, K7 | C against real kernel node (HMAC check, fail-closed on kernel outage, works with identity down via SPIFFE mTLS); H for `W35` |
| `WS8b` | Controller: kernel drain, quiesce, resume and `stream-open` (`quiesced == true`) activity check | 8 | `WS4b`, `WS7`, `WS8a`, K4, K5 | C against real kernel node and H for `W34` (blocks sleep until `quiesced == true` and zero open runs/holds/timers) |
| `WS8c` | Controller: hourly host usage metering under `betrieb/<stream>` by UTC-hour key | 8 | `WS4a`, `WS8a`, K3 | C against real kernel node (idempotent retry, application-Task exclusion, outage backfill) and H for `W14` |
| `WS9` | Snapshots and restore for `admin` Streams: mechanism selection, schedule, consistent `PreSync` hook and drill | 9 | `WS3b`, `WS7` | mechanism passes D8; M for `access: admin` scoping; H for `W39` and `U16` with restore under active writes and failing-hook block |
| `WS10a` | Full throwaway-host probe: whole matrix, `U12`/`U15`–`U18` and Zentrale outage drill (`W41`) | 10 | `WS3a`, `WS3b`, `WS5`–`WS9` | recorded green report for `W4`–`W41` and `U12`, `U15`–`U18` on throwaway host; throwaway host torn down with zero leaked resources |
| `WS10b` | Load ceilings (`U14`), operational alarms (`W42`) and AWS cost-attribution bill readback (`U13`, `W13`) | 10 | `WS10a` | empirical curves for all six §10.5 metrics; all six `W42` alarms proven; bill tags reconciled; `SPEC.md` updated with measured values |

### 14.1 Facts to try

Early probe: U1 the open-source control plane starts at the pinned version and image digests with `telemetry.enabled: false`, the layer's values and no licence; U2 the chart accepts zero control-plane replicas, and the time a wake takes; U3 synced host pods carry the syncer's label `vcluster.loft.sh/managed-by` with the virtual cluster's name (`MarkerLabel` in vCluster 0.38.0 `pkg/util/translate/types.go`), the control-plane pod does not, and a tenant cannot set, change or remove it; U4 the virtual cluster's public signing keys can be read from the host namespace; U5 the identity service accepts a virtual service-account token carrying the Stream's unique `--service-account-issuer` (`https://sa.<name>.<entry.domain>`) as client assertion against a static key set and refuses cross-Stream assertions; U6 the exported access of a virtual cluster serves delivery and the controller; U7 the control plane runs under `restricted` (including checking whether `rewriteHosts` conflicts with `restricted`); U8 the host's network plugin enforces the policies as written, including control-plane egress via `host.apiServerEgress` / `host.apiServerCidrs` and denial of the host API server from workload pods, and synced pods hold no host credential; U9 the names of section 5.2 resolve and connect, and with the Corefile without a forward nothing else resolves; U10 the placement options of section 4.4 act on every synced pod as set, and `controlPlane.coredns.embedded: true` with `overwriteConfig` keeps an awake, idle `pool: own` Stream scaled to zero nodes; U11 the ApplicationSet's Matrix yields the parameters `stream` and `installation` and fills both sources' values through `templatePatch`; U19 tenant pods that reach their control plane only on its API port keep working, including virtual DNS and in-cluster clients; U20 a syncer works with exactly the permissions of section 5.6, and volume claims that name host storage classes bind; U21 the gateway knows a Stream by its SPIFFE identity or fail-closed source identity, rejecting header spoofing, `NET_RAW` spoofing and stale pod-IP reuse; U22 the control plane's API is reachable through the `TLSRoute` with passthrough and OIDC token preserved; U23 a synced workload pod mounts the host `csi.spiffe.io` ephemeral volume and fetches `spiffe://<core.trustDomain>/stream/<name>`, while the control-plane pod does not receive a Stream SVID and rule A8 refuses any other CSI driver; U24 the controller authenticates to `git.apiUrl` with a token of the identity service (no static personal access token) to publish `<git.statusContext>/check` and `<git.statusContext>/gate` commit statuses.

Full probe: U12 a control plane that starts while the identity service is down accepts tokens once it returns; U13 the namespace tag, node pool tags and volume tags arrive on the bill as stated; U14 control-plane size and SQLite write latency under load, the delivery controller's load per Stream, and the ceilings of section 10.5; U15 the sandboxed runtime class runs on the host's node types (on AWS, bare metal); U16 a consistent SQLite backup and snapshot of an `admin` control-plane volume — both stopped and taken via the scheduled/`PreSync` method under active API writes — restores to a consistent virtual cluster, also on another host cluster; U17 removing a generated Application without the cascading finalizer, with resources kept, deletes nothing; U18 which virtual Kubernetes versions the pinned vCluster release supports on the host's version.

### 14.2 The controller's Kubernetes client and YAML reader

The controller uses `kube` (the kube-rs project: client and controller runtime) and `saphyr-parser` (strict-YAML declaration parsing in `check`, D20), each pinned with `=` to a release at least seven days old. The gate is the one the REPORT proposes for outside code: not archived, a commit within six months and a release within twelve, at least two people committing in twelve months or an organisation behind it, and at least 1,000 stars (REPORT §8.2). Facts read on 2026-11-23 (and 2026-11-22 in REPORT §1.2 O37 / S64 for `saphyr-parser`) from the GitHub interface, crates.io and the project's site:

| Crate | Last release | Cadence | Maintainers | Licence | Adoption | Gate |
|---|---|---|---|---|---|---|
| `kube` | 5.1.0 of 2026-11-12 | seven releases in 2026, from 3.0.0 in January | the GitHub organisation kube-rs; 22 distinct commit authors in the last three months; "Hosted by CNCF as a Sandbox Project" | Apache-2.0 | 3,869 stars; 95.6 million downloads, 27.9 million in 90 days; listed adopters include linkerd-policy-controller, bottlerocket-update-operator and vector | passes |
| `k8s-openapi` (the API types `kube` requires) | 0.29.0 of 2026-10-28, for Kubernetes 1.33 to 1.37 | five releases since 2025-12-10 | one main author with 31 of 35 commits in twelve months, four others with one each | Apache-2.0 | 446 stars; 97.9 million downloads | fails on stars; accepted by the owner (D11) |
| `saphyr-parser` (strict-YAML reader in `check`) | pinned in `WS4a` (≥ 7 days old) | active; last commit 2026-11-21 (REPORT §1.2 O37) | 70 contributors (REPORT §1.2 O37) | MIT or Apache-2.0 *(checked at pin in `WS4a`)* | 340 stars; passes the YAML test suite (REPORT §1.2 O37, §11.3 item 39) | fails on stars; accepted by the owner (D20, matching REPORT O37) |

Sources: https://github.com/kube-rs/kube/releases, https://crates.io/crates/kube, https://kube.rs/, https://kube.rs/adopters/, https://github.com/Arnavion/k8s-openapi/releases, https://crates.io/crates/k8s-openapi, https://github.com/saphyr-rs/saphyr.

## 15. Not in scope, and not checked

**Not in scope.** Converting the existing platform, its running Factory and its draft for project spaces (D2). Bootstrapping a host cluster and installing its core and Zentrale services. More than one Factory per installation (D10). Cloud credentials for workloads (on AWS, EKS Pod Identity with synced service accounts, whose host names are cut to 52 characters and a hash). Ingress from outside the installation to an application. A self-service interface for workspaces. Waking on connection, and idle detection. Queueing and borrowing between Streams. A Git, delivery or identity instance per Stream, and delivery pulled from inside a Stream. Anything that spans installations. GPU through dynamic resource allocation. Any paid, proprietary, source-available or licence-server-gated edition, private nodes and the vendor's sleep mode.

**Not checked.**
- Nothing was run: no chart render, no cluster, no cloud call. Every statement about what vCluster, Argo CD, Keycloak, the network plugin or the cloud bill does on a host is from documentation, source or inference and carries a U id.
- vCluster was read in the source of release 0.38.0 (`config/config.go` for licence tags, the chart's RBAC and entry templates, the service sync, the pod syncer, the DNS and the label constants); 0.38.0 (released 2026-11-17) qualifies under the seven-day rule from 2026-11-24 (`0.37.7` prior), and the harness tries the same facts on whichever release part 1 pins.
- Argo CD's Matrix generator is documented with one child consuming the other's parameters and with `pathParamPrefix` for two Git children; the exact shape of file content as Go template parameters is U11.
- The first review's statement that tenant pods must be denied the control-plane pod entirely is narrowed to the API port (U19), because virtual DNS and in-cluster clients of a virtual cluster reach its API server.
- The first review's numbers on the delivery controller (saturation at about 20 to 30 active Streams) and on the host (about 50 to 100 active Streams) are its estimates and were not measured.
- The registry product, the snapshot mechanism and the gateway product are not chosen.
- The kernel was read in REPORT §1, §2.2 to §2.4, §3.1 to §3.7, §3.9.5, §5, §6.4 and §8.1 to §8.4, and in its source for the client-edge validation, `Begin`, `Gate`, `verbrauch_saldo` and `VerbrauchGemeldetV1` facts cited here. The crate facts of section 14.2 were read once and not by a second reader.
