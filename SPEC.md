# The workspace layer: specification

Version 1 of 2026-11-23. Nothing is built. Open decisions for the owner are in section 3.2.

**Marks.** *(Vorschlag)* marks a value or a form without a source; it is the starting value until a measurement or the owner replaces it. *(unverified)* marks a fact about a product that comes from its documentation, its code or an inference and was not tried; each such fact carries an id `U1` to `U22`, and the probe (section 13, part 9) tries every one. "REPORT §x" is a section of `REPORT.md` in the kernel repository; what this text says the kernel does rests on the section cited.

**Sources.** The owner's decisions of 2026-11-23 (section 3.1); the research "Workspaces: a Stream is a virtual cluster, the Factory is a grouping" of 2026-11-23; an independent review of that research with twelve findings, all of which this text accepts; the compute decision of 2026-11-23; the kernel's REPORT. None of them is in this repository.

## 1. What the layer is

The workspace layer gives each team's area of work its own Kubernetes API on a shared host cluster, inside a boundary the team cannot change.

1. One area of work, a Stream, is one virtual cluster of the open-source vCluster edition in one namespace of the host cluster.
2. For each Stream the layer writes that namespace, the virtual control plane, a boundary on the host (quota, network, pod security, node placement, admission), an identity registration, a delivery registration and a way in.
3. Its only inputs are files in Git with a schema: one per Stream, one per Factory and one for the installation.
4. A delivery service renders them through one chart; one small controller in Rust does what a chart cannot do: it checks the files at a pull request, registers identities, hands access to delivery, removes pods when a Stream sleeps, and talks to the kernel.
5. A Stream installs whatever applications it wants. An application may use the kernel (the Rust kernel of the kernel repository: journal, Gate, Task budget, authority) and need not.
6. Nothing on the layer's paths needs a model.

What it is not: no platform for agents, capabilities or knowledge, which are applications in Streams; no scheduler and no budget, because the host places and the kernel holds the entitlement; no self-service portal; nothing that spans host clusters; no boundary between tenants that do not trust each other, which is a second installation; and not the conversion of the existing platform.

## 2. Terms

- **Host cluster.** The Kubernetes cluster whose nodes run every pod of an installation.
- **Installation.** One deployment of this layer on one host cluster, with its core, its Zentrale services and one installation configuration. Hard separation is a second installation, and nothing spans installations until a need is shown (D3).
- **Virtual cluster.** A Kubernetes API server with its own state that runs as pods in one host namespace. Its syncer copies the pods, services and volume claims created inside it to the host, where the host scheduler places them. In this layer it is always the open-source edition of vCluster.
- **Stream.** A team's unit of work and of runtime: exactly one virtual cluster in exactly one host namespace of one installation, declared in one file.
- **Workspace.** The objects the layer writes on the host for one Stream (section 4.5). "Stream" names the unit; "workspace" names what the layer builds for it.
- **Factory.** An organisational grouping of Streams: a file that carries shared responsibility, caps and reporting. It is no runtime object and owns no cluster, namespace or workload (D1).
- **Task.** The smallest unit of work; every pod, model call, commit and span carries its id (REPORT §3.6, Invariant 1). An application that uses the kernel creates Tasks there. Every Stream also has a standing Task `betrieb`, which carries what no other Task names.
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
- **D6** (owner, 2026-11-23). The shared services of an installation form two sets, the core, which is not replaceable and works while the other set is down, and the Zentrale services, each behind a stated contract and replaceable; whatever knows agents, capabilities, knowledge stores or judges is an application in a Stream of the grouping that the others reach over an allowed network path.
- **D7** (owner, 2026-11-23). The Zentrale is not itself a virtual cluster, because a virtual cluster needs identity and delivery to exist first.
- **D8** (owner, 2026-11-23). Only maintained open-source parts are used, with no commercial platform edition and no licence-gated feature, and an existing maintained solution comes before an own design.
- **D9** (owner, 2026-11-23). Declarative first: code exists only for what a chart cannot do, and that code is one small controller in Rust that uses the kernel's client.

Two points of the research follow from D1 and need no decision of their own: there is no Factory object on the host, and a Stream that does not use the kernel is allowed. Two others are outside this specification by D2: the treatment of the existing platform's running Factory and of its draft for project spaces.

### 3.2 Open, for the owner

- **O1. The sorting of the five former shared namespace groups.** This is the coordinator's proposal and needs the owner's confirmation. The groups of the existing design were `gateways`, `stellwerk`, `betrieb`, `kontext` and `pruefung`. **Recommendation:** sort them by part, as follows.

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

- **O2. One kernel deployment per Factory, or one that serves several.** The kernel node today loads one Gate bundle, one set of authority declarations, one installed set and one edge issuer (review finding 6, read in the kernel node's code), and the REPORT keeps one journal for the whole of what it calls a Cell, which is an installation here (REPORT §1.1, §8.3). **Recommendation:** one kernel deployment per installation that serves several Factories, which keeps one journal per installation as the REPORT intends and needs requirement K1. The alternative, one deployment per Factory, needs no kernel change but gives one journal per Factory and one set of nodes each.
- **O3. Is the Factory's name part of a Stream's identity?** The kernel's chain names of the first deployment carry the Factory (REPORT §3.2), and so do identity group paths. **Recommendation:** yes; the field `factory` of a Stream changes only through the migration of section 10.4, and a Stream's name is unique within its installation.
- **O4. May the members of a Stream be administrators inside their virtual cluster?** The existing platform's rule is that people are read-only on the Kubernetes API and change it through GitOps. **Recommendation:** a field `access` per Stream with `gitops` as the default and `admin` where a team needs a cluster of its own; for both, network policies written inside are not synced (section 5.2).
- **O5. A pod without a Task label.** **Recommendation:** in a Stream that does not use the kernel, and for the pods the layer itself writes, such a pod counts under the Stream's standing Task `betrieb`; in a Stream that uses the kernel, host admission refuses it (rule A5), so that a missing Task id is never hidden there.
- **O6. Node classes as two axes.** **Recommendation:** a pool axis (`shared` or `own`, an own node pool per Stream through the host's node autoscaler) and a runtime axis (`default` or `sandboxed`), both enforced by host admission (section 5.4). Private nodes are licence-gated and excluded by D8.
- **O7. Break-glass on the host cluster.** **Recommendation:** an administrator role on the host cluster that nobody holds standing, granted per incident on the owner's word, each use recorded at the incident's issue and written back into the declarations afterwards (section 10.2).
- **O8. Where the kernel's witness runs.** The REPORT has signed checkpoints cosigned by a witness at the Zentrale (REPORT §1.2, O11); here the Zentrale belongs to one installation (D3). **Recommendation:** run the witness as a fifth service of the installation's Zentrale set, behind its own contract, until a second installation gives a reason to move it out; the witness then shares the host cluster with the kernel it witnesses.
- **O9. The type crate under the controller's Kubernetes client.** `kube` passes the maintenance gate; `k8s-openapi`, which `kube` requires, has 446 stars and fails the threshold of 1,000 (section 13.1). **Recommendation:** accept it as part of `kube`, as the owner accepted `cel-rust` below the threshold for the kernel (REPORT §4.3). The alternative is a controller in Go on `client-go` and `controller-runtime`, which D9 excludes.

## 4. The model

### 4.1 Files

The declaration repository of an installation holds `installation.yaml`, `factories/<factory>.yaml`, `streams/<stream>.yaml` and `tombstones.yaml` *(Vorschlag)*. Each file carries `schema: workspaces/v1` *(Vorschlag)* and is checked against its JSON Schema. A file's name equals its `name` field, so two Streams of one installation cannot share a name. `tombstones.yaml` lists every Stream name that was ever deleted; it only grows.

### 4.2 The installation configuration

| Field | Type | Content |
|---|---|---|
| `name` | DNS label | the installation's name |
| `identity` | `{issuer: URL, groupClaim: string, groupScheme: string}` | the identity service; `groupScheme` builds group paths from Factory, Stream and role, e.g. `/{factory}/{stream}/{role}` *(Vorschlag)* |
| `git` | `{declarationRepo: URL}` | the declaration repository |
| `delivery` | `{namespace: string, catalogSources: [URL]}` | the delivery service's namespace and the read-only sources every Stream may use, such as a shared application package |
| `registry` | `{url: URL}` | the registry |
| `core` | `{kernel: URL, gateway: {service: string, ports: [first, last]}, telemetry: URL, trustDomain: string}` | the core endpoints; one gateway port per Stream is taken from the range |
| `entry` | `{domain: string}` | the domain under which control planes are reached |
| `rings` | list of `{ring: int, chartVersion: string, imageDigest: string, kubernetesVersion: string}` | pinned versions per ring (section 10.3) |
| `sizes` | map of class name to `{controlPlane: {cpu, memory, storage}, workloads: {cpu, memory, storage, ephemeralStorage, pods, claims}}` | quotas per size class |
| `pools` | `{controlPlane: {nodeSelector}, shared: {nodeSelector}, own: {provisioner: karpenter, nodeClass: string}}` | the pool that runs every control plane and no workload, the shared pool, and how an own pool is made; Karpenter is the only provisioner of version 1 *(Vorschlag)* |
| `runtimes` | `{allowed: [string], sandboxed: string}` | runtime classes pods may use and the sandboxed one (Kata *(Vorschlag)*) |
| `dataClasses` | ordered list of class names | the kernel's classes (REPORT §3.9.5) |
| `hostedModelClearance` | a class name | the highest class a hosted model may receive: `normal` (owner's decision of 2026-11-22, REPORT §3.9.5) |
| `snapshots` | `{everyHours: int, keep: int}` | control-plane snapshots of `admin` Streams: 24 and 7 *(Vorschlag)* |
| `labelPrefix` | DNS name | prefix of the layer's labels: `workspace.example.org` *(Vorschlag)* |

First size classes *(Vorschlag; to be replaced by the probe's measurement, U14)*:

| Class | Control plane (requests) | Workloads (requests) | Storage | Ephemeral storage | Pods |
|---|---|---|---|---|---|
| `small` | 0.5 CPU, 1 GiB, 5 GiB volume | 2 CPU, 4 GiB | 20 GiB | 10 GiB | 30 |
| `medium` | 1 CPU, 2 GiB, 5 GiB volume | 8 CPU, 16 GiB | 100 GiB | 40 GiB | 100 |
| `large` | 1 CPU, 2 GiB, 10 GiB volume | 32 CPU, 64 GiB | 500 GiB | 160 GiB | 300 |

The control-plane values lie between the existing platform's test clusters (0.3 CPU and 576 MiB, unmeasured) and the review's estimate for an active Stream (0.5 to 1 CPU and 1 to 2 GiB); neither was measured.

### 4.3 The Factory declaration

| Field | Type | Content |
|---|---|---|
| `name` | DNS label, 1 to 30 characters *(Vorschlag)* | the grouping's name; it enters group paths and the kernel's chain names (O3) |
| `modelTokensPerDay` | integer ≥ 0 | the Factory's day cap at the gateway, shared by its Streams |
| `capacity` | `{cpu, memory}` | the cap on the sum of its Streams' workload quotas, checked at the pull request |

A Factory file lists no Streams: membership is the `factory` field of each Stream, so it has one source *(Vorschlag)*. Its leadership roles are identity groups built by `groupScheme`; no person is named in any declaration. Its effective mode is a fact of the kernel's journal, the strictest of the declared mode and a detected outage (REPORT §3.6), and is no field here.

### 4.4 The Stream declaration

| Field | Type and allowed values | Meaning | Class of a change *(Vorschlag)* |
|---|---|---|---|
| `name` | DNS label, 1 to 56 characters (`stream-` and 56 characters fill the 63 of a namespace name) | host namespace `stream-<name>` | never changes |
| `factory` | name of a Factory file | home grouping | 3, migration only (section 10.4) |
| `lifecycle` | `active`, `sleeping`, `detached` | section 4.7 | 1; to `detached` 2 |
| `size` | a class of `sizes` | quotas | 1 |
| `pool` | `shared`, `own` | pool axis (section 5.4) | 2 |
| `runtime` | `default`, `sandboxed` | runtime axis (section 5.4) | 2 |
| `access` | `gitops`, `admin` | role of members inside (O4) | 2 |
| `usesKernel` | boolean | path to the kernel, rule A5, sleep check | 2 |
| `dataClass` | a class of `dataClasses` | the gateway's clearance check | 2 |
| `modelTokensPerDay` | integer ≥ 0 | the Stream's day cap at the gateway | 1 |
| `delivery` | `{repo: URL, path: string, revision: string}`, optional | the root of the Stream's own delivery | 1 |
| `offers` | list of `{service: DNS label, port: 1..65535}` | ports that other Streams of the same Factory may reach | 1 |
| `reaches` | list of `{stream: name, service: DNS label, port: 1..65535}` | offers of other Streams this Stream uses | 1 |
| `ring` | integer, a ring of `rings` | version ring (section 10.3) | 1 |

Every value of this table except the length of `name` is *(Vorschlag)*. The classes are rule content of the installation's Gate bundle, which the kernel loads (REPORT §3.1, universal rule 2); the layer holds no class in its code. A path between two Streams exists only when one `reaches` what the other `offers`, and only within one Factory *(Vorschlag)*. An example with invented names:

```yaml
schema: workspaces/v1
name: lagerplanung
factory: nordwerk
lifecycle: active
size: small
pool: shared
runtime: default
access: gitops
usesKernel: true
dataClass: normal
modelTokensPerDay: 2000000
delivery: {repo: "https://git.example.org/nordwerk/lagerplanung.git", path: deploy, revision: main}
offers: [{service: lager-api, port: 8080}]
reaches: []
ring: 1
```

### 4.5 What a Stream is rendered into

An ApplicationSet of the delivery service generates one Application per Stream file. It renders the workspace chart with the Stream file and the installation configuration as values. The chart writes:

1. **The namespace** `stream-<name>`, labelled with the Stream, its Factory, its pool, its runtime and `usesKernel`, with the Pod Security labels of section 5.3, and marked so that delivery never prunes or deletes it (`Prune=false,Delete=false`).
2. **The virtual control plane**: the vCluster chart of the Stream's ring with the open-source image by digest (U1); a StatefulSet with one replica while `active` and none otherwise (U2); its state in embedded SQLite on one volume, as the existing platform runs it; syncing pods, services, volume claims and what pods mount; never syncing network policies; priority class `workspace-control-plane`; placed on the control-plane pool. The chart's `policies` block is not used, so every host boundary object has the workspace chart as its one writer.
3. **The boundary** (section 5): two ResourceQuotas, a LimitRange, the NetworkPolicies, a FlowSchema, and for `pool: own` one node pool.
4. **The identity configuration**: the virtual API server's authentication configuration, which trusts the identity issuer and reads its group claim; the bindings of the Stream's member groups to `cluster-admin` (`admin`) or `view` (`gitops`) inside the virtual cluster, created at start (U11); a SPIFFE ID template for the namespace (section 5.7).
5. **The delivery registration**: one project for the Stream in the delivery namespace and, while `active` and with `delivery` set, one root Application into the virtual cluster, without the finalizer that cascades a deletion into the target (U17).
6. **The gateway settings**: one listener port for the Stream with its day cap, its Factory's day cap and its data class (section 6; U21).
7. **The entry**: the control plane's API under `<name>.<entry.domain>` through the installation's entry point *(Vorschlag; U22)*.

The controller writes what a chart cannot: the delivery service's credential for the virtual cluster, the issuer registration in the identity service and the removal of host pods when a Stream sleeps (section 13). The installation chart writes the objects that serve all Streams: the admission policies (section 5.5), the two priority classes, the API priority level of the syncers and the ApplicationSet.

### 4.6 What the tenant can and cannot change

**Can.** Everything inside its virtual cluster that its role allows: namespaces, custom resources, workloads, role bindings, services of type `ClusterIP`, volume claims within quota, and network policies, which stay inside because they are never synced. With `access: admin` members are cluster administrators of the virtual cluster; with `gitops` they read, and the root Application writes.

**Can propose.** Any field of its declaration, by pull request; the Gate decides by class.

**Cannot.** Anything on the host: quota, limit range, host network policies, Pod Security level, pool, runtime class, admission rules, control-plane version and configuration, identity and delivery registration, gateway caps, the namespace. What a tenant creates inside reaches the host only as a synced pod, service or volume claim, which host admission and quota judge.

### 4.7 Lifecycle

| | `active` | `sleeping` | `detached` |
|---|---|---|---|
| Control-plane replicas | 1 | 0 | 0 |
| Workload pods on the host | as the Stream runs them | none; the controller removes them | none |
| Nodes of an own pool | as needed | none; the autoscaler removes empty nodes | none |
| Identity registration | yes | yes, so that waking is quick | removed |
| Delivery credential and root Application | yes and yes | credential marked sleeping, no root Application | both removed |
| Gateway listener | yes | yes | removed |
| Namespace, boundary, volumes, services, virtual state | kept | kept | kept |

Transitions, each a change of the Stream file that merges only after an open Gate result:

- A new file creates the Stream in `active`.
- `active` to `sleeping` and `active` to `detached`: for a Stream with `usesKernel`, the controller first has the kernel quiesce the Stream and then asks whether it has an open run, hold or timer (requirements K4, K5); if it has one, or the kernel cannot answer, the Gate check fails.
- `sleeping` to `active` wakes the Stream; `sleeping` to `detached` detaches it; `detached` to `active` attaches it again.
- Deletion is no state. It starts from `detached`: one pull request removes the Stream file and adds the name to `tombstones.yaml`, Class 3 *(Vorschlag)*, with the owner's go. Delivery then removes the Application and keeps the namespace; an administrator sets the deletion label and deletes the namespace and the retained volumes by the documented commands of the runbook (rule A6). The name is never used again in this installation.
- `check` refuses any other change of `lifecycle` and the removal of a file whose Stream is not `detached` at the merge base.

Going to sleep: delivery renders zero replicas (U2) and drops the root Application; the controller waits until no control-plane pod runs, then deletes the host pods that carry the syncer's label for this virtual cluster (U3); the autoscaler then empties an own pool. Without that deletion the synced pods would run on, orphaned, because a scaled-down control plane does not stop them. Waking: delivery renders one replica, and the syncer recreates the pods from the virtual state. A pod inside that no controller owned is gone after a sleep, so state belongs in volumes or outside. A Stream wakes by its declaration only, never on connection.

## 5. The boundary

Everything in this section is written on the host by the workspace chart or the installation chart, and nothing of it can be changed or weakened from inside a workspace (W7).

### 5.1 Quota

Two ResourceQuotas split the namespace. One is scoped to the priority class `workspace-control-plane` and holds the control plane's size; the other is scoped to every other priority class and holds the workloads. So a full workload quota cannot keep the control plane from restarting or upgrading, and rule A3 keeps workloads off the control plane's class. The workload quota counts CPU and memory requests and limits, `requests.storage`, `persistentvolumeclaims`, `requests.ephemeral-storage`, `limits.ephemeral-storage` and `pods`, and sets `services.loadbalancers` and `services.nodeports` to 0. A LimitRange gives defaults, so a pod without requests still counts. Values come from the size class. Queueing and borrowing between Streams are not provided; quota is the hard cap until they are needed.

### 5.2 Network

A NetworkPolicy denies all ingress and egress of every pod in the namespace; further policies allow these paths and no others:

| From | To | When |
|---|---|---|
| any pod of the Stream | any other pod of the same Stream | always |
| workload pods | their own control plane, on its API port only (U19) | always |
| the Stream's DNS pod | the host's DNS | always |
| workload pods | the gateway, on the Stream's listener port only | always |
| workload pods | telemetry (OTLP), the identity service's token endpoint, Git over HTTPS, the registry | always *(Vorschlag)* |
| workload pods | the kernel's Client API | `usesKernel: true` |
| workload pods | an offered port of another Stream of the same Factory | the one `reaches`, the other `offers` (U9) |
| the control plane | the host API server | always |
| the delivery service and the entry point | the control plane's API port | always |

A policy tells control plane and workload pods apart by the label the syncer sets (U3), never by a label a tenant can set. Denied in particular: the host API server from workload pods (U8); binding adapters and the gateway's credential routes (REPORT §5.2); every other Stream except a declared offer; everything outside the installation except through the gateway. Network policies written inside a virtual cluster are never synced to the host, for every Stream: host policies add up, so any chart a Stream installs could carry an allow rule that opens what the host closed. The price is that a Stream cannot segment traffic inside itself.

### 5.3 Pod security

The namespace enforces the Pod Security level `restricted` *(Vorschlag)*, or `baseline` if the control plane cannot run under `restricted` (U7). The level holds for control plane and workloads alike.

### 5.4 Node classes: two axes

**Pool.** `shared` runs the Stream on the installation's common pool and separates nothing on the node. `own` gives the Stream a node pool of its own, with a taint and a label naming the Stream; the virtual cluster's values set the matching node selector and toleration on every synced pod (U10), and rule A1 enforces both sides. An own pool scales to zero when it is empty. Every control plane runs on the installation's control-plane pool, which takes no workload pod (rule A1): an own pool can then be empty while its Stream is awake and idle, and no tenant's pod shares a node with a control plane's state and keys. The price is at least one node for control planes in every installation.

**Runtime.** `default` lets a pod choose any runtime class of `runtimes.allowed`, including the sandboxed one, so a Stream can mix ordinary pods and micro-VM sandboxes for foreign code. `sandboxed` runs every workload pod under the sandboxed runtime class (U15), set by the virtual cluster's values and enforced by rule A2.

The axes combine freely. A node selector is a placement mechanism and not a security boundary; host admission makes it one. Even on an own pool the Stream shares the host's network, the control-plane pool and the core with others, so tenants that must share nothing run in a second installation (D3). Shared nodes also leave interference: disk and network load, connection tracking, image pulls and ephemeral storage that evict neighbours, and process ids. The quota on ephemeral storage, a per-pod process limit on the host's nodes (a prerequisite of the host, not an object of this layer) and an own pool reduce it. GPU workloads use device-plugin resources only, because syncing dynamic resource claims is licence-gated.

### 5.5 Admission rules on the host

The installation chart writes ValidatingAdmissionPolicies in CEL, which Kubernetes evaluates itself without a webhook. They apply to namespaces that carry the Stream label and read their parameters from the namespace's labels:

- **A1 Placement, both sides.** A pod in a Stream with `pool: own` selects its pool and tolerates its taint. No pod with the syncer label tolerates another Stream's pool taint or the control-plane pool's taint, also not through a toleration with `operator: Exists` and no key, selects another Stream's pool or the control-plane pool, or sets `spec.nodeName`.
- **A2 Runtime.** In a Stream with `runtime: sandboxed` every pod with the syncer label uses the sandboxed runtime class; in every Stream a pod uses only a class of `runtimes.allowed`.
- **A3 Control-plane class.** A pod with the syncer label does not use the priority class `workspace-control-plane`.
- **A4 Services.** No `externalIPs`, no type `ExternalName`, `LoadBalancer` or `NodePort`.
- **A5 Task label** (under O5). In a Stream with `usesKernel: true` a pod with the syncer label carries the Task label.
- **A6 Namespace guard.** Deleting a namespace with the Stream label is refused unless the namespace carries the deletion label `<labelPrefix>/deletion-approved`, which an administrator sets only in the deletion step of section 4.7.

### 5.6 Protection of the host API server

Workload pods cannot reach the host API server (section 5.2) and hold no credential for it (U8). Each syncer's host permissions are confined to its namespace, except reading nodes for the node selector (U20). API Priority and Fairness gives all syncers one shared priority level, with one FlowSchema per Stream that matches its syncer's service account and distinguishes flows by user, so one Stream's churn queues behind its own requests *(Vorschlag; shares and queue lengths from the probe)*.

### 5.7 Identity per Stream

**People.** The virtual API server trusts the identity service's issuer through its structured authentication configuration and maps the Stream's groups to roles inside (section 4.5). There are no local accounts.

**Workloads at the identity service.** A workload presents its virtual service-account token as a client assertion (RFC 7523). The controller registers the Stream's service-account issuer with the identity service as a static key set, read from the host namespace (U4, U5), so the identity service needs no network path to the virtual API server and the registration holds while the Stream sleeps. The issuer is bound to that Stream's clients only, so a Stream's administrator cannot assert as a client of another Stream. No static client secret exists.

**Workloads inside the installation.** The trust root issues one SPIFFE identity per Stream, `spiffe://<trustDomain>/stream/<name>` *(Vorschlag)*, only to pods in the Stream's namespace that carry the syncer label, never to the control plane. Identities per workload inside a Stream are not offered: an administrator inside can name service accounts freely, and their host names are cut at 63 characters.

**Cloud credentials** for a workload are not provided by this layer (section 14).

## 6. A Stream without the kernel and with it

| | Without the kernel | With the kernel |
|---|---|---|
| People | login with a token of the identity service; groups map to roles inside | the same token is the edge token of the kernel's Client API (REPORT §5.4) |
| Workloads | service-account token as client assertion; SPIFFE identity per Stream | the same; inside the trust domain every call to the kernel is checked live against the authority relation (REPORT §5.4) |
| Task | the standing Task `betrieb` for every pod | a Task per piece of work; `Begin` refuses a run without one (REPORT §3.3) |
| Limit | capacity: quota and the node pool; tokens: the gateway's day caps | in addition the entitlement: the Task budget, reserved before a metered step and handed to the gateway as the step's grant (D5) |
| Model calls | through the gateway only, under day caps and data class | the same, plus the grant per step |
| Effects on enterprise systems | none: no path to a binding adapter | only through the Gate and a binding adapter that verifies the Gate's receipt and admits the kernel alone (REPORT §5.2) |
| Gate and evidence | none for what runs inside; only the Stream's declaration changes pass the Gate | every effect passes the Gate and leaves a signed record (REPORT §3.3) |
| Questions to people | none | `Ask` opens a Hold, a question a run waits on until a person with the named role answers (REPORT §3.3) |
| Cost | per Stream from host sources (section 9) | in addition per Task and step as usage records (REPORT §3.2, §3.3) |
| Stop | sleep or detach by declaration | in addition `Stop` of a run or of the Factory (REPORT §3.3) |
| Sleep | by declaration | by declaration, after quiesce and with no open run, hold or timer |

**What the gateway enforces for every Stream.** (1) The Stream's and its Factory's day caps in tokens, counted at the Stream's listener; a call over a cap is refused. (2) The data class: a route to a hosted model is refused for a Stream whose `dataClass` is above `hostedModelClearance`, which is `normal` (owner's decision of 2026-11-22: nothing classed `vertraulich` or higher goes to a hosted model, REPORT §3.9.5). (3) The separation of routes: the routes where credentials are set for binding adapters are not reachable from any Stream's listener (REPORT §2.2, §8.1). For a Stream that uses the kernel the gateway also enforces the grant of each step (D5).

What follows: a Stream that does not use the kernel can compute within its quota and call a model within its caps and its data class; it cannot cause an effect on an enterprise system, and it cannot send data above a sink's clearance through the gateway. It has no live cap on money: capacity over time and tokens per day bound it, and an alarm of the cost ledger is no hard limit.

## 7. The contracts of the Zentrale services

Replacing a Zentrale service changes the installation configuration and the objects the layer renders, which re-renders every workspace and restarts a control plane whose configuration changed. It changes neither the declaration schema nor the model of this layer. An application that binds itself to a product's particulars, such as the issuer string of one identity product, follows the replacement; an application that uses only the contract below does not. Machine-checkable shapes of each contract are written in part 1 as JSON Schemas beside the declaration schemas.

### 7.1 Identity

**Requires.** OIDC discovery and key sets; tokens for people whose group claim carries the paths of `groupScheme`; a token endpoint that accepts a JWT client assertion (RFC 7523) from an issuer registered with a static key set and bound to named clients; an administrative interface through which the controller registers, rotates and removes an issuer's key set and its clients. The product of the existing platform, Keycloak, supports client authentication with Kubernetes service-account tokens since 26.6; with the key set of a virtual cluster it was never tried (U5). Who is a member of a Stream's groups, and until when, is kept in the identity service; the kernel's own memberships with their validity window (REPORT §1.2, O27) are kernel declarations, and keeping the two in step is not this layer's task.

**Replacing changes** the issuer and claim mapping in every virtual API server's authentication configuration, the controller's registration adapter and the kernel's edge configuration (REPORT §5.4). Not every OIDC product accepts client assertions from a registered external issuer; a product that does not cannot replace this one without losing the workload path.

**Does not change** the declarations, the boundary or the SPIFFE path, which belongs to the core.

### 7.2 Git

**Requires.** A remote over HTTPS with login through the identity service; the declaration repository; webhooks on push and pull request to the controller; a commit status interface and branch protection that makes the Gate status required before a merge; repositories for Streams' delivery roots, which their teams own. The facts the kernel's Gate reads for a declaration change come from Git (requirement K6).

**Replacing changes** repository URLs, which are values in declarations, the webhook adapter of the controller and the kernel's fact provider. **Does not change** the schema, the chart or the boundary.

### 7.3 Delivery

**Requires.** Syncing Git sources into a target cluster through a credential that the controller writes and rotates; one project per Stream that admits only that Stream's sources and the installation's `catalogSources`, and only that Stream's virtual cluster as destination; a generator that makes one Application per file; keeping resources when a generated Application is removed; per-object marks that forbid pruning and deletion; generated Applications without cascading deletion into the target. The product of the existing platform is Argo CD: one instance per installation by default, with one project per Stream. One application controller watches every registered virtual cluster, so the number of active Streams per installation has a ceiling that the probe measures (U14). An instance per Stream, or delivery pulled from inside a Stream, waits until a tenant must administer its own.

**Replacing changes** the ApplicationSet, the project rendering and the controller's credential job. **Does not change** the chart's objects or the declarations.

### 7.4 Registry

**Requires.** The OCI distribution interface; pulls by the host's nodes by digest; the layer's and the core's images mirrored and pinned by digest. A Stream's private images are not separated from other Streams in version 1: the registry is readable by every node of the installation *(Vorschlag; known limit)*. The product is chosen in part 1 through the maintenance gate.

**Replacing changes** image references in the installation configuration. **Does not change** anything else.

## 8. The kernel boundary

### 8.1 What the layer calls

| Call | When | Source |
|---|---|---|
| `Gate` with a change of kind `code` | on every pull request against the declaration repository; the controller is a pull-request gate client | REPORT §3.3: `Gate` for the kind `code` is in the Client API, a pull-request gate client calls it |
| usage under a Stream's standing Task | every hour *(Vorschlag)* | new: K3 |
| quiesce of a Stream, then its open runs, holds and timers | before sleeping, detaching and moving a Stream that uses the kernel | new: K4, K5 |

The layer calls nothing else: no `Begin`, no `SetMode`, no `Stop`, and no run step, which no client reaches (REPORT §3.3).

### 8.2 Factory and Stream are names to the kernel

The kernel names a Factory and a Stream only as strings: `RunId { factory, stream, capability, run }`, and `SetMode` and `Stop` take a Factory (REPORT §3.2, §3.3). It treats a chain name as an opaque key, and the scheme of chain names is a declaration of the layer that owns the content (REPORT §3.2, decided by the owner on 2026-11-22). The scheme of the first deployment puts the Factory in chain names (`evidenz/<factory>`, `verbrauch/<factory>/<task>`), which is why moving a Stream to another Factory leaves its old chains under the old name (section 10.4). The `Stream` kind that the kernel loads by digest (REPORT §3.2) is a declaration of the kernel and not this layer's file; the layer writes no kernel declaration. The kernel holds no Kubernetes client and runs as an ordinary workload in no workspace (REPORT §2.4, §3.7, §8.1). Compute is no kernel object (D5).

### 8.3 What the kernel has to offer that it does not offer today

These are requirements on the kernel; none of them is built.

- **K1** (under O2). One kernel deployment loads the Gate bundle, the authority declarations, the installed set and the edge issuer per Factory, and refuses a call whose Stream does not belong to the call's Factory.
- **K2.** The Client API admits a workload of the installation by its SPIFFE identity, so that one core service can call the kernel while the identity service is down; the REPORT names an OIDC edge token for the Client API (REPORT §5.4).
- **K3.** A Client API call appends usage of declared kinds for a Task from outside a run, idempotent by key; today `Meter` is a run step that no client reaches (REPORT §3.3). This layer is the first user of such a call.
- **K4.** A Client API query returns the open runs, holds and timers of one Stream.
- **K5.** A Stream can be quiesced: the kernel refuses `Begin` for that Stream until the quiesce is lifted, through a change that passes the Gate, so no run begins between the answer of K4 and the sleep.
- **K6.** The fact provider for the kind `code` exists: the kernel reads the facts of a declaration change (approvals, signatures, the result of `check`) from Git and never runs a rule on a fact the caller only claims. The REPORT leaves this port open (REPORT §3.5, fact readers).
- **K7.** A Rust client of the Client API exists outside the kernel crates for the controller to use. The Client API's transport is a set of routes with an OpenAPI description (REPORT §3.3), and the existing factory's client is written in Go (REPORT §6.4).

The usage kinds for host resources, each Stream's standing Task and the Gate rules and classes for declaration changes are declarations of the installation, not kernel code (REPORT §3.1).

## 9. Cost

| What | Host source | Attributed to | Needs the workload |
|---|---|---|---|
| CPU and memory of pods, control plane included | on AWS, split cost allocation data with the namespace tag `aws:eks:namespace`; live, the telemetry collector per namespace | Stream through the namespace, Factory through the declaration | no |
| Nodes of an own pool, idle capacity included | the node pool's tag on its instances (U13) | Stream | no |
| Volumes: control plane and workload claims | tags the storage driver writes on each volume (U13) | Stream through the namespace | no |
| Model tokens | gateway usage per listener; for a kernel Stream also usage records per Task and step | Stream; Task | no |
| Pods per Task inside a Stream | the pod's Task label, if the workload sets it | Task | yes, optional |

The binding total is the cloud provider's bill, and usage records are the key of the split (REPORT §11.3 item 43, the owner's decision). Every hour *(Vorschlag)* the controller reports each Stream's measured CPU, memory and storage as usage under the Stream's standing Task (K3); no price enters the kernel.

**Not covered.** Idle capacity of the shared pool; network transfer (NAT, between zones, out of the installation); cloud resources an application creates for itself; the core, the Zentrale services and the host cluster's fixed fees, which count for the installation as a whole; and on a host outside AWS everything except the telemetry estimate. The namespace tag arrives on the bill about a day later.

## 10. Operations

### 10.1 Failure and restore of a workspace's state

A workspace's state is the virtual API state in SQLite on one zonal volume behind one replica, the workload volumes and the files in Git. A Stream with `access: gitops` rebuilds its virtual state from Git through delivery after a loss. A Stream with `access: admin` holds state no file has, so the layer snapshots its control-plane volume every `snapshots.everyHours` and keeps `snapshots.keep` of them. Restore: sleep the Stream, replace the volume from the snapshot, wake it (U16); the loss of a zone is a restore into another zone. Workload volumes are the application's duty; the layer does not snapshot them *(Vorschlag)*. A crashed control plane restarts under its own quota. A namespace deleted by mistake is prevented by rule A6 and by delivery's marks.

### 10.2 When a Zentrale service or the core is down

| Down | Keeps working | Stops |
|---|---|---|
| identity | running workloads, the SPIFFE path, the kernel (K2), sessions until their tokens expire | new logins, new client assertions; a control plane that starts in this time may not accept tokens until identity returns (U12) |
| Git | everything that runs | declaration changes, delivery syncs, and with them sleep and wake |
| delivery | everything that runs | changes of rendered objects |
| registry | running pods | pods whose image is not cached on their node, and with them a wake |
| kernel | every workspace; Streams without the kernel entirely | Gate checks and so every declaration merge; sleep of a kernel Stream; usage reports wait in the controller and are sent later by key |
| gateway | compute inside Streams | model calls, egress and effects |
| trust root | identities issued, until they expire | new identities |
| controller | everything that runs | registrations, credential rotation, usage reports; a Stream sent to sleep keeps its pods until the controller returns, which costs and loses nothing |
| telemetry, cost ledger | everything | cost data for the gap; the bill still arrives |

An outage stops what cannot be undone, and what can be undone runs on. Break-glass (O7) is an administrator role on the host cluster that nobody holds standing; the owner grants it per incident, every use is recorded at the incident's issue, and whatever it changes is written back into the declarations afterwards, because delivery otherwise undoes it.

### 10.3 Upgrades and version skew

Each Stream's `ring` picks the vCluster chart version, the image digest and the virtual Kubernetes version from `rings`. Ring 0 holds the probe's and other canary Streams *(Vorschlag)*. An upgrade is a pull request on the installation configuration, ring by ring; ring 1 follows ring 0 after seven days without a finding *(Vorschlag)*. An `admin` Stream gets a fresh snapshot before its control plane changes. A control-plane upgrade makes the Stream's API unavailable while its one replica restarts; its workloads keep running on the host. A virtual Kubernetes version is admitted only where the pinned vCluster release supports it on the host's version (U18), and an upgrade of the host waits until every ring's pin supports the new host version. A pull request that changes a ring's virtual Kubernetes minor version lists the APIs that version removes and asks the leads of every affected Stream for review *(Vorschlag)*.

### 10.4 Moving a Stream

**To another Factory** (a migration, under O3). The Stream is quiesced and has no open run, hold or timer (K4, K5). One pull request changes `factory` and is marked as a migration; it is Class 3 *(Vorschlag)* and needs the owner's go. The old chains and evidence stay under the old Factory's name, read-only, because the journal only appends; new runs use the new name. Group paths and the Factory label move with the re-render. Stores an application keyed by the old Factory are the application's to move.

**To another installation.** Quiesce the Stream and let it sleep; snapshot the control-plane and workload volumes; declare the Stream in the target installation, under the same name if it is free there; restore the volumes there; register it with the target's identity service and trust domain, which gives new SPIFFE identities; move the endpoints; detach it in the source and delete it there with the owner's go. Its name stays tombstoned in the source. Journals do not move, so open runs in the source's kernel must have ended.

### 10.5 When a second installation is due

An installation is split when a measured ceiling is reached: the delivery controller's memory or sync lag, the host API server's watch latency, the share of capacity that control planes take, or the number of active Streams the probe found workable *(Vorschlag; the values come from the probe, U14)*. A tenant that must share nothing with others gets a second installation at once (D3).

## 11. The decision layer

Nothing on the layer's path needs a model. Rendering, `check`, admission, the lifecycle and every job of the controller are deterministic, so the layer works in Mode C, the operating mode in which no model is reachable, as the REPORT requires of the kernel (REPORT §3.6, Invariants 5 and 8).

A model may propose. An agent application or a decision model may open a pull request on a declaration, for a larger size or for sleep, as it proposes code; the Gate judges it like any other change. Inside a Stream that uses the kernel, `AgentStep` asks the `Advisor`, `DecisionAsk` asks the `Estimator` for a typed answer, and `Ask` opens a Hold for a person (REPORT §3.3, §3.5). Whether a Stream has been idle for its declared window is a deterministic rule over telemetry and the journal, not a question for a model; such a rule may open a pull request that proposes sleep, and it waits until sleeping by hand becomes a burden. Workspace lifecycle as a kind of change of its own in the kernel waits for a need; the pull request through the Gate gives class and evidence now.

## 12. Requirements

Proof: **M** a check of the rendered manifests, **P** a probe on a throwaway host cluster, **C** a test of the controller (against a local API server in a container, the identity service in a container, or a kernel node).

- **W1.** A Stream is exactly one virtual cluster of the open-source vCluster edition in exactly one host namespace of exactly one installation. *M*
- **W2.** A Stream's name is unique within its installation, equals its file name, is never used again once tombstoned, and names its host namespace `stream-<name>`. *C, M*
- **W3.** The chart renders no object per Factory; a Factory appears on the host only as a label and as a shared cap in its Streams' gateway settings. *M*
- **W4.** Every Stream names exactly one existing Factory. *C*
- **W5.** `check` refuses a change of a Stream's `factory` unless the pull request is a migration under section 10.4. *C*
- **W6.** For a Stream the layer writes on the host exactly the objects of section 4.5 and the snapshots of section 10.1, and every other object in its namespace is made by its syncer from objects inside its virtual cluster. *M, P*
- **W7.** No member of a Stream, also not an administrator inside, can change or weaken the Stream's host boundary from inside the workspace. *P*
- **W8.** Each object the layer writes has exactly one writer, the chart through delivery or one named job of the controller, and their only inputs are the declarations and the installation configuration. *M, C*
- **W9.** No name of a particular installation, Factory or Stream stands in the chart or the controller, and two renders with disjoint invented names differ only where their inputs differ. *M*
- **W10.** The layer defines no custom resource and reads no object inside a virtual cluster, and inside one it writes only the bindings of the Stream's groups to roles. *M, C*
- **W11.** A Stream that does not use the kernel reaches no binding adapter and no credential route of the gateway. *P*
- **W12.** The gateway refuses a route to a hosted model for a Stream whose `dataClass` is above `hostedModelClearance`. *P*
- **W13.** A Stream reaches a model only through its gateway listener, and its own and its Factory's day caps apply whether or not it uses the kernel. *P*
- **W14.** (Under O5.) A host pod without a Task label counts under the Stream's standing Task `betrieb` only if the Stream does not use the kernel or the layer wrote the pod, and in a Stream that uses the kernel host admission refuses such a pod. *M, P*
- **W15.** Cost per Stream is attributed from host sources that need nothing from the workload: the namespace for pod compute, the node pool for own nodes, volume tags for volumes, and the gateway and the kernel for models. *P*
- **W16.** People log in to a workspace only with a token of the identity service, and the Stream's groups map to the roles that its `access` names. *P*
- **W17.** A workload authenticates to the identity service with its virtual service-account token and no static client secret, and the identity service accepts a Stream's issuer only for that Stream's clients. *C, P*
- **W18.** The trust root issues a Stream's SPIFFE identity only to pods its syncer created in its namespace and never to its control plane. *P*
- **W19.** Replacing a Zentrale service changes the installation configuration and the rendered objects and changes neither the declaration schema nor the layer's model. *M (two renders with two configurations)*
- **W20.** One delivery instance per installation serves its Streams by default, with one project per Stream that admits only that Stream's sources and the installation's catalogue sources and only that Stream's virtual cluster as destination. *M*
- **W21.** The kernel runs as a core service of the installation and in no workspace. *M*
- **W22.** The declarations hold no Task budget and no price, and the only limits they set are capacity quotas and the gateway's day caps. *M (schema)*
- **W23.** Host admission enforces each Stream's pool on both sides and its runtime class, keeps workload pods off the control-plane pool, and refuses a workload pod that names a node. *P*
- **W24.** A workload pod cannot use the control plane's quota, and a full workload quota does not keep the control plane from restarting. *P*
- **W25.** Network policies written inside a virtual cluster are never synced to the host. *M*
- **W26.** The workload quota admits no load balancer and no node port and caps storage and ephemeral storage, and host admission refuses external IPs and `ExternalName` services. *M, P*
- **W27.** A Stream's pods reach only the destinations of section 5.2, and in particular not the host API server, no other Stream except a declared offer within its Factory, and nothing outside the installation except through the gateway. *P*
- **W28.** Each Stream's syncer is limited by one API priority level that all syncers share, with flows told apart by Stream. *M*
- **W29.** The chart and the controller of an installation reach no API server and no service of another installation. *M, C*
- **W30.** No paid, proprietary, source-available or licence-server-gated edition of any product is on the layer's operating path. *M (image repositories and values)*
- **W31.** A Stream sleeps and wakes only through its declaration, and a sleeping Stream has no control-plane pod, no workload pod and no own node on the host and keeps its namespace, boundary, volumes, services and virtual state. *C, P*
- **W32.** A Stream that uses the kernel goes to sleep, detaches or moves only after the kernel has quiesced it and reports no open run, hold or timer for it. *C*
- **W33.** Creating, resizing, sleeping, waking, detaching and migrating a workspace are changes of its declaration that merge only after an open Gate result, and no model is on that path. *C, P*
- **W34.** Detaching keeps the namespace, the volumes and the virtual state and removes the registrations and the workload pods, and deleting them is a separate step with the owner's go after which the name stays tombstoned. *C, P*
- **W35.** No delivery sync, no prune and no removal of a declaration deletes a Stream's namespace, a volume or an object inside its virtual cluster. *M, P*
- **W36.** A rule that spans Streams is checked at the pull request over the whole declaration set, or for the ownership of types by the kernel at `Link` (REPORT §5.1), and never by admission inside one workspace. *C*
- **W37.** The control-plane volume of every `admin` Stream has a snapshot that restores and is no older than `snapshots.everyHours`. *P*
- **W38.** A Stream's vCluster and virtual Kubernetes versions change only with its ring, through a pull request on the installation configuration. *M*
- **W39.** With every Zentrale service down, running workspaces keep running, the core keeps serving, and no workspace changes. *P (outage drill)*

## 13. Parts

The pieces to build, in order. Each becomes an issue of this repository later.

1. **Schemas and charts.** The JSON Schemas of the four files and of the contracts of section 7; the workspace chart (namespace, control plane, boundary, identity configuration, delivery registration, gateway settings, entry); the installation chart (admission policies, priority classes, the syncers' priority level). Proof: the M checks of W1, W3, W6, W8 to W10, W19 to W22, W25, W26, W28 to W30, W35 and W38, including two renders with disjoint invented names.
2. **The ApplicationSet.** One Application per Stream file, resources kept on removal, no cascading finalizer, namespace marks. Proof: M for W35; in the probe, adding and removing a file.
3. **Controller: `check`.** The binary and its first command, which checks the declaration set at a pull request: schemas, names equal to file names, tombstones, existing Factories, `factory` unchanged outside a migration, allowed lifecycle transitions, Factory capacity sums, matching `offers` and `reaches`. Proof: C with one fixture per refusal for W2, W4, W5 and W36.
4. **Controller: delivery access.** Reads the virtual cluster's exported access from the host namespace (U6), writes and rotates the delivery credential, marks it sleeping, removes it on detach. Proof: C against a local API server.
5. **Controller: identity registration.** Reads the virtual cluster's public signing keys from the host namespace (U4), registers them with the identity service bound to the Stream's clients, rotates and removes them. Proof: C against the identity service in a container, for W17.
6. **Controller: lifecycle.** Removes the synced host pods once the control plane has stopped, never deletes a namespace, claim or volume, and reports what it removed. Proof: C, and in the probe W31 and W34.
7. **Controller: kernel link.** The pull-request gate client (`Gate` of kind `code`), the usage report per Stream and the quiesce and activity check before sleep, detach and move. Needs K2 to K7. Proof: C against a kernel node for W32 and W33.
8. **Snapshots of `admin` Streams.** The schedule and the restore; the mechanism is chosen here through the maintenance gate. Proof: in the probe, W37 with one restore.
9. **The probe.** One throwaway host cluster, built from `main`, two Streams with invented names: one `admin` on the shared pool with an unrelated public chart installed by a member, one `gitops` with its delivery root; later a kernel node for W32. Proof: every P requirement, read back, with times measured, and each fact below tried. The facts the probe must try: U1 the open-source control plane starts at the pinned version with the layer's values and no licence (the licence gating was read only in the code of vCluster 0.38.0, through a summarising fetch); U2 the chart accepts zero control-plane replicas, and the time a wake takes; U3 synced host pods carry a syncer label naming their virtual cluster (`vcluster.loft.sh/managed-by` by the review) that a tenant cannot set, change or remove; U4 the virtual cluster's public signing keys can be read from the host namespace; U5 the identity service accepts a virtual service-account token as client assertion against a static key set; U6 the exported access of a virtual cluster is usable by delivery; U7 the control plane runs under `restricted`; U8 the host's network plugin enforces the policies as written, including the denial of the host API server's addresses, and synced pods hold no host credential; U9 a pod of one Stream can address another Stream's offer without the licence-gated DNS feature `resolveDNS`; U10 node selector, enforced tolerations and runtime class on synced pods are open-source features at the pinned version; U11 role bindings inside the virtual cluster can be created at start in the open-source edition; U12 a control plane that starts while the identity service is down accepts tokens once it returns; U13 the namespace tag, node pool tags and volume tags arrive on the bill as stated; U14 control-plane size and SQLite write latency under load, the delivery controller's load per Stream, and the number of active Streams per host cluster; U15 the sandboxed runtime class runs on the host's node types (on AWS, bare metal or nested virtualisation); U16 a snapshot of a live control-plane volume restores to a consistent virtual cluster; U17 removing a generated Application without the cascading finalizer, with resources kept, deletes nothing; U18 which virtual Kubernetes versions the pinned vCluster release supports on the host's version; U19 tenant pods that reach their control plane only on its API port keep working, including the DNS pod and in-cluster clients; U20 a syncer's host permissions are namespaced except reading nodes; U21 how the chosen gateway expresses a listener per Stream with day caps and data class; U22 how the control plane's API is exposed through the installation's entry point in the open-source edition.

### 13.1 The controller's Kubernetes client

The controller uses `kube` (the kube-rs project: client and controller runtime), pinned with `=` to a release at least seven days old. The gate is the one the REPORT proposes for outside code: not archived, a commit within six months and a release within twelve, at least two people committing in twelve months or an organisation behind it, and at least 1,000 stars (REPORT §8.2). Facts read on 2026-11-23 from the GitHub interface, crates.io and the project's site:

| Crate | Last release | Cadence | Maintainers | Licence | Adoption | Gate |
|---|---|---|---|---|---|---|
| `kube` | 5.1.0 of 2026-11-12 | seven releases in 2026, from 3.0.0 in January | the GitHub organisation kube-rs; 22 distinct commit authors in the last three months; "Hosted by CNCF as a Sandbox Project" | Apache-2.0 | 3,869 stars; 95.6 million downloads, 27.9 million in 90 days; listed adopters include linkerd-policy-controller, bottlerocket-update-operator and vector | passes |
| `k8s-openapi` (the API types `kube` requires) | 0.29.0 of 2026-10-28, for Kubernetes 1.33 to 1.37 | five releases since 2025-12-10 | one main author with 31 of 35 commits in twelve months, four others with one each | Apache-2.0 | 446 stars; 97.9 million downloads | fails on stars |

Sources: https://github.com/kube-rs/kube/releases, https://crates.io/crates/kube, https://kube.rs/, https://kube.rs/adopters/, https://github.com/Arnavion/k8s-openapi/releases, https://crates.io/crates/k8s-openapi. O9 asks the owner to accept `k8s-openapi`.

## 14. Not in scope, and not checked

**Not in scope.** Converting the existing platform, its running Factory and its draft for project spaces (D2). Bootstrapping a host cluster and installing its core and Zentrale services. Cloud credentials for workloads (on AWS, EKS Pod Identity with synced service accounts, whose host names are cut to 52 characters and a hash). Ingress from outside the installation to an application. A self-service interface for workspaces. Waking on connection, and idle detection. Queueing and borrowing between Streams. A Git, delivery or identity instance per Stream, and delivery pulled from inside a Stream. Anything that spans installations. GPU through dynamic resource allocation. Any licensed edition, private nodes and the vendor's sleep mode.

**Not checked.**
- Nothing was run: no chart render, no cluster, no cloud call. Every statement about what vCluster, Argo CD, Keycloak, the network plugin or the cloud bill does on a host is from documentation, code or inference and carries a U id.
- The licence gating of vCluster was read by the research in the code of version 0.38.0 through a fetch tool that summarises and saw about 100,000 of 161,153 characters; the existing platform pins 0.37.3, and the version this layer pins is chosen in part 1.
- The review's statement that tenant pods must be denied the control-plane pod entirely is narrowed here to the API port (U19), because the DNS pod and in-cluster clients of a virtual cluster reach its API server; the probe decides.
- The review's numbers on the delivery controller (saturation at about 20 to 30 active Streams) and on the host (about 50 to 100 active Streams) are its estimates and were not measured.
- How the gateway learns the Stream of a calling pod that presents no identity is settled here as one listener port per Stream *(Vorschlag)*; whether the chosen gateway supports that is U21.
- The registry product, the snapshot mechanism and the gateway product are not chosen.
- Whether the kernel's witness may share a host cluster with the kernel it witnesses (O8) was not examined against the REPORT's reasons for a witness at the Zentrale.
- Whether the kernel's `Stream` declaration and this layer's Stream file should be generated from one source was not examined.
- The kernel was read in REPORT §1, §2.2 to §2.4, §3.1 to §3.7, §3.9.5, §5, §6.4 and §8.1, §8.3 and §8.4; the kernel node's code only to confirm that its input names one Gate bundle, one authority set, one installed set and one edge issuer. The crate facts of section 13.1 were read once and not by a second reader.
