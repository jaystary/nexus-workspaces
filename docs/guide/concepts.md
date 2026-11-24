# Concepts

The parts of the workspace layer, what each one is, and how they fit together. Each term below has one meaning, used the same way in every guide.

## Installation, host cluster and base

An **installation** is one Kubernetes **host cluster** with its **base** on it, and every Stream of the installation runs on that same host cluster as a virtual cluster. The base is everything the Streams share: the shared services (identity, Git, delivery, registry, trust root, model gateway, metrics), this layer's controller and admission rules, and optionally the kernel. A new setup brings its own host cluster and its own base. Tenants that must share nothing get a second installation, and nothing spans two installations. "Cell" is not a term of this layer: what other documents of the project call a Cell is here the host cluster of one installation.

Bringing up a host cluster and its base is not part of this layer. For a single-node test host, `make throwaway-base-up` installs a base; for a production cluster, nothing here does, and [`../host-prerequisites.md`](../host-prerequisites.md) lists what it must provide.

## Stream

A **Stream** is a team's unit of work: exactly one virtual cluster (open-source vCluster) in exactly one host namespace, `stream-<name>`. Inside, the team has its own Kubernetes API. On the host, the namespace holds the control plane (a StatefulSet `vc-<name>`, its state in SQLite on the volume `data-vc-<name>-0`), a host-side CoreDNS that answers only names of this virtual cluster, the boundary objects, and the pods, Services and volume claims that the **syncer** (the part of the control plane that copies objects out of the virtual cluster) creates. A pod created inside runs on the host's nodes and carries the label `vcluster.loft.sh/managed-by: vc-<name>`; that label is how the host tells a Stream's workload from the layer's own pods.

## Declaration

Everything about a Stream is in its **declaration**, `streams/<name>.yaml`; the installation is described once in `installation.yaml`; `tombstones.yaml` lists every deleted Stream name, which is never used again. The three files live in the installation's **declaration repository** and are checked against the JSON Schemas in [`schemas/`](../../schemas).

A change is a pull request. The controller's `check` compares the files before and after the change and refuses what the rules forbid. After the merge, Argo CD renders the files into one Application per Stream, through an ApplicationSet that `charts/installation` writes and that reads `git.declarationRepo`. Argo CD applying one Stream's Application has run on the test host; the ApplicationSet generating them from the declaration repository has not yet been tried live.

## Ring

A **ring** is a numbered set of pinned versions in `installation.yaml`: the vCluster and boundary charts, the virtual cluster's Kubernetes version and the image digests. Each Stream names its ring; an upgrade changes a ring's pins, ring by ring.

## Boundary

The host writes a boundary around every Stream that nothing inside can change:

- **Quota.** Three ResourceQuotas: control plane, workloads, storage and object counts. A full workload quota never stops the control plane. No load balancers, no node ports.
- **Network.** Denied by default. A workload reaches the pods of its own Stream, its control plane's API port, its own DNS, another Stream only where that Stream `offers` what this one `reaches`, and, in an installation with the `core` block, the model gateway, telemetry and (with `usesKernel: true`) the kernel. Never the host API server, the registry, Git or the identity service directly. Network policies written inside a virtual cluster are never copied to the host.
- **Pod security.** The namespace enforces the Kubernetes `restricted` profile.
- **Placement.** `pool: shared` or `own` (a node pool of its own, which **Karpenter**, a Kubernetes node autoscaler, creates), and `runtime: default` or `sandboxed` (a micro-VM runtime class). Control planes run on their own node pool.
- **Admission rules.** Eight rules written in **CEL** (the expression language of Kubernetes' built-in ValidatingAdmissionPolicy), named `workspace-admission-a1-…` to `a8-…`: pool placement, runtime class, priority class, Service types, the Task label of kernel Streams, the namespace deletion guard, the termination grace period, and the `restricted` profile on every synced pod.

## Access level and members

A Stream's **members** are the people in the identity groups of that Stream. `access: gitops`: members read the virtual cluster, and changes come through Git. `access: admin`: members are cluster administrators of their virtual cluster, and its control-plane state is snapshotted, because no file holds it. `admin` can become `gitops` only by moving to a new Stream.

## Lifecycle

| `lifecycle` | Control plane | Workload pods | Kept |
|---|---|---|---|
| `active`, `draining` | runs | run | everything |
| `sleeping` | stopped | removed by the controller | namespace, boundary, volumes, virtual state |
| `detached` | stopped | none | the same; registrations and cluster-wide objects are removed |

`draining` matters only with the kernel: no new runs start. Deletion is not a state; it starts from `detached` (see [`operations.md`](operations.md)).

## The controller

`workspace-controller` is one Rust binary with two commands. `check` is the offline declaration check. `serve` runs in the host cluster, two replicas with one leader. For every Stream, the leader registers the awake virtual cluster at delivery (and removes the registration while it sleeps), registers the Stream's public service-account keys at the identity service every hour, keeps the members' ClusterRole and binding inside the virtual cluster, removes the synced pods once a sleeping Stream's control plane has stopped, checks that a detached Stream left nothing behind, and answers Git webhooks with the `check` status. With the kernel it also asks the Gate for every declaration change, quiesces and resumes Streams, and books host usage hourly. It never deletes a namespace or a volume.

## Shared services, core, and the `core` block

The layer hosts no shared service; `installation.yaml` names where each one is. They fall into two sets:

- **Replaceable services**, each behind a contract in [`schemas/contracts/`](../../schemas/contracts): identity, Git, delivery and registry. The specification calls this set the **Zentrale** (German for "central office"). Replacing one changes `installation.yaml`, the rendered objects and the controller's adapter, never a Stream file. Today the controller has one adapter each for identity (Keycloak), Git (Forgejo, `git.provider: forgejo`) and delivery (Argo CD); the registry needs none.
- **The core**, not replaceable and working while the others are down: the kernel, the model gateway, the trust root, and operations (this controller, telemetry, the cost ledger).

The **`core` block** in `installation.yaml` holds the addresses of the core services: kernel, model gateway, telemetry, the SPIFFE trust domain and the metrics query. All its keys are required, the kernel's included, so in practice the block is present exactly when the installation runs a kernel. Without it, every Stream must say `usesKernel: false`, and the layer renders nothing that needs the core: no SPIFFE identities, no model gateway settings, no hourly usage booking, no network paths to the core.

What the identity service must offer, beyond OIDC login: tokens with a per-Stream audience and a group claim, a token endpoint that accepts signed client assertions (RFC 7523) from an issuer registered with a static key set, and an admin API through which the controller registers, rotates and removes each Stream's key set and client (`identity.adminUrl`). A product without that admin API or without client assertions cannot replace Keycloak without losing the workload path.

## Three names that sound alike

- **Model gateway** (`core.gateway`): the core service for model calls and egress, the one place where credentials are set. No product is chosen yet, so the token caps and the data-class check it is to enforce are declared but not enforced.
- **Entry** (`entry.gateway`): a Gateway API Gateway with TLS passthrough that serves each Stream's API at `<name>.<entry.domain>`; the operator runs its controller.
- **Gate**: the kernel's call that judges a change against declared rules and records the decision.

## Identity, in short

People log in at the installation's identity service; a Stream has no local accounts. A person's token for a Stream carries the audience `stream-<name>`, and the person's groups, named by `identity.groupScheme` (for example `/{factory}/{stream}/{role}` with the role `admin` or `gitops`), map to the access level. The identity service's administrators create those groups and their members; the layer does not. Workloads present their virtual service-account token to the identity service through the model gateway's route at `identity.tokenProxyPath`, so that path needs the `core` block and a model gateway; in an installation with the `core` block they can also use the Stream's **SPIFFE** identity `spiffe://<trust domain>/stream/<name>` (SPIFFE is a standard for workload identities as X.509 certificates; **SPIRE** is the server that issues them). The full picture is in `authentication.md`, which arrives with its own pull request.

## Factory

The **Factory** is the name of the group of all Streams of an installation, set as `installation.factory`. It is a grouping, not a place: no cluster, namespace or workload belongs to it. An installation has exactly one.

## Kernel words

The Nexus Kernel (repository `nexus_v2`) is optional and runs as part of the core. A **Task** is a unit of work with its own id; with the kernel, every workload pod names its Task in a label. A **Hold** is a question a run asks a person and waits on. A **Risk Class** (0 to 3) is how the Gate grades a change; the higher the class, the riskier the change, and the installation's Gate rules say what each class needs. `betrieb` (German for "operations") is the reserved Task label of the layer's own pods, and `betrieb/<stream>` the standing Task under which a Stream's host usage is booked. See [`with-the-kernel.md`](with-the-kernel.md).

## Reference

`SPEC.md` section 1 (what the layer is), section 2 (terms), section 3.1 (decisions, D3 on installations, D6 on core and Zentrale), section 4 (the model), section 5 (the boundary) and section 7 (the contracts).
