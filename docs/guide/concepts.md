# Concepts

The parts of the workspace layer, what each one is, and how they fit together.

## Installation, host cluster and base

An **installation** is one Kubernetes host cluster with its base on it, and every Stream of the installation runs on that same host cluster as a virtual cluster. The **base** is what all Streams share: the shared services (identity, Git, delivery, registry), the trust root, the gateway, this layer's controller and admission rules, and optionally the kernel. A new setup brings its own host cluster and its own base. Hard separation between tenants that must share nothing is a second installation, and nothing spans two installations.

"Cell" is not a term of this layer: what other documents of the project call a Cell is here the host cluster of one installation.

Bringing up the host cluster and its base is not part of this layer. For a test host, `make throwaway-base-up` installs a base on one node; for a production cluster, [`../host-prerequisites.md`](../host-prerequisites.md) lists what it must provide.

## Stream

A **Stream** is a team's unit of work: exactly one virtual cluster (open-source vCluster) in exactly one host namespace, `stream-<name>`. Inside, the team has its own Kubernetes API: namespaces, CRDs, RBAC, whatever it installs. On the host, the namespace holds:

- the control plane: a StatefulSet `vc-<name>` with one pod, its state in SQLite on one volume `data-vc-<name>-0`;
- a host-side CoreDNS that answers names of the virtual cluster only;
- the boundary objects (below);
- the pods, services and volume claims the syncer copies out of the virtual cluster. A pod created inside runs on the host's nodes, labelled `vcluster.loft.sh/managed-by: vc-<name>`; that label is how the host tells a Stream's workload from the layer's own pods.

## Declaration

Everything about a Stream is in its **declaration**, `streams/<name>.yaml`; the installation is described once in `installation.yaml`; `tombstones.yaml` lists every deleted Stream name, which is never used again. The three files live in the installation's declaration repository and are checked against the JSON Schemas in [`schemas/`](../../schemas).

A change is a pull request. The controller's `check` reads the files at base and head and refuses what the rules forbid: unknown fields, a name that differs from its file name, a disallowed lifecycle change, capacity over the installation's sum, a `reaches` without a matching `offers`, and more. Argo CD then renders the merged files into one Application per Stream through an ApplicationSet that `charts/installation` writes; that GitOps path is built but has not yet been tried on a live host. The first-Stream guide runs the same charts by hand.

## Boundary

The host writes a boundary around every Stream that nothing inside can change:

- **Quota.** Three ResourceQuotas: one for the control plane, one for workloads, one for storage and object counts. A full workload quota never stops the control plane. No load balancers, no node ports.
- **Network.** Everything is denied by default. A workload reaches the pods of its own Stream, its own control plane's API port, its own DNS, the gateway and telemetry (when the installation declares its core services), the kernel when `usesKernel: true`, and another Stream only where that Stream `offers` what this one `reaches`. It never reaches the host API server, the registry, Git or the identity service directly. Network policies written inside a virtual cluster are never copied to the host.
- **Pod security.** The namespace enforces the `restricted` profile.
- **Placement.** `pool: shared` or `own` (a node pool of its own), and `runtime: default` or `sandboxed` (a micro-VM runtime class). Control planes run on their own pool, never next to workloads.
- **Admission rules** in CEL, A1 to A8, enforce placement, runtime, priority, service types, the Task label of kernel Streams, the namespace deletion guard, the termination grace period, and the `restricted` profile on every synced pod.

## Access level

`access: gitops`: members read the virtual cluster, and changes come through Git. `access: admin`: members are cluster administrators of their virtual cluster, and its control-plane state is snapshotted, because no file holds it. `admin` can become `gitops` only by moving to a new Stream.

## Lifecycle

| `lifecycle` | Control plane | Workload pods | Kept |
|---|---|---|---|
| `active`, `draining` | runs | run | everything |
| `sleeping` | stopped | removed by the controller | namespace, boundary, volumes, virtual state |
| `detached` | stopped | none | the same; registrations and cluster-wide objects are removed |

`draining` matters only with the kernel: no new runs start. Deletion is not a state; it starts from `detached` (see [`operations.md`](operations.md)).

## The controller

`workspace-controller` is one Rust binary with two commands. `check` is the offline declaration check. `serve` runs in the host cluster with two replicas and a leader; the leader, for every Stream:

- registers the awake virtual cluster at delivery, and removes the registration while it sleeps;
- registers the Stream's public service-account keys at the identity service, re-read every hour;
- keeps the members' ClusterRole and binding inside the virtual cluster;
- removes the synced pods once a sleeping Stream's control plane has stopped, and checks that a detached Stream left nothing behind;
- answers Git webhooks and publishes the `check` status on pull requests;
- with the kernel: asks its Gate for every declaration change, quiesces and resumes Streams, and books each Stream's host usage every hour.

It never deletes a namespace or a volume.

## Shared services

The layer hosts none of them; `installation.yaml` names where each one is. Two sets:

- **Core**, not replaceable, keeps working while the others are down: the kernel, the gateway (model calls and egress, the one place credentials are set), the trust root (one SPIFFE trust domain and its server), and operations (this controller, telemetry, the cost ledger).
- **Replaceable services**, each behind a contract in [`schemas/contracts/`](../../schemas/contracts) (the specification calls this set the Zentrale): identity (an OIDC issuer), Git (a remote with webhooks and commit statuses), delivery (a GitOps writer, Argo CD today) and registry (OCI). Replacing one changes `installation.yaml` and the rendered objects, never a Stream file.

Not built yet: no gateway product is chosen, so a Stream's `modelTokensPerDay` and `dataClass` are rendered as a settings object (only in an installation with the kernel) that nothing enforces yet.

## Identity, in short

People log in at the installation's identity service; a Stream has no local accounts. A person's token for a Stream carries the audience `stream-<name>`, and the person's groups (built from `identity.groupScheme`, for example `/{factory}/{stream}/{role}` with the role `admin` or `gitops`) map to the Stream's access level. Workloads exchange their virtual service-account token at the identity service, or, in an installation with a trust root configured, use the Stream's SPIFFE identity `spiffe://<trust domain>/stream/<name>`. The full picture is in `authentication.md`, which arrives with its own pull request.

## Factory

The **Factory** is the name of the group of all Streams of an installation, set as `installation.factory`. It is a grouping, not a place: no cluster, namespace or workload belongs to it. An installation has exactly one; it appears in group paths, in the kernel's records and in the installation-wide token cap.

## Kernel

The Nexus Kernel (repository `nexus_v2`) is optional and is deployed as part of the core. A Stream with `usesKernel: true` gets a Task per piece of work, a Gate before effects on other systems, questions to people (a Hold), signed records and budgets per Task. See [`with-the-kernel.md`](with-the-kernel.md).

## Reference

`SPEC.md` section 1 (what the layer is), section 2 (terms), section 3.1 (decisions, including D3 on installations), section 4 (the model), section 5 (the boundary) and section 7 (the contracts).
