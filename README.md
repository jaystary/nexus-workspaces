# Nexus Workspaces

Give every team its own Kubernetes cluster without running a cluster per team.

Nexus is a set of components for running a team's work, including AI agents, under declared and recorded rules; its optional kernel (repository `nexus_v2`) holds the records, approvals and budgets. This repository is its workspace layer: each team's area of work, a **Stream**, gets a virtual cluster ([vCluster](https://github.com/loft-sh/vcluster), open-source edition) in one namespace of a shared host cluster, with a full Kubernetes API of its own inside a boundary the team cannot change. Agents and other applications run inside Streams; the layer knows nothing about them. It is for the operators of a host cluster and the teams working in Streams. It is not a self-service portal, not a scheduler, and nothing here spans two host clusters.

## The cornerstones

```
 one installation = one host cluster
┌──────────────────────────────────────────────────────────────────┐
│ base: identity · Git · delivery · registry · trust root ·        │
│       model gateway · this layer's controller and rules · kernel │
│ ┌ stream-studio ─────────────┐   ┌ stream-ledger ─────────────┐  │
│ │ boundary: quota, network,  │   │ boundary                   │  │
│ │ admission                  │   │                            │  │
│ │   virtual cluster (own API)│   │   virtual cluster (own API)│  │
│ └────────────────────────────┘   └────────────────────────────┘  │
└──────────────────────────────────────────────────────────────────┘
        ▲ declared in Git: installation.yaml + streams/<name>.yaml
```

- **Installation.** One host cluster with its base on it (the shared services and this layer's controller), and its Streams run on that same cluster. A new setup brings its own host cluster and base; hard separation is a second installation, and nothing spans two. (What other project documents call a Cell is here the host cluster of one installation.)
- **Stream.** A team's unit of work: one virtual cluster in the host namespace `stream-<name>`, with its own API server, namespaces, CRDs and RBAC; its pods run on the host's nodes.
- **Declaration.** A Stream is one file, `streams/<name>.yaml`; the installation is one file, `installation.yaml`. Both live in Git, are checked against JSON Schemas, and change by pull request.
- **Boundary.** Quotas, deny-by-default network policies, pod security, node placement and admission rules, written on the host; nothing inside the virtual cluster can change them.
- **Access level.** `gitops` (members read, Git writes) or `admin` (members are cluster administrators inside).
- **Controller.** `workspace-controller`, one Rust service that does what a chart cannot (details in the concepts guide).
- **Shared services.** Identity, Git, delivery, registry, the trust root and the model gateway. The installation provides them; the layer uses each at the address in `installation.yaml`.
- **Factory.** The name for the group of all Streams of an installation; a grouping, not a place.
- **Kernel (optional).** A Stream with `usesKernel: true` gets approvals by people, the Gate before effects on other systems, signed records and budgets per Task (a unit of work with its own id).

Every term is explained in [`docs/guide/concepts.md`](docs/guide/concepts.md).

## Who runs what

| Part | Who provides it | On the throwaway test host |
|---|---|---|
| Host cluster, nodes, network plugin, storage | the operator | your single-node k3s |
| Admission rules, priority classes, the controller | this layer (`charts/installation`) | applied by hand |
| Boundary and control plane of each Stream | this layer (`charts/boundary`, `charts/vcluster-values`) | applied by hand |
| Identity service | the operator | Keycloak |
| Git, delivery, registry | the operator | Forgejo, Argo CD, an OCI registry |
| Trust root (SPIFFE identities) | the operator | SPIRE |
| Metrics | the operator | Prometheus |
| Model gateway | the operator | not included; no product is chosen yet |
| Entry to each Stream's API | the operator | not included (only the Gateway API CRDs) |
| Kernel | the operator, from the kernel repository | `make throwaway-core-up` |

The layer never hosts the identity service: it uses the one named in `installation.yaml`; Keycloak is the reference product. Today `make throwaway-base-up` installs a base on a single-node test host; nothing in this repository installs a base on a production cluster ([`docs/host-prerequisites.md`](docs/host-prerequisites.md) lists what one must provide).

## First Stream

On a single-node test cluster you provide, `make throwaway-base-up` puts the shared services on it. You then apply the layer's charts by hand for one example Stream, reach its API through a port-forward, and delete it again; the controller is left out of this first path. Every command, the tools and the example files are in [`docs/guide/first-stream.md`](docs/guide/first-stream.md).

## How do I …

| Task | Guide |
|---|---|
| understand the parts and the words | [`concepts.md`](docs/guide/concepts.md) |
| bring up a first Stream on a test host | [`first-stream.md`](docs/guide/first-stream.md) |
| write or change a Stream's declaration | [`declare-a-stream.md`](docs/guide/declare-a-stream.md) |
| describe an installation in `installation.yaml` | [`installation.md`](docs/guide/installation.md) |
| log in to a Stream; how workloads authenticate | [`authentication.md`](docs/guide/authentication.md) |
| enable and use per-Stream interactive TUI and Hybrid Desktop workspaces | [`interactive-terminal.md`](docs/guide/interactive-terminal.md) |
| connect Streams to the kernel | [`with-the-kernel.md`](docs/guide/with-the-kernel.md) |
| sleep, wake, snapshot, restore, upgrade, rotate keys, debug | [`operations.md`](docs/guide/operations.md) |
| check that a host cluster is ready | [`docs/host-prerequisites.md`](docs/host-prerequisites.md) |
| see how the layer is tested | [`testing.md`](docs/guide/testing.md) |
| work on this repository | [`contributing.md`](docs/guide/contributing.md) |

## With and without the kernel

Without the kernel a Stream is a cluster with quotas and a network boundary, and it has no path to other systems. With the kernel, every effect passes the kernel's Gate and leaves a signed record, runs can wait for a person's answer, and each Stream's host usage is booked every hour. See [`docs/guide/with-the-kernel.md`](docs/guide/with-the-kernel.md).

## Related

The Nexus Kernel is the separate repository `nexus_v2`; a Stream with `usesKernel: true` connects to it.
