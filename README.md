# Nexus Workspaces

Give every team its own Kubernetes cluster without running a cluster per team.

This repository is the workspace layer of Nexus. Each team's area of work, a **Stream**, gets a virtual cluster ([vCluster](https://github.com/loft-sh/vcluster), open-source edition) in one namespace of a shared host cluster: a full Kubernetes API of its own, inside a boundary on the host that the team cannot change. It is for the operators who run such a host cluster and for the teams who work in Streams. It is not a platform for agents or applications (those run inside Streams), not a self-service portal, not a scheduler or budget, and nothing here spans two host clusters.

## The cornerstones

```
 one installation = one host cluster
┌──────────────────────────────────────────────────────────────────────┐
│ base: identity · Git · delivery · registry · trust root · gateway    │
│       this layer's controller and admission rules · (kernel)         │
│                                                                      │
│ ┌ stream-studio ──────────────┐   ┌ stream-ledger ──────────────┐    │
│ │ boundary: quota, network,   │   │ boundary                    │    │
│ │ admission                   │   │                             │    │
│ │   virtual cluster (own API) │   │   virtual cluster (own API) │    │
│ └─────────────────────────────┘   └─────────────────────────────┘    │
└──────────────────────────────────────────────────────────────────────┘
        ▲ declared in Git: installation.yaml + streams/<name>.yaml
```

- **Installation and host cluster.** An installation is one host cluster with its base on it (the shared services below and this layer's controller), and its Streams run on that same host cluster. A new setup brings its own host cluster and its own base; hard separation is a second installation, and nothing spans two.
- **No Cell.** "Cell" is not a term of this layer: what other documents of the project call a Cell is here the host cluster of one installation.
- **Stream.** A team's unit of work: exactly one virtual cluster in one host namespace, `stream-<name>`.
  Inside, the team has its own API server, namespaces, CRDs and RBAC; the pods it starts run on the host's nodes.
- **Declaration.** A Stream is one file, `streams/<name>.yaml`, in the installation's declaration repository; the installation is described once in `installation.yaml`.
  Both are checked against JSON Schemas and change by pull request; nothing is set by hand.
- **Boundary.** Around each Stream the host writes quotas, network policies that deny by default, pod security, node placement and admission rules.
  Nothing inside the virtual cluster can change or weaken it.
- **Access level.** `access: gitops` (members read, Git writes) or `access: admin` (members are cluster administrators inside).
  People's groups at the identity service map to that level.
- **Controller.** One small Rust service, `workspace-controller`, does what a chart cannot.
  It checks declarations at a pull request, hands each awake Stream to delivery, registers its keys at the identity service, keeps the members' role inside, removes pods when a Stream sleeps, and talks to the kernel.
- **Shared services.** The installation provides identity (an OIDC issuer), Git, delivery (Argo CD today), a registry, the SPIFFE trust root and the gateway for model calls.
  The layer hosts none of them; it reaches each through a stated contract at the address in `installation.yaml`.
- **Factory.** A name for the group of all Streams of an installation, set in `installation.yaml`; it is a grouping, not a place, and owns no cluster or namespace.
- **Kernel (optional).** A Stream with `usesKernel: true` connects to the Nexus Kernel: approvals by people, a Gate before effects on other systems, signed records, budgets per Task.

More in [`docs/guide/concepts.md`](docs/guide/concepts.md).

## Who runs what

| Part | Who provides it | Where it is named | On the throwaway base |
|---|---|---|---|
| Host cluster, nodes, network plugin, storage | the operator | — | your single-node k3s; StorageClass `local-path-retain` |
| Admission rules, priority classes, ApplicationSet, the controller | this layer (`charts/installation`) | `controller.*` | you apply the chart |
| Boundary and control plane of each Stream | this layer (`charts/boundary`, `charts/vcluster-values`) | the Stream file | you apply them |
| Identity service (OIDC) | the operator | `identity.issuer`, `identity.adminUrl` | Keycloak |
| Git | the operator | `git.declarationRepo`, `git.apiUrl` | Forgejo |
| Delivery | the operator | `delivery.namespace` | Argo CD |
| Registry | the operator | `registry.url` | an OCI registry |
| Trust root (SPIFFE) | the operator | `core.trustDomain`, `core.spiffeTrustBundleConfigMap` | SPIRE |
| Metrics | the operator | `core.metricsQuery`, `core.telemetry` | Prometheus |
| Gateway for model calls | the operator | `core.gateway` | not included; no product is chosen yet |
| Entry (TLS passthrough to each Stream's API) | the operator | `entry.gateway`, `entry.domain` | only the Gateway API CRDs, no controller |
| Kernel | the kernel repository, deployed by the operator | `core.kernel` | `make throwaway-core-up` |

The layer does not host the identity service in a real installation: it uses the one named in `installation.yaml`. Keycloak is the product of the reference setup, and the one the identity adapter is tested against.

What installs the base today: `make throwaway-base-up` for a single-node test host. Nothing in this repository installs the base on a production cluster; [`docs/host-prerequisites.md`](docs/host-prerequisites.md) lists what such a cluster must provide, and `python3 harness/preflight.py` checks it read-only.

## First Stream, end to end

On a single-node Kubernetes 1.35 host with cluster-admin, `kubectl`, `helm` 3.22, `vcluster` 0.37 and `python3` with PyYAML, using the example files in [`docs/guide/examples/first-stream/`](docs/guide/examples/first-stream):

1. `make throwaway-base-up` puts the shared services on the node.
2. Label the node for the two pools and apply `charts/installation` (admission rules, priority classes, controller).
3. Render `charts/boundary` for `streams/sandbox.yaml` and apply it: namespace `stream-sandbox` with its boundary.
4. Render `charts/vcluster-values` and start the control plane:
   `vcluster create vc-sandbox -n stream-sandbox --connect=false --create-namespace=false -f vc-values.yaml`
5. Reach the Stream's own API: `kubectl -n stream-sandbox port-forward svc/vc-sandbox 18443:443` and its exported kubeconfig.
6. Delete it: `vcluster delete`, set the deletion label, delete the namespace.
7. `make throwaway-base-down` removes the base again.

Every command is in [`docs/guide/first-stream.md`](docs/guide/first-stream.md); the path is Part 2 of [`docs/walkthrough.md`](docs/walkthrough.md). On the throwaway host you run by hand what Argo CD runs from Git in a real installation.

## How do I …

| Task | Guide |
|---|---|
| understand the parts and how they relate | [`concepts.md`](docs/guide/concepts.md) |
| bring up a first Stream on a test host | [`first-stream.md`](docs/guide/first-stream.md) |
| write or change a Stream's declaration | [`declare-a-stream.md`](docs/guide/declare-a-stream.md) |
| describe an installation in `installation.yaml` | [`installation.md`](docs/guide/installation.md) |
| log in to a Stream, and how workloads authenticate | [`authentication.md`](docs/guide/authentication.md) (arrives with its own pull request) |
| connect Streams to the kernel | [`with-the-kernel.md`](docs/guide/with-the-kernel.md) |
| sleep and wake, snapshot and restore, rotate keys, debug a Stream | [`operations.md`](docs/guide/operations.md) |
| check that a host cluster is ready | [`docs/host-prerequisites.md`](docs/host-prerequisites.md) |

## With and without the kernel

| | Without the kernel | With the kernel |
|---|---|---|
| Limits | quota, node pool, model tokens per day | in addition a budget per Task |
| Effects on other systems | none | only through the Gate |
| Questions to people | none | a run can ask and wait for the answer |
| Records | changes to the Stream's declaration | every effect leaves a signed record |
| Cost | host usage per Stream every hour, where the installation runs a kernel | in addition per Task and step |

A Stream switches with `usesKernel` in its declaration; turning the kernel off needs the Stream asleep or detached. See [`with-the-kernel.md`](docs/guide/with-the-kernel.md).

## Repository layout

| Path | What |
|---|---|
| [`charts/installation`](charts/installation) | host-level objects: admission rules, priority classes, the ApplicationSet, the controller |
| [`charts/boundary`](charts/boundary) | the boundary of one Stream |
| [`charts/vcluster-values`](charts/vcluster-values) | the values a Stream's virtual cluster is installed with |
| [`controller/`](controller) | the controller and the model of the declarations, in Rust |
| [`schemas/`](schemas) | JSON Schemas of the declarations and of the contracts with the shared services |
| [`fixtures/`](fixtures) | complete invented declaration sets, valid and invalid |
| [`deploy/`](deploy) | the throwaway base, its kernel layer and its snapshot add-on |
| [`harness/`](harness) | preflight checks, probes and end-to-end suites against a real cluster |
| [`docs/`](docs) | guides, walkthrough, host prerequisites, runbooks |
| [`SPEC.md`](SPEC.md) | the full specification, for the people who build the layer |

## Development

```sh
make pre-ci                  # rule checks, chart rendering, Rust and Python tests (offline)
make e2e-sandbox             # the end-to-end suite in a sandbox namespace
make verify-kernel-live      # the controller against a running kernel node
make verify-identity-live    # the identity adapter against Keycloak in a container
```

The last three need more than the repository: a cluster namespace, the kernel's binaries or a container runtime; each says what it misses. Dependencies are pinned in [`deps.txt`](deps.txt). [`AGENTS.md`](AGENTS.md) has the rules for working here.

## Related

`nexus_v2` holds the Nexus Kernel that a Stream can connect to.
