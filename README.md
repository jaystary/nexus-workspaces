# Nexus Workspaces

Give every team its own Kubernetes cluster without running a cluster per team.

Nexus is a set of components for running a team's work, including AI agents, under declared and recorded rules; its optional kernel (repository `nexus_v2`) holds the records, approvals and budgets. This repository is its workspace layer: each team's area of work, a **Stream**, gets a virtual cluster ([vCluster](https://github.com/loft-sh/vcluster), open-source edition) in one namespace of a shared host cluster, with a full Kubernetes API of its own inside a boundary the team cannot change. Agents and other applications run inside Streams; the layer knows nothing about them. It is for the operators of a host cluster and the teams working in Streams. Streams are declared via Git pull requests (not self-service provisioned), and nothing here spans two host clusters; optionally, the layer also exposes a read-only **Connect Portal** (`installation.connect`), per-Stream isolated Kata microVM terminal / hybrid desktop workbenches (`stream.terminal`), and dedicated non-stream adapter and scheduler charts (`charts/adapter`, `charts/scheduler`) when `installation.core` is configured.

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
- **Declaration.** A Stream is one file, `streams/<name>.yaml`; the installation is one file, `installation.yaml`; deleted Stream names live in `tombstones.yaml` (plus optional `budgets.yaml`, `adapters/<adapter>/adapter.yaml`, `schedulers/<scheduler>/scheduler.yaml`, `enterprise/<enterprise>.yaml`, and `kernel/enterprise.generated.yaml`). All live in Git and change by pull request; the workspace declarations (`installation.yaml`, `streams/<name>.yaml`, `tombstones.yaml`, `budgets.yaml`, `adapters/<adapter>/adapter.yaml`, `schedulers/<scheduler>/scheduler.yaml`) are checked against JSON Schemas in [`schemas/`](schemas), while `enterprise/<enterprise>.yaml` and `kernel/enterprise.generated.yaml` are checked by the controller's built-in validators.
- **Boundary.** Quotas, deny-by-default network policies, pod security (`restricted`), node placement, and cluster-wide CEL admission rules (`workspace-admission-a1`–`a8`, delivery Secret guard, and conditional adapter, scheduler, and budget policies), written on the host; nothing inside the virtual cluster can change them.
- **Access level.** `gitops` (members read, Git writes) or `admin` (members are cluster administrators inside).
- **Controller.** `workspace-controller`, one Rust service (`controller/`) that handles OIDC client reconciliation (unified Web + MCP `oidc-group-membership-mapper` and `preferred_username` on `stream-<name>-apps`), additive canonical `/{factory}/{stream}/{role}` Keycloak Realm Group reconciliation under existing base-owned `/{factory}/{stream}` parents strictly from non-detached Stream namespace role annotations (`<labelPrefix>/application-roles-json` when apps/MCP are declared and optional `<labelPrefix>/terminal-json` when terminals are declared, when `identity.groupScheme` is `/{factory}/{stream}/{role}`, under Keycloak 26.8.2 FGAP v2 with zero `enterprise.yaml` reads, `W7`), RBAC sync, Gate/metering/quiesce calls, and the optional zero-JS Connect Portal listener.
- **Shared services.** Identity, Git, delivery, registry, the trust root, and the core model gateway (`agentgateway` `v1.7.0`, [`docs/gateway-selection.md`](docs/gateway-selection.md)). The installation provides them; the layer uses each at the address in `installation.yaml`.
- **Factory.** The name for the group of all Streams of an installation; a grouping, not a place.
- **Kernel (optional).** A Stream with `usesKernel: true` gets approvals by people, the Gate before effects on other systems, signed records, optional declared `core.hostServices[]` bridges, and budgets per Task (a unit of work with its own id).

Every term is explained in [`docs/guide/concepts.md`](docs/guide/concepts.md).

## Who runs what

| Part | Who provides it | On the throwaway test host |
|---|---|---|
| Host cluster, nodes, network plugin, storage | the operator | your single-node k3s (with Cilium `1.20.5`) |
| Admission rules, priority classes, controller, optional Connect Portal | this layer (`charts/installation`) | applied by hand or via `make throwaway-core-up` |
| Boundary, `apps-login` OIDC proxy, and control plane of each Stream | this layer (`charts/boundary`, `charts/vcluster-values`) | applied by hand |
| Per-Stream TUI / Hybrid Desktop workbench (optional) | this layer (`charts/terminal-workbench`, `tools/terminal-workbench`, incl. `Containerfile.harness` with `pi` and pinned coding-agent CLI) | deployed inside a Stream (`deploy/sample-terminal/`) |
| Isolated binding adapters and non-stream schedulers (optional, with `core`) | this layer (`charts/adapter` with single-file `catalog-sync` or directory `sync-bundles`, `charts/scheduler`) | adapters via `THROWAWAY_ADAPTERS` in `make throwaway-acceptance-up` (no throwaway scheduler script) |
| Identity service | the operator | Keycloak (`make throwaway-base-up`) |
| Git, delivery, registry | the operator | Forgejo, Argo CD, an OCI registry (`make throwaway-base-up`) |
| Trust root (SPIFFE identities) | the operator | SPIRE (`make throwaway-base-up`) |
| Metrics | the operator | Prometheus (`make throwaway-base-up`) |
| Core model gateway | the operator (`agentgateway` `v1.7.0`, [`docs/gateway-selection.md`](docs/gateway-selection.md)) | `make throwaway-gateway-up` |
| Control-plane snapshots (`admin` Streams) | the operator (CSI snapshotter) | `make throwaway-snapshots-up` |
| Entry to each Stream's API and browser apps | the operator (Gateway API controller) | Gateway API CRDs (`make throwaway-base-up`) |
| Kernel | the operator, from `nexus_v2` | `make throwaway-core-up` (full 4-layer stack: `make throwaway-acceptance-up`) |

The layer never hosts the identity service: it uses the one named in `installation.yaml`; Keycloak is the reference product. Today `make throwaway-base-up` (and `make throwaway-acceptance-up`) installs a test stack on a single-node host; production AWS provisioning lives in `nexus_iac` ([`docs/host-prerequisites.md`](docs/host-prerequisites.md) lists what any host cluster must provide).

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
| browse all guides, architecture records, runbooks and probe evidence | [`docs/README.md`](docs/README.md) |
| read the full normative specification | [`SPEC.md`](SPEC.md) |
| follow contributor and agent working rules | [`AGENTS.md`](AGENTS.md) |

## With and without the kernel

Without the kernel a Stream is a cluster with quotas and a network boundary, and it has no path to other systems. With the kernel, every effect passes the kernel's Gate and leaves a signed record, runs can wait for a person's answer, declared `core.hostServices[]` can bridge host Services with per-service RFC 8693 exchange, and each Stream's host usage is booked every hour. See [`docs/guide/with-the-kernel.md`](docs/guide/with-the-kernel.md).

## Verification

Every same-repository pull request runs `make pre-ci` offline (`check-rules`, `check-tests`, `check-ontology`, `check-helm`, `check-rust`, `deny`) plus path-filtered `kani.yml`, `kernel-contract.yml`, and `controller-image.yml` (fork pull requests are gated out on the self-hosted runner). See [`docs/guide/testing.md`](docs/guide/testing.md) for the complete check matrix.

## Related

- `nexus_v2` — the Nexus Kernel; a Stream with `usesKernel: true` connects to it.
- `nexus_iac` — AWS EKS installation infrastructure deploying this layer's charts, Keycloak, Forgejo, Argo CD, SPIRE, and `agentgateway`.
- `nexus-normen`, `nexus-enterprise`, `nexus-docs` — normative rule store, enterprise declarations, and cross-repository documentation hub.
