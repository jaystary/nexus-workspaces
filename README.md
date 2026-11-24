# Nexus Workspaces

Give every team its own Kubernetes cluster, without running a cluster per team.

Each workspace, called a **Stream**, is a virtual cluster ([vCluster](https://github.com/loft-sh/vcluster), open source) in one namespace of a shared host cluster. The team gets a full Kubernetes API of its own. Around it the host sets a boundary the team cannot change: quota, network, pod security, identity and cost.

## What you get

- **A cluster per Stream.** Its own API server, namespaces, CRDs and RBAC. What a team installs inside does not touch other teams.
- **A boundary on the host.** Resource quotas, network policies that deny by default, pod security, admission rules and API server protection, all rendered from one declaration.
- **Declared in Git.** A Stream is one YAML file. A merge creates it, changes it, puts it to sleep or detaches it.
- **Identity built in.** People log in through your identity service with a role per Stream. Workloads get a SPIFFE identity and can exchange their service-account token for a token of the identity service.
- **Paths between Streams only where both agree.** One Stream `offers` a service, another `reaches` it. Nothing else connects.
- **Sleep and wake.** A sleeping Stream runs no pods and keeps its state: volumes, services and everything in its virtual cluster.
- **Snapshots and restore** of a Stream's control plane, on a schedule and before every upgrade, for Streams with `access: admin`.
- **Cost per Stream.** CPU, memory and storage are metered per Stream every hour.
- **Optional: the Nexus Kernel.** A Stream that uses the kernel gets approvals by people, a Gate before effects on other systems, signed records, and budgets per task.

## Concepts

| Term | Meaning |
|---|---|
| Installation | one host cluster with its shared services |
| Stream | one workspace: a virtual cluster in one host namespace |
| Factory | a named group of Streams; an installation has one |
| Shared services | identity (Keycloak), Git (Forgejo), delivery (Argo CD), a registry, SPIRE |
| Controller | a small Rust service that does what a chart cannot: registering identities, metering, the Gate for declaration changes |

## How it works

```
Git: installation.yaml + streams/<name>.yaml
        │  checked against JSON Schemas
        ▼
Argo CD ApplicationSet ──► one Application per Stream
        │
        ├─► boundary chart   namespace, quota, network, identity, snapshots
        └─► vCluster         the Stream's own Kubernetes API
```

The charts contain no name of any installation, Factory or Stream. Everything that differs comes from the two kinds of declaration files.

## Quick start

For a development host you need a Kubernetes 1.35 cluster with cluster-admin (a single-node k3s is enough), `kubectl`, `helm` 3.22, `vcluster` 0.37 and `python3`.

```sh
export KUBECONFIG=/path/to/host.kubeconfig
make throwaway-base-up      # registry, PostgreSQL, SPIRE, Forgejo, Keycloak, Argo CD, Prometheus
```

This base is for development and tests only. All images are pinned by digest, and all passwords and certificates are generated in the cluster.

Then follow [`docs/walkthrough.md`](docs/walkthrough.md): it installs the installation chart, a first Stream without the kernel, and then the same with the kernel.

```sh
make throwaway-base-down    # removes the base again
```

For a real host, [`docs/host-prerequisites.md`](docs/host-prerequisites.md) lists what the cluster must provide and how each point is checked.

## Declaring a Stream

```yaml
# streams/studio.yaml
schema: workspaces/v1
stream:
  name: studio
  lifecycle: active        # active | draining | sleeping | detached
  size: medium             # a size class of the installation
  pool: shared             # shared | own (its own nodes)
  runtime: default         # default | sandboxed
  access: gitops           # gitops | admin (members are admins inside)
  usesKernel: false
  dataClass: public
  modelTokensPerDay: 250000
  delivery:
    repo: https://git.example.org/acme/studio.git
    path: "."
    revision: main
  offers: []               # services other Streams may reach
  reaches: []              # services of other Streams this one uses
  ring: 0                  # the version ring it upgrades with
```

The installation is described once in `installation.yaml`: capacity, size classes, the shared services, and the version rings. Complete examples are in [`fixtures/`](fixtures).

## With and without the kernel

| | Without the kernel | With the kernel |
|---|---|---|
| Limits | quota, node pool, model tokens per day | in addition a budget per task, reserved before a metered step |
| Effects on other systems | none | only through the Gate and an adapter |
| Approvals | none | a run can ask a person and wait for the answer |
| Records | changes to the Stream's declaration | every effect leaves a signed record |
| Cost | per Stream | in addition per task and step |

A Stream switches by changing `usesKernel` in its declaration. Turning the kernel off needs the Stream asleep or detached.

## Repository layout

| Path | What |
|---|---|
| [`charts/installation`](charts/installation) | host-level objects: admission policies, priority classes, the ApplicationSet |
| [`charts/boundary`](charts/boundary) | the boundary of one Stream |
| [`charts/vcluster-values`](charts/vcluster-values) | the values a Stream's vCluster is installed with |
| [`controller/`](controller) | the controller and the model of the declarations, in Rust |
| [`schemas/`](schemas) | JSON Schemas of the declarations and of the contracts with the shared services |
| [`deploy/throwaway-host`](deploy/throwaway-host) | the base stack for a development host |
| [`deploy/throwaway-snapshots`](deploy/throwaway-snapshots) | a snapshot-capable CSI add-on for that host, for the snapshot drill |
| [`harness/`](harness) | probes and end-to-end suites that run against a real cluster |
| [`docs/`](docs) | walkthrough, host prerequisites, runbooks |
| [`SPEC.md`](SPEC.md) | the full specification |

## Development

```sh
make pre-ci                  # rule checks, chart rendering, Rust and Python tests
make e2e-sandbox             # the end-to-end suite in a sandbox namespace
make verify-kernel-live      # the controller against a running kernel node
make verify-identity-live    # the identity adapter against a real Keycloak
```

The last three need more than the repository: a cluster namespace, the kernel's binaries or a container runtime. Each target says what it misses. Dependencies are pinned in [`deps.txt`](deps.txt). [`AGENTS.md`](AGENTS.md) has the rules for working in this repository.

## Related

`nexus_v2` holds the Nexus Kernel that a Stream can connect to.
