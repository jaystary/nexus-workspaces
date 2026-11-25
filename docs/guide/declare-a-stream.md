# Declare a Stream

A Stream is one file, `streams/<name>.yaml`, in the installation's declaration repository. You create, change, put to sleep and delete a Stream by a pull request on that file.

## A full example

Two Streams of one installation: `ledger` offers an API, `reports` uses it and is filled from its own Git repository.

```yaml
# streams/ledger.yaml
schema: workspaces/v1
stream:
  name: ledger
  lifecycle: active
  size: small
  pool: shared
  runtime: default
  access: admin
  usesKernel: false
  dataClass: normal
  modelTokensPerDay: 500000
  offers:
    - namespace: billing      # the namespace inside ledger's virtual cluster
      service: ledger-api     # a Service there
      port: 8080              # the container port behind it
  reaches: []
  ring: 0
  boardItem: 17               # the epic or task on the board this Stream's cost goes to
```

```yaml
# streams/reports.yaml
schema: workspaces/v1
stream:
  name: reports
  lifecycle: active
  size: small
  pool: shared
  runtime: default
  access: gitops
  usesKernel: false
  dataClass: normal
  modelTokensPerDay: 250000
  delivery:
    repo: https://git.example.org/team-reports/reports.git
    path: deploy
    revision: main
  offers: []
  reaches:
    - stream: ledger
      service: ledger-api
      port: 8080
  ring: 0
  boardItem: 23
```

Inside `reports`, the API is then reachable as the Service `ledger-ledger-api` in the namespace `workspace` of its virtual cluster: the layer copies every reached offer there as `<stream>-<service>` (and, with the `core` block, the model gateway, telemetry and kernel Services). This copying of offers has not yet been tried on a live host. Both files pass the check below together with the installation of [`examples/first-stream/`](examples/first-stream), once that installation's ring 0 also names a snapshot image (`images.snapshot`), because `ledger` is an `admin` Stream.

## Every field

All fields are required except `delivery`. Unknown fields are refused.

| Field | Values | What it changes |
|---|---|---|
| `name` | lowercase letters, digits and `-`, starts with a letter, at most 35 characters; equals the file name | the host namespace `stream-<name>`. Never changes, never reused after deletion. |
| `lifecycle` | `active`, `draining`, `sleeping`, `detached` | whether the control plane and pods run; see [`operations.md`](operations.md). A new file normally starts `active`. |
| `size` | a size class of `installation.sizes`, e.g. `small` | the quotas of control plane and workloads; the sum over all Streams must fit `installation.capacity`. To resize a Stream, change this field by pull request; its quotas follow on the next sync. |
| `pool` | `shared`, `own` | `shared`: the installation's common workload nodes. `own`: a node pool for this Stream alone, made by Karpenter and meant to scale to zero when empty (not yet tried on a live host). |
| `runtime` | `default`, `sandboxed` | `sandboxed`: every pod runs under the sandboxed (micro-VM) runtime class. `default`: a pod may name any allowed runtime class. |
| `access` | `gitops`, `admin` | `gitops`: members (the people in the Stream's identity groups) read, Git writes through `delivery`. `admin`: members are cluster administrators inside, and the control plane is snapshotted. `admin` to `gitops` is refused; move to a new Stream instead. |
| `usesKernel` | `true`, `false` | `true`: the Stream reaches the kernel, and every workload pod must carry a Task label. Needs `installation.core`. `true` to `false` only while `sleeping` or `detached`. |
| `dataClass` | a class of `installation.dataClasses` | the Stream's data clearance: `check` uses it for reaches; the model gateway is to check it on model calls (not enforced yet, no product chosen). |
| `modelTokensPerDay` | integer, 0 or more | the Stream's daily token cap at the model gateway, under the installation's cap (declared; not enforced yet). |
| `delivery` | `{repo: https URL, path, revision}` | optional: the root of what Argo CD installs into the Stream. Its project admits only this repository and the installation's `catalogSources`. |
| `offers` | list of `{namespace, service, port, outputDataClass?}` | Services inside this Stream that other Streams may reach. `service` at most 57 characters, unique. |
| `reaches` | list of `{stream, service, port}` | offers of other Streams this Stream uses. A path exists only when one `reaches` exactly what the other `offers`. |
| `ring` | a ring (a numbered set of pinned versions, see [`concepts.md`](concepts.md#ring)) of `installation.rings` | which vCluster, Kubernetes and image versions the Stream runs; a move to a ring with a lower Kubernetes version is refused. |
| `boardItem` | integer, 1 or more | the number of the one epic or task (an issue of the board, `installation.board`) the Stream's cost is referred to. Required. The offline `check` checks only the form; the controller reads the issue whenever the pull request changes the Stream file (or the board) and refuses a number that is no issue, a pull request, or an issue with neither or both board labels, and a closed issue when the number (or the board) is new or changed; an unreachable board leaves the check at `error` until the next event. |

The declaration holds no budget, no price and no Factory: limits are the quotas and the token caps, and the Factory is set once in `installation.yaml`.

## Data classes along a path

A reach is allowed only when data does not flow down: the reaching Stream's `dataClass` must not be above the offering Stream's, and what the offer returns (`outputDataClass`, by default the offering Stream's `dataClass`) must not be above the reaching Stream's. Setting `outputDataClass` lower than the Stream's own class declassifies that offer; it needs a matching entry in `installation.declassifications`, which only a change of `installation.yaml` adds.

## Check a change before you open the pull request

The controller's `check` reads two directory trees, each laid out like the declaration repository (`installation.yaml`, `streams/`, `tombstones.yaml`): the tree before your change (`--base`, named after the pull request's base branch) and the tree after it (`--head`). An empty directory as the before tree stands for a new repository. There is no prebuilt binary; build it with the Rust toolchain pinned in [`rust-toolchain.toml`](../../rust-toolchain.toml) (1.99.1, which `rustup` installs on first use):

```sh
cargo build --manifest-path controller/Cargo.toml --bin workspace-controller --locked
controller/target/debug/workspace-controller check \
  --base "$(mktemp -d)" --head docs/guide/examples/first-stream --format text
```

```
status=ok base_files=0 head_files=3 findings=0
```

Exit code 0 means pass, 1 declaration findings, 2 a usage or file error. `--format json` gives the same report for tools. A finding names its rule, file, line and column; for example, adding the `ledger` Stream above to an installation whose ring has no snapshot image gives:

```
[admin-stream-ring-without-snapshot-image W39] Head streams/ledger.yaml:17:9 `access: admin` Stream `ledger` runs on ring `0`, which declares no `images.snapshot` for its snapshot jobs (`W39`)
```

At the pull request the controller runs the same check and publishes it as the commit status `<git.statusContext>/check`. With the kernel, the kernel's Gate also decides: a change of a Stream file is at least Risk Class 2, a change of `installation.yaml` or `tombstones.yaml` Class 3 (the highest). Who may approve and merge is set in the Git service's branch protection.

## Reference

`SPEC.md` section 4.1 (files), section 4.3 (the Stream declaration), section 4.6 (lifecycle) and section 14 part 4 (`check`); the schema is [`schemas/stream.schema.json`](../../schemas/stream.schema.json).
