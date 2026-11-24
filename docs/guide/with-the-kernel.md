# Streams with the kernel

The Nexus Kernel (repository `nexus_v2`) is optional. An installation runs without it, and a Stream uses it only when its declaration says `usesKernel: true`. This guide says what changes, what the installation needs, and how to try it on the test host.

## What changes for a Stream

| | `usesKernel: false` | `usesKernel: true` |
|---|---|---|
| Work | no Task needed | every workload pod carries a Task label |
| Effects on other systems | none: no path to a binding adapter | only through the kernel's Gate, which records each decision |
| Questions to people | none | a run can open a Hold and wait for a person's answer |
| Records | changes of the declaration | every effect leaves a signed record |
| Network | no path to the kernel | a path to the kernel's Client API |
| Going to sleep | `active` straight to `sleeping` or `detached` | only from `draining`, once the kernel confirms the Stream is quiesced with no open run, Hold or timer |

The Task label is `<labelPrefix>/task` on every pod a team starts inside, for example:

```yaml
metadata:
  labels:
    ws.throwaway.example.invalid/task: c-report-run
```

Its value is lowercase letters, digits, `.`, `_` and `-`, at most 63 characters, and never `betrieb`, which is reserved for the layer's own pods. The host refuses a pod without it.

## What the installation needs

- The kernel deployed in the host cluster from the kernel repository's `kernel/deploy` chart, as part of the core.
- The trust root (SPIRE): the controller and the kernel talk over mutual TLS with SPIFFE identities, so that path works while the identity service is down. Each Stream's workloads get `spiffe://<trust domain>/stream/<name>` when they mount a read-only `csi.spiffe.io` volume.
- A Prometheus-compatible query endpoint for the hourly usage of each Stream's pods.
- The `core` block in `installation.yaml` (see [`installation.md`](installation.md)). Without it, `check` and the charts refuse any Stream with `usesKernel: true`.
- `charts/installation` then renders the controller with its SPIFFE sidecar, the kernel's signing keys (a key list ConfigMap) and the kernel address.

## What the controller asks the kernel

Only these, and nothing that starts or steps a run:

- **Gate** on every pull request against the declaration repository. The merge needs the status `<git.statusContext>/gate`. A Stream file is at least Risk Class 2; `installation.yaml` and `tombstones.yaml` are Class 3.
- **stream-quiesce** after `draining` merges, and **stream-resume** after `active` merges: no new runs start in between.
- **stream-open** before a `draining` Stream may go to `sleeping` or `detached`: it must be quiesced with no open run, Hold or timer.
- **usage-append** every hour: each Stream's host CPU, memory, storage and own-pool nodes under its standing Task `betrieb/<stream>`, by a key per hour so a retry never books twice. This also happens for Streams with `usesKernel: false` in an installation with the kernel.

People who call the kernel's Client API use a token from the same identity service with the audience `core.kernelAudience`; a token for a Stream (`stream-<name>`) is refused there.

## Switching

- Turning the kernel on: set `usesKernel: true` by pull request; the Stream's pods must carry Task labels from then on.
- Turning it off: only while the Stream is `sleeping` or `detached` at the base of the pull request, so a Stream cannot skip draining.

## Try it on the test host

This needs the kernel repository's handed-over build: its `kernel/deploy` chart, the kernel image archive and the `key-stand-in` binary, at the commit pinned in [`../../fixtures/kernel-contract/kernel-pin.json`](../../fixtures/kernel-contract/kernel-pin.json). On top of `make throwaway-base-up`:

```sh
KERNEL_CHART_DIR=/path/to/nexus_v2/kernel/deploy \
CONTROLLER_IMAGE_DIGEST="$CTRL_DIGEST" \
KEY_STAND_IN_DIGEST="$SIGNER_DIGEST" \
  make throwaway-core-up
kubectl -n ws-core get pods
kubectl -n ws-ctrl get pods,lease
```

The two digests come from pushing the controller and `key-stand-in` images into the base's registry, as Part 3.1 of [`../walkthrough.md`](../walkthrough.md) shows. The declarations used there are [`../../deploy/throwaway-host/installation-kernel.yaml`](../../deploy/throwaway-host/installation-kernel.yaml) and [`../../deploy/throwaway-host/stream-kernel.yaml`](../../deploy/throwaway-host/stream-kernel.yaml); the Stream then comes up with the same chart steps as in [`first-stream.md`](first-stream.md). `make throwaway-core-down` removes the kernel and the controller and keeps the base.

`make verify-kernel-live` runs the controller's five kernel calls against the pinned kernel binaries without a cluster; `make e2e-sandbox` runs both tracks, with and without the kernel, in a sandbox namespace of a cluster.

## Not built yet

No gateway product is chosen. So the Task budget handed to the gateway as a grant per step, the daily token caps and the data-class check are declared but nothing enforces them; `installation-kernel.yaml` names a gateway Service that the test host does not run.

## Reference

`SPEC.md` section 6 (a Stream with and without the kernel), section 8 (the kernel boundary), section 4.6 (draining and sleep) and rule A5 in section 5.5.
