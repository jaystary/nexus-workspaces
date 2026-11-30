# Streams with the kernel

The Nexus Kernel (repository `nexus_v2`) is optional. An installation runs without it, and a Stream uses it only when its declaration says `usesKernel: true`. This guide says what changes, what the installation needs, and how to try it on the test host.

## What changes for a Stream

| | `usesKernel: false` | `usesKernel: true` |
|---|---|---|
| Work | no Task needed | every workload pod carries a Task label |
| Effects on other systems | none: no path out of the Stream | only through the kernel's Gate, which records each decision |
| Questions to people | none | a run can open a Hold and wait for a person's answer |
| Records | changes of the declaration | every effect leaves a signed record |
| Network | no path to the kernel | a path to the kernel's Client API (its HTTP API for people and workloads) |
| Going to sleep | `active` straight to `sleeping` or `detached` | only from `draining`, once the kernel confirms the Stream is quiesced (no new run may start) with no open run, Hold or timer |

A Task is a unit of work with its own id in the kernel; for a capability run, the kernel's `Begin` call derives it (for example `c-report-run`), and whoever starts the pod sets it as a label. The Task label is `<labelPrefix>/task` on every pod a team starts inside, for example:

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
- Turning it off: only while the Stream is `sleeping` or `detached` before the pull request (in its target branch), so a Stream cannot skip draining.

## Try it on the test host

This runs the kernel and the controller on the test host's Cilium base from [`first-stream.md`](first-stream.md) (steps 1 and 2 done; see [`../../deploy/throwaway-host/README.md`](../../deploy/throwaway-host/README.md) for the required k3s `--flannel-backend=none --disable-network-policy` flags and registry mirror). It needs three things this repository does not contain:

- **The kernel's handed-over build.** The kernel repository `nexus_v2`, built at the commit pinned in [`../../fixtures/kernel-contract/kernel-pin.json`](../../fixtures/kernel-contract/kernel-pin.json), hands over two directories on a Linux x86_64 machine: `/opt/nexus-kernel/<commit>/` (overridable via `KERNEL_HANDOVER_DIR`) with the binaries `kernel-node`, `kernel-worker`, `key-stand-in` (a stand-in signing service for the test host) and `decl`, and `/opt/nexus-kernel-image/<commit>/kernel.tar` (overridable via `KERNEL_IMAGE_DIR`), the kernel's multi-arch OCI image archive. The pin file holds the checksum of every binary and the archive's digest. How the kernel repository builds them is documented there.
- **A checkout of `nexus_v2`** for its Helm chart in `kernel/deploy`.
- **A Keycloak realm `throwaway` and a Forgejo repository `throwaway/declarations`** on the base. No script creates them; create them in the Keycloak and Forgejo admin consoles.

Build the controller as a Linux x86_64 binary (Rust toolchain of [`../../rust-toolchain.toml`](../../rust-toolchain.toml)):

```sh
cargo build --release --locked --manifest-path controller/Cargo.toml --bin workspace-controller
```

Push the kernel image and package the controller and `key-stand-in` into images in the base's registry. `oci-push.py` talks to the registry through a port-forward and checks its certificate against the base's CA; `package-binary` puts a binary on the base layers of the kernel archive and prints the new image's digest:

```sh
COMMIT=$(python3 -c 'import json; print(json.load(open("fixtures/kernel-contract/kernel-pin.json"))["commit"])')
IMG_DIGEST=$(python3 -c 'import json; print(json.load(open("fixtures/kernel-contract/kernel-pin.json"))["binaries"]["image_manifest_digest"])')
KERNEL_TAR="${KERNEL_IMAGE_DIR:-/opt/nexus-kernel-image/$COMMIT}/kernel.tar"
kubectl -n registry-sys get configmap registry-ca -o jsonpath='{.data.ca\.pem}' > reg-ca.pem
kubectl -n registry-sys port-forward svc/oci-registry 15000:5000 >/dev/null 2>&1 &
REG_PF=$!
python3 deploy/throwaway-host/scripts/oci-push.py --ca-file reg-ca.pem push-archive \
  --archive "$KERNEL_TAR" --repo nexus/kernel-node --tag "${COMMIT:0:8}" \
  --expected-digest "$IMG_DIGEST"
CTRL_DIGEST=$(python3 deploy/throwaway-host/scripts/oci-push.py --ca-file reg-ca.pem package-binary \
  --base-archive "$KERNEL_TAR" --binary controller/target/release/workspace-controller \
  --dest /usr/local/bin/workspace-controller --cmd serve --repo nexus/workspace-controller --tag 0.1.0)
SIGNER_DIGEST=$(python3 deploy/throwaway-host/scripts/oci-push.py --ca-file reg-ca.pem package-binary \
  --base-archive "$KERNEL_TAR" --binary /path/to/key-stand-in \
  --dest /usr/local/bin/key-stand-in \
  --repo nexus/key-stand-in --tag "${COMMIT:0:8}")
kill "$REG_PF"
```

`IMG_DIGEST` comes directly from `fixtures/kernel-contract/kernel-pin.json`. Then bring up the kernel (synced declaratively via multi-source Argo CD `Application/kernel`) and the controller. `KERNEL_CHART_DIR` is the kernel chart in your `nexus_v2` checkout; `CONTROLLER_IMAGE_DIGEST` and `KEY_STAND_IN_DIGEST` are the two digests just printed:

```sh
KERNEL_CHART_DIR=/path/to/nexus_v2/kernel/deploy \
CONTROLLER_IMAGE_DIGEST="$CTRL_DIGEST" \
KEY_STAND_IN_DIGEST="$SIGNER_DIGEST" \
  make throwaway-core-up
kubectl -n argocd-sys get application kernel
kubectl -n ws-core get pods
kubectl -n ws-ctrl get pods,lease
```

This pushes the kernel chart to the in-cluster OCI registry, reconciles `Application/kernel` in `argocd-sys` (layering `$declaration/kernel/enterprise.generated.yaml` beneath installation `valuesObject`) into `ws-core`, runs a pull-through proxy on node port 30500 (the node pulls `localhost:30500/nexus/...` from it), and deploys the controller into `ws-ctrl`, using [`../../deploy/throwaway-host/installation-kernel.yaml`](../../deploy/throwaway-host/installation-kernel.yaml). To bring up the complete four-layer acceptance stack (base, `throwaway-snapshots` CSI, `throwaway-gateway`, and core/controller — parameterized for `throwaway` or `harbor`), run `make throwaway-acceptance-up` as documented in [`../../deploy/throwaway-host/README.md`](../../deploy/throwaway-host/README.md). A Stream then comes up with steps 4 to 6 of `first-stream.md`, rendered with that file and [`../../deploy/throwaway-host/stream-kernel.yaml`](../../deploy/throwaway-host/stream-kernel.yaml) instead of the example files, plus `throwaway-images.yaml`; its pods need the Task label. `make throwaway-core-down` removes the kernel and the controller and keeps the base.

Two checks need no test host: `make verify-kernel-live` runs the controller's five kernel calls against the pinned kernel binaries, and `make e2e-sandbox` runs both tracks, with and without the kernel, in a sandbox namespace of an existing cluster.

## Without the core gateway

The core gateway is `agentgateway` `v1.7.0` (`SPEC.md` D22, [`../gateway-selection.md`](../gateway-selection.md)). On the test host it runs only after `make throwaway-gateway-up`; without it the Task budget handed to the gateway as a grant per step, the daily token caps and the data-class check are declared but nothing enforces them, and `installation-kernel.yaml` names a gateway Service that is not there.

## Reference

[`SPEC.md`](../../SPEC.md): [section 6](../../SPEC.md#6-a-stream-without-the-kernel-and-with-it) (a Stream with and without the kernel), [section 8](../../SPEC.md#8-the-kernel-boundary) (the kernel boundary), [section 4.6](../../SPEC.md#46-lifecycle) (draining and sleep), and rule A5 in [section 5.5](../../SPEC.md#55-admission-rules-on-the-host).

## Related

The Nexus Kernel is the separate repository `nexus_v2`; its `kernel/deploy` chart and its handed-over build are what this guide runs.
