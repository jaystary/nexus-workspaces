# Operate Streams

Sleep and wake, snapshots and restore, upgrades, key rotation, deletion, and what to look at when a Stream does not come up. In the commands, `<name>` is the Stream's name and `<prefix>` the installation's `labelPrefix`.

## Sleep and wake

A Stream sleeps and wakes only through its declaration, never on connection. Change `lifecycle` by pull request:

```yaml
stream:
  name: sandbox
  lifecycle: sleeping     # was: active
```

On sleep, delivery scales the control plane and the host-side DNS to zero and drops the Stream's root Application; the controller removes the Stream's registration at delivery, waits until no control-plane pod runs, and deletes the synced workload pods; an own node pool then empties. The namespace, its boundary, all volumes, Services and the virtual cluster's state stay. On wake (`lifecycle: active`) the control plane starts again, the controller registers it, and the syncer recreates the pods from the virtual state. A pod inside that no controller (Deployment, StatefulSet, Job …) owns is gone after a sleep, so keep state in volumes.

A Stream with `usesKernel: true` goes `active` → `draining` → `sleeping`; the step out of `draining` passes the Gate only once the kernel reports it quiesced with no open run, Hold or timer. Without the kernel, `active` → `sleeping` is allowed directly.

On the test host of [`first-stream.md`](first-stream.md), set `lifecycle: sleeping` in your copy of `streams/sandbox.yaml`, re-render and apply `charts/boundary` (step 4), re-render `vc-values.yaml` (step 5), and upgrade the release in place:

```sh
vcluster create vc-sandbox -n stream-sandbox --upgrade \
  --connect=false --create-namespace=false -f vc-values.yaml
```

Without a running controller the synced pods keep running after the control plane stops; removing them is the controller's job.

## Snapshots and restore

Only `access: admin` Streams are snapshotted, because no file holds what their administrators made inside; a `gitops` Stream rebuilds from Git. For each `admin` Stream the boundary chart writes:

- a CronJob `vc-<name>-snapshot` that every `snapshots.everyHours` takes a consistent backup of the control plane (the control plane's own export while it runs, a plain volume snapshot while it is stopped) and keeps the newest `snapshots.keep`; an unchanged sleeping Stream keeps its last snapshot;
- a `PreSync` hook Job `vc-<name>-presync-snapshot` that, before Argo CD changes the control plane's version or images, takes a fresh snapshot and stops the sync if it fails.

One Lease, `vc-<name>-snapshot-lock`, keeps the scheduled run, the hook and a restore from overlapping. A failed job states why in its termination message: `lock-busy`, `stage-lock-busy`, `stage-timeout`, `stage-failed`, `exec-deadline`, `snapshot-failed`, `snapshot-timeout` or `pvc-missing`.

```sh
kubectl -n stream-<name> get cronjobs,jobs,leases
kubectl -n stream-<name> get volumesnapshots \
  -l app.kubernetes.io/name=control-plane-snapshot,app.kubernetes.io/instance=vc-<name>
```

The installation must name a StorageClass and a VolumeSnapshotClass that can snapshot (`storage.*`) and a snapshot image on the ring (`images.snapshot`). On the test host, `make throwaway-snapshots-up` adds a snapshot-capable driver for one node with the classes `csi-hostpath-retain` and `csi-hostpath-snapclass`; point `storage.controlPlaneClass` at the first. `make throwaway-snapshots-down` removes it.

To restore, follow the runbook [`../runbooks/restore-admin-stream.md`](../runbooks/restore-admin-stream.md): put the Stream to sleep, take the Lease, pick a ready snapshot of this Stream, replace the control-plane volume from it, replay the export when it is an online snapshot, wake the Stream and check it, release the Lease. Every step checks its precondition and prints `STOP` instead of acting. The scheduled and pre-upgrade snapshots, a ring upgrade through Argo CD stopped by a failing hook, and the in-place restore have run on the test host (`harness/probes/snapshots/snapshot_drill.py --live-host`); a restore into another zone or host cluster, a restore into a new virtual cluster (a move to another installation), and the plain snapshot of a stopped volume have not.

## Upgrade a Stream or the layer

A Stream's versions come from its ring. An upgrade is a pull request on the ring's pins in `installation.yaml` (`vclusterChart`, `boundaryChart`, `kubernetesVersion`, `images`), one ring after the other; a single Stream moves by changing its `ring`. `check` refuses a lower `kubernetesVersion` for a ring and a move to a ring with a lower one, because a virtual cluster's state does not go back a version. An `admin` Stream gets its pre-upgrade snapshot first. While the one control-plane replica restarts, the Stream's API is unavailable; its workloads keep running on the host. On the test host, re-render and run `vcluster create … --upgrade` as for sleep above.

The layer itself (its charts and the controller) has no release process yet: a new controller is a new `controller.image.digest` and a re-render of `charts/installation`, applied the way the operator applied it first (see [`installation.md`](installation.md#bringing-an-installation-up)).

## Keys and secrets

| What | Who rotates it | What to do |
|---|---|---|
| Each Stream's service-account keys at the identity service | the controller, every hour and after a control-plane restart | nothing |
| The controller's own token and, with the kernel, its SPIFFE certificate | Kubernetes and the SPIFFE helper | nothing; both reload without a restart |
| Delivery's access to each awake Stream | the controller, every 10 minutes | nothing |
| Git webhook keys (Secret `controller.webhookSecretName`) | the operator, every 90 days | see below |
| The kernel's signing keys (the key list ConfigMap, with the kernel) | the operator | the controller reads the list at start: restart it after a change |

The webhook Secret holds `current` and, during a rotation, `previous`; the controller accepts a webhook signed with either and reads the files on each delivery. Rotate in three steps: move the old key to `previous` and put a new one in `current`; change the webhook's secret in Git to the new key; remove `previous`. On the test host the Secret can be written like this (the real installation's secret provisioning writes it there):

```sh
kubectl -n <controller.namespace> create secret generic <controller.webhookSecretName> \
  --from-literal=current="$(openssl rand -hex 32)" --from-literal=previous="$OLD_KEY" \
  --dry-run=client -o yaml | kubectl apply -f -
```

After a kernel key list change: `kubectl -n <controller.namespace> rollout restart deploy/workspace-controller`.

## Delete a Stream

Deletion starts from `detached`. Once delivery and the controller have removed everything outside the namespace, one pull request removes `streams/<name>.yaml` and adds the name to `tombstones.yaml`; `check` refuses it otherwise, and, with the kernel, the kernel's Gate checks live that nothing is left. Then an administrator removes what stays: sets `<prefix>/deletion-approved=true` on the namespace (the host refuses the deletion without it) and deletes the namespace and the retained volumes. The name is never used again in this installation.

## When a Stream does not come up

1. **The pull request.** The status `<git.statusContext>/check` lists the findings; run `workspace-controller check` locally (see [`declare-a-stream.md`](declare-a-stream.md)).
2. **Delivery.** `kubectl -n <delivery.namespace> get application stream-<name>` shows sync and health.
3. **The namespace.** `kubectl get namespace stream-<name> --show-labels`, then `kubectl -n stream-<name> get pods,pvc,events`.
4. **The control plane.** `kubectl -n stream-<name> logs vc-<name>-0 -c syncer`. A pod stuck in `Pending` often means no node carries the control-plane pool's label, or the volume's StorageClass is missing.
5. **Refused pods.** Events and `kubectl` errors name the admission rule, e.g. `workspace-admission-a5-task-label`; `kubectl get validatingadmissionpolicies` lists them. A refused pod usually lacks the pool's node selector, the `restricted` settings, a Task label in a kernel Stream, or has a grace period above 30 seconds.
6. **Quota.** `kubectl -n stream-<name> describe resourcequota`.
7. **The controller.** `kubectl -n <controller.namespace> logs deploy/workspace-controller` (JSON lines). `/readyz` on port 8081 reports `not-ready` with a reason, e.g. `metering-auth-config-error` when the kernel refuses its credentials.
8. **The host.** `python3 harness/preflight.py --dry-run` lists the host checks; the commands of [`../host-prerequisites.md`](../host-prerequisites.md) read each one back.

When a shared service is down, running workloads keep running: without identity no new logins; without Git or delivery no declaration changes, and so no sleep or wake; without the registry no pod whose image is not cached; in an installation with the kernel, without the kernel no merges of declarations.

## Reference

[`SPEC.md`](../../SPEC.md): [section 4.6](../../SPEC.md#46-lifecycle) (lifecycle and deletion), [section 10.1](../../SPEC.md#101-failure-and-restore-of-a-workspaces-state) (snapshots and restore), [section 10.2](../../SPEC.md#102-when-a-zentrale-service-or-the-core-is-down) (outages), [sections 7.1](../../SPEC.md#71-identity) and [7.2](../../SPEC.md#72-git) (rotation intervals), and [section 5.5](../../SPEC.md#55-admission-rules-on-the-host) (admission rules).
