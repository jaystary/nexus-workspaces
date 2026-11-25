# Runbook: Restore an `admin` Stream Control Plane (`WS9`)

**Scope:** Restoring the virtual Kubernetes API state (`data-vc-<stream>-0` SQLite volume) of an `access: admin` Stream from a CSI `VolumeSnapshot` (`SPEC.md` §§4.6, 10.1, 10.3, 10.4, `W39`, `U16`).
**Out of scope:** Application workload PVCs (each Stream's applications own their own backup/restore per `SPEC.md` §10.1) and `access: gitops` Streams (which rebuild virtual API state from Git through delivery).

> **Break-glass, single-writer, and verification status (`D16`, `W6`, `W37`, `U16`):**
> - Never scale `StatefulSet/vc-<stream>` by hand while delivery is reconciling it. Always transition the Stream's declaration (`streams/<stream>.yaml`) through Git to `lifecycle: sleeping` first so delivery sets `replicas: 0` cleanly and the controller removes synced workload pods and the delivery cluster registration.
> - Host-cluster PVC replacement and one-shot `/vcluster restore` execution use break-glass host administrator access granted per incident (`D16`); record every manual command on the incident issue.
> - Because `installation.storage.controlPlaneClass` uses `reclaimPolicy: Retain`, deleting the old PVC `data-vc-<stream>-0` preserves its underlying PersistentVolume (`PV`) and cloud disk until you explicitly clean it up after verification.
> - Every command block below first checks its precondition and prints `STOP: …` instead of acting when it does not hold; do not go on after a `STOP`.
> - The in-place restore of sections 1–7 (export, PVC replacement, `/vcluster restore`, wake) is verified by `python3 harness/probes/snapshots/snapshot_drill.py --live-namespace <ns>` and `--live-host` (section 10). Cross-zone hydration (section 8) and `--new-vcluster` (section 9) stay *(unverified; U16)*.

## 0. Placeholders

Set shell variables for the target Stream and installation (substitute values from `installation.yaml` and `streams/<stream>.yaml`):

```bash
export STREAM="<stream>"
export INSTALLATION="<installation.name>"
export NS="stream-${STREAM}"
export RELEASE="vc-${STREAM}"
export PVC="data-${RELEASE}-0"
export LOCK="${RELEASE}-snapshot-lock"
export LABEL_PREFIX="<installation.labelPrefix>"
export CP_STORAGE_CLASS="<installation.storage.controlPlaneClass>"
export CP_STORAGE_SIZE="<installation.sizes.<size>.controlPlane.storage>"
# The whole pools.controlPlane.nodeSelector map as JSON, every key of it, e.g. '{"pool":"cp","kubernetes.io/arch":"arm64"}':
export CP_NODE_SELECTOR='<pools.controlPlane.nodeSelector as JSON>'
# Optional pools.controlPlane.tolerations list as JSON, or '[]' when omitted:
export CP_TOLERATIONS='[]'
export VCLUSTER_IMAGE="<installation.rings.<ring>.images.vcluster>"
export K8S_IMAGE="<installation.rings.<ring>.images.kubernetes>"
# Only for a cross-installation move (section 9): the source <installation>/<stream>; empty otherwise.
export MOVE_FROM=""
export EXPECTED_SOURCE="${MOVE_FROM:-${INSTALLATION}/${STREAM}}"
```

---

## 1. Sleep the `admin` Stream (Declaration Change)

1. If `stream.usesKernel: true`:
   - Open and merge a declaration PR setting `stream.lifecycle: draining` in `streams/${STREAM}.yaml`.
   - Wait until the controller reports the Stream quiesced in the kernel (`quiesced == true` and zero open runs, holds, and timers via K4 `stream-open`).
2. Open and merge a declaration PR setting `stream.lifecycle: sleeping` in `streams/${STREAM}.yaml`.
3. Verify the control plane, host-side CoreDNS, and synced workload pods are all stopped before touching storage:

```bash
test "$(kubectl -n "${NS}" get statefulset "${RELEASE}" -o jsonpath='{.spec.replicas}')" = 0 \
  || echo "STOP: StatefulSet ${RELEASE} still wants replicas; wait for delivery to sync lifecycle: sleeping"
! kubectl -n "${NS}" get pod "${RELEASE}-0" >/dev/null 2>&1 \
  || echo "STOP: Pod ${RELEASE}-0 still exists"
test -z "$(kubectl -n "${NS}" get pods -l "vcluster.loft.sh/managed-by=${RELEASE}" -o name)" \
  || echo "STOP: synced workload pods still run"
```

Never replace `PVC/${PVC}` or run `/vcluster restore` while `Pod/${RELEASE}-0` exists.

---

## 2. Take the Stream's Snapshot Lease

The scheduled snapshot, the `PreSync` snapshot and this restore share one `Lease` (`SPEC.md` §10.1). Holding it stops a scheduled run from snapshotting a half-restored volume or pruning the snapshot you are about to pick. A job that finds it held waits up to 600 s and then fails with `lock-busy`, which is expected while you restore.

```bash
now="$(date -u +%Y-%m-%dT%H:%M:%S.000000Z)"
cat <<EOF | kubectl -n "${NS}" create -f - || echo "STOP: Lease ${LOCK} is held; a snapshot job runs (it ends within its activeDeadlineSeconds) or another restore is in progress"
apiVersion: coordination.k8s.io/v1
kind: Lease
metadata:
  name: ${LOCK}
spec:
  holderIdentity: restore/<incident-issue>
  leaseDurationSeconds: 86400
  acquireTime: "${now}"
  renewTime: "${now}"
EOF
```

`kubectl create` refuses an existing Lease, so only one holder gets it; retry until it succeeds. The 24-hour duration *(Vorschlag)* only matters if this runbook is abandoned: after it a job takes the Lease over. Release it in Step 7.

---

## 3. Select and Verify the Target `VolumeSnapshot`

List managed snapshots for the Stream and pick the desired `readyToUse == true` snapshot:

```bash
kubectl -n "${NS}" get volumesnapshots \
  -l "app.kubernetes.io/name=control-plane-snapshot,app.kubernetes.io/instance=${RELEASE}" \
  --sort-by=.metadata.creationTimestamp \
  -o custom-columns="NAME:.metadata.name,READY:.status.readyToUse,CREATED:.metadata.creationTimestamp,MODE:.metadata.annotations.${LABEL_PREFIX//./\\.}/snapshot-mode,STREAM:.metadata.labels.${LABEL_PREFIX//./\\.}/stream,INSTALLATION:.metadata.labels.${LABEL_PREFIX//./\\.}/installation"
```

Set `SNAP_NAME` and check that it is ready, of a known mode, and of this Stream and installation (or, for a move, of `MOVE_FROM`):

```bash
export SNAP_NAME="<selected-volumesnapshot-name>"
export SNAP_MODE="$(kubectl -n "${NS}" get volumesnapshot "${SNAP_NAME}" -o "jsonpath={.metadata.annotations['${LABEL_PREFIX//./\\.}/snapshot-mode']}")"
origin="$(kubectl -n "${NS}" get volumesnapshot "${SNAP_NAME}" -o "jsonpath={.metadata.labels['${LABEL_PREFIX//./\\.}/installation']}/{.metadata.labels['${LABEL_PREFIX//./\\.}/stream']}")"
test "$(kubectl -n "${NS}" get volumesnapshot "${SNAP_NAME}" -o jsonpath='{.status.readyToUse}')" = true \
  || echo "STOP: ${SNAP_NAME} is not readyToUse"
case "${SNAP_MODE}" in online-vcluster-kv|stopped-volume) ;; *) echo "STOP: ${SNAP_NAME} has no known snapshot-mode ('${SNAP_MODE}')" ;; esac
test "${origin}" = "${EXPECTED_SOURCE}" \
  || echo "STOP: ${SNAP_NAME} belongs to '${origin}', not '${EXPECTED_SOURCE}'; a move names its source in MOVE_FROM (section 9)"
```

---

## 4. Replace Control-Plane PVC from the `VolumeSnapshot`

1. Record the current PV name so the pre-restore volume remains recoverable if you need to roll back:

```bash
export OLD_PV="$(kubectl -n "${NS}" get pvc "${PVC}" -o jsonpath='{.spec.volumeName}' 2>/dev/null || true)"
echo "Retained pre-restore PV: ${OLD_PV:-none (the claim is already gone)}"
```

2. Delete the old PVC (`storage.controlPlaneClass` has `reclaimPolicy: Retain`, so `${OLD_PV}` transitions to `Released` without deleting the underlying volume); a claim that is already gone is fine:

```bash
kubectl -n "${NS}" delete pvc "${PVC}" --ignore-not-found --wait=true
```

3. Create the replacement PVC referencing `${SNAP_NAME}` as its `dataSource`:

```bash
! kubectl -n "${NS}" get pvc "${PVC}" >/dev/null 2>&1 || echo "STOP: ${PVC} still exists"
cat <<EOF | kubectl apply -f -
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: ${PVC}
  namespace: ${NS}
  labels:
    app: vcluster
    release: ${RELEASE}
spec:
  accessModes:
    - ReadWriteOnce
  storageClassName: ${CP_STORAGE_CLASS}
  resources:
    requests:
      storage: ${CP_STORAGE_SIZE}
  dataSource:
    apiGroup: snapshot.storage.k8s.io
    kind: VolumeSnapshot
    name: ${SNAP_NAME}
EOF
```

> **Expected behavior while PVC is `Pending`:** With `volumeBindingMode: WaitForFirstConsumer`, `${PVC}` remains `Pending` until either the Case A restore Pod (Step 5) or `Pod/${RELEASE}-0` on wake (Step 6) schedules onto a control-plane pool node and triggers volume hydration.

---

## 5. Materialize Consistent SQLite State (Mode-Dependent)

### Case A: `SNAP_MODE == "online-vcluster-kv"` (snapshot taken while awake)

Snapshots taken while the control plane was running contain a consistent key-value archive staged by `/vcluster snapshot` at `/data/snapshot-staging/state-snapshot.tar.gz` next to the file `source` that names its origin, alongside the live SQLite WAL files from that instant. Run a one-shot restore Pod on the control-plane pool: it refuses an archive whose `source` is not `${EXPECTED_SOURCE}` (also an archive without one) and otherwise replays it into a clean `/data/state.db` via `/vcluster restore`, which moves aside stale `/data/state.db`, `/data/state.db-wal`, and `/data/state.db-shm`, bumps revision by `+1000`, starts embedded `/binaries/kine` from the `kubernetes` initContainer to replay the archive, resets pod `nodeName`/status, and compacts (`loft-sh/vcluster` `v0.37.7` `pkg/snapshot/restoreclient.go`; verified by the drill). For a move, `RESTORE_FLAGS` is `--new-vcluster` (section 9).

```bash
test "${SNAP_MODE}" = online-vcluster-kv || echo "STOP: Case A is only for online-vcluster-kv snapshots"
export RESTORE_FLAGS="${MOVE_FROM:+--new-vcluster}"
export RESTORE_OPTS_B64="$(printf '{"type":"container","container":{"path":"/data/snapshot-staging/state-snapshot.tar.gz"}}' | base64 | tr -d '\n')"

cat <<EOF | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: ${RELEASE}-restore
  namespace: ${NS}
  labels:
    app.kubernetes.io/part-of: workspace-boundary
    app.kubernetes.io/name: control-plane-snapshot
    app.kubernetes.io/instance: ${RELEASE}
    app.kubernetes.io/component: manual-restore
    ${LABEL_PREFIX}/stream: ${STREAM}
    ${LABEL_PREFIX}/task: betrieb
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  priorityClassName: workspace-control-plane
  nodeSelector: ${CP_NODE_SELECTOR}
  tolerations: ${CP_TOLERATIONS}
  securityContext:
    runAsNonRoot: true
    runAsUser: 12345
    runAsGroup: 12345
    fsGroup: 12345
    seccompProfile:
      type: RuntimeDefault
  # Copies /binaries/kine needed by /vcluster restore -> k8s.StartBackingStore (vCluster v0.37.7 pkg/snapshot/store.go).
  initContainers:
    - name: kubernetes
      image: ${K8S_IMAGE}
      command: ["cp", "-r", "/kubernetes/.", "/binaries/"]
      securityContext:
        allowPrivilegeEscalation: false
        runAsNonRoot: true
        runAsUser: 12345
        runAsGroup: 12345
        capabilities:
          drop: ["ALL"]
        seccompProfile:
          type: RuntimeDefault
      resources:
        requests: {cpu: 40m, memory: 64Mi, ephemeral-storage: 256Mi}
        limits: {cpu: 100m, memory: 256Mi, ephemeral-storage: 512Mi}
      volumeMounts:
        - name: binaries
          mountPath: /binaries
  containers:
    - name: restore
      image: ${VCLUSTER_IMAGE}
      command:
        - sh
        - -c
        - |
          set -eu
          found="\$(cat /data/snapshot-staging/source 2>/dev/null || true)"
          if [ "\$found" != "\$EXPECTED_SOURCE" ]; then
            echo "refusing restore: the staged archive belongs to '\${found:-unknown}', not '\$EXPECTED_SOURCE'" >&2
            exit 3
          fi
          exec /vcluster restore ${RESTORE_FLAGS}
      env:
        - name: VCLUSTER_NAME
          value: ${RELEASE}
        - name: VCLUSTER_STORAGE_OPTIONS
          value: ${RESTORE_OPTS_B64}
        - name: EXPECTED_SOURCE
          value: ${EXPECTED_SOURCE}
      securityContext:
        allowPrivilegeEscalation: false
        runAsNonRoot: true
        runAsUser: 12345
        runAsGroup: 12345
        capabilities:
          drop: ["ALL"]
        seccompProfile:
          type: RuntimeDefault
      resources:
        requests: {cpu: 100m, memory: 128Mi, ephemeral-storage: 128Mi}
        limits: {cpu: 250m, memory: 512Mi, ephemeral-storage: 512Mi}
      volumeMounts:
        - name: data
          mountPath: /data
        - name: binaries
          mountPath: /binaries
        - name: vcluster-config
          mountPath: /var/lib/vcluster
          readOnly: true
        - name: tmp
          mountPath: /tmp
  volumes:
    - name: data
      persistentVolumeClaim:
        claimName: ${PVC}
    - name: binaries
      emptyDir: {}
    - name: vcluster-config
      secret:
        secretName: vc-config-${RELEASE}
    - name: tmp
      emptyDir: {}
EOF

# Wait for the Pod to end either way instead of only for success.
for _ in $(seq 1 120); do
  phase="$(kubectl -n "${NS}" get pod "${RELEASE}-restore" -o jsonpath='{.status.phase}')"
  case "${phase}" in Succeeded|Failed) break ;; esac
  sleep 5
done
kubectl -n "${NS}" logs "pod/${RELEASE}-restore" -c restore
test "${phase}" = Succeeded || echo "STOP: the restore Pod ended '${phase}'; read its log, do not wake the Stream"
kubectl -n "${NS}" delete pod "${RELEASE}-restore" --wait=true
```

> If `pod/${RELEASE}-restore` fails, its log says why: a refused archive (`refusing restore: …`, exit 3) or a failed replay, after which `/vcluster restore` reverts its `.backup` files (`loft-sh/vcluster` `v0.37.7` `pkg/snapshot/restoreclient.go`). Do NOT wake the Stream until restore succeeds.

### Case B: `SNAP_MODE == "stopped-volume"` (snapshot taken while `sleeping` at 0 replicas)

No restore Pod is required: `/data/state.db` was already cleanly closed when the `VolumeSnapshot` was taken. Proceed directly to Step 6. A stopped-volume snapshot is restored only into its own Stream and installation; it is never moved (section 9).

---

## 6. Wake the `admin` Stream and Verify Consistency

1. Open and merge a declaration PR setting `stream.lifecycle: active` in `streams/${STREAM}.yaml`.
2. Wait for delivery to reconcile `StatefulSet/${RELEASE}` to `replicas: 1` and for `Pod/${RELEASE}-0` to become `Ready`:

```bash
kubectl -n "${NS}" rollout status "statefulset/${RELEASE}" --timeout=5m || echo "STOP: the control plane did not become Ready"
kubectl -n "${NS}" get pvc "${PVC}" -o wide
```

3. Verify virtual cluster API health, expected namespaces/objects, and RBAC (`ClusterRoleBinding/workspace-members`) using the team's OIDC login (`aud: stream-<name>`) or exported access kubeconfig during break-glass verification:

```bash
# Example read-only verification against the restored virtual API server
kubectl --kubeconfig "<restored-vcluster-kubeconfig>" get ns,crds,configmaps -A
kubectl --kubeconfig "<restored-vcluster-kubeconfig>" get clusterrolebinding workspace-members
```

4. Verify the controller reconciles delivery registration and `/openid/v1/jwks` static key-set registration without errors.

---

## 7. Release the Lease and Take a Fresh Snapshot

Only after Step 6 shows the restored state intact:

```bash
holder="$(kubectl -n "${NS}" get lease "${LOCK}" -o jsonpath='{.spec.holderIdentity}')"
case "${holder}" in restore/*) kubectl -n "${NS}" delete lease "${LOCK}" ;; *) echo "STOP: ${LOCK} is held by '${holder}', not by this restore" ;; esac
kubectl -n "${NS}" create job "${RELEASE}-post-restore-snap" --from="cronjob/${RELEASE}-snapshot"
kubectl -n "${NS}" wait --for=condition=Complete "job/${RELEASE}-post-restore-snap" --timeout=40m \
  || echo "STOP: the post-restore snapshot failed; read: kubectl -n ${NS} logs job/${RELEASE}-post-restore-snap"
kubectl -n "${NS}" delete job "${RELEASE}-post-restore-snap"
```

Only after the Stream team confirms virtual API state is intact, delete the retained pre-restore PV (`${OLD_PV}`) and its underlying cloud volume per break-glass cleanup policy.

---

## 8. Cross-Zone Restore (Availability Zone Loss, `SPEC.md` §10.1, `U16`)

EBS snapshots are stored regionally (independent of any single Availability Zone), while `storage.controlPlaneClass` uses `volumeBindingMode: WaitForFirstConsumer` *(cross-zone hydration unverified; U16)*. A cross-zone restore needs a host with more than one zone: the throwaway host has one node and one zone, so neither drill mode shows it, and it stays an open `U16` item until it runs on such a host.

1. Follow Steps 1–4 above while the failed AZ is cordoned/drained, and add `"topology.kubernetes.io/zone": "<healthy-zone>"` to `CP_NODE_SELECTOR` for the Case A restore Pod in Step 5 so the replacement PVC binds in the healthy zone.
2. Confirm the newly hydrated PV bound in the healthy Availability Zone:

```bash
export NEW_PV="$(kubectl -n "${NS}" get pvc "${PVC}" -o jsonpath='{.spec.volumeName}')"
kubectl get pv "${NEW_PV}" -o jsonpath='{.spec.nodeAffinity.required.nodeSelectorTerms[*].matchExpressions}{"\n"}'
```

3. Complete Step 5 (if `online-vcluster-kv`), Step 6 (wake the Stream) and Step 7. `Pod/${RELEASE}-0` schedules onto a control-plane node in the new zone matching `${NEW_PV}`'s topology affinity.

---

## 9. Cross-Installation Move (`SPEC.md` §§4.6, 10.4)

Moving an `admin` Stream to another installation (or changing its Factory under `D10`) carries its virtual API objects, not its host-side identity. It moves only as the `/vcluster snapshot` archive (`online-vcluster-kv`), replayed in the target with `--new-vcluster`, which drops the source host's `kube-root-ca.crt` ConfigMaps and syncer mappings *(unverified; U16, read from `loft-sh/vcluster` `v0.37.7` `pkg/snapshot/restoreclient.go`)*. A `stopped-volume` snapshot is never moved: its raw database carries the source host's mappings, and Step 3 refuses it against another installation anyway.

### In the source installation

1. Announce a write freeze to the Stream's administrators: changes after the export in step 2 do not move. Transition `streams/${STREAM}.yaml` to `lifecycle: draining` and, if `usesKernel: true`, wait for K4 `quiesced == true` and zero open runs, holds, and timers. The control plane still runs.
2. Take the move's archive while draining (the job takes an `online-vcluster-kv` snapshot because the control plane runs):

```bash
test "$(kubectl -n "${NS}" get statefulset "${RELEASE}" -o jsonpath='{.status.readyReplicas}')" = 1 \
  || echo "STOP: the control plane must run for the move's export"
kubectl -n "${NS}" create job "${RELEASE}-move-snap" --from="cronjob/${RELEASE}-snapshot"
kubectl -n "${NS}" wait --for=condition=Complete "job/${RELEASE}-move-snap" --timeout=40m || echo "STOP: the move export failed"
kubectl -n "${NS}" delete job "${RELEASE}-move-snap"
```

   Select the newest `readyToUse == true` `online-vcluster-kv` snapshot (`SNAP_NAME`, Step 3). Snapshot application workload PVCs separately according to each application's procedure.
3. Transition `streams/${STREAM}.yaml` to `lifecycle: sleeping` and confirm Step 1's checks.
4. Read the underlying cloud snapshot ID (`snapshotHandle`) from the bound `VolumeSnapshotContent`, and copy/re-encrypt it with the target installation's KMS key (and target AWS account/region if different) so the target installation's CSI driver can restore from it:

```bash
export VSC_OBJ="$(kubectl -n "${NS}" get volumesnapshot "${SNAP_NAME}" -o jsonpath='{.status.boundVolumeSnapshotContentName}')"
export CLOUD_SNAP_ID="$(kubectl get volumesnapshotcontent "${VSC_OBJ}" -o jsonpath='{.status.snapshotHandle}')"
echo "Source cloud snapshot handle: ${CLOUD_SNAP_ID}"
```

### In the target installation

5. Declare `streams/${STREAM}.yaml` in the target installation's declaration repository initially in **`lifecycle: sleeping`** (`SPEC.md` §§4.6, 10.4). Wait for delivery to create `Namespace/stream-${STREAM}`, boundary quotas/policies, and `StatefulSet/vc-${STREAM}` at `replicas: 0`.
6. Set the placeholders of section 0 for the target, with `MOVE_FROM="<source-installation>/${STREAM}"`. Take the Lease (Step 2). Create a pre-provisioned `VolumeSnapshotContent` (`source.snapshotHandle: <target-cloud-snap-id>`, `deletionPolicy: Retain` during migration) and a matching `VolumeSnapshot` in `stream-${STREAM}` bound to it, carrying the source's labels `${LABEL_PREFIX}/stream: ${STREAM}`, `${LABEL_PREFIX}/installation: <source-installation>` and the annotation `${LABEL_PREFIX}/snapshot-mode: online-vcluster-kv`.
7. Run Steps 3–5 (Case A replays the archive with `--new-vcluster`, and only an archive whose `source` is `${MOVE_FROM}`).
8. Restore any application workload volumes into `stream-${STREAM}`.
9. Open and merge a declaration PR setting `lifecycle: active` in the target installation (`sleeping` -> `active`), then run Steps 6 and 7. Nothing of the source's host-side identity comes along; the target issues it anew, and whatever held the old one must take the new:
   - **Identity registration:** deferred until **first wake** (`SPEC.md` §§4.6, 10.4). On wake, the target controller reads `/openid/v1/jwks` from `https://vc-${STREAM}.stream-${STREAM}.svc:443/openid/v1/jwks` and registers that static key set with the target identity service; the source's registration is removed with the source Stream (step 10).
   - **Certificates and keys:** the target control plane runs with its own certificate authority, serving certificate and ServiceAccount signing key from the target's host Secrets, not from the database *(unverified; U16)*. Access kubeconfigs, `vc-${STREAM}-access`, and ServiceAccount tokens issued in the source stop working: hand out the target's access kubeconfig and re-create long-lived token Secrets inside the virtual cluster.
   - **Workload identities and delivery:** synced workload pods receive SPIFFE SVIDs of the target's trust domain (`ClusterSPIFFEID`), and the target controller creates the delivery cluster registration `workspace-cluster-${STREAM}`; anything that trusted the source's trust domain must trust the target's.
   - Verify virtual API access, OIDC login (`aud: stream-${STREAM}`), and workload connectivity at the target endpoints.

### Source cleanup

10. After verifying the target Stream is healthy, transition the source Stream to `lifecycle: detached`, wait for delivery and the controller to prune all cluster-scoped/cross-namespace objects and registrations, and execute the Class 3 deletion PR adding `${STREAM}` to the source installation's `tombstones.yaml` with the owner's go (`SPEC.md` §4.6). The name remains tombstoned in the source installation; old kernel journals remain read-only in the source kernel.

---

## 10. Throwaway Host and Drill (`WS9`)

The throwaway host has only `local-path` storage. `make throwaway-snapshots-up` (after `make throwaway-base-up`) adds the upstream VolumeSnapshot CRDs, the snapshot controller and the `csi-driver-host-path` plugin (`deploy/throwaway-snapshots`), with the StorageClass `csi-hostpath-retain` (`Retain`) and the VolumeSnapshotClass `csi-hostpath-snapclass` (`Delete`) for `storage.controlPlaneClass` and `storage.volumeSnapshotClass`. Only the plugin container runs privileged; its sidecars run unprivileged. `make throwaway-snapshots-down` removes what `-up` made, the CRDs included when `-up` created them, and lets the driver delete the data of its Released volumes; it stops and lists instead while a claim of the add-on's StorageClass (also a `Pending` one), a volume of the driver that is not `Released`, any VolumeSnapshot or VolumeSnapshotContent, or a VolumeSnapshotClass of another release exists.

- The hostpath driver takes a snapshot as a tar of the volume directory while the control plane keeps writing; the add-on sets `TAR_OPTIONS` so GNU tar does not fail the snapshot when the SQLite WAL changes while it is read, which it otherwise does on every snapshot of an awake control plane. For an `online-vcluster-kv` snapshot only the staged archive in it is consistent, so Case A (Step 5) is required; never wake from such a snapshot without the restore Pod.
- The drill runs the steps of this runbook with one command and verifies the restored virtual API state (sentinel objects intact, at least one write started inside the backup window, the write sequence restored as a gap-free prefix that holds every write acknowledged before the backup started and none started after it ended):

```bash
# Namespace-scoped sandbox without the snapshot API (no CSI snapshot, no Argo CD hook):
python3 harness/probes/snapshots/snapshot_drill.py --live-namespace <sandbox-namespace>
# Throwaway host with the add-on and Argo CD (first sync, scheduled and PreSync snapshots, planted failing hook, restore):
python3 harness/probes/snapshots/snapshot_drill.py --live-host
```
