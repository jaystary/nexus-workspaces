# Runbook: Restore an `admin` Stream Control Plane (`WS9`)

**Scope:** Restoring the virtual Kubernetes API state (`data-vc-<stream>-0` SQLite volume) of an `access: admin` Stream from a CSI `VolumeSnapshot` (`SPEC.md` §§4.6, 10.1, 10.3, 10.4, `W39`, `U16`).
**Out of scope:** Application workload PVCs (each Stream's applications own their own backup/restore per `SPEC.md` §10.1) and `access: gitops` Streams (which rebuild virtual API state from Git through delivery).

> **Break-glass, single-writer, and verification status (`D16`, `W6`, `W37`, `U16`):**
> - Never scale `StatefulSet/vc-<stream>` by hand while delivery is reconciling it. Always transition the Stream's declaration (`streams/<stream>.yaml`) through Git to `lifecycle: sleeping` first so delivery sets `replicas: 0` cleanly and the controller removes synced workload pods and the delivery cluster registration.
> - Host-cluster PVC replacement and one-shot `/vcluster restore` execution use break-glass host administrator access granted per incident (`D16`); record every manual command on the incident issue.
> - Because `installation.storage.controlPlaneClass` uses `reclaimPolicy: Retain`, deleting the old PVC `data-vc-<stream>-0` preserves its underlying PersistentVolume (`PV`) and cloud disk until you explicitly clean it up after verification.
> - Runtime behavior of `/vcluster snapshot`, `/vcluster restore`, `--new-vcluster`, and EBS CSI cross-AZ hydration below is derived from `loft-sh/vcluster` `v0.37.7` source and Kubernetes CSI documentation and remains *(unverified; U16)* until proven by `python3 harness/probes/snapshots/snapshot_drill.py --live-host` on the throwaway host; `--live-namespace <ns>` runs the same restore path in a namespace-scoped sandbox without the snapshot API (section 8).

## 0. Placeholders

Set shell variables for the target Stream and installation (substitute values from `installation.yaml` and `streams/<stream>.yaml`):

```bash
export STREAM="<stream>"
export NS="stream-${STREAM}"
export RELEASE="vc-${STREAM}"
export PVC="data-${RELEASE}-0"
export LABEL_PREFIX="<installation.labelPrefix>"
export CP_STORAGE_CLASS="<installation.storage.controlPlaneClass>"
export CP_STORAGE_SIZE="<installation.sizes.<size>.controlPlane.storage>"
export CP_POOL_LABEL_KEY="<pools.controlPlane.nodeSelector key>"
export CP_POOL_LABEL_VAL="<pools.controlPlane.nodeSelector value>"
export VCLUSTER_IMAGE="<installation.rings.<ring>.images.vcluster>"
export K8S_IMAGE="<installation.rings.<ring>.images.kubernetes>"
```

---

## 1. Sleep the `admin` Stream (Declaration Change)

1. If `stream.usesKernel: true`:
   - Open and merge a declaration PR setting `stream.lifecycle: draining` in `streams/${STREAM}.yaml`.
   - Wait until the controller reports the Stream quiesced in the kernel (`quiesced == true` and zero open runs, holds, and timers via K4 `stream-open`).
2. Open and merge a declaration PR setting `stream.lifecycle: sleeping` in `streams/${STREAM}.yaml`.
3. Verify the control plane, host-side CoreDNS, and synced workload pods are all stopped before touching storage:

```bash
kubectl -n "${NS}" get statefulset "${RELEASE}" -o jsonpath='{.spec.replicas} {.status.readyReplicas}{"\n"}'
# Expected: 0 (or 0 <empty>)

kubectl -n "${NS}" get pod "${RELEASE}-0"
# Expected: Error from server (NotFound)

kubectl -n "${NS}" get pods -l "vcluster.loft.sh/managed-by=${RELEASE}"
# Expected: No resources found
```

Wait until **all three** checks confirm zero running pods. Never replace `PVC/${PVC}` or run `/vcluster restore` while `Pod/${RELEASE}-0` exists.

---

## 2. Select and Verify the Target `VolumeSnapshot`

List managed snapshots for the Stream and pick the desired `readyToUse == true` snapshot:

```bash
kubectl -n "${NS}" get volumesnapshots \
  -l "app.kubernetes.io/name=control-plane-snapshot,app.kubernetes.io/instance=${RELEASE}" \
  --sort-by=.metadata.creationTimestamp \
  -o custom-columns="NAME:.metadata.name,READY:.status.readyToUse,RESTORE_SIZE:.status.restoreSize,CREATED:.metadata.creationTimestamp,MODE:.metadata.annotations.${LABEL_PREFIX//./\\.}/snapshot-mode,TRIGGER:.metadata.annotations.${LABEL_PREFIX//./\\.}/snapshot-trigger"
```

Set `SNAP_NAME` and inspect its mode and bound `VolumeSnapshotContent`:

```bash
export SNAP_NAME="<selected-volumesnapshot-name>"

kubectl -n "${NS}" get volumesnapshot "${SNAP_NAME}" -o jsonpath='{.status.readyToUse} {.status.boundVolumeSnapshotContentName} {.status.restoreSize}{"\n"}'
# Must print: true snapcontent-... <size>

export SNAP_MODE="$(kubectl -n "${NS}" get volumesnapshot "${SNAP_NAME}" \
  -o "jsonpath={.metadata.annotations['${LABEL_PREFIX}/snapshot-mode']}")"
echo "Snapshot mode: ${SNAP_MODE}"
# Either: online-vcluster-kv  OR  stopped-volume
```

---

## 3. Replace Control-Plane PVC from the `VolumeSnapshot`

1. Record the current PV name so the pre-restore EBS volume remains recoverable if you need to roll back:

```bash
export OLD_PV="$(kubectl -n "${NS}" get pvc "${PVC}" -o jsonpath='{.spec.volumeName}' 2>/dev/null || true)"
echo "Retained pre-restore PV: ${OLD_PV}"
```

2. Delete the old PVC (`storage.controlPlaneClass` has `reclaimPolicy: Retain`, so `${OLD_PV}` transitions to `Released` without deleting the underlying volume):

```bash
kubectl -n "${NS}" delete pvc "${PVC}" --wait=true
```

3. Create the replacement PVC referencing `${SNAP_NAME}` as its `dataSource`:

```bash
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

> **Expected behavior while PVC is `Pending`:** With `volumeBindingMode: WaitForFirstConsumer`, `${PVC}` remains `Pending` until either the Case A restore Pod (Step 4) or `Pod/${RELEASE}-0` on wake (Step 5) schedules onto a control-plane pool node and triggers zonal EBS volume hydration. If a scheduled `CronJob/${RELEASE}-snapshot` tick fires while `${PVC}` is `Pending`, it intentionally exits non-zero (`PVC ... is in phase 'Pending', expected 'Bound'`) without creating a snapshot; this clears automatically as soon as `${PVC}` binds.

---

## 4. Materialize Consistent SQLite State (Mode-Dependent)

### Case A: `SNAP_MODE == "online-vcluster-kv"` (snapshot taken while awake)

Snapshots taken while the control plane was running contain a consistent key-value archive staged by `/vcluster snapshot` at `/data/snapshot-staging/state-snapshot.tar.gz`, alongside the live SQLite WAL files from that instant. Run a one-shot restore Pod on the control-plane pool to replay the consistent archive into a clean `/data/state.db` via `/vcluster restore` *(unverified; U16: per `loft-sh/vcluster` `v0.37.7` `pkg/snapshot/restoreclient.go`, `/vcluster restore` moves aside stale `/data/state.db`, `/data/state.db-wal`, and `/data/state.db-shm`, bumps revision by `+1000`, starts embedded `/binaries/kine` from the `kubernetes` initContainer to replay the archive, resets pod `nodeName`/status, and compacts)*:

```bash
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
  nodeSelector:
    ${CP_POOL_LABEL_KEY}: ${CP_POOL_LABEL_VAL}
  securityContext:
    runAsNonRoot: true
    runAsUser: 12345
    runAsGroup: 12345
    fsGroup: 12345
    seccompProfile:
      type: RuntimeDefault
  # Copies /binaries/kine needed by /vcluster restore -> k8s.StartBackingStore (vCluster v0.37.7 pkg/snapshot/store.go; unverified, U16).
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
      command: ["/vcluster", "restore"]
      env:
        - name: VCLUSTER_NAME
          value: ${RELEASE}
        - name: VCLUSTER_STORAGE_OPTIONS
          value: ${RESTORE_OPTS_B64}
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

kubectl -n "${NS}" wait --for=jsonpath='{.status.phase}'=Succeeded "pod/${RELEASE}-restore" --timeout=10m
kubectl -n "${NS}" logs "pod/${RELEASE}-restore" -c restore
kubectl -n "${NS}" delete pod "${RELEASE}-restore" --wait=true
```

> If `pod/${RELEASE}-restore` fails, inspect `kubectl -n "${NS}" logs "pod/${RELEASE}-restore" -c restore`; per `loft-sh/vcluster` `v0.37.7` `pkg/snapshot/restoreclient.go`, `/vcluster restore` reverts its `.backup` files on error *(unverified; U16)*. Do NOT wake the Stream until restore succeeds.

### Case B: `SNAP_MODE == "stopped-volume"` (snapshot taken while `sleeping` at 0 replicas)

No restore Pod is required: `/data/state.db` was already cleanly closed when the `VolumeSnapshot` was taken. Proceed directly to Step 5.

---

## 5. Wake the `admin` Stream and Verify Consistency

1. Open and merge a declaration PR setting `stream.lifecycle: active` in `streams/${STREAM}.yaml`.
2. Wait for delivery to reconcile `StatefulSet/${RELEASE}` to `replicas: 1` and for `Pod/${RELEASE}-0` to become `Ready`:

```bash
kubectl -n "${NS}" rollout status "statefulset/${RELEASE}" --timeout=5m
kubectl -n "${NS}" get pvc "${PVC}" -o wide
```

3. Verify virtual cluster API health, expected namespaces/objects, and RBAC (`ClusterRoleBinding/workspace-members`) using the team's OIDC login (`aud: stream-<name>`) or exported access kubeconfig during break-glass verification:

```bash
# Example read-only verification against the restored virtual API server
kubectl --kubeconfig "<restored-vcluster-kubeconfig>" get ns,crds,configmaps -A
kubectl --kubeconfig "<restored-vcluster-kubeconfig>" get clusterrolebinding workspace-members
```

4. Verify the controller reconciles delivery registration and `/openid/v1/jwks` static key-set registration without errors, and trigger a fresh scheduled snapshot to verify ongoing `W39` compliance:

```bash
kubectl -n "${NS}" create job "${RELEASE}-post-restore-snap" --from="cronjob/${RELEASE}-snapshot"
kubectl -n "${NS}" wait --for=condition=Complete "job/${RELEASE}-post-restore-snap" --timeout=10m
kubectl -n "${NS}" delete job "${RELEASE}-post-restore-snap"
```

5. Only after the Stream team confirms virtual API state is intact, delete the retained pre-restore PV (`${OLD_PV}`) and its underlying cloud volume per break-glass cleanup policy.

---

## 6. Cross-Zone Restore (Availability Zone Loss, `SPEC.md` §10.1, `U16`)

EBS snapshots are stored regionally (independent of any single Availability Zone), while `storage.controlPlaneClass` uses `volumeBindingMode: WaitForFirstConsumer` *(cross-zone hydration unverified; U16)*. A cross-zone restore needs a host with more than one zone: the throwaway host has one node and one zone, so neither drill mode shows it, and it stays an open `U16` item until it runs on such a host.

1. Follow Steps 1–3 above while the failed AZ is cordoned/drained (or add `topology.kubernetes.io/zone: <healthy-zone>` to the Case A restore Pod's `nodeSelector` in Step 4 so the replacement PVC binds in the desired healthy zone).
2. Confirm the newly hydrated PV bound in the healthy Availability Zone:

```bash
export NEW_PV="$(kubectl -n "${NS}" get pvc "${PVC}" -o jsonpath='{.spec.volumeName}')"
kubectl get pv "${NEW_PV}" -o jsonpath='{.spec.nodeAffinity.required.nodeSelectorTerms[*].matchExpressions}{"\n"}'
```

3. Complete Step 4 (if `online-vcluster-kv`) and Step 5 (wake the Stream). `Pod/${RELEASE}-0` automatically schedules onto a control-plane node in the new zone matching `${NEW_PV}`'s topology affinity.

---

## 7. Cross-Installation Move (`SPEC.md` §§4.6, 10.4)

Moving an `admin` Stream to another installation (or changing its Factory under `D10`) follows a strict quiesce-snapshot-restore-wake sequence:

### In the source installation

1. Transition `streams/${STREAM}.yaml` to `lifecycle: draining` (wait for K4 `quiesced == true` and zero open runs, holds, and timers if `usesKernel: true`), then to `lifecycle: sleeping`. Confirm `StatefulSet/${RELEASE}` is at `replicas: 0` and `Pod/${RELEASE}-0` is absent (Step 1).
2. Trigger one final `stopped-volume` `VolumeSnapshot` of `PVC/data-vc-${STREAM}-0` (idempotent: if a ready `stopped-volume` snapshot already exists for the current stopped `StatefulSet` generation, the Job skips cleanly and you can reuse it):

```bash
kubectl -n "${NS}" create job "${RELEASE}-move-snap" --from="cronjob/${RELEASE}-snapshot"
kubectl -n "${NS}" wait --for=condition=Complete "job/${RELEASE}-move-snap" --timeout=15m
kubectl -n "${NS}" delete job "${RELEASE}-move-snap"
```

   Select the newest `readyToUse == true` `stopped-volume` snapshot (`SNAP_NAME`, Step 2). Snapshot application workload PVCs separately according to each application's procedure.
3. Read the underlying cloud snapshot ID (`snapshotHandle`) from the bound `VolumeSnapshotContent`:

```bash
export VSC_OBJ="$(kubectl -n "${NS}" get volumesnapshot "${SNAP_NAME}" -o jsonpath='{.status.boundVolumeSnapshotContentName}')"
export CLOUD_SNAP_ID="$(kubectl get volumesnapshotcontent "${VSC_OBJ}" -o jsonpath='{.status.snapshotHandle}')"
echo "Source cloud snapshot handle: ${CLOUD_SNAP_ID}"
```

4. Copy/re-encrypt `${CLOUD_SNAP_ID}` with the target installation's KMS key (and target AWS account/region if different) so the target installation's EBS CSI driver can restore from it.

### In the target installation

5. Declare `streams/${STREAM}.yaml` in the target installation's declaration repository initially in **`lifecycle: sleeping`** (`SPEC.md` §§4.6, 10.4). Wait for delivery to create `Namespace/stream-${STREAM}`, boundary quotas/policies, and `StatefulSet/vc-${STREAM}` at `replicas: 0`.
6. Create a pre-provisioned `VolumeSnapshotContent` (`source.snapshotHandle: <target-cloud-snap-id>`, `deletionPolicy: Retain` during migration) and matching `VolumeSnapshot` in `stream-${STREAM}` bound to it.
7. Follow Step 3 above to create `PVC/data-vc-${STREAM}-0` from that `VolumeSnapshot`.
   - If migrating from a `stopped-volume` snapshot, the database is ready as-is.
   - If migrating from an `online-vcluster-kv` snapshot instead, run Step 4 Case A with **`--new-vcluster`** added to `command: ["/vcluster", "restore", "--new-vcluster"]` so `/vcluster restore` strips old `kube-root-ca.crt` ConfigMaps and source-host syncer mappings *(unverified; U16, read from `loft-sh/vcluster` `v0.37.7` `pkg/snapshot/restoreclient.go`)*.
8. Restore any application workload volumes into `stream-${STREAM}`.
9. Open and merge a declaration PR setting `lifecycle: active` in the target installation (`sleeping` -> `active`):
   - Because the Stream started in `sleeping`, its identity registration was intentionally deferred until **first wake** (`SPEC.md` §§4.6, 10.4). On wake, the target installation's controller reads `/openid/v1/jwks` from `https://vc-${STREAM}.stream-${STREAM}.svc:443/openid/v1/jwks` and registers the static public key set with the target identity service.
   - Synced workload pods receive SPIFFE SVIDs from the target installation's `ClusterSPIFFEID` trust domain.
   - Verify virtual API access, OIDC login (`aud: stream-${STREAM}`), and workload connectivity at the target endpoints.

### Source cleanup

10. After verifying the target Stream is healthy, transition the source Stream to `lifecycle: detached`, wait for delivery and the controller to prune all cluster-scoped/cross-namespace objects and registrations, and execute the Class 3 deletion PR adding `${STREAM}` to the source installation's `tombstones.yaml` with the owner's go (`SPEC.md` §4.6). The name remains tombstoned in the source installation; old kernel journals remain read-only in the source kernel.

---

## 8. Throwaway Host and Drill (`WS9`)

The throwaway host has only `local-path` storage. `make throwaway-snapshots-up` (after `make throwaway-base-up`) adds the upstream VolumeSnapshot CRDs, the snapshot controller and the `csi-driver-host-path` plugin (`deploy/throwaway-snapshots`), with the StorageClass `csi-hostpath-retain` (`Retain`) and the VolumeSnapshotClass `csi-hostpath-snapclass` (`Delete`) for `storage.controlPlaneClass` and `storage.volumeSnapshotClass`. Only the plugin container runs privileged; its sidecars run unprivileged. `make throwaway-snapshots-down` removes what `-up` made, the CRDs included when `-up` created them, and lets the driver delete the data of its Released volumes; it stops and lists instead while a claim of the add-on's StorageClass (also a `Pending` one), a volume of the driver that is not `Released`, any VolumeSnapshot or VolumeSnapshotContent, or a VolumeSnapshotClass of another release exists.

- The hostpath driver takes a snapshot as a tar of the volume directory while the control plane keeps writing. For an `online-vcluster-kv` snapshot only the staged archive in it is consistent, so Case A (Step 4) is required; never wake from such a snapshot without the restore Pod.
- The drill runs the steps of this runbook with one command and verifies the restored virtual API state (sentinel objects intact, the write sequence restored as a gap-free prefix that holds every write acknowledged before the backup started and none started after it ended):

```bash
# Namespace-scoped sandbox without the snapshot API (no CSI snapshot, no Argo CD hook):
python3 harness/probes/snapshots/snapshot_drill.py --live-namespace <sandbox-namespace>
# Throwaway host with the add-on and Argo CD (first sync, scheduled and PreSync snapshots, planted failing hook, restore):
python3 harness/probes/snapshots/snapshot_drill.py --live-host
```
