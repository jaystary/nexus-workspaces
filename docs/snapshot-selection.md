# Admin Stream Snapshot Mechanism Selection (`WS9`)

**Decision date:** 2026-11-24
**Scope:** `SPEC.md` §§4.2 (`snapshots`, `storage`), 4.4, 5.1, 5.2, 5.6, 10.1, 10.3, 10.4, 12 (`W4`, `W6`, `W7`, `W32`, `W39`), 14 Part 9, and 14.1 (`U16`).
**Out of scope:** Snapshotting application workload PVCs (`SPEC.md` §10.1: workload volumes are the application's duty).

## 1. Requirements and Maintenance Gate (`D8` / `REPORT.md` §8.2)

Every external component introduced on the workspace layer's operating path must satisfy the `D8` maintenance gate (`AGENTS.md`; kernel `REPORT.md` §8.2):

1. Not archived on GitHub.
2. At least one commit within the last 6 months and at least one stable release within the last 12 months.
3. At least two distinct committers in the last 12 months or backed by an established organisation.
4. At least 1,000 GitHub stars (unless an explicit owner exception is recorded).
5. Permissive open-source licence only (`Apache-2.0`, `MIT`, `BSD-*`, `PSF-2.0`, etc.) — no copyleft (`AGPL`/`GPL`/`LGPL`), source-available (`BSL`/`SSPL`), proprietary, or licence-gated commercial editions (`W32`).
6. Pinned by exact version or immutable `@sha256:` content digest, at least 7 days old at pin time.

Architectural requirements specific to `WS9`:

- **SQLite WAL safety (`A-10`, `W39`, `SPEC.md` §§10.1, 10.3):** vCluster OSS configures its embedded SQLite backing store `/data/state.db` in WAL mode (`SQLiteParams = "?_journal=WAL&cache=shared&_busy_timeout=30000&_txlock=immediate"`, read in `loft-sh/vcluster` `v0.37.7` `pkg/k8s/k8s.go:28`). Taking a raw block snapshot of an actively written SQLite WAL database without an online backup step risks inconsistent state; restoring from a snapshot must produce a consistent virtual API cluster (`U16` *(unverified)*).
- **Single-writer preservation (`W6`):** Snapshot jobs never mutate `StatefulSet/vc-<name>` replicas (delivery stays the sole writer of `StatefulSet` specs).
- **Minimal namespace-scoped RBAC (`SPEC.md` §5.6):** Snapshot jobs run in `stream-<name>` with `resourceNames`-scoped RBAC rules only (`StatefulSet/vc-<name>` `get`, `PVC/data-vc-<name>-0` `get`, `Pod/vc-<name>-0` `get`, `pods/exec` `get`/`create` on `vc-<name>-0`, `VolumeSnapshot` `get`/`list`/`create`/`delete`, plus `Job` `list` on the `PreSync` hook Role only). While the snapshot `Role` itself carries zero direct RBAC rules on `Secrets`, `ConfigMaps`, workload pods, workload PVCs, or other namespaces, note honestly that `pods/exec` on `vc-<name>-0` shares the `syncer` container's runtime security boundary (as explicitly sanctioned by `SPEC.md` §5.6 and bounded exclusively to `resourceNames: ["vc-<name>-0"]`, never to any workload pod).
- **`PreSync` upgrade gating and self-contained hook RBAC (`SPEC.md` §10.3):** Before Argo CD upgrades an `admin` Stream's control plane, a `PreSync` hook deploys its own wave-`-1` `ServiceAccount`, `Role`, and `RoleBinding` (`vc-<name>-presync-snapshot`) followed by the wave-`0` `PreSync` `Job` (so `PreSync` never deadlocks on `detached` -> `active` re-attach or initial chart rollout before Sync-phase RBAC exists). The Job compares target ring image digests against the running `StatefulSet`, waits for any active scheduled snapshot Job, creates a consistent snapshot, cleans up its own `VolumeSnapshot` on failure/timeout, and exits non-zero on failure so Argo CD blocks the upgrade.
- **Unchanged `sleeping` Stream skip (`A-10`, `W39`):** Once a `sleeping` Stream (`replicas: 0`) has a consistent `stopped-volume` snapshot for its current `StatefulSet` generation, subsequent periodic runs skip redundant snapshots until the Stream wakes again.
- **Leak-free retention (`SPEC.md` §§4.2, 10.1):** `VolumeSnapshotClass` uses `deletionPolicy: Delete` so pruning old `VolumeSnapshot` objects beyond `installation.snapshots.keep` (and deleting failed/stale unready snapshots) releases underlying cloud snapshots without orphaned `VolumeSnapshotContent` leaks (`storage.controlPlaneClass` keeps `reclaimPolicy: Retain`).

## 2. Candidate Survey (Verified 2026-11-24 via GitHub API and OCI Registries)

| Mechanism / Component | Repository | Archived | Stars | Latest Commit | Latest Stable Release (Eligible ≥ 7d) | Maintainers (12m sample) | Licence | CRD Footprint | `D8` Status | Architectural Fit |
|---|---|---:|---:|---|---|---|---|---:|---|---|
| **CSI `VolumeSnapshot` (`external-snapshotter`) + declarative `CronJob` / `PreSync` `Job`** | `kubernetes-csi/external-snapshotter` *(existing `WS0c` host-cluster CSI prerequisite, not a new layer dependency)* | No | 648 | 2026-11-23 | `v8.7.1` (2026-11-23); eligible: `v8.7.0` (2026-10-13) | `kubernetes-csi` org (Kubernetes SIG Storage; 17 distinct authors in latest 100 commits) | `Apache-2.0` | 3 core `snapshot.storage.k8s.io/v1` CRDs (already host prereq in `WS0c`) | **Host CSI prereq (`WS0c`)** | **Best fit** — thin, declarative, namespace-scoped RBAC, native `PreSync` hook, zero extra cluster operators |
| — Online consistent backup binary (reused in existing control-plane pod) | `loft-sh/vcluster` (`/vcluster snapshot` / `/vcluster restore` in `vcluster-oss`) | No | 11,397 | 2026-11-23 | `v0.38.0` (2026-11-17); pinned: `v0.37.7` (2026-11-10) | `loft-sh` org | `Apache-2.0` | 0 additional CRDs | **Pass** (already pinned in `deps.txt`) | Source inspection (`v0.37.7` `pkg/snapshot/client.go`, `restoreclient.go`) shows no `product:"pro"` gate for embedded SQLite *(runtime execution unverified; U16)* |
| — Snapshot Job runner image | `docker-library/python` (`docker.io/library/python:3.14.10-alpine3.24`; upstream `python/cpython`, 78,349 stars) | No | 2,799 | 2026-11-10 | `3.14.10-alpine3.24` (OCI created 2026-11-05, 19 days old) | `docker-library` org (6 distinct authors in 12m) | `MIT` (runtime `PSF-2.0`) | 0 additional CRDs | **Pass** (pinned in `deps.txt`) | Multi-arch (`linux/amd64`, `linux/arm64`), `restricted` PSS non-root (`65532`), stdlib-only HTTPS + RFC 6455 `v5.channel.k8s.io` exec, ~19 MiB RSS measured |
| **VolSync** | `backube/volsync` | No | 1,053 | 2026-11-24 | `v0.17.0` (2026-10-21) | `backube` org (7 distinct authors in latest 100 commits) | **`AGPL-3.0`** | 2 (`ReplicationSource`, `ReplicationDestination`) | **FAIL (Licence)** | Disqualified by `AGPL-3.0` (banned copyleft under `D8`/`AGENTS.md`); requires external mover destination (Restic/Rclone/Rsync) and offers no native Argo CD `PreSync` version-diff hook |
| **Velero** | `velero-io/velero` (formerly `vmware-tanzu/velero`) | No | 10,382 | 2026-11-23 | `v1.19.0` (2026-11-23); eligible: `v1.18.4` (2026-09-28) | `velero-io` org (CNCF; 21 distinct authors in latest 100 commits) | `Apache-2.0` | **13** (11 `v1` + 2 `v2alpha1`) | **Pass** | **Rejected (overweight / RBAC):** requires cluster-wide privileged controller, mandatory external object-storage bucket (`BackupStorageLocation`) even for CSI-only snapshots, 13 CRDs, and no native `PreSync` upgrade-diff gate or sleeping-Stream skip |

Sources inspected 2026-11-24:
- https://github.com/kubernetes-csi/external-snapshotter (releases `v8.7.0`, `v8.7.1`; `client/config/crd`)
- https://github.com/backube/volsync (release `v0.17.0`; `LICENSE`, `config/crd/bases`)
- https://github.com/velero-io/velero (releases `v1.18.4`, `v1.19.0`; `config/crd/v1/bases`, `config/crd/v2alpha1/bases`)
- https://github.com/loft-sh/vcluster (`v0.37.7`: `Dockerfile`, `pkg/k8s/k8s.go`, `pkg/constants/constants.go`, `cmd/vcluster/cmd/snapshot/snapshot.go`, `pkg/snapshot/client.go`, `pkg/snapshot/restoreclient.go`)
- https://github.com/docker-library/python (`01dcc3d31fcd879f9af36e097bd96328a457f4bd`; OCI index `sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67`)

## 3. Selected Architecture

We select **Kubernetes CSI `VolumeSnapshot` (`snapshot.storage.k8s.io/v1`) orchestrated by boundary-chart declarative `CronJob` and Argo CD `PreSync` `Job` manifests, paired with vCluster OSS's `/vcluster snapshot` online staging step**.

### Key design properties

1. **Zero new cluster-wide operators or CRDs (`W4`, `W8`, `AGENTS.md` "Thin"):** Uses standard `snapshot.storage.k8s.io/v1` CRDs (`WS0c` host prerequisite) plus native `batch/v1` `CronJob` and `Job` resources rendered inside `stream-<name>` exclusively for `access: admin` (and `lifecycle != detached`) Streams.
2. **Consistent online backups without `sqlite3` CLI or `StatefulSet` scaling (`A-10`, `W6`, `W39`):**
   - `loft-sh/vcluster` `v0.37.7` `Dockerfile` ships `alpine:3.24` (`ca-certificates`, `zstd`, `tzdata`, busybox with `CONFIG_FLOCK=y`) plus `/vcluster`, and omits the `sqlite3` CLI.
   - According to `loft-sh/vcluster` `v0.37.7` source (`cmd/vcluster/cmd/snapshot/snapshot.go`, `pkg/snapshot/client.go`, `pkg/snapshot/restoreclient.go`), `/vcluster snapshot` connects to embedded `kine` (`unix:///data/kine.sock`) and writes a gzip key-value archive when passed `VCLUSTER_STORAGE_OPTIONS` (`{"type":"container","container":{"path":"..."}}`), and `/vcluster restore` moves aside stale `/data/state.db`, `/data/state.db-wal`, and `/data/state.db-shm`, bumps revision by `+1000`, replays the archive into fresh SQLite, resets pod `nodeName`/status, and compacts (`--new-vcluster` additionally clears old `kube-root-ca.crt` and syncer mappings) *(all runtime behaviors unverified until dev-host probe U16)*.
   - While running (`replicas > 0`), the snapshot job invokes `/vcluster snapshot` inside `vc-<name>-0` (`container=syncer`) serialized with `flock` onto a unique per-run temp file, verifies non-empty gzip integrity (`gzip -t`), atomically renames to `/data/snapshot-staging/state-snapshot.tar.gz`, flushes buffers (`sync`), and creates the CSI `VolumeSnapshot` (`<labelPrefix>/snapshot-mode: online-vcluster-kv`).
   - While stopped (`replicas == 0`, `observedGeneration == generation`, `Pod/vc-<name>-0` absent), the job skips `pods/exec` and creates one plain `stopped-volume` `VolumeSnapshot` tagged with `<labelPrefix>/sts-generation: <generation>`. Subsequent scheduled ticks at that generation exit `0` without redundant snapshots (`W39`).
3. **Resilient cleanup, uniform scheduling, and quota headroom (`M2`, `M3`, `L1`):**
   - Wait timeout (`WAIT_TIMEOUT_SECONDS=900` *(Vorschlag)*, `activeDeadlineSeconds=1200`), transient CSI error grace (`ERROR_GRACE_SECONDS=60` *(Vorschlag)*), and stale unready cleanup (`STALE_UNREADY_SECONDS=3600` *(Vorschlag)*) prevent retryable EBS throttling from causing false upgrade blocks while ensuring failed/timed-out `VolumeSnapshot` objects are deleted instead of leaking.
   - Exact divisors of 24 (`1, 2, 3, 4, 6, 8, 12, 24`) use uniform cron schedules; any other `everyHours >= 1` runs hourly and skips when the newest ready snapshot is younger than `everyHours`.
   - Snapshot pods request `20m` CPU / `32Mi` memory (limits `40m` / `56Mi`, measured stdlib RSS ~19 MiB), leaving **20m CPU and 16Mi memory spare headroom** inside the `small` `control-plane-quota` (`500m` / `1Gi` / `4 pods`) alongside `vc-<name>-0` (`300m` / `768Mi`), `coredns` (`100m` / `128Mi`), and a concurrent `PreSync` waiter (`40m` / `56Mi`).
   - Memory overhead of `/vcluster snapshot` streaming inside `syncer` (`768Mi` container limit) under active write load is tracked as an explicit `U16` *(unverified)* dev-host probe item.
4. **Runner image from the installation (`H1`):**
   - The CronJob and the `PreSync` Job take their image only from `installation.rings[ring].images.snapshot` (`SPEC.md` §4.2, `schemas/installation.schema.json`); the boundary chart fails the render of an awake or sleeping `admin` Stream whose ring lacks it or pins it without a digest, and `check` refuses a snapshot image outside `registry.url` (`W31`). The approved default is the `snapshot` entry of `charts/pins/vcluster-ring-defaults.yaml` (`docker.io/library/python:3.14.10-alpine3.24@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67`), mirrored by each installation.

## 4. Verification Status and Follow-up Integration Notes

- **Verified offline (`M`) and via Kubernetes API server dry-run:**
  - Maintenance-gate ledger (`deps.txt`), `charts/boundary` manifest rendering across `nordwerk` and `suedlicht` disjoint vocabularies (`W7`), cross-size `control-plane-quota` headroom check, RBAC/PSS/NetworkPolicy-selector invariants, and planted-fault rejection (`charts/tests/test_snapshots.py`).
  - Mock TLS + RFC 6455 `v5.channel.k8s.io` WebSocket execution of the exact Helm-rendered Python runner script (`harness/probes/snapshots/snapshot_drill.py --dry-run`), plus a local SQLite WAL concurrent-write background sanity check (note: background sanity check only; does not exercise live `/vcluster snapshot` over `kine`).
  - Server-side schema/API validation of rendered `ServiceAccount`, `Role`, `RoleBinding`, `CronJob`, and `Job` manifests against k3s `v1.35.10` via `kubectl apply --dry-run=server`.
- **Verified live in a namespace-scoped k3s sandbox without the snapshot API (2026-11-24, `snapshot_drill.py --live-namespace`):** a real vCluster `0.37.7` with sentinel objects and a sequential write churn; the exact staging command of the rendered runner ran inside `syncer` under writes; a tar of the whole live volume (what the hostpath CSI driver does for a snapshot) was taken while writes went on; the PVC was destroyed and a fresh one filled from that tar; the runbook restore Pod replayed the staged archive (`Successfully restored 250 etcd keys`); after wake every sentinel was intact and the write sequence was a gap-free prefix inside the backup window (restored 5 with 4 acknowledged before and 5 started by the end of staging, while the live copy already held 12), so the restore came from the staged archive and not from the live SQLite file (`A-10`). The first run found a defect: BusyBox `flock` in the vcluster-oss image has no `-w`, so every online staging failed; fixed in `charts/boundary/templates/snapshots.yaml`.
- **Pending on the throwaway host (`H`, `U16` *(unverified)*, `W39`; `make throwaway-base-up throwaway-snapshots-up`, then `snapshot_drill.py --live-host`):** CSI `VolumeSnapshot` readiness and `deletionPolicy: Delete`, `pods/exec` RBAC with `kubectl auth can-i`, the first Argo CD sync of a new `admin` Stream into an absent namespace, the planted failing `PreSync` hook stopping a ring upgrade, the fixed upgrade with its `PreSync` snapshot, restore from the snapshot and wake, and the `syncer` memory headroom under `/vcluster snapshot`. Cross-zone restore needs a host with more than one zone and is not shown by either mode; `--new-vcluster` (cross-installation move) is not exercised.
- **Follow-ups, settled in issue #22:**
  1. `CreateNamespace=true` is not needed and stays forbidden (`W6`): Argo CD v3.6.1 applies an Application's own `Namespace` (a target object named like the destination namespace that does not exist yet) before the dry run and before every phase, so the `PreSync` hook of a new `admin` Stream runs in an existing namespace (`argoproj/argo-cd` `v3.6.1` `gitops-engine/pkg/sync/sync_context.go`, `Sync` lines 531–544 and `getNamespaceCreationTask` lines 795–805). The first sync of `--live-host` proves it on the throwaway host *(unverified until then)*.
  2. `rings[ring].images.snapshot` is in `SPEC.md` §4.2, the schema, `check` (`W31`), the fixtures and the ring pins; `PVC/data-vc-<name>-0` `get` is in `SPEC.md` §5.6.
  3. `allow-snapshot-to-control-plane` and the snapshot peer of `allow-control-plane-ingress` are removed: the jobs reach their control plane only through `pods/exec` at the host API server (`SPEC.md` §5.2).

## 5. Throwaway-Host CSI Add-on (`deploy/throwaway-snapshots`)

The throwaway host has only `local-path` storage and no snapshot API, so the drill needs a snapshot-capable CSI there. Upstream Kubernetes CSI components only, single node, never for production:

| Component | Repository | Archived | Repository stars | Last push | Pinned release (≥ 7 days) | Licence | Image (`registry.k8s.io/sig-storage`) |
|---|---|---|---:|---|---|---|---|
| VolumeSnapshot CRDs, snapshot-controller, csi-snapshotter | `kubernetes-csi/external-snapshotter` | No | 648 | 2026-11-23 | `v8.7.0` (2026-10-13); `v8.7.1` (2026-11-23) too new | `Apache-2.0` | `snapshot-controller`, `csi-snapshotter` |
| hostpath CSI plugin | `kubernetes-csi/csi-driver-host-path` | No | 390 | 2026-11-20 | `v1.19.0` (2026-10-21) | `Apache-2.0` | `hostpathplugin` |
| external provisioner | `kubernetes-csi/external-provisioner` | No | 419 | 2026-11-23 | `v6.4.0` (2026-10-09); `v6.4.1` (2026-11-23) too new | `Apache-2.0` | `csi-provisioner` |
| external attacher | `kubernetes-csi/external-attacher` | No | 195 | 2026-11-23 | `v4.13.0` (2026-09-04) | `Apache-2.0` | `csi-attacher` |
| node-driver-registrar | `kubernetes-csi/node-driver-registrar` | No | 169 | 2026-11-23 | `v2.18.0` (already in `deps.txt`) | `Apache-2.0` | `csi-node-driver-registrar` |

No repository reaches 1,000 stars on its own; `deps.txt` records them as official `kubernetes-csi` (Kubernetes SIG Storage) companions of `kubernetes/kubernetes` (129,254 stars), the basis already used for `csi-node-driver-registrar`, with the real repository stars in the comment. Every image is pinned by its multi-arch OCI index digest and checked against `deps.txt` by `harness/tests/test_throwaway_snapshots.py`; the three CRDs are vendored byte for byte with their SHA-256 in `crds-provenance.json`. Left out against upstream: `csi-resizer`, `livenessprobe`, `snapshot-metadata`, the VolumeGroupSnapshot rules (the controllers disable that feature without its CRDs) and leader election (one replica each).
