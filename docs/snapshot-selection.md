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
4. **Runner image mirror resolution (`H1`):**
   - `charts/boundary/templates/snapshots.yaml` uses explicit `installation.rings[ring].images.snapshot` when declared; while `schemas/installation.schema.json` does not yet define that optional field, a documented `shortcut:` aligns the pinned `python:3.14.10-alpine3.24@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67` mirror path to `installation.rings[ring].images.vcluster`'s exact mirror prefix (matching both two-segment `<mirror>/library/python` and flat `<mirror>/python` registry layouts).

## 4. Verification Status and Follow-up Integration Notes

- **Verified offline (`M`) and via Kubernetes API server dry-run:**
  - Maintenance-gate ledger (`deps.txt`), `charts/boundary` manifest rendering across `nordwerk` and `suedlicht` disjoint vocabularies (`W7`), cross-size `control-plane-quota` headroom check, RBAC/PSS/NetworkPolicy-selector invariants, and planted-fault rejection (`charts/tests/test_snapshots.py`).
  - Mock TLS + RFC 6455 `v5.channel.k8s.io` WebSocket execution of the exact Helm-rendered Python runner script (`harness/probes/snapshots/snapshot_drill.py --dry-run`), plus a local SQLite WAL concurrent-write background sanity check (note: background sanity check only; does not exercise live `/vcluster snapshot` over `kine`).
  - Server-side schema/API validation of rendered `ServiceAccount`, `Role`, `RoleBinding`, `CronJob`, and `Job` manifests against k3s `v1.35.10` via `kubectl apply --dry-run=server`.
- **Pending live dev-host probe (`H`, `U16` *(unverified)*, `W39`):**
  - Live `/vcluster snapshot` over `kine` under active writes (including `syncer` `768Mi` memory headroom), live AWS EBS CSI `VolumeSnapshot` readiness and `deletionPolicy: Delete` pruning, live `pods/exec` RBAC on host Kubernetes, live `/vcluster restore` (and `--new-vcluster`), cross-AZ restore binding, fresh `admin` Stream creation and `detached` -> `active` Argo CD `PreSync` hook ordering, and planted failing `PreSync` blocking an Argo CD upgrade (`harness/probes/snapshots/snapshot_drill.py --live`, awaiting owner's go).
- **Coordinated cross-file follow-ups (outside `WS9` isolated file scope):**
  1. `charts/installation/templates/applicationset.yaml`: add `syncOptions: ["CreateNamespace=true"]` (with `managedNamespaceMetadata`) so brand-new `admin` Streams have `Namespace/stream-<name>` created by Argo CD before `PreSync` hooks run (whereas existing namespaces and `detached` -> `active` re-attach already work cleanly via `snapshots.yaml`'s wave-`-1` `PreSync` RBAC).
  2. `SPEC.md` §§4.2, 4.4, 5.6, 10.3, 12 (`W6`) and `schemas/installation.schema.json`: record optional `rings[ring].images.snapshot`, `detached` omission of snapshot objects, `PreSync` wave-`-1` hook RBAC, `PVC/data-vc-<name>-0` `get` on the snapshot Role, and CronJob/`PreSync` Job as named `VolumeSnapshot` writers under `W6`.
  3. `charts/boundary/templates/networkpolicies.yaml` (`SPEC.md` §5.2): `allow-snapshot-to-control-plane` (port 8443) is not required by the chosen host-API `pods/exec` mechanism and can be pruned in a clean-up pass.
