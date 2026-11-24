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

- **SQLite WAL safety (`A-10`, `W39`, `SPEC.md` §§10.1, 10.3):** vCluster OSS runs its embedded SQLite backing store `/data/state.db` in WAL mode (`SQLiteParams = "?_journal=WAL&cache=shared&_busy_timeout=30000&_txlock=immediate"`, verified in `loft-sh/vcluster` `v0.37.7` `pkg/k8s/k8s.go:28`). Taking a raw block snapshot of an actively written SQLite WAL database without an online backup/quiesce step risks torn/inconsistent state; restoring from a snapshot must produce a consistent virtual API cluster (`U16` *(unverified)*).
- **Single-writer preservation (`W6`):** Snapshot jobs MUST NEVER mutate `StatefulSet/vc-<name>` replicas (delivery stays the sole writer of `StatefulSet` specs).
- **Minimal namespace-scoped RBAC (`SPEC.md` §5.6):** Snapshot jobs run in `stream-<name>` with `resourceNames`-scoped access only (`StatefulSet/vc-<name>` `get`, `PVC/data-vc-<name>-0` `get`, `Pod/vc-<name>-0` `get`, `pods/exec` `get`/`create` on `vc-<name>-0`, `Job` `list`, and `VolumeSnapshot` `get`/`list`/`create`/`delete`) — zero access to `Secrets`, `ConfigMaps`, workload pods, workload PVCs, or other namespaces.
- **`PreSync` upgrade gating (`SPEC.md` §10.3):** Before Argo CD upgrades an `admin` Stream's control plane, a `PreSync` hook Job compares target ring image digests against the running `StatefulSet`, waits for any running scheduled snapshot Job, creates a consistent snapshot, and exits non-zero on failure so Argo CD blocks the upgrade.
- **Unchanged `sleeping` Stream skip (`A-10`, `W39`):** Once a `sleeping` Stream (`replicas: 0`) has a consistent `stopped-volume` snapshot for its current `StatefulSet` generation, subsequent periodic runs skip redundant snapshots until the Stream wakes again.
- **Leak-free retention (`SPEC.md` §§4.2, 10.1):** `VolumeSnapshotClass` uses `deletionPolicy: Delete` so pruning old `VolumeSnapshot` objects beyond `installation.snapshots.keep` releases underlying cloud snapshots without orphaned `VolumeSnapshotContent` leaks (`storage.controlPlaneClass` keeps `reclaimPolicy: Retain`).

## 2. Candidate Survey (Verified 2026-11-24 via GitHub API and OCI Registries)

| Mechanism / Component | Repository | Archived | Stars | Latest Commit | Latest Stable Release (Eligible ≥ 7d) | Maintainers (12m sample) | Licence | CRD Footprint | `D8` Gate | Architectural Fit |
|---|---|---:|---:|---|---|---|---|---:|---|---|
| **CSI `VolumeSnapshot` (`external-snapshotter`) + declarative `CronJob` / `PreSync` `Job`** | `kubernetes-csi/external-snapshotter` (host CSI infra; part of `kubernetes/kubernetes`, 129,254 stars) | No | 648 (parent: 129,254) | 2026-11-23 | `v8.7.1` (2026-11-23); eligible: `v8.7.0` (2026-10-13) | `kubernetes-csi` org (Kubernetes SIG Storage; 17 distinct authors in latest 100 commits) | `Apache-2.0` | 3 core `snapshot.storage.k8s.io/v1` CRDs (already host prereq in `WS0c`) | **Pass** (host CSI standard) | **Best fit** — thin, declarative, namespace-scoped RBAC, native `PreSync` hook, zero extra cluster operators |
| — Online consistent backup binary (reused in existing control-plane pod) | `loft-sh/vcluster` (`/vcluster snapshot` / `/vcluster restore` in `vcluster-oss`) | No | 11,397 | 2026-11-23 | `v0.38.0` (2026-11-17); pinned: `v0.37.7` (2026-11-10) | `loft-sh` org | `Apache-2.0` | 0 additional CRDs | **Pass** (already pinned in `deps.txt`) | **Verified in `v0.37.7` source:** zero `product:"pro"` gate for embedded SQLite (`pkg/snapshot/client.go`, `pkg/snapshot/restoreclient.go`) |
| — Snapshot Job runner image | `docker-library/python` (`docker.io/library/python:3.14.10-alpine3.24`; upstream `python/cpython`, 78,349 stars) | No | 2,799 (upstream: 78,349) | 2026-11-10 | `3.14.10-alpine3.24` (OCI created 2026-11-05, 19 days old) | `docker-library` org (6 distinct authors in 12m) | `MIT` (runtime `PSF-2.0`) | 0 additional CRDs | **Pass** (pinned in `deps.txt`) | Multi-arch (`linux/amd64`, `linux/arm64`), `restricted` PSS non-root (`65532`), stdlib-only HTTPS + RFC 6455 `v5.channel.k8s.io` exec, ~20 MiB RSS |
| **VolSync** | `backube/volsync` | No | 1,053 | 2026-11-24 | `v0.17.0` (2026-10-21) | `backube` org (7 distinct authors in latest 100 commits) | **`AGPL-3.0`** | 2 (`ReplicationSource`, `ReplicationDestination`) | **FAIL (Licence)** | Disqualified by `AGPL-3.0` (banned copyleft under `D8`/`AGENTS.md`); requires external mover destination (Restic/Rclone/Rsync) and offers no native Argo CD `PreSync` version-diff hook |
| **Velero** | `velero-io/velero` (formerly `vmware-tanzu/velero`) | No | 10,382 | 2026-11-23 | `v1.19.0` (2026-11-23); eligible: `v1.18.4` (2026-09-28) | `velero-io` org (CNCF; 21 distinct authors in latest 100 commits) | `Apache-2.0` | **13** (11 `v1` + 2 `v2alpha1`) | **Pass** | **Rejected (overweight / RBAC):** requires cluster-wide privileged controller, mandatory external object-storage bucket (`BackupStorageLocation`) even for CSI-only snapshots, 13 CRDs, and no native `PreSync` upgrade-diff gate or sleeping-Stream skip |

Sources verified 2026-11-24:
- https://github.com/kubernetes-csi/external-snapshotter (releases `v8.7.0`, `v8.7.1`; `client/config/crd`)
- https://github.com/backube/volsync (release `v0.17.0`; `LICENSE`, `config/crd/bases`)
- https://github.com/velero-io/velero (releases `v1.18.4`, `v1.19.0`; `config/crd/v1/bases`, `config/crd/v2alpha1/bases`)
- https://github.com/loft-sh/vcluster (`v0.37.7`: `Dockerfile`, `pkg/k8s/k8s.go`, `pkg/constants/constants.go`, `cmd/vcluster/cmd/snapshot/snapshot.go`, `pkg/snapshot/client.go`, `pkg/snapshot/restoreclient.go`)
- https://github.com/docker-library/python (`01dcc3d31fcd879f9af36e097bd96328a457f4bd`; OCI index `sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67`)

## 3. Selected Architecture

We select **Kubernetes CSI `VolumeSnapshot` (`snapshot.storage.k8s.io/v1`) orchestrated by boundary-chart declarative `CronJob` and Argo CD `PreSync` `Job` manifests, paired with vCluster OSS's built-in `/vcluster snapshot` online staging step**.

### Why this design wins

1. **Zero new cluster-wide operators or CRDs (`W4`, `W8`, `AGENTS.md` "Thin"):** Uses only standard `snapshot.storage.k8s.io/v1` CRDs already required on the host cluster (`docs/host-prerequisites.md` `storage-volume-snapshot-class`) plus native `batch/v1` `CronJob` and `Job` resources rendered inside `stream-<name>` exclusively for `access: admin` (and `lifecycle != detached`) Streams.
2. **Consistent online SQLite backups without `sqlite3` CLI or `StatefulSet` scaling (`A-10`, `W6`, `W39`):**
   - Inspection of `loft-sh/vcluster` `v0.37.7` `Dockerfile` confirms `ghcr.io/loft-sh/vcluster-oss` ships `alpine:3.24` (`ca-certificates`, `zstd`, `tzdata`) plus `/vcluster`, and does **not** include the `sqlite3` binary.
   - However, `/vcluster snapshot` (100% open source; no `product:"pro"` gate for embedded SQLite) connects directly to the live embedded `kine` Unix socket (`unix:///data/kine.sock`) and streams a consistent key-value archive (`writeKeyValueSnapshot`) to a container path when given `VCLUSTER_STORAGE_OPTIONS` (`{"type":"container","container":{"path":"/data/snapshot-staging/state-snapshot.tar.gz.tmp"}}`).
   - While the control plane is running (`replicas > 0`), the snapshot job invokes `/vcluster snapshot` inside `vc-<name>-0` (container `syncer`) via `pods/exec` (`resourceNames: ["vc-<name>-0"]`), verifies non-empty output and gzip integrity (`gzip -t`), atomically renames to `/data/snapshot-staging/state-snapshot.tar.gz`, flushes disk buffers (`sync`), and then creates the CSI `VolumeSnapshot` of `data-vc-<name>-0` annotated `<labelPrefix>/snapshot-mode: online-vcluster-kv`.
   - When the control plane is stopped (`replicas == 0` and `Pod/vc-<name>-0` absent), `/data/state.db` is already cleanly closed; the job skips `pods/exec` and takes one plain CSI `VolumeSnapshot` annotated `<labelPrefix>/snapshot-mode: stopped-volume` and `<labelPrefix>/sts-generation: <generation>`. Subsequent scheduled runs while the Stream remains `sleeping` at that generation exit `0` without creating redundant snapshots (`A-10`, `W39`).
   - On restore of an `online-vcluster-kv` snapshot, `/vcluster restore` (`pkg/snapshot/restoreclient.go`) automatically moves aside stale `/data/state.db`, `/data/state.db-wal`, and `/data/state.db-shm`, bumps revision by `+1000`, replays the consistent archive into a fresh SQLite DB, resets synced pod `spec.nodeName`/status, and compacts the store (`--new-vcluster` additionally clears old `kube-root-ca.crt` and syncer mappings for cross-installation moves).
3. **Strict least-privilege runner (`SPEC.md` §5.6, `W17`, `W23`, `U23`):**
   - Runs the official multi-arch `docker.io/library/python:3.14.10-alpine3.24@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67` mirrored under `installation.registry.url` (`W7`, `SPEC.md` §7.4) with Python standard library only (zero third-party pip packages, zero shell-parsing fragility on JSON, direct TLS connection to `KUBERNETES_SERVICE_HOST:KUBERNETES_SERVICE_PORT` requiring zero DNS egress, native RFC 6455 `v5.channel.k8s.io` WebSocket `pods/exec` framing).
   - Runs on `pools.controlPlane.nodeSelector` with `priorityClassName: workspace-control-plane`, `<labelPrefix>/task: betrieb`, full `restricted` PSS (`runAsNonRoot: true`, `runAsUser: 65532`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`), and **no** `vcluster.loft.sh/managed-by` label so it never receives a Stream SPIFFE SVID.
   - Resource limits (`50m` CPU / `64Mi` memory per snapshot pod) fit inside the `small` `control-plane-quota` (`500m` / `1Gi` / `4 pods`) alongside `vc-<name>-0` (`300m` / `768Mi`), `coredns` (`100m` / `128Mi`), and a concurrent `PreSync` waiter (`50m` / `64Mi`).

## 4. Verification Status and Unverified Cloud Facts

- **Verified offline (`M`) and on local k3s `v1.35.10`:** Maintenance-gate ledger (`deps.txt`), `charts/boundary` manifest rendering across `nordwerk` and `suedlicht` disjoint vocabularies (`W7`), RBAC/PSS/quota/network-selector invariants, planted-fault rejection, Kubernetes 1.35 API server dry-run validation (`kubectl apply --dry-run=server`), live execution of the extracted snapshot runner script against TLS + RFC 6455 `v5.channel.k8s.io` WebSocket exec, and local SQLite WAL concurrent-write online backup + restore integrity (`PRAGMA integrity_check == ok`).
- **Pending live cloud dev-host probe (`H`, `U16` *(unverified)*, `W39`):** End-to-end AWS EBS CSI `VolumeSnapshot` creation/readiness, `/vcluster snapshot` + `/vcluster restore` inside a live `admin` vCluster under active API writes, cross-AZ restore binding, and live Argo CD `PreSync` failure-gating (`harness/probes/snapshots/snapshot_drill.py --live`) execute on the throwaway dev host after the owner's go.
