# Full Throwaway-Host Probe & Boundary Verification (`WS3b`, `WS10a`, `W41`)

Date: 2026-11-24
Target cluster: Single-node throwaway host `wegwerf-host` (`k3s v1.35.10+k3s1`, `10 vCPU / 24 GiB RAM / 100 GiB disk`, Linux `6.8.0-147-generic`, `containerd://2.2.10-k3s1`, Flannel + `kube-router` NetworkPolicy enforcement, full `cluster-admin`).
Standing base stack (`make throwaway-base-up`, 14/14 pods `Running` & `Ready`, `0` restarts):
- `id-sys`: `Keycloak 26.8.2` (`ServiceAccount/keycloak`, `automountServiceAccountToken: true`)
- `git-sys`: `Forgejo 17.0.1`
- `argocd-sys`: `Argo CD v3.6.1` + `Valkey` (5 pods)
- `spire-sys`: `SPIRE Server`, `SPIRE Agent`, `SPIFFE CSI Driver` (3 pods)
- `obs-sys`: `Prometheus`, `kube-state-metrics` (2 pods)
- `db-sys`: `PostgreSQL 17`
- `registry-sys`: `OCI Registry`

## 1. Live `WS-INST-4` Core & Controller Stack Bring-Up (`c81cb026` Multi-Arch OCI Index)

Executed `make throwaway-core-up` against pinned `nexus_v2` commit `c81cb026a00dab04b4cbd6f6e680b2eb20671a3b` (`fixtures/kernel-contract/kernel-pin.json`):
- **Multi-arch OCI index push & verification (`deploy/throwaway-host/scripts/oci-push.py push-archive`):** pushed `/opt/nexus-kernel-image/c81cb026.../kernel.tar` (`application/vnd.oci.image.index.v1+json` with `linux/amd64` + `linux/arm64` manifests) to `oci-registry.registry-sys.svc.cluster.local:5000/nexus/kernel-node`, preserving the exact pinned index manifest digest `sha256:95a525e1866cda8dce2cfe73812c51d5ee834eec871facb0846dcea432adb057`.
- **`ws-core` (`nexus-core` Helm release):** `job/nexus-core-migrate` `Complete 1/1` (`3 s`), `2× nexus-core-node` `3/3 Running` (`0` restarts, `spire.helper` active, running `imageID=localhost:30500/nexus/kernel-node@sha256:95a525e1866cda8dce2cfe73812c51d5ee834eec871facb0846dcea432adb057`), `key-stand-in` `1/1 Running`, `oci-pull-proxy` `1/1 Running`.
- **`ws-ctrl` (`workspace-controller`):** `2× workspace-controller` `2/2 Running` (`0` restarts, active `Lease/workspace-controller-leader`, `spiffe-helper` sidecar), plus all 9 `charts/installation` CEL `ValidatingAdmissionPolicy` + bindings (`A1`–`A8` + delivery Secret guard), `PriorityClass`es, APF `PriorityLevelConfiguration/workspace-syncers`, `ClusterSPIFFEID/workspace-controller`, `AppProject/workspace-host`, `ApplicationSet/workspace-streams`, and `PrometheusRule/workspace-host-ceiling-alerts`.
- **Two live Streams reconciled:** `stream-kern01` (`usesKernel: true`, `pool: shared`, `runtime: default`, `ring: 0`) and `stream-stand01` (`usesKernel: false`, `pool: shared`, `runtime: default`, `ring: 0`), with `workspace-controller` automatically creating `argocd-sys/Secret/workspace-cluster-kern01` and `workspace-cluster-stand01` passing `workspace-admission-delivery-secrets`.

## 2. Live `WS3b` Boundary Verification (`#13`)

Executed `LiveProbeBackend.verify_namespace_boundary_live` and `LiveProbeBackend.verify_requirement` across BOTH live Streams (`stream-kern01` with `usesKernel: true` and `stream-stand01` with `usesKernel: false`):

- `verify_namespace_boundary_live("stream-kern01")`: `ok=True`, `pods=3`, `quotas=3`, `netpols=14`, `pssViolations=[]`
- `verify_namespace_boundary_live("stream-stand01")`: `ok=True`, `pods=3`, `quotas=3`, `netpols=14`, `pssViolations=[]`

| Req | Outcome | Timing | Verbatim Live Evidence (`stream-kern01` + `stream-stand01`) |
|---|---|---|---|
| `W4` | **PASS** | `3000 ms` | Verified `restricted` Namespace, `LimitRange`, 3 `ResourceQuota`s, host-side `coredns`, OIDC `AuthenticationConfiguration` ConfigMap, and full `restricted` PSS pods across 2 Streams. |
| `W5` | **PASS** | `744 ms` | All 9 `Deny` VAPs active and synced workload pods obey full `restricted` PSS (zero added capabilities) and `A8` `csi.spiffe.io`-only read-only CSI rules. |
| `W9` | `SKIPPED` (`blocked_on_owner_decision`) | `485 ms` | Declarative `workspace-gateway-*` ConfigMaps verified live across 2 Streams; live gateway product CRD/runtime enforcement awaits owner decision in `#11` (`docs/gateway-selection.md`). |
| `W10` | `SKIPPED` (`blocked_on_owner_decision`) | `485 ms` | Declarative `workspace-gateway-*` ConfigMaps verified live across 2 Streams; live gateway product enforcement awaits `#11`. |
| `W11` | `SKIPPED` (`blocked_on_owner_decision`) | `474 ms` | Declarative `workspace-gateway-*` ConfigMaps verified live across 2 Streams; live gateway product enforcement awaits `#11`. |
| `W12` | **PASS** | `811 ms` | VAP `A5` active and Task labels verified across 2 Streams (`ws.throwaway.example.invalid/task: probe-wl-1` required on `stream-kern01`; omitted on `stream-stand01`). |
| `W13` | `SKIPPED` (`needs_eks_class_host`) | `338 ms` | Host namespace attribution labels verified live across 2 Streams; AWS CUR 2.0 billing readback and EKS EBS/Karpenter cost tags require an EKS-class AWS host (`WS10b`). |
| `W15` | **PASS** | `1640 ms` | Verified audience-scoped OIDC `AuthenticationConfiguration` (`aud: stream-kern01` / `stream-stand01`, zero `kernelAudience` reuse) and control-plane mounts across 2 Streams. |
| `W16` | **PASS** | `1509 ms` | Verified 2 distinct per-Stream `--service-account-issuer=https://sa.<name>.streams.throwaway.example.invalid` configurations (in `Secret/vc-config-vc-<name>`) and exported `-access` Secrets. |
| `W17` | **PASS** | `694 ms` | Verified exact 2-segment `ClusterSPIFFEID` (`spiffe://throwaway.example.invalid/stream/<name>`) selecting synced pods only across 2 Streams. |
| `W22` | **PASS** | `678 ms` | VAPs `A1`–`A3` bound `Deny` and synced pod placement/priority/runtime verified across 2 Streams. |
| `W23` | **PASS** | `954 ms` | Verified CP/workload/storage 3-quota isolation, `workspace-control-plane` `PriorityClass`, and OIDC auth config across 2 Streams. |
| `W24` | **PASS** | `1398 ms` | Verified 0 synced virtual `NetworkPolicy` objects and `TLSRoute`/Gateway wiring across 2 Streams. |
| `W25` | **PASS** | `738 ms` | VAP `A4` bound `Deny` and 0 forbidden Service types (`LoadBalancer`/`NodePort`/`ExternalName`) or `externalIPs` across 2 Streams. |
| `W26` | `SKIPPED` (`needs_eks_class_host`) | `526 ms` | Standard `NetworkPolicy` objects (`default-deny-all` and strict workload/CP egress allow-lists, including verifying `stream-stand01` `allow-workload-to-core` cannot select `core.kernel` pods in shared `ws-core`) verified live across 2 Streams; `CiliumNetworkPolicy` L7 DNS enforcement requires Cilium CNI on an EKS-class host. |
| `W27` | **PASS** | `1274 ms` | Verified no-forwarder CoreDNS confinement and APF `FlowSchema`/`PriorityLevelConfiguration` isolation across 2 Streams. |
| `W28` | **PASS** | `637 ms` | Verified no-forwarder CoreDNS confinement and APF `FlowSchema`/`PriorityLevelConfiguration` isolation across 2 Streams. |
| `W29` | **PASS** | `1882 ms` | Syncer `ClusterRole` and namespace `RoleBinding`s strictly bounded (0 `cluster-admin`, 0 wildcards, 0 cluster writes) across 2 Streams. |
| `W30` | **HOST FINDING** (`FAIL` on k3s default `podPidsLimit=-1`) | `921 ms` | VAP `A7` active and synced pod `terminationGracePeriodSeconds <= 30` verified live across 2 Streams; `W30` accurately caught that single-node k3s kubelet `/proxy/configz` on `wegwerf-host` leaves `podPidsLimit: -1` (unconfigured default; production/EKS hosts must configure `podPidsLimit > 0` per `docs/host-prerequisites.md`). Assertion intentionally kept strict. |
| `W32` | **PASS** | `517 ms` | All container images across 3 namespaces (`stream-kern01`, `stream-stand01`, `ws-ctrl`) are OSS and `@sha256` digest-pinned. |
| `W33` | **PASS** | `954 ms` | Verified declared lifecycle replica counts and delivery cluster Secret (`argocd-sys/workspace-cluster-*`) registration invariants across 2 Streams. |
| `W34` | **PASS** | `467 ms` | Verified kernel-wired `workspace-controller` Deployment Ready and `usesKernel` namespace labels across 2 Streams. |
| `W35` | **PASS** | `1066 ms` | Controller webhook Secret `ws-ctrl/git-webhook-hmac` present, `/healthz` & `/readyz` OK, and unsigned `POST /webhooks/git` refused fail-closed (`HTTP 401`, body `{"status":"webhook-signature-missing"}`). |

### Live `WS3b` / `WS10a` Harness Bugs Found and Fixed

1. **`W16` (`LiveProbeBackend._verify_w16_workload_sa_issuer`):** vCluster `0.37.7` writes `controlPlane.distro.k8s.apiServer.extraArgs` into `Secret/vc-config-<release>` (`config.yaml`), not host StatefulSet `args` or a ConfigMap. Added `Secret/vc-config-<release>` inspection.
2. **`W26` (`LiveProbeBackend._verify_w26_network_policies`):** When `core.gateway` and `core.kernel` share namespace `ws-core`, `usesKernel: false` `allow-workload-to-core` selects `podSelector: {app.kubernetes.io/name: model-gateway}` (disjoint from `nexus-kernel`). Updated `W26` to inspect `podSelector` disjointness against `core.kernel.podSelector` while still failing on missing/empty or overlapping selectors.
3. **`W35` & `W41` (`_kubectl_raw_post` in `probes.py` & `outage_drill.py`):** Kubernetes `kubectl create --raw .../proxy/webhooks/git` translates an HTTP `401` returned by the target pod into `"error: You must be logged in to the server ..."` without printing `401`. Added a host `/readyz` auth confirmation before mapping that message to `401` so genuine controller `401` rejections are recognized without ever masking an expired kubeconfig.
4. **`U18` (`LiveProbeBackend._check_sqlite_integrity`):** `ghcr.io/loft-sh/vcluster-oss:0.37.7` omits the `sqlite3` CLI binary. Added a BusyBox `tar | base64` fallback streaming `/data/state.db*` into a `0700` temp directory and validating `PRAGMA integrity_check;` with Python stdlib `sqlite3`.
5. **`U12` (`probe_u12_oidc_recovery_without_cp_restart`):** Kubernetes `metadata.creationTimestamp` truncates to 1-second resolution while `identity_down_at` carried microseconds, causing false same-second failures; truncated `identity_down_at` to whole seconds for comparison and added bounded polling for `kube-apiserver`'s ~10 s async OIDC discovery retry loop.

## 3. Live `WS10a` Full Throwaway Probes (`#23`: `U12`, `U15`–`U18`)

| Probe | Outcome | Timing | Verbatim Live Evidence (`wegwerf-host`) |
|---|---|---|---|
| `U18` (Host readiness) | **PASS** | `549 ms` | Host `v1.35.10+k3s1` (minor `1.35`) admits `1.35.10 -> 1.36.6`, `validatingAdmissionPolicyV1: true`, `apfV1: true`. |
| `U18` (Live ring upgrade) | **PASS** | `31.19 s` | Upgraded `stream-stand01` (`vc-stand01-0`) live from `1.35.10` to `1.36.6` on host `1.35`: `preVersion: "1.35.10"`, `postVersion: "1.36.6"`, `postReady: true`, `sqliteIntegrityOk: true` (`PRAGMA integrity_check == ok`), `checksumParity: true` (`default/u18-sentinel`). |
| `U17` (Argo CD deletion preservation) | **PASS** | `6.54 s` | Deleted live `Application/argocd-sys/stream-kern01` (`preserveResourcesOnDeletion: true`, `finalizers: []`): `deletedObjects: []`, preserved Namespace, StatefulSet, 2 PVCs, 4 Services, and virtual ConfigMap `default/u17-sentinel`, and `ApplicationSet/workspace-streams` cleanly recreated `Application/stream-kern01`. |
| `U12` (OIDC recovery without CP restart) | **PASS** | `66.64 s` | Stopped `vc-kern01`, scaled `id-sys/StatefulSet/keycloak` to `0` (`identityDownAt: 2026-11-24T19:04:46.062850Z`), cold-started `vc-kern01-0` (`createdAt: 2026-11-24T19:04:46Z`, `podUid: 6aace800-f7fb-4eb5-9370-0d0bc2c3b1e2`, `restartCount: 0`) while Keycloak was at `0`, confirmed OIDC rejected (`accepted: false`, `HTTP 503`), restored Keycloak to `1`, and verified live `kubectl auth whoami` accepted real Keycloak `26.8.2` OIDC token (`aud: stream-kern01`, `username: oidc:17ece4ac-2f69-43e5-92ba-234bea6eaae8`, `HTTP 200`, `attempts: 1`) with unchanged `podUid` and `restartCount: 0` (`manualRestartOccurred: false`). |
| `U15` (Sandboxed Kata microVM) | `SKIPPED` (`needs_eks_class_host`) | `590 ms` | Structured deferral: `karpenterPresent: false`, `bareMetalNodeCount: 0`, `runtimeClassPresent: false`, `nodeClass: "sandboxed-node-class"`. |
| `U16` / `W39` (Cross-zone VolumeSnapshot restore) | `SKIPPED` (`needs_eks_class_host`) | `176 ms` | Structured deferral: `volumeSnapshotCrdPresent: false`, `volumeSnapshotClass: "local-path-vsc"` (EBS CSI `VolumeSnapshot` + multi-AZ restore requires EKS-class host). |

## 4. Live `W41` 4-Service Zentrale Outage Drill (`LiveOutageDrillBackend`)

Executed `run_zentrale_outage_drill` live on `wegwerf-host` (`2026-11-24T19:06:22Z` to `2026-11-24T19:08:36Z`, total `133.99 s`), simultaneously scaling all **7 Zentrale workloads across all 4 roles** (`id-sys/StatefulSet/keycloak`, `git-sys/StatefulSet/forgejo`, `registry-sys/StatefulSet/oci-registry`, `argocd-sys/StatefulSet/argocd-application-controller`, `argocd-sys/Deployment/argocd-repo-server`, `argocd-sys/Deployment/argocd-applicationset-controller`, `argocd-sys/Deployment/argocd-server`) to `0` replicas while keeping `obs-sys`, `spire-sys`, `ws-core`, `ws-ctrl`, `stream-kern01`, and `stream-stand01` running:

| Phase | Status | Elapsed | Verbatim Live Evidence |
|---|---|---|---|
| `pre_outage_baseline` | **PASS** | `6983 ms` | Recorded 7 Zentrale targets (all `1/1`), 58 rendered boundary/host objects, 2 synced workload pods (`stream-kern01`, `stream-stand01`). |
| `scale_down_zentrale` | **PASS** | `6639 ms` | Scaled all 7 Zentrale targets across 4 roles (`identity`, `git`, `registry`, `delivery`) to `0` Ready replicas. |
| `outage_workload_continuity` | **PASS** | `1026 ms` | Both `vc-kern01-0` & `vc-stand01-0` stayed `Ready` (`restarts=0`); both synced workloads (`probe-wl-x-default-x-vc-kern01`, `probe-wl-x-default-x-vc-stand01`) served `HTTP 200` on `http:8443/` with `restartDelta=0` and unchanged pod UIDs (`podReplaced=false`). |
| `outage_spiffe_and_kernel_k2` | **PASS** | `1246 ms` | `spire-bundle=spire-sys/spire-bundle OK; csidriver/csi.spiffe.io OK; ClusterSPIFFEIDs=2 OK; kernel-node (ws-core/nexus-core-node) /healthz & /readyz OK; prometheus (obs-sys/prometheus) OK` (`zentraleDependencyCalled=false`). |
| `outage_zero_object_drift` | **PASS** | `3646 ms` | Compared 58 rendered objects: `added=0, deleted=0, mutated=0`. |
| `outage_pr_merge_fail_closed` | **PASS** | `624 ms` | Git API unreachable (`HTTP 0`, `git-sys/svc/forgejo has 0 ready endpoints`) and real `POST ws-ctrl/workspace-controller-.../webhooks/git` failed closed (`HTTP 401`, `W35` preserved). |
| `outage_host_break_glass` | **PASS** | `191 ms` | `kubectl auth can-i get pods -n argocd-sys` returned `yes` while Keycloak OIDC was at `0`. |
| `restore_zentrale` (`try/finally`) | **PASS** | `108285 ms` | Restored all 7 Zentrale workloads cleanly to `1/1 Ready` (`restorationComplete: true`). |
| `post_outage_recovery` | **PARTIAL** (OIDC + OCI + Git + ApplicationSet **PASS**; Argo CD `Application.sync` `Unknown` on throwaway host) | `5349 ms` | Post-restore strict TLS checks **PASSED**: `oidc=discovery+jwks(2)+token(True)`, `oci=https://oci-registry.registry-sys.svc.cluster.local:5000/v2/ -> HTTP 200`, Forgejo API `HTTP 200`, and `ApplicationSet/workspace-streams` re-reconciled `Healthy` (`generated 2 applications` in `75.7 ms`). `Application/stream-kern01` & `stream-stand01` reported `health=Healthy, sync=Unknown` solely because throwaway `ClusterRole/throwaway-argocd-application-controller` lacks `node.k8s.io/runtimeclasses` list RBAC (`ComparisonError`) and single-node Flannel k3s lacks `CiliumNetworkPolicy` CRDs. |

- **Standalone Check-2 skip parity verified:** invoking `LiveOutageDrillBackend.probe_spiffe_and_kernel_k2` with `installation.core` omitted returns `detail: "installation.core absent; standalone mode has no SPIRE/kernel core"` (`zentraleDependencyCalled: false`), and `run_zentrale_outage_drill` skips Check 2 (`spiffeKernelCheck: null`) cleanly in standalone installations (`harness/tests/test_full_probe.py`).

## 5. Live Teardown & Clean-State Audit

1. **`W34` fail-closed drain guard observed live:** invoking `LiveProbeBackend.teardown_matrix` while `stream-kern01` (`usesKernel: true`) still had running workloads refused to advance `draining -> detached` (`timed out awaiting kernel drain (W34)`), confirming `teardown_matrix` enforces `W34` fail-closed.
2. **Clean stack teardown (`make throwaway-core-down`):** cleanly removed `ApplicationSet/workspace-streams`, both `stream-kern01` and `stream-stand01` (vCluster releases, namespaces, and their 3 `local-path-retain` PVs), all 9 VAPs + bindings, `PriorityClass`es, `FlowSchema`s, `ClusterSPIFFEID`s, `AppProject`s, `ws-ctrl`, and `ws-core` (`nexus-core` Helm release).
3. **Post-teardown audit:** `LiveProbeBackend.teardown_matrix` reported `leakedCount: 0, leakedObjects: []`; all 14 `throwaway-host-base` pods remained `Running` and `Ready` with `0` restarts (`id-sys/keycloak` carrying `serviceAccountName=keycloak`, `automountServiceAccountToken=true`), with `0` workspace VAPs, `0` workspace FlowSchemas, `0` ClusterSPIFFEIDs, and `0` leftover `ws-core`/`ws-ctrl`/`stream-*` resources.
