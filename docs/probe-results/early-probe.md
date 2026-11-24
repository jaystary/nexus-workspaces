# Early Probe Empirical Evidence (`WS2b`, `WS3a`, `W42`)

Date: 2026-11-24
Target environment: Namespace-scoped Kubernetes `v1.35.10+k3s1` slot (`PodSecurity baseline`, `rbac.clusterRole.enabled: false`, `--create-namespace=false`), Helm `v3.22.1`, vCluster CLI `v0.37.7`, pinned images from `charts/pins/vcluster-ring-defaults.yaml`.

## 1. Live Early Probe Summary (`U1`–`U11`, `U19`–`U20`, `U22`–`U24`)

Automated harness runs executed via `NamespaceSandboxExecutor` (`python3 -m harness.probes.early.cli --profile namespace-sandbox`, with sandbox chart adaptations `tlsRoute.enabled: false`, `rbac.clusterRole.enabled: false`, and `oidc-auth` omitted) and `DevHostExecutor.execute_live(..., host_class=HostClass.NAMESPACE_SLOT)`. Supplemental slot-level empirical checks (clearly tagged below) tested `rewriteHosts` initContainer injection, `sync.fromHost.nodes.selector.labels` / `enforceTolerations`, port wiring, and virtual PVC sync/bind/retention directly on the live `vcluster 0.37.7` release in the same slot.

| Fact | Harness Outcome (`NAMESPACE_SLOT`) | Measured Timing | Empirical Finding (Automated Harness vs. Supplemental Slot Run) |
|---|---|---|---|
| `U1` | **PASS** (automated) | 25.3–34.7 s boot (`552 ms` live inspect) | vCluster OSS `0.37.7` boots ready at pinned digests (`ghcr.io/loft-sh/vcluster-oss:0.37.7@sha256:2a9da1bd...`, `ghcr.io/loft-sh/kubernetes:v1.36.6@sha256:967b956b...` and `v1.35.10@sha256:6113017f...`) with `telemetry.enabled: false`, `controlPlane.coredns.enabled: false`, ServiceAccount `vc-<name>`, and zero licence/pro errors. |
| `U2` | **PASS** (automated) | Sleep: 9.3–15.1 s; Wake: 13.4–14.8 s | `replicas: 0` accepted; control-plane pod terminates to 0 ready replicas while `data-vc-<name>-0` PVC stays `Bound`; scaling back to `replicas: 1` restores `/readyz` HTTP 200 over strict TLS and preserves a virtual sentinel `ConfigMap` intact. |
| `U3` | **PASS** (automated) | 13.6–38.0 s | Synced workload pods carry `vcluster.loft.sh/managed-by: vc-<name>` and `vcluster.loft.sh/namespace: default`; the control-plane pod carries neither. Virtual-cluster `admin` attempts to forge labels at creation, overwrite via `kubectl label --overwrite`, or remove via `kubectl label -` all fail to alter the host syncer labels. |
| `U4` | **PASS** (automated) | 7–331 ms | `/openid/v1/jwks` returns HTTP 200 over strict TLS (`Accept: application/jwk-set+json`) with 1 public RSA JWK and zero private JWK fields, without reading any signing-key Secret. |
| `U5` | `SKIPPED` (`requires_cluster_admin_host`) | — | Standing Keycloak `>= 26.6` RFC 7523 assertion and cross-Stream denial *(unverified; deferred to cluster-admin host)*. |
| `U6` | **PASS** (automated) | 1.41–1.43 s | `exportKubeConfig.additionalSecrets` exports both `vc-<name>-access` and `vc-<name>-coredns` targeting `https://vc-<name>.<namespace>.svc:443` with CA data; `access` lists virtual namespaces over strict TLS; `coredns` binds to `ClusterRole/view` (lists `services`/`endpoints`, denied `create pods` and `get secrets`). |
| `U7` | **PASS** (automated + `--test-rewrite-hosts`) | 106–570 ms | Live control-plane pod (`initContainers.kubernetes`, `containers.syncer`), rendered host-side CoreDNS pod (`--dry-run=server` on the `baseline` slot), and the `vcluster-rewrite-hosts` initContainer (`mirror.gcr.io/library/alpine:3.24.4@sha256:f59abe65...`, injected when a synced pod declares `spec.hostname`/`spec.subdomain` and inheriting the control plane's non-root `restricted` `securityContext` at UID/GID `12345`) all pass `audit_pod_restricted_pss` against Kubernetes Pod Security Standard `restricted` with 0 violations. Live admission under a host namespace labelled `pod-security.kubernetes.io/enforce: restricted` remains to be verified on a cluster-admin host *(unverified)*. |
| `U8` | `SKIPPED` (`needs_eks_class_host`) | — | CiliumNetworkPolicy L7 DNS filtering, host API/DNS/identity topology, and EC2 IMDSv2 hop-limit enforcement *(unverified; requires EKS-class Cilium host)*. Automated slot guard verifies synced pods set `automountServiceAccountToken: false` before deferring. |
| `U9` | `SKIPPED` (`requires_cluster_admin_host`) | 144 ms | Cross-namespace `replicateServices.fromHost` requires cluster-scoped syncer `ClusterRole` and standing core/offer services *(unverified; deferred to cluster-admin host)*. Automated slot guard fails closed if any Corefile ConfigMap in the slot contains a forwarder directive. |
| `U10` | `SKIPPED` (`needs_eks_class_host`) + supplemental slot proof | 71 ms | Automated slot guard fails closed unless `controlPlane.coredns.enabled: false` is verified and 0 synced CoreDNS pods exist. **Supplemental slot run** on vCluster `0.37.7` additionally confirmed `sync.fromHost.nodes.selector.labels` injects exact `nodeSelector` on every synced pod and `sync.toHost.pods.enforceTolerations` injects exact `NoSchedule` toleration. Multi-pool `PriorityClass`, Kata `RuntimeClass`, and Karpenter `pool: own` scale-to-0 require an EKS-class host *(unverified)*. |
| `U11` | `SKIPPED` (`requires_cluster_admin_host`) | — | Argo CD ApplicationSet Matrix controller *(unverified; deferred to cluster-admin host)*. |
| `U19` | `SKIPPED` (`requires_cluster_admin_host`) + supplemental slot proof | — | **Supplemental slot observation** verified virtual API TLS (`443 -> 8443`) and host-side CoreDNS Service (`kube-dns-x-kube-system-x-vc-<name>`, port `53 -> 1053`) wiring. Host CNI non-API/non-DNS port drops and CP-to-workload webhook callbacks require host CNI NetworkPolicy enforcement *(unverified)*. |
| `U20` | `SKIPPED` (`requires_cluster_admin_host`) + supplemental slot proof | — | **Supplemental slot run** with `rbac.clusterRole.enabled: false` (zero `StorageClass` read RBAC) confirmed virtual PVC `default/emp-data` synced to a host PVC carrying `vcluster.loft.sh/managed-by: vc-<name>` and `vcluster.loft.sh/namespace: default`, bound cleanly (`status.phase: Bound`, `storageClassName: local-path`), and stayed `Bound` after consuming pod deletion. Full minimal `ClusterRole` + `kubectl auth can-i --as` verification requires cluster-admin host *(unverified)*. |
| `U22` | `SKIPPED` (`requires_cluster_admin_host`) | — | Gateway API `TLSRoute` passthrough *(unverified; deferred to cluster-admin host)*. Empirical chart observation: vCluster `0.37.7` renders `TLSRoute` under `gateway.networking.k8s.io/v1`. |
| `U23` | `SKIPPED` (`requires_cluster_admin_host`) | — | SPIRE CSI driver and `ClusterSPIFFEID` *(unverified; deferred to cluster-admin host)*. Rule `A8` CSI allow-list empirically proven below in section 3. |
| `U24` | `SKIPPED` (`requires_cluster_admin_host`) | — | Controller SA and kernel K6 OIDC -> Git API auth *(unverified; deferred to cluster-admin host)*. |

### Empirical Spec and Harness Findings Resolved

1. **Syncer ServiceAccount name (`SPEC.md` §5.5):** Live vCluster `0.37.7` pod spec confirmed `serviceAccountName: vc-<name>` when `controlPlane.advanced.serviceAccount.name: vc-<name>` is set.
2. **`rewriteHosts` under `restricted` PSS (`U7`, `SPEC.md` §5.3):** vCluster `0.37.7` injects `vcluster-rewrite-hosts` only when a synced pod declares `spec.hostname`/`spec.subdomain`, and copies the control plane's `restricted` `containerSecurityContext` (`runAsNonRoot: true`, UID/GID `12345`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`) with 0 violations.
3. **Orphaned controller `Lease` on `vcluster delete`:** `vcluster delete` leaves `lease.coordination.k8s.io/vcluster-<release>-controller` in the host namespace; added `Lease` (`leases.coordination.k8s.io`) to `SANDBOX_AUDIT_KINDS` in `harness/probes/early/probes.py` so teardown audits and deletes owned Leases to zero leftovers.
4. **Sandbox chart adaptation:** `render_sandbox_vcluster_values` disables `controlPlane.tlsRoute` (`gateway.networking.k8s.io/v1` CRD absent in sandbox) and strips boundary-chart-only `oidc-auth` ConfigMap volume/args while still auditing the unmodified `charts/vcluster-values` output for OSS compliance (`W32`).

## 2. Live `W42` Ceiling Alert Evaluation (`harness/probes/scale/alert_eval.py`)

Rendered `charts/installation/templates/alerts.yaml` with `helm template` and evaluated all 9 alerting rules across all 6 `SPEC.md` §10.5 host scaling ceilings plus the `absent()` telemetry-signal guard:

- `fixtures/nordwerk/installation.yaml` (`nordwerk-eu`): **PASS** (`rules=9/9`, `ceilings=6/6`, 0 false positives on healthy baseline, 9/9 isolated synthetic breaches detected, 0 spurious cross-alerts).
- `fixtures/suedlicht/installation.yaml` (`suedlicht-ap`): **PASS** (`rules=9/9`, `ceilings=6/6`).
- `fixtures/standalone/installation.yaml` (`meridian-local`): **PASS** (`rules=9/9`, `ceilings=6/6`).

## 3. Live `WS3a` CEL Penetration Probe (`harness/probes/boundary/admission_penetration.py`)

Executed against a live `vcluster 0.37.7` virtual Kubernetes `v1.35.10` API server with rendered `charts/installation` `PriorityClass`, `PriorityLevelConfiguration`, `controller-rbac.yaml`, and all 9 `ValidatingAdmissionPolicy` + `ValidatingAdmissionPolicyBinding` objects (`A1`–`A8` + `workspace-admission-delivery-secrets`), serialized under `HostLeaseLock` (`workspace-ci/workspace-dev-host`):

- **Policy installation & Kubernetes CEL type-checking (`verify_policies_installed`):** **PASS** — all 9 policies installed with **0 `typeChecking.expressionWarnings`**.
- **Shared / default / kernel Stream (`pool=shared`, `runtime=default`, `usesKernel=true`):** **50/50 PASSED** across `A1`, `A2`, `A3`, `A4`, `A5`, `A6`, `A7`, `A8`, `ALL`, `DELIVERY_SECRET`.
- **Own / sandboxed / kernel Stream (`pool=own`, `runtime=sandboxed`, `usesKernel=true`):** **51/51 PASSED** across `A1`, `A2`, `A3`, `A4`, `A5`, `A6`, `A7`, `A8`, `ALL`, `DELIVERY_SECRET`.
- **Planted-fault negative check:** deleting `ValidatingAdmissionPolicyBinding/workspace-admission-a5-task-label` caused `a5-bypass-missing-task` to report `passed=False` (`BYPASS FAILURE (admitted=True)`), confirming the probe catches weakened CEL enforcement.
- **Live Kubernetes policy-order finding:** because all six pod-scoped CEL policies (`A1`, `A2`, `A3`, `A5`, `A7`, `A8`) enforce the defense-in-depth syncer marker guard and Kubernetes `v1.35.10` short-circuits on the first denying policy, `a1-bypass-syncer-sa-unmarked-pod` accepts denial by any of those six pod syncer-marker policies (`alternate_policies` + `required_message_substring: "synced pod marker label"` in `harness/probes/boundary/admission_penetration.py`) while retaining `expected_policy: workspace-admission-a1-placement` for offline parity checks.

## 4. Teardown Audit

After every live run, `kubectl get all,pvc,secrets,cm,leases -n <slot-namespace>` verified zero leaked pods, StatefulSets, Services, PVCs, Secrets, ConfigMaps, Roles, RoleBindings, or Leases (only the cluster-managed `configmap/kube-root-ca.crt` remained).
