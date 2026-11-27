# Live AWS Scale Ceilings (`U14`), Operational Alarms (`W42`), and Cost Attribution Readback (`U13`, `W13`, `W14`) (`WS10b`)

Date: 2026-11-27
Target cluster: Live AWS EKS (`eu-central-1`, `v1.36.5-eks-91f89a9`, AL2023 arm64), Cilium `1.20.5` in AWS VPC CNI chaining mode (`aws-node` retained with `ENABLE_PREFIX_DELEGATION=true`), Gateway API v1.7.0 + `agentgateway` v1.7.0, SPIRE `1.16.0`, Argo CD `3.6.1`, Grafana Mimir + OTel Collector + `kube-state-metrics`, RDS PostgreSQL `18.6`, `nexus-kernel` `0.2.7` (`125cc96f`), and `workspace-controller` `0.1.6-9358720` (`93587201`, `boundary 0.1.1-9358720`, vCluster `0.38.0` / Kubernetes `1.36.6`).

Node topology during measurement:
- `system-ondemand`: `2 × t4g.large` (`2 vCPU / 8 GiB` each; host base workloads only, zero Stream pods)
- `steuerung-ondemand`: `1 × t4g.large` (`2 vCPU / 8 GiB`, `1930 mCPU / 7.1 GiB` allocatable; tainted for `pools.controlPlane`)
- `shared`: Karpenter `NodePool/shared` (provisioned on demand for `pool: shared` synced workloads)
- `workspace-own-*`: Karpenter per-Stream `NodePool` rendered by `charts/boundary` for `pool: own` Streams

> **Scope & hygiene note:** All installation names, account numbers, ARNs, EC2 instance IDs, and EBS volume IDs are redacted or omitted. Per Two-Stage Live AWS approval, the live AWS installation itself remains standing for subsequent enterprise acceptance; all three temporary `WS10b` probe Streams were cleanly torn down through the Gate (`0` probe Stream namespaces remaining).

---

## 1. Live `U14` Incremental Stream Scaling Measurements (`N = 0 -> 1 -> 2 -> 3`)

Streams were declared sequentially via Forgejo pull requests through live `workspace/check` + KMS-signed `workspace/gate` (`Class 2`, 1 non-author approval), reconciled by Argo CD + `workspace-controller`, and measured against live Mimir using the exact PromQL queries extracted from the live `PrometheusRule/observability/workspace-host-ceiling-alerts` via `harness/probes/scale/scale_harness.py` (`build_metric_queries`).

Probe Stream matrix:
1. `N = 1`: `probe` (`size: small`, `pool: shared`, `runtime: default`, `usesKernel: false`, `ring: 0`)
2. `N = 2`: `kern-probe` (`size: small`, `pool: shared`, `runtime: default`, `usesKernel: true`, `ring: 0`) + live SPIFFE mTLS positive/negative workload proof triggering Karpenter `NodePool/shared`
3. `N = 3`: `own-probe` (`size: small`, `pool: own`, `runtime: default`, `usesKernel: false`, `ring: 0`) + live workload triggering Karpenter `NodePool/workspace-own-own-probe`

### 1.1 All Six `SPEC.md §10.5` Host Ceiling Metrics (Live Mimir Readback)

| Step | Active Streams | Delivery Mem Ratio (`<0.80`) | Delivery p95 Lag (`<8s`) | Host APIServer Watch p99 Max (`<0.5s`) | CP Share CPU / Mem (`<0.20`) | Node Pod-IP Util Max (`<0.80`) | Pod-IP Exhaustion 5m (`=0`) | Own Pools Count (`<=20`) | Own-Pool Underutil Share (`<=0.50`) | Mimir Alert State (`10` rules) |
|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|---|
| `0` | `0` | `0.2933` | `1.71 s` | `0.049 s` | `—` | `0.0417` (`22/528`) | `0` | `—` | `—` | `1` firing (`WorkspaceHostCeilingMetricsAbsent`: 0 `stream-*` namespaces) |
| `1` | `1` | `0.2488` | `1.92 s` | `0.096 s` | `0.0380` / `0.0151` | `0.0417` (`22/528`) | `0` | `—` | `—` | **`0/10` firing** (all `inactive`) |
| `2` | `2` | `0.2417` | `1.53 s` | `0.182 s` | `0.0570` / `0.0226` | `0.0417` (`22/528`) | `0` | `—` | `—` | **`0/10` firing** (all `inactive`) |
| `3` | `3` | `0.2133` | `0.84 s` | `0.384 s` | `0.0684` / `0.0432` | `0.1250` (`4/32` on `t3a.micro`) | `0` | `1` | `0.50` | **`0/10` firing** (all `inactive`) |

Key empirical findings on live AWS EKS `v1.36.5`:
- **Ceiling 2 (`apiserver_watch_cache_read_wait_seconds_bucket`) availability settled:** Live EKS `1.36.5` exports `3,444` series for `apiserver_watch_cache_read_wait_seconds_bucket` across watched API resources; max p99 stayed below the `0.50 s` ceiling (`0.049 s` idle -> `0.384 s` during concurrent `N = 3` vCluster + Karpenter reconciliation).
- **Ceiling 4 (`aws-node` `:61678/metrics`) behavior settled:** Under AWS VPC CNI chaining with `ENABLE_PREFIX_DELEGATION=true`, `awscni_assigned_ip_addresses`, `awscni_ip_max`, and `awscni_no_available_ip_addresses` are all scraped live with `node` relabeled. Confirmed `awscni_ip_max = 528` on `t4g.large` (exceeding kubelet `maxPods`, validating `SPEC.md §10.5`'s note that `WorkspaceHostPodIpExhausted` is the active trigger under prefix delegation) and `awscni_ip_max = 32` on Karpenter `t3a.micro` (`4/32 = 0.125`).
- **`W30` `podPidsLimit` settled on AWS EKS:** Verified `/api/v1/nodes/<node>/proxy/configz` `.kubeletconfig.podPidsLimit == 4096` across all 4 live nodes (`2 × system-ondemand`, `1 × steuerung-ondemand`, and Karpenter `workspace-own-own-probe`), resolving the k3s `-1` host finding recorded in `full-probe.md`.
- **Base isolation verified (`#102`):** Zero non-DaemonSet host base pods ran on any Stream node across all scaling steps.

### 1.2 Per-Stream Rollout Convergence, vCluster `0.38.0` Control-Plane Usage, and SQLite Write RTT (`U14`)

| Stream | Pool / Kernel | PR Check + Gate | vCluster Ready Convergence | Steady CP CPU (`rate[5m]`) | Steady CP Working Set Mem | SQLite Write RTT (`20` ConfigMap applies over SSM + port-forward) |
|---|---|---:|---:|---:|---:|---|
| `probe` (`N=1`) | `shared` / `false` | `11.71 s` | `193.98 s` | `55.5 mCPU` | `294.7 MiB` | `p50=330.0 ms`, `p95=497.0 ms`, `p99=2028.1 ms` |
| `probe` (`N=2`) | `shared` / `false` | — | — | `49.1 mCPU` | `379.9 MiB` | `p50=340.6 ms`, `p95=505.7 ms`, `p99=2006.7 ms` |
| `kern-probe` (`N=2`) | `shared` / `true` | `6.88 s` | `256.70 s` | `70.5 mCPU` | `387.7 MiB` | `p50=331.3 ms`, `p95=500.7 ms`, `p99=2112.7 ms` |
| `probe` (`N=3`) | `shared` / `false` | — | — | `46.1 mCPU` | `320.3 MiB` | `p50=377.4 ms`, `p95=637.6 ms`, `p99=1940.5 ms` |
| `kern-probe` (`N=3`) | `shared` / `true` | — | — | `46.4 mCPU` | `320.4 MiB` | `p50=330.8 ms`, `p95=522.1 ms`, `p99=2057.3 ms` |
| `own-probe` (`N=3`) | `own` / `false` | `6.90 s` | `126.24 s` | `63.8 mCPU` | `303.9 MiB` | `p50=340.1 ms`, `p95=714.2 ms`, `p99=2130.4 ms` |

- **Control-plane `small` sizing assessment:** Across all 3 active `small` vCluster `0.38.0` control planes (Kubernetes `1.36.6`, embedded SQLite on `5 GiB gp3`), observed steady-state usage was **`46.1–70.5 mCPU`** and **`294.7–387.7 MiB`**, well within the `small.controlPlane` quota (`500 mCPU / 1 GiB`, ~7× CPU headroom and ~2.6× memory headroom). At `N = 3`, `steuerung-ondemand` (`1 × t4g.large`) carried `960 mCPU` (`49%`) CPU requests and `1138 MiB` (`16%`) memory requests (`~220 mCPU / 320 MiB` per Stream CP + CoreDNS pod plus `300 mCPU` DaemonSets), indicating a practical single-`t4g.large` control-plane packing ceiling of ~`7` `small` Streams (with `200 mCPU` container requests) or `3` Streams under worst-case full `500 mCPU` quota utilization.
- **SQLite write RTT caveat:** Because the EKS endpoint is private-only behind an SSM bastion tunnel, the measured `p50 = 330–377 ms` / `p95 = 497–714 ms` includes local `kubectl` process startup and SSM port-forward RTT (constant across `N = 1..3`, showing zero SQLite lock degradation from `N = 1` to `N = 3`).
- **Remaining `U14` scope (kept `*(Vorschlag)*` in `SPEC.md`):** Multi-node active-Stream scaling to `N = 20..30` and `medium`/`large` CP profiling were not run on this `XS` (`1 × t4g.large` control-plane) installation; `SPEC.md §10.5` ceiling thresholds and `medium`/`large` size classes remain marked `*(Vorschlag)*` until a larger throwaway run executes `scale_harness.py` to `N = 20..30`.

---

## 2. Live `W42` Operational Alarm Verification

### 2.1 Live Mimir Ruler Load & Absent-Signal Proof

Queried `https://mimir.observability.svc.cluster.local:9009/prometheus/api/v1/rules` directly against the live cluster:
- Group `workspace.host.ceilings` loaded **`10/10` rules** with `health = ok`:
  `WorkspaceHostCeilingMetricsAbsent`, `WorkspaceDeliveryControllerMemoryHigh`, `WorkspaceDeliverySyncLagHigh`, `WorkspaceHostApiserverWatchLatencyHigh`, `WorkspaceControlPlaneCapacityShareHigh`, `WorkspaceHostNodePodIpUtilizationHigh`, `WorkspaceHostPodIpExhausted`, `WorkspaceOwnNodePoolsCountHigh`, `WorkspaceOwnNodePoolsUnderutilized`, `WorkspaceActiveStreamsCeilingNear`.
- **Live absent-signal trigger verified:** At `N = 0` active Streams, `WorkspaceHostCeilingMetricsAbsent` transitioned live from `pending` -> **`firing`** because `kube_namespace_labels{namespace=~"stream-.*", ...}` was absent. Immediately after `N = 1` Stream was created, all 8 telemetry signals were present and `WorkspaceHostCeilingMetricsAbsent` cleared to **`inactive`** (`0/10` alerts firing across `N = 1..3`).

### 2.2 `W42` Synthetic Threshold Breach Matrix (`alert_eval.py` against Live Rendered `PrometheusRule`)

Command executed directly against the exported live `PrometheusRule/observability/workspace-host-ceiling-alerts` and live `installation.yaml`:

```sh
python3 harness/probes/scale/alert_eval.py \
  --rules live-alerts.yaml \
  --installation installation.yaml \
  --json
```

Result: **`passed: true`**, `rules_checked: 10`, `violations: []`, all 6 ceilings + signal-health guard covered:

| Alert Rule | Ceiling ID | Threshold | Healthy Fired | Breach Value | Breach Fired |
|---|---|---|---:|---:|---:|
| `WorkspaceHostCeilingMetricsAbsent` | `ceiling-0-telemetry-signal-health` | `== 1` | `false` | `1.0` | `true` |
| `WorkspaceDeliveryControllerMemoryHigh` | `ceiling-1-delivery-controller` | `> 0.80` | `false` | `0.88` | `true` |
| `WorkspaceDeliverySyncLagHigh` | `ceiling-1-delivery-controller` | `> 8.0` | `false` | `13.33 s` | `true` |
| `WorkspaceHostApiserverWatchLatencyHigh` | `ceiling-2-host-apiserver-watch-latency` | `> 0.50` | `false` | `0.90 s` | `true` |
| `WorkspaceControlPlaneCapacityShareHigh` | `ceiling-3-control-plane-capacity-share` | `> 0.20` | `false` | `0.302` | `true` |
| `WorkspaceHostNodePodIpUtilizationHigh` | `ceiling-4-host-node-pod-ips` | `> 0.80` | `false` | `0.879` | `true` |
| `WorkspaceHostPodIpExhausted` | `ceiling-4-host-node-pod-ips` | `> 0` | `false` | `3.0` | `true` |
| `WorkspaceOwnNodePoolsCountHigh` | `ceiling-5-own-node-pools` | `> 20` | `false` | `22` | `true` |
| `WorkspaceOwnNodePoolsUnderutilized` | `ceiling-5-own-node-pools` | `> 0.50` | `false` | `0.75` | `true` |
| `WorkspaceActiveStreamsCeilingNear` | `ceiling-6-active-streams` | `> 20` | `false` | `21` | `true` |

---

## 3. Live `W14` / `K3` Metering, `W13` AWS Tag Audit, and `U13` AWS CUR 2.0 / SCAD Readback

### 3.1 Live `K3` Hourly Usage Metering (`W14`)

At the live `:02` UTC metering tick (`2026-11-27T16:02:35Z`), `workspace-controller` queried Mimir and booked hourly `K3` usage records into the live `nexus-kernel-node 0.2.7` journal over SPIFFE mTLS for all 3 active Streams (`hour_utc: 2026-11-27T15Z`, `entry_count: 3`, `chain_seq: 1`, `outcome: accepted`):
- `standing_task: betrieb/kern-probe` (`idempotency_key: host-usage.<factory>.kern-probe.2026-11-27T15Z`)
- `standing_task: betrieb/own-probe` (`idempotency_key: host-usage.<factory>.own-probe.2026-11-27T15Z`)
- `standing_task: betrieb/probe` (`idempotency_key: host-usage.<factory>.probe.2026-11-27T15Z`)

### 3.2 Live AWS Cost-Allocation Tag Audit (`W13`)

Verified live via AWS Cost Explorer, BCM Data Exports, and EC2 APIs (`eu-central-1` / `us-east-1`):
- **Active AWS Cost Allocation Tags:** `aws:eks:namespace`, `aws:eks:node`, `aws:eks:cluster-name`, `aws:eks:workload-type`, `aws:eks:deployment`, `aws:eks:workload-name`, `karpenter.sh/nodepool`, `fabrik.example.org/installation`, `fabrik.example.org/installation-pvc`, `fabrik.example.org/stream`, `fabrik.example.org/factory`, `fabrik.example.org/task`, `fabrik.example.org/agent`.
- **Karpenter own-pool EC2 node (`own-probe`):** Provisioned `t3a.micro` in `86.5 s` with verified EC2 tags `karpenter.sh/nodepool=workspace-own-own-probe`, `fabrik.example.org/installation=<inst>`, `fabrik.example.org/factory=<factory>`, and K8s labels `karpenter.sh/nodepool=workspace-own-own-probe`, `<labelPrefix>/pool=own-probe`.
- **EBS CSI vCluster volumes (`3 × 5 GiB gp3`, `in-use`):** All 3 Stream PVCs carried verified AWS EBS volume tags `fabrik.example.org/installation-pvc=<inst>/stream-<name>/data-vc-<name>-0` and `fabrik.example.org/installation=<inst>`.
- **BCM CUR 2.0 Export:** Created `HEALTHY` at `2026-11-27T14:34:50Z` with `TIME_GRANULARITY=HOURLY`, `INCLUDE_RESOURCES=TRUE`, `INCLUDE_SPLIT_COST_ALLOCATION_DATA=TRUE`, projecting all 37 columns including `eks_namespace`, `karpenter_nodepool`, and `installation_pvc`.

### 3.3 Live AWS CUR 2.0 / SCAD Parent-Child Readback & `cur_reconcile.py` Verification (`U13`)

Inspected the AWS account's standing November 2026 CUR 2.0 Parquet export (refreshed `2026-11-27T14:04:32Z`, `416,844` rows total, **`210,544` `AmazonEKS` SCAD rows** with populated `split_line_item_parent_resource_id`):
- **SCAD parent-EC2 deduplication proof (`U13`):** Across **169 matched parent-EC2 node-hours** (`4` distinct EC2 nodes, `2026-11-25 00:00Z` to `2026-11-26 18:00Z`), summing `split_line_item_split_cost + split_line_item_unused_cost` across child SCAD pod rows matched the parent `AmazonEC2` `BoxUsage` `line_item_unblended_cost` to **`-0.000000 USD` mean residual** — empirically confirming that `cur_reconcile.py`'s parent-EC2 / child-SCAD deduplication is required to prevent 100% double-counting.
- **Observed AWS CUR 2.0 SCAD schema detail:** On real AWS EKS SCAD rows, `pricing_unit` is `NULL`, while `line_item_usage_type` reliably carries `EUC1-EKS-EC2-vCPU-Hours` and `EUC1-EKS-EC2-GB-Hours` (matching `cur_reconcile.py`'s usage-type classifier).
- **Sanitized `cur_reconcile.py` execution:** Extracted strictly sanitized real SCAD rows from hour `2026-11-26T17:00:00Z` (`36` pod rows across 2 `m7i.xlarge` nodes: `0.826583 vCPU-h`, `1.109421 GB-h`, `$0.039702` split cost, zero account IDs/ARNs/resource IDs) and reconciled against canonical `K3` records (`betrieb/<stream>`, `2,975,700 mcpu-s`, `4,089,771 mib-s`):
  - `tag_coverage_ratio = 1.0`, `untagged_workspace_lines = 0`, **0 CPU/memory drift issues**.
  - Correctly flagged `PARITY_MISSING_CUR_STORAGE` because the older `2026-10-31` standing export query predated the `user_fabrik_example_org_installation_pvc` column.
- **Remaining `U13`/`W13` 24h billing-lag step (keeping `#24` open until verified):** The fresh installation's 37-column CUR 2.0 export (carrying `eks_namespace`, `karpenter_nodepool`, and `installation_pvc`) was created at `2026-11-27T14:34Z` and awaits AWS's first 8–24h Parquet delivery to reconcile all three attribution paths (`aws:eks:namespace`, `karpenter.sh/nodepool`, and `installation-pvc`) end-to-end on the fresh installation's own bill.

---

## 4. Clean Probe-Stream Teardown

All three temporary `WS10b` probe Streams (`probe`, `kern-probe`, `own-probe`) were cleanly removed through the declaration Gate (`kern-probe`: `active -> draining -> quiesce_stream_quiesced(quiesced=true) -> detached`; `probe` & `own-probe`: `active -> detached`; all three verified `detached_prune_status(ready_for_deletion=true)`, then tombstoned via Class 3 PR with 2 non-author approvals and deleted with `deletion-approved=true`), leaving `0` probe Stream namespaces while keeping the live AWS installation running cleanly.
