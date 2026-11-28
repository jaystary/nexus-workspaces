# Live AWS Scale Ceilings (`U14`), Operational Alarms (`W42`), and Cost Attribution Readback (`U13`, `W13`, `W14`) (`WS10b`)

Date: 2026-11-27
Target cluster: Live AWS EKS (`eu-central-1`, control plane `v1.36.5-eks-91f89a9`, mixed node architectures: AL2023 `arm64` base managed nodes and Karpenter `arm64`/`x86_64` Stream nodes), Cilium `1.20.5` in AWS VPC CNI chaining mode (`aws-node` retained with `ENABLE_PREFIX_DELEGATION=true`), Gateway API v1.7.0 + `agentgateway` v1.7.0, SPIRE `1.16.0`, Argo CD `3.6.1`, Grafana Mimir + OTel Collector + `kube-state-metrics`, RDS PostgreSQL `18.6`, `nexus-kernel` `0.2.7` (`125cc96f`), and `workspace-controller` `0.1.6-9358720` (`93587201`, `boundary 0.1.1-9358720`, vCluster `0.38.0` / Kubernetes `1.36.6`).

Node topology during measurement:
- `system-ondemand`: `2 × t4g.large` (`arm64`, `2 vCPU / 8 GiB`, `1930 mCPU / 6.90 GiB` allocatable each; host base workloads only, zero Stream pods)
- `steuerung-ondemand`: `1 × t4g.large` (`arm64`, `2 vCPU / 8 GiB`, `1930 mCPU / 6.90 GiB` allocatable; tainted for `pools.controlPlane`)
- `shared`: Karpenter `NodePool/shared` (provisioned `1 × t4g.large` `arm64` on demand for `pool: shared` synced workloads at `N = 2`, consolidated before `N = 3`)
- `workspace-own-*`: Karpenter per-Stream `NodePool` rendered by `charts/boundary` for `pool: own` Streams (provisioned `t3a.micro` `x86_64`, `1930 mCPU / 0.506 GiB` allocatable, at `N = 3`)

> **Scope & hygiene note:** All installation names, account numbers, ARNs, EC2 instance IDs, and EBS volume IDs are redacted or omitted. Per Two-Stage Live AWS approval, the live AWS installation itself remains standing for subsequent enterprise acceptance; all three temporary `WS10b` probe Streams were cleanly torn down through the Gate (`0` probe Stream namespaces remaining). Because `SPEC.md` and `AGENTS.md` reserve full `scale_harness.py --live` runs (`N = 20..30`) for a dedicated throwaway host, the `N = 0..3` measurements below are **preliminary live AWS EKS observations** on the standing Stage-1 installation — not a replacement for the full multi-node throwaway-host `U14` ceiling run (`#24`) or `WS-COST-4` (`W13`/`U13`) full-bill closure.

---

## 1. Preliminary Live `U14` Incremental Stream Scaling Observations (`N = 0 -> 1 -> 2 -> 3`)

Streams were declared sequentially via Forgejo pull requests through live `workspace/check` + KMS-signed `workspace/gate` (`Class 2`, 1 non-author approval), reconciled by Argo CD + `workspace-controller`, and measured against live Mimir using the exact PromQL queries extracted from the live `PrometheusRule/observability/workspace-host-ceiling-alerts` via `harness/probes/scale/scale_harness.py` (`build_metric_queries`).

Probe Stream matrix:
1. `N = 1`: `probe` (`size: small`, `pool: shared`, `runtime: default`, `usesKernel: false`, `ring: 0`)
2. `N = 2`: `kern-probe` (`size: small`, `pool: shared`, `runtime: default`, `usesKernel: true`, `ring: 0`) + live SPIFFE mTLS positive/negative workload proof triggering Karpenter `NodePool/shared` (`1 × t4g.large` `arm64`)
3. `N = 3`: `own-probe` (`size: small`, `pool: own`, `runtime: default`, `usesKernel: false`, `ring: 0`) + live workload triggering Karpenter `NodePool/workspace-own-own-probe` (`t3a.micro` `x86_64`)

### 1.1 All Six `SPEC.md §10.5` Host Ceiling Metrics (Live Mimir Readback)

| Step | Active Streams | Nodes in Mimir Window (Allocatable CPU / Mem) | Delivery Mem Ratio (`<=0.80`) | Delivery p95 Lag (`<=8s`) | Host APIServer Watch p99 Max (`<=0.5s`) | CP Share CPU / Mem (`<=0.20`) | Node Pod-IP Util Max (`<=0.80`) | Pod-IP Exhaustion 5m (`=0`) | Own Pools Count (`<=20`) | Own-Pool Underutil Share (`<=0.50`) | Mimir Alert State (`10` rules) |
|---:|---:|---|---:|---:|---:|---|---:|---:|---:|---:|---|
| `0` | `0` | `3` base `t4g.large` (`5790 mCPU` / `20.71 GiB`) | `0.2933` | `1.71 s` | `0.049 s` | `—` | `0.0417` (`22/528`) | `0` | `—` | `—` | `1` firing (`WorkspaceHostCeilingMetricsAbsent`: 0 `stream-*` namespaces) |
| `1` | `1` | `3` base `t4g.large` (`5790 mCPU` / `20.71 GiB`) | `0.2488` | `1.92 s` | `0.096 s` | `0.0380` / `0.0151` | `0.0417` (`22/528`) | `0` | `—` | `—` | **`0/10` firing** (all `inactive`) |
| `2` | `2` | `4` (`3` base + `1` Karpenter `shared` `t4g.large`; `7720 mCPU` / `27.61 GiB`) | `0.2417` | `1.53 s` | `0.182 s` | `0.0570` / `0.0226` | `0.0417` (`22/528`) | `0` | `—` | `—` | **`0/10` firing** (all `inactive`) |
| `3` | `3` | `4` live `aws-node` (`3` base + `1` `own` `t3a.micro`) + `1` transient `own` `t3a.micro` in 5m KSM lookback (`5` total: `9650 mCPU` / `21.72 GiB`) | `0.2133` | `0.84 s` | `0.384 s` | `0.0684` / `0.0432` | `0.1250` (`4/32` on `t3a.micro`) | `0` | `1` | `0.50` (`1/2` own nodes in 5m KSM window) | **`0/10` firing** (all `inactive`) |

Key empirical findings on live AWS EKS `v1.36.5-eks-91f89a9`:
- **Node-count & `N = 3` `0.50` underutilization reconciliation:** Every ratio above matches the exact live Mimir series at each sample timestamp (`15:42:34Z`, `15:47:33Z`, `15:55:48Z`, `16:01:53Z`):
  - At `N = 1`: `220 / 5790 = 0.0380` CPU (`320 MiB / 20.71 GiB = 0.0151` Mem) across `3` base `t4g.large` nodes.
  - At `N = 2`: `440 / 7720 = 0.0570` CPU (`640 MiB / 27.61 GiB = 0.0226` Mem) across `4` `t4g.large` nodes (including the Karpenter `NodePool/shared` node).
  - At `N = 3`: After Karpenter consolidated the `NodePool/shared` node, `4` live nodes were scraped by `aws-node` (`3` base `t4g.large` + `1` active `workspace-own-own-probe` `t3a.micro`), while Mimir's 5-minute KSM lookback still contained a second transient `workspace-own-own-probe` `t3a.micro` node (`5` nodes in `kube_node_status_allocatable`: `3 × 1930 + 2 × 1930 = 9650 mCPU`, `3 × 6.902 + 2 × 0.506 = 21.72 GiB`, giving `660 / 9650 = 0.0684` CPU and `960 MiB / 21.72 GiB = 0.0432` Mem). Across those `2` `workspace-own-own-probe` nodes in KSM (`max(CPU, Mem)` request utilization `0.571` on the active node vs. `0.324` on the transient node), `own_node_pools_underutilized_share` evaluated to `1 / 2 = 0.50`.
- **Ceiling 2 (`apiserver_watch_cache_read_wait_seconds_bucket`) availability settled:** Live EKS `1.36.5` exports `3,444` series for `apiserver_watch_cache_read_wait_seconds_bucket` across watched API resources; max p99 stayed below the `0.50 s` ceiling (`0.049 s` idle -> `0.384 s` during concurrent `N = 3` vCluster + Karpenter reconciliation).
- **Ceiling 4 (`aws-node` `:61678/metrics`) behavior settled:** Under AWS VPC CNI chaining with `ENABLE_PREFIX_DELEGATION=true`, `awscni_assigned_ip_addresses`, `awscni_ip_max`, and `awscni_no_available_ip_addresses` are all scraped live with `node` relabeled. Confirmed `awscni_ip_max = 528` on `t4g.large` (exceeding kubelet `maxPods`, validating `SPEC.md §10.5`'s note that `WorkspaceHostPodIpExhausted` is the active trigger under prefix delegation) and `awscni_ip_max = 32` on Karpenter `t3a.micro` (`4/32 = 0.125`).
- **`W30` `podPidsLimit` settled on AWS EKS:** Verified `/api/v1/nodes/<node>/proxy/configz` `.kubeletconfig.podPidsLimit == 4096` across all `4` live nodes present during the `N = 3` steady audit (`2 × system-ondemand` `t4g.large`, `1 × steuerung-ondemand` `t4g.large`, and `1 × workspace-own-own-probe` `t3a.micro`; the earlier `NodePool/shared` node had already been consolidated by Karpenter), resolving the k3s `-1` host finding recorded in `full-probe.md`.
- **Base isolation verified (`#102`):** Zero non-DaemonSet host base pods ran on any Stream node across all scaling steps.

### 1.2 Per-Stream Rollout Convergence, vCluster `0.38.0` Control-Plane Usage, and End-to-End Write RTT (`U14`)

| Stream | Pool / Kernel | PR Check + Gate | vCluster Ready Convergence | Steady CP CPU (`rate[5m]`) | Steady CP Working Set Mem | End-to-End Write RTT (`n = 20` ConfigMap applies over SSM + port-forward; `p99` ≈ max) |
|---|---|---:|---:|---:|---:|---|
| `probe` (`N=1`) | `shared` / `false` | `11.71 s` | `193.98 s` | `55.5 mCPU` | `294.7 MiB` | `p50=330.0 ms`, `p95=497.0 ms`, `p99=2028.1 ms` |
| `probe` (`N=2`) | `shared` / `false` | — | — | `49.1 mCPU` | `379.9 MiB` | `p50=340.6 ms`, `p95=505.7 ms`, `p99=2006.7 ms` |
| `kern-probe` (`N=2`) | `shared` / `true` | `6.88 s` | `256.70 s` | `70.5 mCPU` | `387.7 MiB` | `p50=331.3 ms`, `p95=500.7 ms`, `p99=2112.7 ms` |
| `probe` (`N=3`) | `shared` / `false` | — | — | `46.1 mCPU` | `320.3 MiB` | `p50=377.4 ms`, `p95=637.6 ms`, `p99=1940.5 ms` |
| `kern-probe` (`N=3`) | `shared` / `true` | — | — | `46.4 mCPU` | `320.4 MiB` | `p50=330.8 ms`, `p95=522.1 ms`, `p99=2057.3 ms` |
| `own-probe` (`N=3`) | `own` / `false` | `6.90 s` | `126.24 s` | `63.8 mCPU` | `303.9 MiB` | `p50=340.1 ms`, `p95=714.2 ms`, `p99=2130.4 ms` |

- **Control-plane `small` sizing observation:** Across all `3` low-load `small` vCluster `0.38.0` control planes (Kubernetes `1.36.6`, embedded SQLite on `5 GiB gp3`), observed steady-state usage was **`46.1–70.5 mCPU`** and **`294.7–387.7 MiB`**, well within the `small.controlPlane` quota (`500 mCPU / 1 GiB`). At `N = 3`, `steuerung-ondemand` (`1 × t4g.large`) carried `960 mCPU / 1930 mCPU` (`49.7%`) CPU requests and `1138 MiB / 7068 MiB` (`16.1%`) memory requests (`220 mCPU / 320 MiB` per Stream CP + CoreDNS pod plus `300 mCPU` DaemonSets), indicating a single-`t4g.large` scheduling capacity of `~7` `small` Streams at `220 mCPU` per Stream (`(1930 - 300) / 220 = 7.4`) or `3` Streams under worst-case full `500 mCPU` quota utilization. Because only idle/low-load `N = 1..3` Streams were observed, `small`, `medium`, and `large` all remain marked `*(Vorschlag)*` in `SPEC.md §4.2`.
- **End-to-end write RTT note:** Each vCluster owns an isolated embedded SQLite DB, and every `kubectl apply` traversed local process startup, the private EKS SSM bastion tunnel, and a local port-forward. Observed `p50` spanned `330.0–377.4 ms`, `p95` ranged `497.0–714.2 ms` (+44% across steps), and `p99` over `n = 20` samples (`1940.5–2130.4 ms`) is effectively the single-sample maximum; isolating bare in-cluster SQLite lock latency under sustained write load requires in-cluster benchmarking during the full throwaway-host `U14` run.
- **Remaining `U14` scope (kept `*(Vorschlag)*` in `SPEC.md`):** Multi-node active-Stream scaling to `N = 20..30` and `small`/`medium`/`large` loaded CP profiling remain pending a dedicated throwaway-host `scale_harness.py --live` run (`#24`).

---

## 2. Live `W42` Operational Alarm Verification

### 2.1 Live Mimir Ruler Load & Absent-Signal Behavior

Queried `https://mimir.observability.svc.cluster.local:9009/prometheus/api/v1/rules` directly against the live cluster:
- Group `workspace.host.ceilings` loaded **`10/10` rules** with `health = ok`:
  `WorkspaceHostCeilingMetricsAbsent`, `WorkspaceDeliveryControllerMemoryHigh`, `WorkspaceDeliverySyncLagHigh`, `WorkspaceHostApiserverWatchLatencyHigh`, `WorkspaceControlPlaneCapacityShareHigh`, `WorkspaceHostNodePodIpUtilizationHigh`, `WorkspaceHostPodIpExhausted`, `WorkspaceOwnNodePoolsCountHigh`, `WorkspaceOwnNodePoolsUnderutilized`, `WorkspaceActiveStreamsCeilingNear`.
- **Live absent-signal transition verified (and `0`-Stream false-positive subsequently fixed offline):** During the `2026-11-27` run on the pre-fix chart, at `N = 0` active Streams `WorkspaceHostCeilingMetricsAbsent` transitioned live from `pending` -> **`firing`** because `kube_namespace_labels{namespace=~"stream-.*", ...}` was absent, cleared to **`inactive`** (`0/10` alerts firing) across `N = 1..3`, and re-triggered after teardown back to `0` Streams (§4). `charts/installation/templates/alerts.yaml` has since been updated to guard `kube-state-metrics` unconditionally via `absent(kube_namespace_labels{namespace="<deliveryNs>"})` and gate the `stream-*` `<labelPrefix>/{stream,pool,lifecycle}` allowlist check on `count(kube_namespace_labels{namespace=~"stream-.*"}) > 0` (verified offline in `alert_eval.py` and `charts/tests/test_installation_alerts.py`; pending live Mimir re-load).

### 2.2 Offline Synthetic Threshold Breach Matrix (`alert_eval.py` against Live Rendered `PrometheusRule`)

To verify the remaining `9` ceiling breach thresholds (plus the absent-signal rule) without destabilizing the standing installation, executed `alert_eval.py` offline against the exported live `PrometheusRule/observability/workspace-host-ceiling-alerts` and live `installation.yaml` (recorded on `2026-11-27` against the pre-fix live rule and pre-fix `alert_eval.py`; the current `alert_eval.py` enforces the updated `0`-Stream-safe `WorkspaceHostCeilingMetricsAbsent` expression in `charts/installation/templates/alerts.yaml`):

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

## 3. Live `W14` / `K3` Metering, `W13` AWS Tag Audit, and `U13` AWS CUR 2.0 / SCAD Readback (`#24`, `WS-COST-4`)

### 3.1 Live `K3` Hourly Usage Metering (`W14`)

At the live `:02` UTC metering tick (`2026-11-27T16:02:35Z`), `workspace-controller` queried Mimir and booked hourly `K3` usage records into the live `nexus-kernel-node 0.2.7` journal over SPIFFE mTLS for all 3 active Streams (`hour_utc: 2026-11-27T15Z`, `entry_count: 3`, `chain_seq: 1`, `outcome: accepted`):
- `standing_task: betrieb/kern-probe` (`idempotency_key: host-usage.<factory>.kern-probe.2026-11-27T15Z`)
- `standing_task: betrieb/own-probe` (`idempotency_key: host-usage.<factory>.own-probe.2026-11-27T15Z`)
- `standing_task: betrieb/probe` (`idempotency_key: host-usage.<factory>.probe.2026-11-27T15Z`)

### 3.2 Live AWS Cost-Allocation Tag Audit (`W13`)

Verified live via AWS Cost Explorer, BCM Data Exports, and EC2 APIs (`eu-central-1` / `us-east-1`):
- **Active AWS Cost Allocation Tags:** `aws:eks:namespace`, `aws:eks:node`, `aws:eks:cluster-name`, `aws:eks:workload-type`, `aws:eks:deployment`, `aws:eks:workload-name`, `karpenter.sh/nodepool`, `fabrik.example.org/installation`, `fabrik.example.org/installation-pvc`, `fabrik.example.org/stream`, `fabrik.example.org/factory`, `fabrik.example.org/task`, `fabrik.example.org/agent`.
- **Karpenter own-pool EC2 node (`own-probe`):** Provisioned `t3a.micro` (`x86_64`) in `86.5 s` with verified EC2 cost tags `karpenter.sh/nodepool=workspace-own-own-probe`, `fabrik.example.org/installation=<inst>`, `fabrik.example.org/factory=<factory>`, and Kubernetes node labels `karpenter.sh/nodepool=workspace-own-own-probe`, `<labelPrefix>/pool=own-probe`.
- **EBS CSI vCluster volumes (`3 × 5 GiB gp3`, `in-use`):** All 3 Stream PVCs carried verified AWS EBS volume tags `fabrik.example.org/installation-pvc=<inst>/stream-<name>/data-vc-<name>-0` and `fabrik.example.org/installation=<inst>`.
- **BCM CUR 2.0 Export:** Created `HEALTHY` at `2026-11-27T14:34:50Z` with `TIME_GRANULARITY=HOURLY`, `INCLUDE_RESOURCES=TRUE`, `INCLUDE_SPLIT_COST_ALLOCATION_DATA=TRUE`, projecting 37 columns including `eks_namespace`, `karpenter_nodepool`, and `installation_pvc`.

### 3.3 Live AWS CUR 2.0 / SCAD Parent-Child Sum Identity & `cur_reconcile.py` Parser Smoke Test (`U13`)

Inspected the AWS account's standing November 2026 CUR 2.0 Parquet export (refreshed `2026-11-27T14:04:32Z`, `416,844` rows total, **`210,544` `AmazonEKS` SCAD rows** with populated `split_line_item_parent_resource_id`):
- **AWS SCAD parent-EC2 / child-SCAD sum identity (`U13`):** Across all **`1,971` matched parent-EC2 node-hours** (`30` distinct EC2 nodes, `2026-11-01 00:00Z` to `2026-11-26 18:00Z`; total `AmazonEC2` `BoxUsage` `$308.855828` vs. total child SCAD `split + unused` `$308.855841`), per-node-hour `(SCAD split + unused) - EC2 unblended` had **`max_abs_residual = 1.38e-6 USD`** (`min = -1.14e-6 USD`, `max = +1.38e-6 USD`, `mean = +6.84e-9 USD`). This empirically confirms that child SCAD lines sum back to the full parent EC2 node cost and that own-pool deduplication is required to prevent 100% double-counting. Note that `cur_reconcile.py`'s own-pool deduplication block (keyed on EC2 `resource_id`s) was **not exercised** by the pod-only smoke test below and remains pending the fresh installation's CUR 2.0 bill.
- **Observed AWS CUR 2.0 SCAD schema detail:** On real AWS EKS SCAD rows, `pricing_unit` is `NULL`, while `line_item_usage_type` reliably carries `EUC1-EKS-EC2-vCPU-Hours` and `EUC1-EKS-EC2-GB-Hours` (matching `cur_reconcile.py`'s usage-type classifier).
- **`cur_reconcile.py` schema/parser smoke test (NOT independent live K3-vs-CUR parity):** Extracted a strictly sanitized pod-only slice from prior-day hour `2026-11-26T17:00:00Z` (`36` real SCAD pod rows across 2 `m7i.xlarge` nodes: `0.826583 vCPU-h`, `1.109421 GB-h`, `$0.039702` split cost; zero account IDs, ARNs, EC2 `resource_id`s, or EBS rows, predating the `2026-11-27` probe Streams) and paired it with **synthetic matching `K3` records** computed via `cur_reconcile.py`'s conversion factors (`2,975,700 mcpu-s = 0.826583 × 3,600,000`, `4,089,771 mib-s = 1.109421 × 3,686,400`). This validated real AWS SCAD row parsing, `aws:eks:namespace` tag resolution (`tag_coverage_ratio = 1.0`, `untagged_workspace_lines = 0`), and unit-conversion math consistency, while firing `PARITY_MISSING_CUR_STORAGE` because the sanitized slice contained pod rows only (zero EBS storage rows).
- **`cur_reconcile.py` `SPEC.md §9.5 B2/B4` parser update (implemented offline, pending live Parquet readback):** `harness/probes/scale/cur_reconcile.py` has since been extended to parse the 37-column BCM export projection (`eks_namespace`, `karpenter_nodepool`, `installation_pvc`, `factory`, `cell`, `stream`, `eks_cluster`), `fabrik.example.org/installation-pvc` / `<labelPrefix>/installation-pvc` raw/flat tags, B4 own-pool EC2 & root-volume attribution from `karpenter.sh/nodepool = workspace-own-<name>`, fail-closed refusal of unsupported commitment line types (`SavingsPlan*`/`RI*`), and an own-pool 5% `scad_parent` residual check when child SCAD rows carry `split_line_item_unused_cost`.
- **Remaining `U13`/`W13` work (keeping `#24` open until verified):** The fresh installation's 37-column CUR 2.0 export was created at `2026-11-27T14:34Z` and awaits AWS BCM Data Exports' initial Parquet delivery (delivery lag *(unverified)* on this account; per AWS Data Exports documentation, initial delivery can take up to 24 hours). Once delivered, run full end-to-end live `K3` vs. CUR reconciliation across all three attribution paths (`aws:eks:namespace`, `karpenter.sh/nodepool` own-pool dedup, and `installation-pvc` EBS storage).

---

## 4. Clean Probe-Stream Teardown

All three temporary `WS10b` probe Streams (`probe`, `kern-probe`, `own-probe`) were cleanly removed through the declaration Gate (`kern-probe`: `active -> draining -> quiesce_stream_quiesced(quiesced=true) -> detached`; `probe` & `own-probe`: `active -> detached`; all three verified `detached_prune_status(ready_for_deletion=true)`, then tombstoned via Class 3 PR with 2 non-author approvals and deleted with `deletion-approved=true`), leaving `0` probe Stream namespaces and `7/7` standing Argo CD Applications `Synced/Healthy` while keeping the live AWS installation running cleanly. (At the time of teardown on `2026-11-27`, returning to `0` Streams re-triggered the pre-fix `WorkspaceHostCeilingMetricsAbsent` empty-installation false-positive noted in §2.1, since fixed in `charts/installation/templates/alerts.yaml`.)
