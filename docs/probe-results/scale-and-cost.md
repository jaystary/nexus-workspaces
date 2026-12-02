# Live AWS Scale Ceilings (`U14`), Operational Alarms (`W42`), and Cost Attribution Readback (`U13`, `W13`, `W14`) (`WS10b`)

Date: 2026-11-27 (preliminary Stage-1 `N = 0..3` observations), 2026-11-28 (live 37-column AWS CUR 2.0 + K3 three-path readback and full `GO-2` multi-node throwaway EKS `1.36.5` `N = 1..30` load test & teardown), & 2026-12-02 (`#175` follow-up: bare in-pod concurrent SQLite write/lock latency, live KSM/Mimir Ceiling 3 isolation, standing Mimir `#168` + live `firing` check, `10/10` multi-step `for`-window proofs, and sanitized in-repo throwaway rollout driver)
Target clusters:
1. Standing Stage-1 AWS EKS installation (`eu-central-1`, control plane `v1.36.5-eks-91f89a9`, mixed node architectures: AL2023 `arm64` base managed nodes and Karpenter `arm64`/`x86_64` Stream nodes), Cilium `1.20.5` in AWS VPC CNI chaining mode (`aws-node` retained with `ENABLE_PREFIX_DELEGATION=true`), Gateway API v1.7.0 + `agentgateway` v1.7.0, SPIRE `1.16.0`, Argo CD `3.6.1`, Grafana Mimir + OTel Collector + `kube-state-metrics`, RDS PostgreSQL `18.6`, `nexus-kernel` `0.2.7` (`125cc96f`), and `workspace-controller` `0.1.6-9358720` (`93587201`, `boundary 0.1.1-9358720`, vCluster `0.38.0` / Kubernetes `1.36.6`).
2. Strictly separate throwaway AWS EKS `1.36.5` cluster (`ws-throwaway-u14`, `eu-central-1`, dedicated isolated VPC, marked `workspace-ci/workspace-throwaway-host-marker: throwaway="true"`, operator-reported ~1 h runtime and `< $3 USD` estimated AWS spend *(unverified; throwaway run bill not yet reconciled)*, destroyed via `tofu destroy` with `0` leftovers across the 9 audited AWS resource classes in §5.4) for the full `GO-2` `U14` `N = 1..30` load test (§5).

Standing Stage-1 node topology during `N = 0..3` measurement (§1):
- `system-ondemand`: `2 × t4g.large` (`arm64`, `2 vCPU / 8 GiB`, `1930 mCPU / 6.90 GiB` allocatable each; host base workloads only, zero Stream pods)
- `steuerung-ondemand`: `1 × t4g.large` (`arm64`, `2 vCPU / 8 GiB`, `1930 mCPU / 6.90 GiB` allocatable; tainted for `pools.controlPlane`)
- `shared`: Karpenter `NodePool/shared` (provisioned `1 × t4g.large` `arm64` on demand for `pool: shared` synced workloads at `N = 2`, consolidated before `N = 3`)
- `workspace-own-*`: Karpenter per-Stream `NodePool` rendered by `charts/boundary` for `pool: own` Streams (provisioned `t3a.micro` `x86_64`, `1930 mCPU / 0.506 GiB` allocatable, at `N = 3`)

> **Scope & hygiene note:** All standing installation names, factory names, enterprise Stream names, account numbers, ARNs, EC2 instance IDs, EBS volume IDs, and private IPs are redacted or omitted. Per Two-Stage Live AWS approval, the standing Stage-1 AWS installation remains running (`ACTIVE`, 4/4 nodes Ready, `9/9` Argo CD Applications `Synced/Healthy` on `2026-11-28`, up from `7/7` on `2026-11-27` after Stage-1 enterprise applications deployed) while all three temporary `WS10b` probe Streams were torn down through the Gate (§4) and the separate `GO-2` throwaway EKS `1.36.5` cluster was destroyed via `tofu destroy` (§5.4).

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
- **End-to-end write RTT note:** Each vCluster owns an isolated embedded SQLite DB, and every `kubectl apply` traversed local process startup, the private EKS SSM bastion tunnel, and a local port-forward. Observed `p50` spanned `330.0–377.4 ms`, `p95` ranged `497.0–714.2 ms` (+44% across steps), and `p99` over `n = 20` samples (`1940.5–2130.4 ms`) is effectively the single-sample maximum. Because the subsequent throwaway-host `U14` run also measured client-side serial `kubectl create configmap` RTT rather than bare in-cluster SQLite writes (§5.2, third key finding), isolating bare in-cluster SQLite lock latency under sustained concurrent write load remains *(unverified)* under `U14`.
- **Remaining `U14` scope partially superseded by §5:** Full multi-node `N = 1..30` measurements via `scale_harness.run_live_throwaway()` (driven by an external operator rollout driver) across `small`/`medium`/`large` control planes were subsequently completed on the dedicated `GO-2` throwaway EKS `1.36.5` cluster (§5), while bare in-cluster SQLite lock latency under concurrent write load, host saturation beyond `N = 30`, and the source of the throwaway cluster's extra `workspace-control-plane` requests remain *(unverified)*.

---

## 2. Live `W42` Operational Alarm Verification

### 2.1 Live Mimir Ruler Load & Absent-Signal Behavior

Queried `https://mimir.observability.svc.cluster.local:9009/prometheus/api/v1/rules` directly against the live cluster:
- Group `workspace.host.ceilings` loaded **`10/10` rules** with `health = ok`:
  `WorkspaceHostCeilingMetricsAbsent`, `WorkspaceDeliveryControllerMemoryHigh`, `WorkspaceDeliverySyncLagHigh`, `WorkspaceHostApiserverWatchLatencyHigh`, `WorkspaceControlPlaneCapacityShareHigh`, `WorkspaceHostNodePodIpUtilizationHigh`, `WorkspaceHostPodIpExhausted`, `WorkspaceOwnNodePoolsCountHigh`, `WorkspaceOwnNodePoolsUnderutilized`, `WorkspaceActiveStreamsCeilingNear`.
- **Live absent-signal transition verified (and `0`-Stream false-positive subsequently fixed):** During the `2026-11-27` run on the pre-fix chart in the standing installation's Mimir, at `N = 0` active Streams `WorkspaceHostCeilingMetricsAbsent` transitioned live from `pending` -> **`firing`** because `kube_namespace_labels{namespace=~"stream-.*", ...}` was absent, cleared to **`inactive`** (`0/10` alerts firing) across `N = 1..3`, and re-triggered after teardown back to `0` Streams (§4). `charts/installation/templates/alerts.yaml` (`#168`) was subsequently updated to guard `kube-state-metrics` unconditionally via `absent(kube_namespace_labels{namespace="<deliveryNs>"})` and gate the `stream-*` `<labelPrefix>/{stream,pool,lifecycle}` allowlist check on `count(kube_namespace_labels{namespace=~"stream-.*"}) > 0`; this updated rule set passed offline `alert_eval.py` + `charts/tests/test_installation_alerts.py` and loaded `10/10` `health = ok` on the throwaway cluster's Prometheus (§5.3), while live re-load on the standing installation's Mimir remains pending chart rollout.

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
- **AWS SCAD parent-EC2 / child-SCAD sum identity (`U13`):** Across all **`1,971` matched parent-EC2 node-hours** (`30` distinct EC2 nodes, `2026-11-01 00:00Z` to `2026-11-26 18:00Z`; total `AmazonEC2` `BoxUsage` `$308.855828` vs. total child SCAD `split + unused` `$308.855841`), per-node-hour `(SCAD split + unused) - EC2 unblended` had **`max_abs_residual = 1.38e-6 USD`** (`min = -1.14e-6 USD`, `max = +1.38e-6 USD`, `mean = +6.84e-9 USD`). This empirically confirms that child SCAD lines sum back to the full parent EC2 node cost and that own-pool deduplication is required to prevent 100% double-counting. (`cur_reconcile.py`'s own-pool deduplication block was not exercised by the pod-only smoke test below and was subsequently verified live on `2026-11-28` in §3.4 with `scad_deduplicated_child_lines = 2`.)
- **Observed AWS CUR 2.0 SCAD schema detail:** On real AWS EKS SCAD rows, `pricing_unit` is `NULL`, while `line_item_usage_type` reliably carries `EUC1-EKS-EC2-vCPU-Hours` and `EUC1-EKS-EC2-GB-Hours` (matching `cur_reconcile.py`'s usage-type classifier).
- **`cur_reconcile.py` schema/parser smoke test (NOT independent live K3-vs-CUR parity):** Extracted a strictly sanitized pod-only slice from prior-day hour `2026-11-26T17:00:00Z` (`36` real SCAD pod rows across 2 `m7i.xlarge` nodes: `0.826583 vCPU-h`, `1.109421 GB-h`, `$0.039702` split cost; zero account IDs, ARNs, EC2 `resource_id`s, or EBS rows, predating the `2026-11-27` probe Streams) and paired it with **synthetic matching `K3` records** computed via `cur_reconcile.py`'s conversion factors (`2,975,700 mcpu-s = 0.826583 × 3,600,000`, `4,089,771 mib-s = 1.109421 × 3,686,400`). This validated real AWS SCAD row parsing, `aws:eks:namespace` tag resolution (`tag_coverage_ratio = 1.0`, `untagged_workspace_lines = 0`), and unit-conversion math consistency, while firing `PARITY_MISSING_CUR_STORAGE` because the sanitized slice contained pod rows only (zero EBS storage rows).
- **`cur_reconcile.py` `SPEC.md §9.5 B2/B4` parser update & live-data fixes (`#168`, `#171`):** `harness/probes/scale/cur_reconcile.py` was extended to parse the 37-column BCM export projection (`eks_namespace`, `karpenter_nodepool`, `installation_pvc`, `factory`, `cell`, `stream`, `eks_cluster`), `fabrik.example.org/installation-pvc` / `<labelPrefix>/installation-pvc` raw/flat tags, B4 own-pool EC2 & root-volume attribution from `karpenter.sh/nodepool = workspace-own-<name>`, fail-closed refusal of unsupported commitment line types (`SavingsPlan*`/`RI*`), and an own-pool 5% `scad_parent` residual check. Testing against the live 37-column Parquet delivery uncovered and resolved five real-data edge cases (`#171`): (1) ignoring numeric `0.0` `split_line_item_split_*` placeholders on non-SCAD `AmazonEC2`/`AmazonEKS` rows; (2) converting EBS `GB-Mo` volume capacity into `gib-h` over billing-period hours while keeping EBS snapshots and non-capacity EBS charges (`IOPS-Mo`, `GiBps-mo`, `MBps-mo`, `Requests`, `IOs`) cost-only outside K3 PVC parity; (3) attributing own-pool `EUC1-CPUCredits:t3a` (`vCPU-Hours`) cost without inflating K3 `node-s` instance-hour parity or SCAD parent residual sums; (4) excluding host-addon namespaces (`cert-manager`, `external-secrets`, `kata-system`, `kosten`, `entry.gateway`, `core.adapters.credentialGateway.service`, `budgets.spendConfigMap`, plus `--system-namespace`); and (5) masking RFC 4122 pod UIDs strictly inside EKS pod ARNs when their final 12 hex characters are decimal digits while keeping 12-digit AWS account IDs blocked everywhere.

### 3.4 Live 37-Column AWS CUR 2.0 Parquet Three-Path Reconciliation (`U13` Tag Arrival, 2026-11-28)

On `2026-11-28T06:00:56Z`, AWS BCM Data Exports delivered the standing installation's fresh 37-column CUR 2.0 Parquet (`15,337` rows covering `2026-11-24T22Z..2026-11-28T00Z`), containing all three `WS10b` probe Streams (`probe`, `kern-probe`, `own-probe`, including `karpenter_nodepool=workspace-own-own-probe` and all three `installation_pvc` rows) for `2026-11-27T15Z..16Z` plus one standing enterprise Stream (`<enterprise-stream>`) for `2026-11-27T19Z..21Z`.

Executed `harness/probes/scale/cur_reconcile.py` (`#171`, `c0fcc23`) against two strictly sanitized live Parquet slices (zero raw account IDs, instance IDs, volume IDs, or private IPs):

| Live UTC Hour Slice | Rows | Streams Reconciled | Per-Stream Parity (`parity_ok`, `issues`) | Excluded System Overhead Lines | Key Attributed Measurements |
|---|---:|---|---|---:|---|
| `2026-11-27T15Z` | `564` | `probe` (`shared`), `kern-probe` (`shared`), `own-probe` (`own`) | **`3/3` `parity_ok: true`, `issues: []`** | `314` (`16` host-addon/system namespaces) | `own-probe` (`t3a.micro`): `cur_own_node_usage = 0.0525 h`, `cur_own_node_cost = $0.002846` (`BoxUsage` `$0.000567` + `CPUCredits` `$0.002279`), `scad_deduplicated_child_lines = 2`, `cur_storage_usage = 5.0 gib-h` (`0.006944 GB-Mo` -> `5.0 gib-h`), `cur_storage_cost = $0.001732` (PVC `$0.000661` + own-node root EBS `$0.001071`); `probe` & `kern-probe` each exact `5.0 gib-h` storage parity |
| `2026-11-27T20Z` | `296` | `<enterprise-stream>` (`shared`) | **`1/1` `parity_ok: true`, `issues: []`** | `180` (`16` host-addon/system namespaces) | `<enterprise-stream>`: exact `5.0 gib-h` storage parity, zero pod-UUID sanitizer false positives |

Key live `U13` tag-arrival findings:
- **All three `SPEC.md §9.5 B2/B4` attribution keys arrived and reconciled live on AWS CUR 2.0:** `eks_namespace` (`stream-<name>`), `karpenter_nodepool` (`workspace-own-own-probe` EC2 `BoxUsage` + `CPUCredits` + own-node root EBS volume with `scad_deduplicated_child_lines = 2`), and `installation_pvc` (`<inst>/stream-<name>/data-vc-<name>-0` converting `0.006944 GB-Mo` in 30-day November `720 h` to exact `5.0 gib-h`).
- **Honest real-AWS base-tag propagation observation:** The standing installation's non-EKS SSM bastion (`t4g.nano`, `$0.0048/h`) and EKS managed-node root EBS volumes carry installation and factory tags with `eks_cluster=NULL`, `karpenter_nodepool=NULL`, `installation_pvc=NULL`, and `stream=NULL` until `fabrik.example.org/stream` cost-allocation tag activation propagates onto those base lines, so `cur_reconcile.py` honestly flagged those non-Stream base rows as `UNTAGGED_STREAM_RESOURCE` (`tag_coverage_ratio = 0.868` at `15Z`, `0.90` at `20Z`) while every declared Stream reconciled `parity_ok: true` with `issues: []`.
- **Ownership & remaining unverified cost facts kept honest (`SPEC.md` §§9.1–9.5, 14):** This section verifies that the three billing tag keys arrive on delivered 37-column CUR 2.0 Parquet and reconcile against `K3` (`U13` tag arrival). `WS-COST-4` remains the sole owner of the closed UTC day `nexus_iac` dbt ledger statement equalling the export's parent-level total (the second clause of `W13`), while AWS EBS snapshot namespace tagging (`U30`) and the untried `U31` sub-facts (`aws:eks:namespace` automatic activation on fresh accounts, SCAD resource-requests preference, data-transfer line carrying instance resource id, daily refresh cadence, and 14-day post-month restatement window) remain *(unverified)* in `SPEC.md`.

---

## 4. Clean Probe-Stream Teardown

All three temporary `WS10b` probe Streams (`probe`, `kern-probe`, `own-probe`) were cleanly removed through the declaration Gate (`kern-probe`: `active -> draining -> quiesce_stream_quiesced(quiesced=true) -> detached`; `probe` & `own-probe`: `active -> detached`; all three verified `detached_prune_status(ready_for_deletion=true)`, then tombstoned via Class 3 PR with 2 non-author approvals and deleted with `deletion-approved=true`), leaving `0` probe Stream namespaces and `7/7` standing Argo CD Applications `Synced/Healthy` on `2026-11-27` (subsequently `9/9` on `2026-11-28` after Stage-1 enterprise applications deployed) while keeping the live AWS installation running cleanly. (At the time of teardown on `2026-11-27`, returning to `0` Streams re-triggered the pre-fix `WorkspaceHostCeilingMetricsAbsent` empty-installation false-positive in the standing installation's Mimir noted in §2.1; the `#168` fix was subsequently loaded on the throwaway cluster's Prometheus in §5.3 and remains pending re-load on the standing installation's Mimir.)

---

## 5. Full `GO-2` Multi-Node Throwaway EKS `1.36.5` `U14` Load Test (`N = 1..30`) & Teardown (2026-11-28)

Invoked `harness/probes/scale/scale_harness.py`'s `run_live_throwaway()` programmatically via an external operator-maintained rollout driver (kept outside this repository; running `scale_harness.py --live` directly passes `step_apply_fn=None` and exits `3` with `GUARD BLOCKED`). The operator driver supplied `step_apply_fn` across steps `N = 1, 5, 10, 15, 20, 25, 30` (mixed `small`, `medium`, `large` size classes; ~25% `pool: own` ratio), deployed a synthetic single `50m`/`64Mi` workload pod per own-pool Stream, and wrote the companion `meta.json` (`alerts_by_step` and `node_counts_by_step`, which are not part of `ScaleRunReport`) on a strictly separate owner-approved throwaway EKS `1.36.5` cluster (`ws-throwaway-u14`, `eu-central-1`, dedicated isolated VPC, `workspace-ci/workspace-throwaway-host-marker: throwaway="true"`, operator-reported ~1 h runtime and `< $3 USD` estimated AWS spend *(unverified; throwaway run bill not yet reconciled)*).

Peak node topology at `N = 30` (`12` nodes total, ~`36 vCPU` / ~`95 GiB` cluster total):
- `2 × t4g.large` (`arm64`, system pool: Argo CD, Prometheus, `kube-state-metrics`, Karpenter)
- `2 × m7g.2xlarge` (`arm64`, `steuerung` control-plane pool: 30 vCluster `0.38.0` control planes + host-side CoreDNS)
- `1 × t4g.large` (`arm64`, Karpenter `NodePool/shared`)
- `7 × t4g.micro` (`arm64`, Karpenter per-Stream `workspace-own-*` pools)

### 5.1 Measured Scaling Curve Across All Six `SPEC.md §10.5` Host Ceilings (`N = 1..30`)

| Active Streams (`N`) | Nodes (`total`: `m7g.2xl`/`t4g.lg`/`t4g.mi`) | Delivery Mem Ratio (`<=0.80`) | Delivery Sync p95 (`<=8s`) | Host API Watch p99 (`<=0.5s`) | CP CPU Share (`<=0.20`) | CP Mem Share (`<=0.20`) | Max Node Pod IP Util (`<=0.80`) | Pod IP Exhaustion 5m (`=0`) | Own Pools (`<=20`) | Own Nodes `<50%` (`<=0.50`) | Wake p95 (s) | Saturation Breaches |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `1` | `5` (`2`/`3`/`0`) | `0.028` | `0.34 s` | `0.098 s` | `0.018` | `0.006` | `0.0152` | `0.00` | `0` | `0.000` | `47.25` | none |
| `5` | `7` (`2`/`4`/`1`) | `0.030` | `0.29 s` | `0.182 s` | `0.057` | `0.023` | `0.0625` | `0.00` | `1` | `1.000` | `43.19` | `ceiling-5-own-node-pools:underutilized` |
| `10` | `7` (`2`/`3`/`2`) | `0.030` | `0.30 s` | `0.189 s` | `0.110` | `0.048` | `0.0625` | `0.00` | `2` | `1.000` | `36.11` | `ceiling-5-own-node-pools:underutilized` |
| `15` | `8` (`2`/`3`/`3`) | `0.031` | `0.29 s` | `0.188 s` | `0.146` | `0.069` | `0.0625` | `0.00` | `3` | `1.000` | `36.16` | `ceiling-5-own-node-pools:underutilized` |
| `20` | `10` (`2`/`3`/`5`) | `0.032` | `0.27 s` | `0.183 s` | `0.174` | `0.092` | `0.0625` | `0.00` | `5` | `1.000` | `39.99` | `ceiling-5-own-node-pools:underutilized` |
| `25` | `11` (`2`/`3`/`6`) | `0.033` | `0.26 s` | `0.098 s` | `0.205` | `0.114` | `0.0625` | `0.00` | `6` | `1.000` | `37.53` | `ceiling-3-control-plane-capacity-share`, `ceiling-5-own-node-pools:underutilized` |
| `30` | `12` (`2`/`3`/`7`) | `0.035` | `0.28 s` | `0.097 s` | `0.228` | `0.134` | `0.0625` | `0.00` | `7` | `1.000` | `41.73` | `ceiling-3-control-plane-capacity-share`, `ceiling-5-own-node-pools:underutilized` |

**Automated `scale_harness.py` verdict:** `empirical_safe_active_streams = 1`, `first_saturation_breach_step = 5`, `first_saturation_breaches = ("ceiling-5-own-node-pools:underutilized",)`. That `N = 5` breach reflects the external operator driver's synthetic single `50m`/`64Mi` workload pod scheduled on each dedicated `2 vCPU` `t4g.micro` own-pool node (`own_node_pools_underutilized_share = 1.000 > 0.50` across `N = 5..30`). Discounting that synthetic own-pool workload artifact, the first genuine host-level ceiling breach occurred at **`N = 25`** (`ceiling-3-control-plane-capacity-share`: `0.205 > 0.20` on the `11`-node topology; `0.228` at `N = 30` on `12` nodes), while delivery, host API watch latency, and pod-IP ceilings remained far below saturation through `N = 30`.

### 5.2 Control-Plane Usage & Serial Virtual-API ConfigMap Create RTT (`U14`, `n = 20` Sequential Creates/Stream Executed Serially Across Streams From Client Harness)

Each row below reports the maximum across steps `N = 1..30` of the per-step `p99` over `<= 10` Streams per size class (with `N = 30` single-step `p99` values noted in parentheses where they differ):

| Size Class | Streams at `N = 30` | Max Per-Step CP CPU p99 (mCPU) | Max Per-Step CP Mem p99 (MiB) | Serial `kubectl create configmap` RTT p99 (ms) | `scale_harness` Recommended CP Request | Current Chart CP Request (`vcluster` + `coredns`) | Declared `SPEC.md §4.2` Quota Ceiling *(Vorschlag)* |
|---|---:|---:|---:|---:|---|---|---|
| `small` | `10` | `53.2` (`53.20` at `N=30`) | `294.3` (`294.31` at `N=30`) | `494.61` (`412.56` at `N=30`) | `100m` / `384Mi` | `200m + 20m` / `256Mi + 64Mi` | `500m` / `1Gi` / `5Gi` vol |
| `medium` | `10` | `61.9` (`61.86` at `N=30`) | `305.0` (`305.04` at `N=30`) | `507.43` (`428.26` at `N=30`) | `100m` / `384Mi` | `200m + 20m` / `256Mi + 64Mi` | `1000m` / `2Gi` / `5Gi` vol |
| `large` | `10` | `67.8` (`66.92` at `N=30`; `67.76` at `N=25`) | `308.9` (`308.85` at `N=30`) | `517.38` (`482.26` at `N=30`) | `100m` / `512Mi` | `200m + 20m` / `256Mi + 64Mi` | `1000m` / `2Gi` / `10Gi` vol |

Key `U14` findings:
- **Host delivery, API watch, and pod-IP headroom through `N = 30`:** Argo CD memory (`3.5%` ratio, `0.28 s` p95 sync lag), EKS `1.36.5` host API watch latency (`0.097–0.189 s` p99), VPC CNI ENI pod IPs (`0.0625` / `6.25%` max utilization, `0` exhaustions), and wake convergence (`36.11–47.25 s` p95) stayed well below their starting thresholds through `N = 30`.
- **Ceiling 3 (`0.205` at `N = 25`, `0.228` at `N = 30` > `0.20`) is a genuine signal on this topology:** Each Stream's chart control-plane pods request **`220 mCPU` / `320 MiB`** (`200m / 256Mi` for `vc-<name>` in `charts/vcluster-values` plus `20m / 64Mi` for `coredns` in `charts/boundary`; `500m / 1Gi` is the `ResourceQuota` ceiling, not the pod request), and the standing-cluster `N = 1..3` ratios reconcile exactly to `220 mCPU / 320 MiB` (§1.1). On the throwaway cluster (`11` nodes at `N = 25`; `12` nodes / ~`36 vCPU` / ~`95 GiB` nominal capacity at `N = 30`), however, the measured `workspace-control-plane` shares (`0.205` -> `0.228` CPU; `0.114` -> `0.134` memory) exceed what `220 mCPU / 320 MiB` per Stream alone could produce (`30 × 220 mCPU = 6.6 vCPU <= 0.183` of `36 vCPU` nominal capacity) and instead imply roughly `~265 mCPU / ~385 MiB` of `workspace-control-plane`-priority requests per Stream (with `N = 1` alone implying ~`400 mCPU` across `5` nodes). The source of the extra `~45 mCPU / ~65 MiB` per Stream on the throwaway cluster was not isolated *(unverified)*. Across steps `N = 1..30`, per-class maximum `p99` vCluster usage was `53.2–67.8 mCPU` (raw per-step `p99` range `28.7–67.8 mCPU`, below the `200m` request) and `294.3–308.9 MiB` (raw per-step `p99` range `285.9–308.9 MiB`, slightly above the `256Mi` vCluster request; adopting `scale_harness`'s `100m / 384–512Mi` recommendation would lower CPU request share while increasing memory request share).
- **Client-side serial ConfigMap RTT vs. bare SQLite latency:** `scale_harness.py` probes Streams sequentially using client-side `kubectl create configmap` (`n = 20` sequential writes per Stream from the harness host via `kubeconfig`), measuring end-to-end client/API round-trip time (per-class maximum `p99` `494.61–517.38 ms`; `412.56–482.26 ms` at `N = 30`; raw per-step `p99` range `80.57–517.38 ms`) rather than isolated concurrent in-cluster SQLite lock latency; bare in-cluster SQLite lock latency under sustained concurrent write load remains *(unverified)* under `U14`.
- **Karpenter prefix-delegation operational finding:** On `t4g.micro`/`t3a.micro` own-pool nodes with AWS VPC CNI `ENABLE_PREFIX_DELEGATION=true`, configuring `EC2NodeClass.spec.kubelet.maxPods: 34` was required because Karpenter otherwise defaults `maxPods: 4` on `micro` instance types, blocking a 5-pod own-pool Stream.

### 5.3 Live `W42` Prometheus Rule Evaluation Across `N = 0..30`

All **`10/10`** rendered `workspace.host.ceilings` rules from `charts/installation/templates/alerts.yaml` (`#168`) loaded with `health = ok` on the throwaway cluster's Prometheus. **Zero alerts reached `firing`** at any step (`3/6` ceilings — `3`, `5`, `6` — reached `pending` live; Ceilings `1`, `2`, and `4` did not breach live through `N = 30` and remain proven via offline synthetic threshold breach evaluation in `alert_eval.py` + `charts/tests/test_installation_alerts.py`). Non-firing is **inferred** to reflect breaches lasting shorter than the three pending ceiling rules' `15–30 min` `for` windows (`10m` for `WorkspaceHostCeilingMetricsAbsent` at `N = 0`; `1–30 min` across all `10` rules), because the operator driver's `meta.json` did not record `activeAt` or per-step timestamps and `WorkspaceOwnNodePoolsUnderutilized` remained `pending` at every sample from `N = 5` to `N = 30` under its `30m` `for` window:
- **`N = 0` (`WorkspaceHostCeilingMetricsAbsent` = `pending` in `meta.json`):** On the fresh `0`-Stream cluster, `WorkspaceHostCeilingMetricsAbsent` entered `pending` because no Argo CD Application had reconciled yet (`absent(argocd_app_reconcile_bucket)`), meaning an installation with zero Argo CD Applications would fire after its `10m` `for` window; once `N = 1` Application synced, it cleared to `inactive` across every step `N = 1..30`. (The operator also observed the `#168` zero-Stream allowlist sub-expression returning `[]` interactively at `N = 0`, though that sub-query output was not persisted in the `/tmp` JSON artifacts and is verified deterministically offline in `alert_eval.py`.)
- **`N = 5..20`:** `WorkspaceOwnNodePoolsUnderutilized` entered `pending` (`1.000 > 0.50` on synthetic single-pod `t4g.micro` own pools); all other `9/10` rules stayed `inactive`.
- **`N = 25..30`:** `WorkspaceActiveStreamsCeilingNear` (`> 20`), `WorkspaceControlPlaneCapacityShareHigh` (`0.205`/`0.228 > 0.20`), and `WorkspaceOwnNodePoolsUnderutilized` (`1.000 > 0.50`) entered `pending`; all remaining `7/10` rules stayed `inactive`.

### 5.4 Throwaway Teardown & Standing Installation Safety Audit

- Executed `tofu destroy` (`32/32` IaC resources destroyed) plus cleanup of `11` asynchronously deleted `available` throwaway EBS volumes tagged for the throwaway run.
- Post-teardown operator audit across 9 AWS resource classes (`EC2`, `EBS`, `VPC`, `EKS`, `NAT`, `EIP`, `LT`, `ENI` in `eu-central-1`, plus global `IAM`) returned empty (`[]`) for all 9 classes. Auxiliary/global resources outside that 9-class check (such as Karpenter SQS queues/EventBridge rules, CloudWatch log groups, EKS OIDC provider, KMS key pending-deletion windows, or snapshots) were governed by `tofu destroy` and were not independently re-queried after destroy; raw teardown command logs are not committed in-repo.
- Standing Stage-1 AWS installation verified untouched (`ACTIVE`, EKS `1.36`, `4/4` nodes Ready, `9/9` Argo CD Applications `Synced/Healthy`).

---

## 6. `#175` Follow-Up Closeout: Bare Concurrent SQLite Latency, Ceiling 3 Audit, Live `W42` Check, and In-Repo Rollout Driver (2026-12-02)

Executed read-only Mimir / `kube-state-metrics` audits and a bounded, self-cleaning concurrent virtual-API SQLite write benchmark on the standing AWS EKS `1.36.5` installation (`6` Ready nodes, `3` active Streams, `15/15` Argo CD Applications `Synced/Healthy`; zero new cloud resources provisioned).

### 6.1 Bare In-Pod Concurrent SQLite Write/Lock Latency (`U14`)

Upgraded `harness/probes/scale/scale_harness.py` (`run_concurrent_sqlite_write_probe`, `parse_virtual_apiserver_storage_metrics`, `compute_virtual_apiserver_storage_delta`) to replace the prior serial client-side `kubectl create configmap` `shortcut:` loop with concurrent direct virtual-API HTTPS writes (eliminating subprocess startup overhead) paired with before/after `/metrics` histogram deltas (`etcd_request_duration_seconds_{bucket,sum,count}` + `apiserver_storage_size_bytes` / legacy `apiserver_storage_db_total_size_in_bytes`) and guaranteed `finally` cleanup with zero-leftover verification.

Measured live on one standing `small` vCluster `0.38.0` / Kubernetes `1.36.6` Stream (embedded SQLite via Kine on `5 GiB gp3`, `n = 20` `ConfigMap` creates per concurrency level inside ephemeral virtual namespaces `ws-u14-probe-*` deleted in `finally`):

| Concurrency (`workers`) | Writes OK / Total | Lock Contention Errors | In-Pod Storage `etcd_request_duration_seconds` Mean (ms) | In-Pod Storage p50 / p95 / p99 (ms) | Direct HTTPS API RTT p50 / p95 / p99 (ms) | `apiserver_storage_size_bytes` Before -> After (MiB) | Leftover Probe Objects |
|---:|---|---:|---:|---|---:|---|---:|
| `1` | `20 / 20` | `0` | `3.37` | `2.78 / 15.00 / 23.00` | `109.26 / 287.92 / 292.10` | `2.21 -> 2.23` | `0` |
| `4` | `20 / 20` | `0` | `31.94` | `19.29 / 93.75 / 98.75` | `202.58 / 260.41 / 330.14` | `2.28 -> 2.32` | `0` |
| `8` | `20 / 20` | `0` | `54.23` | `55.00 / 100.00 / 180.00` | `288.22 / 384.63 / 465.29` | `2.39 -> 2.42` | `0` |

Key findings:
- **Virtual-API storage metrics on Kubernetes `1.36.6`:** vCluster `0.38.0`'s virtual `kube-apiserver` exports `apiserver_storage_size_bytes` (renamed from `apiserver_storage_db_total_size_in_bytes`; `scale_harness.py` parses both) and `etcd_request_duration_seconds_{bucket,sum,count}` (`operation="create"`, `resource="configmaps"`, 24 buckets from `5 ms` to `60 s`) directly at `/metrics`.
- **True SQLite write serialization curve vs. client RTT:** At `c = 1`, bare in-pod storage writes average **`3.37 ms`** (`p99 = 23.00 ms`), proving that >97% of the earlier `330–517 ms` client-side `kubectl` RTT in §§1.2 and 5.2 was SSM/port-forward/CLI overhead. Raising concurrent writers `1 -> 4 -> 8` increases bare storage mean latency monotonically (`3.37 -> 31.94 -> 54.23 ms`, `p99 23.00 -> 98.75 -> 180.00 ms`) due to SQLite single-writer lock serialization while sustaining `100%` write success (`0` `SQLITE_BUSY` or HTTP contention errors).
- **Zero-leftover cleanup verified:** Post-run independent list of virtual namespaces (`ws-u14-probe*`) and labeled ConfigMaps (`ws-u14-probe=true`) returned `[]` / `[]`, and all `15/15` standing Argo CD Applications stayed `Synced/Healthy`.
- **Honest scope boundary:** Live concurrent SQLite latency across `medium`/`large` classes under sustained `N > 30` cluster load remains *(unverified — awaits owner-approved throwaway EKS capacity)*.

### 6.2 Ceiling 3 (`workspace-control-plane`) Request Delta Isolation

Directly scraped standing `observability/kube-state-metrics` `:8080/metrics`, queried live Mimir Ceiling 3 PromQL and sub-series, and inspected rendered pod specs across all `3` live Streams on AWS EKS `1.36.5`:

1. **Init-container double-counting hypothesis eliminated empirically and mathematically:** Live KSM strictly separates regular containers (`kube_pod_container_resource_requests`) from init containers (`kube_pod_init_container_resource_requests`). Across all `3` live Streams at the `2026-12-02T16:09Z` snapshot, vCluster's `40m / 64Mi` `kubernetes` initContainer and `apps-login`'s `25m / 64Mi` `cookie-key` initContainer appear **exclusively** in `kube_pod_init_container_resource_requests` (`14` `workspace-control-plane` CPU/memory series — `3 × 2` vCluster `kubernetes` plus `4 × 2` `apps-login` `cookie-key` — alongside `4` `workspace-workload` initContainer series = `18` total `stream-*` series in KSM raw `/metrics`, `0` series ingested in Mimir) and **never** in `kube_pod_container_resource_requests`. This matches Kubernetes' effective pod request rule (`max(sum(containers), max(initContainers))` = `max(200m, 40m) = 200m` CPU, `max(256Mi, 64Mi) = 256Mi` Mem for `vc-<name>-0`). `charts/installation/templates/alerts.yaml` Ceiling 3 PromQL has **no defect** and stays unchanged.
2. **Exact 16-digit live standing Ceiling 3 reconciliation:** Every chart-rendered pod carrying `priorityClassName: workspace-control-plane` in `stream-*` contributes its regular containers only:
   - `vc-<name>-0` (`syncer`): `200 mCPU / 256 MiB` (always when awake)
   - `coredns-*` (`coredns`): `20 mCPU / 64 MiB` (always when awake)
   - `apps-login-*` (`oauth2-proxy`): `25 mCPU / 64 MiB` (whenever `stream.applications` or `stream.terminal` is declared)
   - `control-plane-snapshot-*` / `presync-*` (`snapshot`): `20 mCPU / 32 MiB` (for `access: admin`)
   - In addition, KSM continues emitting `kube_pod_container_resource_requests` and `kube_pod_info` for non-deleted terminated (`phase="Succeeded"` / `"Failed"`) pods until Kubernetes PodGC removes them (standing Mimir does not ingest `kube_pod_status_phase`, `0` series). On the live standing cluster at the `2026-12-02T16:09Z` snapshot (`3` active Streams with `apps-login`, plus `1` retained `Succeeded` `apps-login` pod, across `6` nodes totalling `11.58` allocatable CPU and `44,519,698,432 B` / `41.462 GiB` allocatable memory):
     - Numerator = `3 × (200m + 20m + 25m) + 1 × 25m = 760 mCPU` and `3 × (256Mi + 64Mi + 64Mi) + 1 × 64Mi = 1,216 MiB` (`1,275,068,416 B`).
     - Live Mimir Ceiling 3 shares: `0.760 / 11.58 = 0.06563039723661486` CPU and `1,275,068,416 / 44,519,698,432 = 0.028640544768009986` Mem — matching live Mimir to 16 significant digits.
3. **Mathematical decomposition of the destroyed `2026-11-28` throwaway run (§5.1–§5.2):**
   - §5.2 previously divided against **nominal** node capacity (`36 vCPU / 95 GiB` at `N = 30`), whereas `kube_node_status_allocatable` uses EKS **allocatable** capacity (`m7g.2xlarge` `7.91` CPU / `~30.0 GiB`, `t4g.large` `1.93` CPU / `6.902 GiB`, `t4g.micro` `1.93` CPU / `0.506 GiB` -> `21.61` CPU / `~80.7 GiB` at `N = 1`, `33.19` CPU / `~83.7 GiB` at `N = 25`, `35.12` CPU / `~84.2 GiB` at `N = 30`), shifting the `220 mCPU / 320 MiB` baseline at `N = 30` from `0.183` -> `0.188` CPU (`0.101` -> `0.111` Mem).
   - Linear regression of `share × allocatable` across all 7 measured steps `N = 1..30` (`R² > 0.999`) yields a constant offset of `~127 mCPU / ~146 MiB` (accounting for the `N = 1` implied `~389 mCPU / ~496 MiB`) plus a per-Stream slope of `~264 mCPU / ~383 MiB` (`+44 mCPU / +63 MiB` above bare `220 mCPU / 320 MiB`). Because KSM strictly excludes `initContainers` from `kube_pod_container_resource_requests`, that extra numerator on the destroyed external-driver cluster could only arise from additional regular `workspace-control-plane` container requests inside `stream-*` (such as `apps-login` / `snapshot` pods, retained `Succeeded` pods, or driver-customized container requests). Exact per-pod attribution of the already-destroyed `2026-11-28` cluster cannot be recovered retroactively *(unverified)*; `scale_harness.py` (`collect_control_plane_request_breakdown`) and `throwaway_driver.py` now persist per-(namespace, pod, container) Ceiling 3 breakdowns automatically on every step, and regression unit tests in `charts/tests/test_installation_alerts.py` + `harness/tests/test_scale_and_cost.py` lock regular-vs-initContainer accounting.

### 6.3 Live Standing Mimir `#168` Verification, Live `firing` Alert (`activeAt`), & Multi-Step `for`-Window Proofs (`W42`)

Queried live standing `observability/mimir` (`/prometheus/api/v1/rules` and `/prometheus/api/v1/alerts`, read-only):
- **Group `workspace.host.ceilings` (`interval: 30s`):** **`10/10` rules loaded with `health = ok` and `lastError = ""`**.
- **`#168` `0`-Stream-safe `WorkspaceHostCeilingMetricsAbsent` confirmed active live on standing Mimir:** Live rule expression contains both `absent(kube_namespace_labels{namespace="<deliveryNs>"})` and the Stream-presence gate `absent(kube_namespace_labels{...,namespace=~"stream-.*"}) and on () (count(kube_namespace_labels{namespace=~"stream-.*"}) > 0)`, evaluating `state = inactive`, `health = ok`, `alerts = 0`.
- **Live `W42` `firing` past longest `30m` (`1800s`) `for` window with persisted `activeAt` confirmed on standing Mimir:** `WorkspaceOwnNodePoolsUnderutilized` (`ceiling-5-own-node-pools`, `for: 30m`) observed live in `state = "firing"`, `activeAt = "2026-11-30T19:13:22.232005244Z"`, `value = "1e+00"` (the standing installation's single own-pool `m7i.large` node carried `0.246` CPU / `0.116` Mem request utilization `< 0.50`, giving `1/1 = 1.0 > 0.50`). All other `9/10` rules were `state = "inactive"`.
- **Deterministic multi-step `for`-window (`1–30 min`) state-machine proofs across all `10/10` rules:** Enhanced `harness/probes/scale/alert_eval.py` (`AlertRuleStateMachine`, `simulate_rule_for_window`, `evaluate_for_window_transitions`) to step every rule at its `30s` group interval across both sub-`for` transient spikes (proving `premature_firing_prevented == true`) and sustained breaches past `1m` (`60s`), `10m` (`600s`), `15m` (`900s`), and `30m` (`1800s`), proving exact `inactive -> pending -> firing -> inactive` transitions with persisted RFC 3339 UTC `activeAt` timestamps across all `10/10` rules / all 6 ceilings (`passed: true` across all fixtures in `make pre-ci`). Live production-cluster `firing` past `for` windows for the remaining unbreached ceilings (`1`, `2`, `3`, `4`, `6`) was not deliberately induced on the standing cluster and remains *(unverified live on production; proven deterministically offline via `alert_eval.py`)*.

### 6.4 Sanitized In-Repo Throwaway Rollout Driver & `N > 30` Readiness

Committed `harness/probes/scale/throwaway_driver.py` (`ThrowawayRolloutDriver`, wired into `scale_harness.py --live --rollout-driver in-repo`, keeping `--rollout-driver none` fail-closed by default):
- Strictly domain-neutral (`W7`), zero cloud/IaC provisioning, requires positive throwaway context + `workspace-ci/workspace-throwaway-host-marker: throwaway="true"`, generates schema-validated `workspaces/v1` Stream declarations for arbitrary step sequences (`N = 1..30+`), deploys digest-pinned `restricted`-PSS own-pool load pods (`1100m / 300Mi` default so own-pool nodes exceed 50% utilization), persists per-step `alerts_snapshot` (including `activeAt`), `node_counts_by_instance_type`, and `control_plane_request_breakdown` to `--meta-out`, and cleans up all `stream-s-<run_id>-*` throwaway namespaces in `finally`.
- **Honest `N > 30` status:** Live host saturation beyond `N = 30` remains *(unverified — sanitized in-repo rollout driver ready, awaits owner-approved throwaway EKS capacity)*.
