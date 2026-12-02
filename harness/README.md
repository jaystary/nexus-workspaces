# Harness

Host preflight checks, cloud development harness, and probe suites (`SPEC.md` sections 13 and 14).

Host prerequisites (`preflight-checks.yaml`) are defined in `WS0c`, and the cloud harness is implemented in `WS2a` and `WS2b`.

## Live Kernel Wire & Dual-Plane E2E Verification

`make pre-ci` stays strictly offline. Two on-demand targets exercise the compiled `workspace-controller` directly against the handed-over `nexus_v2` release binaries pinned in `fixtures/kernel-contract/kernel-pin.json` (auto-discovered from `/opt/nexus-kernel/<pinned_commit>/` with fail-closed SHA-256 verification of `kernel-node`, `kernel-worker`, `key-stand-in`, and `openapi.json`):

- **`make verify-kernel-live`**: runs all five controller kernel calls (`POST /v1/gate`, `/v1/usage-append`, `/v1/stream-open`, `/v1/stream-quiesce`, `/v1/stream-resume`) plus negative `401 caller-both` and `403` refusal controls over native TLS 1.3 SPIFFE X.509-SVID mTLS (`nexus_v2#137`–`#140`).
- **`make e2e-sandbox`**: runs the dual-plane live verification suite (`harness/probes/e2e_kernel`) on k3s + vCluster across Track 1 (Standalone, zero kernel/SPIFFE configuration) and Track 2 (Kernel-Integrated 9 phases with SHA-256 pin-verified `kernel-node`, `kernel-worker`, `key-stand-in`, and `openapi.json`, launching `kernel-node`, `key-stand-in`, and `workspace-controller serve` live, including cross-Stream SVID refusal, C2SP checkpoint verification, and zero-leak teardown). Phase 6 also quiesces and resumes a Stream with an open Hold and answers that Hold afterwards. Phase F runs the WS8a Gate against a real Forgejo container (image pinned by digest in `deps.txt`, removed again also on a failed run): branch protection requires `<statusContext>/gate`, the merge of a pull request is refused until a peer approval re-runs the Gate through the review webhook, then allowed. `make e2e-sandbox` and the CI job require a container runtime (`E2E_REQUIRE_CONTAINER_RUNTIME=1`, the make default; `--require-container-runtime`), so a missing `docker` or a daemon that does not answer fails Phase F. With `E2E_REQUIRE_CONTAINER_RUNTIME=0`, or when the module runs without the flag, Phase F is `SKIPPED` with the reason. A skip is its own result: the track and the report say `SKIPPED`, never `PASS`, and the CLI exits 3 (1 for a failure).
- **`python3 -m harness.probes.live_host --host harness/probes/live_host/throwaway-host.yaml`**: the live proofs of WS8a, WS8b and WS8c on a throwaway host (SPEC.md section 13, "Live host probe") against the cluster of `KUBECONFIG`, with `NEXUS_KERNEL_REPO` a clone of the kernel repository holding the pinned commit; `--plant webhook-secret,row-quiesce,metrics-url` makes each proof fail. It exits 0 only when every check passed and every teardown step succeeded (143 on SIGTERM, after the teardown); afterwards the host holds none of its names but the Forgejo admin that section names.
- **Mock forge paging:** `MockForgejoServer` cuts lists like Forgejo 17 (`page` from 1, `limit` capped at `max_page_size`, default 50, total in `X-Total-Count`; an empty page is `[]`, `null` for changed files, and a combined status with `statuses: null` and no total). A reader ends a list on `X-Total-Count` or an empty page, never on a short page alone.

### Sandbox Namespace Rules (`e2e-*` Prefix vs Build-Server Slots)

- **GitHub Actions workflow (`.github/workflows/kernel-live.yml`):** enforces the `e2e-*` namespace prefix rule (`E2E_REQUIRE_PREFIX=1` / `--require-e2e-namespace-prefix`, matching `^e2e-[a-z0-9]([-a-z0-9]{0,57}[a-z0-9])?$`) with one concurrency group per namespace.
- **Manual build-server slot runs:** each build-server agent slot is scoped exclusively to its own namespace (`agent1`..`agent4`), so manual runs on a slot pass the slot's own namespace without `--require-e2e-namespace-prefix`:

```sh
make e2e-sandbox E2E_MODE=dual E2E_NAMESPACE=agent2
```

## Scale Ceilings (`U14`), Alert Evaluation (`W42`), and Cost Reconciliation (`U13`)

`harness/probes/scale/` provides strictly offline checks plus opt-in throwaway-host drivers (`SPEC.md` §§9.5, 10.5):

- **`scale_harness.py`**: builds incremental Stream scaling plans (`--dry-run` default, zero cluster calls) and runs live throwaway measurements (`--live --confirm-throwaway-host --throwaway-context <ctx> --throwaway-metrics-url <url>` requiring cluster marker `workspace-ci/workspace-throwaway-host-marker: throwaway="true"`). Benchmarks concurrent virtual-API writes against embedded SQLite (`run_concurrent_sqlite_write_probe`, configurable `--sqlite-concurrency` and `--sqlite-ops`, guaranteed `finally` zero-leftover cleanup) paired with before/after virtual `/metrics` deltas (`etcd_request_duration_seconds` + `apiserver_storage_size_bytes` / legacy `apiserver_storage_db_total_size_in_bytes`), and collects Ceiling 3 per-pod/container regular-container request breakdowns (`collect_control_plane_request_breakdown`).
- **`throwaway_driver.py`**: sanitized, `W7`-neutral in-repo Stream rollout driver wired into `scale_harness.py --live --rollout-driver in-repo` (never provisions cloud infrastructure; supports arbitrary `N = 1..30+` steps, digest-pinned `restricted`-PSS own-pool load pods, per-step alert snapshots preserving `activeAt`, node instance counts, Ceiling 3 breakdown persistence via `--meta-out`, and `finally` namespace teardown).
- **`alert_eval.py`**: validates rendered `charts/installation/templates/alerts.yaml` `PrometheusRule` metadata/PromQL across all `10/10` rules (`6` ceilings + `0`-Stream-safe `WorkspaceHostCeilingMetricsAbsent` guard), runs deterministic synthetic breach checks, and simulates multi-step `1–30 min` `for`-window `inactive -> pending -> firing -> inactive` transitions with persisted `activeAt` timestamps (`AlertRuleStateMachine`, `evaluate_for_window_transitions`).
- **`cur_reconcile.py`**: reconciles strictly sanitized 37-column AWS CUR 2.0 / SCAD slices against `K3` hourly usage records (enforcing `W13`/`W21` and fail-closed redaction of unredacted account IDs, ARNs, and PII).
