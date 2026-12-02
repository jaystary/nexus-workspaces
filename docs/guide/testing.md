# How the layer is tested

This document explains how `nexus-workspaces` is checked, what each method can and cannot prove, where it runs, and what remains unproven. All repository docs are indexed in [`docs/README.md`](../README.md); harness internals stay in [`harness/README.md`](../../harness/README.md); requirement and proof matrices stay in [`SPEC.md`](../../SPEC.md).

Nothing runs on a developer's laptop. `make pre-ci`, path-filtered `kani.yml` (`make kani-proofs`), `kernel-contract.yml` (calling `kernel-live.yml` with `run_e2e_sandbox: false` for `make verify-kernel-live`), `controller-image.yml` (two-build OCI digest comparison via `make controller-image`), and manual `kernel-live.yml` (`workflow_dispatch`, with optional `e2e-sandbox`) run on the CI runner `nexus-workspaces-runner`. Manual slot runs (`harness/README.md`) run on the build server, live host probes run on a throwaway host, and cloud probes run on AWS from `nexus_iac`.

## Two kinds of proof

This file groups checks into offline checks (kept offline by [`AGENTS.md`](../../AGENTS.md) and the `Makefile`) and live runs, using the claim levels of the kernel's `REPORT.md` sections 4.1 to 4.3 (`proved`, `checked on the code within bounds`, `decided`, `tested`):

- **Offline checks (`make pre-ci` and `kani.yml`):** tested on cases and static rules against declarations, schemas, Helm renders and controller unit/integration logic, plus bounded model checking on compiled Rust (`make kani-proofs`, checked on the code within bounds, run automatically by `kani.yml` when crates carrying harnesses change). By `AGENTS.md` (no cluster or cloud access without the owner's word) and `Makefile`, `make pre-ci` performs no cluster or cloud calls (for fully air-gapped runs, pass `CARGO_DENY_FLAGS=--offline` with a cached RustSec advisory database). All automatic workflows gate out fork pull requests on `nexus-workspaces-runner`, while GitHub repository fork-PR workflow approval settings remain the outer trust boundary for PR-editable workflows.
- **Live and build-host runs:** tested on cases against real handed-over `nexus_v2` binaries (`kernel-contract.yml` calling `kernel-live.yml` on kernel-contract changes), two-build Docker BuildKit OCI digest comparison (`controller-image.yml` on controller changes), and manual owner-approved runs against real k3s, vCluster, Keycloak, Forgejo, SPIRE, and Prometheus. Live runs show that the assembled components work on the tested scenario and commit; they do not prove arbitrary schedules or untested configurations.

## Where each runs

```
┌─────────────────────────────────────────────────────────────────────────┐
│ CI runner: nexus-workspaces-runner                                      │
│   pre-ci.yml:           make pre-ci (check-rules, check-tests,          │
│                         check-ontology, check-helm, check-rust, deny)   │
│   kani.yml:             make kani-proofs (path-filtered: controller)    │
│   kernel-contract.yml:  calls kernel-live.yml (run_e2e_sandbox: false)  │
│                         -> make verify-kernel-live (SPIFFE mTLS wire)   │
│   controller-image.yml: make controller-image (2x BuildKit digest diff) │
│   kernel-live.yml:      manual workflow_dispatch -> verify-kernel-live  │
│                         + optional make e2e-sandbox (k3s + vCluster)    │
└─────────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────────┐
│ Build server (manual slot runs, harness/README.md)                      │
│   make e2e-sandbox          (k3s + vCluster in agent1..4 slot ns)       │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ Throwaway host (single-node k3s: make throwaway-*-up / *-down)          │
│   identity_host, live_host, early/full probes, W41 outage drill,        │
│   snapshot drill, admission penetration, scale, U26 binding adapter     │
│   evidence: docs/probe-results/                                         │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │ preflight + restore runbook
                                     ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ AWS probe (driven by nexus_iac SPEC 9, coordinator + owner approval)    │
└─────────────────────────────────────────────────────────────────────────┘
```

## Offline checks

Fixtures under `fixtures/` separate valid declaration sets (`nordwerk`, `suedlicht`, `standalone`, `private-ca`, `nc5-synthesis`) from negative counter-examples (`invalid`, `standalone-invalid`, `snapshot-image-invalid`) that schemas, charts and `workspace-controller check` must refuse, alongside `kernel-contract` (pinned `nexus_v2` handover checksums, Tier-1 `kernel.ttl`, and RFC 8785 test vectors).

| Method | Claim | Where | Command | CI job | Runs on |
|---|---|---|---|---|---|
| Rule guard + planted violations | Tested: feature ids, universality (W7), pins and 7-day ages, `tools/requirements.txt` and `ontology/requirements.txt` wheel-pin reconciliation, action SHAs, hygiene, test-doc coverage | `tools/check-rules`, `tools/requirements.txt` | `make check-rules` (in `make pre-ci`; preceded in CI by `make python-deps-install` and `make ontology-deps-install`) | `pre-ci` | `nexus-workspaces-runner` |
| Schema tests | Tested: Draft 2020-12 schemas valid; valid fixtures pass and invalid fixtures are refused | `schemas/tests`, `fixtures/` | `make check-tests` (in `make pre-ci`) | `pre-ci` | `nexus-workspaces-runner` |
| Tier-2 platform ontology & 4-tier contract (WS-ONT-1) | Tested: RDF 1.1 Turtle + SHACL profile (`O7`), boundary guards (`k:`, `ex:`, Cell/run-state, `W7`), 1-to-1 schema parity, multi-enterprise 4-tier composition, and fail-closed negative tests | `ontology/` | `make check-ontology` (in `make pre-ci`) | `pre-ci` | `nexus-workspaces-runner` |
| Chart render tests | Tested: rendered objects for boundary, admission, Argo CD, supply chain, vCluster values schema | `charts/tests` | `make check-tests` (in `make pre-ci`) | `pre-ci` | `nexus-workspaces-runner` |
| Helm lint and template | Tested: every chart lints and templates with its `ci/*-values.yaml` | `charts/*` | `make check-helm` (in `make pre-ci`) | `pre-ci` | `nexus-workspaces-runner` |
| Harness unit tests | Tested: preflight, runner and probe logic against mocks (including mock Forgejo paging) | `harness/tests` | `make check-tests` (in `make pre-ci`) | `pre-ci` | `nexus-workspaces-runner` |
| Controller tests | Tested: reconcile, Gate pipeline, identity, metering, quiesce, kernel wire contract (live tests `#[ignore]`) | `controller/crates/*/tests` and unit tests | `make check-rust` (in `make pre-ci`) | `pre-ci` | `nexus-workspaces-runner` |
| Supply chain | Tested: RustSec advisories, licences, sources, bans | `deny.toml` | `make deny` (in `make pre-ci`) | `pre-ci` | `nexus-workspaces-runner` |
| Budget differential check (WS-COST-6) | Tested: pinned IaC ledger publisher vs workspace budget validator/evaluator/freshness/operational-state and exact rational reference (rounding, multi-workspace epics, thresholds, isolated/shared `allocationKey` caps, credits, refusals, UTC/offset month & year turns, freshness/stale/prior-suspension, integer bounds, raise approvals, `--plant`) | `harness/budget_differential.py`, `controller/crates/workspace-controller/examples/budget_differential.rs` | `python3 harness/budget_differential.py --iac-repo <path>` | none (unit tests in `pre-ci`) | offline host with local `nexus_iac` checkout |
| Bounded model check (Kani) | Checked on the code within bounds: bounded invariants of model and controller | `controller/crates/*/src/kani_proofs.rs` | `make kani-proofs` | `kani-proofs` (`kani.yml`, path-filtered) | `nexus-workspaces-runner` |

## Live runs

Live runs need more than the repository: handed-over kernel binaries pinned in `fixtures/kernel-contract/kernel-pin.json`, a dedicated sandbox namespace (`e2e-*` in CI, `agent1..4` on build-server slots), a container runtime, or a throwaway host approved by the owner (`AGENTS.md`). Written probe evidence lives under [`docs/probe-results/`](../probe-results/).

| Method | Claim | Where | Command | CI job | Runs on |
|---|---|---|---|---|---|
| Kernel wire, live | Tested: all 5 controller calls and refusals over SPIFFE mTLS against pinned kernel binaries | `controller/crates/workspace-controller/tests/kernel_wire_contract.rs` | `make verify-kernel-live` | `verify-kernel-live` (called by `kernel-contract` in `kernel-contract.yml` on kernel-contract changes, or manual `workflow_dispatch` in `kernel-live.yml`) | `nexus-workspaces-runner` (with handover dir) |
| Dual-plane e2e | Tested: standalone track and 9-phase kernel track, Phase F Gate on real Forgejo | `harness/probes/e2e_kernel` | `make e2e-sandbox` | `verify-kernel-live` (manual `workflow_dispatch` with `run_e2e_sandbox: true`; requires an explicit `e2e-*` k3s sandbox namespace) | `nexus-workspaces-runner` (`e2e-*` ns) or build-server slot (`agent1..4` ns) |
| Identity, live | Tested: Keycloak register, rotate, remove, foreign assertion refused | `controller/crates/workspace-controller/tests/identity_tests.rs` | `make verify-identity-live` | none | throwaway Keycloak container |
| Git OIDC Bearer JWT, live | Tested: native Forgejo `AuthorizedIntegration` + Keycloak RFC 7523 Bearer JWT PR/tree/board reads, status posts, and 6 remote + 1 local negative controls (zero static PATs, `U24`) | `controller/crates/workspace-controller/tests/git_gate_tests.rs`, `harness/verify-git-jwt-live.sh` | `make verify-git-jwt-live` | none | throwaway Keycloak + Forgejo containers |
| Identity host probe | Tested: own Keycloak realm, two Streams, planted faults (`reuse-off`, `two-step-rotation`) caught; person step (connect page kubeconfig, namespaces for a member, 404/403 for an outsider, plus canonical `baseUrl` and dark zero-JS `oauth2-proxy` `error.html` recovery) added, *(unverified)* on a live host (`U27`) | `harness/probes/identity_host` | `make probe-identity-host` | none | throwaway host |
| Live host probe (WS8a–c) | Tested: Gate via webhook, quiesce cycle with open Hold, metering, planted faults caught | `harness/probes/live_host` | `python3 -m harness.probes.live_host --host <file>` | none | throwaway host |
| Early and full probes, outage drill, teardown audit | Tested: SPEC 14.1 empirical checks, W41 4-service outage drill, zero-leak teardown | `harness/probes/early`, `harness/probes/full` | `python3 -m harness.probes.early.cli`, `python3 -m harness.probes.full.cli` | none | throwaway host |
| Snapshot drill | Tested: snapshot and restore of an `admin` Stream | `harness/probes/snapshots` | `python3 harness/probes/snapshots/snapshot_drill.py` | none | throwaway host |
| Admission penetration | Tested: CEL policies A1–A8 and delivery Secret guard against bypass attempts | `harness/probes/boundary` | `python3 harness/probes/boundary/admission_penetration.py` | none | throwaway host |
| Load ceiling | Tested: `U14` incremental Stream load ceilings, concurrent virtual-API SQLite write/lock benchmarking (`etcd_request_duration_seconds` + `apiserver_storage_size_bytes` `/metrics` deltas with guaranteed cleanup), Ceiling 3 regular-vs-initContainer breakdown, sanitized in-repo throwaway rollout driver (`throwaway_driver.py`, `N > 30` awaits owner-approved throwaway EKS capacity), and `W42` multi-step `1–30 min` `for`-window (`inactive -> pending -> firing` with persisted `activeAt`) alert evaluation (`alert_eval.py`) | `harness/probes/scale` | `python3 harness/probes/scale/scale_harness.py` | none (offline unit, `for`-window, and driver tests in `pre-ci`) | throwaway host (or offline `--dry-run`) |
| Binding adapter probe (U26) | Tested: isolated `reference-pg` adapter SPIFFE-mTLS and egress denial (dry-run or live) | `harness/probes/adapters` | `python3 -m harness.probes.adapters.u26_binding_adapter` | none | throwaway host (or offline dry-run) |
| Zero-egress OCR worker probe (`WS-NC-5`) | Tested: live AWS EKS Nitro `m7i.large` `kata-clh-runtime-rs` microVM (`guest 6.18.56 != host`, Cilium `NetworkPolicy` + `CiliumNetworkPolicy` `egress: []`, Poppler `25.03.0`, [`nc5-kata-ocr.md`](../probe-results/nc5-kata-ocr.md)) and zero-network `--network none` Docker container (`poppler-utils=25.12.0-r1`): TCP/UDP/DNS/IMDS block, `CapEff=CapBnd=0` / `EROFS` / UID `65532` isolation, OCI-baked model SHA-256 boot verification, 1-byte tamper & banned-license (`TableFormer v1.x`/`OpenRAIL-M`) boot refusals, and Poppler `normative-ast/v1` + per-row 300-DPI PNG crop anchors | `harness/probes/zero_egress_ocr` | `python3 -m harness.probes.zero_egress_ocr.verify --live-container` / `--live-kata` | none (unit tests in `pre-ci`) | offline (`--manifest`), zero-network Docker container (`--live-container`), or owner-approved Kata cluster (`--live-kata`) |
| Live WS2a/WS5/WS7 runner | Tested: opt-in live k3s + vCluster verification for WS2a, WS5 and WS7 | `harness/probes/live_ws2a_ws5_ws7.py` | `python3 harness/probes/live_ws2a_ws5_ws7.py` | none | throwaway host |
| Host preflight | Tested: read-only check that a host cluster meets prerequisites | `harness/preflight.py`, `harness/preflight-checks.yaml` | `python3 harness/preflight.py` | none | any host, read-only |
| Controller image build | Tested (reproducible by two-build OCI digest comparison): builds the distroless OCI archive twice with `--no-cache`, `SOURCE_DATE_EPOCH`, and `rewrite-timestamp=true` from `git archive HEAD controller`, and compares index, manifest, config, and layer digests fail-closed (`CONTROLLER_IMAGE_PLANT_NONDETERMINISTIC=1` proves refusal) | `controller/Containerfile`, `controller/scripts/oci_digests.py` | `make controller-image` | `controller-image` (`controller-image.yml`, path-filtered) | `nexus-workspaces-runner` (Docker + pinned BuildKit) |
| Terminal workbench image build | Tested (multi-arch `linux/amd64,linux/arm64` non-root Alpine Python OCI build from pinned `deps.txt` base image) | `tools/terminal-workbench/Containerfile`, `tools/terminal-workbench/build-image.sh` | `make terminal-workbench-image` | none (runtime + chart tests in `pre-ci`) | offline host with Docker BuildKit |
| Hybrid desktop workbench image build (`WS-UX-4e`) | Tested offline bundle verification (`--verify-bundle-only` in `pre-ci`); multi-arch `linux/amd64,linux/arm64` non-root `Containerfile.desktop` build from pinned `deps.txt` base image | `tools/terminal-workbench/Containerfile.desktop`, `tools/terminal-workbench/build-image.sh` | `make desktop-workbench-image` | none (bundle + runtime + chart tests in `pre-ci`) | offline host with Docker BuildKit |
| Coding-harness hybrid desktop image build (`WS-UX-3`) | Tested offline bundle, lockfile SRI, `codex-agent.env` pin, `install_extra_agent.py` (including ELF64 `e_machine` arch guard), & multi-stage Containerfile syntax/contract (`--harness --verify-bundle-only` + `charts/tests/test_terminal_workbench.py` in `pre-ci`), plus verified multi-arch `linux/amd64,linux/arm64` `Containerfile.harness` build on the Linux build host (2026-12-01, OCI index `sha256:e7f1a6d50b6dc95dac98b5b6dcac6a5a7fe58685755198714ea369c945fd3264`, `linux/amd64` `sha256:3d7047a6...`, `linux/arm64` `sha256:3ec118b1...`; both architectures verified under `docker run --rm --platform ...` as UID `65532:65532` with empty `/home/nonroot`, `codex-cli 0.172.0`, `pi` `1.6.0`, `git 2.54.1`, `ripgrep 15.1.0`, `tmux 3.7c`, `zsh 5.9`, `node v24.22.3`, and zero `curl`/`npm`); live cluster `pi`/`codex` + `OPENAI_BASE_URL` gateway inference and pod-side `codex` auth-free provider / update-check config remain *(unverified)* until run on an owner-approved cluster | `tools/terminal-workbench/Containerfile.harness`, `tools/terminal-workbench/codex-agent.env`, `tools/terminal-workbench/build-image.sh` | `make harness-workbench-image`, `make harness-codex-image` | none (offline bundle + lockfile + `codex-agent.env` + Containerfile + runtime + chart tests in `pre-ci`) | Linux build host with Docker BuildKit and upstream mirror access (strictly offline `--verify-bundle-only` in `pre-ci`) |
| Terminal workbench acceptance probe (`WS-UX-3c`) | Offline loopback full-stack E2E (`harness/tests/test_sample_terminal_e2e.py`, `pre-ci`): Tested against real `broker.py`, `KubernetesWarmPoolBackend`, `session_agent.py`, `nexus-attach`, and mock `apps-login`/OIDC proxy (unauthenticated OIDC `302` + `X-Forwarded-Uri` spoof fail-closed, 2-user concurrent TUIs + pod/tmpfs isolation + cross-user `404`, disconnect/reattach persistence, Throwaway Reset + warm-pool replenish, `nexus-attach` co-attach + resize + replay `401`, CSWSH `Origin` `403`, and manifest/Helm parity); live real-cluster run via `make probe-terminal` remains *(unverified)* until executed on an owner-approved cluster | `harness/probes/terminal` | `make probe-terminal` | none (offline full-stack E2E + manifest/Helm parity in `pre-ci`) | owner-approved live cluster (or offline loopback mock in `harness/tests/test_sample_terminal_e2e.py`) |
| Hybrid desktop acceptance probe (`WS-UX-4e`) | Offline loopback full-stack E2E (`harness/tests/test_desktop_sample_e2e.py`, `pre-ci`): Tested against upfront Connect Portal + shared Keycloak Silent SSO, real `broker.py`, `KubernetesWarmPoolBackend` (persistent-per-user `/work` PVCs), `session_agent.py` (`/exec` + non-root `9p2000.L`), `SpiffeGatewayForwarder` + local TLS 1.3 SPIFFE mTLS mock `core.gateway` (`/v1/hosted/responses` + absent SystemOne fail-safe `"pod"`), and `LoopbackGitCredentialServer` + `git-credential-nexus` (plus schema/`workspace-controller check`/Helm parity and planted-fault refusal); live real-cluster run via `make probe-desktop` and live Forgejo OIDC bearer push acceptance remain *(unverified)* until executed on an owner-approved cluster | `harness/probes/terminal` | `make probe-desktop` | none (offline full-stack E2E + manifest/Helm parity in `pre-ci`) | owner-approved live cluster (or offline loopback mock in `harness/tests/test_desktop_sample_e2e.py`) |

To count current tests, charts, Kani harnesses, and preflight checks from the repository root:

```sh
grep -rn '^    def test_' tools/check-rules/ | wc -l
grep -rn 'def test_' schemas/tests/ | wc -l
grep -rn 'def test_' charts/tests/ | wc -l
find charts -mindepth 2 -maxdepth 2 -name Chart.yaml | wc -l
grep -rn 'def test_' harness/tests/ | wc -l
grep -rohE '#\[[a-z0-9_:]*test[^]]*\]' controller/crates | wc -l
grep -rn '#\[ignore' controller/crates | grep -v '//' | wc -l
grep -rn '#\[kani::proof\]' controller/crates | wc -l
grep -c '^  - id:' harness/preflight-checks.yaml
```

## The path of a change

```
pull request opened
  ├──► pre-ci (check-rules, check-tests, check-ontology, check-helm, check-rust, deny)
  │      └──► review by non-author ──► coordinator merges to main
  │
  ├──► [controller crate change]   ──► kani.yml -> kani-proofs (12 harnesses)
  │
  ├──► [kernel contract / pin]     ──► kernel-contract.yml -> kernel-live.yml
  │                                      └──► verify-kernel-live (wire only)
  │
  ├──► [controller / Containerfile]──► controller-image.yml -> controller-image
  │                                      └──► 2x BuildKit + OCI digest diff
  │
  ├──► [sandbox e2e]               ──► kernel-live.yml (manual dispatch, e2e-* ns)
  │
  └──► [host-level change]         ──► owner's word ──► live probe on throwaway host
                                                          └──► docs/probe-results/*.md
```

## Requirement ids to proofs

Requirements in [`SPEC.md` section 12](../../SPEC.md#12-requirements) carry `U`, `W` and `H` ids, and [`SPEC.md` sections 8.4 and 8.5](../../SPEC.md#84-enterprise-kernel-values-slot-and-authority-gate-w2) carry the proof plans for offline (`M`/`C`) and host (`H`) proofs. This guide links those tables instead of copying them.

## What this does not prove

- **Standing dev-host Stream matrix (`SPEC.md` section 13):** `harness/runner` currently implements the offline diff classifier, 6-Stream `pr<n>-<fixture>` matrix generator, `workspace-dev-host` Lease serializer, and in-memory teardown/leak audit (`InMemoryTeardownBackend`, offline dry-run with `W9` = `NOT_RUN`, unit-tested in `harness/tests/` inside `pre-ci`); live per-PR cluster matrix provisioning is not wired because automatic CI runs zero cluster or cloud mutations without the owner's approval (`AGENTS.md`). Real live cluster/host probes (`make e2e-sandbox`, `make throwaway-*-up`, `harness/probes/*`) are triggered manually on an owner-approved throwaway host or build-server slot.
- **Manual cluster/host probes and unpinned evidence:** cluster-level live runs (`kernel-live.yml` with `run_e2e_sandbox: true`, `verify-identity-live`, `probe-identity-host`, `live_host`, early/full/snapshot/admission/scale/adapter probes) are manual because they require a container runtime, k3s sandbox namespace, or owner-approved throwaway host, and probe results in `docs/probe-results/` are Markdown records tied to the commit recorded in each report rather than re-run on every pull request.
- **Unverified specification items:** [`SPEC.md` section 15](../../SPEC.md#15-not-in-scope-and-not-checked) keeps AWS/EKS-only items, `W2` (`U25`), `W1` (`U26`) and `WS-UX-1` (`U27`) as *(unverified)*.
- **No branch protection on `main`:** waiting on green CI checks and independent review is a coordinator rule, not enforced by GitHub.

## Kept in step

- `tools/check-rules/check_rules.py` (run by `make check-rules` inside `make pre-ci`) parses the method tables in this file and fails if any workflow YAML in `.github/workflows/` cannot be parsed, if any CI job is missing from `CI job`, if any `Makefile` target outside its explicit non-checking exclude list is missing as `make <target>` from `Command`, if any `make <target>` named in `Command` does not exist in `Makefile`, or if any module under `harness/probes/` is missing from `Where`.
- Requirement-to-proof matrices stay only in [`SPEC.md`](../../SPEC.md).
