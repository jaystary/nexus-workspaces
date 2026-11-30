# Work on this repository

## Layout

| Path | What |
|---|---|
| [`charts/installation`](../../charts/installation) | host-level objects: CEL admission rules, priority classes, ApplicationSet, controller, optional Connect Portal (`oauth2-proxy`) |
| [`charts/boundary`](../../charts/boundary) | per-Stream host boundary (quotas, NetworkPolicies, `apps-login`, SPIFFE, delivery, gateway, snapshots) |
| [`charts/vcluster-values`](../../charts/vcluster-values) | canonical open-source vCluster values overlay renderer (`charts/pins/vcluster-ring-defaults.yaml`) |
| [`charts/adapter`](../../charts/adapter), [`charts/scheduler`](../../charts/scheduler) | isolated W1/NW-1 binding-adapter chart and dedicated non-stream scheduler chart |
| [`charts/terminal-workbench`](../../charts/terminal-workbench) | per-Stream multi-person Kata microVM terminal / hybrid desktop workbench chart |
| [`controller/`](../../controller) | Rust workspace (`workspace-model`, `workspace-controller`) and distroless `Containerfile` |
| [`schemas/`](../../schemas) | Draft 2020-12 JSON Schemas for declarations and Zentrale service contracts |
| [`ontology/`](../../ontology) | Tier-2 Platform Ontology (`fleet:`) and offline RDF/SHACL validator (`make check-ontology`) |
| [`fixtures/`](../../fixtures) | complete invented declaration sets (valid and negative counter-examples) and kernel contract pins |
| [`tools/`](../../tools) | rule guard ([`tools/check-rules/`](../../tools/check-rules)), terminal/desktop workbench runtime ([`tools/terminal-workbench/`](../../tools/terminal-workbench)), and pinned Python wheels (`requirements.txt`) |
| [`deploy/throwaway-host`](../../deploy/throwaway-host) | single-node test host base, kernel/core stack, and full acceptance stack (`make throwaway-acceptance-up`) |
| [`deploy/throwaway-gateway`](../../deploy/throwaway-gateway), [`deploy/throwaway-snapshots`](../../deploy/throwaway-snapshots) | throwaway `agentgateway` `v1.7.0` and CSI snapshot driver overlays |
| [`deploy/sample-terminal`](../../deploy/sample-terminal) | ready-to-copy Stream declarations, values files, and multi-arch push script for `/terminal/` and `/desktop/` |
| [`harness/`](../../harness) | host preflight checks, offline budget differential check, probes, and live E2E suites |
| [`docs/`](..) | [documentation index](../README.md), guides, selection records, walkthrough, host prerequisites, runbooks, probe results |
| [`SPEC.md`](../../SPEC.md), [`AGENTS.md`](../../AGENTS.md) | full normative specification and working rules for contributors and coding agents |

## Make targets

See [`testing.md`](testing.md) for every offline check, live probe, CI job and unproven boundary.

```sh
make pre-ci                  # check-rules, check-tests, check-ontology, check-helm, check-rust, deny (offline)
make check-rules             # Feature IDs, W7 universality, deps.txt/pin/action/hygiene/testing-doc guard
make check-ontology          # Tier-2 RDF/SHACL validation & 4-tier boundary/parity checks
make kani-proofs             # bounded model checks (12 Kani harnesses across workspace-model & controller)
make e2e-sandbox             # dual-plane standalone + kernel end-to-end suite in a k3s sandbox namespace
make verify-kernel-live      # controller SPIFFE mTLS wire suite against pinned nexus_v2 binaries
make verify-identity-live    # identity adapter against real Keycloak 26.8.2 in a container
make verify-git-jwt-live     # native Forgejo AuthorizedIntegration + Keycloak OIDC Bearer JWT suite
make controller-image        # reproducible 2x BuildKit distroless OCI archive & digest diff
make probe-terminal          # live 6-check multi-user terminal acceptance probe
make probe-desktop           # live 6-check multi-user Hybrid Desktop acceptance probe
```

`make pre-ci` needs `python3` 3.12 or 3.15 (target: 3.15; `make python-deps-install` fetches hash-pinned PyYAML, jsonschema, and cryptography binary wheels for Linux `x86_64`/`aarch64` manylinux and macOS `arm64`, and `make ontology-deps-install` fetches hash-pinned RDFLib/pySHACL wheels), `helm` 3.22.1, the Rust toolchain of [`rust-toolchain.toml`](../../rust-toolchain.toml) (`1.99.1`, rustup installs it on first use) and `cargo-deny` 0.20.2 (`make deny-install` and `make helm-install` fetch pinned builds on Linux). The other targets need more than the repository (a cluster namespace, the kernel's binaries or a container runtime); each says what it misses. Dependencies are pinned in [`deps.txt`](../../deps.txt); [`AGENTS.md`](../../AGENTS.md) has the rules for changes.

## Reference

[`SPEC.md`](../../SPEC.md): [section 13](../../SPEC.md#13-how-the-layer-is-developed) (how the layer is developed) and [section 14](../../SPEC.md#14-parts) (the parts).
