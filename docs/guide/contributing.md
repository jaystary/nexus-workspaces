# Work on this repository

## Layout

| Path | What |
|---|---|
| [`charts/installation`](../../charts/installation) | host-level objects: admission rules, priority classes, the ApplicationSet, the controller |
| [`charts/boundary`](../../charts/boundary) | the boundary of one Stream |
| [`charts/vcluster-values`](../../charts/vcluster-values) | the values a Stream's virtual cluster is installed with |
| [`controller/`](../../controller) | the controller and the model of the declarations, in Rust |
| [`schemas/`](../../schemas) | JSON Schemas of the declarations and of the contracts with the shared services |
| [`fixtures/`](../../fixtures) | complete invented declaration sets, valid and invalid |
| [`deploy/throwaway-host`](../../deploy/throwaway-host) | the base for a single-node test host, and its kernel layer |
| [`deploy/throwaway-snapshots`](../../deploy/throwaway-snapshots) | a snapshot-capable storage driver for that host, for the snapshot drill |
| [`harness/`](../../harness) | preflight checks, probes and end-to-end suites against a real cluster |
| [`docs/`](..) | guides, walkthrough, host prerequisites, runbooks |
| [`SPEC.md`](../../SPEC.md) | the full specification, for the people who build the layer |

## Make targets

See [`testing.md`](testing.md) for every offline check, live probe, CI job and gap.

```sh
make pre-ci                  # rule checks, chart rendering, Rust and Python tests (offline)
make e2e-sandbox             # the end-to-end suite in a sandbox namespace of a cluster
make verify-kernel-live      # the controller against the pinned kernel binaries
make verify-identity-live    # the identity adapter against Keycloak in a container
make controller-image        # the controller's OCI image archive (Docker BuildKit)
```

`make pre-ci` needs `python3` 3.12 or 3.15 (target: 3.15; `make python-deps-install` fetches hash-pinned PyYAML, jsonschema, and cryptography binary wheels for Linux `x86_64`/`aarch64` manylinux and macOS `arm64`, and `make ontology-deps-install` fetches hash-pinned RDFLib/pySHACL wheels), `helm` 3.22.1, the Rust toolchain of [`rust-toolchain.toml`](../../rust-toolchain.toml) (rustup installs it on first use) and `cargo-deny` 0.20.2 (`make deny-install` and `make helm-install` fetch pinned builds on Linux). The other targets need more than the repository (a cluster namespace, the kernel's binaries or a container runtime); each says what it misses. Dependencies are pinned in [`deps.txt`](../../deps.txt); [`AGENTS.md`](../../AGENTS.md) has the rules for changes.

## Reference

`SPEC.md` section 13 (how the layer is developed) and section 14 (the parts).
