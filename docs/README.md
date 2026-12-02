# Documentation Index

Entry point for all guides, architecture selection records, runbooks, probe evidence, and subsystem references in `nexus-workspaces`.

## Guides

| Guide | Topic |
|---|---|
| [Concepts](guide/concepts.md) | Installations, Streams, declarations, rings, boundaries, admission rules, controller, Zentrale vs core, and Factory |
| [First Stream](guide/first-stream.md) | End-to-end single-node test host setup without the kernel (`make throwaway-base-up`) |
| [Declare a Stream](guide/declare-a-stream.md) | `streams/<name>.yaml` fields, offers/reaches, data classes, and offline `workspace-controller check` |
| [Describe an installation](guide/installation.md) | `installation.yaml` schema, identity, Git, delivery, rings, pools, `connect`, `budgets`, and `core` |
| [Authentication](guide/authentication.md) | Human OIDC PKCE, canonical `/{factory}/{stream}/{role}` Realm Group reconciliation (FGAP v2), unified Web + MCP `oidc-group-membership-mapper`, `preferred_username` on `stream-<name>-apps`, Connect Portal, hardened dark zero-JS `oauth2-proxy`, RFC 8693 kernel/host-service exchange, MCP OAuth 2.1, and SPIFFE mTLS |
| [Interactive Terminal & Hybrid Desktop](guide/interactive-terminal.md) | Per-Stream Kata microVM TUI (`/terminal/`), Hybrid Unkernel Desktop (`/desktop/`), multi-arch `Containerfile.harness` (`pi`, pinned coding-agent CLI, pod PATH-shim auto-router), warm-pool reset, `nexus-attach`, and acceptance probes |
| [Streams with the kernel](guide/with-the-kernel.md) | `usesKernel: true`, Task labels, Gate/quiesce/metering calls, and throwaway core setup (`make throwaway-core-up`) |
| [Operate Streams](guide/operations.md) | Sleep/wake, `admin` Stream snapshots and restore, ring upgrades, key rotation, deletion, and troubleshooting |
| [Testing & Verification](guide/testing.md) | Every offline check (`make pre-ci`), Kani harness, live probe, `Makefile` target, CI job, and unproven boundary |
| [Contributing](guide/contributing.md) | Repository layout, `Makefile` targets, pinned dependencies (`deps.txt`), and development prerequisites |

## Selection Records, Prerequisites & Walkthrough

| Document | Topic |
|---|---|
| [Host Prerequisites](host-prerequisites.md) | Host cluster requirements checked read-only by `python3 harness/preflight.py` |
| [Walkthrough](walkthrough.md) | End-to-end operator walkthrough |
| [Core Gateway Selection](gateway-selection.md) | `D22` selection of `agentgateway` `v1.7.0`, `envoyproxy/ratelimit`, Valkey, strict SPIFFE mTLS, and live `U21` evidence |
| [Git Auth Selection](git-auth-selection.md) | Native Forgejo `AuthorizedIntegration` + Keycloak RFC 7523 OIDC Bearer JWT (`U24`) |
| [Snapshot Selection](snapshot-selection.md) | Consistent control-plane snapshot strategy for `access: admin` Streams |

## Runbooks, Probe Results & Research

- [Restore an `admin` Stream](runbooks/restore-admin-stream.md) — step-by-step control-plane restore procedure.
- Probe evidence: [early probe](probe-results/early-probe.md), [full probe](probe-results/full-probe.md), [scale and cost](probe-results/scale-and-cost.md), [NC-5 Kata OCR probe](probe-results/nc5-kata-ocr.md), [identity Realm Groups & FGAP v2](probe-results/identity-realm-groups.md).
- Research notes: [cost attribution and board facts](research/2026-11-25-cost-attribution-and-board-facts.md).

## Specification & Subsystem References

- [`README.md`](../README.md) — repository overview and quick entry table.
- [`SPEC.md`](../SPEC.md) — full normative specification of the workspace layer.
- [`AGENTS.md`](../AGENTS.md) — working rules for contributors and coding agents.
- Subsystem docs: [`charts/README.md`](../charts/README.md), [`controller/README.md`](../controller/README.md), [`schemas/README.md`](../schemas/README.md), [`ontology/README.md`](../ontology/README.md), [`fixtures/README.md`](../fixtures/README.md), [`harness/README.md`](../harness/README.md), [`tools/check-rules/README.md`](../tools/check-rules/README.md), [`deploy/throwaway-host/README.md`](../deploy/throwaway-host/README.md).
