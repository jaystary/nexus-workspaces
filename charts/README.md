# Charts

Helm charts and value templates rendered declaratively from Git declarations (`SPEC.md` sections 4.4, 5.8–5.10, 8.5–8.6):

- `installation/`: host-level objects (CEL admission policies `a1`–`a8`, delivery Secret guard, optional `a9`/scheduler/budget policies, PriorityClasses, syncer APF, host AppProject, ApplicationSet, hardened `workspace-controller`, and optional Connect Portal `oauth2-proxy` sidecar with dark zero-JS `error.html`).
- `boundary/`: per-Stream host boundary (namespace, ResourceQuotas, LimitRange, NetworkPolicies, SPIFFE, delivery, gateway, `apps-login` `oauth2-proxy` with dark zero-JS `error.html` and loop-free `Exact /` redirect, MCP ingress, snapshots).
- `vcluster-values/`: canonical vCluster OSS values overlay renderer pinned by exact digests (`pins/vcluster-ring-defaults.yaml`) with `telemetry.enabled: false`; `WS1d`'s `ApplicationSet` `templatePatch` is tested for exact YAML equivalence against it so the two never drift.
- `adapter/`: isolated W1/NW-1 binding-adapter runtime chart (`reference-pg`, `schema-pg`, `schema-pg-rds`, `gateway`).
- `scheduler/`: dedicated non-stream scheduler runtime chart with SPIFFE SVID and strict egress isolation.
- `terminal-workbench/`: per-Stream multi-person isolated Terminal Broker, warm-pool Kata session pods, narrow namespace RBAC, and fail-closed NetworkPolicies.
- `pins/` and `tests/`: pinned vCluster OSS release defaults/compliance metadata (`vcluster-ring-defaults.yaml`) and offline chart render test suites (`make check-tests`, `make check-helm`).

Every chart is universal (`W7`): no name of a particular installation, Factory, or Stream may appear anywhere under `charts/`.
