# Charts

Helm charts and value templates rendered declaratively from Git declarations (`SPEC.md` section 4.4):

- `installation/`: host-level objects (CEL admission policies, PriorityClasses, syncer APF, host AppProject, ApplicationSet).
- `boundary/`: per-Stream host boundary (namespace, ResourceQuotas, LimitRange, NetworkPolicies, SPIFFE, delivery, gateway, snapshots).
- `vcluster-values/`: canonical vCluster OSS values overlay renderer pinned by exact digests with `telemetry.enabled: false`; `WS1d`'s `ApplicationSet` `templatePatch` is tested for exact YAML equivalence against it so the two never drift.

Every chart is universal (`W7`): no name of a particular installation, Factory, or Stream may appear anywhere under `charts/`.
