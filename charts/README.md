# Charts

Helm charts and value templates rendered declaratively from Git declarations (`SPEC.md` section 4.4):

- `installation/`: host-level objects (CEL admission policies, PriorityClasses, syncer APF, host AppProject, ApplicationSet).
- `boundary/`: per-Stream host boundary (namespace, ResourceQuotas, LimitRange, NetworkPolicies, SPIFFE, delivery, gateway, snapshots).
- `vcluster-values/`: vCluster OSS value templates pinned by exact digests with `telemetry.enabled: false`.

Every chart is universal (`W7`): no name of a particular installation, Factory, or Stream may appear anywhere under `charts/`.
