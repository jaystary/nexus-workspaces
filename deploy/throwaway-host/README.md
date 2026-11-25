# Throwaway-Host Stack (`deploy/throwaway-host/`)

<!-- Feature: WS-INST-3, WS-INST-4, WS9, WS2c, WS-ENT-2 -->

Declarative, single-node Kubernetes throwaway host for both:

- **Standalone workspace installations (`usesKernel: false`, `installation.core` omitted):** `make throwaway-base-up` brings up the base stack alone with zero kernel dependency (`docs/walkthrough.md` Part 2).
- **Full kernel-integrated E2E acceptance (`usesKernel: true`, default `throwaway` or parameterized `harbor` coordinates):** Once the base stack's Forgejo declaration repository, Keycloak realm, and pushed OCI images are ready (see *Prerequisites & Pushing Images* below), `make throwaway-acceptance-up` brings up or reconciles all four layers in one reproducible, idempotent run without manual side steps.

Zero TLS private keys, passwords, Forgejo tokens, host IPv4 addresses, or real installation names are committed to Git. All credentials, CA bundles, webhook HMAC keys, optional views encryption keys, and `key-stand-in` signing key lists are generated ephemerally at apply time inside cluster Secrets and ConfigMaps.

---

## Architecture & Four-Layer Bring-Up Order

`make throwaway-acceptance-up` (`deploy/throwaway-host/scripts/acceptance-up.sh`) executes the four layers in exact dependency order:

1. **Base composition (`deploy/throwaway-host/scripts/up.sh`):**
   - `StorageClass/local-path-retain` (`rancher.io/local-path`, `Retain`, `WaitForFirstConsumer`)
   - In-cluster TLS OCI Distribution v2 registry (`registry-sys/oci-registry:5000`, `registry-sys/registry-ca`)
   - PostgreSQL TLS `verify-full` (`db-sys/postgres:5432`, isolated `forgejo`, `keycloak`, and `kern` databases with `kern_owner` / `kern_node`)
   - SPIRE Server + Controller Manager + Agent + `CSIDriver/csi.spiffe.io` (`spire-sys`, trust domain parameterized via `THROWAWAY_TRUST_DOMAIN`)
   - Forgejo `17.0.1` (`git-sys/forgejo`), Keycloak `26.8.2` (`id-sys/keycloak`), Argo CD `v3.6.1` (`argocd-sys`), Prometheus + `kube-state-metrics` (`obs-sys`)
2. **CSI snapshots add-on (`deploy/throwaway-snapshots/scripts/up.sh`, E2E Property 14):**
   - Snapshot-capable `hostpath.csi.k8s.io` driver (`snapshot-sys`), `StorageClass/csi-hostpath-retain` (`Retain`), and `VolumeSnapshotClass/csi-hostpath-snapclass` (`Delete`).
   - Enabled by default in `make throwaway-acceptance-up` (`THROWAWAY_WITH_SNAPSHOTS=1`); also opt-in during standalone `core-up.sh` via `THROWAWAY_WITH_SNAPSHOTS=1`.
3. **Core Gateway add-on (`deploy/throwaway-gateway/scripts/up.sh`):**
   - `agentgateway` `v1.7.0`, `envoyproxy/ratelimit` + Valkey, read-only mock LLM echo backend, and SPIFFE-only `model-gateway` / `model-gateway-internal` Gateways in `ws-core` wired to `THROWAWAY_TRUST_DOMAIN` and `THROWAWAY_KERNEL_PATH`.
4. **Core & Controller (`deploy/throwaway-host/scripts/core-up.sh`):**
   - Packages and pushes the pinned `nexus_v2` `kernel/deploy` Helm chart (`0.2.0`, commit `60f28c5c`, `fixtures/kernel-contract/kernel-pin.json`) into `registry-sys/oci-registry` as a CNCF OCI Helm chart artifact via `deploy/throwaway-host/scripts/oci-push.py push-chart`.
   - Renders a declarative **W2 multi-source Argo CD `Application/kernel`** (`deploy/throwaway-host/scripts/render-core.py`) matching `SPEC.md` §8.4:
     - **Source 0 (`ref: declaration`):** `https://forgejo.git-sys.svc.cluster.local:443/<THROWAWAY_DECLARATION_REPO>.git` at `THROWAWAY_DECLARATION_REVISION` (default `main`).
     - **Source 1 (chart):** `oci://oci-registry.registry-sys.svc.cluster.local:5000/charts/nexus-kernel` pinned to the immutable OCI chart digest (`sha256:...`), layering `$declaration/kernel/enterprise.generated.yaml` (`ignoreMissingValueFiles: true`) **beneath** Layer-2 installation `valuesObject`.
   - Deploys `key-stand-in`, the single-node read-only pull-through proxy (`oci-pull-proxy` on NodePort `30500`), `Application/kernel` (`ws-core`), and `charts/installation` (`2x workspace-controller` in `ws-ctrl`).
   - Merging a declaration PR that updates `kernel/enterprise.generated.yaml` automatically reconciles `Application/kernel`, updates `checksum/input`, and rolls `nexus-core-node` without any imperative `helm upgrade`.

---

## Pinned `nexus_v2` Baseline (`60f28c5c`, Chart `0.2.0`)

`deploy/throwaway-host/kernel-values.yaml` and `fixtures/kernel-contract/kernel-pin.json` pin `nexus_v2` commit `60f28c5c4b04dd9a89e27edf3c68471c289cec51` (PR `#219`, chart `0.2.0`, image tag `0.2.0-60f28c5`, multi-arch image index `sha256:c22e2b918bfffa9f087630df6f3c4c1cb92ca2a355ec7524b3a33205fab2b8f2`):

- **Layer-2 defence-in-depth pins:** `input: ""`, `imagePullPolicy: IfNotPresent`, `shutdown`, `serviceAccount: ""`, `edgeKeys.otherOrigin: false`, `secrets.viewsKey: ""` (optional; set to `kern-views-key` when `THROWAWAY_ENABLE_VIEWS_KEY=1`), `forge.declarations`, `declarations.publish` (`authority/blobs`, `betrieb/authority`, `786423`), and `declarations.gate` carrying D21 + W2 + W1 file classes plus both `code` and `authority` rules.
- **Layer-1 separation:** `kernel-values.yaml` deliberately omits `streams`, `declarations.authority`, and `declarations.calls` so Layer 2 never overwrites `$declaration/kernel/enterprise.generated.yaml`.
- **Operator `installationCalls`:** Grants E2E acceptance operator rights (`checkpoint`, `checkpoint-proof`, `archive`, `budget`, `budgets`, `mode`, `set-mode`, `stream-open`, `flows`, `holds`, `signals`, plus per-capability `project`/`fold`/`records`/`release-history` and `c-<capability>` standing budget tasks when `THROWAWAY_OPERATOR_CAPABILITIES` is set).
- **W1 `egress.adapters` sole writer (`SPEC.md` §8.5):** `kernel-values.yaml` defaults to `egress.adapters: []` (matching `installation-kernel.yaml` `core.adapters.declared: []`); when `THROWAWAY_ADAPTERS` is supplied (e.g. `bestand-adapter:8443`), `render-core.py` writes the exact matching `{name, port}` set into both `Application/kernel` `valuesObject` `egress.adapters` and the rendered `installation.core.adapters.declared` overlay.

---

## Prerequisites & Pushing Images

1. Bring up the base stack with the target trust domain (required first on a fresh host so Forgejo, Keycloak, and the in-cluster OCI registry exist before pushing images and creating the declaration repository; switching `THROWAWAY_TRUST_DOMAIN` on an existing host requires `THROWAWAY_TEARDOWN_BASE=1 make throwaway-acceptance-down` or `make throwaway-base-down` first because SPIRE Server persists its trust domain):
   ```sh
   export KUBECONFIG=/path/to/throwaway-host.kubeconfig
   # Default trust domain (`throwaway.example.invalid`), or pass THROWAWAY_TRUST_DOMAIN=harbor.example:
   make throwaway-base-up
   ```
2. Push the pinned `nexus_v2@60f28c5c` (`0.2.0-60f28c5`) kernel archive and package `workspace-controller` and `key-stand-in` into the in-cluster registry:
   ```sh
   COMMIT=$(python3 -c 'import json; print(json.load(open("fixtures/kernel-contract/kernel-pin.json"))["commit"])')
   IMG_DIGEST=$(python3 -c 'import json; print(json.load(open("fixtures/kernel-contract/kernel-pin.json"))["binaries"]["image_manifest_digest"])')
   KERNEL_TAR="/opt/nexus-kernel-image/${COMMIT}/kernel.tar"

   kubectl -n registry-sys get configmap registry-ca -o jsonpath='{.data.ca\.pem}' > /tmp/reg-ca.pem
   kubectl -n registry-sys port-forward svc/oci-registry 15000:5000 >/dev/null 2>&1 &
   PF_PID=$!

   python3 deploy/throwaway-host/scripts/oci-push.py --ca-file /tmp/reg-ca.pem push-archive \
     --archive "$KERNEL_TAR" \
     --repo nexus/kernel-node --tag "${COMMIT:0:8}" \
     --expected-digest "$IMG_DIGEST"

   CTRL_DIGEST=$(python3 deploy/throwaway-host/scripts/oci-push.py --ca-file /tmp/reg-ca.pem package-binary \
     --base-archive "$KERNEL_TAR" \
     --binary controller/target/release/workspace-controller \
     --dest /usr/local/bin/workspace-controller --cmd serve \
     --repo nexus/workspace-controller --tag 0.1.0)

   SIGNER_DIGEST=$(python3 deploy/throwaway-host/scripts/oci-push.py --ca-file /tmp/reg-ca.pem package-binary \
     --base-archive "$KERNEL_TAR" \
     --binary /path/to/key-stand-in \
     --dest /usr/local/bin/key-stand-in \
     --repo nexus/key-stand-in --tag "${COMMIT:0:8}")

   kill "$PF_PID" 2>/dev/null || true
   ```
3. Create the target Keycloak realm (`THROWAWAY_REALM`) and Forgejo declarations repository (`THROWAWAY_DECLARATION_REPO`, with an initial commit on `main`) in Keycloak and Forgejo.

---

## Reproducible Bring-Up: Default `throwaway` vs `harbor` E2E Acceptance

### Default `throwaway` Coordinates

```sh
KERNEL_CHART_DIR=/path/to/nexus_v2/kernel/deploy \
CONTROLLER_IMAGE_DIGEST="$CTRL_DIGEST" \
KEY_STAND_IN_DIGEST="$SIGNER_DIGEST" \
  make throwaway-acceptance-up
```

### Parameterized `harbor` E2E Stages 1–4 Coordinates

All `harbor` coordinates flow through environment variables without editing any committed YAML file:

```sh
THROWAWAY_FACTORY=harbor \
THROWAWAY_INSTALLATION_NAME=harbor-host \
THROWAWAY_TRUST_DOMAIN=harbor.example \
THROWAWAY_LABEL_PREFIX=workspaces.harbor.example \
THROWAWAY_ENTRY_DOMAIN=streams.harbor.example \
THROWAWAY_REALM=harbor \
THROWAWAY_DECLARATION_REPO=harbor/declarations \
THROWAWAY_DATA_CLASSES=public,normal,vertraulich,streng-vertraulich,besonders \
THROWAWAY_OPERATOR_SUBJECT=operator \
THROWAWAY_OPERATOR_CAPABILITIES=vertragsfrist,leistungsanfrage \
THROWAWAY_ADAPTERS=bestand-adapter:8443 \
THROWAWAY_WITH_SNAPSHOTS=1 \
THROWAWAY_WITH_GATEWAY=1 \
THROWAWAY_ENABLE_VIEWS_KEY=1 \
THROWAWAY_VALUES_OBJECT_OUT=/tmp/harbor-kernel-values-object.yaml \
KERNEL_CHART_DIR=/path/to/nexus_v2/kernel/deploy \
CONTROLLER_IMAGE_DIGEST="$CTRL_DIGEST" \
KEY_STAND_IN_DIGEST="$SIGNER_DIGEST" \
  make throwaway-acceptance-up
```

### Parameter Reference

| Variable | Default | Purpose |
|---|---|---|
| `KERNEL_CHART_DIR` | *(required unless `KERNEL_CHART_DIGEST` set)* | Local path to `nexus_v2/kernel/deploy` (`Chart.yaml`); packaged and pushed to in-cluster OCI registry |
| `KERNEL_CHART_DIGEST` | *(computed from `push-chart`)* | Pre-pushed `sha256:...` digest of `charts/nexus-kernel` in `oci-registry` (verified before upload if `KERNEL_CHART_DIR` is also set) |
| `ADAPTER_CHART_DIGEST` | *(packaged & pushed when `THROWAWAY_ADAPTERS` set)* | Pre-pushed `sha256:...` digest of `charts/adapter` in `oci-registry` (packaged automatically from `charts/adapter` when `THROWAWAY_ADAPTERS` is non-empty) |
| `CONTROLLER_IMAGE_DIGEST` | *(required)* | `sha256:...` digest of `nexus/workspace-controller` in `oci-registry` |
| `KEY_STAND_IN_DIGEST` | *(required)* | `sha256:...` digest of `nexus/key-stand-in` in `oci-registry` |
| `THROWAWAY_FACTORY` | `throwaway` | Installation Factory DNS label (`<= 30` chars, e.g. `harbor`) |
| `THROWAWAY_INSTALLATION_NAME` | `throwaway-host` | Installation name in `installation.yaml` (e.g. `harbor-host`) |
| `THROWAWAY_TRUST_DOMAIN` | `throwaway.example.invalid` | SPIRE trust domain (propagated across SPIRE, gateway, kernel, controller; changing it requires base teardown first) |
| `THROWAWAY_KERNEL_PATH` | `core/kernel` | SPIFFE workload path segment for the kernel (propagated across SPIRE, gateway, kernel, controller) |
| `THROWAWAY_LABEL_PREFIX` | `ws.<trustDomain>` | Host Kubernetes label prefix (e.g. `workspaces.harbor.example`) |
| `THROWAWAY_ENTRY_DOMAIN` | `streams.<trustDomain>` | Stream entry wildcard domain (`<= 214` chars) |
| `THROWAWAY_REALM` | `<THROWAWAY_FACTORY>` | Keycloak OIDC realm name |
| `THROWAWAY_DECLARATION_REPO` | `<THROWAWAY_FACTORY>/declarations` | Forgejo declaration repo `<owner>/<name>` synced by `Application/kernel` |
| `THROWAWAY_DECLARATION_REVISION` | `main` | Branch/revision synced by `Application/kernel` Source 0 |
| `THROWAWAY_DATA_CLASSES` | *(keep template defaults)* | Comma-separated ordered DNS-label data classes (e.g. `public,normal,vertraulich,streng-vertraulich,besonders`) |
| `THROWAWAY_OPERATOR_SUBJECT` | `operator` | OIDC subject granted acceptance operator `installationCalls` |
| `THROWAWAY_OPERATOR_CAPABILITIES` | `""` | Comma-separated enterprise capabilities granting operator read (`project`/`fold`/`records`/`release-history`) and `c-<cap>` budget tasks |
| `THROWAWAY_OPERATOR_TASKS` | `""` | Additional comma-separated budget tasks granted to operator `budget`/`budgets` |
| `THROWAWAY_ADAPTERS` | `""` | Comma-separated `<name>:<port>` W1 binding adapters written consistently to `egress.adapters` and `core.adapters.declared` |
| `THROWAWAY_ADAPTER_SPIFFE_HELPER_IMAGE` | *(mirrored under `registry.url`)* | Optional override for `core.adapters.spiffeHelperImage` (must match `installation.registry.url` authority and non-zero `@sha256:`) |
| `THROWAWAY_GATE_CLASSES_JSON` | `""` | Optional JSON object adding extra `declarations.gate.rules.classes` (cannot weaken D21/W2/W1 floors) |
| `THROWAWAY_WITH_SNAPSHOTS` | `1` (`acceptance-up`), `0` (`core-up`) | Install `deploy/throwaway-snapshots` and wire `csi-hostpath-retain` / `csi-hostpath-snapclass` (Property 14) |
| `THROWAWAY_WITH_GATEWAY` | `1` (`acceptance-up`) | Install `deploy/throwaway-gateway` (`agentgateway` `v1.7.0` + `ratelimit` + Valkey) |
| `THROWAWAY_STORAGE_CLASS` | `local-path-retain` (or `csi-hostpath-retain` with snapshots) | Control-plane PVC `StorageClass` |
| `THROWAWAY_SNAPSHOT_CLASS` | `""` (or `csi-hostpath-snapclass` with snapshots) | `VolumeSnapshotClass` for Stream backup/restore (Property 14) |
| `THROWAWAY_ENABLE_VIEWS_KEY` | `0` | Generate ephemeral `ws-core/kern-views-key` Secret (key `key`, 64-char hex) and wire `secrets.viewsKey` |
| `THROWAWAY_FORGE_TOKEN_FILE` | `""` | Optional file containing Forgejo API token for `ws-core/forge-token` (`secrets.forgeToken`) |
| `THROWAWAY_CONTROLLER_GIT_TOKEN_FILE` | `""` | Optional file containing Forgejo API token for `ws-ctrl/git-api-token` |
| `THROWAWAY_ARGOCD_GIT_TOKEN_FILE` | *(falls back to `THROWAWAY_CONTROLLER_GIT_TOKEN_FILE`)* | Optional Forgejo token file for private declaration repos (`argocd-sys/repo-declarations` Secret) |
| `THROWAWAY_ARGOCD_GIT_USERNAME` | `git` | Username paired with `THROWAWAY_ARGOCD_GIT_TOKEN_FILE` for Argo CD repository credentials |
| `THROWAWAY_VALUES_OBJECT_OUT` | `""` | Export exact Layer-2 `valuesObject` YAML outside the declaration repo for `bind` check 9 & E2E Property 6 |

---

## E2E Property 6 (`checksum/input`) Verification

After `Application/kernel` reaches `Synced` + `Healthy` (including after merging a declaration PR that writes `kernel/enterprise.generated.yaml`), export `valuesObject` directly from the live `Application/kernel` (or read `THROWAWAY_VALUES_OBJECT_OUT`) and verify that rendering the pinned chart over the synced revision matches the running kernel pod's `checksum/input` annotation:

```sh
kubectl -n argocd-sys get application kernel -o jsonpath='{.status.sync.status} {.status.health.status} {.status.sync.revisions[0]}{"\n"}'
kubectl -n ws-core get pod -l app.kubernetes.io/name=nexus-kernel -o jsonpath='{range .items[*]}{.metadata.name}: {.metadata.annotations.checksum/input}{"\n"}{end}'
```

---

## Standalone Mode (`usesKernel: false`)

Standalone mode remains 100% first-class and independent of the kernel:

```sh
make throwaway-base-up
```

Follow `docs/walkthrough.md` Part 2 to deploy `charts/installation`, `charts/boundary`, and `vcluster 0.38.0` with `installation.core` omitted and `usesKernel: false`.

---

## Teardown

```sh
# Full four-layer teardown (gateway -> core -> snapshots -> base):
make throwaway-acceptance-down

# Keep throwaway-host-base running while wiping gateway, core, and snapshots:
THROWAWAY_TEARDOWN_BASE=0 make throwaway-acceptance-down

# Remove core + controller only (preserving base):
make throwaway-core-down

# Remove base stack (add THROWAWAY_DELETE_CRDS=1 to also delete CRDs):
make throwaway-base-down
```
