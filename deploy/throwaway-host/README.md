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
   - Pinned Cilium `1.20.5` CNI (`CiliumNetworkPolicy` CRD, agent + operator with `useDigest=true`, `#123`) so L7 DNS filtering and `cniEntity` API-server egress match a real installation without any no-Cilium fallback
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
   - Verifies Cilium (`ciliumnetworkpolicies.cilium.io` CRD and `daemonset/cilium`) is Ready (failing closed if absent — zero no-Cilium fallback, `#123`).
   - Packages and pushes the pinned `nexus_v2` `kernel/deploy` Helm chart, `charts/boundary`, and both pinned `vcluster` ring charts (`0.38.0` and `0.37.7`, SHA-256 verified against `deps.txt` `# archive-sha256:`) into `registry-sys/oci-registry` as CNCF OCI Helm chart artifacts via `deploy/throwaway-host/scripts/oci-push.py push-chart`, wiring their real OCI manifest digests into the rendered installation overlay (`#123`).
   - Renders a declarative **W2 multi-source Argo CD `Application/kernel`** (`deploy/throwaway-host/scripts/render-core.py`) matching `SPEC.md` §8.4:
     - **Source 0 (`ref: declaration`):** `https://forgejo.git-sys.svc.cluster.local:3000/<THROWAWAY_DECLARATION_REPO>.git` at `THROWAWAY_DECLARATION_REVISION` (default `main`). Forgejo is addressed on port `3000` (matching Forgejo's pod `containerPort: 3000`) so `charts/installation`'s `NetworkPolicy/workspace-controller-allow` natively opens post-DNAT TCP `3000` egress to `git-sys`.
     - **Source 1 (chart):** `oci://oci-registry.registry-sys.svc.cluster.local:5000/charts/nexus-kernel` pinned to the immutable OCI chart digest (`sha256:...`), layering `$declaration/kernel/enterprise.generated.yaml` (`ignoreMissingValueFiles: true`) **beneath** Layer-2 installation `valuesObject`.
   - Deploys `key-stand-in`, the single-node read-only pull-through proxy (`oci-pull-proxy` on NodePort `30500`), `Application/kernel` (`ws-core`), and `charts/installation` (`2x workspace-controller` in `ws-ctrl`).
   - Automatically configures the Forgejo declaration repository webhook (`http://workspace-controller.ws-ctrl.svc.cluster.local:8080/webhooks/git`, reading the live HMAC secret from `Secret/ws-ctrl/git-webhook-hmac` key `current`) and branch protection on `THROWAWAY_DECLARATION_REVISION` (`<statusContext>/check`, `<statusContext>/gate`, `block_on_outdated_branch: true`) via `deploy/throwaway-host/scripts/configure-forgejo-repo.py` whenever a Forgejo token file (`THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE` or `THROWAWAY_CONTROLLER_GIT_TOKEN_FILE`) is supplied.
   - Merging a declaration PR that updates `kernel/enterprise.generated.yaml` automatically reconciles `Application/kernel`, updates `checksum/input`, and rolls `nexus-core-node` without any imperative `helm upgrade`.

---

## Pinned `nexus_v2` Baseline (`4e0317d5`, Chart `0.2.12`)

`deploy/throwaway-host/kernel-values.yaml` and `fixtures/kernel-contract/kernel-pin.json` pin `nexus_v2` commit `4e0317d54b25ed3db56f7dfbdfe918d3bb7e5358` (PR `#286`, chart `0.2.12`, multi-arch image index `sha256:04773737f7f70aa6cbd54da178e6d78bace98c937ec6991e77b6ab28094989cb`):

- **Layer-2 defence-in-depth pins:** `input: ""`, `imagePullPolicy: IfNotPresent`, `shutdown`, `serviceAccount: nexus-kernel` (dedicated non-`default` ServiceAccount for `forge.oidc`), `forge.oidc.{clientId, scope, tokenEndpoint}` (`secrets.forgeToken: ""` retired per `#162` / `U24`), `nodeSelector: {}`, `tolerations: []`, `affinity: {}`, `topologySpreadConstraints: []`, `edgeKeys.otherOrigin: false`, `modules.configMaps: []` (populated deterministically via `THROWAWAY_MODULES_DIR` and projected read-only at `/var/run/nexus/modules`, `#258`), `secrets.viewsKey: ""` (optional; set to `kern-views-key` when `THROWAWAY_ENABLE_VIEWS_KEY=1`), `forge.declarations`, `declarations.publish` (`authority/blobs`, `betrieb/authority`, `786423`), and `declarations.gate` carrying D21 + W2 + W1 file classes plus both `code` and `authority` rules.
- **Layer-1 separation:** `kernel-values.yaml` deliberately omits `streams`, `declarations.authority`, and `declarations.calls` so Layer 2 never overwrites `$declaration/kernel/enterprise.generated.yaml`.
- **Operator `installationCalls`:** Grants E2E acceptance operator rights (`checkpoint`, `checkpoint-proof`, `archive`, `budget`, `budgets`, `mode`, `set-mode`, `stream-open`, `flows`, `holds`, `signals`, plus per-capability `project`/`fold`/`records`/`release-history` and `c-<capability>` standing budget tasks when `THROWAWAY_OPERATOR_CAPABILITIES` is set).
- **W1 `egress.adapters` sole writer (`SPEC.md` §8.5):** `kernel-values.yaml` defaults to `egress.adapters: []` (matching `installation-kernel.yaml` `core.adapters.declared: []`); when `THROWAWAY_ADAPTERS` is supplied (e.g. `bestand-adapter:8443`), `render-core.py` writes the exact matching `{name, port}` set into both `Application/kernel` `valuesObject` `egress.adapters` and the rendered `installation.core.adapters.declared` overlay.

---

## Prerequisites & Pushing Images

0. **Host Kubernetes prerequisites (k3s + Cilium `1.20.5`, `#123`):**
   - Start k3s with Flannel and the embedded `kube-router` network-policy controller disabled (`--flannel-backend=none --disable-network-policy`, keeping `kube-proxy`); `up.sh` refuses a node running Flannel because `kube-router` ignores `CiliumNetworkPolicy` and drops Cilium-only DNS and `kube-apiserver` traffic.
   - Configure `/etc/rancher/k3s/registries.yaml` on the node to mirror `oci-registry.registry-sys.svc.cluster.local:5000` to `http://localhost:30500` (the throwaway pull-through proxy) so containerd resolves mirrored ring and adapter images under `installation.registry.url`.
   - When running k3s inside a privileged container (e.g. `rancher/k3s:v1.35.10-k3s1`), run `mount --make-rshared /` inside the container before `make throwaway-base-up` (required for Cilium's `mount-bpf-fs` and `/var/run/netns` mounts; must be repeated after container restarts; not needed on VM hosts).
1. Bring up the base stack with the target trust domain (required first on a fresh host so Cilium `1.20.5`, Forgejo, Keycloak, and the in-cluster OCI registry exist before pushing images and creating the declaration repository; switching `THROWAWAY_TRUST_DOMAIN` on an existing host requires `THROWAWAY_TEARDOWN_BASE=1 make throwaway-acceptance-down` or `make throwaway-base-down` first because SPIRE Server persists its trust domain):
   ```sh
   export KUBECONFIG=/path/to/throwaway-host.kubeconfig
   # Default trust domain (`throwaway.example.invalid`), or pass THROWAWAY_TRUST_DOMAIN=harbor.example:
   make throwaway-base-up
   ```
2. Push the pinned `nexus_v2@4e0317d5` (`0.2.12-4e0317d`) kernel archive and package `workspace-controller` and `key-stand-in` into the in-cluster registry:
   ```sh
   COMMIT=$(python3 -c 'import json; print(json.load(open("fixtures/kernel-contract/kernel-pin.json"))["commit"])')
   IMG_DIGEST=$(python3 -c 'import json; print(json.load(open("fixtures/kernel-contract/kernel-pin.json"))["binaries"]["image_manifest_digest"])')
   KERNEL_TAR="${KERNEL_IMAGE_DIR:-/opt/nexus-kernel-image/${COMMIT}}/kernel.tar"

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
3. Create the target Keycloak realm (`THROWAWAY_REALM`) and Forgejo declarations repository (`THROWAWAY_DECLARATION_REPO`, with an initial commit on `main`) in Keycloak and Forgejo, and provision the zero-PAT `K6` OIDC binding (`#162`, `U24`, `docs/git-auth-selection.md`):
   - In Keycloak (`THROWAWAY_REALM`), register a `federated-jwt` client matching `THROWAWAY_KERNEL_OIDC_CLIENT_ID` (default `nexus-kernel`) with `fullScopeAllowed: false`, `defaultClientScopes: ["basic"]`, bound to the host `kubernetes` IdP with `sub: system:serviceaccount:ws-core:<THROWAWAY_KERNEL_SERVICE_ACCOUNT>` (default `system:serviceaccount:ws-core:nexus-kernel`).
   - In Forgejo, create a dedicated read-only technical collaborator on `<THROWAWAY_DECLARATION_REPO>` (zero static PAT) and register its `AuthorizedIntegration`:
     ```sh
     forgejo admin user create-authorized-integration \
       --username <kernel-user> --name nexus-kernel-k6-oidc \
       --issuer "https://keycloak.id-sys.svc.cluster.local:8443/realms/${THROWAWAY_REALM:-throwaway}" \
       --claim-eq "azp=${THROWAWAY_KERNEL_OIDC_CLIENT_ID:-nexus-kernel}" \
       --scope read:repository,read:issue \
       --repo "${THROWAWAY_DECLARATION_REPO:-throwaway/declarations}"
     ```
   - Map the printed `aud = u:<uid>:<uuid>` via an `oidc-audience-mapper` onto an optional Keycloak client scope (e.g. `forgejo-kernel-api`) assigned to `nexus-kernel`, and pass `THROWAWAY_KERNEL_OIDC_SCOPE=forgejo-kernel-api` when running `core-up.sh` / `acceptance-up.sh`. Unless that audience mapper is attached as a default scope on the client, leaving `THROWAWAY_KERNEL_OIDC_SCOPE=""` omits the Forgejo audience claim and causes `K6` code Gates to fail closed with `facts-invalid`.
   - Note: full in-cluster throwaway-host execution of this `K6` OIDC path (`core-up.sh` -> Argo CD `Chart 0.2.12` -> kubelet-projected `/var/run/nexus/forge-oidc/token` -> host Keycloak `kubernetes` IdP, which depends on `U5` token-reuse duration -> live `probe_u24_live`) remains *(unverified)* (`SPEC.md` §14.1); container + handed-over `kernel-node` binary proof is verified via `make verify-git-jwt-live`.
4. Provide a separate Forgejo repository-admin token file via `THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE` (distinct from `THROWAWAY_CONTROLLER_GIT_TOKEN_FILE` so the controller identity is never a repo admin) so `core-up.sh` / `acceptance-up.sh` automatically registers the controller webhook (`http://workspace-controller.ws-ctrl.svc.cluster.local:8080/webhooks/git`, events `pull_request`, `pull_request_review`, `pull_request_approved`, `pull_request_rejected`, `pull_request_sync`, `push`) and branch protection on `main` (`apply_to_admins: true`, `enable_push: false`, `enable_status_check: true`, `status_check_contexts: ["workspace/check", "workspace/gate"]`, `block_on_outdated_branch: true`, `block_on_official_review_requests: false`). If `THROWAWAY_CONFIGURE_FORGEJO_HOOKS=0` was used or no admin token file was passed at bring-up (which prints a warning and skips step `[8/8]`), configure them idempotently afterwards with:
   ```sh
   kubectl -n git-sys get configmap git-ca -o jsonpath='{.data.ca\.pem}' > /tmp/git-ca.pem
   (umask 077 && kubectl -n ws-ctrl get secret git-webhook-hmac -o jsonpath='{.data.current}' | base64 -d > /tmp/webhook-hmac)
   kubectl -n git-sys port-forward svc/forgejo 13000:3000 >/dev/null 2>&1 &
   PF_PID=$!
   python3 deploy/throwaway-host/scripts/configure-forgejo-repo.py \
     --repo "${THROWAWAY_DECLARATION_REPO:-throwaway/declarations}" \
     --branch "${THROWAWAY_DECLARATION_REVISION:-main}" \
     --webhook-url "http://workspace-controller.ws-ctrl.svc.cluster.local:8080/webhooks/git" \
     --webhook-secret-file /tmp/webhook-hmac \
     --token-file /path/to/forgejo-admin.token \
     --status-context "${THROWAWAY_GIT_STATUS_CONTEXT:-workspace}" \
     --connect-host 127.0.0.1 --connect-port 13000 \
     --sni-host forgejo.git-sys.svc.cluster.local \
     --host-header forgejo.git-sys.svc.cluster.local:3000 \
     --ca-file /tmp/git-ca.pem
   kill "$PF_PID" 2>/dev/null || true
   rm -f /tmp/webhook-hmac /tmp/git-ca.pem
   ```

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
THROWAWAY_GATE_RULES_FILE=/path/to/build/gate.json \
THROWAWAY_KERNEL_OIDC_SCOPE=forgejo-kernel-api \
THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE=/path/to/forgejo-admin.token \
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
| `BOUNDARY_CHART_DIGEST` | *(packaged & pushed automatically)* | Pre-pushed `sha256:...` OCI manifest digest of `charts/boundary` in `oci-registry` (packaged from `charts/boundary` when omitted, `#123`) |
| `VCLUSTER_CHART_DIGEST` / `VCLUSTER_RING1_CHART_DIGEST` | *(pulled, SHA-256 verified against `deps.txt`, and pushed automatically)* | Pre-pushed `sha256:...` OCI manifest digests of `charts/vcluster` ring 0 (`0.38.0`) and ring 1 (`0.37.7`) in `oci-registry` (`VCLUSTER_CHART_TGZ` / `VCLUSTER_RING1_CHART_TGZ` accept local `.tgz` paths for offline hosts, `#123`) |
| `THROWAWAY_CILIUM_CHART_TGZ` | *(pulled from `oci://quay.io/cilium/charts/cilium:1.20.5`)* | Optional local Cilium `1.20.5` chart archive path for air-gapped base bring-up (`#123`) |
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
| `THROWAWAY_GATE_RULES_FILE` | `""` | Optional JSON/YAML additions file (`{rules, required, names, nullable?, classes}` or `build/gate.json` / `gate/regel.json`) merging enterprise Gate additions (`enterprise-freigabe`, capability `classes`) into `declarations.gate` and recomputing canonical `declarations.gate.digest` (refuses any rule name already in the installation bundle, any class below D21/W2/W1 floors, fact type conflicts, and built-in nullable weakening; on AWS `nexus_iac`, merge the same additions into `spec.core.gate` in the installation manifest) |
| `THROWAWAY_GATE_CLASSES_JSON` | `""` | Optional JSON object adding extra `declarations.gate.rules.classes` (e.g. `{"vertragsfrist":2,"leistungsanfrage":2}`; cannot weaken D21/W2/W1 floors; on AWS `nexus_iac`, set under `spec.core.gate` in the installation manifest) |
| `THROWAWAY_EXTRA_KEYS_FILE` | `""` | Optional comma-separated JSON/YAML file path(s) holding `rule-release` Ed25519 public keys (e.g. `herkunft/trust-binding.json`, `e2e/stage3/trust-key.json`) merged into `declarations.keys.list` and `ws-ctrl/nexus-cell-key-list` with recomputed canonical `declarations.keys.digest` (strictly limited to `kinds: ["rule-release"]`; preserves optional `until` and `revokedAfter` KRL cutoff; refuses duplicates, `example-*` IDs, `null` timestamps, `until <= from`, `revokedAfter < from`, and non-`rule-release` kinds) |
| `THROWAWAY_MODULES_DIR` | `""` | Optional directory of compiled `wasm-core/1` `.wasm` module binaries (`^[a-z0-9][a-z0-9._-]*\.wasm$`, `<= 128` bytes basename, valid `\0asm` header, no symlinks/subdirectories); packaged into deterministic `<= 700 KiB` ConfigMaps applied via `--server-side` in `ws-core`, wired into Layer-2 `modules.configMaps` (projected read-only at `/var/run/nexus/modules`, chart `0.2.3`), and pruned after rollout |
| `THROWAWAY_WITH_SNAPSHOTS` | `1` (`acceptance-up`), `0` (`core-up`) | Install `deploy/throwaway-snapshots` and wire `csi-hostpath-retain` / `csi-hostpath-snapclass` (Property 14) |
| `THROWAWAY_WITH_GATEWAY` | `1` (`acceptance-up`) | Install `deploy/throwaway-gateway` (`agentgateway` `v1.7.0` + `ratelimit` + Valkey) |
| `THROWAWAY_STORAGE_CLASS` | `local-path-retain` (or `csi-hostpath-retain` with snapshots) | Control-plane PVC `StorageClass` |
| `THROWAWAY_SNAPSHOT_CLASS` | `""` (or `csi-hostpath-snapclass` with snapshots) | `VolumeSnapshotClass` for Stream backup/restore (Property 14) |
| `THROWAWAY_ENABLE_VIEWS_KEY` | `0` | Generate ephemeral `ws-core/kern-views-key` Secret (key `key`, 64-char hex) and wire `secrets.viewsKey` |
| `THROWAWAY_KERNEL_SERVICE_ACCOUNT` | `nexus-kernel` | Dedicated non-`default` ServiceAccount in `ws-core` (`automountServiceAccountToken: false`) used by `nexus-kernel` `K6` projected `forge-oidc` JWT exchange (`#162`, `U24`) |
| `THROWAWAY_KERNEL_OIDC_CLIENT_ID` | `nexus-kernel` | Keycloak `federated-jwt` OIDC client ID bound to `forge.oidc.clientId` and pinned on the Forgejo `AuthorizedIntegration` (`--claim-eq azp=<client-id> --scope read:repository,read:issue --repo <declaration-repo>`) |
| `THROWAWAY_KERNEL_OIDC_SCOPE` | `""` *(set e.g. `forgejo-kernel-api` when Forgejo `aud` is on an optional Keycloak scope)* | OAuth2 scope requested by kernel `K6` `forge.oidc.scope` to obtain the Forgejo `AuthorizedIntegration` single-value `aud` (`forge.oidc.tokenEndpoint` is pinned to `""` in Layer 2 so Chart `0.2.12` always derives `<installation.issuer>/protocol/openid-connect/token`); refuses `kc-admin-api` and `realm-management` |
| `THROWAWAY_CONTROLLER_GIT_TOKEN_FILE` | `""` | Optional fallback file containing Forgejo API token for `ws-ctrl/git-api-token` (mutually exclusive with `THROWAWAY_CONTROLLER_OIDC_SCOPE`; omit when using native Forgejo `AuthorizedIntegration`) |
| `THROWAWAY_CONTROLLER_OIDC_SCOPE` | `""` | Optional OAuth2 scope (e.g. `forgejo-api`) for `workspace-controller` RFC 7523 Git API Bearer JWT exchange (`U24`; refuses `kc-admin-api` and `realm-management`) |
| `THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE` | `""` | Separate Forgejo repo-admin token file (never falls back to `THROWAWAY_CONTROLLER_GIT_TOKEN_FILE`) used by `core-up.sh` to recreate the repository webhook and `apply_to_admins: true` branch protection on `THROWAWAY_DECLARATION_REVISION`; omitted prints a loud warning and skips step `[8/8]` unless `THROWAWAY_CONFIGURE_FORGEJO_HOOKS=1` |
| `THROWAWAY_CONFIGURE_FORGEJO_HOOKS` | `auto` (`1` when `THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE` is provided and preflight enabled) | Set `0` to skip automatic Forgejo webhook and branch-protection setup in `core-up.sh`, or `1` to fail closed if `THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE` is unset |
| `THROWAWAY_GIT_STATUS_CONTEXT` | `workspace` | Commit status context prefix enforced in Forgejo branch protection (`<context>/check`, `<context>/gate`) |
| `THROWAWAY_EXTRA_STATUS_CONTEXTS` | `""` | Optional comma-separated additional required commit status contexts added to Forgejo branch protection (e.g. `bind/drift`) |
| `THROWAWAY_ARGOCD_GIT_TOKEN_FILE` | *(falls back to `THROWAWAY_CONTROLLER_GIT_TOKEN_FILE`)* | Optional Forgejo token file for private declaration repos (`argocd-sys/repo-declarations` Secret) |
| `THROWAWAY_ARGOCD_GIT_USERNAME` | `git` | Username paired with `THROWAWAY_ARGOCD_GIT_TOKEN_FILE` for Argo CD repository credentials |
| `THROWAWAY_VALUES_OBJECT_OUT` | `""` | Export exact Layer-2 `valuesObject` YAML (strict double-quoted YAML compatible with `decl`) outside the declaration repo for `bind` check 9 & E2E Property 6 |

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
