# Throwaway-Host Base Composition & Workspace Operator Walk-Through

<!-- Feature: WS-INST-3 -->

This guide walks an operator step by step through:

1. **Base Composition Bring-Up:** Deploying the declarative, digest-pinned single-node throwaway-host base stack (`deploy/throwaway-host/`) onto a fresh Kubernetes host cluster (`k3s v1.35.10+k3s1`, 10 vCPU / 24 GiB RAM / 100 GiB disk, `local-path` storage, full `cluster-admin`).
2. **Standalone Workspace Path (`usesKernel: false`):** Installing `charts/installation`, `charts/boundary`, and open-source `vcluster 0.38.0` with real cluster-wide `ValidatingAdmissionPolicy` rules `A1`–`A8`, real APF `FlowSchema`, and real syncer `ClusterRole`s — with zero kernel dependency.
3. **Kernel-Integrated Path (`usesKernel: true`):** Connecting the running base composition to `nexus_v2`'s `kernel/deploy/` chart and `workspace-controller` (staged cleanly for `WS-INST-4`).

Every command below is generic and takes the target cluster exclusively from `KUBECONFIG`. Zero TLS keys, passwords, host IPs, or installation-specific names are committed to Git.

---

## Prerequisites

- **Target cluster:** Single-node Kubernetes `v1.35.x` cluster with `cluster-admin` credentials in `KUBECONFIG`, `local-path` StorageClass, `ValidatingAdmissionPolicy` (`admissionregistration.k8s.io/v1`), and APF (`flowcontrol.apiserver.k8s.io/v1`).
- **Operator CLI tools:**
  - `kubectl` (`v1.35.x`)
  - `helm` (`3.22.1`, pinned in `deps.txt`)
  - `openssl` (`3.x`, for ephemeral throwaway PKI generation at apply time)
  - `vcluster` (`0.38.0`, pinned in `deps.txt`, or `0.37.7` for ring 1, for Standalone Stream bring-up)
  - `python3` (`3.11+` with `PyYAML`, for offline checks and `admission_penetration.py`)

---

## Part 1: Single-Node Throwaway-Host Base Composition

### 1.1 Components & Default Coordinates

All container images in `deploy/throwaway-host/values.yaml` are pinned by exact version and immutable `@sha256:` OCI digest recorded in `deps.txt`. All secrets and TLS certificates are generated ephemerally at apply time by `deploy/throwaway-host/scripts/up.sh` and stored strictly inside cluster Secrets.

| Component | Namespace | Internal Endpoint | CA ConfigMap (`ca.pem` & `ca.crt`) | Notes |
|---|---|---|---|---|
| StorageClass | *(cluster)* | `local-path-retain` | — | `rancher.io/local-path`, `reclaimPolicy: Retain`, `WaitForFirstConsumer` |
| OCI Registry | `registry-sys` | `https://oci-registry.registry-sys.svc.cluster.local:5000` | `registry-sys/registry-ca` | OCI Distribution v2 (`registry:3.1.2`), PVC-backed |
| PostgreSQL | `db-sys` | `postgres.db-sys.svc.cluster.local:5432` | `db-sys/db-ca` | TLS `verify-full` enforced (`hostssl`); isolated DBs `forgejo`, `keycloak`, `kern` (`kern_owner` + `kern_node`) |
| SPIRE Stack | `spire-sys` | `spire-server.spire-sys.svc.cluster.local:8081` | `spire-sys/spire-bundle` (`bundle.crt`) | Server + Controller Manager (`ClusterSPIFFEID`), Agent (`k8s_psat`), `CSIDriver/csi.spiffe.io`; default trust domain `throwaway.example.invalid` |
| Forgejo | `git-sys` | `https://forgejo.git-sys.svc.cluster.local` (443 / 3000) | `git-sys/git-ca` | Rootless `17.0.1`, PostgreSQL `verify-full`, internal webhook allowlist `*.svc,*.svc.cluster.local,private`, OAuth2 `ACCESS_TOKEN_EXPIRATION_TIME=900` |
| Keycloak | `id-sys` | `https://keycloak.id-sys.svc.cluster.local:8443` | `id-sys/identity-ca` | `26.8.2` (`>= 26.6`), PostgreSQL `verify-full`, `-Xmx768m`, OIDC discovery, JWKS, RFC 7523 |
| Argo CD | `argocd-sys` | `http://argocd-server.argocd-sys.svc.cluster.local` | `argocd-sys/argocd-tls-certs-cm` | `v3.6.1`, single-replica lean footprint backed by BSD-3-Clause Valkey `8.1.11`, workspace `ClusterRole` rules |
| Prometheus + kube-state-metrics | `obs-sys` | `http://prometheus.obs-sys.svc.cluster.local:9090` | *(cluster-internal HTTP)* | Prometheus `v3.16.0` (6h / 512MB retention) + `kube-state-metrics v2.20.0` (`kube_pod_labels`, `kube_namespace_labels`), `/api/v1/query` compatible with `core.metricsQuery` |

Pinned upstream CRDs applied via server-side apply from `deploy/throwaway-host/crds/` (SHA-256 verified against `deploy/throwaway-host/crds-provenance.json`):
- SPIRE Controller Manager `v0.8.1` (`clusterspiffeids.spire.spiffe.io`, `clusterstaticentries.spire.spiffe.io`, `clusterfederatedtrustdomains.spire.spiffe.io`, `controllermanagerconfigs.spire.spiffe.io`)
- Argo CD `v3.6.1` (`applications.argoproj.io`, `applicationsets.argoproj.io`, `appprojects.argoproj.io`)
- Gateway API Experimental `v1.7.0` (`gatewayclasses`, `gateways`, `tlsroutes.gateway.networking.k8s.io`)
- Prometheus Operator `v0.95.2` (`prometheusrules.monitoring.coreos.com`)

### 1.2 Bring Up the Base Stack

```sh
export KUBECONFIG=/path/to/throwaway-host.kubeconfig
make throwaway-base-up
```

`make throwaway-base-up` is idempotent: re-running it preserves the existing throwaway CA and generated database passwords while reconciling CRDs and Helm resources.

Optional overrides via environment variables:
- `THROWAWAY_VALUES_FILE=/path/to/custom-values.yaml` (e.g., to override `trustDomain` or resource limits)
- `THROWAWAY_WAIT_TIMEOUT=300s`

### 1.3 Verify Every Base Service

Check overall pod readiness and host footprint (expected steady-state footprint ~1.9–3.0 GiB RAM on a 24 GiB host, leaving > 20 GiB for kernel, controller, and vClusters):

```sh
kubectl get pods -A
kubectl top node
kubectl top pods -A
```

Verify each core/Zentrale service endpoint:

1. **In-cluster OCI Registry (`200 OK` over verified TLS):**
   ```sh
   kubectl -n registry-sys run verify-reg --rm --attach --restart=Never \
     --image=docker.io/library/python:3.14.10-alpine3.24@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67 \
     --overrides='{"spec":{"volumes":[{"name":"ca","configMap":{"name":"registry-ca"}}],"containers":[{"name":"verify-reg","image":"docker.io/library/python:3.14.10-alpine3.24@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67","command":["python3","-c","import ssl,urllib.request; ctx=ssl.create_default_context(cafile=\"/ca/ca.pem\"); r=urllib.request.urlopen(\"https://oci-registry.registry-sys.svc.cluster.local:5000/v2/\",context=ctx); print(r.status, r.read().decode())"],"volumeMounts":[{"name":"ca","mountPath":"/ca","readOnly":true}]}]}}'
   ```

2. **PostgreSQL TLS `verify-full` & isolated roles (`kern_owner`, `kern_node`, `forgejo`, `keycloak`):**
   ```sh
   KERN_NODE_PW=$(kubectl -n db-sys get secret postgres-credentials -o jsonpath='{.data.KERN_NODE_PASSWORD}' | base64 -d)
   kubectl -n db-sys exec postgres-0 -- env PGPASSWORD="$KERN_NODE_PW" psql \
     "host=postgres.db-sys.svc.cluster.local port=5432 dbname=kern user=kern_node sslmode=verify-full sslrootcert=/db-ca/ca.pem" \
     -Atc "SELECT current_user, current_database(), has_schema_privilege('kern_node','kern','USAGE'), ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid();"
   ```

3. **SPIRE trust bundle & `CSIDriver/csi.spiffe.io`:**
   ```sh
   kubectl -n spire-sys get configmap spire-bundle -o jsonpath='{.data.bundle\.crt}' | openssl x509 -noout -subject -dates
   kubectl get csidriver csi.spiffe.io
   kubectl get crd clusterspiffeids.spire.spiffe.io -o jsonpath='{.status.conditions[?(@.type=="Established")].status}{"\n"}'
   ```

4. **Forgejo HTTPS `/api/v1/version`:**
   ```sh
   kubectl -n git-sys get pods -l app.kubernetes.io/name=forgejo
   # Bootstrap a local admin user when initializing the declarations repository:
   ADMIN_PW=$(kubectl -n git-sys get secret forgejo-credentials -o jsonpath='{.data.FORGEJO_ADMIN_PASSWORD}' | base64 -d)
   kubectl -n git-sys exec forgejo-0 -- forgejo admin user create \
     --username baseadmin --email baseadmin@throwaway.example.invalid \
     --password "$ADMIN_PW" --admin --must-change-password=false
   ```

5. **Keycloak `>= 26.6` HTTPS OIDC discovery & JWKS:**
   ```sh
   kubectl -n id-sys run verify-kc --rm --attach --restart=Never \
     --image=docker.io/library/python:3.14.10-alpine3.24@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67 \
     --overrides='{"spec":{"volumes":[{"name":"ca","configMap":{"name":"identity-ca"}}],"containers":[{"name":"verify-kc","image":"docker.io/library/python:3.14.10-alpine3.24@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67","command":["python3","-c","import json,ssl,urllib.request; ctx=ssl.create_default_context(cafile=\"/ca/ca.pem\"); d=json.loads(urllib.request.urlopen(\"https://keycloak.id-sys.svc.cluster.local:8443/realms/master/.well-known/openid-configuration\",context=ctx).read()); print(d[\"issuer\"], d[\"jwks_uri\"])"],"volumeMounts":[{"name":"ca","mountPath":"/ca","readOnly":true}]}]}}'
   ```

6. **Argo CD `v3.6.1` CRDs & controllers:**
   ```sh
   kubectl get crd applications.argoproj.io applicationsets.argoproj.io appprojects.argoproj.io
   kubectl -n argocd-sys get pods
   ```

7. **Prometheus `/api/v1/query`:**
   ```sh
   kubectl -n obs-sys run verify-prom --rm --attach --restart=Never \
     --image=docker.io/library/python:3.14.10-alpine3.24@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67 \
     -- python3 -c 'import json,urllib.request; d=json.loads(urllib.request.urlopen("http://prometheus.obs-sys.svc.cluster.local:9090/api/v1/query?query=up").read()); print(d["status"], [(x["metric"].get("job"), x["value"][1]) for x in d["data"]["result"]])'
   ```

### 1.4 Tear Down the Base Stack

```sh
make throwaway-base-down
# Optionally also remove the pinned CRDs:
THROWAWAY_DELETE_CRDS=1 make throwaway-base-down
```

---

## Part 2: Standalone Workspace Path (`usesKernel: false`, Zero Kernel)

A Standalone installation runs the full workspace boundary, host admission controls (`A1`–`A8`), APF isolation, and open-source `vcluster 0.38.0` Streams without deploying `nexus_v2` (`installation.core` is omitted and every Stream declares `usesKernel: false`).

### 2.1 Prepare Single-Node Pool Labels

On a multi-node production cluster, `pools.controlPlane` and `pools.shared` map onto separate tainted/labelled node pools. On a single-node throwaway host, assign two distinct label keys to the single node so `A1` still enforces pool selector separation:

```sh
NODE_NAME=$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}')
kubectl label node "$NODE_NAME" \
  ws.throwaway.example.invalid/cp-pool=true \
  ws.throwaway.example.invalid/shared-pool=true --overwrite
```

### 2.2 Author `installation.yaml` and `stream.yaml`

Query the host Kubernetes API server cluster IP and endpoint IP (for `host.apiServerEgress: cidrs` on a Flannel/standard-CNI throwaway host):

```sh
API_SVC_IP=$(kubectl get svc kubernetes -n default -o jsonpath='{.spec.clusterIP}')
API_EP_IP=$(kubectl get endpoints kubernetes -n default -o jsonpath='{.subsets[0].addresses[0].ip}')
```

Write `installation.yaml` (omitting `installation.core` for Standalone mode, setting `controller.namespace: ws-ctrl-standalone`, `storage.controlPlaneClass: local-path-retain`, `delivery.namespace: argocd-sys`, `identity.issuer: https://keycloak.id-sys.svc.cluster.local:8443/realms/master`, `git.apiUrl: https://forgejo.git-sys.svc.cluster.local/api/v1`, `registry.url: https://oci-registry.registry-sys.svc.cluster.local:5000`, `pools.controlPlane.nodeSelector: { ws.throwaway.example.invalid/cp-pool: "true" }`, `pools.shared.nodeSelector: { ws.throwaway.example.invalid/shared-pool: "true" }`, and `rings["0"]` pinned to `vcluster 0.38.0` + `kubernetes 1.36.6` + `coredns 1.15.0` from `deps.txt`).

Every Stream names the epic or task it serves on the installation's board (`boardItem`, SPEC.md section 4.3); without `installation.board` the board is the declarations repository itself. Create the label `kind/task` and one issue carrying it there before any Stream file names it, and keep the issue's number:

```sh
kubectl -n git-sys get configmap git-ca -o jsonpath='{.data.ca\.pem}' > git-ca.pem
kubectl -n git-sys port-forward svc/forgejo 13443:443 &
FJ_PID=$!
FJ="https://forgejo.git-sys.svc.cluster.local:13443/api/v1/repos/throwaway/declarations"
FJ_CURL="curl -sSf --cacert git-ca.pem --resolve forgejo.git-sys.svc.cluster.local:13443:127.0.0.1 -u baseadmin:$ADMIN_PW -H Content-Type:application/json"
LABEL_ID=$($FJ_CURL -X POST "$FJ/labels" -d '{"name":"kind/task","color":"#0075ca"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
BOARD_ITEM=$($FJ_CURL -X POST "$FJ/issues" -d "{\"title\":\"Sandbox Stream\",\"labels\":[$LABEL_ID]}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["number"])')
kill "$FJ_PID"
```

Write `stream.yaml` conforming to `schemas/stream.schema.json` for a Standalone Stream, with `boardItem` set to `$BOARD_ITEM` (`1` on a fresh repository):

```yaml
schema: workspaces/v1
stream:
  name: sandbox
  lifecycle: active
  access: admin
  size: small
  ring: 0
  pool: shared
  runtime: default
  usesKernel: false
  dataClass: normal
  modelTokensPerDay: 1000000
  offers: []
  reaches: []
  boardItem: 1
```

### 2.3 Install `charts/installation`

Render and apply `charts/installation` (supplying the built `workspace-controller` OCI digest via `--set controller.image.digest=sha256:...`). On a single-node Flannel host without Cilium CRDs, filter out `CiliumNetworkPolicy` manifests while retaining standard `NetworkPolicy` and all cluster-wide policies:

```sh
kubectl create ns ws-ctrl-standalone --dry-run=client -o yaml | kubectl apply -f -
helm template standalone-inst charts/installation \
  -f installation.yaml \
  --set controller.replicas=1 \
  --set controller.image.digest="sha256:<controller-digest>" \
  | python3 -c 'import sys, yaml; docs=[d for d in yaml.safe_load_all(sys.stdin) if isinstance(d, dict) and d.get("kind")!="CiliumNetworkPolicy"]; yaml.safe_dump_all(docs, sys.stdout, sort_keys=False)' \
  | kubectl apply -f -
```

Verify all 9 cluster-wide `ValidatingAdmissionPolicy` objects (`A1`–`A8` + delivery Secret guard), both `PriorityClass` objects, and APF `PriorityLevelConfiguration/workspace-syncers` are active:

```sh
kubectl get validatingadmissionpolicies
kubectl get priorityclasses workspace-control-plane workspace-workload
kubectl get prioritylevelconfiguration workspace-syncers
```

### 2.4 Create a Standalone Stream (`charts/boundary` + `vcluster 0.38.0`)

Render and apply the Stream boundary (creates `Namespace/stream-sandbox` with `pod-security.kubernetes.io/enforce: restricted`, quotas, LimitRange, NetworkPolicies, FlowSchema, OIDC config, host-side CoreDNS, and least-privilege `workspace-controller` Role):

```sh
helm template sandbox-boundary charts/boundary \
  -f installation.yaml -f stream.yaml \
  | python3 -c 'import sys, yaml; docs=[d for d in yaml.safe_load_all(sys.stdin) if isinstance(d, dict) and d.get("kind")!="CiliumNetworkPolicy"]; yaml.safe_dump_all(docs, sys.stdout, sort_keys=False)' \
  | kubectl apply -f -
```

Render the vCluster values and boot `vcluster 0.38.0` with **real syncer `ClusterRole`s** (`rbac.clusterRole.enabled: "auto"`, never disabled):

```sh
helm template sandbox-vc charts/vcluster-values \
  -f installation.yaml -f stream.yaml > vc-values.yaml

vcluster create vc-sandbox -n stream-sandbox \
  --chart-version 0.38.0 \
  --connect=false --create-namespace=false \
  -f vc-values.yaml
```

Verify the control plane pod, retained PVC, `TLSRoute`, exported kubeconfig Secrets (`vc-sandbox-access`, `vc-sandbox-coredns`), and host syncer `ClusterRole`/`ClusterRoleBinding`:

```sh
kubectl -n stream-sandbox get pods,pvc,secrets,tlsroute
kubectl get clusterrole,clusterrolebinding | grep vc-sandbox
```

### 2.5 Run Workloads & Verify Admission Controls

Export the Stream kubeconfig and tunnel to the virtual API server:

```sh
kubectl -n stream-sandbox get secret vc-vc-sandbox -o jsonpath='{.data.config}' | base64 -d \
  | sed 's#https://localhost:8443#https://127.0.0.1:18443#g' > vc-sandbox.kubeconfig
kubectl -n stream-sandbox port-forward svc/vc-sandbox 18443:443 &
PF_PID=$!
```

1. **Task-free workload admitted (`A5`, `usesKernel: false`):** Apply a `restricted`-compliant pod (`runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, `terminationGracePeriodSeconds: 15`, `nodeSelector` matching `pools.shared`, **no** Task label) inside `vc-sandbox` and confirm it syncs to `stream-sandbox` with `vcluster.loft.sh/managed-by=vc-sandbox` and runs cleanly.
2. **Penetration probe (`A1`–`A8` + delivery Secret guard):**
   ```sh
   kubectl create ns workspace-ci --dry-run=client -o yaml | kubectl apply -f -
   python3 harness/probes/boundary/admission_penetration.py \
     --installation installation.yaml \
     --stream sandbox \
     --pool shared \
     --runtime default \
     --uses-kernel false \
     --host-kubeconfig "$KUBECONFIG" \
     --vcluster-kubeconfig vc-sandbox.kubeconfig \
     --probe-image mirror.gcr.io/library/alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
   ```
   Note on admission plugin evaluation order: On a `pod-security.kubernetes.io/enforce: restricted` Stream namespace, Kubernetes' built-in `PodSecurity` admission plugin runs ahead of `ValidatingAdmissionPolicy` and rejects restricted-PSS `A8` probes before `workspace-admission-a8-pod-security-csi` executes (so `admission_penetration.py` expects exact policy-name matches and will report those pre-empted `PodSecurity` rejections unless `A8` itself is exercised directly). To verify every single `A1`–`A8` CEL expression directly end-to-end (`47/47` exit code `0`), temporarily set `pod-security.kubernetes.io/enforce=privileged` on `stream-sandbox` and create a temporary dummy `RuntimeClass/unapproved-runtime` (so built-in `RuntimeClass` existence checking passes through to `A2`), run `admission_penetration.py`, and immediately restore `pod-security.kubernetes.io/enforce=restricted` and delete the dummy `RuntimeClass`.

### 2.6 Sleep, Wake, and Guarded Teardown

- **Sleep:** Set `stream.lifecycle: sleeping`, re-render `charts/vcluster-values` (`replicas: 0`), and `helm upgrade` the vCluster release — the control plane scales to `0` while `PersistentVolumeClaim/data-vc-sandbox-0` (`local-path-retain`) preserves all virtual cluster state.
- **Wake:** Set `stream.lifecycle: active` and re-apply (`replicas: 1`).
- **Guarded Teardown (`A6`):** Direct `kubectl delete namespace stream-sandbox` is **denied** by `workspace-admission-a6-namespace-guard` until explicitly approved:
  ```sh
  kill "$PF_PID" 2>/dev/null || true
  vcluster delete vc-sandbox -n stream-sandbox --delete-namespace=false
  kubectl label namespace stream-sandbox ws.throwaway.example.invalid/deletion-approved=true --overwrite
  kubectl delete namespace stream-sandbox
  kubectl delete flowschema workspace-syncer-sandbox --ignore-not-found
  kubectl delete appproject -n argocd-sys stream-sandbox --ignore-not-found
  ```

---

## Part 3: Kernel-Integrated Core + Controller Path (`usesKernel: true`, `WS-INST-4`, `WS-ENT-2`)

<!-- Feature: WS-INST-4, WS-ENT-2 -->

This section connects the running `throwaway-host-base` stack (Part 1) to `nexus_v2`'s `kernel/deploy/` Helm chart (pinned in `fixtures/kernel-contract/kernel-pin.json` at `60f28c5c`, PR `#219`, chart `0.2.0`), `key-stand-in`, and `charts/installation` (`2x workspace-controller` in kernel-integrated `spiffe-helper` mode) via a declarative **W2 multi-source Argo CD `Application/kernel`** (`SPEC.md` §8.4), and verifies full pod-to-pod TLS 1.3 SPIFFE X.509-SVID mTLS end-to-end. For the full four-layer acceptance bring-up (`base` + `throwaway-snapshots` CSI for Property 14 + `throwaway-gateway` + `core`) and `harbor` Factory parameterization reference, see [`deploy/throwaway-host/README.md`](../deploy/throwaway-host/README.md).

### 3.1 In-Cluster Image Push & Pull-Through Proxy Workflow

On a single-node throwaway k3s host without node-level `/etc/rancher/k3s/registries.yaml` edits:

1. `oci-registry.registry-sys.svc.cluster.local:5000` remains the authoritative, PVC-backed, HTTPS TLS-verified OCI Distribution v2 registry (`registry-sys/registry-ca`).
2. `deploy/throwaway-host/scripts/oci-push.py` pushes the handed-over `nexus_v2` multi-arch OCI archive (`kernel.tar`, preserving exact index digest `sha256:c22e2b918bfffa9f087630df6f3c4c1cb92ca2a355ec7524b3a33205fab2b8f2`), packages/pushes `workspace-controller` and `key-stand-in` on the pinned `gcr.io/distroless/cc-debian13:nonroot` base layers over verified HTTPS via `kubectl port-forward`, and packages/pushes `nexus_v2`'s `kernel/deploy` Helm chart (`push-chart`) so Argo CD pulls it by immutable OCI digest:
   ```sh
   COMMIT=$(python3 -c 'import json; print(json.load(open("fixtures/kernel-contract/kernel-pin.json"))["commit"])')
   IMG_DIGEST=$(python3 -c 'import json; print(json.load(open("fixtures/kernel-contract/kernel-pin.json"))["binaries"]["image_manifest_digest"])')
   kubectl -n registry-sys get configmap registry-ca -o jsonpath='{.data.ca\.pem}' > /tmp/reg-ca.pem
   kubectl -n registry-sys port-forward svc/oci-registry 15000:5000 >/tmp/pf-reg.log 2>&1 &
   PF_PID=$!

   # 1. Push handed-over nexus_v2 kernel.tar preserving exact multi-arch OCI index digest:
   python3 deploy/throwaway-host/scripts/oci-push.py --ca-file /tmp/reg-ca.pem push-archive \
     --archive "/opt/nexus-kernel-image/${COMMIT}/kernel.tar" \
     --repo nexus/kernel-node --tag "${COMMIT:0:8}" \
     --expected-digest "$IMG_DIGEST"

   # 2. Package & push non-root (65532:65532) distroless workspace-controller & key-stand-in:
   CTRL_DIGEST=$(python3 deploy/throwaway-host/scripts/oci-push.py --ca-file /tmp/reg-ca.pem package-binary \
     --base-archive "/opt/nexus-kernel-image/${COMMIT}/kernel.tar" \
     --binary controller/target/release/workspace-controller \
     --dest /usr/local/bin/workspace-controller --cmd serve \
     --repo nexus/workspace-controller --tag 0.1.0)

   SIGNER_DIGEST=$(python3 deploy/throwaway-host/scripts/oci-push.py --ca-file /tmp/reg-ca.pem package-binary \
     --base-archive "/opt/nexus-kernel-image/${COMMIT}/kernel.tar" \
     --binary /path/to/key-stand-in \
     --dest /usr/local/bin/key-stand-in \
     --repo nexus/key-stand-in --tag "${COMMIT:0:8}")

   kill "$PF_PID" 2>/dev/null || true
   ```
3. `deploy/throwaway-host/scripts/core-up.sh` runs a non-root, read-only, NetworkPolicy-scoped `registry:3.1.2` throwaway NodePort pull-through proxy (`oci-pull-proxy` in `ws-core`, single-node throwaway hosts only — never for multi-homed production nodes) with `REGISTRY_PROXY_REMOTEURL=https://oci-registry.registry-sys.svc.cluster.local:5000` and `SSL_CERT_FILE=/etc/registry-ca/ca.pem` on NodePort `30500`, so k3s `containerd` pulls `localhost:30500/nexus/<repo>@sha256:<digest>` while preserving exact manifest digests and verified HTTPS upstream.

### 3.2 Committed Declarative Files (`deploy/throwaway-host/`)

| File | Purpose |
|---|---|
| `deploy/throwaway-host/kernel-values.yaml` | Layer-2 installation `valuesObject` template for `nexus_v2@60f28c5c` `kernel/deploy/` `0.2.0` (strictly schema-valid against `fixtures/kernel-contract/kernel-values.schema.json` when layered over chart defaults; omits Layer-1 enterprise keys `streams`, `declarations.authority`, `declarations.calls`; pins `spire.helper`, `secrets.databaseCa: kern-db-ca`, `secrets.viewsKey: ""`, `forge.declarations`, `declarations.publish`, D21+W2+W1 `declarations.gate`, operator `installationCalls`, and sole throwaway-host `egress.adapters`; zero committed secrets, IPv4 literals, or fixture names) |
| `deploy/throwaway-host/installation-kernel.yaml` | Schema-valid `workspaces/v1` kernel-integrated installation declaration (`installation.core` wired to `ws-core/nexus-core-node:8443`, `obs-sys/prometheus:9090`, `spire-sys/spire-bundle`, and canonical `host-cpu`/`host-memory`/`host-storage`/`host-node` units) |
| `deploy/throwaway-host/controller-values.yaml` | `charts/installation` Helm overlay (`controller.replicas: 2`, `spire.mode: spiffe-helper` pinned to `spiffe-helper:0.12.3`, custom `git-ca`/`identity-ca` bundles, explicit NetworkPolicy peers) |
| `deploy/throwaway-host/stream-kernel.yaml` | Schema-valid `workspaces/v1` declaration for a Kernel-Integrated Stream (`kern01`, `usesKernel: true`) |
| `deploy/throwaway-host/stream-standalone.yaml` | Schema-valid `workspaces/v1` declaration for a Standalone parity Stream (`stand01`, `usesKernel: false`) |
| `deploy/throwaway-host/scripts/render-core.py` | Deterministic pure-Python renderer emitting W2 multi-source Argo CD `Application/kernel`, Layer-2 `valuesObject`, parameterized installation overlay (default `throwaway` or `harbor` E2E coordinates), and `key-list.json` |
| `deploy/throwaway-host/README.md` | Single reproducible acceptance bring-up and teardown reference (`make throwaway-acceptance-up`, `harbor` coordinates, Property 14 CSI snapshots, Property 6 `valuesObject` export) |

Note on PostgreSQL TLS URLs (`nexus_v2` `N52a`): `kernel-node` refuses any `ssl*` query parameters inside `NEXUS_NODE_DATABASE` and enables `verify-full` strictly via `secrets.databaseCa` (`NEXUS_NODE_DATABASE_CA=/etc/nexus/database/ca.pem`). `core-up.sh` therefore writes bare `postgresql://<role>:<pw>@postgres.db-sys.svc.cluster.local:5432/kern` URLs into `ws-core/kern-migration-db` and `ws-core/kern-node-db` and copies `db-sys/db-ca` (`ca.pem`) into `ws-core/kern-db-ca`.

### 3.3 Bring Up Core (`ws-core`) and Controller (`ws-ctrl`)

Ensure the Keycloak realm (`throwaway` by default, or `THROWAWAY_REALM`) and Forgejo declarations repo (`throwaway/declarations` by default, or `THROWAWAY_DECLARATION_REPO`) exist on the base stack, then run either `make throwaway-core-up` (core + controller on an existing base) or `make throwaway-acceptance-up` (all four layers including `throwaway-snapshots` CSI and `throwaway-gateway`):

```sh
export KUBECONFIG=/path/to/throwaway-host.kubeconfig
KERNEL_CHART_DIR=/path/to/nexus_v2/kernel/deploy \
CONTROLLER_IMAGE_DIGEST="$CTRL_DIGEST" \
KEY_STAND_IN_DIGEST="$SIGNER_DIGEST" \
  make throwaway-core-up
```

Verify declarative `Application/kernel` sync and core/controller readiness (all containers under Pod Security `restricted` with `0` restarts):

```sh
kubectl -n argocd-sys get application kernel
kubectl -n ws-core get pods,jobs,svc,networkpolicy
kubectl -n ws-ctrl get pods,svc,pdb,lease,networkpolicy
kubectl get clusterspiffeid
kubectl get validatingadmissionpolicies
```

Expected steady-state status:
- `argocd-sys`: `Application/kernel` (`Synced` + `Healthy`), syncing `$declaration/kernel/enterprise.generated.yaml` (`ignoreMissingValueFiles: true`) beneath Layer-2 `valuesObject` so declaration PR merges automatically roll `nexus-core-node` and update `checksum/input`.
- `ws-core`: `job/nexus-core-migrate` (`Complete 1/1`), `2/2` `nexus-core-node` pods (`3/3 Running`: `node` + `svid` sidecar + `edge-keys` sidecar after `svid-first` and `edge-keys-first` succeed), `1/1` `key-stand-in`, `1/1` `oci-pull-proxy`.
- `ws-ctrl`: `2/2` `workspace-controller` pods (`2/2 Running`: `workspace-controller` + `spiffe-helper`), active `Lease/workspace-controller-leader`, `/healthz` (`{"status":"ok"}`, HTTP 200), `/readyz` (`{"status":"ready","leader":true}`, HTTP 200).
- SPIRE SVIDs: `nexus-core-node` serves `URI:spiffe://throwaway.example.invalid/core/kernel` (or `spiffe://<THROWAWAY_TRUST_DOMAIN>/core/kernel`, verified to hot-reload cleanly at the 30-minute SPIRE renewal mark with `0` restarts); `workspace-controller` receives `URI:spiffe://throwaway.example.invalid/core/workspace-controller`.

### 3.4 Deploy Live Kernel-Integrated (`stream-kern01`) and Standalone (`stream-stand01`) Streams

`deploy/throwaway-host/installation-kernel.yaml` mirrors `rings["0"].images` (`vcluster 0.38.0` / `kubernetes 1.36.6`; `rings["1"]` retains `0.37.7` / `1.35.10`) under `oci-registry.registry-sys.svc.cluster.local:5000/mirror/...` to satisfy `W31` (`workspace-controller check`). On a single-node throwaway k3s host without `/etc/rancher/k3s/registries.yaml` configured, either mirror those four digest-pinned ring images into `oci-registry` and overlay `rings["0"].images` to `localhost:30500/mirror/...` at render time, or supply a throwaway overlay with the same upstream pinned digests when invoking `helm template` for `charts/boundary` and `charts/vcluster-values` (`stream-kernel.yaml` and `stream-standalone.yaml`, plus the cluster's live `apiServerCidrs` overlay on Flannel), then boot real `vcluster 0.38.0` instances (`vc-kern01` and `vc-stand01`).

Verified live end-to-end integration matrix on `wegwerf-host` (`k3s v1.35.10+k3s1`, total footprint `92m` CPU / `3103 MiB` RAM = 12% of 24 GiB with full base + 2x `kernel-node` + 2x `workspace-controller` + 2x `vcluster` Streams):

1. **`#177` `spire.helper` + SVID Hot-Reload:** `svid-first` + `svid` sidecar (`spiffe-helper:0.12.3`) delivered `spiffe://throwaway.example.invalid/core/kernel` on first start (`3/3 Running`, `0` restarts), and hot-reloaded the rotated SVID at the 30-minute renewal window (`0` restarts, `/readyz` HTTP 200).
2. **PostgreSQL TLS `verify-full` Migration:** `nexus-core-migrate` completed in `3s`; `kern_node` verified least-privilege (`SELECT`/`INSERT` only on append-only tables, `DELETE` exclusively on `kern.timer`).
3. **Keycloak 26.8.2 JWKS (`edge-keys`) + `/v1/budgets`:** `edge-keys-first` loaded Keycloak's real `RS256` JWKS over verified HTTPS (`edge-keys-written`), and a real Keycloak `operator1` OIDC JWT authenticated `POST /v1/budgets` (`200 OK`) returning live PostgreSQL balances for `betrieb/kern01`.
4. **`workspace-controller` × 2 -> `nexus-core-node` SPIFFE TLS 1.3 mTLS:** Verified `POST /v1/stream-open`, `POST /v1/usage-append` (`betrieb/kern01`, canonical `mcpu-s`/`mib-s`/`gib-h`/`node-s` sourced from live `obs-sys` Prometheus + byte-identical idempotent replay), `POST /v1/stream-quiesce`, `POST /v1/stream-resume`, and `401 caller-both` XOR rejection.
5. **Live Forgejo 17.0.1 Gate (`POST /v1/gate`, `kind: code`):** Unapproved PR #2 returned `open: false` (`workspace-reviewed` violated); peer-approved PR #1 returned `open: true` (`class: 0`, `workspace-reviewed` satisfied); both Ed25519 signatures verified (`Signature Verified Successfully`) via `openssl pkeyutl` against live `key-stand-in`.
6. **Stream Workload SPIFFE mTLS & Negative Proofs:** Synced workload in `stream-kern01` obtained `spiffe://throwaway.example.invalid/stream/kern01` over `csi.spiffe.io`, enforced Stream-scoped/least-privilege refusals (`403 stream-denied`, `403 stream-quiesce-denied`), unlabelled namespaces and `stream-stand01` (`usesKernel: false`) were blocked by `NetworkPolicy`, and an unauthorized SPIFFE identity (`spiffe://throwaway.example.invalid/unauth/intruder`) was refused `403 stream-open-denied` / `403 gate-denied`.
7. **`A5` Task-Label & Standalone Parity:** Inside `vc-kern01` (`usesKernel: true`), a Task-free pod was rejected by `workspace-admission-a5-task-label` while a Task-labelled pod (`kern-live-1`) synced and ran; inside `vc-stand01` (`usesKernel: false`), a Task-free pod was admitted, synced, and ran with zero kernel access.

### 3.5 Clean Core & Controller Teardown (Base Stack Preserved)

```sh
make throwaway-core-down
```

`throwaway-core-down` removes any temporary `stream-*` test namespaces (applying the `A6` deletion approval label cleanly and reclaiming Released PVs), deletes `charts/installation` cluster-scoped policies/RBAC/SPIFFE objects, uninstalls `nexus-core`, and deletes `ws-ctrl` and `ws-core` while leaving `throwaway-host-base` untouched.
