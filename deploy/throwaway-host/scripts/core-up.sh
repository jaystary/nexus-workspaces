#!/usr/bin/env bash
# Feature: WS-INST-4, WS-ENT-1, WS-ENT-2
# Idempotent bring-up for the throwaway-host core (declarative W2 two-layer Argo CD
# Application/kernel syncing `$declaration/kernel/enterprise.generated.yaml` beneath installation
# `valuesObject`, `key-stand-in`, and read-only pull-through proxy) and `workspace-controller`
# (`charts/installation`) on top of a running `throwaway-host-base` stack.
#
# Parameterized cleanly via environment variables so both default `throwaway` and E2E acceptance
# coordinates (e.g. `harbor` / `harbor.example`) work without editing committed files, while
# keeping the standalone (`usesKernel: false`) throwaway path untouched.
#
# Zero secrets, private keys, or host IPs are committed to Git: all DB URLs, CA bundles,
# webhook HMAC keys, optional views keys, and key-stand-in Cell KeyLists are derived
# ephemerally at apply time.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${DEPLOY_DIR}/../.." && pwd)"
if [ -d "${REPO_ROOT}/.python-deps/site" ]; then
  export PYTHONPATH="${REPO_ROOT}/.python-deps/site${PYTHONPATH:+:${PYTHONPATH}}"
fi

CORE_RELEASE="${THROWAWAY_CORE_RELEASE:-nexus-core}"
NS_CORE="${THROWAWAY_CORE_NS:-ws-core}"
NS_CTRL="${THROWAWAY_CTRL_NS:-ws-ctrl}"
WAIT_TIMEOUT="${THROWAWAY_WAIT_TIMEOUT:-180s}"

NS_REG="${THROWAWAY_NS_REGISTRY:-registry-sys}"
NS_DB="${THROWAWAY_NS_DB:-db-sys}"
NS_GIT="${THROWAWAY_NS_GIT:-git-sys}"
NS_ID="${THROWAWAY_NS_IDENTITY:-id-sys}"
NS_SPIRE="${THROWAWAY_NS_SPIRE:-spire-sys}"
NS_DELIVERY="${THROWAWAY_NS_DELIVERY:-argocd-sys}"
NS_OBS="${THROWAWAY_NS_OBSERVABILITY:-obs-sys}"

FACTORY="${THROWAWAY_FACTORY:-throwaway}"
INSTALLATION_NAME="${THROWAWAY_INSTALLATION_NAME:-throwaway-host}"
TRUST_DOMAIN="${THROWAWAY_TRUST_DOMAIN:-throwaway.example.invalid}"
LABEL_PREFIX="${THROWAWAY_LABEL_PREFIX:-ws.${TRUST_DOMAIN}}"
ENTRY_DOMAIN="${THROWAWAY_ENTRY_DOMAIN:-streams.${TRUST_DOMAIN}}"
REALM="${THROWAWAY_REALM:-${FACTORY}}"
DECLARATION_REPO="${THROWAWAY_DECLARATION_REPO:-${FACTORY}/declarations}"
DECLARATION_REVISION="${THROWAWAY_DECLARATION_REVISION:-main}"
KERNEL_PATH="${THROWAWAY_KERNEL_PATH:-core/kernel}"

OPERATOR_SUBJECT="${THROWAWAY_OPERATOR_SUBJECT:-operator}"
OPERATOR_CAPABILITIES="${THROWAWAY_OPERATOR_CAPABILITIES:-}"
OPERATOR_TASKS="${THROWAWAY_OPERATOR_TASKS:-}"
ADAPTERS_SPEC="${THROWAWAY_ADAPTERS:-}"
ADAPTER_CHART_DIGEST="${ADAPTER_CHART_DIGEST:-}"
ADAPTER_SPIFFE_HELPER_IMAGE="${THROWAWAY_ADAPTER_SPIFFE_HELPER_IMAGE:-}"
DATA_CLASSES="${THROWAWAY_DATA_CLASSES:-}"
EXTRA_GATE_RULES_FILE="${THROWAWAY_GATE_RULES_FILE:-}"
EXTRA_GATE_CLASSES_JSON="${THROWAWAY_GATE_CLASSES_JSON:-}"
EXTRA_KEYS_FILE="${THROWAWAY_EXTRA_KEYS_FILE:-}"
MODULES_DIR="${THROWAWAY_MODULES_DIR:-}"

WITH_SNAPSHOTS="${THROWAWAY_WITH_SNAPSHOTS:-0}"
STORAGE_CLASS="${THROWAWAY_STORAGE_CLASS:-}"
SNAPSHOT_CLASS="${THROWAWAY_SNAPSHOT_CLASS:-}"
ENABLE_VIEWS_KEY="${THROWAWAY_ENABLE_VIEWS_KEY:-0}"
KERNEL_SERVICE_ACCOUNT="${THROWAWAY_KERNEL_SERVICE_ACCOUNT:-nexus-kernel}"
KERNEL_OIDC_CLIENT_ID="${THROWAWAY_KERNEL_OIDC_CLIENT_ID:-nexus-kernel}"
KERNEL_OIDC_SCOPE="${THROWAWAY_KERNEL_OIDC_SCOPE:-}"
CONTROLLER_GIT_TOKEN_FILE="${THROWAWAY_CONTROLLER_GIT_TOKEN_FILE:-}"
CONTROLLER_OIDC_SCOPE="${THROWAWAY_CONTROLLER_OIDC_SCOPE:-}"
# Never default to CONTROLLER_GIT_TOKEN_FILE: the controller identity must not be a repo admin
# that could bypass branch protection or delete the rule.
FORGEJO_ADMIN_TOKEN_FILE="${THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE:-}"
CONFIGURE_FORGEJO_HOOKS="${THROWAWAY_CONFIGURE_FORGEJO_HOOKS:-auto}"
GIT_STATUS_CONTEXT="${THROWAWAY_GIT_STATUS_CONTEXT:-workspace}"
EXTRA_STATUS_CONTEXTS="${THROWAWAY_EXTRA_STATUS_CONTEXTS:-}"
ARGOCD_GIT_TOKEN_FILE="${THROWAWAY_ARGOCD_GIT_TOKEN_FILE:-${CONTROLLER_GIT_TOKEN_FILE}}"
ARGOCD_GIT_USERNAME="${THROWAWAY_ARGOCD_GIT_USERNAME:-git}"
SKIP_REPO_PREFLIGHT="${THROWAWAY_SKIP_REPO_PREFLIGHT:-0}"
VALUES_OBJECT_OUT="${THROWAWAY_VALUES_OBJECT_OUT:-}"

KERNEL_CHART_DIR="${KERNEL_CHART_DIR:-}"
KERNEL_CHART_DIGEST="${KERNEL_CHART_DIGEST:-}"
BOUNDARY_CHART_DIGEST="${BOUNDARY_CHART_DIGEST:-}"
VCLUSTER_CHART_DIGEST="${VCLUSTER_CHART_DIGEST:-}"
VCLUSTER_CHART_TGZ="${VCLUSTER_CHART_TGZ:-}"
VCLUSTER_RING1_CHART_DIGEST="${VCLUSTER_RING1_CHART_DIGEST:-}"
VCLUSTER_RING1_CHART_TGZ="${VCLUSTER_RING1_CHART_TGZ:-}"
CTRL_DIGEST="${CONTROLLER_IMAGE_DIGEST:-}"
SIGNER_DIGEST="${KEY_STAND_IN_DIGEST:-}"
PULL_PROXY_NODEPORT="${THROWAWAY_PULL_PROXY_NODEPORT:-30500}"

REGISTRY_IMAGE="docker.io/library/registry:3.1.2@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c"

for cmd in kubectl helm openssl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    printf 'error: required command `%s` is not installed\n' "$cmd" >&2
    exit 1
  fi
done

if [ -z "${KUBECONFIG:-}" ] && [ ! -f "${HOME}/.kube/config" ]; then
  printf 'error: set KUBECONFIG to target the throwaway host cluster\n' >&2
  exit 1
fi

validate_digest() {
  local name="$1"
  local val="$2"
  if ! printf '%s' "$val" | grep -Eq '^sha256:[0-9a-f]{64}$'; then
    printf 'error: %s must be a lowercase sha256:<64-hex> digest (got %q)\n' "$name" "$val" >&2
    exit 1
  fi
}

validate_digest "CONTROLLER_IMAGE_DIGEST" "$CTRL_DIGEST"
validate_digest "KEY_STAND_IN_DIGEST" "$SIGNER_DIGEST"

if [ -n "$KERNEL_CHART_DIGEST" ]; then
  validate_digest "KERNEL_CHART_DIGEST" "$KERNEL_CHART_DIGEST"
fi
if [ -n "$ADAPTER_CHART_DIGEST" ]; then
  validate_digest "ADAPTER_CHART_DIGEST" "$ADAPTER_CHART_DIGEST"
fi
if [ -n "$BOUNDARY_CHART_DIGEST" ]; then
  validate_digest "BOUNDARY_CHART_DIGEST" "$BOUNDARY_CHART_DIGEST"
fi
if [ -n "$VCLUSTER_CHART_DIGEST" ]; then
  validate_digest "VCLUSTER_CHART_DIGEST" "$VCLUSTER_CHART_DIGEST"
fi
if [ -n "$VCLUSTER_RING1_CHART_DIGEST" ]; then
  validate_digest "VCLUSTER_RING1_CHART_DIGEST" "$VCLUSTER_RING1_CHART_DIGEST"
fi
if [ -n "$VCLUSTER_CHART_TGZ" ] && [ ! -f "$VCLUSTER_CHART_TGZ" ]; then
  printf 'error: VCLUSTER_CHART_TGZ=%q does not exist\n' "$VCLUSTER_CHART_TGZ" >&2
  exit 1
fi
if [ -n "$VCLUSTER_RING1_CHART_TGZ" ] && [ ! -f "$VCLUSTER_RING1_CHART_TGZ" ]; then
  printf 'error: VCLUSTER_RING1_CHART_TGZ=%q does not exist\n' "$VCLUSTER_RING1_CHART_TGZ" >&2
  exit 1
fi
if [ -z "$KERNEL_CHART_DIR" ] && [ -z "$KERNEL_CHART_DIGEST" ]; then
  printf 'error: set KERNEL_CHART_DIR (checkout of nexus_v2 kernel/deploy/) or pre-pushed KERNEL_CHART_DIGEST\n' >&2
  exit 1
fi
if [ -n "${THROWAWAY_FORGE_TOKEN_FILE:-}" ]; then
  printf 'error: THROWAWAY_FORGE_TOKEN_FILE is retired (#162, U24); configure Forgejo AuthorizedIntegration and THROWAWAY_KERNEL_OIDC_* instead\n' >&2
  exit 1
fi
if ! RAW_SA="$KERNEL_SERVICE_ACCOUNT" RAW_CID="$KERNEL_OIDC_CLIENT_ID" python3 -c '
import os, re, sys
sa = os.environ["RAW_SA"]
cid = os.environ["RAW_CID"]
if not sa or sa == "default" or len(sa) > 253 or re.fullmatch(r"[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?", sa) is None:
    print(f"error: THROWAWAY_KERNEL_SERVICE_ACCOUNT must be a dedicated non-default Kubernetes ServiceAccount name (got {sa!r})", file=sys.stderr)
    sys.exit(1)
if re.fullmatch(r"[A-Za-z0-9._:@/-]{1,128}", cid) is None:
    print(f"error: invalid THROWAWAY_KERNEL_OIDC_CLIENT_ID={cid!r}", file=sys.stderr)
    sys.exit(1)
'; then
  exit 1
fi
validate_git_oidc_scope() {
  local var_name="$1"
  local raw_val="$2"
  [ -n "$raw_val" ] || return 0
  if ! RAW_OIDC_SCOPE="$raw_val" python3 -c '
import os, re, sys
val = os.environ["RAW_OIDC_SCOPE"]
tokens = val.split(" ")
ok = (
    len(val) <= 256
    and re.fullmatch(r"[A-Za-z0-9._:/-]+(?: [A-Za-z0-9._:/-]+)*", val) is not None
    and not any(t.lower().startswith(("kc-admin-api", "realm-management")) for t in tokens)
)
sys.exit(0 if ok else 1)
'; then
    printf 'error: invalid %s=%q (must match ^[A-Za-z0-9._:/-]+(?: [A-Za-z0-9._:/-]+)*$, <= 256 chars, excluding kc-admin-api and realm-management)\n' "$var_name" "$raw_val" >&2
    exit 1
  fi
}
validate_git_oidc_scope "THROWAWAY_KERNEL_OIDC_SCOPE" "$KERNEL_OIDC_SCOPE"
if [ -n "$CONTROLLER_GIT_TOKEN_FILE" ] && [ -n "$CONTROLLER_OIDC_SCOPE" ]; then
  printf 'error: THROWAWAY_CONTROLLER_GIT_TOKEN_FILE and THROWAWAY_CONTROLLER_OIDC_SCOPE are mutually exclusive (U24)\n' >&2
  exit 1
fi
validate_git_oidc_scope "THROWAWAY_CONTROLLER_OIDC_SCOPE" "$CONTROLLER_OIDC_SCOPE"
if [ -n "$KERNEL_CHART_DIR" ] && [ ! -f "${KERNEL_CHART_DIR}/Chart.yaml" ]; then
  printf 'error: KERNEL_CHART_DIR=%q does not contain Chart.yaml\n' "$KERNEL_CHART_DIR" >&2
  exit 1
fi
if [ -n "$EXTRA_GATE_RULES_FILE" ] && [ ! -s "$EXTRA_GATE_RULES_FILE" ]; then
  printf 'error: THROWAWAY_GATE_RULES_FILE=%q is missing or empty\n' "$EXTRA_GATE_RULES_FILE" >&2
  exit 1
fi
if [ -n "$EXTRA_KEYS_FILE" ]; then
  IFS=',' read -r -a _extra_key_files <<< "$EXTRA_KEYS_FILE"
  for _kf in "${_extra_key_files[@]}"; do
    _kf="${_kf#"${_kf%%[![:space:]]*}"}"
    _kf="${_kf%"${_kf##*[![:space:]]}"}"
    [ -n "$_kf" ] || continue
    if [ ! -s "$_kf" ]; then
      printf 'error: THROWAWAY_EXTRA_KEYS_FILE entry %q is missing or empty\n' "$_kf" >&2
      exit 1
    fi
  done
fi
if [ -n "$MODULES_DIR" ] && { [ -L "$MODULES_DIR" ] || [ ! -d "$MODULES_DIR" ]; }; then
  printf 'error: THROWAWAY_MODULES_DIR=%q must be a real non-symlink directory\n' "$MODULES_DIR" >&2
  exit 1
fi
case "$CONFIGURE_FORGEJO_HOOKS" in
  auto|0|1|true|false) ;;
  *)
    printf 'error: THROWAWAY_CONFIGURE_FORGEJO_HOOKS must be auto, 0, 1, true, or false (got %q)\n' "$CONFIGURE_FORGEJO_HOOKS" >&2
    exit 1
    ;;
esac
if [ -n "${THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE:-}" ] && [ ! -s "${THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE}" ]; then
  printf 'error: THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE=%q is missing or empty\n' "${THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE}" >&2
  exit 1
fi
if [ "$CONFIGURE_FORGEJO_HOOKS" = "1" ] || [ "$CONFIGURE_FORGEJO_HOOKS" = "true" ]; then
  if [ -z "$FORGEJO_ADMIN_TOKEN_FILE" ] || [ ! -s "$FORGEJO_ADMIN_TOKEN_FILE" ]; then
    printf 'error: THROWAWAY_CONFIGURE_FORGEJO_HOOKS=1 requires THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE or THROWAWAY_CONTROLLER_GIT_TOKEN_FILE\n' >&2
    exit 1
  fi
fi

if [ "$NS_CORE" != "ws-core" ] || [ "$NS_CTRL" != "ws-ctrl" ] \
  || [ "$NS_REG" != "registry-sys" ] || [ "$NS_DB" != "db-sys" ] \
  || [ "$NS_GIT" != "git-sys" ] || [ "$NS_ID" != "id-sys" ] \
  || [ "$NS_SPIRE" != "spire-sys" ] || [ "$NS_DELIVERY" != "argocd-sys" ] \
  || [ "$NS_OBS" != "obs-sys" ]; then
  printf 'error: static kernel-values.yaml and installation-kernel.yaml require default throwaway namespaces (ws-core, ws-ctrl, registry-sys, db-sys, git-sys, id-sys, spire-sys, argocd-sys, obs-sys)\n' >&2
  exit 1
fi

TMPDIR_CORE="$(mktemp -d)"
PF_PID=""
cleanup() {
  if [ -n "$PF_PID" ]; then
    kill "$PF_PID" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMPDIR_CORE"
}
trap cleanup EXIT
chmod 0700 "$TMPDIR_CORE"

printf '==> [1/8] Verifying Cilium CNI, base composition prerequisites, optional CSI snapshots, and node pool labels\n'
if ! kubectl get crd ciliumnetworkpolicies.cilium.io >/dev/null 2>&1; then
  printf 'error: ciliumnetworkpolicies.cilium.io CRD is absent; run make throwaway-base-up to install pinned Cilium CNI first (#123, D8/W32)\n' >&2
  exit 1
fi
kubectl -n kube-system rollout status daemonset/cilium --timeout="$WAIT_TIMEOUT"
for ns in "$NS_REG" "$NS_DB" "$NS_SPIRE" "$NS_GIT" "$NS_ID" "$NS_DELIVERY" "$NS_OBS"; do
  kubectl get namespace "$ns" >/dev/null
done
if [ "$WITH_SNAPSHOTS" = "1" ] || [ "$WITH_SNAPSHOTS" = "true" ]; then
  bash "${REPO_ROOT}/deploy/throwaway-snapshots/scripts/up.sh"
  STORAGE_CLASS="${STORAGE_CLASS:-csi-hostpath-retain}"
  SNAPSHOT_CLASS="${SNAPSHOT_CLASS:-csi-hostpath-snapclass}"
fi
NODE_NAME="$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}')"
kubectl label node "$NODE_NAME" \
  "${LABEL_PREFIX}/cp-pool=true" \
  "${LABEL_PREFIX}/shared-pool=true" \
  "${LABEL_PREFIX}/adapter-pool=true" --overwrite >/dev/null

printf '==> [2/8] Preparing %s namespace, read-only pull-through proxy, and ephemeral DB/CA/root objects\n' "$NS_CORE"
kubectl create namespace "$NS_CORE" --dry-run=client -o yaml | kubectl apply -f -
kubectl label namespace "$NS_CORE" \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/warn=restricted \
  --overwrite >/dev/null

kubectl -n "$NS_REG" get configmap registry-ca -o jsonpath='{.data.ca\.pem}' > "${TMPDIR_CORE}/reg-ca.pem"
kubectl -n "$NS_DB" get configmap db-ca -o jsonpath='{.data.ca\.pem}' > "${TMPDIR_CORE}/db-ca.pem"
kubectl -n "$NS_GIT" get configmap git-ca -o jsonpath='{.data.ca\.pem}' > "${TMPDIR_CORE}/git-ca.pem"
kubectl -n "$NS_ID" get configmap identity-ca -o jsonpath='{.data.ca\.pem}' > "${TMPDIR_CORE}/id-ca.pem"

for ca_file in reg-ca.pem db-ca.pem git-ca.pem id-ca.pem; do
  if [ ! -s "${TMPDIR_CORE}/${ca_file}" ]; then
    printf 'error: extracted CA bundle %s is empty\n' "$ca_file" >&2
    exit 1
  fi
done

KERN_OWNER_PW="$(kubectl -n "$NS_DB" get secret postgres-credentials -o jsonpath='{.data.KERN_OWNER_PASSWORD}' | base64 -d)"
KERN_NODE_PW="$(kubectl -n "$NS_DB" get secret postgres-credentials -o jsonpath='{.data.KERN_NODE_PASSWORD}' | base64 -d)"
if [ -z "$KERN_OWNER_PW" ] || [ -z "$KERN_NODE_PW" ]; then
  printf 'error: postgres-credentials in %s is missing KERN_OWNER_PASSWORD or KERN_NODE_PASSWORD\n' "$NS_DB" >&2
  exit 1
fi

# Per nexus_v2 N52a, NEXUS_NODE_DATABASE must omit ssl* query params; TLS verify-full is controlled
# exclusively via secrets.databaseCa mounted at /etc/nexus/database/ca.pem. Write URLs via 0600
# temp files (never CLI argv) so DB credentials stay out of process listings.
umask 077
printf 'postgresql://kern_owner:%s@postgres.%s.svc.cluster.local:5432/kern' "$KERN_OWNER_PW" "$NS_DB" > "${TMPDIR_CORE}/kern-migration-db.url"
printf 'postgresql://kern_node:%s@postgres.%s.svc.cluster.local:5432/kern' "$KERN_NODE_PW" "$NS_DB" > "${TMPDIR_CORE}/kern-node-db.url"
unset KERN_OWNER_PW KERN_NODE_PW

kubectl -n "$NS_CORE" create secret generic kern-migration-db \
  --from-file=url="${TMPDIR_CORE}/kern-migration-db.url" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "$NS_CORE" create secret generic kern-node-db \
  --from-file=url="${TMPDIR_CORE}/kern-node-db.url" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "$NS_CORE" create secret generic kern-db-ca \
  --from-file=ca.pem="${TMPDIR_CORE}/db-ca.pem" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "$NS_CORE" create configmap kern-forge-roots \
  --from-file=ca.pem="${TMPDIR_CORE}/git-ca.pem" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "$NS_CORE" create configmap kern-identity-roots \
  --from-file=ca.pem="${TMPDIR_CORE}/id-ca.pem" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "$NS_CORE" create configmap registry-ca \
  --from-file=ca.pem="${TMPDIR_CORE}/reg-ca.pem" \
  --dry-run=client -o yaml | kubectl apply -f -

VIEWS_KEY_SECRET=""
if [ "$ENABLE_VIEWS_KEY" = "1" ] || [ "$ENABLE_VIEWS_KEY" = "true" ]; then
  VIEWS_KEY_SECRET="kern-views-key"
  if ! kubectl -n "$NS_CORE" get secret "$VIEWS_KEY_SECRET" >/dev/null 2>&1; then
    openssl rand -hex 32 | tr -d '\n' > "${TMPDIR_CORE}/views-key"
    kubectl -n "$NS_CORE" create secret generic "$VIEWS_KEY_SECRET" \
      --from-file=key="${TMPDIR_CORE}/views-key"
  fi
fi

# Dedicated non-default ServiceAccount for kernel K6 projected OIDC token exchange (`#162`, U24);
# automountServiceAccountToken stays false so only the projected `forge-oidc` token volume is mounted.
cat <<EOF | kubectl -n "$NS_CORE" apply -f -
apiVersion: v1
kind: ServiceAccount
metadata:
  name: "${KERNEL_SERVICE_ACCOUNT}"
  labels:
    app.kubernetes.io/part-of: throwaway-core
    app.kubernetes.io/component: kernel-oidc
automountServiceAccountToken: false
EOF

# Non-root read-only throwaway NodePort pull-through proxy (single-node throwaway host only;
# never expose unauthenticated NodePorts on multi-homed production nodes). Stock k3s containerd
# pulls digest-pinned images from localhost:<PULL_PROXY_NODEPORT> while the proxy verifies HTTPS
# upstream against registry-sys/registry-ca without host containerd edits.
cat <<EOF | kubectl -n "$NS_CORE" apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: oci-pull-proxy
  labels:
    app.kubernetes.io/name: oci-pull-proxy
    app.kubernetes.io/part-of: throwaway-core
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: oci-pull-proxy
  policyTypes: [Ingress, Egress]
  ingress:
    - ports:
        - port: 5000
          protocol: TCP
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: "${NS_REG}"
          podSelector:
            matchLabels:
              app.kubernetes.io/name: oci-registry
      ports:
        - port: 5000
          protocol: TCP
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - port: 53
          protocol: UDP
        - port: 53
          protocol: TCP
---
apiVersion: v1
kind: Service
metadata:
  name: oci-pull-proxy
  labels:
    app.kubernetes.io/name: oci-pull-proxy
    app.kubernetes.io/part-of: throwaway-core
spec:
  type: NodePort
  selector:
    app.kubernetes.io/name: oci-pull-proxy
  ports:
    - name: http
      port: 5000
      targetPort: 5000
      nodePort: ${PULL_PROXY_NODEPORT}
      protocol: TCP
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: oci-pull-proxy
  labels:
    app.kubernetes.io/name: oci-pull-proxy
    app.kubernetes.io/part-of: throwaway-core
spec:
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: oci-pull-proxy
  template:
    metadata:
      labels:
        app.kubernetes.io/name: oci-pull-proxy
        app.kubernetes.io/part-of: throwaway-core
    spec:
      automountServiceAccountToken: false
      enableServiceLinks: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        runAsGroup: 1000
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: registry-proxy
          image: ${REGISTRY_IMAGE}
          imagePullPolicy: IfNotPresent
          env:
            - name: REGISTRY_HTTP_ADDR
              value: "0.0.0.0:5000"
            - name: REGISTRY_PROXY_REMOTEURL
              value: "https://oci-registry.${NS_REG}.svc.cluster.local:5000"
            - name: REGISTRY_STORAGE_FILESYSTEM_ROOTDIRECTORY
              value: "/var/lib/registry"
            - name: SSL_CERT_FILE
              value: "/etc/registry-ca/ca.pem"
          ports:
            - containerPort: 5000
              protocol: TCP
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: 20m
              memory: 32Mi
            limits:
              cpu: 200m
              memory: 128Mi
          readinessProbe:
            httpGet:
              path: /v2/
              port: 5000
            initialDelaySeconds: 2
            periodSeconds: 3
          volumeMounts:
            - name: ca
              mountPath: /etc/registry-ca
              readOnly: true
            - name: cache
              mountPath: /var/lib/registry
      volumes:
        - name: ca
          configMap:
            name: registry-ca
        - name: cache
          emptyDir:
            sizeLimit: 512Mi
EOF
kubectl -n "$NS_CORE" rollout status deploy/oci-pull-proxy --timeout="$WAIT_TIMEOUT"

printf '==> [3/8] Packaging and pushing OCI charts (nexus-kernel, boundary, vcluster%s) into in-cluster registry\n' \
  "$([ -n "$ADAPTERS_SPEC" ] && printf ', adapter' || true)"
NEED_REGISTRY_PF=0
if [ -n "$KERNEL_CHART_DIR" ] || [ -z "$BOUNDARY_CHART_DIGEST" ] || [ -z "$VCLUSTER_CHART_DIGEST" ] || [ -z "$VCLUSTER_RING1_CHART_DIGEST" ]; then
  NEED_REGISTRY_PF=1
fi
if [ -n "$ADAPTERS_SPEC" ] && [ -z "$ADAPTER_CHART_DIGEST" ]; then
  NEED_REGISTRY_PF=1
fi
if [ "$NEED_REGISTRY_PF" -eq 1 ]; then
  mkdir -p "${TMPDIR_CORE}/charts"
  PF_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  kubectl -n "$NS_REG" port-forward svc/oci-registry "${PF_PORT}:5000" >"${TMPDIR_CORE}/pf-reg.log" 2>&1 &
  PF_PID="$!"
  python3 - "$PF_PORT" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
deadline = time.monotonic() + 30.0
while time.monotonic() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.0):
            sys.exit(0)
    except OSError:
        time.sleep(0.25)
raise SystemExit("error: port-forward to oci-registry did not become ready")
PY

  if [ -n "$KERNEL_CHART_DIR" ]; then
    mkdir -p "${TMPDIR_CORE}/charts/kernel"
    TZ=UTC helm package "$KERNEL_CHART_DIR" --destination "${TMPDIR_CORE}/charts/kernel" >/dev/null
    CHART_TGZ="$(find "${TMPDIR_CORE}/charts/kernel" -maxdepth 1 -type f -name '*.tgz' | head -n 1)"
    if [ -z "$CHART_TGZ" ] || [ ! -f "$CHART_TGZ" ]; then
      printf 'error: helm package did not produce a .tgz chart archive from %s\n' "$KERNEL_CHART_DIR" >&2
      exit 1
    fi
    PUSHED_CHART_DIGEST="$(python3 "${SCRIPT_DIR}/oci-push.py" \
      --connect-port "$PF_PORT" \
      --sni-host "oci-registry.${NS_REG}.svc.cluster.local" \
      --host-header "oci-registry.${NS_REG}.svc.cluster.local:5000" \
      --ca-file "${TMPDIR_CORE}/reg-ca.pem" \
      push-chart \
      --archive "$CHART_TGZ" \
      --repo "charts/nexus-kernel" \
      --expected-digest "$KERNEL_CHART_DIGEST")"
    KERNEL_CHART_DIGEST="$PUSHED_CHART_DIGEST"
  fi

  if [ -z "$BOUNDARY_CHART_DIGEST" ]; then
    mkdir -p "${TMPDIR_CORE}/charts/boundary"
    TZ=UTC helm package "${REPO_ROOT}/charts/boundary" --destination "${TMPDIR_CORE}/charts/boundary" >/dev/null
    BOUNDARY_TGZ="$(find "${TMPDIR_CORE}/charts/boundary" -maxdepth 1 -type f -name '*.tgz' | head -n 1)"
    if [ -z "$BOUNDARY_TGZ" ] || [ ! -f "$BOUNDARY_TGZ" ]; then
      printf 'error: helm package did not produce a .tgz chart archive from charts/boundary\n' >&2
      exit 1
    fi
    BOUNDARY_CHART_DIGEST="$(python3 "${SCRIPT_DIR}/oci-push.py" \
      --connect-port "$PF_PORT" \
      --sni-host "oci-registry.${NS_REG}.svc.cluster.local" \
      --host-header "oci-registry.${NS_REG}.svc.cluster.local:5000" \
      --ca-file "${TMPDIR_CORE}/reg-ca.pem" \
      push-chart \
      --archive "$BOUNDARY_TGZ" \
      --repo "charts/boundary")"
  fi

  push_vcluster_ring_chart() {
    local vc_ver="$1"
    local supplied_tgz="$2"
    local expected_tgz_sha=""
    expected_tgz_sha="$(awk -v v="$vc_ver" '$1 == "#" && $2 == "archive-sha256:" && $3 == "vcluster" && $4 == v { print $5 }' "${REPO_ROOT}/deps.txt")"
    if [ -z "$expected_tgz_sha" ]; then
      printf 'error: deps.txt has no archive-sha256 pin for vcluster %s\n' "$vc_ver" >&2
      exit 1
    fi
    local tgz_path="$supplied_tgz"
    if [ -z "$tgz_path" ]; then
      mkdir -p "${TMPDIR_CORE}/charts/vcluster-${vc_ver}"
      helm pull --repo https://charts.loft.sh vcluster --version "$vc_ver" --destination "${TMPDIR_CORE}/charts/vcluster-${vc_ver}" >/dev/null
      tgz_path="${TMPDIR_CORE}/charts/vcluster-${vc_ver}/vcluster-${vc_ver}.tgz"
    fi
    local actual_tgz_sha=""
    actual_tgz_sha="sha256:$(python3 -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$tgz_path")"
    if [ "$actual_tgz_sha" != "$expected_tgz_sha" ]; then
      printf 'error: vcluster %s archive SHA-256 mismatch: %s != %s (deps.txt)\n' "$vc_ver" "$actual_tgz_sha" "$expected_tgz_sha" >&2
      exit 1
    fi
    python3 "${SCRIPT_DIR}/oci-push.py" \
      --connect-port "$PF_PORT" \
      --sni-host "oci-registry.${NS_REG}.svc.cluster.local" \
      --host-header "oci-registry.${NS_REG}.svc.cluster.local:5000" \
      --ca-file "${TMPDIR_CORE}/reg-ca.pem" \
      push-chart \
      --archive "$tgz_path" \
      --repo "charts/vcluster"
  }

  if [ -z "$VCLUSTER_CHART_DIGEST" ]; then
    VCLUSTER_CHART_DIGEST="$(push_vcluster_ring_chart "0.38.0" "$VCLUSTER_CHART_TGZ")"
  fi
  if [ -z "$VCLUSTER_RING1_CHART_DIGEST" ]; then
    VCLUSTER_RING1_CHART_DIGEST="$(push_vcluster_ring_chart "0.37.7" "$VCLUSTER_RING1_CHART_TGZ")"
  fi

  if [ -n "$ADAPTERS_SPEC" ] && [ -z "$ADAPTER_CHART_DIGEST" ]; then
    mkdir -p "${TMPDIR_CORE}/charts/adapter"
    TZ=UTC helm package "${REPO_ROOT}/charts/adapter" --destination "${TMPDIR_CORE}/charts/adapter" >/dev/null
    ADAPTER_TGZ="$(find "${TMPDIR_CORE}/charts/adapter" -maxdepth 1 -type f -name '*.tgz' | head -n 1)"
    if [ -z "$ADAPTER_TGZ" ] || [ ! -f "$ADAPTER_TGZ" ]; then
      printf 'error: helm package did not produce a .tgz chart archive from charts/adapter\n' >&2
      exit 1
    fi
    ADAPTER_CHART_DIGEST="$(python3 "${SCRIPT_DIR}/oci-push.py" \
      --connect-port "$PF_PORT" \
      --sni-host "oci-registry.${NS_REG}.svc.cluster.local" \
      --host-header "oci-registry.${NS_REG}.svc.cluster.local:5000" \
      --ca-file "${TMPDIR_CORE}/reg-ca.pem" \
      push-chart \
      --archive "$ADAPTER_TGZ" \
      --repo "charts/adapter")"
  fi

  kill "$PF_PID" >/dev/null 2>&1 || true
  PF_PID=""
fi
validate_digest "KERNEL_CHART_DIGEST" "$KERNEL_CHART_DIGEST"
validate_digest "BOUNDARY_CHART_DIGEST" "$BOUNDARY_CHART_DIGEST"
validate_digest "VCLUSTER_CHART_DIGEST" "$VCLUSTER_CHART_DIGEST"
validate_digest "VCLUSTER_RING1_CHART_DIGEST" "$VCLUSTER_RING1_CHART_DIGEST"
printf '    nexus-kernel chart pinned at oci://oci-registry.%s.svc.cluster.local:5000/charts/nexus-kernel@%s\n' "$NS_REG" "$KERNEL_CHART_DIGEST"
printf '    boundary chart pinned at oci://oci-registry.%s.svc.cluster.local:5000/charts/boundary@%s\n' "$NS_REG" "$BOUNDARY_CHART_DIGEST"
printf '    vcluster ring-0/ring-1 charts pinned at %s / %s\n' "$VCLUSTER_CHART_DIGEST" "$VCLUSTER_RING1_CHART_DIGEST"
if [ -n "$ADAPTERS_SPEC" ]; then
  validate_digest "ADAPTER_CHART_DIGEST" "$ADAPTER_CHART_DIGEST"
  printf '    adapter chart pinned at oci://oci-registry.%s.svc.cluster.local:5000/charts/adapter@%s\n' "$NS_REG" "$ADAPTER_CHART_DIGEST"
fi

printf '==> [4/8] Deploying ClusterSPIFFEID/nexus-kernel and throwaway key-stand-in signer\n'
cat <<EOF | kubectl apply -f -
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterSPIFFEID
metadata:
  name: nexus-kernel
  labels:
    app.kubernetes.io/part-of: throwaway-core
spec:
  spiffeIDTemplate: "spiffe://${TRUST_DOMAIN}/${KERNEL_PATH}"
  namespaceSelector:
    matchLabels:
      kubernetes.io/metadata.name: "${NS_CORE}"
  podSelector:
    matchLabels:
      app.kubernetes.io/name: nexus-kernel
      app.kubernetes.io/component: node
---
apiVersion: v1
kind: Service
metadata:
  name: key-stand-in
  namespace: "${NS_CORE}"
  labels:
    app.kubernetes.io/name: key-stand-in
    app.kubernetes.io/part-of: throwaway-core
spec:
  type: ClusterIP
  selector:
    app.kubernetes.io/name: key-stand-in
  ports:
    - name: signer
      port: 8080
      targetPort: 8080
      protocol: TCP
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: key-stand-in
  namespace: "${NS_CORE}"
  labels:
    app.kubernetes.io/name: key-stand-in
    app.kubernetes.io/part-of: throwaway-core
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: key-stand-in
  policyTypes: [Ingress, Egress]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: nexus-kernel
              app.kubernetes.io/component: node
      ports:
        - port: 8080
          protocol: TCP
  egress: []
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: key-stand-in
  namespace: "${NS_CORE}"
  labels:
    app.kubernetes.io/name: key-stand-in
    app.kubernetes.io/part-of: throwaway-core
spec:
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: key-stand-in
  template:
    metadata:
      labels:
        app.kubernetes.io/name: key-stand-in
        app.kubernetes.io/part-of: throwaway-core
    spec:
      automountServiceAccountToken: false
      enableServiceLinks: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: key-stand-in
          image: "localhost:${PULL_PROXY_NODEPORT}/nexus/key-stand-in@${SIGNER_DIGEST}"
          imagePullPolicy: IfNotPresent
          args: ["0.0.0.0:8080", "node-1"]
          ports:
            - name: signer
              containerPort: 8080
              protocol: TCP
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: 10m
              memory: 16Mi
            limits:
              cpu: 100m
              memory: 64Mi
          readinessProbe:
            tcpSocket:
              port: 8080
            initialDelaySeconds: 1
            periodSeconds: 2
EOF
kubectl -n "$NS_CORE" rollout status deploy/key-stand-in --timeout="$WAIT_TIMEOUT"

SIGNER_JSON=""
for _ in 1 2 3 4 5 6 7 8 9 10; do
  SIGNER_JSON="$(kubectl -n "$NS_CORE" logs deploy/key-stand-in 2>/dev/null | head -n 1 || true)"
  if [ -n "$SIGNER_JSON" ]; then
    break
  fi
  sleep 1
done
if [ -z "$SIGNER_JSON" ]; then
  printf 'error: key-stand-in did not emit its public-key declaration JSON\n' >&2
  exit 1
fi

HAS_GATEWAY_CRD=0
if kubectl get crd agentgatewaypolicies.agentgateway.dev >/dev/null 2>&1 \
  && kubectl get crd httproutes.gateway.networking.k8s.io >/dev/null 2>&1; then
  HAS_GATEWAY_CRD=1
fi

CTRL_GIT_TOKEN_SECRET=""
if [ -n "$CONTROLLER_GIT_TOKEN_FILE" ]; then
  if [ ! -s "$CONTROLLER_GIT_TOKEN_FILE" ]; then
    printf 'error: THROWAWAY_CONTROLLER_GIT_TOKEN_FILE=%q is missing or empty\n' "$CONTROLLER_GIT_TOKEN_FILE" >&2
    exit 1
  fi
  tr -d '\r\n' < "$CONTROLLER_GIT_TOKEN_FILE" > "${TMPDIR_CORE}/ctrl-git-token"
  if [ ! -s "${TMPDIR_CORE}/ctrl-git-token" ]; then
    printf 'error: THROWAWAY_CONTROLLER_GIT_TOKEN_FILE=%q contains only whitespace\n' "$CONTROLLER_GIT_TOKEN_FILE" >&2
    exit 1
  fi
  CTRL_GIT_TOKEN_SECRET="git-api-token"
fi

if [ -n "$ARGOCD_GIT_TOKEN_FILE" ]; then
  if [ ! -s "$ARGOCD_GIT_TOKEN_FILE" ]; then
    printf 'error: THROWAWAY_ARGOCD_GIT_TOKEN_FILE=%q is missing or empty\n' "$ARGOCD_GIT_TOKEN_FILE" >&2
    exit 1
  fi
  tr -d '\r\n' < "$ARGOCD_GIT_TOKEN_FILE" > "${TMPDIR_CORE}/argocd-git-token"
  if [ ! -s "${TMPDIR_CORE}/argocd-git-token" ]; then
    printf 'error: THROWAWAY_ARGOCD_GIT_TOKEN_FILE=%q contains only whitespace\n' "$ARGOCD_GIT_TOKEN_FILE" >&2
    exit 1
  fi
  kubectl -n "$NS_DELIVERY" create secret generic repo-declarations \
    --from-literal=type=git \
    --from-literal="url=https://forgejo.${NS_GIT}.svc.cluster.local:3000/${DECLARATION_REPO}.git" \
    --from-literal="username=${ARGOCD_GIT_USERNAME}" \
    --from-file=password="${TMPDIR_CORE}/argocd-git-token" \
    --dry-run=client -o yaml | kubectl apply -f -
  kubectl -n "$NS_DELIVERY" label secret repo-declarations \
    "argocd.argoproj.io/secret-type=repository" \
    "app.kubernetes.io/part-of=throwaway-core" --overwrite >/dev/null
fi

if [ "$SKIP_REPO_PREFLIGHT" != "1" ] && [ "$SKIP_REPO_PREFLIGHT" != "true" ]; then
  DECL_REPO_LOWER="$(printf '%s' "$DECLARATION_REPO" | tr '[:upper:]' '[:lower:]')"
  if ! kubectl -n "$NS_GIT" exec forgejo-0 -- sh -c 'test -d "/var/lib/gitea/git/repositories/$1.git" || test -d "/var/lib/gitea/data/gitea-repositories/$1.git"' _ "$DECL_REPO_LOWER" >/dev/null 2>&1; then
    printf 'error: Forgejo declaration repository %s does not exist under /var/lib/gitea in %s/forgejo-0 yet; create it with an initial commit on %s before running core-up.sh (or set THROWAWAY_SKIP_REPO_PREFLIGHT=1)\n' \
      "$DECLARATION_REPO" "$NS_GIT" "$DECLARATION_REVISION" >&2
    exit 1
  fi
fi

RENDER_ARGS=(
  --kernel-values "${DEPLOY_DIR}/kernel-values.yaml"
  --installation-file "${DEPLOY_DIR}/installation-kernel.yaml"
  --signer-json "$SIGNER_JSON"
  --chart-digest "$KERNEL_CHART_DIGEST"
  --controller-digest "$CTRL_DIGEST"
  --factory "$FACTORY"
  --installation-name "$INSTALLATION_NAME"
  --trust-domain "$TRUST_DOMAIN"
  --kernel-path "$KERNEL_PATH"
  --label-prefix "$LABEL_PREFIX"
  --entry-domain "$ENTRY_DOMAIN"
  --realm "$REALM"
  --declaration-repo "$DECLARATION_REPO"
  --declaration-revision "$DECLARATION_REVISION"
  --git-status-context "$GIT_STATUS_CONTEXT"
  --core-release "$CORE_RELEASE"
  --ns-core "$NS_CORE"
  --ns-ctrl "$NS_CTRL"
  --ns-reg "$NS_REG"
  --ns-git "$NS_GIT"
  --ns-id "$NS_ID"
  --ns-delivery "$NS_DELIVERY"
  --pull-proxy-nodeport "$PULL_PROXY_NODEPORT"
  --operator-subject "$OPERATOR_SUBJECT"
  --operator-capabilities "$OPERATOR_CAPABILITIES"
  --operator-tasks "$OPERATOR_TASKS"
  --adapters "$ADAPTERS_SPEC"
  --adapter-chart-digest "$ADAPTER_CHART_DIGEST"
  --adapter-spiffe-helper-image "$ADAPTER_SPIFFE_HELPER_IMAGE"
  --data-classes "$DATA_CLASSES"
  --storage-class "$STORAGE_CLASS"
  --snapshot-class "$SNAPSHOT_CLASS"
  --views-key-secret "$VIEWS_KEY_SECRET"
  "--kernel-service-account=${KERNEL_SERVICE_ACCOUNT}"
  "--kernel-oidc-client-id=${KERNEL_OIDC_CLIENT_ID}"
  "--kernel-oidc-scope=${KERNEL_OIDC_SCOPE}"
  --controller-git-token-secret "$CTRL_GIT_TOKEN_SECRET"
  "--controller-oidc-scope=${CONTROLLER_OIDC_SCOPE}"
  --extra-gate-rules-file "$EXTRA_GATE_RULES_FILE"
  --extra-gate-classes-json "$EXTRA_GATE_CLASSES_JSON"
  --extra-keys-file "$EXTRA_KEYS_FILE"
  --modules-dir "$MODULES_DIR"
  --out-module-configmaps "${TMPDIR_CORE}/module-configmaps.yaml"
  --boundary-chart-digest "$BOUNDARY_CHART_DIGEST"
  --vcluster-chart-digest "$VCLUSTER_CHART_DIGEST"
  --vcluster-ring1-chart-digest "$VCLUSTER_RING1_CHART_DIGEST"
  --out-application "${TMPDIR_CORE}/kernel-application.yaml"
  --out-values-object "${TMPDIR_CORE}/kernel-values-object.yaml"
  --out-installation-overlay "${TMPDIR_CORE}/live-host-overlay.yaml"
  --out-key-list "${TMPDIR_CORE}/key-list.json"
)
python3 "${SCRIPT_DIR}/render-core.py" "${RENDER_ARGS[@]}"

if [ -n "$VALUES_OBJECT_OUT" ]; then
  cp "${TMPDIR_CORE}/kernel-values-object.yaml" "$VALUES_OBJECT_OUT"
  chmod 0644 "$VALUES_OBJECT_OUT"
fi

if [ -s "${TMPDIR_CORE}/module-configmaps.yaml" ]; then
  printf '    applying sharded wasm-core/1 module ConfigMaps in %s (server-side apply)\n' "$NS_CORE"
  kubectl apply --server-side --field-manager=throwaway-core-modules -f "${TMPDIR_CORE}/module-configmaps.yaml"
fi

printf '==> [5/8] Applying declarative multi-source Argo CD Application/kernel in %s and awaiting Synced+Healthy\n' "$NS_DELIVERY"
kubectl apply -f "${TMPDIR_CORE}/kernel-application.yaml"

# Extract expected wasm-core/1 module ConfigMap names before waiting so re-runs with changed
# modules never prune against a stale Synced+Healthy status before the new Deployment spec lands.
ACTIVE_MODULE_CMS="$(python3 - "${TMPDIR_CORE}/kernel-values-object.yaml" <<'PY'
import sys, yaml
doc = yaml.safe_load(open(sys.argv[1], encoding="utf-8")) or {}
for cm in (doc.get("modules") or {}).get("configMaps") or []:
    print(cm)
PY
)"

# Wait for Argo CD Application/kernel to reach Synced + Healthy (reconciling Layer-1
# $declaration/kernel/enterprise.generated.yaml beneath Layer-2 valuesObject), AND for
# deploy/${CORE_RELEASE}-node to observe its latest generation with projected `modules` volume
# sources matching ACTIVE_MODULE_CMS before rollout verification and ConfigMap pruning.
SYNC_DEADLINE_SECS="${THROWAWAY_SYNC_WAIT_SECONDS:-240}"
SYNC_OK=0
DEPLOY_SPEC_OK=0
for _ in $(seq 1 "$(( (SYNC_DEADLINE_SECS + 2) / 3 ))"); do
  APP_SYNC="$(kubectl -n "$NS_DELIVERY" get application kernel -o jsonpath='{.status.sync.status}' 2>/dev/null || true)"
  APP_HEALTH="$(kubectl -n "$NS_DELIVERY" get application kernel -o jsonpath='{.status.health.status}' 2>/dev/null || true)"
  if [ "$APP_SYNC" = "Synced" ] && [ "$APP_HEALTH" = "Healthy" ]; then
    DEPLOY_JSON="$(kubectl -n "$NS_CORE" get deploy "${CORE_RELEASE}-node" -o json 2>/dev/null || true)"
    if [ -n "$DEPLOY_JSON" ] && python3 "${SCRIPT_DIR}/render-core.py" --check-deploy-modules "$ACTIVE_MODULE_CMS" <<< "$DEPLOY_JSON"; then
      SYNC_OK=1
      DEPLOY_SPEC_OK=1
      break
    fi
  fi
  sleep 3
done
if [ "$SYNC_OK" -ne 1 ] || [ "$DEPLOY_SPEC_OK" -ne 1 ]; then
  printf 'error: Argo CD Application/kernel in %s or deploy/%s-node module projection did not converge within %ss (sync=%s health=%s deploy_spec_ok=%s)\n' \
    "$NS_DELIVERY" "$CORE_RELEASE" "$SYNC_DEADLINE_SECS" "${APP_SYNC:-unknown}" "${APP_HEALTH:-unknown}" "$DEPLOY_SPEC_OK" >&2
  kubectl -n "$NS_DELIVERY" get application kernel -o yaml >&2 || true
  kubectl -n "$NS_CORE" get deploy "${CORE_RELEASE}-node" -o yaml >&2 || true
  exit 1
fi
kubectl -n "$NS_CORE" rollout status "deploy/${CORE_RELEASE}-node" --timeout="$WAIT_TIMEOUT"

# Prune superseded wasm-core/1 module ConfigMaps only after the new node Deployment rollout succeeds.
EXISTING_MODULE_CMS="$(kubectl -n "$NS_CORE" get configmap \
  -l "app.kubernetes.io/part-of=throwaway-core,app.kubernetes.io/component=wasm-modules,app.kubernetes.io/instance=${CORE_RELEASE}" \
  -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null || true)"
while IFS= read -r existing_cm; do
  [ -n "$existing_cm" ] || continue
  if ! grep -Fxq -- "$existing_cm" <<< "$ACTIVE_MODULE_CMS"; then
    kubectl -n "$NS_CORE" delete configmap "$existing_cm" --ignore-not-found >/dev/null
  fi
done <<< "$EXISTING_MODULE_CMS"

printf '==> [6/8] Preparing %s namespace and deploying charts/installation (2x workspace-controller)\n' "$NS_CTRL"
kubectl create namespace "$NS_CTRL" --dry-run=client -o yaml | kubectl apply -f -
kubectl label namespace "$NS_CTRL" \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/warn=restricted \
  --overwrite >/dev/null

if ! kubectl -n "$NS_CTRL" get secret git-webhook-hmac >/dev/null 2>&1; then
  openssl rand -hex 32 | tr -d '\n' > "${TMPDIR_CORE}/git-webhook-hmac"
  kubectl -n "$NS_CTRL" create secret generic git-webhook-hmac \
    --from-file=current="${TMPDIR_CORE}/git-webhook-hmac"
fi
if [ -n "$CTRL_GIT_TOKEN_SECRET" ]; then
  kubectl -n "$NS_CTRL" create secret generic "$CTRL_GIT_TOKEN_SECRET" \
    --from-file=token="${TMPDIR_CORE}/ctrl-git-token" \
    --dry-run=client -o yaml | kubectl apply -f -
fi
kubectl -n "$NS_CTRL" create configmap nexus-cell-key-list \
  --from-file=key-list.json="${TMPDIR_CORE}/key-list.json" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "$NS_CTRL" create configmap git-ca \
  --from-file=ca.crt="${TMPDIR_CORE}/git-ca.pem" \
  --from-file=ca.pem="${TMPDIR_CORE}/git-ca.pem" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "$NS_CTRL" create configmap identity-ca \
  --from-file=ca.crt="${TMPDIR_CORE}/id-ca.pem" \
  --from-file=ca.pem="${TMPDIR_CORE}/id-ca.pem" \
  --dry-run=client -o yaml | kubectl apply -f -

if [ "$HAS_GATEWAY_CRD" -eq 0 ]; then
  printf '    notice: agentgateway/HTTPRoute CRDs absent; skipping gateway policy manifests (run make throwaway-gateway-up for Core Gateway)\n'
fi
helm template throwaway-inst "${REPO_ROOT}/charts/installation" \
  -f "${DEPLOY_DIR}/controller-values.yaml" \
  -f "${TMPDIR_CORE}/live-host-overlay.yaml" \
  | python3 -c '
import sys, yaml
skip = set()
if sys.argv[1] == "0":
    skip.update({"AgentgatewayPolicy", "HTTPRoute"})
docs = [d for d in yaml.safe_load_all(sys.stdin) if isinstance(d, dict) and d.get("kind") not in skip]
yaml.safe_dump_all(docs, sys.stdout, sort_keys=False)
' "$HAS_GATEWAY_CRD" \
  | kubectl apply --server-side --force-conflicts -f -

printf '==> [7/8] Waiting for 2x workspace-controller rollout in %s\n' "$NS_CTRL"
kubectl -n "$NS_CTRL" rollout status deploy/workspace-controller --timeout="$WAIT_TIMEOUT"

SHOULD_CONFIG_HOOKS=0
if [ "$CONFIGURE_FORGEJO_HOOKS" = "0" ] || [ "$CONFIGURE_FORGEJO_HOOKS" = "false" ]; then
  SHOULD_CONFIG_HOOKS=0
elif [ "$CONFIGURE_FORGEJO_HOOKS" = "1" ] || [ "$CONFIGURE_FORGEJO_HOOKS" = "true" ]; then
  SHOULD_CONFIG_HOOKS=1
elif [ -n "$FORGEJO_ADMIN_TOKEN_FILE" ] && [ "$SKIP_REPO_PREFLIGHT" != "1" ] && [ "$SKIP_REPO_PREFLIGHT" != "true" ]; then
  SHOULD_CONFIG_HOOKS=1
fi

if [ "$SHOULD_CONFIG_HOOKS" -eq 1 ]; then
  printf '==> [8/8] Configuring Forgejo webhook and branch protection on %s (%s)\n' "$DECLARATION_REPO" "$DECLARATION_REVISION"
  if [ ! -s "$FORGEJO_ADMIN_TOKEN_FILE" ]; then
    printf 'error: Forgejo admin/repo token file %q is missing or empty\n' "$FORGEJO_ADMIN_TOKEN_FILE" >&2
    exit 1
  fi
  umask 077
  tr -d '\r\n' < "$FORGEJO_ADMIN_TOKEN_FILE" > "${TMPDIR_CORE}/forgejo-admin-token"
  if [ ! -s "${TMPDIR_CORE}/forgejo-admin-token" ]; then
    printf 'error: Forgejo admin/repo token file %q contains only whitespace\n' "$FORGEJO_ADMIN_TOKEN_FILE" >&2
    exit 1
  fi
  kubectl -n "$NS_CTRL" get secret git-webhook-hmac -o jsonpath='{.data.current}' | base64 -d > "${TMPDIR_CORE}/live-webhook-hmac"
  if [ ! -s "${TMPDIR_CORE}/live-webhook-hmac" ]; then
    printf 'error: %s/git-webhook-hmac secret key `current` is empty\n' "$NS_CTRL" >&2
    exit 1
  fi
  FG_PF_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  kubectl -n "$NS_GIT" port-forward svc/forgejo "${FG_PF_PORT}:3000" >"${TMPDIR_CORE}/pf-forgejo.log" 2>&1 &
  PF_PID="$!"
  python3 - "$FG_PF_PORT" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
deadline = time.monotonic() + 30.0
while time.monotonic() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.0):
            sys.exit(0)
    except OSError:
        time.sleep(0.25)
raise SystemExit("error: port-forward to forgejo did not become ready")
PY
  python3 "${SCRIPT_DIR}/configure-forgejo-repo.py" \
    --repo "$DECLARATION_REPO" \
    --branch "$DECLARATION_REVISION" \
    --webhook-url "http://workspace-controller.${NS_CTRL}.svc.cluster.local:8080/webhooks/git" \
    --webhook-secret-file "${TMPDIR_CORE}/live-webhook-hmac" \
    --token-file "${TMPDIR_CORE}/forgejo-admin-token" \
    --status-context "$GIT_STATUS_CONTEXT" \
    --extra-status-context "$EXTRA_STATUS_CONTEXTS" \
    --connect-host 127.0.0.1 \
    --connect-port "$FG_PF_PORT" \
    --sni-host "forgejo.${NS_GIT}.svc.cluster.local" \
    --host-header "forgejo.${NS_GIT}.svc.cluster.local:3000" \
    --ca-file "${TMPDIR_CORE}/git-ca.pem"
  kill "$PF_PID" >/dev/null 2>&1 || true
  PF_PID=""
else
  printf 'WARNING: [8/8] Skipping Forgejo webhook and branch protection; provide a separate THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE (never the controller git token) or run deploy/throwaway-host/scripts/configure-forgejo-repo.py manually\n' >&2
fi

printf '==> Throwaway core (%s, Application/kernel Synced+Healthy for factory=%s) and workspace-controller (%s) are Ready.\n' \
  "$NS_CORE" "$FACTORY" "$NS_CTRL"
