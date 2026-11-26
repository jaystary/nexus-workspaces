#!/usr/bin/env bash
# Feature: WS-INST-3
# Idempotent bring-up for the declarative single-node throwaway-host base composition.
# Generates ephemeral PKI and service credentials strictly at apply time into cluster Secrets
# (never committed to Git), applies pinned upstream CRDs via server-side apply, installs the
# digest-pinned Helm chart, and waits for every base service to become Ready.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHART_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
RELEASE_NAME="${THROWAWAY_RELEASE_NAME:-throwaway-base}"
VALUES_FILE="${THROWAWAY_VALUES_FILE:-}"
TRUST_DOMAIN="${THROWAWAY_TRUST_DOMAIN:-}"
WAIT_TIMEOUT="${THROWAWAY_WAIT_TIMEOUT:-300s}"
RETAIN_SC="${THROWAWAY_RETAIN_SC:-local-path-retain}"

NS_REG="${THROWAWAY_NS_REGISTRY:-registry-sys}"
NS_DB="${THROWAWAY_NS_DB:-db-sys}"
NS_SPIRE="${THROWAWAY_NS_SPIRE:-spire-sys}"
NS_GIT="${THROWAWAY_NS_GIT:-git-sys}"
NS_ID="${THROWAWAY_NS_IDENTITY:-id-sys}"
NS_DELIVERY="${THROWAWAY_NS_DELIVERY:-argocd-sys}"
NS_OBS="${THROWAWAY_NS_OBSERVABILITY:-obs-sys}"
CILIUM_CHART_VERSION="1.20.5"
CILIUM_CHART_DIGEST="sha256:873a782bf1064b08fbb05f64c4ed50fcb66d6f05f981f817bddd91f038b69935"
CILIUM_CHART_TGZ="${THROWAWAY_CILIUM_CHART_TGZ:-}"
CILIUM_POD_CIDR="${THROWAWAY_CILIUM_POD_CIDR:-}"
CILIUM_AGENT_DIGEST="sha256:aa72499f075ad729947ea91b026218aceba24f1a8e4534bf36b8368c7c561526"
CILIUM_OPERATOR_DIGEST="sha256:c6e7de6665aa9701db86c4fe46828a75a0d167afe084a9ffb5bce34b2c4fa8c4"
CILIUM_ENVOY_TAG="v1.39.6-1794557904-dee711ff0e84b106edd0abcdd71961af1b870359"
CILIUM_ENVOY_DIGEST="sha256:bdef13043ebaa7b9dcd8e3a86be41080bb5369e017cd759a12daf89e2b8fafe7"

for cmd in kubectl helm openssl; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    printf 'error: required command `%s` is not installed\n' "$cmd" >&2
    exit 1
  fi
done

if [ -z "${KUBECONFIG:-}" ] && [ ! -f "${HOME}/.kube/config" ]; then
  printf 'error: set KUBECONFIG to target the throwaway host cluster\n' >&2
  exit 1
fi

printf '==> [1/6] Ensuring pinned Cilium %s CNI and CiliumNetworkPolicy CRD are Ready (#123)\n' "$CILIUM_CHART_VERSION"
kubectl get nodes >/dev/null
FLANNEL_BACKEND="$(kubectl get nodes -o jsonpath='{.items[0].metadata.annotations.flannel\.alpha\.coreos\.com/backend-type}' 2>/dev/null || true)"
if [ -n "$FLANNEL_BACKEND" ]; then
  printf 'error: node has flannel backend %q active (k3s embedded kube-router drops CiliumNetworkPolicy-only traffic); provision the k3s throwaway host with --flannel-backend=none --disable-network-policy (#123)\n' "$FLANNEL_BACKEND" >&2
  exit 1
fi
CILIUM_CHART_REF="oci://quay.io/cilium/charts/cilium:${CILIUM_CHART_VERSION}@${CILIUM_CHART_DIGEST}"
CILIUM_HELM_ARGS=(
  upgrade --install cilium
)
if [ -n "$CILIUM_CHART_TGZ" ]; then
  if [ ! -f "$CILIUM_CHART_TGZ" ]; then
    printf 'error: THROWAWAY_CILIUM_CHART_TGZ=%q not found\n' "$CILIUM_CHART_TGZ" >&2
    exit 1
  fi
  CILIUM_HELM_ARGS+=("$CILIUM_CHART_TGZ")
else
  CILIUM_HELM_ARGS+=("$CILIUM_CHART_REF")
fi
CILIUM_HELM_ARGS+=(
  --namespace kube-system
  --set "image.repository=quay.io/cilium/cilium"
  --set "image.tag=v${CILIUM_CHART_VERSION}"
  --set "image.digest=${CILIUM_AGENT_DIGEST}"
  --set "image.useDigest=true"
  --set "operator.replicas=1"
  --set "operator.image.repository=quay.io/cilium/operator"
  --set "operator.image.tag=v${CILIUM_CHART_VERSION}"
  --set "operator.image.genericDigest=${CILIUM_OPERATOR_DIGEST}"
  --set "operator.image.useDigest=true"
  --set "envoy.image.repository=quay.io/cilium/cilium-envoy"
  --set "envoy.image.tag=${CILIUM_ENVOY_TAG}"
  --set "envoy.image.digest=${CILIUM_ENVOY_DIGEST}"
  --set "envoy.image.useDigest=true"
  --set "l7Proxy=true"
  --set "kubeProxyReplacement=false"
  --set "dnsProxy.dnsRejectResponseCode=nameError"
  --set "hubble.enabled=false"
)
if [ -n "$CILIUM_POD_CIDR" ]; then
  CILIUM_HELM_ARGS+=(--set "ipam.operator.clusterPoolIPv4PodCIDRList[0]=${CILIUM_POD_CIDR}")
else
  NODE_POD_CIDR="$(kubectl get nodes -o jsonpath='{.items[0].spec.podCIDR}' 2>/dev/null || true)"
  if [ -n "$NODE_POD_CIDR" ]; then
    CILIUM_HELM_ARGS+=(--set "ipam.mode=kubernetes")
  fi
fi
helm "${CILIUM_HELM_ARGS[@]}"
kubectl -n kube-system rollout status daemonset/cilium --timeout="$WAIT_TIMEOUT"
kubectl -n kube-system rollout status deployment/cilium-operator --timeout="$WAIT_TIMEOUT"
for _ in $(seq 1 30); do
  if kubectl get crd ciliumnetworkpolicies.cilium.io >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
kubectl wait --for=condition=Established --timeout="$WAIT_TIMEOUT" crd/ciliumnetworkpolicies.cilium.io
kubectl wait --for=condition=Ready --timeout="$WAIT_TIMEOUT" nodes --all

printf '==> [2/6] Applying pinned base CRDs (server-side)\n'
for crd in "${CHART_DIR}/crds/"*.yaml; do
  [ -f "$crd" ] || continue
  kubectl apply --server-side --force-conflicts -f "$crd"
done

printf '==> [3/6] Ensuring base namespaces exist\n'
for ns in "$NS_REG" "$NS_DB" "$NS_SPIRE" "$NS_GIT" "$NS_ID" "$NS_DELIVERY" "$NS_OBS"; do
  if ! kubectl get namespace "$ns" >/dev/null 2>&1; then
    kubectl create namespace "$ns"
  fi
  kubectl label namespace "$ns" "app.kubernetes.io/managed-by=Helm" --overwrite >/dev/null
  kubectl annotate namespace "$ns" \
    "meta.helm.sh/release-name=${RELEASE_NAME}" \
    "meta.helm.sh/release-namespace=${NS_REG}" \
    --overwrite >/dev/null
done

printf '==> [4/6] Bootstrapping ephemeral throwaway PKI and service credentials (idempotent)\n'
TMPDIR_PKI="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_PKI"' EXIT
chmod 0700 "$TMPDIR_PKI"

if kubectl -n "$NS_DB" get secret throwaway-pki-ca >/dev/null 2>&1; then
  kubectl -n "$NS_DB" get secret throwaway-pki-ca -o jsonpath='{.data.ca\.crt}' | base64 -d > "${TMPDIR_PKI}/ca.crt"
  kubectl -n "$NS_DB" get secret throwaway-pki-ca -o jsonpath='{.data.ca\.key}' | base64 -d > "${TMPDIR_PKI}/ca.key"
  chmod 0600 "${TMPDIR_PKI}/ca.key"
else
  openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 30 \
    -subj "/CN=throwaway-base-ca/O=Throwaway Base" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "${TMPDIR_PKI}/ca.key" \
    -out "${TMPDIR_PKI}/ca.crt" 2>/dev/null
  chmod 0600 "${TMPDIR_PKI}/ca.key"
  kubectl -n "$NS_DB" create secret generic throwaway-pki-ca \
    --from-file=ca.crt="${TMPDIR_PKI}/ca.crt" \
    --from-file=ca.key="${TMPDIR_PKI}/ca.key"
fi

# Publish public CA bundle ConfigMaps (both ca.pem and ca.crt keys for kernel and controller compatibility).
publish_ca_cm() {
  local ns="$1"
  local name="$2"
  kubectl -n "$ns" create configmap "$name" \
    --from-file=ca.pem="${TMPDIR_PKI}/ca.crt" \
    --from-file=ca.crt="${TMPDIR_PKI}/ca.crt" \
    --dry-run=client -o yaml | kubectl apply -f -
}

publish_ca_cm "$NS_DB" "db-ca"
publish_ca_cm "$NS_REG" "registry-ca"
publish_ca_cm "$NS_GIT" "git-ca"
publish_ca_cm "$NS_ID" "identity-ca"

# Argo CD TLS trust ConfigMap for internal HTTPS Forgejo and OCI registry endpoints.
kubectl -n "$NS_DELIVERY" create configmap argocd-tls-certs-cm \
  --from-file="forgejo.${NS_GIT}.svc.cluster.local=${TMPDIR_PKI}/ca.crt" \
  --from-file="oci-registry.${NS_REG}.svc.cluster.local=${TMPDIR_PKI}/ca.crt" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "$NS_DELIVERY" label configmap argocd-tls-certs-cm \
  "app.kubernetes.io/part-of=argocd" \
  "app.kubernetes.io/name=argocd-tls-certs-cm" --overwrite >/dev/null

issue_server_cert() {
  local ns="$1"
  local secret_name="$2"
  local svc="$3"
  if kubectl -n "$ns" get secret "$secret_name" >/dev/null 2>&1; then
    return 0
  fi
  local cn="${svc}.${ns}.svc.cluster.local"
  cat > "${TMPDIR_PKI}/${svc}.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:${svc},DNS:${svc}.${ns},DNS:${svc}.${ns}.svc,DNS:${svc}.${ns}.svc.cluster.local
EOF
  openssl req -newkey rsa:2048 -nodes -sha256 \
    -subj "/CN=${cn}" \
    -keyout "${TMPDIR_PKI}/${svc}.key" \
    -out "${TMPDIR_PKI}/${svc}.csr" 2>/dev/null
  openssl x509 -req -in "${TMPDIR_PKI}/${svc}.csr" \
    -CA "${TMPDIR_PKI}/ca.crt" -CAkey "${TMPDIR_PKI}/ca.key" -CAcreateserial \
    -out "${TMPDIR_PKI}/${svc}.crt" -days 30 -sha256 \
    -extfile "${TMPDIR_PKI}/${svc}.ext" 2>/dev/null
  chmod 0600 "${TMPDIR_PKI}/${svc}.key"
  kubectl -n "$ns" create secret tls "$secret_name" \
    --cert="${TMPDIR_PKI}/${svc}.crt" \
    --key="${TMPDIR_PKI}/${svc}.key"
}

issue_server_cert "$NS_REG" "oci-registry-tls" "oci-registry"
issue_server_cert "$NS_DB" "postgres-tls" "postgres"
issue_server_cert "$NS_GIT" "forgejo-tls" "forgejo"
issue_server_cert "$NS_ID" "keycloak-tls" "keycloak"

rand_hex() {
  openssl rand -hex "$1"
}

if ! kubectl -n "$NS_REG" get secret oci-registry-secret >/dev/null 2>&1; then
  kubectl -n "$NS_REG" create secret generic oci-registry-secret \
    --from-literal="http-secret=$(rand_hex 32)"
fi

if ! kubectl -n "$NS_DB" get secret postgres-credentials >/dev/null 2>&1; then
  kubectl -n "$NS_DB" create secret generic postgres-credentials \
    --from-literal="POSTGRES_PASSWORD=$(rand_hex 24)" \
    --from-literal="FORGEJO_DB_PASSWORD=$(rand_hex 24)" \
    --from-literal="KEYCLOAK_DB_PASSWORD=$(rand_hex 24)" \
    --from-literal="KERN_OWNER_PASSWORD=$(rand_hex 24)" \
    --from-literal="KERN_NODE_PASSWORD=$(rand_hex 24)"
fi

FG_DB_PW="$(kubectl -n "$NS_DB" get secret postgres-credentials -o jsonpath='{.data.FORGEJO_DB_PASSWORD}' | base64 -d)"
KC_DB_PW="$(kubectl -n "$NS_DB" get secret postgres-credentials -o jsonpath='{.data.KEYCLOAK_DB_PASSWORD}' | base64 -d)"
KERN_OWNER_PW="$(kubectl -n "$NS_DB" get secret postgres-credentials -o jsonpath='{.data.KERN_OWNER_PASSWORD}' | base64 -d)"
KERN_NODE_PW="$(kubectl -n "$NS_DB" get secret postgres-credentials -o jsonpath='{.data.KERN_NODE_PASSWORD}' | base64 -d)"

if ! kubectl -n "$NS_DB" get secret kern-db-urls >/dev/null 2>&1; then
  kubectl -n "$NS_DB" create secret generic kern-db-urls \
    --from-literal="owner-url=postgresql://kern_owner:${KERN_OWNER_PW}@postgres.${NS_DB}.svc.cluster.local:5432/kern?sslmode=verify-full&sslrootcert=/etc/db-ca/ca.pem" \
    --from-literal="node-url=postgresql://kern_node:${KERN_NODE_PW}@postgres.${NS_DB}.svc.cluster.local:5432/kern?sslmode=verify-full&sslrootcert=/etc/db-ca/ca.pem"
fi

if ! kubectl -n "$NS_GIT" get secret forgejo-credentials >/dev/null 2>&1; then
  kubectl -n "$NS_GIT" create secret generic forgejo-credentials \
    --from-literal="FORGEJO_DB_PASSWORD=${FG_DB_PW}" \
    --from-literal="FORGEJO_SECRET_KEY=$(rand_hex 32)" \
    --from-literal="FORGEJO_INTERNAL_TOKEN=$(rand_hex 32)" \
    --from-literal="FORGEJO_ADMIN_PASSWORD=$(rand_hex 20)"
fi

if ! kubectl -n "$NS_ID" get secret keycloak-credentials >/dev/null 2>&1; then
  kubectl -n "$NS_ID" create secret generic keycloak-credentials \
    --from-literal="KC_DB_PASSWORD=${KC_DB_PW}" \
    --from-literal="KC_BOOTSTRAP_ADMIN_PASSWORD=$(rand_hex 20)"
fi

if ! kubectl -n "$NS_DELIVERY" get secret argocd-redis >/dev/null 2>&1; then
  kubectl -n "$NS_DELIVERY" create secret generic argocd-redis \
    --from-literal="auth=$(rand_hex 24)"
fi
kubectl -n "$NS_DELIVERY" label secret argocd-redis \
  "app.kubernetes.io/part-of=argocd" \
  "app.kubernetes.io/name=argocd-redis" --overwrite >/dev/null

if ! kubectl -n "$NS_DELIVERY" get secret argocd-secret >/dev/null 2>&1; then
  kubectl -n "$NS_DELIVERY" create secret generic argocd-secret \
    --from-literal="server.secretkey=$(openssl rand -base64 32)"
fi
kubectl -n "$NS_DELIVERY" label secret argocd-secret \
  "app.kubernetes.io/part-of=argocd" \
  "app.kubernetes.io/name=argocd-secret" --overwrite >/dev/null

# Create an empty spire-bundle ConfigMap only if absent (without setting data.bundle.crt)
# so SPIRE Server's k8s_configmap server-side-apply publisher owns data.bundle.crt cleanly.
if ! kubectl -n "$NS_SPIRE" get configmap spire-bundle >/dev/null 2>&1; then
  kubectl -n "$NS_SPIRE" create configmap spire-bundle
fi

printf '==> [5/6] Installing/upgrading throwaway-host-base Helm chart\n'
if [ -n "$TRUST_DOMAIN" ] && kubectl -n "$NS_SPIRE" get configmap spire-server >/dev/null 2>&1; then
  EXISTING_TD="$(kubectl -n "$NS_SPIRE" get configmap spire-server -o jsonpath='{.data.server\.conf}' 2>/dev/null | sed -n 's/.*trust_domain[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)"
  if [ -n "$EXISTING_TD" ] && [ "$EXISTING_TD" != "$TRUST_DOMAIN" ]; then
    printf 'error: %s/spire-server is already initialized for trustDomain=%q (requested %q); tear down base first with THROWAWAY_TEARDOWN_BASE=1 make throwaway-acceptance-down or make throwaway-base-down\n' \
      "$NS_SPIRE" "$EXISTING_TD" "$TRUST_DOMAIN" >&2
    exit 1
  fi
fi
HELM_ARGS=(
  upgrade --install "$RELEASE_NAME" "$CHART_DIR"
  --namespace "$NS_REG"
  --set "storage.retainClassName=${RETAIN_SC}"
  --set "namespaces.registry=${NS_REG}"
  --set "namespaces.db=${NS_DB}"
  --set "namespaces.spire=${NS_SPIRE}"
  --set "namespaces.git=${NS_GIT}"
  --set "namespaces.identity=${NS_ID}"
  --set "namespaces.delivery=${NS_DELIVERY}"
  --set "namespaces.observability=${NS_OBS}"
)
if [ -n "$TRUST_DOMAIN" ]; then
  HELM_ARGS+=(--set "trustDomain=${TRUST_DOMAIN}")
fi
if [ -n "$VALUES_FILE" ]; then
  HELM_ARGS+=(-f "$VALUES_FILE")
fi
helm "${HELM_ARGS[@]}"

printf '==> [6/6] Waiting for base composition components to become Ready\n'
kubectl -n "$NS_REG" rollout status statefulset/oci-registry --timeout="$WAIT_TIMEOUT"
kubectl -n "$NS_DB" rollout status statefulset/postgres --timeout="$WAIT_TIMEOUT"
kubectl -n "$NS_SPIRE" rollout status statefulset/spire-server --timeout="$WAIT_TIMEOUT"

printf '    Waiting for SPIRE Server to publish trust bundle into %s/spire-bundle...\n' "$NS_SPIRE"
for _ in $(seq 1 30); do
  if kubectl -n "$NS_SPIRE" get configmap spire-bundle -o jsonpath='{.data.bundle\.crt}' | grep -q "BEGIN CERTIFICATE"; then
    break
  fi
  sleep 2
done
if ! kubectl -n "$NS_SPIRE" get configmap spire-bundle -o jsonpath='{.data.bundle\.crt}' | grep -q "BEGIN CERTIFICATE"; then
  printf 'error: %s/spire-bundle was not populated with a PEM certificate\n' "$NS_SPIRE" >&2
  exit 1
fi

kubectl -n "$NS_SPIRE" rollout status daemonset/spire-agent --timeout="$WAIT_TIMEOUT"
kubectl -n "$NS_SPIRE" rollout status daemonset/spiffe-csi-driver --timeout="$WAIT_TIMEOUT"
kubectl -n "$NS_GIT" rollout status statefulset/forgejo --timeout="$WAIT_TIMEOUT"
kubectl -n "$NS_ID" rollout status statefulset/keycloak --timeout="$WAIT_TIMEOUT"
kubectl -n "$NS_DELIVERY" rollout status deployment/argocd-redis --timeout="$WAIT_TIMEOUT"
kubectl -n "$NS_DELIVERY" rollout status deployment/argocd-repo-server --timeout="$WAIT_TIMEOUT"
kubectl -n "$NS_DELIVERY" rollout status statefulset/argocd-application-controller --timeout="$WAIT_TIMEOUT"
kubectl -n "$NS_DELIVERY" rollout status deployment/argocd-applicationset-controller --timeout="$WAIT_TIMEOUT"
kubectl -n "$NS_DELIVERY" rollout status deployment/argocd-server --timeout="$WAIT_TIMEOUT"
kubectl -n "$NS_OBS" rollout status deployment/kube-state-metrics --timeout="$WAIT_TIMEOUT"
kubectl -n "$NS_OBS" rollout status statefulset/prometheus --timeout="$WAIT_TIMEOUT"

printf '==> throwaway-host-base is Ready across all base namespaces.\n'
