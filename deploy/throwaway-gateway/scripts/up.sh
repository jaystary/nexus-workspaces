#!/usr/bin/env bash
# Feature: WS2c
# Idempotent bring-up of the Core Gateway add-on (agentgateway v1.7.0 + envoyproxy/ratelimit +
# Valkey + read-only mock OpenAI LLM echo backend) on the single-node throwaway host.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHART_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
RELEASE_NAME="${THROWAWAY_GATEWAY_RELEASE_NAME:-throwaway-gateway}"
NS="${THROWAWAY_NS_GATEWAY:-ws-core}"
ID_NS="${THROWAWAY_NS_IDENTITY:-id-sys}"
GW_NAME="${THROWAWAY_GATEWAY_NAME:-model-gateway}"
INT_GW_NAME="${THROWAWAY_INTERNAL_GATEWAY_NAME:-model-gateway-internal}"
TRUST_DOMAIN="${THROWAWAY_TRUST_DOMAIN:-}"
KERNEL_PATH="${THROWAWAY_KERNEL_PATH:-core/kernel}"
WAIT_TIMEOUT="${THROWAWAY_WAIT_TIMEOUT:-300s}"
CRD_MARK="app.kubernetes.io/managed-by=throwaway-gateway"

for cmd in kubectl helm; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    printf 'error: required command `%s` is not installed\n' "$cmd" >&2
    exit 1
  fi
done

printf '==> [1/5] Applying pinned Gateway API (httproutes, referencegrants) and agentgateway v1.7.0 CRDs\n'
for crd in "${CHART_DIR}/crds/"*.yaml; do
  existed=0
  kubectl get -f "$crd" >/dev/null 2>&1 && existed=1
  kubectl apply --server-side --field-manager=throwaway-gateway -f "$crd"
  if [ "$existed" = 0 ]; then
    kubectl label -f "$crd" "$CRD_MARK" --overwrite >/dev/null
  fi
done
kubectl wait --for=condition=Established --timeout="$WAIT_TIMEOUT" \
  crd/httproutes.gateway.networking.k8s.io \
  crd/referencegrants.gateway.networking.k8s.io \
  crd/agentgatewaybackends.agentgateway.dev \
  crd/agentgatewaymodels.agentgateway.dev \
  crd/agentgatewayparameters.agentgateway.dev \
  crd/agentgatewaypolicies.agentgateway.dev

printf '==> [2/5] Preparing namespace %s and public identity CA bundle\n' "$NS"
if ! kubectl get namespace "$NS" >/dev/null 2>&1; then
  kubectl create namespace "$NS"
fi
if ! kubectl -n "$ID_NS" get configmap identity-ca >/dev/null 2>&1; then
  printf 'error: %s/configmap/identity-ca not found; run make throwaway-base-up first\n' "$ID_NS" >&2
  exit 1
fi
TMP_CA="$(mktemp)"
trap 'rm -f "$TMP_CA"' EXIT
kubectl -n "$ID_NS" get configmap identity-ca -o jsonpath='{.data.ca\.pem}' > "$TMP_CA"
if [ ! -s "$TMP_CA" ]; then
  printf 'error: %s/configmap/identity-ca key ca.pem is empty\n' "$ID_NS" >&2
  exit 1
fi
kubectl -n "$NS" create configmap identity-ca --from-file=ca.crt="$TMP_CA" --dry-run=client -o yaml \
  | kubectl apply --server-side --field-manager=throwaway-gateway -f -

printf '==> [3/5] Installing/upgrading %s into namespace %s\n' "$RELEASE_NAME" "$NS"
helm_args=(
  upgrade --install "$RELEASE_NAME" "$CHART_DIR"
  --namespace "$NS"
  --set "namespace=${NS}"
  --set "identityNamespace=${ID_NS}"
  --set "gatewayName=${GW_NAME}"
  --set "internalGatewayName=${INT_GW_NAME}"
)
if [ -n "$TRUST_DOMAIN" ]; then
  helm_args+=(
    --set "trustDomain=${TRUST_DOMAIN}"
    --set "kernelSpiffeId=spiffe://${TRUST_DOMAIN}/${KERNEL_PATH}"
  )
fi
if [ -n "${THROWAWAY_GATEWAY_VALUES_FILE:-}" ]; then
  helm_args+=(--values "$THROWAWAY_GATEWAY_VALUES_FILE")
fi
helm "${helm_args[@]}"

printf '==> [4/5] Waiting for controller, Valkey, ratelimit, and mock LLM echo deployments\n'
kubectl -n "$NS" rollout status deployment/agentgateway --timeout="$WAIT_TIMEOUT"
kubectl -n "$NS" rollout status deployment/gateway-valkey --timeout="$WAIT_TIMEOUT"
kubectl -n "$NS" rollout status deployment/gateway-ratelimit --timeout="$WAIT_TIMEOUT"
kubectl -n "$NS" rollout status deployment/u21-llm-echo --timeout="$WAIT_TIMEOUT"

printf '==> [5/5] Waiting for agentgateway proxy Deployments (%s and %s)\n' "$GW_NAME" "$INT_GW_NAME"
for gw in "$GW_NAME" "$INT_GW_NAME"; do
  ready=0
  for _ in $(seq 1 90); do
    if kubectl -n "$NS" get deployment "$gw" >/dev/null 2>&1; then
      kubectl -n "$NS" rollout status "deployment/${gw}" --timeout="$WAIT_TIMEOUT"
      ready=1
      break
    fi
    sleep 2
  done
  if [ "$ready" -ne 1 ]; then
    printf 'error: agentgateway did not create deployment/%s in %s\n' "$gw" "$NS" >&2
    kubectl -n "$NS" get gateway "$gw" -o yaml >&2 || true
    exit 1
  fi
done

printf '==> throwaway-gateway is Ready in namespace %s.\n' "$NS"
