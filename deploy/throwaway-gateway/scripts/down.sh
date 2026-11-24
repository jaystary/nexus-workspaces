#!/usr/bin/env bash
# Feature: WS2c
# Idempotent teardown of the Core Gateway add-on (removes Helm release, gateway proxy workloads,
# namespace identity-ca ConfigMap created by up.sh, and only CRDs marked as created by up.sh).
set -euo pipefail

RELEASE_NAME="${THROWAWAY_GATEWAY_RELEASE_NAME:-throwaway-gateway}"
NS="${THROWAWAY_NS_GATEWAY:-ws-core}"
GW_NAME="${THROWAWAY_GATEWAY_NAME:-model-gateway}"
INT_GW_NAME="${THROWAWAY_INTERNAL_GATEWAY_NAME:-model-gateway-internal}"
WAIT_TIMEOUT="${THROWAWAY_WAIT_TIMEOUT:-180s}"
CRD_MARK="app.kubernetes.io/managed-by=throwaway-gateway"

for cmd in kubectl helm; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    printf 'error: required command `%s` is not installed\n' "$cmd" >&2
    exit 1
  fi
done

printf '==> [1/3] Uninstalling %s from namespace %s\n' "$RELEASE_NAME" "$NS"
helm uninstall "$RELEASE_NAME" --namespace "$NS" --ignore-not-found --wait
for gw in "$GW_NAME" "$INT_GW_NAME"; do
  kubectl -n "$NS" delete deployment "$gw" --ignore-not-found --wait=true || true
  kubectl -n "$NS" delete service "$gw" --ignore-not-found --wait=true || true
  kubectl -n "$NS" delete serviceaccount "$gw" --ignore-not-found --wait=true || true
done
kubectl -n "$NS" delete configmap identity-ca --ignore-not-found || true
kubectl -n "$NS" delete secret kgateway-xds-cert --ignore-not-found || true
kubectl -n "$NS" delete lease agentgateway-agentgateway --ignore-not-found || true

# Wait for gateway pods to terminate before checking whether non-gateway workloads remain.
for _ in $(seq 1 30); do
  gw_pods="$(kubectl -n "$NS" get pods -l 'app.kubernetes.io/part-of=throwaway-gateway' -o name 2>/dev/null || true)"
  proxy_pods="$(kubectl -n "$NS" get pods -l 'gateway.networking.k8s.io/gateway-class-name=agentgateway' -o name 2>/dev/null || true)"
  if [ -z "$gw_pods" ] && [ -z "$proxy_pods" ]; then
    break
  fi
  sleep 2
done

# Delete namespace ONLY if no non-gateway resources (e.g. throwaway-core kernel pods) remain.
if kubectl get namespace "$NS" >/dev/null 2>&1; then
  remaining_pods="$(kubectl -n "$NS" get pods -o name 2>/dev/null || true)"
  remaining_svcs="$(kubectl -n "$NS" get services -o name 2>/dev/null || true)"
  if [ -z "$remaining_pods" ] && [ -z "$remaining_svcs" ]; then
    printf '==> [2/3] Deleting empty namespace %s\n' "$NS"
    kubectl delete namespace "$NS" --ignore-not-found --wait=true
  else
    printf '==> [2/3] Preserving namespace %s because non-gateway objects remain\n' "$NS"
  fi
fi

marked="$(kubectl get crd -l "$CRD_MARK" -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null || true)"
if [ -n "$marked" ]; then
  printf '==> [3/3] Deleting CRDs created by throwaway-gateway\n'
  for crd in $marked; do
    kubectl delete crd "$crd" --ignore-not-found --wait=true --timeout="$WAIT_TIMEOUT"
  done
else
  printf '==> [3/3] No throwaway-gateway-managed CRDs to delete\n'
fi

printf '==> throwaway-gateway teardown complete.\n'
