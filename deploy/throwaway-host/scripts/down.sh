#!/usr/bin/env bash
# Feature: WS-INST-3
# Idempotent teardown for the declarative single-node throwaway-host base composition.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHART_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
RELEASE_NAME="${THROWAWAY_RELEASE_NAME:-throwaway-base}"
DELETE_CRDS="${THROWAWAY_DELETE_CRDS:-0}"
DELETE_CILIUM="${THROWAWAY_DELETE_CILIUM:-0}"
RETAIN_SC="${THROWAWAY_RETAIN_SC:-local-path-retain}"

NS_REG="${THROWAWAY_NS_REGISTRY:-registry-sys}"
NS_DB="${THROWAWAY_NS_DB:-db-sys}"
NS_SPIRE="${THROWAWAY_NS_SPIRE:-spire-sys}"
NS_GIT="${THROWAWAY_NS_GIT:-git-sys}"
NS_ID="${THROWAWAY_NS_IDENTITY:-id-sys}"
NS_DELIVERY="${THROWAWAY_NS_DELIVERY:-argocd-sys}"
NS_OBS="${THROWAWAY_NS_OBSERVABILITY:-obs-sys}"

for cmd in kubectl helm; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    printf 'error: required command `%s` is not installed\n' "$cmd" >&2
    exit 1
  fi
done

printf '==> Uninstalling Helm release %s (if present)\n' "$RELEASE_NAME"
helm uninstall "$RELEASE_NAME" --namespace "$NS_REG" --ignore-not-found

printf '==> Deleting base namespaces\n'
BASE_NAMESPACES=("$NS_OBS" "$NS_DELIVERY" "$NS_ID" "$NS_GIT" "$NS_SPIRE" "$NS_DB" "$NS_REG")
for ns in "${BASE_NAMESPACES[@]}"; do
  kubectl delete namespace "$ns" --ignore-not-found --wait=true
done

printf '==> Reclaiming Released PersistentVolumes belonging to deleted base namespaces\n'
for ns in "${BASE_NAMESPACES[@]}"; do
  pvs="$(kubectl get pv -o jsonpath="{range .items[?(@.spec.claimRef.namespace==\"${ns}\")]}{.metadata.name}:{.status.phase}{\"\n\"}{end}" 2>/dev/null || true)"
  while IFS=: read -r pv_name pv_phase; do
    [ -n "$pv_name" ] || continue
    if [ "$pv_phase" = "Released" ]; then
      kubectl delete pv "$pv_name" --ignore-not-found
    fi
  done <<< "$pvs"
done

printf '==> Deleting cluster-scoped storage class %s (if present)\n' "$RETAIN_SC"
kubectl delete storageclass "$RETAIN_SC" --ignore-not-found

if [ "$DELETE_CRDS" = "1" ] || [ "$DELETE_CRDS" = "true" ]; then
  printf '==> Deleting pinned base CRDs\n'
  for crd in "${CHART_DIR}/crds/"*.yaml; do
    [ -f "$crd" ] || continue
    kubectl delete -f "$crd" --ignore-not-found
  done
fi

if [ "$DELETE_CILIUM" = "1" ] || [ "$DELETE_CILIUM" = "true" ]; then
  printf '==> Uninstalling throwaway Cilium release in kube-system (if present)\n'
  helm uninstall cilium --namespace kube-system --ignore-not-found
fi

printf '==> throwaway-host-base teardown complete.\n'
