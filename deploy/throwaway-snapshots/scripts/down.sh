#!/usr/bin/env bash
# Feature: WS9
# Idempotent teardown of the snapshot-capable CSI add-on. Refuses while a claim or a snapshot of
# the hostpath driver still exists, so no Stream loses its volume through this script.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHART_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
RELEASE_NAME="${THROWAWAY_SNAPSHOTS_RELEASE_NAME:-throwaway-snapshots}"
NS="${THROWAWAY_NS_SNAPSHOTS:-snapshot-sys}"
DELETE_CRDS="${THROWAWAY_DELETE_CRDS:-0}"
DRIVER="hostpath.csi.k8s.io"

for cmd in kubectl helm; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    printf 'error: required command `%s` is not installed\n' "$cmd" >&2
    exit 1
  fi
done

in_use="$(kubectl get pv -o jsonpath="{range .items[?(@.spec.csi.driver==\"${DRIVER}\")]}{.metadata.name}:{.status.phase}{\"\n\"}{end}" | grep -v ':Released$' || true)"
if [ -n "$in_use" ]; then
  printf 'error: volumes of %s are still bound or pending: %s\n' "$DRIVER" "$(printf '%s' "$in_use" | tr '\n' ' ')" >&2
  exit 1
fi
if kubectl get crd volumesnapshotcontents.snapshot.storage.k8s.io >/dev/null 2>&1; then
  snaps="$(kubectl get volumesnapshotcontents -o jsonpath="{range .items[?(@.spec.driver==\"${DRIVER}\")]}{.metadata.name}{\"\n\"}{end}")"
  if [ -n "$snaps" ]; then
    printf 'error: snapshots of %s still exist: %s\n' "$DRIVER" "$(printf '%s' "$snaps" | tr '\n' ' ')" >&2
    exit 1
  fi
fi

printf '==> Deleting Released volumes of %s (their data stays in the driver directory on the node)\n' "$DRIVER"
kubectl get pv -o jsonpath="{range .items[?(@.spec.csi.driver==\"${DRIVER}\")]}{.metadata.name}{\"\n\"}{end}" |
  while IFS= read -r pv; do
    [ -n "$pv" ] && kubectl delete pv "$pv" --ignore-not-found
  done

printf '==> Uninstalling %s and deleting namespace %s\n' "$RELEASE_NAME" "$NS"
helm uninstall "$RELEASE_NAME" --namespace "$NS" --ignore-not-found
kubectl delete namespace "$NS" --ignore-not-found --wait=true

if [ "$DELETE_CRDS" = "1" ] || [ "$DELETE_CRDS" = "true" ]; then
  printf '==> Deleting pinned VolumeSnapshot CRDs\n'
  for crd in "${CHART_DIR}/crds/"*.yaml; do
    kubectl delete -f "$crd" --ignore-not-found
  done
fi

printf '==> throwaway-snapshots teardown complete.\n'
