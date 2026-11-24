#!/usr/bin/env bash
# Feature: WS9
# Idempotent bring-up of the snapshot-capable CSI add-on on the single-node throwaway host:
# applies the pinned VolumeSnapshot CRDs (server-side), installs the chart and waits until the
# hostpath driver is registered on the node.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHART_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
RELEASE_NAME="${THROWAWAY_SNAPSHOTS_RELEASE_NAME:-throwaway-snapshots}"
NS="${THROWAWAY_NS_SNAPSHOTS:-snapshot-sys}"
WAIT_TIMEOUT="${THROWAWAY_WAIT_TIMEOUT:-300s}"
DRIVER="hostpath.csi.k8s.io"

for cmd in kubectl helm; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    printf 'error: required command `%s` is not installed\n' "$cmd" >&2
    exit 1
  fi
done

printf '==> [1/4] Checking the host has no other snapshot controller\n'
others="$(kubectl get deployments -A -l app.kubernetes.io/name=snapshot-controller \
  -o jsonpath='{range .items[*]}{.metadata.namespace}{"\n"}{end}' | grep -vx "$NS" || true)"
if [ -n "$others" ]; then
  printf 'error: a snapshot-controller already runs in namespace(s): %s\n' "$(printf '%s' "$others" | tr '\n' ' ')" >&2
  exit 1
fi

printf '==> [2/4] Applying pinned VolumeSnapshot CRDs (server-side)\n'
for crd in "${CHART_DIR}/crds/"*.yaml; do
  existed=0
  kubectl get -f "$crd" >/dev/null 2>&1 && existed=1
  kubectl apply --server-side --field-manager=throwaway-snapshots -f "$crd"
  # Only a CRD this script created is marked, so down.sh never removes one another user installed.
  if [ "$existed" = 0 ]; then
    kubectl label -f "$crd" app.kubernetes.io/managed-by=throwaway-snapshots --overwrite >/dev/null
  fi
done
kubectl wait --for=condition=Established --timeout="$WAIT_TIMEOUT" \
  crd/volumesnapshotclasses.snapshot.storage.k8s.io \
  crd/volumesnapshotcontents.snapshot.storage.k8s.io \
  crd/volumesnapshots.snapshot.storage.k8s.io

printf '==> [3/4] Installing/upgrading %s into namespace %s\n' "$RELEASE_NAME" "$NS"
if ! kubectl get namespace "$NS" >/dev/null 2>&1; then
  kubectl create namespace "$NS"
fi
# The hostpath plugin mounts into kubelet directories and must run privileged.
kubectl label namespace "$NS" pod-security.kubernetes.io/enforce=privileged --overwrite >/dev/null
# THROWAWAY_SNAPSHOTS_VALUES_FILE may rename the classes, e.g. to give a shared host's objects one prefix.
helm upgrade --install "$RELEASE_NAME" "$CHART_DIR" --namespace "$NS" --set "namespace=${NS}" \
  ${THROWAWAY_SNAPSHOTS_VALUES_FILE:+--values "$THROWAWAY_SNAPSHOTS_VALUES_FILE"}

printf '==> [4/4] Waiting for the snapshot controller and the hostpath driver\n'
kubectl -n "$NS" rollout status deployment/snapshot-controller --timeout="$WAIT_TIMEOUT"
kubectl -n "$NS" rollout status statefulset/csi-hostpathplugin --timeout="$WAIT_TIMEOUT"
for _ in $(seq 1 60); do
  if kubectl get csinodes -o jsonpath='{range .items[*]}{range .spec.drivers[*]}{.name}{"\n"}{end}{end}' | grep -qx "$DRIVER"; then
    printf '==> throwaway-snapshots is Ready (driver %s registered).\n' "$DRIVER"
    exit 0
  fi
  sleep 2
done
printf 'error: driver %s did not register on any CSINode\n' "$DRIVER" >&2
exit 1
