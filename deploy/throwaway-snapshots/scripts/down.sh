#!/usr/bin/env bash
# Feature: WS9
# Idempotent teardown of the snapshot-capable CSI add-on: removes what up.sh made, the VolumeSnapshot CRDs
# included when up.sh created them. Stops and lists instead while any claim of the add-on's classes (bound or
# pending), any volume of its driver that is not Released, or any snapshot object it did not make still
# exists, so no Stream and no other user of the host loses data through this script.
set -euo pipefail

RELEASE_NAME="${THROWAWAY_SNAPSHOTS_RELEASE_NAME:-throwaway-snapshots}"
NS="${THROWAWAY_NS_SNAPSHOTS:-snapshot-sys}"
WAIT_SECONDS="${THROWAWAY_SNAPSHOTS_PV_WAIT_SECONDS:-300}"
DRIVER="hostpath.csi.k8s.io"
CRD_MARK="app.kubernetes.io/managed-by=throwaway-snapshots"

for cmd in kubectl helm; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    printf 'error: required command `%s` is not installed\n' "$cmd" >&2
    exit 1
  fi
done

blockers=""
add() {
  if [ -n "$2" ]; then
    blockers="${blockers}  $1: $(printf '%s' "$2" | tr '\n' ' ')"$'\n'
  fi
}

classes="$(kubectl get storageclasses -o jsonpath="{range .items[?(@.provisioner==\"${DRIVER}\")]}{.metadata.name}{\"\n\"}{end}")"
for sc in $classes; do
  add "claims of StorageClass ${sc}" "$(kubectl get pvc -A -o jsonpath="{range .items[?(@.spec.storageClassName==\"${sc}\")]}{.metadata.namespace}/{.metadata.name}:{.status.phase}{\"\n\"}{end}")"
done
add "volumes of ${DRIVER} not Released" "$(kubectl get pv -o jsonpath="{range .items[?(@.spec.csi.driver==\"${DRIVER}\")]}{.metadata.name}:{.status.phase}{\"\n\"}{end}" | grep -v ':Released$' || true)"
if kubectl get crd volumesnapshots.snapshot.storage.k8s.io >/dev/null 2>&1; then
  add "VolumeSnapshots" "$(kubectl get volumesnapshots -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\n"}{end}')"
fi
if kubectl get crd volumesnapshotcontents.snapshot.storage.k8s.io >/dev/null 2>&1; then
  add "VolumeSnapshotContents" "$(kubectl get volumesnapshotcontents -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')"
fi
if kubectl get crd volumesnapshotclasses.snapshot.storage.k8s.io >/dev/null 2>&1; then
  add "VolumeSnapshotClasses not of release ${RELEASE_NAME}" "$(kubectl get volumesnapshotclasses -o jsonpath='{range .items[*]}{.metadata.name}={.metadata.annotations.meta\.helm\.sh/release-name}{"\n"}{end}' | grep -v "=${RELEASE_NAME}\$" || true)"
fi
if [ -n "$blockers" ]; then
  printf 'error: refusing teardown, these objects still exist:\n%s' "$blockers" >&2
  exit 1
fi

released="$(kubectl get pv -o jsonpath="{range .items[?(@.spec.csi.driver==\"${DRIVER}\")]}{.metadata.name}{\"\n\"}{end}")"
if [ -n "$released" ]; then
  # Retain kept these volumes' data on the node; the driver deletes it while it still runs.
  printf '==> Deleting Released volumes of %s through the driver\n' "$DRIVER"
  for pv in $released; do
    kubectl patch pv "$pv" --type=merge -p '{"spec":{"persistentVolumeReclaimPolicy":"Delete"}}'
  done
  for pv in $released; do
    kubectl wait --for=delete "pv/${pv}" --timeout="${WAIT_SECONDS}s"
  done
fi

printf '==> Uninstalling %s and deleting namespace %s\n' "$RELEASE_NAME" "$NS"
helm uninstall "$RELEASE_NAME" --namespace "$NS" --ignore-not-found --wait
kubectl delete namespace "$NS" --ignore-not-found --wait=true

marked="$(kubectl get crd -l "$CRD_MARK" -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')"
if [ -n "$marked" ]; then
  printf '==> Deleting the VolumeSnapshot CRDs up.sh created\n'
  for crd in $marked; do
    kubectl delete crd "$crd" --ignore-not-found --wait=true
  done
fi

printf '==> throwaway-snapshots teardown complete.\n'
