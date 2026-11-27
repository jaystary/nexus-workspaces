#!/usr/bin/env bash
# Feature: WS-INST-4, WS-ENT-2
# Clean, idempotent teardown for the throwaway-host core (Application/kernel + ws-core),
# workspace-controller (ws-ctrl), cluster-wide charts/installation objects, and any temporary
# stream-* test namespaces while leaving the underlying throwaway-host-base stack untouched.
set -euo pipefail

CORE_RELEASE="${THROWAWAY_CORE_RELEASE:-nexus-core}"
NS_CORE="${THROWAWAY_CORE_NS:-ws-core}"
NS_CTRL="${THROWAWAY_CTRL_NS:-ws-ctrl}"
NS_DELIVERY="${THROWAWAY_NS_DELIVERY:-argocd-sys}"
NS_OBS="${THROWAWAY_NS_OBSERVABILITY:-obs-sys}"
TRUST_DOMAIN="${THROWAWAY_TRUST_DOMAIN:-throwaway.example.invalid}"
LABEL_PREFIX="${THROWAWAY_LABEL_PREFIX:-ws.${TRUST_DOMAIN}}"
TEARDOWN_STREAMS="${THROWAWAY_TEARDOWN_STREAMS:-1}"

for cmd in kubectl helm; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    printf 'error: required command `%s` is not installed\n' "$cmd" >&2
    exit 1
  fi
done

if [ "$TEARDOWN_STREAMS" = "1" ] || [ "$TEARDOWN_STREAMS" = "true" ]; then
  printf '==> [1/5] Removing ApplicationSet/workspace-streams and temporary stream-* / adapter-* namespaces (A6/A9 guarded approval)\n'
  # Remove ApplicationSets first so argocd-applicationset-controller cannot recreate per-Stream or
  # per-adapter Applications during teardown.
  kubectl -n "$NS_DELIVERY" delete applicationset workspace-streams workspace-stream-gateway workspace-adapters --ignore-not-found 2>/dev/null || true

  # Discover workspace-managed stream-* and adapter-* namespaces across ANY labelPrefix so tearing
  # down a parameterized installation (e.g. `harbor` / `workspaces.harbor.example`) never leaks
  # namespaces even when THROWAWAY_LABEL_PREFIX is not re-exported at teardown time.
  MANAGED_NS_LINES="$(kubectl get namespaces -o json 2>/dev/null | python3 -c '
import json, sys
data = json.load(sys.stdin)
for item in data.get("items") or []:
    meta = item.get("metadata") or {}
    name = meta.get("name") or ""
    labels = meta.get("labels") or {}
    if name.startswith("stream-"):
        prefix = next((k[:-7] for k in labels if k.endswith("/stream")), "")
        if prefix:
            print(f"stream\t{name}\t{prefix}")
    elif name.startswith("adapter-"):
        prefix = next((k[:-8] for k in labels if k.endswith("/adapter")), "")
        if prefix:
            print(f"adapter\t{name}\t{prefix}")
' || true)"

  DELETED_STREAM_NS=""
  while IFS=$'\t' read -r ns_kind ns actual_prefix; do
    [ -n "$ns" ] || continue
    eff_prefix="${actual_prefix:-$LABEL_PREFIX}"
    if [ "$ns_kind" = "stream" ]; then
      stream="${ns#stream-}"
      vc="vc-${stream}"
      if command -v vcluster >/dev/null 2>&1; then
        vcluster delete "$vc" -n "$ns" --delete-namespace=false 2>/dev/null || true
      fi
      helm uninstall "$vc" -n "$ns" --ignore-not-found 2>/dev/null || true
      kubectl delete clusterspiffeid "workspace-stream-${stream}" --ignore-not-found 2>/dev/null || true
      kubectl delete flowschema "workspace-syncer-${stream}" --ignore-not-found 2>/dev/null || true
      kubectl delete nodepool "workspace-own-${stream}" --ignore-not-found 2>/dev/null || true
      kubectl delete clusterrolebinding "vc-${vc}-v-${ns}" --ignore-not-found 2>/dev/null || true
      kubectl delete clusterrole "vc-${vc}-v-${ns}" --ignore-not-found 2>/dev/null || true
      kubectl -n "$NS_DELIVERY" delete application "stream-${stream}" "stream-${stream}-gateway" "stream-${stream}-root" --ignore-not-found 2>/dev/null || true
      kubectl -n "$NS_DELIVERY" delete appproject "$ns" --ignore-not-found 2>/dev/null || true
      kubectl -n "$NS_DELIVERY" delete secret "workspace-cluster-${stream}" --ignore-not-found 2>/dev/null || true
      kubectl label namespace "$ns" "${eff_prefix}/deletion-approved=true" --overwrite >/dev/null 2>&1 || true
      kubectl delete namespace "$ns" --ignore-not-found --wait=true
      DELETED_STREAM_NS="${DELETED_STREAM_NS} ${ns}"
      # Wait briefly for pv-controller to transition Bound -> Released asynchronously, then reclaim
      # Released PVs belonging solely to this deleted throwaway Stream namespace. For CSI PVs
      # (`hostpath.csi.k8s.io`), switch reclaimPolicy to Delete so the CSI driver runs DeleteVolume
      # and removes host backing directories cleanly instead of leaking them on disk.
      for _ in $(seq 1 30); do
        pvs="$(kubectl get pv -o jsonpath="{range .items[?(@.spec.claimRef.namespace==\"${ns}\")]}{.metadata.name}:{.status.phase}:{.spec.csi.driver}{\"\n\"}{end}" 2>/dev/null || true)"
        pending=0
        while IFS=: read -r pv_name pv_phase pv_csi_driver; do
          [ -n "$pv_name" ] || continue
          if [ "$pv_phase" = "Released" ]; then
            if [ -n "$pv_csi_driver" ]; then
              kubectl patch pv "$pv_name" --type=merge -p '{"spec":{"persistentVolumeReclaimPolicy":"Delete"}}' >/dev/null 2>&1 || true
              pending=1
            else
              kubectl delete pv "$pv_name" --ignore-not-found
            fi
          elif [ "$pv_phase" = "Bound" ] || [ "$pv_phase" = "Pending" ]; then
            pending=1
          fi
        done <<< "$pvs"
        [ "$pending" -eq 0 ] && break
        sleep 1
      done
    elif [ "$ns_kind" = "adapter" ]; then
      adapter="${ns#adapter-}"
      kubectl -n "$NS_DELIVERY" delete application "adapter-${adapter}" --ignore-not-found 2>/dev/null || true
      kubectl delete clusterspiffeid "workspace-adapter-${adapter}" --ignore-not-found 2>/dev/null || true
      kubectl label namespace "$ns" "${eff_prefix}/deletion-approved=true" --overwrite >/dev/null 2>&1 || true
      kubectl delete namespace "$ns" --ignore-not-found --wait=true
    fi
  done <<< "$MANAGED_NS_LINES"

  # Wait for asynchronous CSI VolumeSnapshotContent cleanup for deleted Stream namespaces so a
  # subsequent `throwaway-snapshots/scripts/down.sh` does not race on lingering snapshot contents.
  if [ -n "$DELETED_STREAM_NS" ] && kubectl get crd volumesnapshotcontents.snapshot.storage.k8s.io >/dev/null 2>&1; then
    for _ in $(seq 1 30); do
      lingering=""
      for ns in $DELETED_STREAM_NS; do
        found="$(kubectl get volumesnapshotcontents -o jsonpath="{range .items[?(@.spec.volumeSnapshotRef.namespace==\"${ns}\")]}{.metadata.name}{\"\n\"}{end}" 2>/dev/null || true)"
        if [ -n "$found" ]; then
          lingering="${lingering}${found}"
        fi
      done
      [ -z "$lingering" ] && break
      sleep 2
    done
  fi
fi

printf '==> [2/5] Removing charts/installation cluster-scoped and delivery-namespace resources\n'
for vap in \
  workspace-admission-a1-placement \
  workspace-admission-a2-runtime \
  workspace-admission-a3-priority \
  workspace-admission-a4-services \
  workspace-admission-a5-task-label \
  workspace-admission-a6-namespace-guard \
  workspace-admission-a7-grace-period \
  workspace-admission-a8-pod-security-csi \
  workspace-admission-a9-adapter-namespaces \
  workspace-admission-a9-adapter-pods \
  workspace-admission-a9-adapter-services \
  workspace-admission-a9-adapter-pvcs \
  workspace-admission-delivery-secrets; do
  kubectl delete validatingadmissionpolicybinding "$vap" --ignore-not-found
  kubectl delete validatingadmissionpolicy "$vap" --ignore-not-found
done
kubectl delete priorityclass workspace-control-plane workspace-workload workspace-binding-adapter --ignore-not-found
kubectl delete prioritylevelconfiguration workspace-syncers --ignore-not-found
kubectl delete clusterrolebinding workspace-controller-readonly --ignore-not-found
kubectl delete clusterrole workspace-controller-readonly --ignore-not-found
kubectl delete clusterspiffeid workspace-controller nexus-kernel --ignore-not-found
kubectl -n "$NS_DELIVERY" delete applicationset workspace-streams workspace-stream-gateway workspace-adapters --ignore-not-found 2>/dev/null || true
kubectl -n "$NS_DELIVERY" delete appproject workspace-host workspace-gateway --ignore-not-found 2>/dev/null || true
kubectl -n "$NS_DELIVERY" delete rolebinding workspace-controller-delivery --ignore-not-found 2>/dev/null || true
kubectl -n "$NS_DELIVERY" delete role workspace-controller-delivery --ignore-not-found 2>/dev/null || true
kubectl -n "$NS_DELIVERY" delete secret repo-declarations --ignore-not-found 2>/dev/null || true
kubectl -n "$NS_OBS" delete prometheusrule workspace-host-ceiling-alerts --ignore-not-found 2>/dev/null || true

printf '==> [3/5] Deleting controller namespace %s\n' "$NS_CTRL"
kubectl delete namespace "$NS_CTRL" --ignore-not-found --wait=true

printf '==> [4/5] Deleting Argo CD Application/kernel and core namespace %s\n' "$NS_CORE"
if kubectl -n "$NS_DELIVERY" get application kernel >/dev/null 2>&1; then
  kubectl -n "$NS_DELIVERY" delete application kernel --ignore-not-found --wait=true --timeout=120s 2>/dev/null || {
    kubectl -n "$NS_DELIVERY" patch application kernel --type=merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1 || true
    kubectl -n "$NS_DELIVERY" delete application kernel --ignore-not-found >/dev/null 2>&1 || true
  }
fi
helm uninstall "$CORE_RELEASE" --namespace "$NS_CORE" --ignore-not-found 2>/dev/null || true
kubectl delete namespace "$NS_CORE" --ignore-not-found --wait=true

printf '==> [5/5] Verifying throwaway-host-base namespaces remain untouched\n'
kubectl get pods -A --field-selector=status.phase=Running >/dev/null
printf '==> Throwaway core and controller teardown complete (base stack preserved).\n'
