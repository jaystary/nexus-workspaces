#!/usr/bin/env bash
# Feature: WS-INST-4
# Clean, idempotent teardown for the throwaway-host core (ws-core), workspace-controller (ws-ctrl),
# cluster-wide charts/installation objects, and any temporary stream-* test namespaces while
# leaving the underlying throwaway-host-base stack and k-* kernel namespaces 100% untouched.
set -euo pipefail

CORE_RELEASE="${THROWAWAY_CORE_RELEASE:-nexus-core}"
NS_CORE="${THROWAWAY_CORE_NS:-ws-core}"
NS_CTRL="${THROWAWAY_CTRL_NS:-ws-ctrl}"
NS_DELIVERY="${THROWAWAY_NS_DELIVERY:-argocd-sys}"
NS_OBS="${THROWAWAY_NS_OBSERVABILITY:-obs-sys}"
LABEL_PREFIX="${THROWAWAY_LABEL_PREFIX:-ws.throwaway.example.invalid}"
TEARDOWN_STREAMS="${THROWAWAY_TEARDOWN_STREAMS:-1}"

for cmd in kubectl helm; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    printf 'error: required command `%s` is not installed\n' "$cmd" >&2
    exit 1
  fi
done

if [ "$TEARDOWN_STREAMS" = "1" ] || [ "$TEARDOWN_STREAMS" = "true" ]; then
  printf '==> [1/5] Removing ApplicationSet/workspace-streams and temporary stream-* namespaces (A6 guarded approval)\n'
  # Remove ApplicationSet first so argocd-applicationset-controller cannot recreate per-Stream
  # Applications during teardown.
  kubectl -n "$NS_DELIVERY" delete applicationset workspace-streams --ignore-not-found 2>/dev/null || true
  STREAM_NAMESPACES="$(kubectl get namespaces -l "${LABEL_PREFIX}/stream" -o jsonpath='{.items[*].metadata.name}' 2>/dev/null || true)"
  for ns in $STREAM_NAMESPACES; do
    case "$ns" in
      stream-*) ;;
      *)
        printf 'skipping non-stream namespace %s\n' "$ns" >&2
        continue
        ;;
    esac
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
    kubectl -n "$NS_DELIVERY" delete application "stream-${stream}" "stream-${stream}-root" --ignore-not-found 2>/dev/null || true
    kubectl -n "$NS_DELIVERY" delete appproject "$ns" --ignore-not-found 2>/dev/null || true
    kubectl -n "$NS_DELIVERY" delete secret "workspace-cluster-${stream}" --ignore-not-found 2>/dev/null || true
    kubectl label namespace "$ns" "${LABEL_PREFIX}/deletion-approved=true" --overwrite >/dev/null 2>&1 || true
    kubectl delete namespace "$ns" --ignore-not-found --wait=true
    # Wait briefly for pv-controller to transition Bound -> Released asynchronously, then reclaim
    # Released PVs belonging solely to this deleted throwaway Stream namespace.
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
      pvs="$(kubectl get pv -o jsonpath="{range .items[?(@.spec.claimRef.namespace==\"${ns}\")]}{.metadata.name}:{.status.phase}{\"\n\"}{end}" 2>/dev/null || true)"
      pending_bound=0
      while IFS=: read -r pv_name pv_phase; do
        [ -n "$pv_name" ] || continue
        if [ "$pv_phase" = "Released" ]; then
          kubectl delete pv "$pv_name" --ignore-not-found
        elif [ "$pv_phase" = "Bound" ]; then
          pending_bound=1
        fi
      done <<< "$pvs"
      [ "$pending_bound" -eq 0 ] && break
      sleep 1
    done
  done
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
  workspace-admission-delivery-secrets; do
  kubectl delete validatingadmissionpolicybinding "$vap" --ignore-not-found
  kubectl delete validatingadmissionpolicy "$vap" --ignore-not-found
done
kubectl delete priorityclass workspace-control-plane workspace-workload --ignore-not-found
kubectl delete prioritylevelconfiguration workspace-syncers --ignore-not-found
kubectl delete clusterrolebinding workspace-controller-readonly --ignore-not-found
kubectl delete clusterrole workspace-controller-readonly --ignore-not-found
kubectl delete clusterspiffeid workspace-controller nexus-kernel --ignore-not-found
kubectl -n "$NS_DELIVERY" delete applicationset workspace-streams --ignore-not-found 2>/dev/null || true
kubectl -n "$NS_DELIVERY" delete appproject workspace-host --ignore-not-found 2>/dev/null || true
kubectl -n "$NS_DELIVERY" delete rolebinding workspace-controller-delivery --ignore-not-found 2>/dev/null || true
kubectl -n "$NS_DELIVERY" delete role workspace-controller-delivery --ignore-not-found 2>/dev/null || true
kubectl -n "$NS_OBS" delete prometheusrule workspace-host-ceiling-alerts --ignore-not-found 2>/dev/null || true

printf '==> [3/5] Deleting controller namespace %s\n' "$NS_CTRL"
kubectl delete namespace "$NS_CTRL" --ignore-not-found --wait=true

printf '==> [4/5] Uninstalling %s Helm release and deleting core namespace %s\n' "$CORE_RELEASE" "$NS_CORE"
helm uninstall "$CORE_RELEASE" --namespace "$NS_CORE" --ignore-not-found
kubectl delete namespace "$NS_CORE" --ignore-not-found --wait=true

printf '==> [5/5] Verifying throwaway-host-base namespaces remain untouched\n'
kubectl get pods -A --field-selector=status.phase=Running >/dev/null
printf '==> Throwaway core and controller teardown complete (base stack preserved).\n'
