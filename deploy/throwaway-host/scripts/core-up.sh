#!/usr/bin/env bash
# Feature: WS-INST-4
# Idempotent bring-up for the throwaway-host core (nexus_v2 kernel/deploy + key-stand-in +
# read-only throwaway NodePort pull-through proxy) and workspace-controller (charts/installation)
# on top of a running throwaway-host-base stack (deploy/throwaway-host/scripts/up.sh).
#
# Zero secrets, private keys, or host IPs are committed to Git: all DB URLs, CA bundles,
# webhook HMAC keys, and key-stand-in Cell KeyLists are derived ephemerally at apply time.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${DEPLOY_DIR}/../.." && pwd)"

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

KERNEL_CHART_DIR="${KERNEL_CHART_DIR:-}"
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

if [ -z "$KERNEL_CHART_DIR" ] || [ ! -f "${KERNEL_CHART_DIR}/Chart.yaml" ]; then
  printf 'error: set KERNEL_CHART_DIR to a checkout of nexus_v2 kernel/deploy/ (Chart.yaml not found)\n' >&2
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

if [ "$NS_CORE" != "ws-core" ] || [ "$NS_CTRL" != "ws-ctrl" ] \
  || [ "$NS_REG" != "registry-sys" ] || [ "$NS_DB" != "db-sys" ] \
  || [ "$NS_GIT" != "git-sys" ] || [ "$NS_ID" != "id-sys" ] \
  || [ "$NS_SPIRE" != "spire-sys" ] || [ "$NS_DELIVERY" != "argocd-sys" ] \
  || [ "$NS_OBS" != "obs-sys" ]; then
  printf 'error: static kernel-values.yaml and installation-kernel.yaml require default throwaway namespaces (ws-core, ws-ctrl, registry-sys, db-sys, git-sys, id-sys, spire-sys, argocd-sys, obs-sys)\n' >&2
  exit 1
fi

TMPDIR_CORE="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_CORE"' EXIT
chmod 0700 "$TMPDIR_CORE"

printf '==> [1/6] Verifying base composition prerequisites and labelling single-node pools\n'
for ns in "$NS_REG" "$NS_DB" "$NS_SPIRE" "$NS_GIT" "$NS_ID" "$NS_DELIVERY" "$NS_OBS"; do
  kubectl get namespace "$ns" >/dev/null
done
NODE_NAME="$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}')"
kubectl label node "$NODE_NAME" \
  ws.throwaway.example.invalid/cp-pool=true \
  ws.throwaway.example.invalid/shared-pool=true --overwrite >/dev/null

printf '==> [2/6] Preparing %s namespace, read-only pull-through proxy, and ephemeral DB/CA/root objects\n' "$NS_CORE"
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

printf '==> [3/6] Deploying ClusterSPIFFEID/nexus-kernel and throwaway key-stand-in signer\n'
cat <<EOF | kubectl apply -f -
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterSPIFFEID
metadata:
  name: nexus-kernel
  labels:
    app.kubernetes.io/part-of: throwaway-core
spec:
  spiffeIDTemplate: "spiffe://throwaway.example.invalid/core/kernel"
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
python3 - "$SIGNER_JSON" "${TMPDIR_CORE}/live-keys-overlay.yaml" "${TMPDIR_CORE}/key-list.json" "${DEPLOY_DIR}/kernel-values.yaml" "$PULL_PROXY_NODEPORT" <<'PY'
import hashlib, json, re, sys, yaml
info = json.loads(sys.argv[1])
pub_hex = info["keys"][0]["public"]
if not isinstance(pub_hex, str) or not re.fullmatch(r"[0-9a-f]{64}", pub_hex):
    raise SystemExit(f"error: key-stand-in emitted invalid Ed25519 public key: {pub_hex!r}")
key_list = {
    "keys": [
        {
            "from": "1970-01-01T00:00:00Z",
            "id": "node-1",
            "kinds": ["gate", "checkpoint", "report"],
            "public": pub_hex,
            "scheme": "ed25519",
        }
    ]
}
canon = json.dumps(key_list, separators=(",", ":"), sort_keys=True).encode("utf-8")
digest = "sha256:" + hashlib.sha256(canon).hexdigest()
overlay = {"declarations": {"keys": {"digest": digest, "list": key_list}}}
node_port = sys.argv[5]
if node_port != "30500":
    base_vals = yaml.safe_load(open(sys.argv[4], encoding="utf-8"))
    img_digest = base_vals["image"].split("@", 1)[1]
    overlay["image"] = f"localhost:{node_port}/nexus/kernel-node@{img_digest}"
with open(sys.argv[2], "w", encoding="utf-8") as fh:
    yaml.safe_dump(overlay, fh, sort_keys=False)
with open(sys.argv[3], "wb") as fh:
    fh.write(canon)
PY

printf '==> [4/6] Installing/upgrading nexus_v2 kernel/deploy (%s) in %s with spire.helper\n' "$CORE_RELEASE" "$NS_CORE"
helm upgrade --install "$CORE_RELEASE" "$KERNEL_CHART_DIR" \
  --namespace "$NS_CORE" \
  -f "${DEPLOY_DIR}/kernel-values.yaml" \
  -f "${TMPDIR_CORE}/live-keys-overlay.yaml" \
  --wait --timeout "$WAIT_TIMEOUT"

printf '==> [5/6] Preparing %s namespace and deploying charts/installation (2x workspace-controller)\n' "$NS_CTRL"
kubectl create namespace "$NS_CTRL" --dry-run=client -o yaml | kubectl apply -f -
kubectl label namespace "$NS_CTRL" \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/warn=restricted \
  --overwrite >/dev/null

if ! kubectl -n "$NS_CTRL" get secret git-webhook-hmac >/dev/null 2>&1; then
  kubectl -n "$NS_CTRL" create secret generic git-webhook-hmac \
    --from-literal="current=$(openssl rand -hex 32)"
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

API_SVC_IP="$(kubectl get svc kubernetes -n default -o jsonpath='{.spec.clusterIP}')"
API_EP_IP="$(kubectl get endpoints kubernetes -n default -o jsonpath='{.subsets[0].addresses[0].ip}')"
API_EP_PORT="$(kubectl get endpoints kubernetes -n default -o jsonpath='{.subsets[0].ports[0].port}')"

HAS_CILIUM_CRD=0
if kubectl get crd ciliumnetworkpolicies.cilium.io >/dev/null 2>&1; then
  HAS_CILIUM_CRD=1
fi

python3 - "$API_EP_IP" "$API_SVC_IP" "$API_EP_PORT" "$PULL_PROXY_NODEPORT" "$CTRL_DIGEST" "$HAS_CILIUM_CRD" "${TMPDIR_CORE}/live-host-overlay.yaml" <<'PY'
import ipaddress, sys, yaml
ep_ip, svc_ip, port_raw, node_port, ctrl_digest, has_cilium, out_path = sys.argv[1:]
overlay = {
    "controller": {
        "image": {
            "repository": f"localhost:{node_port}/nexus/workspace-controller",
            "digest": ctrl_digest,
        }
    }
}
if has_cilium != "1":
    try:
        port = int(port_raw)
    except ValueError as exc:
        raise SystemExit(f"error: invalid kubernetes API endpoint port {port_raw!r}") from exc
    if not (1 <= port <= 65535):
        raise SystemExit(f"error: kubernetes API endpoint port out of range: {port}")
    cidrs = []
    for raw_ip in (ep_ip, svc_ip):
        if not raw_ip:
            continue
        addr = ipaddress.ip_address(raw_ip)
        cidr = f"{addr}/32" if addr.version == 4 else f"{addr}/128"
        if cidr not in cidrs:
            cidrs.append(cidr)
    if not cidrs:
        raise SystemExit("error: could not determine kubernetes API server IP")
    overlay["installation"] = {
        "host": {
            "apiServerEgress": "cidrs",
            "apiServerCidrs": cidrs,
            "apiServerPort": port,
        }
    }
with open(out_path, "w", encoding="utf-8") as fh:
    yaml.safe_dump(overlay, fh, sort_keys=False)
PY

if [ "$HAS_CILIUM_CRD" -eq 1 ]; then
  # Cilium CRD present: preserve full CiliumNetworkPolicy L7 DNS enforcement (U8) and remove any
  # Flannel-only fallback NetworkPolicy.
  kubectl -n "$NS_CTRL" delete networkpolicy throwaway-controller-dns --ignore-not-found >/dev/null 2>&1 || true
  helm template throwaway-inst "${REPO_ROOT}/charts/installation" \
    -f "${DEPLOY_DIR}/installation-kernel.yaml" \
    -f "${DEPLOY_DIR}/controller-values.yaml" \
    -f "${TMPDIR_CORE}/live-host-overlay.yaml" \
    | kubectl apply -f -
else
  # Flannel-only throwaway DNS egress fallback (CiliumNetworkPolicy handles L7 DNS on Cilium).
  cat <<EOF | kubectl -n "$NS_CTRL" apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: throwaway-controller-dns
  labels:
    app.kubernetes.io/part-of: throwaway-core
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: workspace-controller
  policyTypes: [Egress]
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
EOF

  helm template throwaway-inst "${REPO_ROOT}/charts/installation" \
    -f "${DEPLOY_DIR}/installation-kernel.yaml" \
    -f "${DEPLOY_DIR}/controller-values.yaml" \
    -f "${TMPDIR_CORE}/live-host-overlay.yaml" \
    | python3 -c 'import sys, yaml; docs=[d for d in yaml.safe_load_all(sys.stdin) if isinstance(d, dict) and d.get("kind")!="CiliumNetworkPolicy"]; yaml.safe_dump_all(docs, sys.stdout, sort_keys=False)' \
    | kubectl apply -f -
fi

printf '==> [6/6] Waiting for 2x workspace-controller rollout in %s\n' "$NS_CTRL"
kubectl -n "$NS_CTRL" rollout status deploy/workspace-controller --timeout="$WAIT_TIMEOUT"
printf '==> Throwaway core (%s) and workspace-controller (%s) are Ready.\n' "$NS_CORE" "$NS_CTRL"
