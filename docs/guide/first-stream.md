# First Stream, end to end

This guide brings up one Stream without the kernel on a single-node test host, reaches its API, and deletes it again. It is Part 2 of [`../walkthrough.md`](../walkthrough.md) with complete example files. In a real installation Argo CD renders and applies the two charts from Git; here you run those steps by hand.

## What you need

- A single-node Kubernetes `v1.35` host (k3s is enough; 10 vCPU, 24 GiB memory and 100 GiB disk leave room for the base and a few Streams) with cluster-admin in `KUBECONFIG`.
- `kubectl` 1.35, `helm` 3.22.1, `vcluster` 0.37.7, `openssl` 3 and `python3` with PyYAML.
- This repository; every command runs from its root.

The example declarations are in [`examples/first-stream/`](examples/first-stream): `installation.yaml` (the installation, without the kernel), `streams/sandbox.yaml` (the Stream), `tombstones.yaml` (empty), and `throwaway-images.yaml`, a render-time overlay that points the images at their upstream addresses because the node cannot pull from the in-cluster registry.

```sh
export KUBECONFIG=/path/to/host.kubeconfig
EX=docs/guide/examples/first-stream
```

## 1. The base

```sh
make throwaway-base-up
kubectl get pods -A
```

This installs, on the one node: a StorageClass `local-path-retain`, an OCI registry, PostgreSQL, SPIRE, Forgejo, Keycloak, Argo CD and Prometheus. Images are pinned by digest; passwords and certificates are generated in the cluster. Running it again keeps them.

## 2. Pools on one node

An installation keeps control planes and workloads on separate node pools. With one node, give it both pool labels the example names:

```sh
NODE_NAME=$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}')
kubectl label node "$NODE_NAME" \
  ws.throwaway.example.invalid/cp-pool=true \
  ws.throwaway.example.invalid/shared-pool=true --overwrite
```

## 3. The host's API server address

The example declares `host.apiServerEgress: cniEntity`, which needs Cilium. On a host without Cilium (k3s ships Flannel) the control plane reaches the host API server through plain network policies instead, so write an overlay with the addresses of this host:

```sh
API_SVC_IP=$(kubectl get svc kubernetes -n default -o jsonpath='{.spec.clusterIP}')
API_EP_IP=$(kubectl get endpoints kubernetes -n default -o jsonpath='{.subsets[0].addresses[0].ip}')
API_EP_PORT=$(kubectl get endpoints kubernetes -n default -o jsonpath='{.subsets[0].ports[0].port}')
cat > host-overlay.yaml <<EOF
installation:
  host:
    apiServerEgress: cidrs
    apiServerCidrs: ["${API_EP_IP}/32", "${API_SVC_IP}/32"]
    apiServerPort: ${API_EP_PORT}
EOF
```

Without Cilium the `CiliumNetworkPolicy` objects cannot be applied either; the commands below filter them out with a one-line Python step. That also drops the filter that limits the control plane's DNS lookups to the identity service: a known gap of a host without Cilium.

## 4. The installation chart

`charts/installation` writes the objects all Streams share: the admission rules A1 to A8, the priority classes, the syncers' API priority level, and the controller.

```sh
kubectl create ns ws-ctrl-standalone --dry-run=client -o yaml | kubectl apply -f -
helm template standalone-inst charts/installation \
  -f $EX/installation.yaml -f host-overlay.yaml \
  --set controller.replicas=1 \
  --set controller.image.digest="sha256:<controller-digest>" \
  | python3 -c 'import sys, yaml; docs=[d for d in yaml.safe_load_all(sys.stdin) if isinstance(d, dict) and d.get("kind")!="CiliumNetworkPolicy"]; yaml.safe_dump_all(docs, sys.stdout, sort_keys=False)' \
  | kubectl apply -f -
kubectl get validatingadmissionpolicies
kubectl get priorityclasses workspace-control-plane workspace-workload
kubectl get prioritylevelconfiguration workspace-syncers
```

The chart refuses to render without the digest of a controller image. `make controller-image` builds one as an OCI archive (it needs Docker BuildKit); push it to a registry your node pulls from and set the image repository with `--set controller.image.repository=...`. Part 3.1 of the walkthrough shows one way on this host. Without a running controller the Stream still comes up; what the controller does (the members' role inside, removing pods on sleep, the registration at delivery) then waits for it.

## 5. The Stream's boundary

```sh
helm template sandbox-boundary charts/boundary \
  -f $EX/installation.yaml -f $EX/throwaway-images.yaml -f host-overlay.yaml -f $EX/streams/sandbox.yaml \
  | python3 -c 'import sys, yaml; docs=[d for d in yaml.safe_load_all(sys.stdin) if isinstance(d, dict) and d.get("kind")!="CiliumNetworkPolicy"]; yaml.safe_dump_all(docs, sys.stdout, sort_keys=False)' \
  | kubectl apply -f -
```

This creates the namespace `stream-sandbox` (Pod Security `restricted`), three ResourceQuotas, a LimitRange, the network policies, the host-side DNS for the virtual cluster, a FlowSchema, the identity configuration of its API server, the controller's Role, and the Stream's project at delivery.

## 6. The control plane

```sh
helm template sandbox-vc charts/vcluster-values \
  -f $EX/installation.yaml -f $EX/throwaway-images.yaml -f host-overlay.yaml -f $EX/streams/sandbox.yaml \
  > vc-values.yaml
vcluster create vc-sandbox -n stream-sandbox \
  --connect=false --create-namespace=false -f vc-values.yaml
kubectl -n stream-sandbox get pods,pvc,secrets
```

You should see the pod `vc-sandbox-0`, its volume `data-vc-sandbox-0`, the host-side CoreDNS pod, and the exported kubeconfig Secrets `vc-sandbox-access` and `vc-sandbox-coredns`.

## 7. Use the Stream

```sh
kubectl -n stream-sandbox get secret vc-vc-sandbox -o jsonpath='{.data.config}' | base64 -d \
  | sed 's#https://localhost:8443#https://127.0.0.1:18443#g' > vc-sandbox.kubeconfig
kubectl -n stream-sandbox port-forward svc/vc-sandbox 18443:443 &
PF_PID=$!
kubectl --kubeconfig vc-sandbox.kubeconfig get namespaces
```

This is the virtual cluster's own administrator kubeconfig: use it on the test host only. People log in through the identity service instead (see `authentication.md`, which arrives with its own pull request). A pod you create inside must satisfy the `restricted` profile (`runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`), set `terminationGracePeriodSeconds` to at most 30, and carry the shared pool's node selector `ws.throwaway.example.invalid/shared-pool: "true"`; the host refuses anything else. It then runs in `stream-sandbox` on the host:

```sh
kubectl -n stream-sandbox get pods -l vcluster.loft.sh/managed-by=vc-sandbox
```

## 8. Delete the Stream

A Stream's namespace is guarded: the host refuses to delete it until it carries the deletion label.

```sh
kill "$PF_PID" 2>/dev/null || true
vcluster delete vc-sandbox -n stream-sandbox --delete-namespace=false
kubectl label namespace stream-sandbox ws.throwaway.example.invalid/deletion-approved=true --overwrite
kubectl delete namespace stream-sandbox
kubectl delete flowschema workspace-syncer-sandbox --ignore-not-found
kubectl delete appproject -n argocd-sys stream-sandbox --ignore-not-found
```

In a real installation deletion is a pull request that removes the Stream file from a `detached` Stream and adds its name to `tombstones.yaml`; the name is never used again.

## 9. Remove the base

```sh
make throwaway-base-down
```

`THROWAWAY_DELETE_CRDS=1 make throwaway-base-down` also removes the pinned CRDs.

## Next

- Sleep, wake and snapshots: [`operations.md`](operations.md).
- Your own Stream files: [`declare-a-stream.md`](declare-a-stream.md); check them offline with `workspace-controller check --base <dir> --head <dir>`.
- The same with the kernel: [`with-the-kernel.md`](with-the-kernel.md).

## Reference

`SPEC.md` section 4.4 (what a Stream is rendered into), section 4.6 (lifecycle and deletion) and section 5 (the boundary).
