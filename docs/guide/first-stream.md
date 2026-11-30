# First Stream, end to end

This guide brings up one Stream without the kernel on a single-node test host, runs a pod in it, and deletes it again. Every step is a command you run; nothing in it builds code. In a real installation Argo CD applies the charts from Git; here you apply them by hand. The layer's controller is left out of this path; the last section says what that leaves undone and where the controller comes in.

## What you need

- **A single-node Kubernetes 1.35 cluster** that you may wipe, with cluster-admin in `KUBECONFIG`, provisioned without Flannel or embedded `kube-router` (`--flannel-backend=none --disable-network-policy` on k3s; `make throwaway-base-up` installs Cilium `1.20.5` and refuses an active Flannel backend — see [`deploy/throwaway-host/README.md`](../../deploy/throwaway-host/README.md)). Providing the cluster is yours; this repository has no command that creates one. The prior recorded walkthrough ran on k3s `v1.35.10+k3s1` with 10 vCPU, 24 GiB memory and 100 GiB disk (on Flannel before `#123`; re-running this manual first-Stream path end-to-end on Cilium `1.20.5` is *(unverified)*).
- **Tools:** `make`, `kubectl` 1.35, `helm` 3.22.1, `vcluster` 0.38.0 (or `0.37.7` for ring 1), `openssl` 3, `python3` with PyYAML, `base64`, `sed`. No Docker and no Rust toolchain.
- **Internet access** from the node and your machine: the base and the Stream pull pinned upstream images, and `vcluster create` fetches its chart.
- This repository; every command runs from its root, in `bash` or `zsh`.

The example declarations are in [`examples/first-stream/`](examples/first-stream): `installation.yaml` (the installation, without the kernel, already declaring `host.apiServerEgress: cniEntity` and `host.cniPolicyKind: CiliumNetworkPolicy`), `streams/sandbox.yaml` (the Stream), `tombstones.yaml` (empty), and `throwaway-images.yaml`, an overlay that points the Stream's images at their upstream addresses, because on this host the node cannot pull from the registry inside the cluster.

```sh
export KUBECONFIG=/path/to/test-host.kubeconfig
EX=docs/guide/examples/first-stream
drop() { python3 -c 'import sys, yaml; skip = set(sys.argv[1:]); docs = [d for d in yaml.safe_load_all(sys.stdin) if isinstance(d, dict) and d.get("kind") not in skip]; yaml.safe_dump_all(docs, sys.stdout, sort_keys=False)' "$@"; }
```

`drop` removes objects of the named kinds from a rendered chart; step 3 uses it to omit the controller `Deployment`.

## 1. The base

> **Warning.** `make throwaway-base-up` installs into whatever cluster `KUBECONFIG` points to. Check with `kubectl config current-context` first.

```sh
make throwaway-base-up
kubectl get pods -A
```

This installs, on the one node: pinned Cilium `1.20.5` CNI (including `CiliumNetworkPolicy` CRDs; refuses nodes running Flannel), the pinned CRDs (Argo CD, Gateway API, Prometheus rules, SPIRE), a StorageClass `local-path-retain`, an OCI registry, PostgreSQL, SPIRE, Forgejo, Keycloak, Argo CD (namespace `argocd-sys`) and Prometheus. Images are pinned by digest; passwords and certificates are generated in the cluster, and running it again keeps them.

## 2. Pools on one node

An installation keeps control planes and workloads on separate node pools, named by node labels in `installation.yaml`. With one node, give it both:

```sh
NODE_NAME=$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}')
kubectl label node "$NODE_NAME" \
  ws.throwaway.example.invalid/cp-pool=true \
  ws.throwaway.example.invalid/shared-pool=true --overwrite
```

## 3. The installation chart

`charts/installation` writes the objects all Streams share: the cluster-wide CEL admission rules (`a1`–`a8`, delivery Secret guard, and conditional adapter/scheduler/budget policies when configured), the priority classes, the syncers' API priority level, the ApplicationSet, and the controller.

```sh
kubectl create ns ws-ctrl-standalone --dry-run=client -o yaml | kubectl apply -f -
helm template standalone-inst charts/installation \
  -f $EX/installation.yaml \
  --set controller.replicas=1 \
  --set controller.image.digest="sha256:0000000000000000000000000000000000000000000000000000000000000001" \
  | drop Deployment | kubectl apply -f -
kubectl get validatingadmissionpolicies
kubectl get priorityclasses workspace-control-plane workspace-workload
```

The chart refuses to render without a controller image digest; the one above is a placeholder, and `drop Deployment` leaves out the controller's Deployment, so nothing pulls it. The ApplicationSet creates no Application here, because the declaration repository it reads does not exist on this host.

## 4. The Stream's boundary

```sh
helm template sandbox-boundary charts/boundary \
  -f $EX/installation.yaml -f $EX/throwaway-images.yaml -f $EX/streams/sandbox.yaml \
  | kubectl apply -f -
```

This creates the namespace `stream-sandbox` (Pod Security `restricted`), three ResourceQuotas, a LimitRange, the network policies (including `CiliumNetworkPolicy` DNS and API-server egress rules), the host-side DNS for the virtual cluster, a FlowSchema, the identity configuration of its API server, the controller's Role, and the Stream's project in Argo CD.

## 5. The control plane

```sh
helm template sandbox-vc charts/vcluster-values \
  -f $EX/installation.yaml -f $EX/throwaway-images.yaml -f $EX/streams/sandbox.yaml \
  > vc-values.yaml
vcluster create vc-sandbox -n stream-sandbox \
  --connect=false --create-namespace=false -f vc-values.yaml
kubectl -n stream-sandbox get pods,pvc,secrets
```

You should see the pod `vc-sandbox-0`, its volume `data-vc-sandbox-0`, the CoreDNS pod, and three kubeconfig Secrets: `vc-vc-sandbox` (vCluster's own, an administrator kubeconfig for `localhost:8443`), `vc-sandbox-access` and `vc-sandbox-coredns` (for the layer, pointing at the in-cluster Service).

## 6. Run a pod in the Stream

```sh
kubectl -n stream-sandbox get secret vc-vc-sandbox -o jsonpath='{.data.config}' | base64 -d \
  | sed 's#https://localhost:8443#https://127.0.0.1:18443#g' > vc-sandbox.kubeconfig
kubectl -n stream-sandbox port-forward svc/vc-sandbox 18443:443 >/dev/null &
PF_PID=$!
kubectl --kubeconfig vc-sandbox.kubeconfig get namespaces
```

This administrator kubeconfig is for the test host only; people log in through the identity service (see [`authentication.md`](authentication.md)). Now create a pod inside the virtual cluster:

```sh
kubectl --kubeconfig vc-sandbox.kubeconfig apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: hello
spec:
  terminationGracePeriodSeconds: 15
  nodeSelector:
    ws.throwaway.example.invalid/shared-pool: "true"
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: hello
      image: mirror.gcr.io/library/alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
      command: ["sleep", "3600"]
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
EOF
kubectl --kubeconfig vc-sandbox.kubeconfig get pod hello
kubectl -n stream-sandbox get pods -l vcluster.loft.sh/managed-by=vc-sandbox
```

The second command lists the same pod on the host, as `hello-x-default-x-vc-sandbox`. The host refuses a synced pod whose node selector does not match the Stream's pool, whose grace period is over 30 seconds, or that lacks the settings of the `restricted` profile; this manifest sets all three explicitly. The pod needs no CPU or memory values; the LimitRange fills them in.

## 7. Delete the Stream

A Stream's namespace is guarded: the host refuses to delete it until it carries the deletion label.

```sh
kill "$PF_PID" 2>/dev/null || true
vcluster delete vc-sandbox -n stream-sandbox --delete-namespace=false
kubectl label namespace stream-sandbox ws.throwaway.example.invalid/deletion-approved=true --overwrite
kubectl delete namespace stream-sandbox
kubectl delete flowschema workspace-syncer-sandbox --ignore-not-found
kubectl delete appproject -n argocd-sys stream-sandbox --ignore-not-found
```

In a real installation deletion is a pull request that removes the Stream file of a `detached` Stream and adds its name to `tombstones.yaml`; the name is never used again.

## 8. Remove the base

```sh
make throwaway-base-down
```

`THROWAWAY_DELETE_CRDS=1 make throwaway-base-down` also removes the pinned CRDs.

## What this path leaves out: the controller

Without the controller, this Stream has no members' role inside (only the administrator kubeconfig works), its synced pods are not removed when it sleeps, it is not registered at Argo CD, and its keys are not registered at the identity service. Everything else above runs without it.

The controller needs an image the node can pull. On this throwaway host the node pulls from the in-cluster registry only through a pull-through proxy, and only `make throwaway-core-up`, the kernel layer, deploys that proxy and the controller; it also needs a Rust toolchain to build the controller and the kernel's handed-over build. A controller without the kernel on this host has no scripted path yet. To run it, follow "Try it on the test host" in [`with-the-kernel.md`](with-the-kernel.md#try-it-on-the-test-host).

## Next

- Sleep, wake and snapshots: [`operations.md`](operations.md).
- Your own Stream files, and the offline check: [`declare-a-stream.md`](declare-a-stream.md).
- The same with the kernel and the controller: [`with-the-kernel.md`](with-the-kernel.md).

## Reference

[`SPEC.md`](../../SPEC.md): [section 4.4](../../SPEC.md#44-what-a-stream-is-rendered-into) (what a Stream is rendered into), [section 4.6](../../SPEC.md#46-lifecycle) (lifecycle and deletion), and [section 5](../../SPEC.md#5-the-boundary) (the boundary).
