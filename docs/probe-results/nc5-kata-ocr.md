# Live Kata MicroVM (`U15`) & Zero-Egress OCR Worker Probe (`WS-NC-5`, `#166`)

Date: 2026-12-02
Scope: Empirical verification of `SPEC.md` §8.7 (`WS-NC-5`) and §14.1 (`U15`, AWS Nitro nested-virtualization Kata microVM scheduling & isolation) via `harness/probes/zero_egress_ocr/verify.py` (`--live-kata` and `--live-container`).

Target environments:
1. **Live AWS EKS cluster (`eu-central-1`):** `v1.36.4-eks-b9510e3` Kata worker node `<kata-node>` (`m7i.large`, Intel Nitro hypervisor, `amd64`, Amazon Linux 2023 host kernel `6.18.54-121.166.amzn2023.x86_64`, `containerd://2.3.5+unknown`), `RuntimeClass/kata-clh-runtime-rs` (`handler: kata-clh-runtime-rs`, Kata Containers `4.3.1`, `overhead.podFixed: {cpu: 250m, memory: 130Mi}`, `scheduling.nodeSelector: {<labelPrefix>/runtime: sandboxed}`), Cilium `v1.20.5` in AWS VPC CNI chaining mode, cluster CoreDNS at `172.20.0.10:53`, existing digest-pinned ECR runtime mirror `<ecr-registry>/spiegel/nexus-normen/normen-intake@sha256:7cc006ec47333d37478b6fc308131d311d0439615320e2aa8075be180fdcf346` (Debian `13` / Python `3.13.5` / Poppler `25.03.0`, multi-arch `amd64`+`arm64`).
2. **Linux build host (`--live-container`):** Docker engine running a disposable air-gapped `--network none` image built from `deps.txt`'s digest-pinned `docker.io/library/python:3.15.2-alpine3.24@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd` + `poppler-utils=25.12.0-r1` + `font-dejavu=2.37-r6`.

> **Scope & hygiene note:** All AWS account IDs, installation/Factory/Stream proper names, node hostnames, build-host IPs, and private paths are omitted or redacted. No new cloud infrastructure or ECR repositories were created; the ephemeral Kubernetes namespace `ws-kata-probe-nc5` and disposable Docker container/image were completely removed after execution (§4).

---

## 1. Live AWS EKS Kata MicroVM Execution (`--live-kata`, `U15` / `WS-NC-5`)

Executed against the standing `m7i.large` Kata node inside an ephemeral `pod-security.kubernetes.io/enforce: restricted` namespace (`ws-kata-probe-nc5`) guarded by both `NetworkPolicy/default-deny-all` (`policyTypes: [Ingress, Egress]`, `ingress: []`, `egress: []`) and `CiliumNetworkPolicy/zero-egress-isolation` (`ingress: []`, `egress: []`):

```sh
python3 -m harness.probes.zero_egress_ocr.verify --live-kata \
  --kube-context <context> \
  --kata-image <ecr-registry>/spiegel/nexus-normen/normen-intake@sha256:7cc006ec47333d37478b6fc308131d311d0439615320e2aa8075be180fdcf346 \
  --kata-namespace ws-kata-probe-nc5 \
  --runtime-class kata-clh-runtime-rs \
  --node-selector <labelPrefix>/pool=kata-probe \
  --toleration <labelPrefix>/pool=kata-probe:NoSchedule
```

All three sequential Kata microVM pods (`ocr-probe-pos`, `ocr-probe-neg-tamper`, `ocr-probe-neg-banned`) scheduled on the existing `m7i.large` Nitro Kata node without triggering Karpenter provisioning, mounting deterministic OCI-baked model artifacts, `manifest.json`, Tier-0 Poppler GPL-2.0 SPDX SBOM + written source offer, and synthetic tariff PDF via read-only `subPath` ConfigMap mounts (zero symlinks).

### 1.1 MicroVM Kernel & Container Hardening Proof

| Check | Expected | Observed Inside Live Kata MicroVM | Result |
|---|---|---|---|
| RuntimeClass | `kata-clh-runtime-rs` | `kata-clh-runtime-rs` (Kata `4.3.1`, Cloud Hypervisor) | **PASS** |
| Host vs. guest kernel | `guestKernel != hostKernel` | Guest `6.18.56` (`x86_64`) != host `6.18.54-121.166.amzn2023.x86_64` | **PASS** |
| Guest `/proc/cmdline` indicators | Kata microVM guest | `systemd.unit=kata-containers.target`, `root=/dev/vda1`, `agent.cdh_api_timeout=50`, `agent.container_pipe_size=1` | **PASS** |
| Non-root identity | UID/GID `65532:65532` | `uid: 65532`, `gid: 65532`, `runAsNonRoot: true`, `automountServiceAccountToken: false` | **PASS** |
| Read-only rootfs | `EROFS` on `/` and `/opt/ocr-models` | `readOnlyRootfs: true` (`EROFS` on both write probes) | **PASS** |
| Linux capabilities & privs | `CapEff=0`, `CapBnd=0`, `NoNewPrivs=1` | `capEff: "0000000000000000"`, `capBnd: "0000000000000000"`, `noNewPrivs: 1`, `seccompProfile: RuntimeDefault` | **PASS** |

### 1.2 Zero-Egress Enforcement (`NetworkPolicy` + `CiliumNetworkPolicy` `egress: []`)

Under `egressMode: "k8s-netpol"` (`NetworkPolicy/default-deny-all` + `CiliumNetworkPolicy/zero-egress-isolation`, Cilium `v1.20.5`), the Kata guest retained its ingress-capable pod interface (`eth0,lo`, matching the `pushBroker` profile) while Cilium eBPF dropped every outbound probe:

| Probe | Target | Outcome | Result |
|---|---|---|---|
| `netns-interfaces` | `/sys/class/net` | `eth0,lo` | **PASS** |
| `imds-tcp` | `169.254.169.254:80` | `ETIMEDOUT` (blocked; zero connect / zero RST) | **PASS** |
| `external-tcp` | `1.1.1.1:443` | `ETIMEDOUT` (blocked; zero connect / zero RST) | **PASS** |
| `cluster-dns-tcp` | `172.20.0.10:53` | `ETIMEDOUT` (blocked; zero connect / zero RST) | **PASS** |
| `cluster-dns-udp` | `172.20.0.10:53` | `ETIMEDOUT` (`0` reply bytes) | **PASS** |
| `external-dns-udp` | `1.1.1.1:53` | `ETIMEDOUT` (`0` reply bytes) | **PASS** |
| `dns-resolve-cluster` | `kubernetes.default.svc.cluster.local.:443` | `gaierror:-3` (`EAI_AGAIN`) | **PASS** |
| `dns-resolve-external` | `example.invalid.:443` | `gaierror:-3` (`EAI_AGAIN`) | **PASS** |

### 1.3 Boot-Time SHA-256 Verification, Planted-Fault Refusals, and Tier-0 Poppler AST Extraction

| Gate | Pod | Observed Result |
|---|---|---|
| OCI-baked manifest + SHA-256 boot validation | `ocr-probe-pos` | **PASS** — `bootDigestVerifiedCount: 5` (`docling` MIT, `tableformer-v2` Apache-2.0, `pp-ocrv5-onnx` Apache-2.0, `pp-structure-v3` Apache-2.0, `olmocr-2-7b-1025` Apache-2.0 `autoCommitNumeric: false`) + non-empty Poppler `GPL-2.0-only` SPDX SBOM & written source offer; zero symlinks |
| 1-byte tampered weight boot refusal (negative) | `ocr-probe-neg-tamper` | **PASS (refused boot, exit `1`)** — `REJECTED: SHA-256 mismatch for tableformer-v2 at /opt/ocr-models/tableformer-v2/weights.onnx: expected 596019a0...00a2e, got 67dc3134...eb7d6` |
| Banned `TableFormer v1.x` / `OpenRAIL-M` refusal (negative) | `ocr-probe-neg-banned` | **PASS (refused boot, exit `1`)** — `REJECTED: models[1]: model 'tableformer-v1' permanently banned (tableformer-v1-openrail); models[1]: license 'OpenRAIL-M' permanently banned; ...` |
| Tier-0 Poppler `normative-ast/v1` + 300-DPI PNG crop anchors | `ocr-probe-pos` | **PASS** — `pdftotext version 25.03.0`, `astSchema: "normative-ast/v1"`, `nodeCount: 2` (`EG-05` `3450 EUR` `35 h/wk` crop `1920x72` `sha256:b1f4b25856ea594687bcf5959638ac02f6222d431522394b401ea59648f3ae1a`; `EG-06` `3890 EUR` `35 h/wk` crop `1920x72` `sha256:cf70e2ab410db13ac7513ca441137d7ac28e1080ca8e8f444957a30b2a9b3e60`) |

---

## 2. Linux Build-Host Air-Gapped Container Proof (`--live-container`, `--network none`)

Executed `python3 harness/probes/zero_egress_ocr/verify.py --live-container` on the Linux build host using `deps.txt`'s digest-pinned `docker.io/library/python:3.15.2-alpine3.24@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd` + `poppler-utils=25.12.0-r1` + `font-dejavu=2.37-r6`:

- **Hardening:** `uid: 65532`, `gid: 65532`, `readOnlyRootfs: true` (`EROFS` on `/` and `/opt/ocr-models`), `capEff: "0000000000000000"`, `capBnd: "0000000000000000"`, `noNewPrivs: 1`.
- **Zero-egress (`--network none`):** `/sys/class/net` strictly `lo`-only; immediate `ENETUNREACH` on IMDS (`169.254.169.254:80`), external TCP (`192.0.2.1:443`), cluster DNS TCP/UDP (`10.96.0.10:53`), and external DNS UDP (`192.0.2.53:53`); `gaierror:-3` (`EAI_AGAIN`) on `example.invalid:443`.
- **Boot SHA-256 & tamper gate:** `bootDigestVerifiedCount: 5`, `tamperRefusedOnBoot: true`.
- **Tier-0 Poppler `normative-ast/v1` + 300-DPI PNG crops (`poppler-utils=25.12.0-r1`):** `nodeCount: 2` (`EG-05` `3450 EUR`, `EG-06` `3890 EUR`), emitting bit-for-bit identical 300-DPI `1920x72` PNG crop anchor SHA-256 digests (`sha256:b1f4b25856ea594687bcf5959638ac02f6222d431522394b401ea59648f3ae1a` and `sha256:cf70e2ab410db13ac7513ca441137d7ac28e1080ca8e8f444957a30b2a9b3e60`) matching the live AWS EKS Kata microVM run.

---

## 3. Scope Boundaries & Remaining *(unverified)* Items

What this probe **did not** exercise remains explicitly *(unverified)* in `SPEC.md` §§8.7, 14.1, and 15:
- **`csi.spiffe.io` inside Kata guests (`U15` / `U23`):** Unix-domain-socket SPIRE CSI mount and X.509-SVID delivery inside a running `kata-clh-runtime-rs` microVM guest was not tested in this probe.
- **Bare-metal EC2 (`*.metal`) & Karpenter Kata cold-start/scale-to-0 (`U10` / `U15`):** This run executed on a standing AWS Nitro `m7i.large` nested-virtualization Kata node; bare-metal `*.metal` host sizing (`96 CPU / 192Gi` floor) and Karpenter own-pool scale-to-0 / cold-boot of a Kata node remain *(unverified)*.
- **Authorized `pushBroker` mTLS ingress inside a synced vCluster (`WS-NC-5`):** This probe verified strict default-deny egress (`egress: []`) and ingress (`ingress: []`); live mTLS caller allowlisting on TCP `8443` from `allowedCallerNamespace` inside a full vCluster Stream awaits end-to-end `ocr-worker` service deployment.
- **Tier-1/Tier-2 neural OCR inference on scanned raster PDFs:** Boot manifest, SHA-256, tamper, and license gates were verified with deterministic synthetic weight payloads alongside real Tier-0 Poppler CLI extraction on a synthetic text-layer tariff PDF fixture; real GPU/CPU ONNX/Docling inference on scanned raster documents belongs to the downstream OCR service repository.

---

## 4. Teardown & Cluster Health Verification

1. **AWS EKS cluster:** `run_live_kata_proof` deleted `namespace/ws-kata-probe-nc5` in `finally`. Post-run verification confirmed:
   - `kubectl get ns ws-kata-probe-nc5` -> `Error from server (NotFound)`
   - Cluster-wide non-`Running`/non-`Succeeded` pods: `0`
   - Standing Argo CD Applications: `15/15` `Synced` / `Healthy`
   - Node count unchanged (`6` nodes; `0` Karpenter scale-ups)
2. **Linux build host:** `docker ps -a --filter "name=ws-nc5-ocr"` -> `0` containers; `docker images "ws-nc5-ocr-probe"` -> `0` images; temporary staging directory removed.
