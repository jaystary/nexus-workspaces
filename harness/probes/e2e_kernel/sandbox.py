# Feature: WS10a, WS3a, WS5, WS6, WS7
"""Namespace-scoped k3s + vCluster 0.38.0 sandbox, chart rendering, live CEL A1-A8, and zero-leak audit."""

from __future__ import annotations

import base64
import copy
from dataclasses import dataclass
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
from typing import Any, Mapping, Sequence

import yaml

from harness.probes.early.probes import (
    CommandResult,
    default_command_runner,
    https_get_over_kubeconfig,
    load_ring_defaults,
)
from harness.probes.e2e_kernel.models import CheckRecord, ProcessEntry


REPO_ROOT = Path(__file__).resolve().parents[3]
VCLUSTER_VALUES_CHART_DIR = REPO_ROOT / "charts" / "vcluster-values"
BOUNDARY_CHART_DIR = REPO_ROOT / "charts" / "boundary"
INSTALLATION_CHART_DIR = REPO_ROOT / "charts" / "installation"

# Complete namespace-scoped audit set (including Leases so vCluster controller leases never leak).
FULL_SANDBOX_AUDIT_KINDS: tuple[tuple[str, str], ...] = (
    ("Pod", "pods"),
    ("StatefulSet", "statefulsets.apps"),
    ("Deployment", "deployments.apps"),
    ("Service", "services"),
    ("PersistentVolumeClaim", "persistentvolumeclaims"),
    ("Secret", "secrets"),
    ("ConfigMap", "configmaps"),
    ("ServiceAccount", "serviceaccounts"),
    ("Role", "roles.rbac.authorization.k8s.io"),
    ("RoleBinding", "rolebindings.rbac.authorization.k8s.io"),
    ("Lease", "leases.coordination.k8s.io"),
)


def build_synthetic_installation_doc(
    *,
    installation_name: str,
    factory_name: str,
    label_prefix: str,
    entry_domain: str,
    delivery_namespace: str,
    controller_namespace: str,
    controller_sa: str,
    repo_slug: str,
    with_core: bool,
    trust_domain: str,
    ring_defaults: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Builds a valid schema-compliant synthetic installation declaration (W7-clean)."""
    defaults = ring_defaults if ring_defaults is not None else load_ring_defaults()
    vc_chart_ver = str(defaults["vclusterChart"]["version"])
    k8s_ver = str(defaults["defaultRing"]["kubernetesVersion"])
    imgs = defaults["defaultRing"]["images"]
    reg_base = f"https://registry.{trust_domain}"
    oci_base = f"oci://registry.{trust_domain}"
    dummy_sha_a = "1" * 64
    dummy_sha_b = "2" * 64

    def _mirror(ref: str) -> str:
        # Preserve pinned tag@sha256 while mapping onto the synthetic installation's mirror registry.
        if "/" in ref:
            _, rest = ref.split("/", 1)
        else:
            rest = ref
        return f"registry.{trust_domain}/{rest}"

    inst: dict[str, Any] = {
        "name": installation_name,
        "factory": factory_name,
        "modelTokensPerDay": 5000000,
        "capacity": {"cpu": "16", "memory": "32Gi"},
        "identity": {
            "issuer": f"https://id.{trust_domain}/realms/{factory_name}",
            "service": "id-sys/idp-http",
            "port": 8443,
            "podSelector": {"app.kubernetes.io/name": "idp-e2e"},
            "adminUrl": f"https://id.{trust_domain}/admin/realms/{factory_name}",
            "tokenProxyPath": "/oidc/token",
            "groupClaim": "groups",
            "groupScheme": "/{factory}/{stream}/{role}",
        },
        "git": {
            "declarationRepo": f"https://git.{trust_domain}/{repo_slug}.git",
            "apiUrl": f"https://git.{trust_domain}/api/v1",
            "provider": "forgejo",
            "statusContext": "workspace",
        },
        "delivery": {
            "namespace": delivery_namespace,
            "podSelector": {"app.kubernetes.io/name": "argocd-application-controller"},
            "catalogSources": [f"{oci_base}/catalog"],
        },
        "controller": {
            "namespace": controller_namespace,
            "podSelector": {"app.kubernetes.io/name": "workspace-controller"},
            "serviceAccount": controller_sa,
            "identityClientId": f"{factory_name}-ws-controller",
            "webhookSecretName": "git-hook-hmac",
        },
        "registry": {"url": reg_base},
        "entry": {
            "gateway": "entry-sys/stream-api-gw",
            "dataPlaneNamespace": "entry-sys",
            "podSelector": {"gateway.networking.k8s.io/gateway-name": "stream-api-gw"},
            "domain": entry_domain,
        },
        "host": {
            "apiServerEgress": "cniEntity",
            "cniPolicyKind": "CiliumNetworkPolicy",
            "dns": {
                "namespace": "kube-system",
                "podSelector": {"k8s-app": "kube-dns"},
                "port": 53,
            },
        },
        "storage": {
            "controlPlaneClass": "gp3-retain",
            "volumeSnapshotClass": "ebs-vsc-delete",
        },
        "rings": {
            "0": {
                "vclusterChart": f"{oci_base}/charts/vcluster:{vc_chart_ver}@sha256:{dummy_sha_a}",
                "boundaryChart": f"{oci_base}/charts/boundary:0.1.0@sha256:{dummy_sha_b}",
                "kubernetesVersion": k8s_ver,
                "images": {
                    "vcluster": _mirror(str(imgs["vcluster"]["ref"])),
                    "kubernetes": _mirror(str(imgs["kubernetes"]["ref"])),
                    "coredns": _mirror(str(imgs["coredns"]["ref"])),
                    "snapshot": _mirror(str(imgs["snapshot"]["ref"])),
                },
            }
        },
        "sizes": {
            "small": {
                "controlPlane": {
                    "cpu": "500m",
                    "memory": "1Gi",
                    "storage": "2Gi",
                    "ephemeralStorage": "2Gi",
                },
                "workloads": {
                    "cpu": "2",
                    "memory": "4Gi",
                    "storage": "20Gi",
                    "ephemeralStorage": "10Gi",
                    "pods": 30,
                    "claims": 10,
                    "objects": 50,
                },
            },
            "medium": {
                "controlPlane": {
                    "cpu": "1",
                    "memory": "2Gi",
                    "storage": "2Gi",
                    "ephemeralStorage": "2Gi",
                },
                "workloads": {
                    "cpu": "8",
                    "memory": "16Gi",
                    "storage": "100Gi",
                    "ephemeralStorage": "40Gi",
                    "pods": 100,
                    "claims": 25,
                    "objects": 200,
                },
            },
        },
        "pools": {
            "controlPlane": {"nodeSelector": {f"{label_prefix}/pool": "control-plane"}},
            "shared": {"nodeSelector": {f"{label_prefix}/pool": "shared-workloads"}},
            "own": {
                "provisioner": "karpenter",
                "nodeClass": "e2e-own",
                "sandboxedNodeClass": "e2e-own-sandboxed",
            },
        },
        "runtimes": {"allowed": ["runc", "kata"], "sandboxed": "kata"},
        "dataClasses": ["public", "normal", "confidential"],
        "hostedModelClearance": "normal",
        "snapshots": {"everyHours": 24, "keep": 7},
        "labelPrefix": label_prefix,
    }
    if with_core:
        inst["core"] = {
            "kernel": {
                "service": "core-sys/kernel-node",
                "port": 8443,
                "podSelector": {"app.kubernetes.io/name": "kernel-node"},
            },
            "gateway": {
                "service": "core-sys/model-gateway",
                "port": 8443,
                "podSelector": {"app.kubernetes.io/name": "model-gateway"},
                "gatewayName": "model-gateway",
                "hostedBackend": "hosted-models",
                "selfHostedBackend": "self-hosted-models",
                "identityBackend": "identity-token-endpoint",
                "tokenLimitService": {
                    "name": "gateway-ratelimit",
                    "port": 8081,
                    "domain": "workspace-tokens",
                },
            },
            "telemetry": {
                "service": "core-sys/otel-collector",
                "port": 4318,
                "podSelector": {"app.kubernetes.io/name": "otel-collector"},
            },
            "kernelAudience": "nexus-kernel",
            "trustDomain": trust_domain,
            "kernelSpiffeId": f"spiffe://{trust_domain}/kernel/node",
            "controllerSpiffeId": f"spiffe://{trust_domain}/controller/workspace",
            "spiffeTrustBundleConfigMap": "core-sys/spiffe-bundle",
            "metricsQuery": f"https://metrics.{trust_domain}/api/v1/query",
            "usageKinds": {
                "cpu": {"name": "host_cpu", "unit": "mcpu-s"},
                "memory": {"name": "host_mem", "unit": "mib-s"},
                "storage": {"name": "host_storage", "unit": "gib-h"},
                "ownNode": {"name": "host_own_node", "unit": "node-s"},
            },
        }
    return {"schema": "workspaces/v1", "installation": inst}


def build_synthetic_stream_doc(
    *,
    stream_name: str,
    lifecycle: str = "active",
    size: str = "small",
    uses_kernel: bool = False,
    access: str = "gitops",
    board_item: int = 1,
) -> dict[str, Any]:
    """Builds a valid schema-compliant synthetic Stream declaration (W7-clean).

    `board_item` is the Stream's `boardItem`; against a real forge pass the number of an issue that
    exists there (`RealForgejo.create_board_issue`), the mock forges answer every number."""
    return {
        "schema": "workspaces/v1",
        "stream": {
            "name": stream_name,
            "lifecycle": lifecycle,
            "size": size,
            "pool": "shared",
            "runtime": "default",
            "access": access,
            "usesKernel": uses_kernel,
            "dataClass": "normal",
            "modelTokensPerDay": 1000000,
            "offers": [],
            "reaches": [],
            "ring": 0,
            "boardItem": board_item,
        },
    }


def snapshot_processes() -> tuple[list[ProcessEntry], list[str]]:
    """Captures current process table owned by the active sandbox slot user (fail-closed on ps error)."""
    res = default_command_runner(["ps", "-u", str(os.getuid()), "-o", "pid=,comm=,args="], 15)
    entries: list[ProcessEntry] = []
    if res.returncode != 0:
        detail = (res.stderr or res.stdout).strip()[:200]
        return entries, [f"ps failed (rc={res.returncode}): {detail}"]
    for raw_line in res.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 2)
        if len(parts) < 2:
            continue
        try:
            pid = int(parts[0])
        except ValueError:
            continue
        comm = parts[1]
        args = parts[2] if len(parts) > 2 else comm
        entries.append(ProcessEntry(pid=pid, comm=comm, args=args))
    return entries, []


def snapshot_namespace_resources(
    namespace: str,
    *,
    kube_context: str | None = None,
) -> tuple[dict[tuple[str, str], dict[str, Any]], list[str]]:
    """Snapshots all namespace-scoped resources including Leases for zero-leak teardown auditing."""
    base = ["kubectl", "--context", kube_context] if kube_context else ["kubectl"]
    found: dict[tuple[str, str], dict[str, Any]] = {}
    errors: list[str] = []
    for kind, plural in FULL_SANDBOX_AUDIT_KINDS:
        res = default_command_runner(base + ["get", plural, "-n", namespace, "-o", "json"], 30)
        if res.returncode != 0:
            errors.append(f"kubectl get {plural}: {(res.stderr or res.stdout).strip()[:200]}")
            continue
        try:
            doc = json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            errors.append(f"kubectl get {plural} invalid JSON: {exc}")
            continue
        for item in doc.get("items") or []:
            if isinstance(item, dict):
                name = str((item.get("metadata") or {}).get("name", ""))
                if name:
                    found[(kind, name)] = item
    return found, errors


def render_vcluster_and_boundary_charts(
    *,
    installation_doc: Mapping[str, Any],
    stream_doc: Mapping[str, Any],
    namespace: str,
    ring_defaults: Mapping[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """Renders real `charts/vcluster-values` + `charts/boundary` and returns sandbox-adapted vCluster values."""
    defaults = ring_defaults if ring_defaults is not None else load_ring_defaults()
    stream_name = str(stream_doc["stream"]["name"])
    entry_domain = str(installation_doc["installation"]["entry"]["domain"])
    release_name = f"vc-{stream_name}"

    # Render charts/vcluster-values and charts/boundary with real upstream images for live sandbox boot.
    with tempfile.TemporaryDirectory(prefix="ws-e2e-helm-") as tmpdir:
        tmp = Path(tmpdir)
        inst_file = tmp / "installation.yaml"
        stream_file = tmp / "stream.yaml"
        inst_file.write_text(yaml.safe_dump(dict(installation_doc), sort_keys=False), encoding="utf-8")
        stream_file.write_text(yaml.safe_dump(dict(stream_doc), sort_keys=False), encoding="utf-8")

        vc_res = default_command_runner(
            [
                "helm",
                "template",
                release_name,
                str(VCLUSTER_VALUES_CHART_DIR),
                "-f",
                str(inst_file),
                "-f",
                str(stream_file),
            ],
            30,
        )
        if vc_res.returncode != 0:
            raise RuntimeError(f"helm template charts/vcluster-values failed: {vc_res.stderr}")
        raw_vc = yaml.safe_load(vc_res.stdout)
        if not isinstance(raw_vc, dict):
            raise RuntimeError("charts/vcluster-values did not produce a YAML mapping")

        bd_res = default_command_runner(
            [
                "helm",
                "template",
                f"boundary-{stream_name}",
                str(BOUNDARY_CHART_DIR),
                "-f",
                str(inst_file),
                "-f",
                str(stream_file),
            ],
            30,
        )
        if bd_res.returncode != 0:
            raise RuntimeError(f"helm template charts/boundary failed: {bd_res.stderr}")
        boundary_docs = [d for d in yaml.safe_load_all(bd_res.stdout) if isinstance(d, dict)]

    # Adapt rendered vCluster values minimally for namespace-scoped k3s sandbox execution.
    adapted = copy.deepcopy(raw_vc)
    imgs = defaults["defaultRing"]["images"]
    vc_img_ref = str(imgs["vcluster"]["ref"])
    k8s_img_ref = str(imgs["kubernetes"]["ref"])

    def _split_img(ref: str) -> dict[str, str]:
        reg, rest = ref.split("/", 1)
        repo, tag_digest = rest.split(":", 1)
        return {"registry": reg, "repository": repo, "tag": tag_digest}

    adapted["controlPlane"]["statefulSet"]["image"] = _split_img(vc_img_ref)
    adapted["controlPlane"]["distro"]["k8s"]["image"] = _split_img(k8s_img_ref)
    adapted["rbac"]["clusterRole"]["enabled"] = False
    adapted["sync"]["fromHost"]["runtimeClasses"]["enabled"] = False
    adapted["sync"]["fromHost"]["nodes"].pop("selector", None)
    adapted["sync"]["toHost"]["pods"].pop("priorityClassName", None)
    adapted["sync"]["toHost"]["pods"].pop("runtimeClassName", None)
    adapted["sync"]["toHost"]["pods"].pop("enforceTolerations", None)
    adapted["networking"]["replicateServices"] = {"fromHost": [], "toHost": []}
    adapted["controlPlane"]["tlsRoute"] = {"enabled": False}

    sts = adapted["controlPlane"]["statefulSet"]
    sts.pop("scheduling", None)
    pvc = sts["persistence"]["volumeClaim"]
    pvc.pop("storageClass", None)
    pvc["retentionPolicy"] = "Delete"
    sts["persistence"].pop("addVolumes", None)
    sts["persistence"].pop("addVolumeMounts", None)
    sts["resources"]["limits"]["cpu"] = "500m"

    # Strip --authentication-config in the namespace sandbox where external OIDC issuer is unreachable.
    extra_args = [
        a
        for a in adapted["controlPlane"]["distro"]["k8s"]["apiServer"].get("extraArgs", [])
        if not str(a).startswith("--authentication-config=")
    ]
    adapted["controlPlane"]["distro"]["k8s"]["apiServer"]["extraArgs"] = extra_args

    server_url = f"https://{release_name}.{namespace}.svc:443"
    for sec in adapted["exportKubeConfig"]["additionalSecrets"]:
        sec["namespace"] = namespace
        sec["server"] = server_url

    adapted["controlPlane"]["proxy"] = {
        "extraSANs": [
            f"{stream_name}.{entry_domain}",
            f"{release_name}.{namespace}.svc",
            "127.0.0.1",
            "localhost",
        ]
    }
    return raw_vc, adapted, boundary_docs


def render_installation_admission_and_priority_manifests(
    installation_doc: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Renders real `charts/installation` CEL ValidatingAdmissionPolicies + PriorityClasses."""
    with tempfile.TemporaryDirectory(prefix="ws-e2e-inst-") as tmpdir:
        inst_file = Path(tmpdir) / "installation.yaml"
        inst_file.write_text(yaml.safe_dump(dict(installation_doc), sort_keys=False), encoding="utf-8")
        res = default_command_runner(
            [
                "helm",
                "template",
                "e2e-install",
                str(INSTALLATION_CHART_DIR),
                "-f",
                str(inst_file),
                "--set",
                "controller.image.digest=sha256:1111111111111111111111111111111111111111111111111111111111111111",
                "--set",
                "controller.spire.helperImage.digest=sha256:2222222222222222222222222222222222222222222222222222222222222222",
                "-s",
                "templates/admission-policies.yaml",
                "-s",
                "templates/priorityclasses.yaml",
            ],
            30,
        )
        if res.returncode != 0:
            raise RuntimeError(f"helm template charts/installation failed: {res.stderr}")
        return [d for d in yaml.safe_load_all(res.stdout) if isinstance(d, dict)]


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_tcp(port: int, timeout_seconds: float = 20.0) -> bool:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1.0):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def rewrite_kubeconfig_local(kubeconfig_yaml: str, *, local_port: int, server_url: str | None = None) -> str:
    """Rewrites kubeconfig server URL to `https://127.0.0.1:<local_port>` (strict TLS, no tls-server-name)."""
    doc = yaml.safe_load(kubeconfig_yaml)
    if not isinstance(doc, dict):
        raise ValueError("kubeconfig YAML must be a mapping")
    target = server_url or f"https://127.0.0.1:{local_port}"
    for entry in doc.get("clusters") or []:
        if isinstance(entry, dict) and isinstance(entry.get("cluster"), dict):
            entry["cluster"]["server"] = target
            entry["cluster"].pop("tls-server-name", None)
    return yaml.safe_dump(doc, sort_keys=False)


@dataclass
class LiveVClusterHandle:
    """Manages one throwaway vCluster 0.38.0 instance in the k3s sandbox namespace."""

    namespace: str
    stream_name: str
    release_name: str
    entry_domain: str
    work_dir: Path
    kube_context: str | None = None
    timeout_seconds: int = 240
    pf_proc: subprocess.Popen[str] | None = None
    local_port: int = 0
    access_kubeconfig_raw: str = ""
    coredns_kubeconfig_raw: str = ""
    local_kubeconfig_path: Path | None = None

    def _kubectl(self, *args: str, stdin_text: str | None = None, timeout: int = 30) -> CommandResult:
        cmd = ["kubectl", "--context", self.kube_context] if self.kube_context else ["kubectl"]
        cmd.extend(args)
        try:
            proc = subprocess.run(
                cmd,
                input=stdin_text,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return CommandResult(proc.returncode, proc.stdout, proc.stderr)
        except subprocess.TimeoutExpired:
            return CommandResult(124, "", f"kubectl timed out after {timeout}s")

    def vkubectl(self, *args: str, stdin_text: str | None = None, timeout: int = 30) -> CommandResult:
        """Executes `kubectl` directly against the live virtual cluster API server."""
        assert self.local_kubeconfig_path is not None
        cmd = ["kubectl", "--kubeconfig", str(self.local_kubeconfig_path), *args]
        try:
            proc = subprocess.run(
                cmd,
                input=stdin_text,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return CommandResult(proc.returncode, proc.stdout, proc.stderr)
        except subprocess.TimeoutExpired:
            return CommandResult(124, "", f"vkubectl timed out after {timeout}s")

    def create(self, adapted_values: Mapping[str, Any], chart_version: str = "0.38.0") -> None:
        val_file = self.work_dir / f"{self.release_name}-values.yaml"
        val_file.write_text(yaml.safe_dump(dict(adapted_values), sort_keys=False), encoding="utf-8")
        vcmd = ["vcluster", "--context", self.kube_context] if self.kube_context else ["vcluster"]
        vcmd.extend(
            [
                "create",
                self.release_name,
                "-n",
                self.namespace,
                "--connect=false",
                "--create-namespace=false",
                "--add=false",
                "--background-proxy=false",
                "--driver=helm",
                "--chart-version",
                chart_version,
                "-f",
                str(val_file),
            ]
        )
        res = default_command_runner(vcmd, self.timeout_seconds)
        if res.returncode != 0:
            raise RuntimeError(f"vcluster create {self.release_name} failed: {res.stderr or res.stdout}")
        self.wait_cp_ready()
        self.refresh_exported_kubeconfigs()
        self.start_port_forward()

    def wait_cp_ready(self, timeout_seconds: int | None = None) -> None:
        limit = timeout_seconds or self.timeout_seconds
        pod_name = f"{self.release_name}-0"
        deadline = time.monotonic() + limit
        last_status = ""
        while time.monotonic() < deadline:
            res = self._kubectl("get", "pod", pod_name, "-n", self.namespace, "-o", "json")
            if res.returncode == 0:
                try:
                    pod = json.loads(res.stdout)
                    conds = (pod.get("status") or {}).get("conditions") or []
                    if any(
                        isinstance(c, dict) and c.get("type") == "Ready" and c.get("status") == "True"
                        for c in conds
                    ):
                        return
                    last_status = str((pod.get("status") or {}).get("phase", "Unknown"))
                except json.JSONDecodeError:
                    pass
            time.sleep(2.0)
        raise RuntimeError(f"vCluster pod {pod_name} did not become Ready within {limit}s (last={last_status})")

    def wait_cp_stopped(self, timeout_seconds: int = 90) -> None:
        pod_name = f"{self.release_name}-0"
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            res = self._kubectl("get", "pod", pod_name, "-n", self.namespace, "--ignore-not-found", "-o", "name")
            if res.returncode == 0 and not res.stdout.strip():
                return
            time.sleep(1.5)
        raise RuntimeError(f"vCluster pod {pod_name} did not terminate within {timeout_seconds}s")

    def refresh_exported_kubeconfigs(self, timeout_seconds: int = 45) -> None:
        def _wait_secret(name: str) -> str:
            deadline = time.monotonic() + timeout_seconds
            while time.monotonic() < deadline:
                res = self._kubectl("get", "secret", name, "-n", self.namespace, "-o", "json")
                if res.returncode == 0:
                    doc = json.loads(res.stdout)
                    raw_b64 = (doc.get("data") or {}).get("config")
                    if isinstance(raw_b64, str) and raw_b64.strip():
                        return base64.b64decode(raw_b64).decode("utf-8")
                time.sleep(1.5)
            raise RuntimeError(f"exported kubeconfig Secret {name} not found within {timeout_seconds}s")

        self.access_kubeconfig_raw = _wait_secret(f"{self.release_name}-access")
        self.coredns_kubeconfig_raw = _wait_secret(f"{self.release_name}-coredns")

    def start_port_forward(self) -> None:
        self.stop_port_forward()
        self.local_port = _find_free_port()
        cmd = ["kubectl", "--context", self.kube_context] if self.kube_context else ["kubectl"]
        cmd.extend(["port-forward", "-n", self.namespace, f"svc/{self.release_name}", f"{self.local_port}:443"])
        self.pf_proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True)
        if not _wait_tcp(self.local_port, timeout_seconds=20.0):
            self.stop_port_forward()
            raise RuntimeError(f"kubectl port-forward svc/{self.release_name} failed")
        local_kc = rewrite_kubeconfig_local(self.access_kubeconfig_raw, local_port=self.local_port)
        self.local_kubeconfig_path = self.work_dir / f"{self.release_name}-local.kubeconfig"
        self.local_kubeconfig_path.write_text(local_kc, encoding="utf-8")
        self.local_kubeconfig_path.chmod(0o600)

    def stop_port_forward(self) -> None:
        if self.pf_proc is not None:
            if self.pf_proc.poll() is None:
                self.pf_proc.terminate()
                try:
                    self.pf_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.pf_proc.kill()
                    self.pf_proc.wait(timeout=5)
            self.pf_proc = None

    def verify_strict_tls_and_coredns(self) -> list[CheckRecord]:
        """Verifies CERT_REQUIRED + check_hostname against service SAN, entry SAN, and coredns SA token."""
        checks: list[CheckRecord] = []
        svc_host = f"{self.release_name}.{self.namespace}.svc"
        entry_host = f"{self.stream_name}.{self.entry_domain}"

        for label, sni in (("tls_service_san", svc_host), ("tls_entry_san", entry_host)):
            t0 = time.monotonic_ns()
            try:
                resp = https_get_over_kubeconfig(
                    self.access_kubeconfig_raw,
                    self.local_port,
                    sni,
                    "/api/v1/namespaces",
                    {"Accept": "application/json"},
                )
                ok = resp.status == 200
                detail = f"sni={sni} status={resp.status}"
            except Exception as exc:  # noqa: BLE001
                ok = False
                detail = f"sni={sni} error={exc}"
            checks.append(CheckRecord(label, ok, detail, int((time.monotonic_ns() - t0) // 1_000_000)))

        # Verify coredns SA bearer token against /api/v1/namespaces (`HTTP 200`, `U6`).
        t0 = time.monotonic_ns()
        try:
            resp = https_get_over_kubeconfig(
                self.coredns_kubeconfig_raw,
                self.local_port,
                svc_host,
                "/api/v1/namespaces",
                {"Accept": "application/json"},
            )
            ok = resp.status == 200
            detail = f"coredns_sa_status={resp.status}"
        except Exception as exc:  # noqa: BLE001
            ok = False
            detail = f"coredns_sa_error={exc}"
        checks.append(CheckRecord("coredns_sa_bearer_namespaces_200", ok, detail, int((time.monotonic_ns() - t0) // 1_000_000)))

        # Verify /openid/v1/jwks publishes valid public keys with zero private fields (`U4`).
        t0 = time.monotonic_ns()
        try:
            resp = https_get_over_kubeconfig(
                self.access_kubeconfig_raw,
                self.local_port,
                svc_host,
                "/openid/v1/jwks",
                {"Accept": "application/jwk-set+json, application/json;q=0.9"},
            )
            doc = json.loads(resp.body)
            keys = doc.get("keys") or []
            has_private = any(
                any(priv in k for priv in ("d", "p", "q", "dp", "dq", "qi", "k", "oth"))
                for k in keys
                if isinstance(k, dict)
            )
            ok = resp.status == 200 and len(keys) >= 1 and not has_private
            detail = f"jwks_status={resp.status} key_count={len(keys)} has_private={has_private}"
        except Exception as exc:  # noqa: BLE001
            ok = False
            detail = f"jwks_error={exc}"
        checks.append(CheckRecord("live_openid_jwks_public_only", ok, detail, int((time.monotonic_ns() - t0) // 1_000_000)))
        return checks

    def scale_replicas(self, replicas: int) -> None:
        res = self._kubectl(
            "scale",
            f"statefulset/{self.release_name}",
            "-n",
            self.namespace,
            f"--replicas={replicas}",
        )
        if res.returncode != 0:
            raise RuntimeError(f"kubectl scale statefulset/{self.release_name} --replicas={replicas} failed: {res.stderr}")

    def delete_and_cleanup(self, baseline: Mapping[tuple[str, str], Any]) -> None:
        self.stop_port_forward()
        vcmd = ["vcluster", "--context", self.kube_context] if self.kube_context else ["vcluster"]
        vcmd.extend(
            [
                "delete",
                self.release_name,
                "-n",
                self.namespace,
                "--auto-delete-namespace=false",
                "--delete-namespace=false",
                "--delete-context=true",
                "--ignore-not-found",
                "--wait=true",
            ]
        )
        default_command_runner(vcmd, 120)

        # Explicitly sweep any remaining owned objects created after baseline (including Leases & PVCs).
        current, _ = snapshot_namespace_resources(self.namespace, kube_context=self.kube_context)
        new_keys = set(current.keys()) - set(baseline.keys())
        for kind, plural in FULL_SANDBOX_AUDIT_KINDS:
            names = sorted(name for k, name in new_keys if k == kind)
            if names:
                self._kubectl(
                    "delete",
                    plural,
                    *names,
                    "-n",
                    self.namespace,
                    "--ignore-not-found",
                    "--wait=true",
                    "--timeout=60s",
                    timeout=90,
                )

        # Wait briefly for finalizers/terminating pods to clear cleanly.
        deadline = time.monotonic() + 45.0
        while time.monotonic() < deadline:
            now_items, _ = snapshot_namespace_resources(self.namespace, kube_context=self.kube_context)
            if not (set(now_items.keys()) - set(baseline.keys())):
                return
            time.sleep(1.5)


def run_live_ws3a_cel_admission_suite(
    vc: LiveVClusterHandle,
    *,
    installation_doc: Mapping[str, Any],
    stream_name: str,
    uses_kernel: bool,
    probe_image: str,
) -> list[CheckRecord]:
    """Applies rendered WS3a CEL policies inside the live vCluster and runs negative + positive checks."""
    inst = installation_doc["installation"]
    prefix = str(inst["labelPrefix"])
    delivery_ns = str(inst["delivery"]["namespace"])
    ctrl_ns = str(inst["controller"]["namespace"])
    ctrl_sa = str(inst["controller"]["serviceAccount"])
    ctrl_user = f"system:serviceaccount:{ctrl_ns}:{ctrl_sa}"
    stream_ns = f"stream-{stream_name}"
    syncer_marker = f"vc-{stream_name}"
    shared_selector = dict(inst["pools"]["shared"]["nodeSelector"])
    checks: list[CheckRecord] = []

    # 1. Apply rendered ValidatingAdmissionPolicies, Bindings, and PriorityClasses.
    t0 = time.monotonic_ns()
    manifests = render_installation_admission_and_priority_manifests(installation_doc)
    apply_yaml = "\n---\n".join(yaml.safe_dump(m, sort_keys=False) for m in manifests)
    res = vc.vkubectl("apply", "-f", "-", stdin_text=apply_yaml, timeout=45)
    checks.append(
        CheckRecord(
            "apply_ws3a_cel_policies",
            res.returncode == 0,
            f"applied={len(manifests)} rc={res.returncode} err={res.stderr.strip()[:200]}",
            int((time.monotonic_ns() - t0) // 1_000_000),
        )
    )
    if res.returncode != 0:
        return checks

    # 2. Create stream-<name>, delivery, and controller namespaces inside the vCluster.
    ns_docs = [
        {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": stream_ns,
                "labels": {
                    f"{prefix}/installation": str(inst["name"]),
                    f"{prefix}/stream": stream_name,
                    f"{prefix}/lifecycle": "active",
                    f"{prefix}/pool": "shared",
                    f"{prefix}/runtime": "default",
                    f"{prefix}/access": "gitops",
                    f"{prefix}/uses-kernel": "true" if uses_kernel else "false",
                },
            },
        },
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": delivery_ns}},
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ctrl_ns}},
    ]
    ns_yaml = "\n---\n".join(yaml.safe_dump(d, sort_keys=False) for d in ns_docs)
    ns_res = vc.vkubectl("apply", "-f", "-", stdin_text=ns_yaml, timeout=30)
    checks.append(
        CheckRecord(
            "create_e2e_namespaces",
            ns_res.returncode == 0,
            f"ns={stream_ns},{delivery_ns},{ctrl_ns} err={ns_res.stderr.strip()[:160]}",
        )
    )
    if ns_res.returncode != 0:
        return checks

    def _base_synced_pod(name: str, *, include_task: bool, task_value: str = "c-kestrel-probe") -> dict[str, Any]:
        labels = {"vcluster.loft.sh/managed-by": syncer_marker}
        if include_task:
            labels[f"{prefix}/task"] = task_value
        return {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": name, "namespace": stream_ns, "labels": labels},
            "spec": {
                "restartPolicy": "Never",
                "terminationGracePeriodSeconds": 30,
                "priorityClassName": "workspace-workload",
                "nodeSelector": dict(shared_selector),
                "securityContext": {
                    "runAsNonRoot": True,
                    "runAsUser": 65532,
                    "seccompProfile": {"type": "RuntimeDefault"},
                },
                "containers": [
                    {
                        "name": "app",
                        "image": probe_image,
                        "securityContext": {
                            "allowPrivilegeEscalation": False,
                            "capabilities": {"drop": ["ALL"]},
                        },
                    }
                ],
            },
        }

    def _dry_run_create(
        obj: Mapping[str, Any],
        *,
        impersonate: str | None = None,
    ) -> CommandResult:
        args = ["create", "--dry-run=server", "-f", "-"]
        if impersonate:
            args.extend(["--as", impersonate, "--as-group", "system:masters"])
        return vc.vkubectl(*args, stdin_text=yaml.safe_dump(dict(obj), sort_keys=False), timeout=20)

    # Wait briefly for VAP informer compilation inside kube-apiserver (poll privileged rejection).
    # Note: remove allowPrivilegeEscalation=false when privileged=true so structural Pod validation
    # admits the request into ValidatingAdmissionPolicy evaluation instead of failing with 422.
    priv_probe = _base_synced_pod("probe-warmup-priv", include_task=True)
    priv_probe["spec"]["containers"][0]["securityContext"]["privileged"] = True
    priv_probe["spec"]["containers"][0]["securityContext"]["allowPrivilegeEscalation"] = True
    vap_active = False
    last_warmup_err = ""
    deadline = time.monotonic() + 25.0
    while time.monotonic() < deadline:
        r = _dry_run_create(priv_probe)
        last_warmup_err = (r.stderr or r.stdout).strip()
        if r.returncode != 0 and "workspace-admission-a8-pod-security-csi" in last_warmup_err:
            vap_active = True
            break
        time.sleep(0.5)
    checks.append(
        CheckRecord(
            "vap_informer_compiled_active",
            vap_active,
            f"a8_enforcing={vap_active} msg={last_warmup_err[:200]}",
        )
    )
    if not vap_active:
        return checks

    def _check_admission(
        name: str,
        obj: Mapping[str, Any],
        *,
        expect_allowed: bool,
        expected_policy: str = "",
        impersonate: str | None = None,
    ) -> None:
        t_c = time.monotonic_ns()
        r = _dry_run_create(obj, impersonate=impersonate)
        out = (r.stderr or r.stdout).strip()
        if expect_allowed:
            ok = r.returncode == 0
        else:
            ok = r.returncode != 0 and (not expected_policy or expected_policy in out)
        checks.append(
            CheckRecord(
                name,
                ok,
                f"rc={r.returncode} msg={out[:200]}",
                int((time.monotonic_ns() - t_c) // 1_000_000),
            )
        )

    # Negative A8: privileged pod.
    p_priv = _base_synced_pod("neg-a8-priv", include_task=True)
    p_priv["spec"]["containers"][0]["securityContext"]["privileged"] = True
    p_priv["spec"]["containers"][0]["securityContext"]["allowPrivilegeEscalation"] = True
    _check_admission("a8_deny_privileged", p_priv, expect_allowed=False, expected_policy="workspace-admission-a8-pod-security-csi")

    # Negative A8: hostPath volume.
    p_hp = _base_synced_pod("neg-a8-hostpath", include_task=True)
    p_hp["spec"]["volumes"] = [{"name": "host", "hostPath": {"path": "/etc"}}]
    _check_admission("a8_deny_hostpath", p_hp, expect_allowed=False, expected_policy="workspace-admission-a8-pod-security-csi")

    # Negative A8: hostNetwork.
    p_hn = _base_synced_pod("neg-a8-hostnet", include_task=True)
    p_hn["spec"]["hostNetwork"] = True
    _check_admission("a8_deny_hostnetwork", p_hn, expect_allowed=False, expected_policy="workspace-admission-a8-pod-security-csi")

    # Negative A8: root user + forbidden capability.
    p_root = _base_synced_pod("neg-a8-root-cap", include_task=True)
    p_root["spec"]["securityContext"]["runAsNonRoot"] = False
    p_root["spec"]["securityContext"]["runAsUser"] = 0
    p_root["spec"]["containers"][0]["securityContext"]["capabilities"]["add"] = ["NET_RAW"]
    _check_admission("a8_deny_root_and_cap", p_root, expect_allowed=False, expected_policy="workspace-admission-a8-pod-security-csi")

    # Negative A1: spec.nodeName pinning.
    p_node = _base_synced_pod("neg-a1-nodename", include_task=True)
    p_node["spec"]["nodeName"] = "worker-node-01"
    _check_admission("a1_deny_nodename", p_node, expect_allowed=False, expected_policy="workspace-admission-a1-placement")

    # Negative A2: disallowed RuntimeClass on synced workload pod (`workspace-admission-a2-runtime`).
    rc_disallowed = {
        "apiVersion": "node.k8s.io/v1",
        "kind": "RuntimeClass",
        "metadata": {"name": "disallowed-runtime"},
        "handler": "runc",
    }
    vc.vkubectl("apply", "-f", "-", stdin_text=yaml.safe_dump(rc_disallowed, sort_keys=False), timeout=20)
    p_rc = _base_synced_pod("neg-a2-disallowed-runtime", include_task=True)
    p_rc["spec"]["runtimeClassName"] = "disallowed-runtime"
    _check_admission("a2_deny_disallowed_runtime", p_rc, expect_allowed=False, expected_policy="workspace-admission-a2-runtime")

    # Negative A3: workload pod attempting workspace-control-plane priority.
    p_prio = _base_synced_pod("neg-a3-cp-priority", include_task=True)
    p_prio["spec"]["priorityClassName"] = "workspace-control-plane"
    _check_admission("a3_deny_cp_priority", p_prio, expect_allowed=False, expected_policy="workspace-admission-a3-priority")

    # Negative A4: NodePort Service.
    svc_np = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "neg-a4-nodeport", "namespace": stream_ns},
        "spec": {"type": "NodePort", "ports": [{"port": 80, "targetPort": 8080}]},
    }
    _check_admission("a4_deny_nodeport_service", svc_np, expect_allowed=False, expected_policy="workspace-admission-a4-services")

    # Negative A7: terminationGracePeriodSeconds > 30.
    p_grace = _base_synced_pod("neg-a7-grace", include_task=True)
    p_grace["spec"]["terminationGracePeriodSeconds"] = 60
    _check_admission("a7_deny_excessive_grace", p_grace, expect_allowed=False, expected_policy="workspace-admission-a7-grace-period")

    # Negative A6: Namespace deletion without deletion-approved=true.
    t_a6 = time.monotonic_ns()
    del_res = vc.vkubectl("delete", "namespace", stream_ns, "--dry-run=server", timeout=20)
    a6_out = (del_res.stderr or del_res.stdout).strip()
    checks.append(
        CheckRecord(
            "a6_deny_unapproved_ns_delete",
            del_res.returncode != 0 and "workspace-admission-a6-namespace-guard" in a6_out,
            f"rc={del_res.returncode} msg={a6_out[:200]}",
            int((time.monotonic_ns() - t_a6) // 1_000_000),
        )
    )

    # Delivery Secret guard: deny wrong secret name AND admit valid workspace-cluster-<stream> Secret!
    bad_delivery_sec = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": "rogue-argocd-secret", "namespace": delivery_ns},
        "stringData": {"server": "https://evil.example.org"},
    }
    _check_admission(
        "delivery_secret_guard_deny_rogue",
        bad_delivery_sec,
        expect_allowed=False,
        expected_policy="workspace-admission-delivery-secrets",
        impersonate=ctrl_user,
    )
    good_delivery_sec = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": f"workspace-cluster-{stream_name}",
            "namespace": delivery_ns,
            "labels": {"argocd.argoproj.io/secret-type": "cluster"},
        },
        "stringData": {
            "name": stream_name,
            "server": f"https://vc-{stream_name}.stream-{stream_name}.svc:443",
            "config": '{"tlsClientConfig":{"insecure":false}}',
        },
    }
    _check_admission(
        "delivery_secret_guard_admit_valid",
        good_delivery_sec,
        expect_allowed=True,
        impersonate=ctrl_user,
    )

    # A5 Dual-Plane Discrimination Proof!
    pod_no_task = _base_synced_pod("a5-no-task", include_task=False)
    if uses_kernel:
        _check_admission(
            "a5_kernel_deny_missing_task_label",
            pod_no_task,
            expect_allowed=False,
            expected_policy="workspace-admission-a5-task-label",
        )
        pod_betrieb = _base_synced_pod("a5-betrieb-task", include_task=True, task_value="betrieb")
        _check_admission(
            "a5_kernel_deny_betrieb_on_workload",
            pod_betrieb,
            expect_allowed=False,
            expected_policy="workspace-admission-a5-task-label",
        )
        pod_valid_task = _base_synced_pod("a5-valid-task", include_task=True, task_value="c-kestrel-probe")
        _check_admission("a5_kernel_admit_valid_task_label", pod_valid_task, expect_allowed=True)
    else:
        _check_admission("a5_standalone_admit_without_task_label", pod_no_task, expect_allowed=True)

    return checks
