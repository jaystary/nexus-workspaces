#!/usr/bin/env python3
# Feature: WS9
"""Live snapshot and restore drill for an `access: admin` Stream (SPEC.md sections 10.1, 10.3, U16, W39).

Two modes, each one command (`snapshot_drill.py --live-namespace <ns>` or `--live-host`):

namespace  A namespace-scoped sandbox without the VolumeSnapshot API. The drill boots a
           real vCluster, writes sentinels and a sequential churn, stages the backup with the exact
           command of the rendered runner under writes, copies the whole live volume as the hostpath
           CSI driver would (a tar of the volume directory, also under writes), destroys the PVC,
           hydrates a fresh one from that copy, runs the runbook restore pod and wakes the Stream.
           What it cannot show there: a CSI VolumeSnapshot, the Argo CD PreSync hook, cross-zone.
host       The throwaway host after `make throwaway-base-up throwaway-snapshots-up` (cluster-admin).
           One Argo CD Application with the vCluster chart and the snapshot part of the boundary
           chart: first sync into an absent namespace, scheduled snapshot under writes, a ring
           upgrade whose planted failing PreSync hook must stop the upgrade, the fixed upgrade with
           its PreSync snapshot, sleep, PVC destroyed and restored from the newest snapshot, wake.

Both verify the virtual API state the same way: every sentinel intact, and the churn sequence
restored as a gap-free prefix that holds every write acknowledged before the backup started and
none started after it ended.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Mapping
import unittest.mock
import urllib.request

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.probes.e2e_kernel.sandbox import (  # noqa: E402
    LiveVClusterHandle,
    _find_free_port,
    _wait_tcp,
    build_synthetic_installation_doc,
    build_synthetic_stream_doc,
    render_installation_admission_and_priority_manifests,
    render_vcluster_and_boundary_charts,
    snapshot_namespace_resources,
)
from harness.probes.early.probes import load_ring_defaults  # noqa: E402
from harness.probes.live_ws2a_ws5_ws7 import validate_live_namespace  # noqa: E402
from harness.probes.snapshots.snapshot_drill import (  # noqa: E402
    build_restore_pod_manifest,
    extract_runner_script,
    verify_live_rbac,
)

BOUNDARY_CHART = REPO_ROOT / "charts" / "boundary"
ADDON_VALUES = REPO_ROOT / "deploy" / "throwaway-snapshots" / "values.yaml"
DEPS_FILE = REPO_ROOT / "deps.txt"
SENTINELS = 5
# Files of charts/boundary that make up its snapshot part; the rest needs CNI and identity CRDs the drill does not prove.
BOUNDARY_SUBSET = ("Chart.yaml", "values.yaml", "templates/_helpers.tpl", "templates/namespace.yaml", "templates/snapshots.yaml")


# --- pure helpers (tested offline in harness/tests/test_snapshot_live_drill.py) ---------------------------


def check_restored_churn(seqs: list[int], *, acked_before_backup: int, started_by_backup_end: int) -> list[str]:
    """Violations of a consistent restore: a gap-free prefix 1..k with acked_before_backup <= k <= started_by_backup_end."""
    problems: list[str] = []
    k = max(seqs, default=0)
    if sorted(seqs) != list(range(1, k + 1)):
        missing = sorted(set(range(1, k + 1)) - set(seqs))
        problems.append(f"restored churn is not a gap-free prefix (max={k}, missing={missing[:10]})")
    if k < acked_before_backup:
        problems.append(f"restored churn ends at {k}, but write {acked_before_backup} was acknowledged before the backup started")
    if k > started_by_backup_end:
        problems.append(f"restored churn reaches {k}, but only {started_by_backup_end} writes had started when the backup ended")
    return problems


def staging_argv(boundary_docs: list[dict[str, Any]]) -> list[str]:
    """The exact pods/exec argv the rendered CronJob runner sends to the control plane to stage its backup."""
    script, env = extract_runner_script(boundary_docs, "CronJob")
    env = {**env, "KUBERNETES_SERVICE_HOST": "127.0.0.1", "KUBERNETES_SERVICE_PORT": "443"}
    captured: list[list[str]] = []
    scope: dict[str, Any] = {"__name__": "ws9_rendered_runner"}
    with unittest.mock.patch.dict(os.environ, env):
        exec(compile(script, "rendered-snapshot-runner", "exec"), scope)  # noqa: S102 - our own rendered chart
    scope["exec_in_control_plane"] = captured.append
    scope["stage_online_vcluster_snapshot"]()
    if len(captured) != 1:
        raise RuntimeError(f"runner staged {len(captured)} exec calls, expected 1")
    return captured[0]


def boundary_subset_files() -> list[Path]:
    return [BOUNDARY_CHART / rel for rel in BOUNDARY_SUBSET]


def build_application(
    *,
    name: str,
    argocd_namespace: str,
    repo_url: str,
    stream: str,
    vcluster_chart_version: str,
    boundary_chart_version: str,
    vcluster_values: Mapping[str, Any],
    boundary_values: Mapping[str, Any],
) -> dict[str, Any]:
    """Two-source Application without CreateNamespace and without automated sync (each sync is triggered)."""
    return {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "Application",
        "metadata": {"name": name, "namespace": argocd_namespace},
        "spec": {
            "project": "default",
            "destination": {"server": "https://kubernetes.default.svc", "namespace": f"stream-{stream}"},
            "sources": [
                {
                    "repoURL": repo_url,
                    "chart": "vcluster",
                    "targetRevision": vcluster_chart_version,
                    "helm": {"releaseName": f"vc-{stream}", "valuesObject": dict(vcluster_values)},
                },
                {
                    "repoURL": repo_url,
                    "chart": "boundary",
                    "targetRevision": boundary_chart_version,
                    "helm": {"releaseName": f"boundary-{stream}", "valuesObject": dict(boundary_values)},
                },
            ],
        },
    }


def archive_sha256(chart: str, version: str, deps_text: str) -> str:
    for line in deps_text.splitlines():
        parts = line.split()
        if line.startswith("# archive-sha256:") and parts[2:4] == [chart, version]:
            return parts[4]
    raise RuntimeError(f"deps.txt has no archive-sha256 line for {chart} {version}")


def split_image(ref: str) -> dict[str, str]:
    reg, rest = ref.split("/", 1)
    repo, tag = rest.split(":", 1)
    return {"registry": reg, "repository": repo, "tag": tag}


# --- cluster helpers ---------------------------------------------------------------------------------------


def kubectl(*args: str, stdin: str | bytes | None = None, check: bool = True, timeout: int = 120) -> subprocess.CompletedProcess[Any]:
    binary = isinstance(stdin, bytes)
    proc = subprocess.run(["kubectl", *args], input=stdin, capture_output=True, text=not binary, timeout=timeout, check=False)
    if check and proc.returncode != 0:
        err = proc.stderr.decode(errors="replace") if binary else proc.stderr
        raise RuntimeError(f"kubectl {' '.join(args[:6])} failed (rc={proc.returncode}): {err.strip()[:600]}")
    return proc


def kapply(doc: Mapping[str, Any]) -> None:
    kubectl("apply", "-f", "-", stdin=yaml.safe_dump(dict(doc), sort_keys=False))


def wait_until(what: str, probe: Callable[[], bool], timeout: float, interval: float = 2.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if probe():
            return
        time.sleep(interval)
    raise RuntimeError(f"timed out after {timeout:.0f}s waiting for {what}")


class ChurnWriter:
    """Sequential virtual-API writes; `started` and `acked` are the highest sequence numbers sent and confirmed."""

    def __init__(self, vc: LiveVClusterHandle) -> None:
        self.vc = vc
        self.started = 0
        self.acked = 0
        self.error = ""
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        while not self._stop.is_set():
            seq = self.started + 1
            self.started = seq
            res = self.vc.vkubectl(
                "-n", "default", "create", "configmap", f"ws9-churn-{seq:06d}", f"--from-literal=seq={seq}", timeout=20
            )
            if res.returncode != 0:
                self.error = (res.stderr or res.stdout).strip()[:300]
                return
            self.acked = seq
            time.sleep(0.2)

    def start(self) -> ChurnWriter:
        self._thread.start()
        wait_until("first acknowledged churn write", lambda: self.acked >= 3 or bool(self.error), 60, 0.5)
        if self.error:
            raise RuntimeError(f"churn writer failed before the backup: {self.error}")
        return self

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=30)


def write_sentinels(vc: LiveVClusterHandle, tag: str) -> dict[str, str]:
    sentinels: dict[str, str] = {}
    for idx in range(SENTINELS):
        name = f"ws9-sentinel-{idx}"
        value = hashlib.sha256(f"{tag}:{idx}".encode()).hexdigest()
        res = vc.vkubectl("-n", "default", "create", "configmap", name, f"--from-literal=checksum={value}")
        if res.returncode != 0:
            raise RuntimeError(f"sentinel {name}: {res.stderr.strip()}")
        sentinels[name] = value
    return sentinels


def verify_virtual_state(
    vc: LiveVClusterHandle, sentinels: Mapping[str, str], *, acked_before_backup: int, started_by_backup_end: int
) -> dict[str, Any]:
    res = vc.vkubectl("-n", "default", "get", "configmaps", "-o", "json", timeout=60)
    if res.returncode != 0:
        raise RuntimeError(f"reading the restored virtual API failed: {res.stderr.strip()}")
    items = json.loads(res.stdout).get("items") or []
    data = {i["metadata"]["name"]: i.get("data") or {} for i in items}
    problems = [
        f"sentinel {n} expected {v[:12]}..., found {str(data.get(n, {}).get('checksum'))[:12]}"
        for n, v in sentinels.items()
        if data.get(n, {}).get("checksum") != v
    ]
    seqs = [int(d["seq"]) for n, d in data.items() if n.startswith("ws9-churn-") and "seq" in d]
    problems += check_restored_churn(
        seqs, acked_before_backup=acked_before_backup, started_by_backup_end=started_by_backup_end
    )
    if problems:
        raise RuntimeError("restored virtual API state is inconsistent: " + "; ".join(problems))
    return {
        "sentinels": len(sentinels),
        "churn_restored": max(seqs, default=0),
        "acked_before_backup": acked_before_backup,
        "started_by_backup_end": started_by_backup_end,
    }


def run_restore_pod(manifest: dict[str, Any], namespace: str, timeout: int) -> str:
    name = manifest["metadata"]["name"]
    kapply(manifest)
    try:
        wait_until(
            f"restore pod {name}",
            lambda: kubectl("-n", namespace, "get", "pod", name, "-o", "jsonpath={.status.phase}").stdout in ("Succeeded", "Failed"),
            timeout,
        )
        phase = kubectl("-n", namespace, "get", "pod", name, "-o", "jsonpath={.status.phase}").stdout
        logs = kubectl("-n", namespace, "logs", name, "-c", "restore", check=False).stdout[-2000:]
        if phase != "Succeeded":
            raise RuntimeError(f"restore pod {name} ended {phase}: {logs}")
        return logs
    finally:
        kubectl("-n", namespace, "delete", "pod", name, "--ignore-not-found", "--wait=true", check=False)


# --- mode: namespace-scoped sandbox -------------------------------------------------------------------------


def run_namespace_drill(namespace: str, timeout: int = 600) -> dict[str, Any]:
    namespace = validate_live_namespace(namespace)
    t0 = time.monotonic()
    tag = secrets.token_hex(3)
    stream = f"ws9-{tag}"
    release = f"vc-{stream}"
    pvc = f"data-{release}-0"
    defaults = load_ring_defaults()
    inst_doc = build_synthetic_installation_doc(
        installation_name="ws9-drill",
        factory_name="ws9-fac",
        label_prefix="ws.ws9drill.example",
        entry_domain="streams.ws9drill.example",
        delivery_namespace="delivery-ws9",
        controller_namespace="ctrl-ws9",
        controller_sa="workspace-controller",
        repo_slug="ws9-org/declarations",
        with_core=False,
        trust_domain="trust.ws9drill.example",
        ring_defaults=defaults,
    )
    stream_doc = build_synthetic_stream_doc(stream_name=stream, access="admin")
    snapshot_api = kubectl("api-resources", "--api-group=snapshot.storage.k8s.io", "-o", "name", check=False).stdout.split()
    _, adapted, boundary_docs = render_vcluster_and_boundary_charts(
        installation_doc=inst_doc, stream_doc=stream_doc, namespace=namespace, ring_defaults=defaults
    )
    argv = staging_argv(boundary_docs)
    vc_image = str(defaults["defaultRing"]["images"]["vcluster"]["ref"])
    k8s_image = str(defaults["defaultRing"]["images"]["kubernetes"]["ref"])
    size = adapted["controlPlane"]["statefulSet"]["persistence"]["volumeClaim"]["size"]
    report: dict[str, Any] = {"mode": "namespace", "namespace": namespace, "release": release, "steps": {}}
    steps = report["steps"]
    steps["volume_snapshot_api"] = snapshot_api or "absent: the CSI snapshot is emulated by a tar of the live volume"

    baseline, base_errs = snapshot_namespace_resources(namespace)
    if base_errs:
        raise RuntimeError(f"baseline scan failed: {base_errs}")
    vc: LiveVClusterHandle | None = None
    writer: ChurnWriter | None = None
    with tempfile.TemporaryDirectory(prefix="ws9-drill-") as tmpdir:
        tmp = Path(tmpdir)
        try:
            vc = LiveVClusterHandle(
                namespace=namespace,
                stream_name=stream,
                release_name=release,
                entry_domain=str(inst_doc["installation"]["entry"]["domain"]),
                work_dir=tmp,
                timeout_seconds=timeout,
            )
            vc.create(adapted)
            sentinels = write_sentinels(vc, tag)
            writer = ChurnWriter(vc).start()

            acked_before = writer.acked
            kubectl("-n", namespace, "exec", f"{release}-0", "-c", "syncer", "--", *argv, timeout=timeout)
            started_by_end = writer.started
            steps["staged_under_writes"] = {"acked_before": acked_before, "started_by_end": started_by_end}

            # Keep writing so the live SQLite file in the volume copy is newer than the staged backup.
            wait_until("writes after staging", lambda: writer.acked >= started_by_end + 5 or bool(writer.error), 60, 0.5)
            copy_tgz = tmp / "volume.tgz"
            with copy_tgz.open("wb") as fh:
                proc = subprocess.run(
                    ["kubectl", "-n", namespace, "exec", f"{release}-0", "-c", "syncer", "--", "tar", "czf", "-", "-C", "/data", "."],
                    stdout=fh,
                    stderr=subprocess.PIPE,
                    timeout=timeout,
                    check=False,
                )
            if proc.returncode != 0:
                raise RuntimeError(f"volume copy failed: {proc.stderr.decode(errors='replace')[:400]}")
            writer.stop()
            if writer.error:
                raise RuntimeError(f"churn writer failed during the backup: {writer.error}")
            steps["volume_copied_under_writes"] = {"bytes": copy_tgz.stat().st_size, "acked_total": writer.acked}

            vc.stop_port_forward()
            vc.scale_replicas(0)
            vc.wait_cp_stopped(timeout_seconds=timeout)
            kubectl("-n", namespace, "delete", "pvc", pvc, "--wait=true", timeout=timeout)
            kapply(
                {
                    "apiVersion": "v1",
                    "kind": "PersistentVolumeClaim",
                    "metadata": {"name": pvc, "namespace": namespace},
                    "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": size}}},
                }
            )
            steps["pvc_destroyed_and_recreated"] = pvc

            hydrate = build_restore_pod_manifest(
                namespace=namespace,
                stream=stream,
                release=release,
                installation=str(inst_doc["installation"]["name"]),
                label_prefix=str(inst_doc["installation"]["labelPrefix"]),
                cp_node_selector={},
                vcluster_image=vc_image,
                k8s_image=k8s_image,
            )
            hydrate["metadata"]["name"] = f"{release}-hydrate"
            hydrate["spec"].pop("priorityClassName", None)
            hydrate["spec"].pop("initContainers")
            hydrate["spec"]["containers"][0].update(name="hydrate", command=["sleep", "3600"], env=[])
            kapply(hydrate)
            try:
                kubectl("-n", namespace, "wait", "--for=condition=Ready", f"pod/{release}-hydrate", f"--timeout={timeout}s", timeout=timeout + 30)
                kubectl("-n", namespace, "exec", "-i", f"{release}-hydrate", "--", "tar", "xzf", "-", "-C", "/data", stdin=copy_tgz.read_bytes(), timeout=timeout)
            finally:
                kubectl("-n", namespace, "delete", "pod", f"{release}-hydrate", "--ignore-not-found", "--wait=true", check=False)

            restore = build_restore_pod_manifest(
                namespace=namespace,
                stream=stream,
                release=release,
                installation=str(inst_doc["installation"]["name"]),
                label_prefix=str(inst_doc["installation"]["labelPrefix"]),
                cp_node_selector={},
                vcluster_image=vc_image,
                k8s_image=k8s_image,
            )
            restore["spec"].pop("priorityClassName", None)
            steps["restore_pod_log_tail"] = run_restore_pod(restore, namespace, timeout)[-400:]

            vc.scale_replicas(1)
            vc.wait_cp_ready()
            vc.refresh_exported_kubeconfigs()
            vc.start_port_forward()
            steps["restored_state"] = verify_virtual_state(
                vc, sentinels, acked_before_backup=acked_before, started_by_backup_end=started_by_end
            )
            report["status"] = "pass"
        finally:
            if writer is not None:
                writer.stop()
            if vc is not None:
                vc.delete_and_cleanup(baseline)
            final, _ = snapshot_namespace_resources(namespace)
            report["leaked"] = sorted(f"{k}/{n}" for k, n in set(final) - set(baseline))
    if report["leaked"]:
        raise RuntimeError(f"drill left objects behind in {namespace}: {report['leaked']}")
    report["not_shown_here"] = [
        "CSI VolumeSnapshot (no snapshot API in this namespace)",
        "Argo CD PreSync hook and its planted fault (needs the throwaway host)",
        "cross-zone restore (needs a host with more than one zone)",
    ]
    report["duration_seconds"] = round(time.monotonic() - t0, 1)
    return report


# --- mode: throwaway host -----------------------------------------------------------------------------------


class Host:
    """Argo CD Application driver for one drill Stream on the throwaway host."""

    def __init__(self, args: Any, tmp: Path) -> None:
        addon = yaml.safe_load(ADDON_VALUES.read_text(encoding="utf-8"))
        self.sc = args.storage_class or addon["storageClassName"]
        self.vsc = args.snapshot_class or addon["volumeSnapshotClassName"]
        self.argocd_ns = args.argocd_namespace
        self.registry_ns = args.registry_namespace
        self.timeout = args.timeout
        self.tmp = tmp
        self.tag = secrets.token_hex(3)
        self.stream = f"ws9-{self.tag}"
        self.release = f"vc-{self.stream}"
        self.ns = f"stream-{self.stream}"
        self.app = f"ws9-drill-{self.tag}"
        self.repo_secret = f"ws9-drill-oci-{self.tag}"
        self.repo_url = f"oci-registry.{self.registry_ns}.svc.cluster.local:5000/ws9-drill"
        self.defaults = load_ring_defaults()
        self.created_priority_classes: list[str] = []
        self.syncs = 0

    def docs(self, *, k8s_minor: str, lifecycle: str, snapshot_class: str) -> tuple[dict[str, Any], dict[str, Any]]:
        imgs = self.defaults["defaultRing"]["images"]
        k8s = self.defaults["kubernetesCompatibilityMatrix"]["virtualKubernetesImages"][k8s_minor]
        inst = build_synthetic_installation_doc(
            installation_name="ws9-drill",
            factory_name="ws9-fac",
            label_prefix="ws.ws9drill.example",
            entry_domain="streams.ws9drill.example",
            delivery_namespace=self.argocd_ns,
            controller_namespace="ctrl-ws9",
            controller_sa="workspace-controller",
            repo_slug="ws9-org/declarations",
            with_core=False,
            trust_domain="trust.ws9drill.example",
            ring_defaults=self.defaults,
        )
        i = inst["installation"]
        # The host pulls upstream images; the runner compares exactly these refs with the StatefulSet.
        i["rings"]["0"]["kubernetesVersion"] = str(k8s["version"])
        i["rings"]["0"]["images"] = {
            "vcluster": str(imgs["vcluster"]["ref"]),
            "kubernetes": str(k8s["ref"]),
            "coredns": str(imgs["coredns"]["ref"]),
            "snapshot": str(imgs["snapshot"]["ref"]),
        }
        i["storage"] = {"controlPlaneClass": self.sc, "volumeSnapshotClass": snapshot_class}
        for pool in i["pools"].values():
            if isinstance(pool, dict) and "nodeSelector" in pool:
                pool["nodeSelector"] = {"kubernetes.io/os": "linux"}
        i["snapshots"] = {"everyHours": 24, "keep": 3}
        return inst, build_synthetic_stream_doc(stream_name=self.stream, lifecycle=lifecycle, access="admin")

    def values(self, **kw: str) -> tuple[dict[str, Any], dict[str, Any]]:
        """vCluster values and boundary values of one phase, rendered by the real charts."""
        inst, stream = self.docs(**kw)
        _, adapted, _ = render_vcluster_and_boundary_charts(
            installation_doc=inst, stream_doc=stream, namespace=self.ns, ring_defaults=self.defaults
        )
        ring = inst["installation"]["rings"]["0"]["images"]
        adapted["controlPlane"]["statefulSet"]["image"] = split_image(ring["vcluster"])
        adapted["controlPlane"]["distro"]["k8s"]["image"] = split_image(ring["kubernetes"])
        claim = adapted["controlPlane"]["statefulSet"]["persistence"]["volumeClaim"]
        claim.update(storageClass=self.sc, retentionPolicy="Retain")
        return adapted, {**inst, **stream}

    def app_doc(self, vc_values: Mapping[str, Any], b_values: Mapping[str, Any]) -> dict[str, Any]:
        return build_application(
            name=self.app,
            argocd_namespace=self.argocd_ns,
            repo_url=self.repo_url,
            stream=self.stream,
            vcluster_chart_version=str(self.defaults["vclusterChart"]["version"]),
            boundary_chart_version=str(yaml.safe_load((BOUNDARY_CHART / "Chart.yaml").read_text(encoding="utf-8"))["version"]),
            vcluster_values=vc_values,
            boundary_values=b_values,
        )

    def preflight(self) -> dict[str, Any]:
        vsc = json.loads(kubectl("get", "volumesnapshotclass", self.vsc, "-o", "json").stdout)
        sc = json.loads(kubectl("get", "storageclass", self.sc, "-o", "json").stdout)
        if vsc.get("deletionPolicy") != "Delete" or sc.get("reclaimPolicy") != "Retain":
            raise RuntimeError(f"{self.vsc} must delete its contents and {self.sc} must retain its volumes")
        kubectl("-n", self.argocd_ns, "get", "statefulset", "argocd-application-controller")
        kubectl("-n", self.registry_ns, "get", "service", "oci-registry")
        for pc in render_installation_admission_and_priority_manifests(self.docs(k8s_minor="1.35", lifecycle="active", snapshot_class=self.vsc)[0]):
            if pc.get("kind") == "PriorityClass" and kubectl("get", "priorityclass", pc["metadata"]["name"], check=False).returncode != 0:
                kapply(pc)
                self.created_priority_classes.append(pc["metadata"]["name"])
        return {"storageClass": self.sc, "volumeSnapshotClass": self.vsc, "created_priority_classes": self.created_priority_classes}

    def push_charts(self) -> dict[str, str]:
        version = str(self.defaults["vclusterChart"]["version"])
        vc_tgz = self.tmp / f"vcluster-{version}.tgz"
        with urllib.request.urlopen(str(self.defaults["vclusterChart"]["upstreamArchiveUrl"]), timeout=60) as resp:  # noqa: S310 - pinned URL
            vc_tgz.write_bytes(resp.read())
        want = archive_sha256("vcluster", version, DEPS_FILE.read_text(encoding="utf-8"))
        got = "sha256:" + hashlib.sha256(vc_tgz.read_bytes()).hexdigest()
        if got != want:
            raise RuntimeError(f"vcluster chart archive digest {got} differs from deps.txt {want}")
        subset = self.tmp / "boundary"
        for src in boundary_subset_files():
            dst = subset / src.relative_to(BOUNDARY_CHART)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
        subprocess.run(["helm", "package", str(subset), "-d", str(self.tmp)], check=True, capture_output=True, text=True)
        b_tgz = next(self.tmp.glob("boundary-*.tgz"))
        port = _find_free_port()
        pf = subprocess.Popen(
            ["kubectl", "-n", self.registry_ns, "port-forward", "svc/oci-registry", f"{port}:5000"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            if not _wait_tcp(port):
                raise RuntimeError("port-forward to the throwaway registry failed")
            for tgz in (vc_tgz, b_tgz):
                # shortcut: the throwaway CA names the Service, not 127.0.0.1, so the upload skips TLS verification; Argo CD pulls with the CA.
                subprocess.run(
                    ["helm", "push", str(tgz), f"oci://127.0.0.1:{port}/ws9-drill", "--insecure-skip-tls-verify"],
                    check=True,
                    capture_output=True,
                    text=True,
                )
        finally:
            pf.terminate()
            pf.wait(timeout=10)
        return {"vcluster": got, "boundary_subset": "sha256:" + hashlib.sha256(b_tgz.read_bytes()).hexdigest()}

    def apply_repo_secret(self) -> None:
        kapply(
            {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": self.repo_secret,
                    "namespace": self.argocd_ns,
                    "labels": {"argocd.argoproj.io/secret-type": "repository"},
                },
                "stringData": {"type": "helm", "name": self.repo_secret, "url": self.repo_url, "enableOCI": "true"},
            }
        )

    def sync(self, vc_values: Mapping[str, Any], b_values: Mapping[str, Any], *, timeout: int | None = None) -> dict[str, Any]:
        self.syncs += 1
        who = f"ws9-drill-{self.syncs}"
        kapply(self.app_doc(vc_values, b_values))
        kubectl(
            "-n", self.argocd_ns, "patch", "application", self.app, "--type=merge", "-p",
            json.dumps({"operation": {"initiatedBy": {"username": who}, "sync": {"syncStrategy": {"hook": {}}}}}),
        )

        def done() -> bool:
            app = json.loads(kubectl("-n", self.argocd_ns, "get", "application", self.app, "-o", "json").stdout)
            state = (app.get("status") or {}).get("operationState") or {}
            ours = ((state.get("operation") or {}).get("initiatedBy") or {}).get("username") == who
            return ours and state.get("phase") in ("Succeeded", "Failed", "Error") and "operation" not in app

        wait_until(f"sync {who}", done, timeout or self.timeout, 3)
        state = json.loads(kubectl("-n", self.argocd_ns, "get", "application", self.app, "-o", "json").stdout)["status"]["operationState"]
        return {"phase": state["phase"], "message": str(state.get("message", ""))[:300]}

    def sts_kubernetes_image(self) -> str:
        sts = json.loads(kubectl("-n", self.ns, "get", "statefulset", self.release, "-o", "json").stdout)
        inits = sts["spec"]["template"]["spec"].get("initContainers") or []
        return next(c["image"] for c in inits if c["name"] == "kubernetes")

    def ready_snapshots(self, trigger: str) -> list[dict[str, Any]]:
        items = json.loads(
            kubectl("-n", self.ns, "get", "volumesnapshots", "-l", f"app.kubernetes.io/instance={self.release}", "-o", "json").stdout
        ).get("items") or []
        return sorted(
            (
                s
                for s in items
                if (s.get("status") or {}).get("readyToUse") is True
                and (s["metadata"].get("annotations") or {}).get("ws.ws9drill.example/snapshot-trigger") == trigger
            ),
            key=lambda s: s["metadata"]["creationTimestamp"],
        )

    def teardown(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        kubectl("-n", self.argocd_ns, "delete", "application", self.app, "--ignore-not-found", "--wait=true", check=False)
        # Retained drill volumes would keep their data on the node: switch them to Delete before their claims go.
        pvs = json.loads(kubectl("get", "pv", "-o", "json").stdout).get("items") or []
        mine = [p["metadata"]["name"] for p in pvs if ((p["spec"].get("claimRef") or {}).get("namespace")) == self.ns]
        for pv in mine:
            kubectl("patch", "pv", pv, "-p", '{"spec":{"persistentVolumeReclaimPolicy":"Delete"}}', check=False)
        kubectl("delete", "namespace", self.ns, "--ignore-not-found", "--wait=true", timeout=self.timeout, check=False)
        wait_until("drill volumes deleted", lambda: not [p for p in mine if kubectl("get", "pv", p, check=False).returncode == 0], self.timeout)
        kubectl("-n", self.argocd_ns, "delete", "secret", self.repo_secret, "--ignore-not-found", check=False)
        for pc in self.created_priority_classes:
            kubectl("delete", "priorityclass", pc, "--ignore-not-found", check=False)
        out["volumes_deleted"] = mine
        out["left_in_registry"] = f"{self.repo_url} (throwaway registry, removed with the host)"
        return out


def run_host_drill(args: Any) -> dict[str, Any]:
    t0 = time.monotonic()
    report: dict[str, Any] = {"mode": "host", "steps": {}}
    steps = report["steps"]
    with tempfile.TemporaryDirectory(prefix="ws9-host-drill-") as tmpdir:
        host = Host(args, Path(tmpdir))
        report.update(namespace=host.ns, application=host.app)
        vc: LiveVClusterHandle | None = None
        writer: ChurnWriter | None = None
        try:
            steps["preflight"] = host.preflight()
            steps["charts_pushed"] = host.push_charts()
            host.apply_repo_secret()

            old_vc, old_b = host.values(k8s_minor="1.35", lifecycle="active", snapshot_class=host.vsc)
            if kubectl("get", "namespace", host.ns, check=False).returncode == 0:
                raise RuntimeError(f"{host.ns} exists before the first sync")
            first = host.sync(old_vc, old_b)
            if first["phase"] != "Succeeded":
                raise RuntimeError(f"first sync into an absent namespace failed: {first}")
            steps["namespace_first_sync"] = first
            steps["rbac_can_i"] = verify_live_rbac(host.ns, host.release)

            vc = LiveVClusterHandle(
                namespace=host.ns, stream_name=host.stream, release_name=host.release,
                entry_domain="streams.ws9drill.example", work_dir=Path(tmpdir), timeout_seconds=host.timeout,
            )
            vc.wait_cp_ready()
            vc.refresh_exported_kubeconfigs()
            vc.start_port_forward()
            sentinels = write_sentinels(vc, host.tag)
            writer = ChurnWriter(vc).start()

            job = f"{host.release}-drill-{host.tag}"
            kubectl("-n", host.ns, "create", "job", job, f"--from=cronjob/{host.release}-snapshot")
            kubectl("-n", host.ns, "wait", "--for=condition=Complete", f"job/{job}", f"--timeout={host.timeout}s", timeout=host.timeout + 30)
            scheduled = host.ready_snapshots("scheduled")
            if not scheduled:
                raise RuntimeError("the scheduled job completed without a ready VolumeSnapshot")
            steps["scheduled_snapshot_under_writes"] = {"name": scheduled[-1]["metadata"]["name"], "acked_so_far": writer.acked}

            # Ring upgrade with a planted fault: the PreSync snapshot names a class that does not exist.
            new_vc, bad_b = host.values(k8s_minor="1.36", lifecycle="active", snapshot_class=f"{host.vsc}-missing")
            before = host.sts_kubernetes_image()
            faulted = host.sync(new_vc, bad_b, timeout=host.timeout + 1200)
            after = host.sts_kubernetes_image()
            if faulted["phase"] == "Succeeded" or after != before:
                raise RuntimeError(f"the failing PreSync hook did not stop the upgrade: {faulted}, image {before} -> {after}")
            steps["planted_presync_fault_stops_upgrade"] = {**faulted, "kubernetes_image_kept": after}

            _, good_b = host.values(k8s_minor="1.36", lifecycle="active", snapshot_class=host.vsc)
            acked_before = writer.acked
            upgraded = host.sync(new_vc, good_b)
            writer.stop()
            started_by_end = writer.started
            if upgraded["phase"] != "Succeeded" or host.sts_kubernetes_image() == before:
                raise RuntimeError(f"the upgrade did not go through after the fix: {upgraded}")
            presync = host.ready_snapshots("presync")
            if not presync:
                raise RuntimeError("the upgrade went through without a ready PreSync VolumeSnapshot")
            steps["presync_snapshot_then_upgrade"] = {**upgraded, "snapshot": presync[-1]["metadata"]["name"]}

            vc.stop_port_forward()
            sleep_vc, sleep_b = host.values(k8s_minor="1.36", lifecycle="sleeping", snapshot_class=host.vsc)
            if host.sync(sleep_vc, sleep_b)["phase"] != "Succeeded":
                raise RuntimeError("sleep sync failed")
            vc.wait_cp_stopped(timeout_seconds=host.timeout)

            pvc = f"data-{host.release}-0"
            size = sleep_vc["controlPlane"]["statefulSet"]["persistence"]["volumeClaim"]["size"]
            kubectl("-n", host.ns, "delete", "pvc", pvc, "--wait=true", timeout=host.timeout)
            kapply(
                {
                    "apiVersion": "v1",
                    "kind": "PersistentVolumeClaim",
                    "metadata": {"name": pvc, "namespace": host.ns},
                    "spec": {
                        "accessModes": ["ReadWriteOnce"],
                        "storageClassName": host.sc,
                        "resources": {"requests": {"storage": size}},
                        "dataSource": {"apiGroup": "snapshot.storage.k8s.io", "kind": "VolumeSnapshot", "name": presync[-1]["metadata"]["name"]},
                    },
                }
            )
            ring = host.docs(k8s_minor="1.36", lifecycle="sleeping", snapshot_class=host.vsc)[0]["installation"]["rings"]["0"]["images"]
            restore = build_restore_pod_manifest(
                namespace=host.ns, stream=host.stream, release=host.release, installation="ws9-drill",
                label_prefix="ws.ws9drill.example",
                cp_node_selector={"kubernetes.io/os": "linux"}, vcluster_image=ring["vcluster"], k8s_image=ring["kubernetes"],
            )
            steps["pvc_destroyed_restored_from"] = presync[-1]["metadata"]["name"]
            steps["restore_pod_log_tail"] = run_restore_pod(restore, host.ns, host.timeout)[-400:]

            wake_vc, wake_b = host.values(k8s_minor="1.36", lifecycle="active", snapshot_class=host.vsc)
            if host.sync(wake_vc, wake_b)["phase"] != "Succeeded":
                raise RuntimeError("wake sync failed")
            vc.wait_cp_ready()
            vc.refresh_exported_kubeconfigs()
            vc.start_port_forward()
            steps["restored_state"] = verify_virtual_state(
                vc, sentinels, acked_before_backup=acked_before, started_by_backup_end=started_by_end
            )
            report["status"] = "pass"
        finally:
            if writer is not None:
                writer.stop()
            if vc is not None:
                vc.stop_port_forward()
            try:
                report["teardown"] = host.teardown()
            except Exception as exc:  # noqa: BLE001 - reported below without hiding an earlier failure
                report["teardown_error"] = str(exc)
    if "teardown_error" in report:
        raise RuntimeError(f"teardown of the drill left work: {report['teardown_error']}")
    report["not_shown_here"] = ["cross-zone restore (needs a host with more than one zone)"]
    report["duration_seconds"] = round(time.monotonic() - t0, 1)
    return report
