#!/usr/bin/env python3
# Feature: WS-UX-2, WS-UX-1, WS-ENT-3
"""No container mounts a volume inside another of its mounts that is read-only (issues #132, #133).

The container runtime creates each mount point in the container's root file system; inside a
read-only mount it cannot (`mkdirat … read-only file system`) and the container never starts.
Every workload of the boundary and installation charts is rendered with the identity CA declared
and without, since some mounts exist only with a declared CA; every other chart of the repository
that renders a pod is rendered with its CI values or its defaults. The installation chart refuses
configurable controller mount paths that nest.
"""

from __future__ import annotations

import copy
from pathlib import Path
import subprocess
import tempfile
from typing import Any, Iterator
import unittest

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "fixtures"
BOUNDARY_CHART = REPO_ROOT / "charts" / "boundary"
INSTALLATION_CHART = REPO_ROOT / "charts" / "installation"
ADAPTER_CHART = REPO_ROOT / "charts" / "adapter"
SCHEDULER_CHART = REPO_ROOT / "charts" / "scheduler"
FIXTURE_SETS = ("nordwerk", "private-ca", "standalone", "suedlicht")
CA_PEM = yaml.safe_load((FIXTURES_DIR / "private-ca" / "installation.yaml").read_text(encoding="utf-8"))["installation"][
    "identity"
]["certificateAuthority"]
PROXY_IMAGE = (
    "registry.nordwerk.example.org/mirror/oauth2-proxy/oauth2-proxy:v7.15.6"
    "@sha256:c3415e8660af553f5e18f5d90db050614c02493c0ac6260ac59442f6d9b12048"
)
APPLICATIONS = [{"namespace": "lager", "service": "lager-ui", "port": 8081, "path": "/"}]
# The connect page's settings the installation chart tests use per fixture (test_installation_controller.py).
CONNECT = {
    "nordwerk": {"clientId": "workspace-connect", "rightsFile": "enterprise/nordwerk.yaml"},
    "private-ca": {"clientId": "workspace-connect"},
    "standalone": {"clientId": "workspace-connect"},
    "suedlicht": {
        "clientId": "workspace-connect",
        "identityGroupUrlTemplate": "https://auth.suedlicht.example.net/groups/{factory}/{stream}",
    },
}
DIGEST_ARGS = [
    "--set", "controller.image.digest=sha256:" + "1" * 64,
    "--set", "controller.spire.helperImage.digest=sha256:" + "2" * 64,
]
# The kubelet mounts these volume kinds read-only whatever the mount says.
READ_ONLY_KINDS = ("configMap", "secret", "projected", "downwardAPI")


def helm_template(chart: Path, release: str, docs: list[dict[str, Any]], extra: list[str] | None = None) -> list[dict[str, Any]]:
    with tempfile.TemporaryDirectory() as tmp:
        cmd = ["helm", "template", release, str(chart), *(extra or [])]
        for i, doc in enumerate(docs):
            path = Path(tmp) / f"values-{i}.yaml"
            path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
            cmd += ["-f", str(path)]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise AssertionError(f"helm template {chart.name} failed:\n{proc.stderr}")
    return [d for d in yaml.safe_load_all(proc.stdout) if d]


def with_ca(inst_doc: dict[str, Any], declared: bool) -> dict[str, Any]:
    doc = copy.deepcopy(inst_doc)
    identity = doc["installation"]["identity"]
    if declared:
        identity["certificateAuthority"] = CA_PEM
    else:
        identity.pop("certificateAuthority", None)
    return doc


def pod_specs(docs: list[dict[str, Any]]) -> Iterator[tuple[str, dict[str, Any]]]:
    for d in docs:
        kind, spec = d.get("kind"), d.get("spec") or {}
        if kind == "Pod":
            pod = spec
        elif kind == "CronJob":
            pod = spec["jobTemplate"]["spec"]["template"]["spec"]
        elif kind in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"):
            pod = spec["template"]["spec"]
        else:
            continue
        yield f"{kind}/{d['metadata']['name']}", pod


def nested_in_read_only(pod: dict[str, Any]) -> list[str]:
    """`container: inner inside outer` for each mount below another read-only mount of the same container."""
    volumes = {v["name"]: v for v in pod.get("volumes") or []}

    def read_only(m: dict[str, Any]) -> bool:
        v = volumes.get(m["name"], {})
        return bool(m.get("readOnly")) or any(k in v for k in READ_ONLY_KINDS) or bool((v.get("csi") or {}).get("readOnly"))

    found = []
    for c in (pod.get("initContainers") or []) + (pod.get("containers") or []):
        mounts = c.get("volumeMounts") or []
        for outer in filter(read_only, mounts):
            prefix = outer["mountPath"].rstrip("/") + "/"
            found += [f"{c['name']}: {m['mountPath']} inside {outer['mountPath']}" for m in mounts if (m["mountPath"].rstrip("/") + "/").startswith(prefix) and m["mountPath"].rstrip("/") + "/" != prefix]
    return found


def file_in_mount(docs: list[dict[str, Any]], workload: str, container: str, volume: str, file: str) -> bool:
    """Whether `file` (a CA flag's or variable's value) lies directly in `volume`'s mount of that container."""
    pod = dict(pod_specs(docs))[workload]
    c = next(c for c in pod["containers"] if c["name"] == container)
    paths = [m["mountPath"].rstrip("/") for m in c.get("volumeMounts") or [] if m["name"] == volume]
    return len(paths) == 1 and str(Path(file).parent) == paths[0]


class NestedMountTests(unittest.TestCase):
    def assert_no_nested(self, label: str, docs: list[dict[str, Any]]) -> set[str]:
        names = set()
        for name, pod in pod_specs(docs):
            names.add(name)
            self.assertEqual(nested_in_read_only(pod), [], f"{label} {name}")
        return names

    def test_boundary_workloads_mount_nothing_inside_a_read_only_mount(self) -> None:
        seen: set[str] = set()
        for fixture in FIXTURE_SETS:
            inst = yaml.safe_load((FIXTURES_DIR / fixture / "installation.yaml").read_text(encoding="utf-8"))
            inst["installation"]["entry"]["appDomain"] = "apps.example.org"
            for stream_file in sorted((FIXTURES_DIR / fixture / "streams").glob("*.yaml")):
                stream = yaml.safe_load(stream_file.read_text(encoding="utf-8"))
                stream["stream"].update(applications=APPLICATIONS, applicationRoles=["planung"])
                for declared in (True, False):
                    label = f"{fixture}/{stream_file.stem} ca={declared}"
                    with self.subTest(case=label):
                        docs = helm_template(
                            BOUNDARY_CHART, f"vc-{stream['stream']['name']}",
                            [with_ca(inst, declared), stream, {"loginProxyImage": PROXY_IMAGE}],
                        )
                        names = self.assert_no_nested(label, docs)
                        seen |= names
                        if declared and "Deployment/apps-login" in names:
                            args = dict(pod_specs(docs))["Deployment/apps-login"]["containers"][0]["args"]
                            ca_file = next(a.split("=", 1)[1] for a in args if a.startswith("--provider-ca-file="))
                            self.assertTrue(file_in_mount(docs, "Deployment/apps-login", "oauth2-proxy", "identity-ca", ca_file), ca_file)
                            seen.add("apps-login with CA")
        # The check saw the login proxy at all, so it cannot pass by rendering nothing.
        self.assertIn("Deployment/apps-login", seen)
        self.assertIn("apps-login with CA", seen)

    def test_installation_workloads_mount_nothing_inside_a_read_only_mount(self) -> None:
        seen: set[str] = set()
        for fixture in FIXTURE_SETS:
            inst = yaml.safe_load((FIXTURES_DIR / fixture / "installation.yaml").read_text(encoding="utf-8"))
            inst["installation"]["connect"] = CONNECT[fixture]
            for declared in (True, False):
                label = f"{fixture} ca={declared}"
                with self.subTest(case=label):
                    docs = helm_template(INSTALLATION_CHART, f"{fixture}-ctrl", [with_ca(inst, declared)], DIGEST_ARGS)
                    seen |= self.assert_no_nested(label, docs)
        self.assertIn("Deployment/workspace-controller", seen)

    def test_other_charts_mount_nothing_inside_a_read_only_mount(self) -> None:
        # charts/vcluster-values renders a values document and no pod; the others render pods.
        cases = [(ADAPTER_CHART, f) for f in sorted((ADAPTER_CHART / "ci").glob("*-values.yaml"))]
        cases += [(SCHEDULER_CHART, f) for f in sorted((SCHEDULER_CHART / "ci").glob("*-values.yaml"))]
        cases += [(REPO_ROOT / "deploy" / name, None) for name in ("throwaway-host", "throwaway-gateway", "throwaway-snapshots")]
        seen: dict[str, set[str]] = {}
        for chart, values in cases:
            label = f"{chart.name} {values.name if values else 'defaults'}"
            with self.subTest(case=label):
                val_doc = yaml.safe_load(values.read_text(encoding="utf-8")) if values else None
                docs = helm_template(chart, chart.name, [val_doc] if val_doc is not None else [])
                seen.setdefault(chart.name, set()).update(self.assert_no_nested(label, docs))
                if chart == ADAPTER_CHART:
                    adapter_kind = (val_doc or {}).get("adapter", {}).get("kind")
                    env = {e["name"]: e.get("value") for e in next(c for c in dict(pod_specs(docs))["Deployment/binding-adapter"]["containers"] if c["name"] == "adapter")["env"]}
                    if adapter_kind == "gateway":
                        self.assertNotIn("PGSSLROOTCERT", env)
                        self.assertTrue(file_in_mount(docs, "Deployment/binding-adapter", "adapter", "adapter-config", env["ADAPTER_BINDING"]), env["ADAPTER_BINDING"])
                        self.assertTrue(file_in_mount(docs, "Deployment/binding-adapter", "adapter", "adapter-config", env["ADAPTER_KEYS"]), env["ADAPTER_KEYS"])
                    else:
                        self.assertTrue(file_in_mount(docs, "Deployment/binding-adapter", "adapter", "db-ca", env["PGSSLROOTCERT"]), env["PGSSLROOTCERT"])
                        if adapter_kind in ("schema-pg", "schema-pg-rds"):
                            self.assertTrue(file_in_mount(docs, "Deployment/binding-adapter", "adapter", "seal-key", env["ADAPTER_SEAL_KEY_FILE"]), env["ADAPTER_SEAL_KEY_FILE"])
                            self.assertTrue(file_in_mount(docs, "Deployment/binding-adapter", "adapter", "assertion-keys", env["ADAPTER_ASSERTION_KEYS_FILE"]), env["ADAPTER_ASSERTION_KEYS_FILE"])
                elif chart == SCHEDULER_CHART:
                    env = {e["name"]: e.get("value") for e in next(c for c in dict(pod_specs(docs))["Deployment/scheduler"]["containers"] if c["name"] == "scheduler")["env"]}
                    self.assertTrue(file_in_mount(docs, "Deployment/scheduler", "scheduler", "scheduler-config", env["SCHEDULER_CONFIG_FILE"]), env["SCHEDULER_CONFIG_FILE"])
                    if "SCHEDULER_SCHEDULES_FILE" in env:
                        self.assertTrue(file_in_mount(docs, "Deployment/scheduler", "scheduler", "scheduler-config", env["SCHEDULER_SCHEDULES_FILE"]), env["SCHEDULER_SCHEDULES_FILE"])
                    if "PGSSLROOTCERT" in env:
                        self.assertTrue(file_in_mount(docs, "Deployment/scheduler", "scheduler", "scheduler-db-ca", env["PGSSLROOTCERT"]), env["PGSSLROOTCERT"])
        self.assertTrue(all(seen.values()), f"a chart rendered no pod: {seen}")

    def test_installation_refuses_controller_mount_paths_that_nest(self) -> None:
        inst = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        for key, path, other in (
            ("controller.kernelKeyList.mountPath", "/var/run/spire/svid/keys", "/var/run/spire/svid"),
            ("controller.spire.socketDir", "/var/run/spire/svid/sockets", "/var/run/spire/svid"),
            ("controller.kernelKeyList.mountPath", "/var/run/nexus/ca", "/var/run/nexus/ca/git"),
            ("controller.kernelKeyList.mountPath", "/var/run/secrets/kubernetes.io", "/var/run/secrets/kubernetes.io/serviceaccount"),
            ("controller.kernelKeyList.mountPath", "/var/run/secrets/kubernetes.io/serviceaccount", "/var/run/secrets/kubernetes.io/serviceaccount"),
            ("controller.kernelKeyList.mountPath", "/etc/oauth2-proxy/templates/sub", "/etc/oauth2-proxy/templates"),
            # Formerly its own check ("must be distinct directories"): the socket and the SVID files never share a directory.
            ("controller.spire.socketDir", "/var/run/spire/svid", "/var/run/spire/svid"),
        ):
            with self.subTest(key=key, path=path):
                with self.assertRaises(AssertionError) as ctx:
                    helm_template(INSTALLATION_CHART, "nordwerk-ctrl", [inst], DIGEST_ARGS + ["--set", f"{key}={path}"])
                msg = str(ctx.exception)
                self.assertIn(f'"{path}"', msg)
                self.assertIn(f'"{other}"', msg)
                self.assertIn("nest", msg)

    def test_the_check_finds_a_mount_inside_a_read_only_mount(self) -> None:
        pod = {
            "volumes": [{"name": "key", "emptyDir": {}}, {"name": "ca", "configMap": {"name": "ca"}}],
            "containers": [{"name": "proxy", "volumeMounts": [
                {"name": "key", "mountPath": "/var/run/a", "readOnly": True},
                {"name": "ca", "mountPath": "/var/run/a/ca"},
                {"name": "ca", "mountPath": "/var/run/ab"},
            ]}],
        }
        self.assertEqual(nested_in_read_only(pod), ["proxy: /var/run/a/ca inside /var/run/a"])
        # A configMap is read-only even without the flag; a writable emptyDir may hold a mount.
        pod["containers"][0]["volumeMounts"] = [
            {"name": "ca", "mountPath": "/etc/x"}, {"name": "key", "mountPath": "/etc/x/y"},
        ]
        self.assertEqual(nested_in_read_only(pod), ["proxy: /etc/x/y inside /etc/x"])
        pod["containers"][0]["volumeMounts"] = [
            {"name": "key", "mountPath": "/etc/x"}, {"name": "ca", "mountPath": "/etc/x/y"},
        ]
        self.assertEqual(nested_in_read_only(pod), [])
        # A trailing slash on either path changes nothing.
        pod["containers"][0]["volumeMounts"] = [
            {"name": "ca", "mountPath": "/etc/x/"}, {"name": "key", "mountPath": "/etc/x/y/"}, {"name": "key", "mountPath": "/etc/x/"},
        ]
        self.assertEqual(nested_in_read_only(pod), ["proxy: /etc/x/y/ inside /etc/x/"])


if __name__ == "__main__":
    unittest.main()
