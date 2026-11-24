#!/usr/bin/env python3
# Feature: WS9
"""Offline checks for the snapshot-capable CSI add-on of the throwaway host (deploy/throwaway-snapshots)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "deploy" / "throwaway-snapshots"
DEPS_FILE = REPO_ROOT / "deps.txt"
MAKEFILE = REPO_ROOT / "Makefile"
DRIVER = "hostpath.csi.k8s.io"
DIGEST_RE = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _deps_images() -> dict[str, str]:
    images: dict[str, str] = {}
    for raw in DEPS_FILE.read_text(encoding="utf-8").splitlines():
        parts = [p.strip() for p in raw.split("|")]
        if raw.lstrip().startswith("#") or len(parts) != 9 or parts[0] != "image":
            continue
        images[parts[1]] = f"{parts[1]}:{parts[2]}"
    return images


def _render(*set_args: str) -> subprocess.CompletedProcess[str]:
    cmd = ["helm", "template", "throwaway-snapshots", str(CHART_DIR)]
    for arg in set_args:
        cmd += ["--set", arg]
    return subprocess.run(cmd, capture_output=True, text=True)


def audit_addon(docs: list[dict[str, Any]], namespace: str) -> list[str]:
    """Returns violations of the add-on contract: one driver, Retain class, Delete snapshot class, bound sidecars."""
    v: list[str] = []
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for d in docs:
        by_kind.setdefault(d["kind"], []).append(d)

    drivers = [d["metadata"]["name"] for d in by_kind.get("CSIDriver", [])]
    if drivers != [DRIVER]:
        v.append(f"CSIDRIVER: expected exactly [{DRIVER}], found {drivers}")
    scs = by_kind.get("StorageClass", [])
    if len(scs) != 1 or scs[0].get("provisioner") != DRIVER or scs[0].get("reclaimPolicy") != "Retain":
        v.append("STORAGECLASS: expected one Retain class provisioned by the hostpath driver")
    elif scs[0].get("volumeBindingMode") != "WaitForFirstConsumer":
        v.append("STORAGECLASS: volumeBindingMode must be WaitForFirstConsumer (topology of the one node)")
    vscs = by_kind.get("VolumeSnapshotClass", [])
    if len(vscs) != 1 or vscs[0].get("driver") != DRIVER or vscs[0].get("deletionPolicy") != "Delete":
        v.append("VOLUMESNAPSHOTCLASS: expected one Delete class of the hostpath driver")

    for d in docs:
        if d["kind"] in {"Deployment", "StatefulSet", "ServiceAccount"} and d["metadata"].get("namespace") != namespace:
            v.append(f"NAMESPACE: {d['kind']}/{d['metadata']['name']} not in {namespace}")
    sts = [d for d in by_kind.get("StatefulSet", []) if d["metadata"]["name"] == "csi-hostpathplugin"]
    if len(sts) != 1 or sts[0]["spec"].get("replicas") != 1:
        v.append("PLUGIN: csi-hostpathplugin must be one StatefulSet with one replica")
    else:
        containers = sts[0]["spec"]["template"]["spec"]["containers"]
        names = [c["name"] for c in containers]
        for need in ("hostpath", "node-driver-registrar", "csi-attacher", "csi-provisioner", "csi-snapshotter"):
            if need not in names:
                v.append(f"PLUGIN: container {need} missing")
        for c in containers:
            sc = c.get("securityContext") or {}
            if c["name"] == "hostpath":
                env = {e["name"]: e.get("value", "") for e in c.get("env") or []}
                if set(env.get("TAR_OPTIONS", "").split()) != {"--warning=no-file-changed", "--ignore-failed-read"}:
                    v.append("PLUGIN: hostpath must tolerate files changing while tar reads a live volume (TAR_OPTIONS)")
                continue  # The node plugin mounts into kubelet's directories and is the one privileged container.
            if (
                sc.get("privileged")
                or sc.get("allowPrivilegeEscalation") is not False
                or sc.get("readOnlyRootFilesystem") is not True
                or (sc.get("capabilities") or {}).get("drop") != ["ALL"]
            ):
                v.append(f"PRIVILEGE: sidecar {c['name']} must run unprivileged, read-only, with all capabilities dropped")
    ctl = [d for d in by_kind.get("Deployment", []) if d["metadata"]["name"] == "snapshot-controller"]
    if len(ctl) != 1 or ctl[0]["spec"].get("replicas") != 1:
        v.append("CONTROLLER: snapshot-controller must be one Deployment with one replica")

    roles = {d["metadata"]["name"]: d for d in by_kind.get("ClusterRole", [])}
    # Verbs each component uses (upstream v8.7.0 / v6.4.0 sources): the snapshot-controller never creates or deletes
    # a VolumeSnapshot without group snapshots; the provisioner updates one only for its finalizer.
    for suffix, resource, allowed in (
        ("snapshot-controller", "volumesnapshots", {"get", "list", "watch", "update", "patch"}),
        ("external-provisioner", "volumesnapshots", {"get", "list", "watch", "update"}),
    ):
        for name, role in roles.items():
            if name.endswith(f"-{suffix}"):
                for rule in role.get("rules", []):
                    if resource in rule.get("resources", []) and set(rule.get("verbs", [])) - allowed:
                        v.append(f"RBAC: {name} grants unused {sorted(set(rule['verbs']) - allowed)} on {resource}")
    for role in roles.values():
        for rule in role.get("rules", []):
            if "secrets" in rule.get("resources", []) or "*" in rule.get("verbs", []) or "*" in rule.get("resources", []):
                v.append(f"RBAC: ClusterRole {role['metadata']['name']} grants {rule}")
    bound = {
        (b["roleRef"]["name"], s["name"], s.get("namespace"))
        for b in by_kind.get("ClusterRoleBinding", [])
        for s in b.get("subjects", [])
    }
    for suffix, sa in (
        ("external-provisioner", "csi-hostpathplugin"),
        ("external-attacher", "csi-hostpathplugin"),
        ("external-snapshotter", "csi-hostpathplugin"),
        ("snapshot-controller", "snapshot-controller"),
    ):
        name = next((n for n in roles if n.endswith(f"-{suffix}")), None)
        if name is None or (name, sa, namespace) not in bound:
            v.append(f"RBAC: ClusterRole *-{suffix} missing or not bound to {namespace}/{sa}")
    return v


# A stand-in for kubectl and helm: answers `get` calls from a JSON table keyed by the resource argument and records
# every call, so the teardown's guards run as written without a cluster.
FAKE_CLI = """#!/usr/bin/env python3
import json, os, sys
table = json.loads(open(os.environ["FAKE_TABLE"]).read())
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(os.path.basename(sys.argv[0]) + " " + " ".join(sys.argv[1:]) + "\\n")
args = sys.argv[1:]
if os.path.basename(sys.argv[0]) == "kubectl" and args[:1] == ["get"]:
    key = " ".join(a for a in args[1:3] if not a.startswith("-"))
    if "-l" in args:
        key = args[1] + " -l " + args[args.index("-l") + 1]
    if key not in table:
        key = args[1]
    if key not in table:
        sys.exit(1)
    sys.stdout.write(table[key])
"""


def _run_down(table: dict[str, str]) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    with tempfile.TemporaryDirectory() as tmp:
        bin_dir = Path(tmp)
        for name in ("kubectl", "helm"):
            (bin_dir / name).write_text(FAKE_CLI, encoding="utf-8")
            (bin_dir / name).chmod(0o755)
        (bin_dir / "table.json").write_text(json.dumps(table), encoding="utf-8")
        log = bin_dir / "calls.log"
        log.write_text("", encoding="utf-8")
        env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "FAKE_TABLE": str(bin_dir / "table.json"), "FAKE_LOG": str(log)}
        proc = subprocess.run(["bash", str(CHART_DIR / "scripts" / "down.sh")], env=env, capture_output=True, text=True)
        return proc, log.read_text(encoding="utf-8").splitlines()


CRDS = {f"crd volumesnapshot{s}.snapshot.storage.k8s.io": "" for s in ("s", "contents", "classes")}


class ThrowawaySnapshotsDownTest(unittest.TestCase):
    """The teardown removes only what up.sh made and stops on anything that would lose another user's data."""

    def test_clean_host_removes_release_namespace_and_marked_crds(self) -> None:
        proc, calls = _run_down({
            **CRDS,
            "storageclasses": "csi-hostpath-retain\n", "pvc": "", "pv": "", "volumesnapshots": "", "volumesnapshotcontents": "",
            "volumesnapshotclasses": "csi-hostpath-snapclass=throwaway-snapshots\n",
            "crd": "".join(f"{k.split()[1]}\n" for k in CRDS),
            "crd -l app.kubernetes.io/managed-by=throwaway-snapshots": "volumesnapshots.snapshot.storage.k8s.io\n",
        })
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("helm uninstall throwaway-snapshots --namespace snapshot-sys --ignore-not-found --wait", calls)
        self.assertIn("kubectl delete namespace snapshot-sys --ignore-not-found --wait=true", calls)
        self.assertEqual([c for c in calls if c.startswith("kubectl delete crd")],
                         ["kubectl delete crd volumesnapshots.snapshot.storage.k8s.io --ignore-not-found --wait=true"])

    def test_refuses_and_lists_pending_claims_and_foreign_snapshot_objects(self) -> None:
        base = {
            **CRDS,
            "storageclasses": "csi-hostpath-retain\n", "pvc": "", "pv": "", "volumesnapshots": "", "volumesnapshotcontents": "",
            "volumesnapshotclasses": "csi-hostpath-snapclass=throwaway-snapshots\n", "crd": "",
        }
        for label, change, listed in (
            ("pending claim", {"pvc": "stream-x/data-vc-x-0:Pending\n"}, "stream-x/data-vc-x-0:Pending"),
            ("bound volume", {"pv": "pvc-1:Bound\n"}, "pvc-1:Bound"),
            ("foreign snapshot", {"volumesnapshots": "team-a/backup\n"}, "team-a/backup"),
            ("foreign content", {"volumesnapshotcontents": "snapcontent-1\n"}, "snapcontent-1"),
            ("foreign class", {"volumesnapshotclasses": "csi-hostpath-snapclass=throwaway-snapshots\nebs=\n"}, "ebs="),
        ):
            with self.subTest(blocker=label):
                proc, calls = _run_down({**base, **change})
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(listed, proc.stderr)
                self.assertFalse([c for c in calls if " delete " in f" {c} " or " uninstall " in c or " patch " in c], calls)


@unittest.skipUnless(shutil.which("helm"), "helm CLI is required")
class ThrowawaySnapshotsAddonTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        proc = _render()
        if proc.returncode != 0:
            raise AssertionError(proc.stderr)
        cls.docs = [d for d in yaml.safe_load_all(proc.stdout) if isinstance(d, dict)]

    def test_helm_lint_passes(self) -> None:
        proc = subprocess.run(["helm", "lint", str(CHART_DIR)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_addon_contract(self) -> None:
        self.assertEqual(audit_addon(self.docs, "snapshot-sys"), [])
        moved = _render("namespace=other-sys")
        self.assertEqual(moved.returncode, 0, moved.stderr)
        self.assertEqual(audit_addon([d for d in yaml.safe_load_all(moved.stdout) if d], "other-sys"), [])

    def test_audit_catches_planted_faults(self) -> None:
        def mutated(fn: Any) -> list[str]:
            docs = yaml.safe_load_all(_render().stdout)
            docs = [d for d in docs if d]
            fn(docs)
            return audit_addon(docs, "snapshot-sys")

        def first(docs: list[dict[str, Any]], kind: str) -> dict[str, Any]:
            return next(d for d in docs if d["kind"] == kind)

        faults = {
            "Delete StorageClass": lambda ds: first(ds, "StorageClass").__setitem__("reclaimPolicy", "Delete"),
            "Retain snapshot class": lambda ds: first(ds, "VolumeSnapshotClass").__setitem__("deletionPolicy", "Retain"),
            "secrets rule": lambda ds: first(ds, "ClusterRole")["rules"].append(
                {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}
            ),
            "two plugin replicas": lambda ds: next(
                d for d in ds if d["kind"] == "StatefulSet"
            )["spec"].__setitem__("replicas", 2),
            "missing snapshotter": lambda ds: next(d for d in ds if d["kind"] == "StatefulSet")["spec"]["template"][
                "spec"
            ]["containers"].pop(),
            "live-volume snapshot fails on a changing WAL": lambda ds: next(d for d in ds if d["kind"] == "StatefulSet")["spec"][
                "template"
            ]["spec"]["containers"][0]["env"].pop(),
            "privileged sidecar": lambda ds: next(d for d in ds if d["kind"] == "StatefulSet")["spec"]["template"]["spec"][
                "containers"
            ][2].__setitem__("securityContext", {"privileged": True}),
            "controller deletes VolumeSnapshots": lambda ds: next(
                d for d in ds if d["kind"] == "ClusterRole" and d["metadata"]["name"].endswith("-snapshot-controller")
            )["rules"].append({"apiGroups": ["snapshot.storage.k8s.io"], "resources": ["volumesnapshots"], "verbs": ["delete"]}),
        }
        for label, fn in faults.items():
            with self.subTest(fault=label):
                self.assertNotEqual(mutated(fn), [])

    def test_images_pinned_and_recorded_in_deps_txt(self) -> None:
        deps = _deps_images()
        seen = 0
        for d in self.docs:
            if d["kind"] not in {"Deployment", "StatefulSet"}:
                continue
            for c in d["spec"]["template"]["spec"]["containers"]:
                seen += 1
                img = c["image"]
                self.assertRegex(img, DIGEST_RE)
                repo = img.split("@", 1)[0].rsplit(":", 1)[0]
                self.assertEqual(deps.get(repo), img, f"{c['name']}: {img} differs from deps.txt")
                res = c.get("resources") or {}
                for key in ("requests", "limits"):
                    self.assertIn("memory", res.get(key) or {}, f"{c['name']} lacks a memory {key[:-1]}")
        self.assertEqual(seen, 6)
        self.assertNotEqual(_render("images.csiSnapshotter=registry.k8s.io/sig-storage/csi-snapshotter:v8.7.0").returncode, 0)

    def test_crd_provenance_checksums_match(self) -> None:
        prov = json.loads((CHART_DIR / "crds-provenance.json").read_text(encoding="utf-8"))["crds"]
        on_disk = sorted(p.name for p in (CHART_DIR / "crds").glob("*.yaml"))
        self.assertEqual(sorted(prov), on_disk)
        names = set()
        for fname, meta in prov.items():
            raw = (CHART_DIR / "crds" / fname).read_bytes()
            self.assertEqual("sha256:" + hashlib.sha256(raw).hexdigest(), meta["sha256"], fname)
            names.add(yaml.safe_load(raw)["metadata"]["name"])
        self.assertEqual(
            names,
            {f"volumesnapshot{s}.snapshot.storage.k8s.io" for s in ("classes", "contents", "s")},
        )

    def test_no_ips_keys_or_secrets_and_make_targets(self) -> None:
        self.assertFalse([d for d in self.docs if d["kind"] == "Secret"])
        for path in CHART_DIR.rglob("*"):
            if path.is_file() and "crds" not in path.parts:
                text = path.read_text(encoding="utf-8")
                self.assertEqual(IPV4_RE.findall(text), [], path.name)
                self.assertNotIn("PRIVATE KEY", text, path.name)
        mk = MAKEFILE.read_text(encoding="utf-8")
        for target in ("throwaway-snapshots-up:", "throwaway-snapshots-down:"):
            self.assertIn(target, mk)


if __name__ == "__main__":
    unittest.main()
