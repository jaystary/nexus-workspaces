#!/usr/bin/env python3
# Feature: WS9
"""Offline checks for the snapshot-capable CSI add-on of the throwaway host (deploy/throwaway-snapshots)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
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
