#!/usr/bin/env python3
# Feature: WS9
"""Offline checks of the pure parts of the live snapshot drill (harness/probes/snapshots/live_drill.py)."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
from typing import Any
import unittest
import unittest.mock

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.probes.snapshots import live_drill  # noqa: E402
from harness.probes.snapshots.snapshot_drill import render_boundary_docs  # noqa: E402

FIXTURES = REPO_ROOT / "fixtures" / "nordwerk"


class RestoredChurnTest(unittest.TestCase):
    def test_consistent_prefix_passes(self) -> None:
        self.assertEqual(live_drill.check_restored_churn(list(range(1, 41)), acked_before_backup=37, started_by_backup_end=42), [])

    def test_planted_inconsistencies_fail(self) -> None:
        cases = {
            "gap": [s for s in range(1, 41) if s != 20],
            "lost acknowledged writes": list(range(1, 30)),
            "writes newer than the backup (live SQLite instead of staged backup)": list(range(1, 60)),
        }
        for label, seqs in cases.items():
            with self.subTest(fault=label):
                self.assertNotEqual(live_drill.check_restored_churn(seqs, acked_before_backup=37, started_by_backup_end=42), [])
        with self.subTest(case="no write started inside the backup window"):
            problems = live_drill.check_restored_churn(list(range(1, 38)), acked_before_backup=37, started_by_backup_end=37)
            self.assertTrue(any("inside the backup window" in p for p in problems), problems)


@unittest.skipUnless(shutil.which("helm"), "helm CLI is required")
class RenderedPartsTest(unittest.TestCase):
    def test_staging_argv_is_the_rendered_runner_command(self) -> None:
        docs = render_boundary_docs(FIXTURES / "installation.yaml", FIXTURES / "streams" / "versand.yaml", "boundary-versand")
        argv = live_drill.staging_argv(docs)
        self.assertEqual(argv[:2], ["sh", "-c"])
        cmd = argv[2]
        for part in ("flock -n 9", "rm -f /data/snapshot-staging/*.tmp", "VCLUSTER_NAME=vc-versand", "timeout 300 /vcluster snapshot", "gzip -t", "mv -f"):
            self.assertIn(part, cmd)
        opts = cmd.split("VCLUSTER_STORAGE_OPTIONS=", 1)[1].split(" ", 1)[0]
        path = json.loads(base64.b64decode(opts))["container"]["path"]
        self.assertTrue(path.startswith("/data/snapshot-staging/state-snapshot.tar.gz.scheduled."), path)

    def test_boundary_subset_renders_only_namespace_and_snapshot_objects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            subset = Path(tmp) / "boundary"
            for src in live_drill.boundary_subset_files():
                dst = subset / src.relative_to(live_drill.BOUNDARY_CHART)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
            proc = subprocess.run(
                ["helm", "template", "boundary-versand", str(subset), "-f", str(FIXTURES / "installation.yaml"),
                 "-f", str(FIXTURES / "streams" / "versand.yaml")],
                capture_output=True, text=True, check=False,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        kinds = sorted({d["kind"] for d in yaml.safe_load_all(proc.stdout) if d})
        self.assertEqual(kinds, ["CronJob", "Job", "Namespace", "Role", "RoleBinding", "ServiceAccount"])


@unittest.skipUnless(shutil.which("helm"), "helm CLI is required")
class HostPhaseValuesTest(unittest.TestCase):
    """Each Argo CD phase of --live-host renders through the real charts with the values the drill relies on."""

    def test_phases_render_with_ring_images_classes_and_lifecycle(self) -> None:
        args = types.SimpleNamespace(
            storage_class=None, snapshot_class=None, argocd_namespace="argocd-sys", registry_namespace="registry-sys", timeout=60
        )
        with tempfile.TemporaryDirectory() as tmp:
            host = live_drill.Host(args, Path(tmp))
            self.assertEqual((host.sc, host.vsc), ("csi-hostpath-retain", "csi-hostpath-snapclass"))
            for name in (host.stream, host.app, host.repo_secret, host.repo_path):
                self.assertTrue(name.startswith("sn-"), name)
            self.assertEqual(host.ns, f"stream-{host.stream}")
            subset = Path(tmp) / "boundary"
            for src in live_drill.boundary_subset_files():
                dst = subset / src.relative_to(live_drill.BOUNDARY_CHART)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
            for minor, lifecycle, vsc in (("1.35", "active", host.vsc), ("1.36", "active", "x-missing"), ("1.36", "sleeping", host.vsc)):
                with self.subTest(minor=minor, lifecycle=lifecycle, vsc=vsc):
                    vc_values, b_values = host.values(k8s_minor=minor, lifecycle=lifecycle, snapshot_class=vsc)
                    claim = vc_values["controlPlane"]["statefulSet"]["persistence"]["volumeClaim"]
                    self.assertEqual((claim["storageClass"], claim["retentionPolicy"]), (host.sc, "Retain"))
                    ring = b_values["installation"]["rings"]["0"]["images"]
                    k8s = vc_values["controlPlane"]["distro"]["k8s"]["image"]
                    self.assertEqual(f"{k8s['registry']}/{k8s['repository']}:{k8s['tag']}", ring["kubernetes"])
                    self.assertIn(f":v{minor}.", ring["kubernetes"])
                    values_file = Path(tmp) / "b.yaml"
                    values_file.write_text(yaml.safe_dump(b_values), encoding="utf-8")
                    proc = subprocess.run(
                        ["helm", "template", f"boundary-{host.stream}", str(subset), "-f", str(values_file)],
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    job = next(d for d in yaml.safe_load_all(proc.stdout) if d and d["kind"] == "Job")
                    env = {e["name"]: e.get("value") for e in job["spec"]["template"]["spec"]["containers"][0]["env"]}
                    self.assertEqual(env["SNAPSHOT_CLASS"], vsc)
                    self.assertEqual(env["TARGET_KUBERNETES_IMAGE"], ring["kubernetes"])
                    self.assertEqual(env["STREAM_LIFECYCLE"], lifecycle)
                    self.assertEqual(env["INSTALLATION_NAME"], live_drill.INSTALLATION)
            docs = live_drill.render_installation_admission_and_priority_manifests(
                host.docs(k8s_minor="1.35", lifecycle="active", snapshot_class=host.vsc)[0]
            )
            self.assertEqual(
                sorted(d["metadata"]["name"] for d in docs if d["kind"] == "PriorityClass"),
                ["workspace-control-plane", "workspace-workload"],
            )


class ApplicationTest(unittest.TestCase):
    def test_application_has_no_create_namespace_and_no_automated_sync(self) -> None:
        app = live_drill.build_application(
            name="ws9-drill-a1", argocd_namespace="argocd-sys", repo_url="oci-registry.registry-sys.svc.cluster.local:5000/ws9-drill",
            stream="ws9-a1", vcluster_chart_version="0.37.7", boundary_chart_version="0.1.0",
            vcluster_values={"a": 1}, boundary_values={"b": 2},
        )
        spec = app["spec"]
        self.assertNotIn("syncPolicy", spec)
        self.assertNotIn("CreateNamespace", json.dumps(app))
        self.assertEqual(spec["destination"]["namespace"], "stream-ws9-a1")
        self.assertEqual([s["helm"]["releaseName"] for s in spec["sources"]], ["vc-ws9-a1", "boundary-ws9-a1"])

    def test_archive_digest_matches_ring_pins(self) -> None:
        pins = yaml.safe_load((REPO_ROOT / "charts" / "pins" / "vcluster-ring-defaults.yaml").read_text(encoding="utf-8"))
        deps = (REPO_ROOT / "deps.txt").read_text(encoding="utf-8")
        self.assertEqual(live_drill.archive_sha256("vcluster", "0.38.0", deps), pins["vclusterChart"]["archiveSha256"])
        self.assertEqual(
            live_drill.archive_sha256("vcluster", "0.37.7", deps),
            pins["vclusterChart"]["previousSupportedRelease"]["archiveSha256"],
        )
        with self.assertRaises(RuntimeError):
            live_drill.archive_sha256("vcluster", "9.9.9", deps)



class HostTeardownTest(unittest.TestCase):
    """A failing teardown step does not skip the others, and SIGTERM unwinds into the teardown."""

    def test_every_step_runs_and_failures_are_reported(self) -> None:
        args = types.SimpleNamespace(
            storage_class=None, snapshot_class=None, argocd_namespace="argocd-sys", registry_namespace="registry-sys", timeout=1
        )
        calls: list[str] = []

        def fake(*a: str, **_kw: Any) -> subprocess.CompletedProcess[str]:
            calls.append(" ".join(a))
            if a[:2] == ("-n", "argocd-sys") and a[2] == "delete" and a[3] == "application":
                raise RuntimeError("application controller unreachable")
            if a[:1] == ("get",) and a[1] in ("pv", "volumesnapshotcontents", "pods"):
                return subprocess.CompletedProcess(a, 0, '{"items": []}', "")
            return subprocess.CompletedProcess(a, 0, "", "")

        with tempfile.TemporaryDirectory() as tmp, unittest.mock.patch.object(live_drill, "kubectl", fake):
            host = live_drill.Host(args, Path(tmp))
            host.created_priority_classes = ["workspace-control-plane"]
            out = host.teardown()
        self.assertEqual(len(out["errors"]), 1, out)
        self.assertIn("application controller unreachable", out["errors"][0])
        for later in (f"delete namespace {host.ns}", f"delete secret {host.repo_secret}", "delete priorityclass workspace-control-plane"):
            self.assertTrue(any(later in c for c in calls), (later, calls))

    def test_sigterm_handler_unwinds(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            live_drill._terminate(15, None)
        self.assertEqual(ctx.exception.code, 143)


if __name__ == "__main__":
    unittest.main()
