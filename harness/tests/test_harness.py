# Feature: WS2a
"""Offline unit, Helm render, concurrency, planted-fault teardown, security, and CLI tests for WS2a."""

from __future__ import annotations

import contextlib
import copy
from datetime import datetime, timedelta, timezone
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Sequence
import unittest

from jsonschema import Draft202012Validator
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.matrix import (  # noqa: E402
    STREAM_NAME_MAX_LEN,
    STREAM_NAME_RE,
    build_pr_stream_name,
    generate_matrix,
    load_installation,
    parse_byte_quantity,
    transition_matrix_lifecycle,
    validate_stream,
    write_matrix_files,
)
from harness.runner import (  # noqa: E402
    ClusterResource,
    DEFAULT_LEASE_NAME,
    DEFAULT_LEASE_NAMESPACE,
    ExclusiveHostLease,
    ExecutionMode,
    InMemoryLeaseBackend,
    InMemoryTeardownBackend,
    KubectlLeaseBackend,
    KubectlTeardownBackend,
    LeaseAcquisitionTimeoutError,
    LeaseBackendError,
    LeaseConflictError,
    LeaseDrainTimeoutError,
    LeaseLostError,
    LeaseObject,
    build_throwaway_dispatch_plan,
    classify_diff,
    dispatch_throwaway_dry_run,
    format_micro_time,
    generate_holder_identity,
    load_report_schema,
    run_teardown,
    validate_report,
    verify_teardown,
    wait_until_lease_free,
)
from harness.runner import cli as harness_cli  # noqa: E402
from harness.runner.lease import SubprocessResult  # noqa: E402

FIXTURES_DIR = REPO_ROOT / "fixtures"
NORDWERK_INST = FIXTURES_DIR / "nordwerk" / "installation.yaml"
SUEDLICHT_INST = FIXTURES_DIR / "suedlicht" / "installation.yaml"
BOUNDARY_CHART = REPO_ROOT / "charts" / "boundary"
VCLUSTER_VALUES_CHART = REPO_ROOT / "charts" / "vcluster-values"
CHECK_RULES_PATH = REPO_ROOT / "tools" / "check-rules" / "check_rules.py"
PREFLIGHT_CHECKS_PATH = REPO_ROOT / "harness" / "preflight-checks.yaml"
PREFLIGHT_TEST_PATH = REPO_ROOT / "harness" / "tests" / "test_preflight_checks.py"


def _load_module(mod_name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


CHECK_RULES = _load_module("nexus_check_rules_ws2a", CHECK_RULES_PATH)
PREFLIGHT_TESTS = _load_module("nexus_preflight_tests_ws2a", PREFLIGHT_TEST_PATH)


def _helm_template(chart_dir: Path, release_name: str, value_files: Sequence[Path]) -> str:
    cmd = ["helm", "template", release_name, str(chart_dir)]
    for vf in value_files:
        cmd.extend(["-f", str(vf)])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=30)
    if proc.returncode != 0:
        raise AssertionError(
            f"helm template failed (rc={proc.returncode}) for {' '.join(cmd)}:\n{proc.stderr}"
        )
    return proc.stdout


def _collect_object_schemas_without_additional_false(node: Any, path: str = "$") -> list[str]:
    violations: list[str] = []
    if isinstance(node, dict):
        typ = node.get("type")
        is_obj = typ == "object" or (isinstance(typ, list) and "object" in typ)
        if is_obj and node.get("additionalProperties") is not False:
            violations.append(path)
        for key, value in node.items():
            violations.extend(
                _collect_object_schemas_without_additional_false(value, f"{path}.{key}")
            )
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            violations.extend(
                _collect_object_schemas_without_additional_false(item, f"{path}[{idx}]")
            )
    return violations


def _valid_pr_namespace(pr: int, slug: str = "core-offer") -> dict[str, Any]:
    return {
        "kind": "Namespace",
        "metadata": {
            "name": f"stream-pr{pr}-{slug}",
            "labels": {
                "pod-security.kubernetes.io/enforce": "restricted",
                "pod-security.kubernetes.io/audit": "restricted",
                "pod-security.kubernetes.io/warn": "restricted",
            },
        },
    }


class TestFixtureMatrix(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.nordwerk = load_installation(NORDWERK_INST)
        cls.suedlicht = load_installation(SUEDLICHT_INST)

    def test_six_stream_matrix_axes_names_and_schema_for_both_installations(self) -> None:
        cases = [
            ("nordwerk", self.nordwerk, "normal", "vertraulich", "small"),
            ("suedlicht", self.suedlicht, "internal", "secret", "compact"),
        ]
        for label, inst_doc, exp_clearance, exp_elevated, exp_size in cases:
            for pr_number in (1, 42, 9999999):
                with self.subTest(installation=label, pr=pr_number):
                    plan = generate_matrix(inst_doc, pr_number)
                    self.assertEqual(len(plan.streams), 6)
                    self.assertEqual(plan.clearance_data_class, exp_clearance)
                    self.assertEqual(plan.elevated_data_class, exp_elevated)
                    self.assertEqual(plan.selected_size, exp_size)

                    names = [s.name for s in plan.streams]
                    self.assertEqual(len(set(names)), 6)
                    for fixture in plan.streams:
                        self.assertTrue(fixture.name.startswith(f"pr{pr_number}-"))
                        self.assertLessEqual(
                            len(fixture.name),
                            STREAM_NAME_MAX_LEN,
                            f"{fixture.name} exceeds SPEC.md v3 35-char limit",
                        )
                        self.assertIsNotNone(STREAM_NAME_RE.fullmatch(fixture.name))
                        self.assertLessEqual(
                            len(f"kube-dns-x-kube-system-x-vc-{fixture.name}"), 63
                        )
                        self.assertLessEqual(len(f"vc-{fixture.name}"), 52)
                        self.assertEqual(fixture.filename, f"{fixture.name}.yaml")
                        validate_stream(fixture.declaration)

                    streams_data = [f.declaration["stream"] for f in plan.streams]
                    self.assertEqual({s["access"] for s in streams_data}, {"gitops", "admin"})
                    self.assertEqual({s["pool"] for s in streams_data}, {"shared", "own"})
                    self.assertEqual({s["runtime"] for s in streams_data}, {"default", "sandboxed"})
                    self.assertEqual(
                        {s["dataClass"] for s in streams_data}, {exp_clearance, exp_elevated}
                    )
                    self.assertEqual({s["usesKernel"] for s in streams_data}, {True, False})
                    self.assertEqual(
                        {(s["pool"], s["runtime"]) for s in streams_data},
                        {
                            ("shared", "default"),
                            ("shared", "sandboxed"),
                            ("own", "default"),
                            ("own", "sandboxed"),
                        },
                    )

                    self.assertEqual(len(plan.offers_reaches_pairs), 1)
                    edge = plan.offers_reaches_pairs[0]
                    self.assertIn(edge.offering_stream, names)
                    self.assertIn(edge.reaching_stream, names)
                    self.assertTrue(edge.offering_stream.startswith(f"pr{pr_number}-"))
                    self.assertLessEqual(len(edge.replicated_service_name), 63)
                    by_name = {f.name: f.declaration["stream"] for f in plan.streams}
                    self.assertEqual(
                        by_name[edge.offering_stream]["dataClass"],
                        by_name[edge.reaching_stream]["dataClass"],
                    )

                    self.assertEqual(by_name[plan.admin_snapshot_check.stream_name]["access"], "admin")
                    self.assertGreater(plan.admin_snapshot_check.snapshot_interval_minutes, 0)
                    self.assertLess(plan.admin_snapshot_check.snapshot_interval_minutes, 60)
                    self.assertEqual(
                        plan.admin_snapshot_check.volume_snapshot_class,
                        inst_doc["installation"]["storage"]["volumeSnapshotClass"],
                    )
                    self.assertEqual(plan.w9_gateway_check.expected_outcome, "refused")
                    self.assertGreaterEqual(len(plan.w9_gateway_check.non_kernel_streams), 1)
                    for non_k in plan.w9_gateway_check.non_kernel_streams:
                        self.assertFalse(by_name[non_k]["usesKernel"])

    def test_generated_matrix_renders_cleanly_with_helm_and_lifecycle_state_machine(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            for label, inst_path, inst_doc, forbidden_other in (
                ("nordwerk", NORDWERK_INST, self.nordwerk, "suedlicht"),
                ("suedlicht", SUEDLICHT_INST, self.suedlicht, "nordwerk"),
            ):
                for pr_number in (42, 9999999):
                    plan = generate_matrix(inst_doc, pr_number)
                    out_dir = tmp / f"{label}-pr{pr_number}"
                    write_matrix_files(plan, out_dir)
                    for fixture in plan.streams:
                        stream_file = out_dir / "streams" / fixture.filename
                        with self.subTest(installation=label, pr=pr_number, stream=fixture.name):
                            b_raw = _helm_template(
                                BOUNDARY_CHART,
                                fixture.release_name,
                                [inst_path, stream_file],
                            )
                            b_docs = [d for d in yaml.safe_load_all(b_raw) if d is not None]
                            ns_docs = [d for d in b_docs if d.get("kind") == "Namespace"]
                            self.assertEqual(len(ns_docs), 1)
                            self.assertEqual(ns_docs[0]["metadata"]["name"], fixture.namespace)
                            self.assertNotIn(forbidden_other, b_raw.lower())

                            vc_raw = _helm_template(
                                VCLUSTER_VALUES_CHART,
                                fixture.release_name,
                                [inst_path, stream_file],
                            )
                            vc_vals = yaml.safe_load(vc_raw)
                            self.assertIsInstance(vc_vals, dict)
                            self.assertFalse(vc_vals["telemetry"]["enabled"])
                            self.assertEqual(
                                vc_vals["controlPlane"]["statefulSet"]["highAvailability"]["replicas"],
                                1,
                            )
                            self.assertNotIn(forbidden_other, vc_raw.lower())

            # Direct active -> detached must be rejected for kernel Streams (SPEC.md §4.6 / W34).
            active_plan = generate_matrix(self.nordwerk, 42)
            with self.assertRaises(ValueError):
                transition_matrix_lifecycle(active_plan, "detached")

            # Valid path active -> draining -> detached renders replicas=0 and clusterRole=false.
            draining = transition_matrix_lifecycle(active_plan, "draining")
            detached = transition_matrix_lifecycle(draining, "detached")
            det_dir = tmp / "detached-pr42"
            write_matrix_files(detached, det_dir)
            first_stream = detached.streams[0]
            vc_det = yaml.safe_load(
                _helm_template(
                    VCLUSTER_VALUES_CHART,
                    first_stream.release_name,
                    [NORDWERK_INST, det_dir / "streams" / first_stream.filename],
                )
            )
            self.assertEqual(
                vc_det["controlPlane"]["statefulSet"]["highAvailability"]["replicas"], 0
            )
            self.assertFalse(vc_det["rbac"]["clusterRole"]["enabled"])

    def test_matrix_rejects_invalid_inputs_existing_capacity_overflow_and_bad_quantities(self) -> None:
        for bad_pr in (0, -1, True, False):
            with self.subTest(bad_pr=bad_pr):
                with self.assertRaises(ValueError):
                    generate_matrix(self.nordwerk, bad_pr)  # type: ignore[arg-type]

        with self.assertRaises(ValueError):
            build_pr_stream_name(10**25, "sandbox-own")

        with self.assertRaises(ValueError):
            generate_matrix(self.nordwerk, 42, tombstones={"pr42-core-offer"})

        no_elevated = copy.deepcopy(self.nordwerk)
        no_elevated["installation"]["hostedModelClearance"] = "streng-vertraulich"
        with self.assertRaises(ValueError):
            generate_matrix(no_elevated, 42)

        # Existing host Streams consume capacity (M15): 2 large Streams = 64 CPU leaves 0 for matrix.
        with self.assertRaises(ValueError):
            generate_matrix(
                self.nordwerk,
                42,
                existing_streams=[{"stream": {"size": "large"}}, {"stream": {"size": "large"}}],
            )

        # Scientific exponent combined with binary suffix rejected.
        with self.assertRaises(ValueError):
            parse_byte_quantity("1e3Ki")


class TestDiffClassifier(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.nordwerk = load_installation(NORDWERK_INST)

    def test_isolated_exclusive_and_throwaway_path_routing_including_h1_and_h4(self) -> None:
        # Pure Stream declarations stay isolated_dev_host.
        iso = classify_diff(["streams/sample-app.yaml"])
        self.assertEqual(iso.mode, ExecutionMode.ISOLATED_DEV_HOST)
        self.assertFalse(iso.requires_lease)
        self.assertFalse(iso.requires_throwaway)

        # H4: chart template change WITHOUT rendered manifests escalates fail-closed to exclusive_dev_host.
        chart_no_render = classify_diff(["charts/boundary/templates/networkpolicies.yaml"])
        self.assertEqual(chart_no_render.mode, ExecutionMode.EXCLUSIVE_DEV_HOST)

        # H4: chart template change WITH valid PR-scoped rendered manifests stays isolated_dev_host.
        chart_rendered = classify_diff(
            ["charts/boundary/templates/namespace.yaml"],
            rendered_manifests=[_valid_pr_namespace(42)],
            pr_number=42,
            installation_doc=self.nordwerk,
        )
        self.assertEqual(chart_rendered.mode, ExecutionMode.ISOLATED_DEV_HOST)

        # H1: edits to classifier/runner/matrix/installation fixtures escalate to exclusive_dev_host!
        for excl_path in (
            "charts/installation/templates/applicationset.yaml",
            "charts/installation/templates/host-appproject.yaml",
            "controller/crates/workspace-bootstrap/src/main.rs",
            "schemas/installation.schema.json",
            "installation.yaml",
            "tombstones.yaml",
            "harness/runner/classifier.py",
            "harness/matrix/generator.py",
            "fixtures/nordwerk/installation.yaml",
        ):
            with self.subTest(path=excl_path):
                res = classify_diff([excl_path])
                self.assertEqual(res.mode, ExecutionMode.EXCLUSIVE_DEV_HOST)
                self.assertTrue(res.requires_lease)
                self.assertFalse(res.requires_throwaway)

        for ta_path in (
            "docs/host-prerequisites.md",
            "harness/preflight-checks.yaml",
            "harness/preflight.py",
            "schemas/contracts/git.schema.json",
            "charts/pins/vcluster-ring-defaults.yaml",
            "fixtures/nordwerk/contracts/git.yaml",
            "core/kernel-service.yaml",
            "zentrale/keycloak.yaml",
            "deps.txt",
        ):
            with self.subTest(path=ta_path):
                res = classify_diff([ta_path])
                self.assertEqual(res.mode, ExecutionMode.THROWAWAY_HOST)
                self.assertFalse(res.requires_lease)
                self.assertTrue(res.requires_throwaway)
                self.assertEqual(res.preflight_profile, "throwaway-probe-host")

    def test_h2_git_rename_from_core_cannot_hide_source_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            env = {
                "GIT_AUTHOR_NAME": "Tester",
                "GIT_AUTHOR_EMAIL": "tester@example.org",
                "GIT_COMMITTER_NAME": "Tester",
                "GIT_COMMITTER_EMAIL": "tester@example.org",
            }
            subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
            (repo / "core").mkdir()
            (repo / "core" / "kernel-service.yaml").write_text("kind: Service\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
            subprocess.run(
                ["git", "commit", "-m", "base"], cwd=repo, env=env, check=True, capture_output=True
            )
            subprocess.run(
                ["git", "checkout", "-b", "pr-rename"], cwd=repo, check=True, capture_output=True
            )
            (repo / "streams").mkdir()
            subprocess.run(
                ["git", "mv", "core/kernel-service.yaml", "streams/sneaky.yaml"],
                cwd=repo,
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["git", "commit", "-m", "rename"], cwd=repo, env=env, check=True, capture_output=True
            )

            paths = harness_cli.collect_git_diff_paths("main", "HEAD", repo_dir=repo)
            self.assertIn("core/kernel-service.yaml", paths)
            self.assertIn("streams/sneaky.yaml", paths)
            res = classify_diff(paths)
            self.assertEqual(res.mode, ExecutionMode.THROWAWAY_HOST)

            # Reject option-injection git refs starting with '-'.
            with self.assertRaises(ValueError):
                harness_cli.collect_git_diff_paths("--output=/tmp/x", "HEAD", repo_dir=repo)

    def test_h5_rendered_manifest_content_exploits_escalate_to_exclusive_or_throwaway(self) -> None:
        good_manifests = [
            _valid_pr_namespace(42),
            {
                "kind": "ClusterRole",
                "metadata": {"name": "vc-pr42-core-offer"},
                "rules": [
                    {
                        "apiGroups": [""],
                        "resources": ["services", "endpoints"],
                        "verbs": ["get", "list", "watch"],
                    }
                ],
            },
            {
                "kind": "ClusterRoleBinding",
                "metadata": {"name": "vc-pr42-core-offer"},
                "roleRef": {"kind": "ClusterRole", "name": "vc-pr42-core-offer"},
                "subjects": [
                    {
                        "kind": "ServiceAccount",
                        "name": "vc-pr42-core-offer",
                        "namespace": "stream-pr42-core-offer",
                    }
                ],
            },
            {
                "kind": "FlowSchema",
                "metadata": {"name": "syncer-pr42-core-offer"},
                "spec": {
                    "rules": [
                        {
                            "subjects": [
                                {
                                    "kind": "ServiceAccount",
                                    "serviceAccount": {
                                        "name": "vc-pr42-core-offer",
                                        "namespace": "stream-pr42-core-offer",
                                    },
                                }
                            ]
                        }
                    ]
                },
            },
            {
                "kind": "NodePool",
                "metadata": {"name": "stream-pr42-high-data"},
                "spec": {
                    "limits": {"cpu": "16", "memory": "32Gi"},
                    "template": {
                        "spec": {
                            "taints": [
                                {"key": "ws.example.org/pool", "value": "pr42-high-data", "effect": "NoSchedule"}
                            ]
                        }
                    },
                },
            },
            {
                "kind": "ClusterSPIFFEID",
                "metadata": {"name": "stream-pr42-core-offer"},
                "spec": {
                    "namespaceSelector": {
                        "matchLabels": {"kubernetes.io/metadata.name": "stream-pr42-core-offer"}
                    },
                    "podSelector": {
                        "matchLabels": {"vcluster.loft.sh/managed-by": "vc-pr42-core-offer"}
                    },
                },
            },
            {
                "kind": "AppProject",
                "metadata": {"name": "stream-pr42-core-offer", "namespace": "argocd-sys"},
                "spec": {
                    "destinations": [
                        {"server": "https://vc-pr42-core-offer.stream-pr42-core-offer.svc:443", "namespace": "*"}
                    ]
                },
            },
            {
                "kind": "Application",
                "metadata": {"name": "stream-pr42-core-offer", "namespace": "argocd-sys"},
                "spec": {
                    "destination": {
                        "server": "https://vc-pr42-core-offer.stream-pr42-core-offer.svc:443",
                        "namespace": "default",
                    }
                },
            },
        ]
        good = classify_diff(
            ["charts/boundary/templates/namespace.yaml"],
            rendered_manifests=good_manifests,
            pr_number=42,
            installation_doc=self.nordwerk,
        )
        self.assertEqual(good.mode, ExecutionMode.ISOLATED_DEV_HOST, good.to_dict())

        exploits = [
            (
                "crb-cluster-admin",
                {
                    "kind": "ClusterRoleBinding",
                    "metadata": {"name": "vc-pr42-sneaky"},
                    "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
                    "subjects": [{"kind": "Group", "name": "system:authenticated"}],
                },
            ),
            (
                "cr-wildcard-verbs",
                {
                    "kind": "ClusterRole",
                    "metadata": {"name": "vc-pr42-sneaky"},
                    "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}],
                },
            ),
            (
                "flowschema-all-users",
                {
                    "kind": "FlowSchema",
                    "metadata": {"name": "pr42-dos"},
                    "spec": {
                        "rules": [
                            {"subjects": [{"kind": "Group", "group": {"name": "system:authenticated"}}]}
                        ]
                    },
                },
            ),
            (
                "nodepool-no-limits",
                {
                    "kind": "NodePool",
                    "metadata": {"name": "stream-pr42-unbounded"},
                    "spec": {"template": {"spec": {"taints": []}}},
                },
            ),
            (
                "clusterspiffeid-broad-ns",
                {
                    "kind": "ClusterSPIFFEID",
                    "metadata": {"name": "stream-pr42-wide"},
                    "spec": {"namespaceSelector": {}, "podSelector": {}},
                },
            ),
            (
                "appproject-wildcard-dest",
                {
                    "kind": "AppProject",
                    "metadata": {"name": "stream-pr42-wide", "namespace": "argocd-sys"},
                    "spec": {
                        "destinations": [{"server": "*", "namespace": "*"}],
                        "clusterResourceWhitelist": [{"group": "*", "kind": "*"}],
                    },
                },
            ),
            (
                "application-cascading-finalizer",
                {
                    "kind": "Application",
                    "metadata": {
                        "name": "stream-pr42-core-offer",
                        "namespace": "argocd-sys",
                        "finalizers": ["resources-finalizer.argocd.argoproj.io"],
                    },
                    "spec": {
                        "destination": {
                            "server": "https://kubernetes.default.svc",
                            "namespace": "stream-pr42-core-offer",
                        }
                    },
                },
            ),
            (
                "namespace-privileged-psa",
                {
                    "kind": "Namespace",
                    "metadata": {
                        "name": "stream-pr42-core-offer",
                        "labels": {"pod-security.kubernetes.io/enforce": "privileged"},
                    },
                },
            ),
        ]
        for label, evil_manifest in exploits:
            with self.subTest(exploit=label):
                res = classify_diff(
                    ["charts/boundary/templates/namespace.yaml"],
                    rendered_manifests=[evil_manifest],
                    pr_number=42,
                    installation_doc=self.nordwerk,
                )
                self.assertEqual(res.mode, ExecutionMode.EXCLUSIVE_DEV_HOST)

        # Manifest without installation_doc escalates fail-closed to throwaway_host (M14).
        no_inst = classify_diff(
            ["charts/boundary/templates/namespace.yaml"],
            rendered_manifests=[_valid_pr_namespace(42)],
            pr_number=42,
            installation_doc=None,
        )
        self.assertEqual(no_inst.mode, ExecutionMode.THROWAWAY_HOST)

        # Mixed diffs select highest tier; drills force throwaway_host.
        self.assertEqual(
            classify_diff(["streams/a.yaml", "controller/Cargo.toml"]).mode,
            ExecutionMode.EXCLUSIVE_DEV_HOST,
        )
        self.assertEqual(
            classify_diff(["streams/a.yaml", "controller/Cargo.toml", "deps.txt"]).mode,
            ExecutionMode.THROWAWAY_HOST,
        )
        self.assertEqual(
            classify_diff(["streams/a.yaml"], outage_drill=True).mode,
            ExecutionMode.THROWAWAY_HOST,
        )
        self.assertEqual(
            classify_diff(["streams/a.yaml"], load_measurement=True).mode,
            ExecutionMode.THROWAWAY_HOST,
        )
        for weird in (["unclassified/new.yaml"], ["../escape.yaml"], ["/etc/passwd"], []):
            self.assertEqual(classify_diff(weird).mode, ExecutionMode.THROWAWAY_HOST)

    def test_throwaway_dispatch_plan_is_dry_run_only_and_invokes_hook(self) -> None:
        cls = classify_diff(["docs/host-prerequisites.md"])
        plan = build_throwaway_dispatch_plan(cls, pr_number=42)
        seen: list[dict[str, Any]] = []
        payload = dispatch_throwaway_dry_run(plan, hook=seen.append)
        self.assertEqual(len(seen), 1)
        self.assertEqual(payload["clusterName"], "ws-pr42-throwaway")
        self.assertEqual(payload["provisioningSource"], "factory-iac")
        self.assertTrue(payload["requiresOwnerApproval"])
        self.assertTrue(payload["teardownRequired"])
        self.assertFalse(payload["executed"])


class TestLeaseSerialization(unittest.TestCase):
    def test_two_concurrent_threads_serialize_and_holder_identities_are_unique(self) -> None:
        h1 = generate_holder_identity(42, "run1")
        h2 = generate_holder_identity(42, "run1")
        self.assertNotEqual(h1, h2)

        backend = InMemoryLeaseBackend()
        timeline: list[tuple[str, str]] = []
        a_acquired = threading.Event()
        release_a = threading.Event()
        errors: list[BaseException] = []

        def worker_a() -> None:
            try:
                lease = ExclusiveHostLease(
                    backend,
                    "pr101-runner",
                    name=DEFAULT_LEASE_NAME,
                    namespace=DEFAULT_LEASE_NAMESPACE,
                    lease_duration_seconds=30,
                    timeout_seconds=5.0,
                    poll_interval_seconds=0.01,
                    wait_for_pr_drain=True,
                )
                with lease:
                    timeline.append(("A", "enter"))
                    a_acquired.set()
                    release_a.wait(timeout=2.0)
                    time.sleep(0.05)
                    timeline.append(("A", "exit"))
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        def worker_b() -> None:
            try:
                assert a_acquired.wait(timeout=2.0)
                lease = ExclusiveHostLease(
                    backend,
                    "pr102-runner",
                    name=DEFAULT_LEASE_NAME,
                    namespace=DEFAULT_LEASE_NAMESPACE,
                    lease_duration_seconds=30,
                    timeout_seconds=5.0,
                    poll_interval_seconds=0.01,
                    wait_for_pr_drain=True,
                )
                with lease as rec:
                    timeline.append(("B", "enter"))
                    self.assertGreaterEqual(rec.lease_transitions, 1)
                    self.assertFalse(rec.took_over_expired)
                    timeline.append(("B", "exit"))
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        t_a = threading.Thread(target=worker_a)
        t_b = threading.Thread(target=worker_b)
        t_a.start()
        t_b.start()
        self.assertTrue(a_acquired.wait(timeout=2.0))
        time.sleep(0.05)
        self.assertEqual(timeline, [("A", "enter")])
        release_a.set()
        t_a.join(timeout=5.0)
        t_b.join(timeout=5.0)

        self.assertEqual(errors, [])
        self.assertEqual(
            timeline,
            [("A", "enter"), ("A", "exit"), ("B", "enter"), ("B", "exit")],
        )
        final_lease = backend.get_lease(DEFAULT_LEASE_NAMESPACE, DEFAULT_LEASE_NAME)
        self.assertIsNotNone(final_lease)
        assert final_lease is not None
        self.assertTrue(final_lease.is_free())

    def test_h7_background_heartbeat_renews_and_flags_lost_lease(self) -> None:
        backend = InMemoryLeaseBackend()
        lease_a = ExclusiveHostLease(
            backend,
            "heartbeat-holder-a",
            lease_duration_seconds=2,
            timeout_seconds=1.0,
            poll_interval_seconds=0.01,
            wait_for_pr_drain=False,
            auto_renew=True,
            renew_interval_seconds=0.03,
        )
        with lease_a:
            time.sleep(0.12)
            self.assertGreaterEqual(lease_a.renew_count, 2)
            lease_a.check_still_held()

            # Simulate another contender stealing the Lease while A is running.
            cur = backend.get_lease(DEFAULT_LEASE_NAMESPACE, DEFAULT_LEASE_NAME)
            assert cur is not None
            backend.replace_lease(
                LeaseObject(
                    name=cur.name,
                    namespace=cur.namespace,
                    holder_identity="external-thief",
                    lease_duration_seconds=30,
                    lease_transitions=cur.lease_transitions + 1,
                    resource_version=cur.resource_version,
                )
            )
            self.assertTrue(lease_a.lease_lost_event.wait(timeout=1.0))
            self.assertTrue(lease_a.is_lost)
            with self.assertRaises(LeaseLostError):
                lease_a.check_still_held()
            # Clean up stolen Lease before __exit__ triggers release check.
            backend.delete_lease(DEFAULT_LEASE_NAMESPACE, DEFAULT_LEASE_NAME)

    def test_m11_clock_skew_safe_local_observation_expiry_and_h6_isolated_gate(self) -> None:
        # Holder A's machine clock is 1 hour behind B's local clock!
        a_clock = [datetime(2026, 11, 24, 11, 0, 0, tzinfo=timezone.utc)]
        b_clock = [datetime(2026, 11, 24, 12, 0, 0, tzinfo=timezone.utc)]
        backend = InMemoryLeaseBackend()

        lease_a = ExclusiveHostLease(
            backend,
            "skewed-holder-a",
            lease_duration_seconds=10,
            timeout_seconds=0.0,
            poll_interval_seconds=0.0,
            wait_for_pr_drain=False,
            auto_renew=False,
            clock=lambda: a_clock[0],
            sleep=lambda _s: None,
        )
        lease_a.acquire()

        # H6: isolated run MUST be refused while exclusive Lease is held!
        with self.assertRaises(LeaseAcquisitionTimeoutError):
            wait_until_lease_free(
                backend,
                timeout_seconds=0.0,
                clock=lambda: b_clock[0],
                sleep=lambda _s: None,
            )

        lease_b = ExclusiveHostLease(
            backend,
            "local-holder-b",
            lease_duration_seconds=10,
            timeout_seconds=0.0,
            poll_interval_seconds=0.0,
            wait_for_pr_drain=False,
            auto_renew=False,
            clock=lambda: b_clock[0],
            sleep=lambda _s: None,
        )
        # Even though A's remote renewTime is 1 hour behind B, B MUST NOT prematurely steal!
        with self.assertRaises(LeaseAcquisitionTimeoutError):
            lease_b.acquire()

        # Advance B's local clock by 5s, while A renews (changing resourceVersion): still must NOT steal!
        b_clock[0] += timedelta(seconds=5)
        a_clock[0] += timedelta(seconds=5)
        lease_a.renew()
        with self.assertRaises(LeaseAcquisitionTimeoutError):
            lease_b.acquire()

        # Now A stops renewing and B's local clock advances 11s (> 10s lease_duration): B takes over!
        b_clock[0] += timedelta(seconds=11)
        rec_b = lease_b.acquire()
        self.assertTrue(rec_b.took_over_expired)
        self.assertEqual(rec_b.previous_holder, "skewed-holder-a")
        self.assertEqual(rec_b.lease_transitions, 1)

        with self.assertRaises(LeaseLostError):
            lease_a.renew()
        with self.assertRaises(LeaseLostError):
            lease_a.release()

        lease_b.release()
        # Once released, isolated gate passes cleanly (H6).
        wait_until_lease_free(backend, timeout_seconds=0.0, clock=lambda: b_clock[0])

    def test_exclusive_lease_waits_for_other_pr_namespaces_to_drain_and_releases_on_timeout(self) -> None:
        backend = InMemoryLeaseBackend(
            active_pr_namespaces=["stream-pr7-core-offer", "stream-pr42-core-offer"]
        )

        lease_timeout = ExclusiveHostLease(
            backend,
            "pr42-runner",
            lease_duration_seconds=30,
            timeout_seconds=0.05,
            poll_interval_seconds=0.01,
            wait_for_pr_drain=True,
            exclude_pr_prefix="stream-pr42-",
            auto_renew=False,
        )
        with self.assertRaises(LeaseDrainTimeoutError):
            lease_timeout.acquire()
        stored = backend.get_lease(DEFAULT_LEASE_NAMESPACE, DEFAULT_LEASE_NAME)
        self.assertIsNotNone(stored)
        assert stored is not None
        self.assertTrue(stored.is_free(), "Lease must be released after drain timeout")

        def drain_pr7() -> None:
            time.sleep(0.04)
            backend.remove_pr_namespace("stream-pr7-core-offer")

        drainer = threading.Thread(target=drain_pr7)
        drainer.start()
        lease_ok = ExclusiveHostLease(
            backend,
            "pr42-runner",
            lease_duration_seconds=30,
            timeout_seconds=2.0,
            poll_interval_seconds=0.01,
            wait_for_pr_drain=True,
            exclude_pr_prefix="stream-pr42-",
        )
        with lease_ok as rec:
            self.assertTrue(rec.acquired)
            self.assertGreaterEqual(rec.drained_wait_ms, 20)
        drainer.join(timeout=2.0)

    def test_kubectl_lease_backend_and_m9_smoke_guards(self) -> None:
        def fake_runner(argv: Sequence[str], stdin_data: str | None) -> SubprocessResult:
            if "get" in argv and "missing-bin" in argv:
                return SubprocessResult(127, "", "executable not found: kubectl")
            if "get" in argv and "lease.coordination.k8s.io" in argv:
                return SubprocessResult(1, "", 'Error from server (NotFound): leases "x" not found')
            if "create" in argv:
                body = json.loads(stdin_data or "{}")
                body["metadata"]["resourceVersion"] = "101"
                body["spec"]["leaseDurationSeconds"] = 0
                return SubprocessResult(0, json.dumps(body), "")
            if "replace" in argv:
                return SubprocessResult(
                    1,
                    "",
                    "Error from server (Conflict): Operation cannot be fulfilled: the object has been modified",
                )
            return SubprocessResult(1, "", "Error from server (Forbidden): forbidden")

        kb = KubectlLeaseBackend(runner=fake_runner)
        self.assertIsNone(kb.get_lease("agent1", "ws2a-smoke-lease"))
        # L7: rc=127 missing kubectl binary MUST raise LeaseBackendError, never return None.
        with self.assertRaises(LeaseBackendError):
            kb.get_lease("agent1", "missing-bin")

        now = datetime(2026, 11, 24, 1, 2, 3, 456789, tzinfo=timezone.utc)
        self.assertEqual(format_micro_time(now), "2026-11-24T01:02:03.456789Z")
        created = kb.create_lease(
            LeaseObject(
                name="ws2a-smoke-lease",
                namespace="agent1",
                holder_identity="holder-a",
                acquire_time=now,
                renew_time=now,
            )
        )
        self.assertEqual(created.resource_version, "101")
        # Explicit leaseDurationSeconds=0 preserved (not coerced to 300).
        self.assertEqual(created.lease_duration_seconds, 0)
        with self.assertRaises(LeaseConflictError):
            kb.replace_lease(created)
        with self.assertRaises(LeaseBackendError):
            kb.list_active_pr_namespaces()

        # M9: smoke helper refuses reserved dev-host Lease name/namespace and refuses active foreign Lease.
        with self.assertRaises(ValueError):
            harness_cli.run_live_sandbox_lease_smoke(DEFAULT_LEASE_NAMESPACE, "smoke", 42)
        with self.assertRaises(ValueError):
            harness_cli.run_live_sandbox_lease_smoke("agent1", DEFAULT_LEASE_NAME, 42)

        mem = InMemoryLeaseBackend()
        mem.create_lease(
            LeaseObject(
                name="ws2a-smoke-lease",
                namespace="agent1",
                holder_identity="someone-else",
                lease_duration_seconds=300,
                acquire_time=now,
                renew_time=now,
            )
        )
        with self.assertRaises(RuntimeError):
            harness_cli.run_live_sandbox_lease_smoke("agent1", "ws2a-smoke-lease", 42, backend=mem)
        # Foreign holder's Lease must remain completely untouched!
        still = mem.get_lease("agent1", "ws2a-smoke-lease")
        self.assertIsNotNone(still)
        assert still is not None
        self.assertEqual(still.holder_identity, "someone-else")

        # Clean smoke run succeeds and removes its temporary Lease.
        mem.delete_lease("agent1", "ws2a-smoke-lease")
        rec = harness_cli.run_live_sandbox_lease_smoke("agent1", "ws2a-smoke-lease", 42, backend=mem)
        self.assertTrue(rec.acquired)
        self.assertIsNone(mem.get_lease("agent1", "ws2a-smoke-lease"))


class TestTeardownAndLeakDetection(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.nordwerk = load_installation(NORDWERK_INST)
        cls.suedlicht = load_installation(SUEDLICHT_INST)

    def test_clean_teardown_exact_plan_deletes_pv_reclaim_patch_and_h8_protection(self) -> None:
        for label, inst_doc in (("nordwerk", self.nordwerk), ("suedlicht", self.suedlicht)):
            with self.subTest(installation=label):
                plan = generate_matrix(inst_doc, 4)
                prefix = inst_doc["installation"]["labelPrefix"]
                backend = InMemoryTeardownBackend(auto_prune_on_detach=True)
                backend.seed_matrix_resources(plan, inst_doc)

                # Plant unrelated PR #42 namespace (must survive).
                backend.plant_object(
                    ClusterResource(
                        kind="Namespace",
                        name="stream-pr42-core-offer",
                        scope="cluster",
                        labels={f"{prefix}/stream": "pr42-core-offer"},
                    )
                )
                # H8: plant a real non-plan Stream named `pr4-billing` (legal RFC 1035!).
                # Stage 4 destructive deletes MUST NOT delete its PVC, Namespace, or PV!
                backend.plant_object(
                    ClusterResource(kind="Namespace", name="stream-pr4-billing", scope="cluster")
                )
                backend.plant_object(
                    ClusterResource(
                        kind="PersistentVolumeClaim",
                        name="data-billing",
                        namespace="stream-pr4-billing",
                        scope="namespaced",
                    )
                )
                backend.plant_object(
                    ClusterResource(
                        kind="PersistentVolume",
                        name="pv-pr4-billing",
                        scope="cluster",
                        claim_ref_namespace="stream-pr4-billing",
                        claim_ref_name="data-billing",
                        reclaim_policy="Retain",
                    )
                )

                audit = run_teardown(
                    plan,
                    inst_doc,
                    backend,
                    drain_timeout_seconds=1.0,
                    prune_timeout_seconds=1.0,
                    delete_timeout_seconds=0.05,
                    poll_interval_seconds=0.01,
                )
                # Because `pr4-billing` matches read-only pr4-* leak scan, audit reports it while
                # proving H8: Stage 4 NEVER deleted `stream-pr4-billing`, its PVC, or its PV!
                remaining_ns = {r.name for r in backend.list_resources("Namespace", "cluster")}
                self.assertIn("stream-pr4-billing", remaining_ns)
                self.assertIn("stream-pr42-core-offer", remaining_ns)
                self.assertTrue(
                    any(
                        r.name == "data-billing"
                        for r in backend.list_resources("PersistentVolumeClaim", "namespaced")
                    )
                )
                self.assertTrue(
                    any(
                        r.name == "pv-pr4-billing"
                        for r in backend.list_resources("PersistentVolume", "cluster")
                    )
                )
                # M5: all 6 plan PVs had reclaim policy patched to Delete before removal.
                for fixture in plan.streams:
                    self.assertEqual(backend.patched_pv_policies.get(f"pv-{fixture.name}-cp"), "Delete")
                # Kernel streams transitioned through draining -> detached (W34).
                for fixture in plan.streams:
                    hist = backend.lifecycle_history[fixture.name]
                    if fixture.declaration["stream"]["usesKernel"]:
                        self.assertEqual(hist, ["draining", "detached"])
                    else:
                        self.assertEqual(hist, ["detached"])
                # Remove the synthetic pr4-billing objects and confirm pure PR #4 teardown is 100% clean.
                backend.remove_object("Namespace", "stream-pr4-billing")
                backend.remove_object("PersistentVolumeClaim", "data-billing", "stream-pr4-billing")
                backend.remove_object("PersistentVolume", "pv-pr4-billing")
                clean = verify_teardown(
                    backend,
                    4,
                    label_prefix=prefix,
                    delivery_namespace=inst_doc["installation"]["delivery"]["namespace"],
                    stream_names=[s.name for s in plan.streams],
                )
                self.assertTrue(clean.ok, clean.to_dict())

    def test_m2_undrained_kernel_stream_blocks_detached_transition(self) -> None:
        plan = generate_matrix(self.nordwerk, 42)
        backend = InMemoryTeardownBackend(auto_prune_on_detach=True)
        backend.seed_matrix_resources(plan, self.nordwerk)
        backend.undrained_streams.add("pr42-core-offer")

        audit = run_teardown(
            plan,
            self.nordwerk,
            backend,
            drain_timeout_seconds=0.03,
            prune_timeout_seconds=0.05,
            delete_timeout_seconds=0.05,
            poll_interval_seconds=0.01,
        )
        self.assertFalse(audit.ok)
        self.assertEqual(audit.stages_completed, ())
        self.assertTrue(any("kernel drain" in e for e in audit.scan_errors))
        self.assertEqual(backend.lifecycle_history["pr42-core-offer"], ["draining"])

    def test_planted_fault_leaked_objects_including_m6_m7_make_verify_teardown_fail(self) -> None:
        prefix = self.nordwerk["installation"]["labelPrefix"]
        delivery_ns = self.nordwerk["installation"]["delivery"]["namespace"]
        plan = generate_matrix(self.nordwerk, 42)

        planted_faults = [
            (
                "leaked-pvc",
                ClusterResource(
                    kind="PersistentVolumeClaim",
                    name="data-vc-pr42-core-offer-0",
                    namespace="stream-pr42-core-offer",
                    scope="namespaced",
                    labels={f"{prefix}/stream": "pr42-core-offer"},
                ),
            ),
            (
                "leaked-pv-by-claimref",
                ClusterResource(
                    kind="PersistentVolume",
                    name="pv-retained-orphan-01",
                    scope="cluster",
                    claim_ref_namespace="stream-pr42-admin-ops",
                    claim_ref_name="data-vc-pr42-admin-ops-0",
                ),
            ),
            (
                "leaked-nodepool",
                ClusterResource(
                    kind="NodePool",
                    name="stream-pr42-high-data",
                    scope="cluster",
                    labels={f"{prefix}/stream": "pr42-high-data"},
                ),
            ),
            (
                "leaked-nodeclaim-m7",
                ClusterResource(
                    kind="NodeClaim",
                    name="stream-pr42-high-data-nc9",
                    scope="cluster",
                    labels={"karpenter.sh/nodepool": "stream-pr42-high-data"},
                ),
            ),
            (
                "leaked-clusterspiffeid",
                ClusterResource(
                    kind="ClusterSPIFFEID",
                    name="stream-pr42-core-offer",
                    scope="cluster",
                    labels={f"{prefix}/stream": "pr42-core-offer"},
                ),
            ),
            (
                "leaked-tlsroute",
                ClusterResource(
                    kind="TLSRoute",
                    name="vc-pr42-core-offer",
                    namespace="stream-pr42-core-offer",
                    scope="namespaced",
                    hostnames=("pr42-core-offer.streams.nordwerk.example.org",),
                ),
            ),
            (
                "leaked-namespace",
                ClusterResource(
                    kind="Namespace",
                    name="stream-pr42-admin-ops",
                    scope="cluster",
                    labels={f"{prefix}/stream": "pr42-admin-ops"},
                ),
            ),
            (
                "leaked-delivery-cluster-secret",
                ClusterResource(
                    kind="Secret",
                    name="workspace-cluster-pr42-core-offer",
                    namespace=delivery_ns,
                    scope="namespaced",
                ),
            ),
            (
                "leaked-secret-in-core-ns-m6",
                ClusterResource(
                    kind="Secret",
                    name="rogue-token",
                    namespace="kern-sys",
                    scope="namespaced",
                    labels={f"{prefix}/stream": "pr42-core-offer"},
                ),
            ),
            (
                "leaked-cnp-in-other-ns-m7",
                ClusterResource(
                    kind="CiliumNetworkPolicy",
                    name="orphan-cnp",
                    namespace="edge-gw",
                    scope="namespaced",
                    labels={f"{prefix}/stream": "pr42-core-offer"},
                ),
            ),
            (
                "leaked-volumesnapshotcontent",
                ClusterResource(
                    kind="VolumeSnapshotContent",
                    name="snapcontent-pr42-admin-ops-1",
                    scope="cluster",
                    claim_ref_namespace="stream-pr42-admin-ops",
                ),
            ),
        ]

        for case_name, leaked_obj in planted_faults:
            with self.subTest(fault=case_name):
                backend = InMemoryTeardownBackend(auto_prune_on_detach=True)
                backend.seed_matrix_resources(plan, self.nordwerk)
                clean_audit = run_teardown(
                    plan,
                    self.nordwerk,
                    backend,
                    drain_timeout_seconds=1.0,
                    prune_timeout_seconds=1.0,
                    delete_timeout_seconds=1.0,
                    poll_interval_seconds=0.01,
                )
                self.assertTrue(clean_audit.ok, clean_audit.to_dict())

                backend.plant_object(leaked_obj)
                audit = verify_teardown(
                    backend,
                    42,
                    label_prefix=prefix,
                    delivery_namespace=delivery_ns,
                    stream_names=[s.name for s in plan.streams],
                )
                self.assertFalse(audit.ok)
                self.assertEqual([o.ref for o in audit.leaked_objects], [leaked_obj.ref])

    def test_unpruned_cluster_object_blocks_deletion_label_and_namespace_removal(self) -> None:
        plan = generate_matrix(self.nordwerk, 42)
        prefix = self.nordwerk["installation"]["labelPrefix"]
        backend = InMemoryTeardownBackend(auto_prune_on_detach=True)
        backend.seed_matrix_resources(plan, self.nordwerk)
        sticky_np = ClusterResource(
            kind="NodePool",
            name="stream-pr42-high-data",
            scope="cluster",
            labels={f"{prefix}/stream": "pr42-high-data"},
        )
        backend.plant_object(sticky_np, sticky=True)

        audit = run_teardown(
            plan,
            self.nordwerk,
            backend,
            prune_timeout_seconds=0.04,
            poll_interval_seconds=0.01,
        )
        self.assertFalse(audit.ok)
        self.assertEqual(audit.stages_completed, ("transition_detached",))
        self.assertEqual([o.ref for o in audit.leaked_objects], [sticky_np.ref])
        ns_labels = backend.namespace_labels["stream-pr42-high-data"]
        self.assertNotIn(f"{prefix}/deletion-approved", ns_labels)
        remaining_ns = {r.name for r in backend.list_resources("Namespace", "cluster")}
        self.assertIn("stream-pr42-high-data", remaining_ns)

    def test_kubectl_teardown_backend_metadata_only_secrets_wait_false_and_namespace_guard(self) -> None:
        recorded: list[list[str]] = []

        def fake_runner(argv: Sequence[str], _stdin: str | None) -> SubprocessResult:
            cmd = list(argv)
            recorded.append(cmd)
            if "secrets" in cmd:
                # Assert M8: NEVER request -o json on Secrets!
                assert "-o" in cmd and "json" not in cmd
                return SubprocessResult(
                    0,
                    "argocd-sys\tworkspace-cluster-pr42-core-offer\tpr42-core-offer\t\n",
                    "",
                )
            if "nodepools.karpenter.sh" in cmd:
                return SubprocessResult(1, "", 'error: the server doesn\'t have a resource type "nodepools"')
            if "patch" in cmd or "delete" in cmd or "label" in cmd:
                return SubprocessResult(0, "", "")
            return SubprocessResult(0, json.dumps({"items": []}), "")

        kb = KubectlTeardownBackend(
            context="dev-sandbox",
            allowed_namespaces={"stream-pr42-core-offer"},
            runner=fake_runner,
        )
        secrets = kb.list_resources(
            "Secret", "namespaced", label_prefix="ws.example.org"
        )
        self.assertEqual(len(secrets), 1)
        self.assertEqual(secrets[0].name, "workspace-cluster-pr42-core-offer")
        self.assertEqual(secrets[0].labels.get("ws.example.org/stream"), "pr42-core-offer")

        # Optional CRD absent returns empty list cleanly.
        self.assertEqual(kb.list_resources("NodePool", "cluster"), [])

        # Allowed namespace mutations use --wait=false and --context.
        kb.label_namespace("stream-pr42-core-offer", "ws.example.org/deletion-approved", "true")
        kb.delete_namespace("stream-pr42-core-offer")
        kb.patch_pv_reclaim_policy("pv-1", "Delete")
        kb.delete_persistent_volume("pv-1", claim_ref_namespace="stream-pr42-core-offer")
        delete_cmds = [c for c in recorded if "delete" in c]
        self.assertTrue(all("--wait=false" in c for c in delete_cmds))
        self.assertTrue(all("--context" in c and "dev-sandbox" in c for c in recorded))

        # H8 guard: mutations targeting any namespace outside allowed_namespaces are refused!
        with self.assertRaises(PermissionError):
            kb.delete_namespace("stream-pr42-unrelated")
        with self.assertRaises(PermissionError):
            kb.label_namespace("kube-system", "ws.example.org/deletion-approved", "true")
        with self.assertRaises(PermissionError):
            kb.delete_persistent_volume("pv-2", claim_ref_namespace="stream-pr99-other")
        with self.assertRaises(PermissionError):
            kb.delete_persistent_volume("pv-2", claim_ref_namespace=None)


class TestRunnerCliAndHygiene(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.nordwerk = load_installation(NORDWERK_INST)

    def test_report_schema_is_strict_draft_2020_12(self) -> None:
        schema = load_report_schema()
        self.assertEqual(schema.get("$schema"), "https://json-schema.org/draft/2020-12/schema")
        Draft202012Validator.check_schema(schema)
        violations = _collect_object_schemas_without_additional_false(schema)
        self.assertEqual(violations, [], f"report schema missing additionalProperties: false at {violations}")

    def test_cli_dry_run_all_three_modes_empty_diff_and_h6_blocked_isolated(self) -> None:
        mode_paths = [
            (ExecutionMode.ISOLATED_DEV_HOST, ["streams/sample-app.yaml"]),
            (ExecutionMode.EXCLUSIVE_DEV_HOST, ["charts/installation/templates/applicationset.yaml"]),
            (ExecutionMode.THROWAWAY_HOST, ["docs/host-prerequisites.md"]),
        ]
        for expected_mode, paths in mode_paths:
            with self.subTest(mode=expected_mode.value):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = harness_cli.main(
                        [
                            "dry-run",
                            "--installation",
                            str(NORDWERK_INST),
                            "--pr",
                            "42",
                            "--paths",
                            *paths,
                            "--json",
                        ]
                    )
                self.assertEqual(rc, 0, buf.getvalue())
                report = json.loads(buf.getvalue())
                self.assertEqual(validate_report(report), [])
                self.assertEqual(report["overallStatus"], "PASS")
                self.assertEqual(report["executionMode"], expected_mode.value)
                self.assertEqual(report["preflight"]["status"], "PASS")
                self.assertEqual(report["matrix"]["streamCount"], 6)
                self.assertTrue(report["teardown"]["ok"])
                if expected_mode == ExecutionMode.EXCLUSIVE_DEV_HOST:
                    self.assertIsNotNone(report["lease"])
                    self.assertTrue(report["lease"]["acquired"])
                if expected_mode == ExecutionMode.THROWAWAY_HOST:
                    self.assertIsNotNone(report["throwawayDispatch"])
                    self.assertFalse(report["throwawayDispatch"]["executed"])

        # H3: CLI dry-run with NO paths/manifests MUST fail closed to throwaway_host (never isolated!).
        empty_buf = io.StringIO()
        with contextlib.redirect_stdout(empty_buf):
            rc_empty = harness_cli.main(
                [
                    "dry-run",
                    "--installation",
                    str(NORDWERK_INST),
                    "--pr",
                    "42",
                    "--json",
                ]
            )
        self.assertEqual(rc_empty, 0, empty_buf.getvalue())
        empty_report = json.loads(empty_buf.getvalue())
        self.assertEqual(empty_report["executionMode"], ExecutionMode.THROWAWAY_HOST.value)

        # M14: classify-diff --manifests without --installation/--pr exits non-zero.
        with tempfile.TemporaryDirectory() as tmpdir:
            mpath = Path(tmpdir) / "ns.yaml"
            mpath.write_text(yaml.safe_dump(_valid_pr_namespace(42)), encoding="utf-8")
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_bad = harness_cli.main(
                    ["classify-diff", "--paths", "charts/boundary/templates/namespace.yaml", "--manifests", str(mpath)]
                )
            self.assertEqual(rc_bad, 1)
            self.assertIn("--installation", err_buf.getvalue())

    def test_m12_preflight_live_parsing_and_fail_closed_zero_checks(self) -> None:
        # Valid live namespace-sandbox run passes.
        mock_runner, _ = PREFLIGHT_TESTS.make_mock_sandbox_runner()
        summary = harness_cli.run_ws0c_preflight(
            profile="namespace-sandbox",
            dry_run=False,
            namespace="sandbox-slot",
            command_runner=mock_runner,
        )
        self.assertEqual(summary.status, "PASS")
        self.assertEqual(summary.passed, 5)
        self.assertEqual(summary.failed, 0)

        # Broken preflight catalog aborts dry-run fail-closed before matrix rollout.
        broken_checks = yaml.safe_load(PREFLIGHT_CHECKS_PATH.read_text(encoding="utf-8"))
        broken_checks["checks"][0]["probe"]["verb"] = "delete"
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_path = Path(tmpdir) / "bad-preflight.yaml"
            bad_path.write_text(yaml.safe_dump(broken_checks), encoding="utf-8")
            rc, report = harness_cli.execute_dry_run(
                installation_doc=self.nordwerk,
                pr_number=42,
                changed_paths=["streams/sample-app.yaml"],
                preflight_checks_path=bad_path,
            )
            self.assertEqual(rc, 1)
            self.assertEqual(validate_report(report), [])
            self.assertEqual(report["overallStatus"], "FAIL")
            self.assertEqual(report["preflight"]["status"], "FAIL")
            self.assertEqual(report["matrix"]["streamCount"], 0)
            self.assertFalse(report["teardown"]["executed"])

    def test_cli_verify_teardown_exits_nonzero_on_planted_fault_snapshot(self) -> None:
        prefix = self.nordwerk["installation"]["labelPrefix"]
        with tempfile.TemporaryDirectory() as tmpdir:
            snap_clean = Path(tmpdir) / "clean.json"
            snap_clean.write_text(json.dumps({"resources": []}), encoding="utf-8")
            out_clean = io.StringIO()
            with contextlib.redirect_stdout(out_clean):
                rc_clean = harness_cli.main(
                    [
                        "verify-teardown",
                        "--installation",
                        str(NORDWERK_INST),
                        "--pr",
                        "42",
                        "--snapshot-json",
                        str(snap_clean),
                        "--json",
                    ]
                )
            self.assertEqual(rc_clean, 0)
            self.assertTrue(json.loads(out_clean.getvalue())["ok"])

            snap_leak = Path(tmpdir) / "leak.json"
            snap_leak.write_text(
                json.dumps(
                    {
                        "resources": [
                            {
                                "kind": "NodePool",
                                "name": "stream-pr42-high-data",
                                "scope": "cluster",
                                "labels": {f"{prefix}/stream": "pr42-high-data"},
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            out_leak = io.StringIO()
            with contextlib.redirect_stdout(out_leak):
                rc_leak = harness_cli.main(
                    [
                        "verify-teardown",
                        "--installation",
                        str(NORDWERK_INST),
                        "--pr",
                        "42",
                        "--snapshot-json",
                        str(snap_leak),
                        "--json",
                    ]
                )
            self.assertEqual(rc_leak, 1)
            parsed = json.loads(out_leak.getvalue())
            self.assertFalse(parsed["ok"])
            self.assertEqual(parsed["leakedObjects"][0]["ref"], "NodePool/stream-pr42-high-data")

    def test_ws2a_files_feature_headers_full_hygiene_and_w7_universality(self) -> None:
        ws2a_code_dirs = (REPO_ROOT / "harness" / "matrix", REPO_ROOT / "harness" / "runner")
        ws2a_py_files = [
            *sorted((REPO_ROOT / "harness" / "matrix").rglob("*.py")),
            *sorted((REPO_ROOT / "harness" / "runner").rglob("*.py")),
            Path(__file__).resolve(),
        ]
        self.assertGreaterEqual(len(ws2a_py_files), 8)
        for py_path in ws2a_py_files:
            first_line = py_path.read_text(encoding="utf-8").splitlines()[0]
            self.assertEqual(
                first_line,
                "# Feature: WS2a",
                f"{py_path.relative_to(REPO_ROOT)} must begin with '# Feature: WS2a'",
            )

        # Full hygiene + W7 universality scan on all harness/matrix and harness/runner files (M16).
        w7_hits: list[str] = []
        hygiene_hits: list[str] = []
        for directory in ws2a_code_dirs:
            for path in sorted(directory.rglob("*")):
                if not path.is_file() or "__pycache__" in path.parts:
                    continue
                text = path.read_text(encoding="utf-8")
                rel = str(path.relative_to(REPO_ROOT))
                hygiene_hits.extend(PREFLIGHT_TESTS.check_hygiene(text, rel))
                for line_no, line in enumerate(text.splitlines(), start=1):
                    match = CHECK_RULES.W7_FORBIDDEN_RE.search(line)
                    if match:
                        w7_hits.append(f"{rel}:{line_no}: forbidden name {match.group(0)!r}")
        self.assertEqual(w7_hits, [], "\n".join(w7_hits))
        self.assertEqual(hygiene_hits, [], "\n".join(hygiene_hits))

        # Check test_harness.py itself passes repo hygiene checks (no secrets/home paths/attribution).
        repo_hygiene = [
            f.format()
            for f in CHECK_RULES.check_hygiene(REPO_ROOT)
            if f.path.startswith("harness/")
        ]
        self.assertEqual(repo_hygiene, [], "\n".join(repo_hygiene))


if __name__ == "__main__":
    unittest.main()
