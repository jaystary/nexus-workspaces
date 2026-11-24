# Feature: WS2a
"""Offline unit, Helm render, concurrency, planted-fault teardown, and CLI tests for the WS2a cloud harness."""

from __future__ import annotations

import contextlib
import copy
from datetime import datetime, timedelta, timezone
import importlib.util
import io
import json
from pathlib import Path
import re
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
    load_report_schema,
    run_teardown,
    validate_report,
    verify_teardown,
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


def _load_check_rules() -> Any:
    spec = importlib.util.spec_from_file_location("nexus_check_rules_ws2a", CHECK_RULES_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["nexus_check_rules_ws2a"] = mod
    spec.loader.exec_module(mod)
    return mod


CHECK_RULES = _load_check_rules()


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

                    # Axis coverage assertions (SPEC.md §13).
                    streams_data = [f.declaration["stream"] for f in plan.streams]
                    self.assertEqual({s["access"] for s in streams_data}, {"gitops", "admin"})
                    self.assertEqual({s["pool"] for s in streams_data}, {"shared", "own"})
                    self.assertEqual({s["runtime"] for s in streams_data}, {"default", "sandboxed"})
                    self.assertEqual(
                        {s["dataClass"] for s in streams_data}, {exp_clearance, exp_elevated}
                    )
                    self.assertEqual({s["usesKernel"] for s in streams_data}, {True, False})
                    # All four (pool, runtime) combinations covered.
                    self.assertEqual(
                        {(s["pool"], s["runtime"]) for s in streams_data},
                        {
                            ("shared", "default"),
                            ("shared", "sandboxed"),
                            ("own", "default"),
                            ("own", "sandboxed"),
                        },
                    )

                    # Offers / reaches pair uses PR-scoped name, <= 63 chars, equal dataClass.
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

                    # Admin snapshot metadata + W9 dummy binding adapter / credential route metadata.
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

    def test_generated_matrix_renders_cleanly_with_helm_for_both_installations(self) -> None:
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
                        with self.subTest(
                            installation=label, pr=pr_number, stream=fixture.name
                        ):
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

            # Detached lifecycle transition also renders with replicas=0 and clusterRole=false.
            detached = transition_matrix_lifecycle(
                generate_matrix(self.nordwerk, 42), "detached"
            )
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

    def test_matrix_rejects_invalid_pr_numbers_overlong_names_tombstones_and_capacity(self) -> None:
        for bad_pr in (0, -1, True, False):
            with self.subTest(bad_pr=bad_pr):
                with self.assertRaises(ValueError):
                    generate_matrix(self.nordwerk, bad_pr)  # type: ignore[arg-type]

        # PR number so large that pr<N>-sandbox-own exceeds 35 chars must fail closed.
        with self.assertRaises(ValueError):
            build_pr_stream_name(10**25, "sandbox-own")

        # Tombstoned PR Stream name rejected (W2).
        with self.assertRaises(ValueError):
            generate_matrix(self.nordwerk, 42, tombstones={"pr42-core-offer"})

        # No dataClass strictly above hostedModelClearance rejected.
        no_elevated = copy.deepcopy(self.nordwerk)
        no_elevated["installation"]["hostedModelClearance"] = "streng-vertraulich"
        with self.assertRaises(ValueError):
            generate_matrix(no_elevated, 42)

        # Insufficient capacity for 6 Streams rejected.
        tiny_cap = copy.deepcopy(self.nordwerk)
        tiny_cap["installation"]["capacity"]["cpu"] = "4"
        with self.assertRaises(ValueError):
            generate_matrix(tiny_cap, 42)


class TestDiffClassifier(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.nordwerk = load_installation(NORDWERK_INST)

    def test_isolated_exclusive_and_throwaway_path_routing(self) -> None:
        iso = classify_diff(
            [
                "charts/boundary/templates/networkpolicies.yaml",
                "charts/vcluster-values/templates/values.yaml",
                "streams/sample-app.yaml",
                "harness/matrix/generator.py",
            ]
        )
        self.assertEqual(iso.mode, ExecutionMode.ISOLATED_DEV_HOST)
        self.assertFalse(iso.requires_lease)
        self.assertFalse(iso.requires_throwaway)

        for excl_path in (
            "charts/installation/templates/applicationset.yaml",
            "charts/installation/templates/host-appproject.yaml",
            "controller/crates/workspace-bootstrap/src/main.rs",
            "schemas/installation.schema.json",
            "installation.yaml",
            "tombstones.yaml",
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

    def test_mixed_diffs_select_highest_isolation_tier_and_drills_force_throwaway(self) -> None:
        mixed_excl = classify_diff(
            [
                "charts/boundary/templates/quotas.yaml",
                "controller/Cargo.toml",
            ]
        )
        self.assertEqual(mixed_excl.mode, ExecutionMode.EXCLUSIVE_DEV_HOST)

        mixed_ta = classify_diff(
            [
                "charts/boundary/templates/quotas.yaml",
                "charts/installation/templates/applicationset.yaml",
                "schemas/contracts/identity.schema.json",
            ]
        )
        self.assertEqual(mixed_ta.mode, ExecutionMode.THROWAWAY_HOST)

        outage = classify_diff(["charts/boundary/templates/quotas.yaml"], outage_drill=True)
        self.assertEqual(outage.mode, ExecutionMode.THROWAWAY_HOST)

        load = classify_diff(["charts/boundary/templates/quotas.yaml"], load_measurement=True)
        self.assertEqual(load.mode, ExecutionMode.THROWAWAY_HOST)

    def test_fail_closed_on_unknown_traversal_and_empty_diffs(self) -> None:
        for weird in (
            ["unclassified/new-component.yaml"],
            ["../outside-repo/secret.yaml"],
            ["/etc/passwd"],
            [],
        ):
            with self.subTest(paths=weird):
                res = classify_diff(weird)
                self.assertEqual(res.mode, ExecutionMode.THROWAWAY_HOST)

    def test_rendered_manifest_classification_escalates_even_on_boundary_path(self) -> None:
        pr_ns = {"kind": "Namespace", "metadata": {"name": "stream-pr42-core-offer"}}
        iso = classify_diff(
            ["charts/boundary/templates/namespace.yaml"],
            rendered_manifests=[pr_ns],
            pr_number=42,
            installation_doc=self.nordwerk,
        )
        self.assertEqual(iso.mode, ExecutionMode.ISOLATED_DEV_HOST)

        vap = {"kind": "ValidatingAdmissionPolicy", "metadata": {"name": "workspace-a1"}}
        excl = classify_diff(
            ["charts/boundary/templates/namespace.yaml"],
            rendered_manifests=[pr_ns, vap],
            pr_number=42,
            installation_doc=self.nordwerk,
        )
        self.assertEqual(excl.mode, ExecutionMode.EXCLUSIVE_DEV_HOST)

        crd = {"kind": "CustomResourceDefinition", "metadata": {"name": "nodepools.karpenter.sh"}}
        ta = classify_diff(
            ["charts/boundary/templates/namespace.yaml"],
            rendered_manifests=[pr_ns, crd],
            pr_number=42,
            installation_doc=self.nordwerk,
        )
        self.assertEqual(ta.mode, ExecutionMode.THROWAWAY_HOST)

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
    def test_two_concurrent_threads_serialize_on_workspace_dev_host_lease(self) -> None:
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
        # B must not have entered while A holds the Lease.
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

    def test_expired_lease_takeover_and_stale_holder_rejection(self) -> None:
        now = [datetime(2026, 11, 24, 12, 0, 0, tzinfo=timezone.utc)]
        backend = InMemoryLeaseBackend()

        lease_a = ExclusiveHostLease(
            backend,
            "holder-a",
            lease_duration_seconds=10,
            timeout_seconds=0.0,
            poll_interval_seconds=0.0,
            wait_for_pr_drain=False,
            clock=lambda: now[0],
            sleep=lambda _s: None,
        )
        rec_a = lease_a.acquire()
        self.assertFalse(rec_a.took_over_expired)

        lease_b = ExclusiveHostLease(
            backend,
            "holder-b",
            lease_duration_seconds=10,
            timeout_seconds=0.0,
            poll_interval_seconds=0.0,
            wait_for_pr_drain=False,
            clock=lambda: now[0],
            sleep=lambda _s: None,
        )
        # Before expiry, B is cleanly refused.
        now[0] += timedelta(seconds=5)
        with self.assertRaises(LeaseAcquisitionTimeoutError):
            lease_b.acquire()

        # After expiry, B takes over cleanly.
        now[0] += timedelta(seconds=6)
        rec_b = lease_b.acquire()
        self.assertTrue(rec_b.took_over_expired)
        self.assertEqual(rec_b.previous_holder, "holder-a")
        self.assertEqual(rec_b.lease_transitions, 1)

        # Stale holder A cannot renew or stomp on B's Lease.
        with self.assertRaises(LeaseLostError):
            lease_a.renew()
        with self.assertRaises(LeaseLostError):
            lease_a.release()

        lease_b.release()

    def test_exclusive_lease_waits_for_other_pr_namespaces_to_drain_and_releases_on_timeout(self) -> None:
        backend = InMemoryLeaseBackend(
            active_pr_namespaces=["stream-pr7-core-offer", "stream-pr42-core-offer"]
        )

        # Timeout while another PR namespace stays active MUST release the Lease cleanly.
        lease_timeout = ExclusiveHostLease(
            backend,
            "pr42-runner",
            lease_duration_seconds=30,
            timeout_seconds=0.05,
            poll_interval_seconds=0.01,
            wait_for_pr_drain=True,
            exclude_pr_prefix="stream-pr42-",
        )
        with self.assertRaises(LeaseDrainTimeoutError):
            lease_timeout.acquire()
        stored = backend.get_lease(DEFAULT_LEASE_NAMESPACE, DEFAULT_LEASE_NAME)
        self.assertIsNotNone(stored)
        assert stored is not None
        self.assertTrue(stored.is_free(), "Lease must be released after drain timeout")

        # Now simulate pr7 draining asynchronously while pr42 waits.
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

    def test_kubectl_lease_backend_microtime_cas_and_error_mapping(self) -> None:
        recorded: list[tuple[list[str], str | None]] = []

        def fake_runner(argv: Sequence[str], stdin_data: str | None) -> SubprocessResult:
            recorded.append((list(argv), stdin_data))
            if "get" in argv and "lease.coordination.k8s.io" in argv:
                return SubprocessResult(1, "", 'Error from server (NotFound): leases "x" not found')
            if "create" in argv:
                body = json.loads(stdin_data or "{}")
                body["metadata"]["resourceVersion"] = "101"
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
        with self.assertRaises(LeaseConflictError):
            kb.replace_lease(created)
        with self.assertRaises(LeaseBackendError):
            kb.list_active_pr_namespaces()


class TestTeardownAndLeakDetection(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.nordwerk = load_installation(NORDWERK_INST)
        cls.suedlicht = load_installation(SUEDLICHT_INST)

    def test_clean_teardown_lifecycle_and_pr_prefix_isolation(self) -> None:
        for label, inst_doc in (("nordwerk", self.nordwerk), ("suedlicht", self.suedlicht)):
            with self.subTest(installation=label):
                plan = generate_matrix(inst_doc, 4)
                backend = InMemoryTeardownBackend(auto_prune_on_detach=True)
                backend.seed_matrix_resources(plan, inst_doc)
                # Also plant an unrelated PR #42 namespace to verify PR #4 never collides with PR #42!
                backend.plant_object(
                    ClusterResource(
                        kind="Namespace",
                        name="stream-pr42-core-offer",
                        scope="cluster",
                        labels={f"{inst_doc['installation']['labelPrefix']}/stream": "pr42-core-offer"},
                    )
                )

                audit = run_teardown(plan, inst_doc, backend, prune_timeout_seconds=1.0)
                self.assertTrue(audit.ok, audit.to_dict())
                self.assertEqual(audit.leaked_objects, ())
                self.assertEqual(
                    audit.stages_completed,
                    (
                        "transition_detached",
                        "verify_detached_prune",
                        "apply_deletion_approval",
                        "delete_namespaces_and_storage",
                        "verify_post_teardown_leaks",
                    ),
                )
                # Kernel streams transitioned through draining -> detached (W34).
                for fixture in plan.streams:
                    hist = backend.lifecycle_history[fixture.name]
                    if fixture.declaration["stream"]["usesKernel"]:
                        self.assertEqual(hist, ["draining", "detached"])
                    else:
                        self.assertEqual(hist, ["detached"])
                # PR #42 namespace survived PR #4 teardown untouched.
                remaining_ns = [r.name for r in backend.list_resources("Namespace", "cluster")]
                self.assertEqual(remaining_ns, ["stream-pr42-core-offer"])

    def test_planted_fault_leaked_objects_make_verify_teardown_fail(self) -> None:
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
                "leaked-clusterrole",
                ClusterResource(
                    kind="ClusterRole",
                    name="vc-pr42-sandbox-own-syncer",
                    scope="cluster",
                ),
            ),
        ]

        for case_name, leaked_obj in planted_faults:
            with self.subTest(fault=case_name):
                backend = InMemoryTeardownBackend(auto_prune_on_detach=True)
                backend.seed_matrix_resources(plan, self.nordwerk)
                clean_audit = run_teardown(plan, self.nordwerk, backend, prune_timeout_seconds=1.0)
                self.assertTrue(clean_audit.ok)

                # Plant the fault after teardown and confirm verify_teardown fails with exact ref.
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
        # Make NodePool sticky so it fails to prune during detached stage.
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
            prune_timeout_seconds=0.05,
            poll_interval_seconds=0.01,
        )
        self.assertFalse(audit.ok)
        self.assertEqual(audit.stages_completed, ("transition_detached",))
        self.assertEqual([o.ref for o in audit.leaked_objects], [sticky_np.ref])
        # Namespace must NOT have deletion-approved label or be deleted (W36 / W37 / A6).
        ns_labels = backend.namespace_labels["stream-pr42-high-data"]
        self.assertNotIn(f"{prefix}/deletion-approved", ns_labels)
        remaining_ns = {r.name for r in backend.list_resources("Namespace", "cluster")}
        self.assertIn("stream-pr42-high-data", remaining_ns)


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

    def test_cli_dry_run_all_three_modes_emit_schema_valid_reports(self) -> None:
        mode_paths = [
            (ExecutionMode.ISOLATED_DEV_HOST, ["charts/boundary/templates/namespace.yaml"]),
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

    def test_dry_run_aborts_fail_closed_when_ws0c_preflight_fails(self) -> None:
        broken_checks = yaml.safe_load(PREFLIGHT_CHECKS_PATH.read_text(encoding="utf-8"))
        broken_checks["checks"][0]["probe"]["verb"] = "delete"

        with tempfile.TemporaryDirectory() as tmpdir:
            bad_path = Path(tmpdir) / "bad-preflight.yaml"
            bad_path.write_text(yaml.safe_dump(broken_checks), encoding="utf-8")
            rc, report = harness_cli.execute_dry_run(
                installation_doc=self.nordwerk,
                pr_number=42,
                changed_paths=["charts/boundary/templates/namespace.yaml"],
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

    def test_ws2a_files_feature_headers_and_w7_universality(self) -> None:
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

        # W7 universality: zero hardcoded installation/Factory/Stream names in harness/matrix or harness/runner.
        w7_hits: list[str] = []
        for directory in ws2a_code_dirs:
            for path in sorted(directory.rglob("*")):
                if not path.is_file() or "__pycache__" in path.parts:
                    continue
                text = path.read_text(encoding="utf-8")
                for line_no, line in enumerate(text.splitlines(), start=1):
                    match = CHECK_RULES.W7_FORBIDDEN_RE.search(line)
                    if match:
                        w7_hits.append(
                            f"{path.relative_to(REPO_ROOT)}:{line_no}: forbidden name {match.group(0)!r}"
                        )
        self.assertEqual(w7_hits, [], "\n".join(w7_hits))


if __name__ == "__main__":
    unittest.main()
