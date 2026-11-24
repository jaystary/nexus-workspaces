# Feature: WS10a
"""Offline positive, universality (W7), CLI safety-gate, and planted-fault tests for WS10a."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, Sequence
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.matrix import generate_matrix, load_installation  # noqa: E402
from harness.probes.full import (  # noqa: E402
    ARGOCD_CASCADING_FINALIZER,
    AwsCliCloudTeardownBackend,
    CloudResource,
    DEFAULT_CLUSTER_TAG_KEY,
    FULL_PROBE_FACT_IDS,
    FULL_PROBE_H_REQUIREMENTS,
    LiveOutageDrillBackend,
    MockCloudTeardownBackend,
    MockOutageDrillBackend,
    MockProbeBackend,
    REDACTED_ACCOUNT_PLACEHOLDER,
    SubprocessOutput,
    U16_SENTINEL_OBJECTS,
    ZENTRALE_SERVICE_ROLES,
    ZentraleServiceTarget,
    _write_sanitized_json,
    audit_throwaway_teardown,
    default_mock_retained_ids,
    detect_unredacted_aws_account_ids,
    is_throwaway_cluster_name,
    load_zentrale_targets_file,
    main as full_probe_cli_main,
    probe_u12_oidc_recovery_without_cp_restart,
    probe_u15_sandboxed_kata_microvm,
    probe_u16_snapshot_restore_cross_zone,
    probe_u17_application_removal_preserves_resources,
    probe_u18_ring_upgrade_minor_versions,
    redact_aws_account_ids,
    resolve_zentrale_targets,
    run_full_throwaway_probe,
    run_zentrale_outage_drill,
    validate_sanitized_output,
)
from harness.runner import validate_report  # noqa: E402

FIXTURES_DIR = REPO_ROOT / "fixtures"
NORDWERK_INST = FIXTURES_DIR / "nordwerk" / "installation.yaml"
SUEDLICHT_INST = FIXTURES_DIR / "suedlicht" / "installation.yaml"
FULL_PROBE_PKG_DIR = REPO_ROOT / "harness" / "probes" / "full"

# Dynamically assembled synthetic 12-digit test identifier (never stored literally in tracked source).
_SYNTHETIC_ACCT = "".join(("1234", "5678", "9012"))


def _synthetic_arn(service: str, resource: str) -> str:
    return f"arn:aws:{service}:eu-central-1:{_SYNTHETIC_ACCT}:{resource}"


def _synthetic_ecr() -> str:
    return f"{_SYNTHETIC_ACCT}.dkr.ecr.eu-central-1.amazonaws.com/mirror/app"


def _forbid_subprocess(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError(f"unexpected real subprocess call in offline test: {args!r}")


class TestFullProbeDryRunAndUniversality(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.nordwerk = load_installation(NORDWERK_INST)
        cls.suedlicht = load_installation(SUEDLICHT_INST)

    def test_dry_run_cli_passes_both_disjoint_installations_with_zero_subprocesses(self) -> None:
        cases = (
            ("nordwerk", NORDWERK_INST, "nordwerk-eu", 23),
            ("suedlicht", SUEDLICHT_INST, "suedlicht-ap", 77),
        )
        for label, inst_path, expected_name, pr_num in cases:
            with self.subTest(installation=label):
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_dir = Path(tmp)
                    report_path = tmp_dir / "report.json"
                    transcript_path = tmp_dir / "transcript.json"
                    audit_path = tmp_dir / "teardown-audit.json"

                    out_buf = io.StringIO()
                    err_buf = io.StringIO()
                    with (
                        mock.patch("subprocess.run", side_effect=_forbid_subprocess),
                        contextlib.redirect_stdout(out_buf),
                        contextlib.redirect_stderr(err_buf),
                    ):
                        rc = full_probe_cli_main(
                            [
                                "--dry-run",
                                "--installation",
                                str(inst_path),
                                "--pr",
                                str(pr_num),
                                "--output-json",
                                str(report_path),
                                "--transcript-json",
                                str(transcript_path),
                                "--teardown-audit-json",
                                str(audit_path),
                            ]
                        )

                    self.assertEqual(rc, 0, msg=f"stderr={err_buf.getvalue()}\nstdout={out_buf.getvalue()}")
                    self.assertTrue(report_path.is_file())
                    self.assertTrue(transcript_path.is_file())
                    self.assertTrue(audit_path.is_file())

                    report_text = report_path.read_text(encoding="utf-8")
                    report = json.loads(report_text)
                    self.assertEqual(validate_report(report), [])
                    self.assertEqual(detect_unredacted_aws_account_ids(report_text), [])
                    self.assertEqual(report["overallStatus"], "PASS")
                    self.assertEqual(report["installationName"], expected_name)
                    self.assertEqual(report["executionMode"], "throwaway_host")
                    self.assertTrue(report["dryRun"])
                    self.assertEqual(report["matrix"]["streamCount"], 6)
                    self.assertTrue(report["teardown"]["ok"])
                    self.assertEqual(report["teardown"]["leakedCount"], 0)
                    self.assertFalse(report["throwawayDispatch"]["executed"])

                    req_map = {r["id"]: r for r in report["requirements"]}
                    for req_id in FULL_PROBE_H_REQUIREMENTS:
                        self.assertIn(req_id, req_map, msg=f"missing H requirement {req_id}")
                        self.assertEqual(req_map[req_id]["status"], "PASS")
                    # M2: dry-run mock simulation wording must explicitly state unverified mock.
                    self.assertIn("mock simulation", req_map["W4"]["detail"])
                    self.assertIn("unverified", req_map["W4"]["detail"])

                    fact_map = {f["id"]: f for f in report["facts"]}
                    for fact_id in FULL_PROBE_FACT_IDS:
                        self.assertIn(fact_id, fact_map, msg=f"missing fact {fact_id}")
                        self.assertEqual(fact_map[fact_id]["status"], "PASS")

                    transcript = json.loads(transcript_path.read_text(encoding="utf-8"))
                    self.assertTrue(transcript["ok"])
                    self.assertTrue(transcript["restorationComplete"])
                    self.assertEqual(
                        {t["serviceRole"] for t in transcript["targets"]},
                        set(ZENTRALE_SERVICE_ROLES),
                    )
                    self.assertEqual(len(transcript["workloadChecks"]), 6)
                    self.assertTrue(transcript["prMergeCheck"]["ok"])
                    self.assertFalse(transcript["prMergeCheck"]["merged"])

                    audit = json.loads(audit_path.read_text(encoding="utf-8"))
                    self.assertTrue(audit["ok"])
                    self.assertEqual(audit["leakedCount"], 0)
                    self.assertEqual(audit["retainedCount"], 2)

    def test_package_files_obey_feature_id_and_w7_universality(self) -> None:
        w7_re = re.compile(
            r"(?<![a-z0-9])(?:nordwerk|suedlicht|lagerplanung|bau-eu-central-1|unternehmen|pilot)(?![a-z0-9])",
            re.IGNORECASE,
        )
        py_files = sorted(FULL_PROBE_PKG_DIR.glob("*.py"))
        self.assertEqual(
            {p.name for p in py_files},
            {"__init__.py", "probes.py", "outage_drill.py", "teardown_audit.py", "cli.py"},
        )
        for path in py_files:
            text = path.read_text(encoding="utf-8")
            self.assertIn("# Feature: WS10a", text, msg=f"{path.name} missing # Feature: WS10a")
            self.assertIsNone(
                w7_re.search(text),
                msg=f"{path.name} must not hardcode installation/Factory/Stream names (W7)",
            )


class TestIndividualFactProbesAndPlantedFaults(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.nordwerk = load_installation(NORDWERK_INST)
        cls.suedlicht = load_installation(SUEDLICHT_INST)
        cls.plan_nw = generate_matrix(cls.nordwerk, 23)
        cls.plan_sl = generate_matrix(cls.suedlicht, 24)

    # --- U12 ---
    def test_u12_pass_both_installations(self) -> None:
        for plan, inst in ((self.plan_nw, self.nordwerk), (self.plan_sl, self.suedlicht)):
            backend = MockProbeBackend()
            res = probe_u12_oidc_recovery_without_cp_restart(plan, inst, backend)
            self.assertTrue(res.ok, msg=res.detail)
            self.assertEqual(res.fact_id, "U12")
            self.assertEqual(res.to_evidence_entry().status, "PASS")

    def test_u12_planted_faults_fail_closed_and_restore_identity(self) -> None:
        fault_cases = (
            ("requires_manual_restart", MockProbeBackend(u12_requires_manual_restart=True), "without manual CP restart"),
            ("cp_restarted", MockProbeBackend(u12_force_cp_restart=True), "UID changed"),
            ("wrong_audience", MockProbeBackend(u12_wrong_audience="shared-aud"), "audience mismatch"),
            ("cp_predates_outage", MockProbeBackend(u12_cp_predates_outage=True), "predates identity outage"),
            ("login_while_down", MockProbeBackend(u12_accept_login_while_identity_down=True), "unexpectedly succeeded"),
            ("cp_not_ready", MockProbeBackend(u12_cp_ready_during_outage=False), "failed to reach Ready"),
        )
        identity_target = next(
            t for t in resolve_zentrale_targets(self.nordwerk) if t.service_role == "identity"
        )
        for name, backend, expected_msg in fault_cases:
            with self.subTest(case=name):
                res = probe_u12_oidc_recovery_without_cp_restart(self.plan_nw, self.nordwerk, backend)
                self.assertFalse(res.ok)
                self.assertIn(expected_msg, res.detail)
                # Identity service MUST always be restored in finally even on mid-probe failure.
                self.assertEqual(backend.get_identity_replicas(identity_target), (2, 2))

    # --- U15 ---
    def test_u15_pass_both_installations(self) -> None:
        for plan, inst, expected_rt in (
            (self.plan_nw, self.nordwerk, "kata"),
            (self.plan_sl, self.suedlicht, "gvisor"),
        ):
            backend = MockProbeBackend()
            res = probe_u15_sandboxed_kata_microvm(plan, inst, backend)
            self.assertTrue(res.ok, msg=res.detail)
            self.assertEqual(res.evidence["expectedRuntimeClass"], expected_rt)
            self.assertEqual(res.evidence["pools"]["own"]["idleOwnNodes"], 0)

    def test_u15_planted_faults_fail_closed(self) -> None:
        fault_cases = (
            ("shared_runc", MockProbeBackend(u15_override_runtime_by_pool={"shared": "runc"}), "runtimeClassName"),
            ("own_none", MockProbeBackend(u15_override_runtime_by_pool={"own": None}), "runtimeClassName"),
            ("non_virt_node", MockProbeBackend(u15_virtualization_capable=False), "non-virtualization-capable"),
            ("same_kernel", MockProbeBackend(u15_same_kernel_as_host=True), "kernel/runtime separation"),
            ("wrong_node_class", MockProbeBackend(u15_override_own_node_class="nw-ec2-default"), "sandboxedNodeClass"),
            ("no_scale_to_zero", MockProbeBackend(u15_idle_own_nodes=1), "scale-to-zero"),
            ("missing_rc", MockProbeBackend(u15_runtime_class_exists=False), "RuntimeClass"),
        )
        for name, backend, expected_msg in fault_cases:
            with self.subTest(case=name):
                res = probe_u15_sandboxed_kata_microvm(self.plan_nw, self.nordwerk, backend)
                self.assertFalse(res.ok)
                self.assertIn(expected_msg, res.detail)

    # --- U16 ---
    def test_u16_pass_both_installations(self) -> None:
        for plan, inst in ((self.plan_nw, self.nordwerk), (self.plan_sl, self.suedlicht)):
            backend = MockProbeBackend()
            res = probe_u16_snapshot_restore_cross_zone(plan, inst, backend)
            self.assertTrue(res.ok, msg=res.detail)
            self.assertEqual(res.evidence["missingSentinels"], [])
            self.assertNotEqual(res.evidence["sourceZone"], res.evidence["targetZone"])

    def test_u16_planted_faults_fail_closed(self) -> None:
        fault_cases = (
            ("cp_not_stopped", MockProbeBackend(u16_cp_replicas_at_snapshot=1), "cp_replicas=1"),
            ("wrong_vsc", MockProbeBackend(u16_override_vsc="wrong-vsc"), "VolumeSnapshotClass"),
            ("missing_sentinel", MockProbeBackend(u16_missing_sentinels=(U16_SENTINEL_OBJECTS[0],)), "missing sentinel"),
            ("checksum_mismatch", MockProbeBackend(u16_corrupt_checksum=True), "checksum mismatch"),
            ("same_zone_cluster", MockProbeBackend(u16_same_zone_and_cluster=True), "second availability zone"),
            ("sqlite_corrupt", MockProbeBackend(u16_sqlite_corrupt=True), "SQLite integrity"),
        )
        for name, backend, expected_msg in fault_cases:
            with self.subTest(case=name):
                res = probe_u16_snapshot_restore_cross_zone(self.plan_nw, self.nordwerk, backend)
                self.assertFalse(res.ok)
                self.assertIn(expected_msg, res.detail)

    # --- U17 ---
    def test_u17_pass_both_installations(self) -> None:
        for plan, inst in ((self.plan_nw, self.nordwerk), (self.plan_sl, self.suedlicht)):
            backend = MockProbeBackend()
            res = probe_u17_application_removal_preserves_resources(plan, inst, backend)
            self.assertTrue(res.ok, msg=res.detail)
            self.assertTrue(backend.u17_delete_called)
            self.assertEqual(res.evidence["deletedObjects"], [])

    def test_u17_precondition_failure_aborts_before_delete(self) -> None:
        # H5: cascading finalizer or PreserveResourcesOnDeletion=false MUST abort BEFORE deleting App!
        for case, backend, expected_msg in (
            ("cascading_finalizer", MockProbeBackend(u17_has_cascading_finalizer=True), ARGOCD_CASCADING_FINALIZER),
            ("preserve_false", MockProbeBackend(u17_preserve_resources=False), "PreserveResourcesOnDeletion=true"),
        ):
            with self.subTest(case=case):
                res = probe_u17_application_removal_preserves_resources(self.plan_nw, self.nordwerk, backend)
                self.assertFalse(res.ok)
                self.assertIn(expected_msg, res.detail)
                self.assertFalse(backend.u17_delete_called)
                self.assertFalse(res.evidence["deleteAttempted"])

    def test_u17_planted_fault_deleting_pvc_namespace_or_sentinel_fails(self) -> None:
        fault_cases = (
            ("deletes_pvc", MockProbeBackend(u17_delete_pvc_on_app_removal=True), "PersistentVolumeClaim"),
            ("deletes_ns", MockProbeBackend(u17_delete_namespace_on_app_removal=True), "Namespace"),
            ("deletes_vcm", MockProbeBackend(u17_delete_virtual_cm_on_app_removal=True), "VirtualConfigMap"),
        )
        for name, backend, expected_msg in fault_cases:
            with self.subTest(case=name):
                res = probe_u17_application_removal_preserves_resources(self.plan_nw, self.nordwerk, backend)
                self.assertFalse(res.ok)
                self.assertIn(expected_msg, res.detail)

    # --- U18 ---
    def test_u18_pass_admitted_minor_upgrade_from_pins(self) -> None:
        backend = MockProbeBackend(u18_host_minor="1.36")
        res = probe_u18_ring_upgrade_minor_versions(self.plan_nw, self.nordwerk, backend)
        self.assertTrue(res.ok, msg=res.detail)
        self.assertEqual(res.evidence["fromMinor"], "1.35")
        self.assertEqual(res.evidence["toMinor"], "1.36")

    def test_u18_planted_faults_fail_closed(self) -> None:
        cases = (
            ("lower_post_version", MockProbeBackend(u18_override_post_version="1.34.13"), None, None, "lowered"),
            ("wrong_target_version", MockProbeBackend(u18_override_post_version="1.35.11"), None, None, "!= target"),
            ("explicit_downgrade", MockProbeBackend(), "1.36", "1.35", "downgrade refused"),
            ("unadmitted_134", MockProbeBackend(), "1.34", "1.35", "not admitted"),
            ("unhealthy_cp", MockProbeBackend(u18_post_ready=False), None, None, "readiness health"),
            ("sqlite_corrupt", MockProbeBackend(u18_sqlite_integrity_ok=False), None, None, "SQLite"),
            ("data_loss", MockProbeBackend(u18_corrupt_post_checksum=True), None, None, "data loss"),
        )
        for label, backend, fm, tm, expected_msg in cases:
            with self.subTest(case=label):
                res = probe_u18_ring_upgrade_minor_versions(
                    self.plan_nw, self.nordwerk, backend, from_minor=fm, to_minor=tm
                )
                self.assertFalse(res.ok)
                self.assertIn(expected_msg, res.detail)


class TestW41ZentraleOutageDrill(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.nordwerk = load_installation(NORDWERK_INST)
        cls.suedlicht = load_installation(SUEDLICHT_INST)
        cls.plan_nw = generate_matrix(cls.nordwerk, 23)
        cls.plan_sl = generate_matrix(cls.suedlicht, 24)

    def test_w41_pass_both_installations_scales_all_four_roles_and_multi_delivery_components(self) -> None:
        for plan, inst in ((self.plan_nw, self.nordwerk), (self.plan_sl, self.suedlicht)):
            backend = MockOutageDrillBackend()
            tx = run_zentrale_outage_drill(plan, inst, backend)
            self.assertTrue(tx.ok, msg=tx.errors)
            self.assertTrue(tx.restoration_complete)
            self.assertEqual(tx.restored_replicas, tx.pre_outage_replicas)
            delivery_targets = [t for t in tx.targets if t.service_role == "delivery"]
            self.assertGreaterEqual(len(delivery_targets), 3)
            scaled_zero = {role for role, rep in backend.scale_history if rep == 0}
            scaled_up = {role for role, rep in backend.scale_history if rep > 0}
            self.assertEqual(scaled_zero, set(ZENTRALE_SERVICE_ROLES))
            self.assertEqual(scaled_up, set(ZENTRALE_SERVICE_ROLES))
            self.assertEqual(tx.to_evidence_entry().status, "PASS")

    def test_w41_planted_faults_fail_with_specific_errors_and_restore_all_services(self) -> None:
        fault_cases = (
            ("kernel_mtls_down", MockOutageDrillBackend(fail_kernel_mtls=True), "kernelMtls=False"),
            ("spiffe_api_down", MockOutageDrillBackend(fail_spiffe_api=True), "svid=False"),
            ("zentrale_dep_called", MockOutageDrillBackend(zentrale_dependency_called=True), "zentraleDep=True"),
            ("workload_drops_traffic", MockOutageDrillBackend(fail_workload_stream="core-offer"), "serving=False"),
            ("workload_restarts", MockOutageDrillBackend(workload_restart_delta_stream="edge-reach"), "restartDelta=1"),
            ("pod_replaced_same_restarts", MockOutageDrillBackend(replace_pod_uid_stream="core-offer"), "disappeared/replaced"),
            ("object_drift", MockOutageDrillBackend(mutate_object_rv=True), "object drift detected"),
            ("pr_merges_open", MockOutageDrillBackend(allow_pr_merge_during_outage=True), "W35 fail-closed violation"),
            ("scale_down_stuck", MockOutageDrillBackend(fail_scale_down_role="git"), "still has ready=1"),
            ("recovery_gitops_fail", MockOutageDrillBackend(fail_recovery_gitops=True), "gitopsSync=False"),
            ("recovery_oidc_fail", MockOutageDrillBackend(fail_recovery_oidc=True), "oidcLogin=False"),
            ("recovery_oci_fail", MockOutageDrillBackend(fail_recovery_oci=True), "ociPull=False"),
        )
        for case, backend, expected_err in fault_cases:
            with self.subTest(case=case):
                tx = run_zentrale_outage_drill(self.plan_nw, self.nordwerk, backend)
                self.assertFalse(tx.ok)
                self.assertTrue(tx.restoration_complete, msg=f"{case} must still restore Zentrale")
                self.assertEqual(tx.restored_replicas, tx.pre_outage_replicas)
                self.assertTrue(
                    any(expected_err in err for err in tx.errors),
                    msg=f"{case}: expected {expected_err!r} in {tx.errors!r}",
                )
                self.assertEqual(tx.to_evidence_entry().status, "FAIL")

    def test_w41_pre_outage_unhealthy_service_and_empty_baseline_fail_before_scaling(self) -> None:
        # 1. Pre-outage unhealthy service -> FAIL without scaling anything.
        unhealthy = MockOutageDrillBackend(initial_replicas={"identity": 0, "git": 1, "delivery": 1, "registry": 1})
        tx1 = run_zentrale_outage_drill(self.plan_nw, self.nordwerk, unhealthy)
        self.assertFalse(tx1.ok)
        self.assertEqual(unhealthy.scale_history, [])
        self.assertTrue(any("not healthy pre-outage" in e for e in tx1.errors))

        # 2. Empty baseline rendered objects -> FAIL without scaling anything.
        empty_base = MockOutageDrillBackend(empty_baseline_objects=True)
        tx2 = run_zentrale_outage_drill(self.plan_nw, self.nordwerk, empty_base)
        self.assertFalse(tx2.ok)
        self.assertEqual(empty_base.scale_history, [])
        self.assertTrue(any("baseline rendered object inventory was empty" in e for e in tx2.errors))

    def test_w41_mid_scale_down_exception_still_restores_touched_target_in_finally(self) -> None:
        # M6: even if scale_workload raises on 'delivery' after applying patch, finally restores it!
        backend = MockOutageDrillBackend(
            initial_replicas={"identity": 2, "git": 1, "delivery": 2, "registry": 1},
            raise_on_scale_down_role="delivery",
        )
        tx = run_zentrale_outage_drill(self.plan_nw, self.nordwerk, backend)
        self.assertFalse(tx.ok)
        self.assertTrue(tx.restoration_complete)
        self.assertEqual(tx.restored_replicas, tx.pre_outage_replicas)
        self.assertTrue(any("scale-down timeout" in e for e in tx.errors))
        for target in tx.targets:
            self.assertEqual(
                backend.get_workload_replicas(target),
                (tx.pre_outage_replicas[target.ref], tx.pre_outage_replicas[target.ref]),
            )

    def test_w41_planted_fault_service_fails_to_restore_fails(self) -> None:
        backend = MockOutageDrillBackend(fail_restore_service="registry")
        tx = run_zentrale_outage_drill(self.plan_nw, self.nordwerk, backend)
        self.assertFalse(tx.ok)
        self.assertFalse(tx.restoration_complete)
        reg_target = next(t for t in tx.targets if t.service_role == "registry")
        self.assertEqual(tx.restored_replicas[reg_target.ref], 0)
        self.assertTrue(any("failed to restore" in e for e in tx.errors))

    def test_w41_try_finally_restores_all_targets_on_mid_drill_exception(self) -> None:
        backend = MockOutageDrillBackend(
            initial_replicas={"identity": 3, "git": 1, "delivery": 2, "registry": 2},
            raise_mid_drill_error=True,
        )
        tx = run_zentrale_outage_drill(self.plan_nw, self.nordwerk, backend)
        self.assertFalse(tx.ok)
        self.assertTrue(tx.restoration_complete)
        self.assertEqual(tx.restored_replicas, tx.pre_outage_replicas)
        self.assertTrue(any("injected mid-drill workload probe exception" in e for e in tx.errors))
        for target in tx.targets:
            spec_rep, ready_rep = backend.get_workload_replicas(target)
            self.assertEqual(spec_rep, tx.pre_outage_replicas[target.ref])
            self.assertEqual(ready_rep, tx.pre_outage_replicas[target.ref])

    def test_live_outage_backend_fails_closed_instead_of_fabricating_pass(self) -> None:
        # B1: LiveOutageDrillBackend must NEVER return fake PASS on unimplemented live probes.
        live = LiveOutageDrillBackend()
        with self.assertRaises(NotImplementedError):
            live.probe_stream_workloads(self.plan_nw, self.nordwerk, phase="during_outage")
        with self.assertRaises(NotImplementedError):
            live.probe_spiffe_and_kernel_k2(self.plan_nw, self.nordwerk)
        with self.assertRaises(NotImplementedError):
            live.attempt_declaration_pr_merge(self.plan_nw, self.nordwerk)
        with self.assertRaises(NotImplementedError):
            live.verify_post_outage_recovery(self.plan_nw, self.nordwerk)


class TestZeroLeakTeardownAuditor(unittest.TestCase):
    def test_clean_audit_permits_declared_retained_ids_ignores_terminated_and_kube_system(self) -> None:
        cluster = "ws-throwaway-pr23"
        backend = MockCloudTeardownBackend(cluster_name=cluster)
        tags = {DEFAULT_CLUSTER_TAG_KEY: cluster}
        backend.plant_cloud_resource(
            CloudResource(kind="ec2_instance", resource_id="i-term01", state="terminated", tags=tags)
        )
        backend.plant_cloud_resource(
            CloudResource(kind="nat_gateway", resource_id="nat-del01", state="deleted", tags=tags)
        )
        # H2: kube-system carrying the cluster marker label MUST NOT be falsely flagged as a leak.
        backend.plant_cloud_resource(
            CloudResource(kind="Namespace", resource_id="kube-system", name="kube-system", tags=tags)
        )
        # Unrelated cluster resource must be ignored by strict cluster-tag scoping.
        backend.plant_cloud_resource(
            CloudResource(
                kind="ec2_instance",
                resource_id="i-other01",
                state="running",
                tags={DEFAULT_CLUSTER_TAG_KEY: "ws-throwaway-other"},
            )
        )

        res = audit_throwaway_teardown(
            backend,
            cluster_name=cluster,
            pr_number=23,
            allowed_retained_ids=default_mock_retained_ids(cluster),
        )
        self.assertTrue(res.ok, msg=res.to_dict())
        self.assertEqual(res.leaked_count, 0)
        self.assertEqual(len(res.retained_resources), 2)
        self.assertEqual(validate_sanitized_output(res.to_dict()), [])

    def test_undeclared_s3_bucket_or_kms_key_fails_closed_as_leak(self) -> None:
        # H4: Retained allow-list checks exact resource identity, NOT just type!
        cluster = "ws-throwaway-pr23"
        backend = MockCloudTeardownBackend(cluster_name=cluster)
        backend.plant_retained(
            CloudResource(
                kind="iac_state_bucket",
                resource_id="s3://leaked-app-bucket-pr23",
                name="leaked-app-bucket-pr23",
                tags={DEFAULT_CLUSTER_TAG_KEY: cluster},
            )
        )
        audit = audit_throwaway_teardown(
            backend,
            cluster_name=cluster,
            pr_number=23,
            allowed_retained_ids=default_mock_retained_ids(cluster),
        )
        self.assertFalse(audit.ok)
        self.assertEqual(audit.leaked_count, 1)
        self.assertEqual(audit.leaked_resources[0].resource_id, "s3://leaked-app-bucket-pr23")

    def test_planted_cloud_k8s_leaks_and_scan_error_all_fail_closed(self) -> None:
        cluster = "ws-throwaway-pr23"
        tags = {DEFAULT_CLUSTER_TAG_KEY: cluster}
        allowed = default_mock_retained_ids(cluster)
        planted_cases = (
            ("leaked_ec2", CloudResource(kind="ec2_instance", resource_id="i-leak001", state="running", tags=tags)),
            ("leaked_ebs", CloudResource(kind="ebs_volume", resource_id="vol-leak001", state="available", tags=tags)),
            ("leaked_eni", CloudResource(kind="eni", resource_id="eni-leak001", state="available", tags=tags)),
            ("leaked_lb", CloudResource(kind="load_balancer", resource_id="lb-leak001", state="active", tags=tags)),
            ("leaked_nat", CloudResource(kind="nat_gateway", resource_id="nat-leak001", state="available", tags=tags)),
            ("leaked_secret", CloudResource(kind="secret", resource_id="sec-leak001", state="active", tags=tags)),
            (
                "leaked_pvc",
                CloudResource(
                    kind="PersistentVolumeClaim",
                    resource_id="stream-pr23-core-offer/data-vc-pr23-core-offer-0",
                    name="data-vc-pr23-core-offer-0",
                    namespace="stream-pr23-core-offer",
                    tags=tags,
                ),
            ),
            (
                "leaked_namespace",
                CloudResource(
                    kind="Namespace",
                    resource_id="stream-pr23-core-offer",
                    name="stream-pr23-core-offer",
                    tags=tags,
                ),
            ),
        )
        for label, leaked_res in planted_cases:
            with self.subTest(case=label):
                backend = MockCloudTeardownBackend(cluster_name=cluster)
                backend.plant_cloud_resource(leaked_res)
                audit = audit_throwaway_teardown(
                    backend, cluster_name=cluster, pr_number=23, allowed_retained_ids=allowed
                )
                self.assertFalse(audit.ok)
                self.assertEqual(audit.leaked_count, 1)
                runner_td = audit.to_runner_teardown_result(pr_number=23)
                self.assertFalse(runner_td.ok)
                self.assertEqual(len(runner_td.leaked_objects), 1)

        # Scan error planted -> FAIL CLOSED (M10).
        err_backend = MockCloudTeardownBackend(cluster_name=cluster)
        err_backend.plant_scan_error("eni", "simulated DescribeNetworkInterfaces timeout")
        err_audit = audit_throwaway_teardown(
            err_backend, cluster_name=cluster, pr_number=23, allowed_retained_ids=allowed
        )
        self.assertFalse(err_audit.ok)
        self.assertTrue(any("cloud scan failed for eni" in e for e in err_audit.scan_errors))

    def test_planted_unredacted_12_digit_aws_account_id_fails_closed_and_redacts_output(self) -> None:
        cluster = "ws-throwaway-pr23"
        tags = {DEFAULT_CLUSTER_TAG_KEY: cluster}
        raw_arn = _synthetic_arn("kms", "key/00000000-0000-0000-0000-000000000099")
        raw_ecr = _synthetic_ecr()

        for case, resource in (
            (
                "raw_arn_on_retained_kms",
                CloudResource(kind="kms_key", resource_id="key-raw", arn=raw_arn, tags=tags),
            ),
            (
                "raw_ecr_in_detail",
                CloudResource(kind="iac_state_bucket", resource_id="bkt-raw", detail=raw_ecr, tags=tags),
            ),
            (
                "standalone_12_digit_in_tag",
                CloudResource(
                    kind="iac_state_bucket",
                    resource_id="bkt-tag",
                    tags={**tags, "owner-account": _SYNTHETIC_ACCT},
                ),
            ),
        ):
            with self.subTest(case=case):
                backend = MockCloudTeardownBackend(cluster_name=cluster, include_default_retained=False)
                backend.plant_retained(resource)
                audit = audit_throwaway_teardown(
                    backend,
                    cluster_name=cluster,
                    pr_number=23,
                    allowed_retained_ids=(resource.resource_id,),
                )
                self.assertFalse(audit.ok, msg="unredacted 12-digit AWS account ID MUST fail closed")
                self.assertGreater(len(audit.sanitization_violations), 0)
                emitted_json = json.dumps(audit.to_dict())
                self.assertNotIn(_SYNTHETIC_ACCT, emitted_json)
                self.assertIn(REDACTED_ACCOUNT_PLACEHOLDER, emitted_json)
                self.assertEqual(validate_sanitized_output(emitted_json), [])

    def test_sanitizer_helpers_handle_hex_adjacent_uuids_and_sha256_digests(self) -> None:
        sample = f"arn={_synthetic_arn('ec2', 'instance/i-1')} ecr={_synthetic_ecr()} hexadj=abc{_SYNTHETIC_ACCT}def"
        self.assertGreaterEqual(len(detect_unredacted_aws_account_ids(sample)), 3)
        cleaned = redact_aws_account_ids(sample)
        self.assertNotIn(_SYNTHETIC_ACCT, cleaned)
        self.assertEqual(detect_unredacted_aws_account_ids(cleaned), [])

        # Canonical UUID with all-digit tail and 64-hex SHA256 digest must NOT false-positive.
        all_digit_uuid = "00000000-0000-0000-0000-" + "".join(("0000", "0000", "0001"))
        sha_digest = "sha256:" + ("0" * 64)
        self.assertEqual(detect_unredacted_aws_account_ids(f"{all_digit_uuid} {sha_digest}"), [])

        kms_arn_with_acct = _synthetic_arn("kms", f"key/{all_digit_uuid}")
        self.assertGreater(len(detect_unredacted_aws_account_ids(kms_arn_with_acct)), 0)
        redacted_kms = redact_aws_account_ids(kms_arn_with_acct)
        self.assertNotIn(_SYNTHETIC_ACCT, redacted_kms)
        self.assertIn(all_digit_uuid, redacted_kms)
        self.assertEqual(detect_unredacted_aws_account_ids(redacted_kms), [])

        # _write_sanitized_json refuses to write an unredacted account ID to disk (M10).
        with tempfile.TemporaryDirectory() as tmp:
            bad_out = Path(tmp) / "bad.json"
            with self.assertRaises(ValueError):
                _write_sanitized_json(bad_out, json.dumps({"arn": kms_arn_with_acct}), "test")
            self.assertFalse(bad_out.exists())

    def test_aws_cli_backend_scans_multiple_tag_keys_vpc_and_classic_elb(self) -> None:
        cluster = "ws-throwaway-pr23"
        raw_kms_arn = _synthetic_arn("kms", "key/k-1")
        raw_sec_arn = _synthetic_arn("secretsmanager", "secret:ws-test")
        seen_cmds: list[str] = []

        def _fake_exec(argv: Sequence[str]) -> SubprocessOutput:
            cmd = " ".join(argv)
            seen_cmds.append(cmd)
            if "describe-instances" in cmd:
                return SubprocessOutput(0, json.dumps({"Reservations": []}), "")
            if "describe-volumes" in cmd:
                # Simulate CSI volume tagged only with kubernetes.io/cluster/<name> (H3).
                if f"kubernetes.io/cluster/{cluster}" in cmd:
                    return SubprocessOutput(
                        0,
                        json.dumps(
                            {
                                "Volumes": [
                                    {
                                        "VolumeId": "vol-csi-01",
                                        "State": "available",
                                        "Tags": [{"Key": f"kubernetes.io/cluster/{cluster}", "Value": "owned"}],
                                    }
                                ]
                            }
                        ),
                        "",
                    )
                return SubprocessOutput(0, json.dumps({"Volumes": []}), "")
            if "describe-network-interfaces" in cmd:
                return SubprocessOutput(0, json.dumps({"NetworkInterfaces": []}), "")
            if "elbv2 describe-load-balancers" in cmd:
                return SubprocessOutput(0, json.dumps({"LoadBalancers": []}), "")
            if "elb describe-load-balancers" in cmd:
                return SubprocessOutput(
                    0,
                    json.dumps(
                        {"LoadBalancerDescriptions": [{"LoadBalancerName": "classic-lb-01", "VPCId": "vpc-1234"}]}
                    ),
                    "",
                )
            if "elb describe-tags" in cmd:
                return SubprocessOutput(
                    0,
                    json.dumps(
                        {
                            "TagDescriptions": [
                                {
                                    "LoadBalancerName": "classic-lb-01",
                                    "Tags": [{"Key": f"kubernetes.io/cluster/{cluster}", "Value": "owned"}],
                                }
                            ]
                        }
                    ),
                    "",
                )
            if "describe-nat-gateways" in cmd:
                return SubprocessOutput(0, json.dumps({"NatGateways": []}), "")
            if "list-secrets" in cmd:
                return SubprocessOutput(
                    0,
                    json.dumps(
                        {
                            "SecretList": [
                                {
                                    "Name": "throwaway-leaked-sec",
                                    "ARN": raw_sec_arn,
                                    "Tags": [{"Key": DEFAULT_CLUSTER_TAG_KEY, "Value": cluster}],
                                }
                            ]
                        }
                    ),
                    "",
                )
            if "get-resources" in cmd:
                return SubprocessOutput(
                    0,
                    json.dumps(
                        {
                            "ResourceTagMappingList": [
                                {
                                    "ResourceARN": raw_kms_arn,
                                    "Tags": [{"Key": DEFAULT_CLUSTER_TAG_KEY, "Value": cluster}],
                                }
                            ]
                        }
                    ),
                    "",
                )
            if "persistentvolumeclaims" in cmd or "namespaces" in cmd:
                return SubprocessOutput(0, json.dumps({"items": []}), "")
            return SubprocessOutput(1, "", f"unexpected command: {cmd}")

        live_backend = AwsCliCloudTeardownBackend(region="eu-central-1", vpc_id="vpc-1234", executor=_fake_exec)
        audit = audit_throwaway_teardown(
            live_backend,
            cluster_name=cluster,
            pr_number=23,
            allowed_retained_ids=(redact_aws_account_ids(raw_kms_arn),),
        )
        self.assertFalse(audit.ok)
        # Caught CSI EBS volume + Classic ELB + Secrets Manager secret!
        leaked_kinds = sorted(r.kind for r in audit.leaked_resources)
        self.assertEqual(leaked_kinds, ["ebs_volume", "load_balancer", "secret"])
        self.assertEqual(len(audit.retained_resources), 1)
        self.assertEqual(audit.sanitization_violations, ())
        self.assertNotIn(_SYNTHETIC_ACCT, json.dumps(audit.to_dict()))
        self.assertTrue(any("vpc-1234" in c for c in seen_cmds))
        self.assertTrue(any("elb describe-load-balancers" in c for c in seen_cmds))


class TestCliGatesAndEndToEndFaultPropagation(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.nordwerk = load_installation(NORDWERK_INST)

    def _write_targets_json(self, path: Path) -> Path:
        payload = {
            "targets": [
                {"serviceRole": "identity", "kind": "Deployment", "namespace": "id-sys", "name": "idp-core"},
                {"serviceRole": "git", "kind": "StatefulSet", "namespace": "git-sys", "name": "forgejo"},
                {"serviceRole": "delivery", "kind": "StatefulSet", "namespace": "argocd-sys", "name": "argocd-application-controller"},
                {"serviceRole": "delivery", "kind": "Deployment", "namespace": "argocd-sys", "name": "argocd-repo-server"},
                {"serviceRole": "registry", "kind": "Deployment", "namespace": "reg-sys", "name": "oci-mirror"},
            ]
        }
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_cli_refuses_live_without_confirm_or_targets_with_subprocess_blocked(self) -> None:
        with mock.patch("subprocess.run", side_effect=_forbid_subprocess):
            # 1. Missing --confirm-throwaway-host -> exit 2
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc = full_probe_cli_main(
                    [
                        "--live",
                        "--installation",
                        str(NORDWERK_INST),
                        "--cluster-name",
                        "ws-throwaway-pr23",
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertIn("--confirm-throwaway-host", err_buf.getvalue())

            # 2. Missing --zentrale-targets-json -> exit 2 (H1)
            err_buf2 = io.StringIO()
            with contextlib.redirect_stderr(err_buf2):
                rc2 = full_probe_cli_main(
                    [
                        "--live",
                        "--confirm-throwaway-host",
                        "--installation",
                        str(NORDWERK_INST),
                        "--cluster-name",
                        "ws-throwaway-pr23",
                    ]
                )
            self.assertEqual(rc2, 2)
            self.assertIn("--zentrale-targets-json", err_buf2.getvalue())

    def test_cli_refuses_non_throwaway_cluster_names_with_subprocess_blocked(self) -> None:
        bad_names = (
            "prod-cluster",
            "production-eu-01",
            "standing-dev-host",
            "prod-throwaway",
            "dev-host-throwaway",
            "my-cluster-01",
            "INVALID_UPPER",
        )
        with mock.patch("subprocess.run", side_effect=_forbid_subprocess):
            for bad in bad_names:
                with self.subTest(cluster=bad):
                    self.assertFalse(is_throwaway_cluster_name(bad))
                    err_buf = io.StringIO()
                    with contextlib.redirect_stderr(err_buf):
                        rc = full_probe_cli_main(
                            [
                                "--live",
                                "--confirm-throwaway-host",
                                "--installation",
                                str(NORDWERK_INST),
                                "--cluster-name",
                                bad,
                            ]
                        )
                    self.assertEqual(rc, 2)
                    self.assertIn("refusing target cluster", err_buf.getvalue())

    def test_cli_refuses_live_when_cluster_missing_throwaway_marker_tag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            targets_file = self._write_targets_json(Path(tmp) / "targets.json")
            err_buf = io.StringIO()
            with (
                mock.patch("subprocess.run", side_effect=_forbid_subprocess),
                contextlib.redirect_stderr(err_buf),
            ):
                rc = full_probe_cli_main(
                    [
                        "--live",
                        "--confirm-throwaway-host",
                        "--installation",
                        str(NORDWERK_INST),
                        "--cluster-name",
                        "ws-throwaway-pr99",
                        "--zentrale-targets-json",
                        str(targets_file),
                    ],
                    probe_backend=MockProbeBackend(throwaway_marker_valid=False),
                    outage_backend=MockOutageDrillBackend(),
                    cloud_teardown_backend=MockCloudTeardownBackend(cluster_name="ws-throwaway-pr99"),
                )
            self.assertEqual(rc, 2)
            self.assertIn("throwaway marker tag", err_buf.getvalue())

    def test_cli_live_mode_and_audit_teardown_only_pass_with_confirmed_mock_backends(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            targets_file = self._write_targets_json(Path(tmp) / "targets.json")
            loaded = load_zentrale_targets_file(targets_file)
            self.assertEqual(len(loaded), 5)

            out_buf = io.StringIO()
            with (
                mock.patch("subprocess.run", side_effect=_forbid_subprocess),
                contextlib.redirect_stdout(out_buf),
            ):
                rc = full_probe_cli_main(
                    [
                        "--live",
                        "--confirm-throwaway-host",
                        "--installation",
                        str(NORDWERK_INST),
                        "--pr",
                        "99",
                        "--cluster-name",
                        "ws-throwaway-pr99",
                        "--zentrale-targets-json",
                        str(targets_file),
                        "--json",
                    ],
                    probe_backend=MockProbeBackend(throwaway_marker_valid=True),
                    outage_backend=MockOutageDrillBackend(),
                    cloud_teardown_backend=MockCloudTeardownBackend(cluster_name="ws-throwaway-pr99"),
                )
            self.assertEqual(rc, 0)
            report = json.loads(out_buf.getvalue())
            self.assertEqual(validate_report(report), [])
            self.assertFalse(report["dryRun"])
            self.assertTrue(report["throwawayDispatch"]["executed"])
            self.assertEqual(report["overallStatus"], "PASS")

            # Post-IaC-destroy standalone cloud teardown audit CLI mode (H2).
            audit_buf = io.StringIO()
            with (
                mock.patch("subprocess.run", side_effect=_forbid_subprocess),
                contextlib.redirect_stdout(audit_buf),
            ):
                rc_td = full_probe_cli_main(
                    [
                        "--dry-run",
                        "--audit-teardown-only",
                        "--cluster-name",
                        "ws-throwaway-pr99",
                        "--json",
                    ]
                )
            self.assertEqual(rc_td, 0)
            td_json = json.loads(audit_buf.getvalue())
            self.assertTrue(td_json["ok"])
            self.assertEqual(td_json["leakedCount"], 0)

    def test_exception_in_probe_still_runs_w41_teardown_and_emits_schema_valid_report(self) -> None:
        # B2: Even when U16 raises NotImplementedError, W41, teardown, and report MUST still run!
        class _RaisingU16Backend(MockProbeBackend):
            def __init__(self) -> None:
                super().__init__()
                self.teardown_called = False

            def seed_and_snapshot_stopped_admin_stream(self, stream, installation_doc, sentinels):
                raise NotImplementedError("live U16 not yet enabled")

            def teardown_matrix(self, plan, installation_doc):
                self.teardown_called = True
                return super().teardown_matrix(plan, installation_doc)

        raising_backend = _RaisingU16Backend()
        res = run_full_throwaway_probe(
            installation_doc=self.nordwerk,
            pr_number=23,
            cluster_name="ws-throwaway-pr23",
            dry_run=True,
            probe_backend=raising_backend,
        )
        self.assertEqual(res.exit_code, 1)
        self.assertEqual(res.report["overallStatus"], "FAIL")
        self.assertEqual(validate_report(res.report), [])
        self.assertTrue(raising_backend.teardown_called)
        self.assertIsNotNone(res.outage_transcript)
        self.assertIsNotNone(res.cloud_teardown_audit)
        self.assertFalse(res.fact_results["U16"].ok)
        self.assertIn("live U16 not yet enabled", res.fact_results["U16"].detail)

    def test_preflight_failure_marks_all_requirements_and_facts_not_run(self) -> None:
        # M4: Preflight failure must NOT falsely blame U18 alone.
        targets = resolve_zentrale_targets(self.nordwerk)
        res = run_full_throwaway_probe(
            installation_doc=self.nordwerk,
            pr_number=23,
            cluster_name="ws-throwaway-pr23",
            dry_run=False,
            confirm_throwaway_host=True,
            zentrale_targets=targets,
            probe_backend=MockProbeBackend(throwaway_marker_valid=True, live_preflight_ok=False),
        )
        self.assertEqual(res.exit_code, 1)
        self.assertEqual(res.report["overallStatus"], "FAIL")
        self.assertEqual(validate_report(res.report), [])
        for entry in res.report["facts"]:
            self.assertEqual(entry["status"], "NOT_RUN")
        for entry in res.report["requirements"]:
            self.assertEqual(entry["status"], "NOT_RUN")

    def test_end_to_end_planted_faults_including_w39_produce_schema_valid_fail_report(self) -> None:
        cluster = "ws-throwaway-pr23"
        leaked_backend = MockCloudTeardownBackend(cluster_name=cluster)
        leaked_backend.plant_cloud_resource(
            CloudResource(
                kind="ebs_volume",
                resource_id="vol-leaked-e2e",
                state="available",
                tags={DEFAULT_CLUSTER_TAG_KEY: cluster},
            )
        )
        scenarios: tuple[tuple[str, dict[str, Any]], ...] = (
            ("u12_fault", {"probe_backend": MockProbeBackend(u12_requires_manual_restart=True)}),
            ("u17_fault", {"probe_backend": MockProbeBackend(u17_delete_pvc_on_app_removal=True)}),
            ("w39_stale_snapshot", {"probe_backend": MockProbeBackend(w39_stale_snapshot_hours=48.0)}),
            ("w39_presync_fail", {"probe_backend": MockProbeBackend(w39_presync_ok=False)}),
            ("w41_fault", {"outage_backend": MockOutageDrillBackend(allow_pr_merge_during_outage=True)}),
            ("teardown_leak", {"cloud_teardown_backend": leaked_backend}),
        )
        for label, kwargs in scenarios:
            with self.subTest(scenario=label):
                res = run_full_throwaway_probe(
                    installation_doc=self.nordwerk,
                    pr_number=23,
                    cluster_name=cluster,
                    dry_run=True,
                    **kwargs,
                )
                self.assertEqual(res.exit_code, 1)
                self.assertEqual(res.report["overallStatus"], "FAIL")
                self.assertEqual(validate_report(res.report), [])


if __name__ == "__main__":
    unittest.main()
