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
    MockCloudTeardownBackend,
    MockOutageDrillBackend,
    MockProbeBackend,
    REDACTED_ACCOUNT_PLACEHOLDER,
    SubprocessOutput,
    U16_SENTINEL_OBJECTS,
    ZENTRALE_SERVICE_ROLES,
    audit_throwaway_teardown,
    detect_unredacted_aws_account_ids,
    is_throwaway_cluster_name,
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


class TestFullProbeDryRunAndUniversality(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.nordwerk = load_installation(NORDWERK_INST)
        cls.suedlicht = load_installation(SUEDLICHT_INST)

    def test_dry_run_cli_passes_both_disjoint_installations_and_validates_schema(self) -> None:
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
                    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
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

                    fact_map = {f["id"]: f for f in report["facts"]}
                    for fact_id in FULL_PROBE_FACT_IDS:
                        self.assertIn(fact_id, fact_map, msg=f"missing fact {fact_id}")
                        self.assertEqual(fact_map[fact_id]["status"], "PASS")

                    transcript = json.loads(transcript_path.read_text(encoding="utf-8"))
                    self.assertTrue(transcript["ok"])
                    self.assertTrue(transcript["restorationComplete"])
                    self.assertEqual(len(transcript["targets"]), 4)
                    self.assertEqual(len(transcript["workloadChecks"]), 6)
                    self.assertTrue(transcript["prMergeCheck"]["ok"])
                    self.assertFalse(transcript["prMergeCheck"]["merged"])

                    audit = json.loads(audit_path.read_text(encoding="utf-8"))
                    self.assertTrue(audit["ok"])
                    self.assertEqual(audit["leakedCount"], 0)
                    self.assertGreaterEqual(audit["retainedCount"], 2)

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

    def test_u12_planted_fault_oidc_requires_manual_cp_restart_fails(self) -> None:
        backend = MockProbeBackend(u12_requires_manual_restart=True)
        res = probe_u12_oidc_recovery_without_cp_restart(self.plan_nw, self.nordwerk, backend)
        self.assertFalse(res.ok)
        self.assertIn("without manual CP restart", res.detail)

    def test_u12_planted_fault_cp_restarted_during_recovery_fails(self) -> None:
        backend = MockProbeBackend(u12_force_cp_restart=True)
        res = probe_u12_oidc_recovery_without_cp_restart(self.plan_nw, self.nordwerk, backend)
        self.assertFalse(res.ok)
        self.assertIn("UID changed", res.detail)

    def test_u12_planted_fault_wrong_oidc_audience_fails(self) -> None:
        backend = MockProbeBackend(u12_wrong_audience="shared-cluster-audience")
        res = probe_u12_oidc_recovery_without_cp_restart(self.plan_nw, self.nordwerk, backend)
        self.assertFalse(res.ok)
        self.assertIn("audience mismatch", res.detail)

    def test_u12_restores_identity_in_finally_when_cp_startup_fails(self) -> None:
        backend = MockProbeBackend(u12_cp_ready_during_outage=False)
        identity_target = next(
            t for t in resolve_zentrale_targets(self.nordwerk) if t.service_role == "identity"
        )
        res = probe_u12_oidc_recovery_without_cp_restart(self.plan_nw, self.nordwerk, backend)
        self.assertFalse(res.ok)
        spec_rep, ready_rep = backend.get_identity_replicas(identity_target)
        self.assertEqual((spec_rep, ready_rep), (2, 2))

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

    def test_u15_planted_fault_missing_kata_runtime_class_fails(self) -> None:
        for override in ({"shared": "runc"}, {"own": None}):
            with self.subTest(override=override):
                backend = MockProbeBackend(u15_override_runtime_by_pool=override)
                res = probe_u15_sandboxed_kata_microvm(self.plan_nw, self.nordwerk, backend)
                self.assertFalse(res.ok)
                self.assertIn("runtimeClassName", res.detail)

    def test_u15_planted_fault_wrong_node_class_or_no_hypervisor_or_idle_leak_fails(self) -> None:
        fault_cases = (
            ("non_virt_node", MockProbeBackend(u15_virtualization_capable=False), "non-virtualization-capable"),
            ("same_kernel", MockProbeBackend(u15_same_kernel_as_host=True), "hypervisor/kernel separation"),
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

    def test_u16_planted_fault_missing_sentinel_or_corruption_fails(self) -> None:
        fault_cases = (
            ("missing_sentinel", MockProbeBackend(u16_missing_sentinels=(U16_SENTINEL_OBJECTS[0],)), "missing sentinel"),
            ("checksum_mismatch", MockProbeBackend(u16_corrupt_checksum=True), "checksum mismatch"),
            ("same_zone_host", MockProbeBackend(u16_same_zone_and_host=True), "second host or availability zone"),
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
            self.assertEqual(res.evidence["deletedObjects"], [])

    def test_u17_planted_fault_deleting_pvc_namespace_or_sentinel_or_finalizer_fails(self) -> None:
        fault_cases = (
            ("deletes_pvc", MockProbeBackend(u17_delete_pvc_on_app_removal=True), "PersistentVolumeClaim"),
            ("deletes_ns", MockProbeBackend(u17_delete_namespace_on_app_removal=True), "Namespace"),
            ("deletes_vcm", MockProbeBackend(u17_delete_virtual_cm_on_app_removal=True), "VirtualConfigMap"),
            ("cascading_finalizer", MockProbeBackend(u17_has_cascading_finalizer=True), ARGOCD_CASCADING_FINALIZER),
            ("preserve_false", MockProbeBackend(u17_preserve_resources=False), "PreserveResourcesOnDeletion=true"),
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

    def test_u18_planted_fault_downgrade_or_unhealthy_or_data_loss_fails(self) -> None:
        # 1. Backend lowers post-upgrade version -> FAIL
        res_lower = probe_u18_ring_upgrade_minor_versions(
            self.plan_nw, self.nordwerk, MockProbeBackend(u18_lower_post_version="1.34.13")
        )
        self.assertFalse(res_lower.ok)
        self.assertIn("lowered", res_lower.detail)

        # 2. Explicit downgrade minor pair (1.36 -> 1.35) -> FAIL
        res_downgrade = probe_u18_ring_upgrade_minor_versions(
            self.plan_nw, self.nordwerk, MockProbeBackend(), from_minor="1.36", to_minor="1.35"
        )
        self.assertFalse(res_downgrade.ok)
        self.assertIn("downgrade refused", res_downgrade.detail)

        # 3. Post-upgrade control plane unhealthy -> FAIL
        res_unhealthy = probe_u18_ring_upgrade_minor_versions(
            self.plan_nw, self.nordwerk, MockProbeBackend(u18_post_ready=False)
        )
        self.assertFalse(res_unhealthy.ok)
        self.assertIn("readiness health", res_unhealthy.detail)

        # 4. Post-upgrade SQLite corruption -> FAIL
        res_corrupt = probe_u18_ring_upgrade_minor_versions(
            self.plan_nw, self.nordwerk, MockProbeBackend(u18_sqlite_integrity_ok=False)
        )
        self.assertFalse(res_corrupt.ok)
        self.assertIn("SQLite", res_corrupt.detail)

        # 5. Post-upgrade virtual API data loss -> FAIL
        res_loss = probe_u18_ring_upgrade_minor_versions(
            self.plan_nw, self.nordwerk, MockProbeBackend(u18_corrupt_post_checksum=True)
        )
        self.assertFalse(res_loss.ok)
        self.assertIn("data loss", res_loss.detail)


class TestW41ZentraleOutageDrill(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.nordwerk = load_installation(NORDWERK_INST)
        cls.suedlicht = load_installation(SUEDLICHT_INST)
        cls.plan_nw = generate_matrix(cls.nordwerk, 23)
        cls.plan_sl = generate_matrix(cls.suedlicht, 24)

    def test_w41_pass_both_installations_and_scales_all_four_services(self) -> None:
        for plan, inst in ((self.plan_nw, self.nordwerk), (self.plan_sl, self.suedlicht)):
            backend = MockOutageDrillBackend()
            tx = run_zentrale_outage_drill(plan, inst, backend)
            self.assertTrue(tx.ok, msg=tx.errors)
            self.assertTrue(tx.restoration_complete)
            self.assertEqual(set(tx.pre_outage_replicas.keys()), set(ZENTRALE_SERVICE_ROLES))
            self.assertEqual(tx.restored_replicas, tx.pre_outage_replicas)
            # Confirm all 4 services were scaled to 0 and later scaled back up.
            scaled_zero = {role for role, rep in backend.scale_history if rep == 0}
            scaled_up = {role for role, rep in backend.scale_history if rep > 0}
            self.assertEqual(scaled_zero, set(ZENTRALE_SERVICE_ROLES))
            self.assertEqual(scaled_up, set(ZENTRALE_SERVICE_ROLES))
            self.assertEqual(tx.to_evidence_entry().status, "PASS")

    def test_w41_planted_fault_kernel_mtls_and_spiffe_failure_fails(self) -> None:
        for case, backend in (
            ("kernel_mtls_down", MockOutageDrillBackend(fail_kernel_mtls=True)),
            ("spiffe_api_down", MockOutageDrillBackend(fail_spiffe_api=True)),
            ("zentrale_dep_called", MockOutageDrillBackend(zentrale_dependency_called=True)),
        ):
            with self.subTest(case=case):
                tx = run_zentrale_outage_drill(self.plan_nw, self.nordwerk, backend)
                self.assertFalse(tx.ok)
                self.assertTrue(tx.restoration_complete)
                self.assertEqual(tx.restored_replicas, tx.pre_outage_replicas)
                self.assertEqual(tx.to_evidence_entry().status, "FAIL")

    def test_w41_planted_fault_workload_drop_or_restart_fails(self) -> None:
        for case, backend in (
            ("drops_traffic", MockOutageDrillBackend(fail_workload_stream="core-offer")),
            ("restarts_pod", MockOutageDrillBackend(workload_restart_delta_stream="edge-reach")),
        ):
            with self.subTest(case=case):
                tx = run_zentrale_outage_drill(self.plan_nw, self.nordwerk, backend)
                self.assertFalse(tx.ok)
                self.assertTrue(tx.restoration_complete)

    def test_w41_planted_fault_object_drift_fails(self) -> None:
        backend = MockOutageDrillBackend(mutate_object_rv=True)
        tx = run_zentrale_outage_drill(self.plan_nw, self.nordwerk, backend)
        self.assertFalse(tx.ok)
        self.assertIsNotNone(tx.drift_diff)
        assert tx.drift_diff is not None
        self.assertFalse(tx.drift_diff.ok)
        self.assertGreater(len(tx.drift_diff.mutated), 0)
        self.assertTrue(tx.restoration_complete)

    def test_w41_planted_fault_pr_merges_open_during_outage_fails(self) -> None:
        backend = MockOutageDrillBackend(allow_pr_merge_during_outage=True)
        tx = run_zentrale_outage_drill(self.plan_nw, self.nordwerk, backend)
        self.assertFalse(tx.ok)
        self.assertIsNotNone(tx.pr_merge_check)
        assert tx.pr_merge_check is not None
        self.assertFalse(tx.pr_merge_check.ok)
        self.assertTrue(tx.restoration_complete)

    def test_w41_planted_fault_service_fails_to_restore_fails(self) -> None:
        backend = MockOutageDrillBackend(fail_restore_service="registry")
        tx = run_zentrale_outage_drill(self.plan_nw, self.nordwerk, backend)
        self.assertFalse(tx.ok)
        self.assertFalse(tx.restoration_complete)
        self.assertEqual(tx.restored_replicas["registry"], 0)
        # Other 3 services still restored.
        for role in ("identity", "git", "delivery"):
            self.assertEqual(tx.restored_replicas[role], tx.pre_outage_replicas[role])

    def test_w41_try_finally_restores_all_four_services_on_mid_drill_exception(self) -> None:
        backend = MockOutageDrillBackend(
            initial_replicas={"identity": 3, "git": 1, "delivery": 2, "registry": 2},
            raise_mid_drill_error=True,
        )
        tx = run_zentrale_outage_drill(self.plan_nw, self.nordwerk, backend)
        self.assertFalse(tx.ok)
        self.assertTrue(tx.restoration_complete)
        self.assertEqual(
            tx.restored_replicas,
            {"identity": 3, "git": 1, "delivery": 2, "registry": 2},
        )
        # Confirm backend live state is actually restored for all 4 services.
        for target in resolve_zentrale_targets(self.nordwerk):
            spec_rep, ready_rep = backend.get_workload_replicas(target)
            self.assertEqual(spec_rep, tx.pre_outage_replicas[target.service_role])
            self.assertEqual(ready_rep, tx.pre_outage_replicas[target.service_role])

    def test_w41_planted_fault_recovery_check_failure_fails(self) -> None:
        for flag in ("fail_recovery_gitops", "fail_recovery_oidc", "fail_recovery_oci"):
            with self.subTest(flag=flag):
                backend = MockOutageDrillBackend(**{flag: True})
                tx = run_zentrale_outage_drill(self.plan_nw, self.nordwerk, backend)
                self.assertFalse(tx.ok)
                self.assertTrue(tx.restoration_complete)


class TestZeroLeakTeardownAuditor(unittest.TestCase):
    def test_clean_audit_permits_only_retained_state_and_kms_and_ignores_terminated(self) -> None:
        cluster = "ws-throwaway-pr23"
        backend = MockCloudTeardownBackend(cluster_name=cluster)
        tags = {DEFAULT_CLUSTER_TAG_KEY: cluster}
        # Terminated EC2 and deleted NAT are already gone and must not false-positive.
        backend.plant_cloud_resource(
            CloudResource(kind="ec2_instance", resource_id="i-term01", state="terminated", tags=tags)
        )
        backend.plant_cloud_resource(
            CloudResource(kind="nat_gateway", resource_id="nat-del01", state="deleted", tags=tags)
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

        res = audit_throwaway_teardown(backend, cluster_name=cluster, pr_number=23)
        self.assertTrue(res.ok, msg=res.to_dict())
        self.assertEqual(res.leaked_count, 0)
        self.assertEqual(len(res.retained_resources), 2)
        self.assertEqual(validate_sanitized_output(res.to_dict()), [])

    def test_planted_cloud_and_k8s_leaks_all_fail_closed(self) -> None:
        cluster = "ws-throwaway-pr23"
        tags = {DEFAULT_CLUSTER_TAG_KEY: cluster}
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
                audit = audit_throwaway_teardown(backend, cluster_name=cluster, pr_number=23)
                self.assertFalse(audit.ok)
                self.assertEqual(audit.leaked_count, 1)
                runner_td = audit.to_runner_teardown_result(pr_number=23)
                self.assertFalse(runner_td.ok)
                self.assertEqual(len(runner_td.leaked_objects), 1)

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
                audit = audit_throwaway_teardown(backend, cluster_name=cluster, pr_number=23)
                self.assertFalse(audit.ok, msg="unredacted 12-digit AWS account ID MUST fail closed")
                self.assertGreater(len(audit.sanitization_violations), 0)
                # Emitted dict/JSON itself must STILL redact the raw 12-digit account ID!
                emitted_json = json.dumps(audit.to_dict())
                self.assertNotIn(_SYNTHETIC_ACCT, emitted_json)
                self.assertIn(REDACTED_ACCOUNT_PLACEHOLDER, emitted_json)
                self.assertEqual(validate_sanitized_output(emitted_json), [])

    def test_sanitizer_helpers_detect_and_redact(self) -> None:
        sample = f"arn={_synthetic_arn('ec2', 'instance/i-1')} ecr={_synthetic_ecr()} acct={_SYNTHETIC_ACCT}"
        self.assertGreaterEqual(len(detect_unredacted_aws_account_ids(sample)), 3)
        cleaned = redact_aws_account_ids(sample)
        self.assertNotIn(_SYNTHETIC_ACCT, cleaned)
        self.assertEqual(detect_unredacted_aws_account_ids(cleaned), [])

        # Canonical 8-4-4-4-12 UUID with all-digit tail must NOT false-positive,
        # while the 12-digit account ID in its ARN MUST still be detected and redacted.
        all_digit_uuid = "00000000-0000-0000-0000-" + "".join(("0000", "0000", "0001"))
        kms_arn_with_acct = _synthetic_arn("kms", f"key/{all_digit_uuid}")
        self.assertGreater(len(detect_unredacted_aws_account_ids(kms_arn_with_acct)), 0)
        redacted_kms = redact_aws_account_ids(kms_arn_with_acct)
        self.assertNotIn(_SYNTHETIC_ACCT, redacted_kms)
        self.assertIn(all_digit_uuid, redacted_kms)
        self.assertEqual(detect_unredacted_aws_account_ids(redacted_kms), [])

    def test_aws_cli_backend_sanitizes_ingress_and_flags_leaks(self) -> None:
        cluster = "ws-throwaway-pr23"
        raw_kms_arn = _synthetic_arn("kms", "key/k-1")
        raw_sec_arn = _synthetic_arn("secretsmanager", "secret:ws-test")

        def _fake_exec(argv: Sequence[str]) -> SubprocessOutput:
            cmd = " ".join(argv)
            if "describe-instances" in cmd:
                return SubprocessOutput(0, json.dumps({"Reservations": []}), "")
            if "describe-volumes" in cmd:
                return SubprocessOutput(0, json.dumps({"Volumes": []}), "")
            if "describe-network-interfaces" in cmd:
                return SubprocessOutput(0, json.dumps({"NetworkInterfaces": []}), "")
            if "describe-load-balancers" in cmd:
                return SubprocessOutput(0, json.dumps({"LoadBalancers": []}), "")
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

        live_backend = AwsCliCloudTeardownBackend(region="eu-central-1", executor=_fake_exec)
        audit = audit_throwaway_teardown(live_backend, cluster_name=cluster, pr_number=23)
        self.assertFalse(audit.ok)
        self.assertEqual(audit.leaked_count, 1)
        self.assertEqual(audit.leaked_resources[0].kind, "secret")
        self.assertEqual(audit.sanitization_violations, ())
        self.assertNotIn(_SYNTHETIC_ACCT, json.dumps(audit.to_dict()))


class TestCliGatesAndEndToEndFaultPropagation(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.nordwerk = load_installation(NORDWERK_INST)

    def test_cli_refuses_live_without_confirm_throwaway_host(self) -> None:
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

    def test_cli_refuses_non_throwaway_cluster_names(self) -> None:
        bad_names = (
            "prod-cluster",
            "production-eu-01",
            "standing-dev-host",
            "prod-throwaway",
            "dev-host-throwaway",
            "my-cluster-01",
            "INVALID_UPPER",
        )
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
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc = full_probe_cli_main(
                [
                    "--live",
                    "--confirm-throwaway-host",
                    "--installation",
                    str(NORDWERK_INST),
                    "--cluster-name",
                    "ws-throwaway-pr99",
                ],
                probe_backend=MockProbeBackend(throwaway_marker_valid=False),
                outage_backend=MockOutageDrillBackend(),
                cloud_teardown_backend=MockCloudTeardownBackend(cluster_name="ws-throwaway-pr99"),
            )
        self.assertEqual(rc, 2)
        self.assertIn("throwaway marker tag", err_buf.getvalue())

    def test_cli_live_mode_passes_with_confirmed_throwaway_mock_backends(self) -> None:
        out_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf):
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

    def test_end_to_end_planted_faults_produce_schema_valid_fail_report(self) -> None:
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
