# Feature: WS10a
"""Offline positive, universality (W7), CLI safety-gate, and planted-fault tests for WS10a."""

from __future__ import annotations

import base64
import contextlib
import copy
from dataclasses import replace as dc_replace
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any, Mapping, Sequence
import unittest
from unittest import mock
from urllib.parse import urlparse

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from harness.matrix import MatrixPlan, generate_matrix, load_installation  # noqa: E402
from harness.probes.full import (  # noqa: E402
    ARGOCD_CASCADING_FINALIZER,
    AwsCliCloudTeardownBackend,
    CloudResource,
    DEFAULT_CLUSTER_TAG_KEY,
    FULL_PROBE_FACT_IDS,
    FULL_PROBE_H_REQUIREMENTS,
    HostCapabilityRequiredError,
    HttpProbeResponse,
    LiveOutageDrillBackend,
    LiveProbeBackend,
    MockCloudTeardownBackend,
    MockOutageDrillBackend,
    MockProbeBackend,
    OUTCOME_BLOCKED_OWNER,
    OUTCOME_NEEDS_EKS_HOST,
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

    def test_live_outage_backend_fails_closed_when_cluster_and_http_unreachable(self) -> None:
        # B1: LiveOutageDrillBackend must NEVER return fake PASS when kubectl/HTTP fail.
        def _fail_exec(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(list(argv), 1, "", "connection refused")

        def _fail_http(url: str, **kwargs: Any) -> HttpProbeResponse:
            return HttpProbeResponse(status_code=0, body="", error="connection refused")

        live = LiveOutageDrillBackend(executor=_fail_exec, http_requester=_fail_http, poll_interval_seconds=0.0)
        wl = live.probe_stream_workloads(self.plan_nw, self.nordwerk, phase="during_outage")
        self.assertEqual(len(wl), len(self.plan_nw.streams))
        self.assertTrue(all(not obs.ok for obs in wl))

        spiffe_obs = live.probe_spiffe_and_kernel_k2(self.plan_nw, self.nordwerk)
        self.assertFalse(spiffe_obs.ok)

        # Even if Git is unreachable (fail-closed ok), break-glass and post-outage recovery MUST fail closed!
        bg_ok, _ = live.probe_host_break_glass(self.nordwerk)
        self.assertFalse(bg_ok)

        rec_obs = live.verify_post_outage_recovery(self.plan_nw, self.nordwerk)
        self.assertFalse(rec_obs.ok)
        self.assertFalse(rec_obs.gitops_sync_ok)
        self.assertFalse(rec_obs.oidc_login_ok)
        self.assertFalse(rec_obs.oci_digest_pull_ok)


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
        all_digit_uuid = "00000000-0000-0000-0000-000000000001"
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


def _cp(argv: Sequence[str], rc: int = 0, out: Any = "", err: str = "") -> subprocess.CompletedProcess[str]:
    text = json.dumps(out) if isinstance(out, (dict, list)) else str(out)
    return subprocess.CompletedProcess(list(argv), rc, text, err)


def _make_fake_jwt(iss: str, aud: str, sub: str = "alice") -> str:
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    pld = base64.urlsafe_b64encode(json.dumps({"iss": iss, "aud": aud, "sub": sub}).encode()).decode().rstrip("=")
    return f"{hdr}.{pld}.sig"


class TestZeroNotImplementedAndLiveBackends(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.nordwerk = load_installation(NORDWERK_INST)
        cls.plan_nw = generate_matrix(cls.nordwerk, 23)
        cls.targets_nw = resolve_zentrale_targets(cls.nordwerk)
        cls.standalone = load_installation(FIXTURES_DIR / "standalone" / "installation.yaml")
        cls.targets_sa = resolve_zentrale_targets(cls.standalone)
        sa_streams = []
        for fixture in cls.plan_nw.streams:
            decl = copy.deepcopy(fixture.declaration)
            decl["stream"]["usesKernel"] = False
            sa_streams.append(dc_replace(fixture, declaration=decl))
        cls.plan_sa = dc_replace(cls.plan_nw, streams=tuple(sa_streams))

    def test_zero_not_implemented_error_in_full_probe_package(self) -> None:
        for py_file in sorted(FULL_PROBE_PKG_DIR.glob("*.py")):
            text = py_file.read_text(encoding="utf-8")
            self.assertNotIn(
                "NotImplementedError",
                text,
                msg=f"{py_file.name} must contain ZERO NotImplementedError stubs",
            )

    # ------------------------------------------------------------------
    # LiveOutageDrillBackend tests (PASS, FAIL, & try/finally restore)
    # ------------------------------------------------------------------

    def _build_live_outage_harness(
        self,
        *,
        installation_doc: Mapping[str, Any] | None = None,
        plan: MatrixPlan | None = None,
        targets: Sequence[ZentraleServiceTarget] | None = None,
        fail_workload_http_during_outage: bool = False,
        workload_ip_error: bool = False,
        fail_kernel_readyz: bool = False,
        git_stays_up_during_outage: bool = False,
        webhook_opens_during_outage: bool = False,
        webhook_override: tuple[int, str, str] | None = None,
        zero_controller_pods: bool = False,
        fail_break_glass: bool = False,
        raise_on_spiffe: bool = False,
        fail_post_oidc: bool = False,
    ) -> tuple[LiveOutageDrillBackend, dict[str, int]]:
        eff_inst_doc = installation_doc or self.nordwerk
        eff_plan = plan or self.plan_nw
        eff_targets = targets or self.targets_nw
        replicas_state: dict[str, int] = {
            f"{t.kind.lower()}/{t.namespace}/{t.name}": (2 if t.service_role == "identity" else 1)
            for t in eff_targets
        }
        inst = eff_inst_doc["installation"]
        core = inst.get("core")
        del_ns = inst["delivery"]["namespace"]
        ctrl_ns = inst["controller"]["namespace"]
        kernel_ns = core["kernel"]["service"].split("/", 1)[0] if isinstance(core, Mapping) else None
        bundle_ns, bundle_cm = (
            core["spiffeTrustBundleConfigMap"].split("/", 1) if isinstance(core, Mapping) else (None, None)
        )
        trust_domain = core["trustDomain"] if isinstance(core, Mapping) else None

        def _is_zentrale_down() -> bool:
            return all(v == 0 for v in replicas_state.values())

        def _exec(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
            args = list(argv)
            if args[0] == "kubectl":
                args = args[1:]
            while len(args) >= 2 and args[0] in {"--kubeconfig", "--context"}:
                args = args[2:]

            if args[:2] == ["auth", "whoami"]:
                return _cp(argv, 0, {"status": {"userInfo": {"username": "system:admin", "groups": ["system:masters"]}}})

            if args[:2] == ["auth", "can-i"]:
                if fail_break_glass:
                    return _cp(argv, 1, "no", "forbidden")
                return _cp(argv, 0, "yes\n")

            if args[0] == "scale":
                kind_name = args[1]
                ns = args[args.index("-n") + 1]
                rep = int(next(a.split("=", 1)[1] for a in args if a.startswith("--replicas=")))
                kind, name = kind_name.split("/", 1)
                replicas_state[f"{kind}/{ns}/{name}"] = rep
                return _cp(argv, 0, f"{kind_name} scaled")

            if args[:2] == ["create", "--raw"]:
                raw = args[2]
                if "/proxy/webhooks/git" in raw:
                    if webhook_override is not None:
                        rc, out_s, err_s = webhook_override
                        return _cp(argv, rc, out_s, err_s)
                    if webhook_opens_during_outage:
                        return _cp(argv, 0, '{"status":"checked","pr_number":0,"gate_open":true}')
                    return _cp(argv, 1, "", "Error from server (Unauthorized): 401 Unauthorized")
                return _cp(argv, 1, "", "404 NotFound")

            if args[:2] == ["get", "--raw"]:
                raw = args[2]
                if kernel_ns and "/proxy/readyz" in raw and kernel_ns in raw:
                    return _cp(argv, 1, "", "503 Service Unavailable") if fail_kernel_readyz else _cp(argv, 0, "ok")
                if kernel_ns and "/proxy/healthz" in raw and kernel_ns in raw:
                    return _cp(argv, 0, "ok")
                if "/pods/" in raw and "/proxy" in raw:
                    if workload_ip_error and _is_zentrale_down():
                        return _cp(argv, 1, "", "Error from server: dial tcp 10.244.0.15:8080: i/o timeout")
                    if fail_workload_http_during_outage and _is_zentrale_down():
                        return _cp(argv, 1, "", "503 Service Unavailable")
                    return _cp(argv, 0, "ok")
                return _cp(argv, 0, "ok")

            if args[0] == "get":
                res = args[1]
                ns = args[args.index("-n") + 1] if "-n" in args else None
                name = args[2] if len(args) > 2 and not args[2].startswith("-") else None

                # Zentrale Deployment/StatefulSet replica queries
                if name and ns and f"{res}/{ns}/{name}" in replicas_state:
                    rep = replicas_state[f"{res}/{ns}/{name}"]
                    return _cp(argv, 0, {"spec": {"replicas": rep}, "status": {"readyReplicas": rep}})

                if bundle_ns and res == "configmap" and ns == bundle_ns and name == bundle_cm:
                    return _cp(argv, 0, {"data": {"bundle.crt": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"}})

                if res == "csidriver" and name == "csi.spiffe.io":
                    return _cp(argv, 0, {"metadata": {"name": "csi.spiffe.io"}})

                if res == "clusterspiffeids.spire.spiffe.io":
                    if raise_on_spiffe and _is_zentrale_down():
                        raise RuntimeError("injected apiserver blip on ClusterSPIFFEID")
                    if not trust_domain:
                        return _cp(argv, 1, "", "error: the server doesn't have a resource type")
                    return _cp(
                        argv,
                        0,
                        {
                            "items": [
                                {
                                    "metadata": {"name": f"workspace-stream-{f.name}", "resourceVersion": "501"},
                                    "spec": {"spiffeIDTemplate": f"spiffe://{trust_domain}/stream/{f.name}"},
                                }
                                for f in eff_plan.streams
                            ]
                        },
                    )

                if res == "pod" and name and ns:
                    return _cp(
                        argv,
                        0,
                        {
                            "metadata": {"name": name, "uid": f"uid-cp-{ns}"},
                            "status": {"phase": "Running", "containerStatuses": [{"ready": True, "restartCount": 0}]},
                        },
                    )

                if kernel_ns and res == "pods" and ns == kernel_ns:
                    return _cp(
                        argv,
                        0,
                        {
                            "items": [
                                {
                                    "metadata": {"name": "kernel-node-0", "uid": "uid-kern-0"},
                                    "spec": {
                                        "containers": [
                                            {
                                                "name": "kernel-node",
                                                "ports": [{"name": "health", "containerPort": 8081}],
                                                "readinessProbe": {"httpGet": {"port": "health", "path": "/readyz"}},
                                            }
                                        ]
                                    },
                                    "status": {"phase": "Running", "containerStatuses": [{"ready": True, "restartCount": 0}]},
                                }
                            ]
                        },
                    )

                if res == "pods" and ns == ctrl_ns:
                    if zero_controller_pods:
                        return _cp(argv, 0, {"items": []})
                    return _cp(
                        argv,
                        0,
                        {
                            "items": [
                                {
                                    "metadata": {"name": "workspace-controller-0", "uid": "uid-ctrl-0"},
                                    "status": {"phase": "Running", "containerStatuses": [{"ready": True, "restartCount": 0}]},
                                }
                            ]
                        },
                    )

                if res == "pods" and ns:
                    fixture = next((f for f in eff_plan.streams if f.namespace == ns), None)
                    if fixture:
                        return _cp(
                            argv,
                            0,
                            {
                                "items": [
                                    {
                                        "metadata": {"name": f"app-{fixture.slug}-0", "uid": f"uid-wl-{fixture.name}"},
                                        "spec": {"containers": [{"name": "app", "ports": [{"containerPort": 8080}]}]},
                                        "status": {
                                            "phase": "Running",
                                            "containerStatuses": [{"ready": True, "restartCount": 0}],
                                        },
                                    }
                                ]
                            },
                        )

                if res == "applications.argoproj.io" and ns == del_ns:
                    return _cp(
                        argv,
                        0,
                        {
                            "items": [
                                {
                                    "metadata": {"name": f"stream-{f.name}", "resourceVersion": "701"},
                                    "status": {"sync": {"status": "Synced"}, "health": {"status": "Healthy"}},
                                }
                                for f in eff_plan.streams
                            ]
                        },
                    )

                # Optional CRDs absent gracefully vs core resources for DRIFT_WATCHED_KINDS
                if res in {"ciliumnetworkpolicies.cilium.io", "nodepools.karpenter.sh"}:
                    return _cp(argv, 1, "", "error: the server doesn't have a resource type")

                if res == "namespaces":
                    return _cp(
                        argv,
                        0,
                        {"items": [{"metadata": {"name": f.namespace, "resourceVersion": "101"}} for f in eff_plan.streams]},
                    )

                return _cp(
                    argv,
                    0,
                    {"items": [{"metadata": {"name": f"obj-{res}-{ns or 'cluster'}", "resourceVersion": "201"}}]},
                )

            return _cp(argv, 1, "", f"unexpected kubectl args: {args}")

        git_api_base = str(inst["git"]["apiUrl"]).rstrip("/")
        metrics_base = (
            str(core["metricsQuery"]).rstrip("/") if isinstance(core, Mapping) and core.get("metricsQuery") else ""
        )

        def _http(url: str, **kwargs: Any) -> HttpProbeResponse:
            if metrics_base and url.startswith(metrics_base):
                return HttpProbeResponse(status_code=200, body='{"status":"success"}')
            if url.startswith(git_api_base):
                if _is_zentrale_down() and not git_stays_up_during_outage:
                    return HttpProbeResponse(status_code=0, body="", error="connection refused")
                return HttpProbeResponse(status_code=200, body='{"version":"9.0.0"}')
            if ".well-known/openid-configuration" in url:
                if _is_zentrale_down() or fail_post_oidc:
                    return HttpProbeResponse(status_code=503, body="", error="unavailable")
                return HttpProbeResponse(
                    status_code=200,
                    body=json.dumps({"issuer": inst["identity"]["issuer"], "jwks_uri": f"{inst['identity']['issuer']}/jwks"}),
                )
            if url.endswith("/jwks"):
                return HttpProbeResponse(status_code=200, body=json.dumps({"keys": [{"kid": "k1", "kty": "RSA"}]}))
            if url.endswith("/v2/"):
                return HttpProbeResponse(
                    status_code=401,
                    body="",
                    headers={"Docker-Distribution-Api-Version": "registry/2.0"},
                )
            return HttpProbeResponse(status_code=404, body="")

        backend = LiveOutageDrillBackend(
            kubeconfig="/tmp/fake-kc.yaml",
            executor=_exec,
            http_requester=_http,
            poll_interval_seconds=0.0,
        )
        return backend, replicas_state

    def test_live_outage_drill_passes_end_to_end_including_break_glass_and_restore(self) -> None:
        backend, replicas_state = self._build_live_outage_harness()
        tx = run_zentrale_outage_drill(
            self.plan_nw, self.nordwerk, backend, targets=self.targets_nw, scale_timeout_seconds=1.0
        )
        self.assertTrue(tx.ok, msg=f"errors={tx.errors}")
        self.assertTrue(tx.restoration_complete)
        self.assertEqual(tx.restored_replicas, tx.pre_outage_replicas)
        self.assertTrue(all(v > 0 for v in replicas_state.values()))
        step_phases = [s.phase for s in tx.steps]
        self.assertIn("outage_host_break_glass", step_phases)
        self.assertIn("post_outage_recovery", step_phases)

    def test_live_outage_drill_faults_fail_closed_and_always_restore_zentrale(self) -> None:
        fault_cases = (
            ("workload_503", {"fail_workload_http_during_outage": True}, "serving=False"),
            ("kernel_readyz_503", {"fail_kernel_readyz": True}, "kernelMtls=False"),
            ("git_not_isolated", {"git_stays_up_during_outage": True}, "W35 fail-closed violation"),
            ("webhook_opens", {"webhook_opens_during_outage": True}, "W35 fail-closed violation"),
            ("break_glass_denied", {"fail_break_glass": True}, "host break-glass"),
            ("mid_drill_exception", {"raise_on_spiffe": True}, "injected apiserver blip"),
            ("post_oidc_503", {"fail_post_oidc": True}, "oidcLogin=False"),
        )
        for label, kwargs, expected_err in fault_cases:
            with self.subTest(fault=label):
                backend, replicas_state = self._build_live_outage_harness(**kwargs)
                tx = run_zentrale_outage_drill(
                    self.plan_nw, self.nordwerk, backend, targets=self.targets_nw, scale_timeout_seconds=1.0
                )
                self.assertFalse(tx.ok)
                self.assertTrue(tx.restoration_complete, msg=f"{label}: Zentrale MUST restore in finally")
                self.assertTrue(all(v > 0 for v in replicas_state.values()))
                self.assertTrue(
                    any(expected_err in e for e in tx.errors),
                    msg=f"{label}: expected {expected_err!r} in {tx.errors!r}",
                )

    # ------------------------------------------------------------------
    # LiveProbeBackend tests (U18, WS3b boundary checks, U12/U15/U16/U17, EKS vs k3s)
    # ------------------------------------------------------------------

    def _build_live_probe_backend(
        self,
        *,
        host_major: str = "1",
        host_minor: str = "35",
        vap_ga: bool = True,
        apf_ga: bool = True,
        eks_class: bool = False,
        eks_instance_type: str = "m7i.metal-24xl",
        eks_sandboxed_runtime_label: str | None = None,
        gateway_crd_present: bool = False,
        plant_fault: str | None = None,
        oidc_token_provider: Any = None,
        state_out: dict[str, Any] | None = None,
    ) -> LiveProbeBackend:
        inst = self.nordwerk["installation"]
        prefix = inst["labelPrefix"]
        trust_domain = inst["core"]["trustDomain"]
        del_ns = inst["delivery"]["namespace"]
        ctrl_ns = inst["controller"]["namespace"]
        gw_ns = inst["core"]["gateway"]["service"].split("/", 1)[0]
        entry_gw_ns, entry_gw_name = inst["entry"]["gateway"].split("/", 1)
        identity_host = urlparse(str(inst["identity"]["issuer"])).hostname or ""
        data_classes = list(inst["dataClasses"])
        clearance = inst["hostedModelClearance"]
        clearance_idx = data_classes.index(clearance)
        fake_kc_yaml = yaml.safe_dump(
            {
                "apiVersion": "v1",
                "kind": "Config",
                "clusters": [{"name": "vc", "cluster": {"server": "https://vc.local:443", "certificate-authority-data": "Q0E="}}],
                "contexts": [{"name": "vc", "context": {"cluster": "vc", "user": "admin"}}],
                "current-context": "vc",
                "users": [
                    {
                        "name": "admin",
                        "user": {
                            "client-certificate-data": "Q0VSVA==",
                            "client-key-data": "S0VZ",
                        },
                    }
                ],
            }
        )
        fake_kc_b64 = base64.b64encode(fake_kc_yaml.encode("utf-8")).decode("ascii")
        by_ns = {f.namespace: f for f in self.plan_nw.streams}
        by_name = {f.name: f for f in self.plan_nw.streams}

        state: dict[str, Any] = {
            "identity_replicas": 2,
            "cp_replicas": 1,
            "cp_uid_seq": 1,
            "cp_upgraded": False,
            "u17_app_deleted": False,
            "whoami_calls": [],
            "oidc_kubeconfigs": [],
            "nodepool_selectors": [],
            "last_sts_patch": None,
            "restore_pvcs_applied": [],
            "restore_pvcs_deleted": [],
            "scale_history": [],
        }
        if state_out is not None:
            state_out.update(state)
            state = state_out

        def _exec(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
            args = list(argv)
            if args[0] == "kubectl":
                args = args[1:]
            kubeconfig_used: str | None = None
            while len(args) >= 2 and args[0] in {"--kubeconfig", "--context"}:
                if args[0] == "--kubeconfig":
                    kubeconfig_used = args[1]
                args = args[2:]

            is_vc = bool(kubeconfig_used and ("vc-kc-" in kubeconfig_used or "vc-oidc-" in kubeconfig_used))

            if args[:2] == ["create", "--raw"]:
                raw = args[2]
                if "/proxy/webhooks/git" in raw:
                    if plant_fault == "w35_open_webhook":
                        return _cp(argv, 0, '{"status":"checked","pr_number":0,"gate_open":true}')
                    if plant_fault == "w35_404_webhook":
                        return _cp(argv, 1, "", "Error from server (NotFound): 404 page not found")
                    if plant_fault == "w35_405_webhook":
                        return _cp(argv, 1, "", "Error from server: 405 Method Not Allowed")
                    return _cp(argv, 1, "", "Error from server (Unauthorized): 401 Unauthorized")
                return _cp(argv, 1, "", "404 NotFound")

            if args[:2] == ["get", "--raw"]:
                raw = args[2]
                if raw == "/version":
                    if is_vc:
                        ver = "v1.36.6" if state["cp_upgraded"] else "v1.35.10"
                        return _cp(argv, 0, {"major": "1", "minor": "36" if state["cp_upgraded"] else "35", "gitVersion": ver})
                    return _cp(argv, 0, {"major": host_major, "minor": host_minor, "gitVersion": f"v{host_major}.{host_minor}.10+k3s1"})
                if raw == "/apis/admissionregistration.k8s.io/v1":
                    if not vap_ga:
                        return _cp(argv, 1, "", "404 page not found")
                    return _cp(
                        argv,
                        0,
                        {"resources": [{"name": "validatingadmissionpolicies"}, {"name": "validatingadmissionpolicybindings"}]},
                    )
                if raw == "/apis/flowcontrol.apiserver.k8s.io/v1":
                    if not apf_ga:
                        return _cp(argv, 1, "", "404 page not found")
                    return _cp(
                        argv,
                        0,
                        {"resources": [{"name": "flowschemas"}, {"name": "prioritylevelconfigurations"}]},
                    )
                # API discovery endpoints used by _crd_exists (H3)
                if raw == "/apis/gateway.networking.k8s.io":
                    return _cp(argv, 0, {"preferredVersion": {"version": "v1alpha2"}})
                if raw == "/apis/gateway.networking.k8s.io/v1alpha2":
                    return _cp(argv, 0, {"resources": [{"name": "tlsroutes"}]})
                if raw == "/apis/spire.spiffe.io":
                    return _cp(argv, 0, {"preferredVersion": {"version": "v1alpha1"}})
                if raw == "/apis/spire.spiffe.io/v1alpha1":
                    return _cp(argv, 0, {"resources": [{"name": "clusterspiffeids"}]})
                if raw == "/apis/cilium.io":
                    if eks_class:
                        return _cp(argv, 0, {"preferredVersion": {"version": "v2"}})
                    return _cp(argv, 1, "", "Error from server (NotFound): 404 page not found")
                if raw == "/apis/cilium.io/v2":
                    return _cp(argv, 0, {"resources": [{"name": "ciliumnetworkpolicies"}]})
                if raw == "/apis/karpenter.sh":
                    if plant_fault == "crd_forbidden":
                        return _cp(argv, 1, "", "Error from server (Forbidden): 403 Forbidden")
                    if eks_class:
                        return _cp(argv, 0, {"preferredVersion": {"version": "v1"}})
                    return _cp(argv, 1, "", "Error from server (NotFound): 404 page not found")
                if raw == "/apis/karpenter.sh/v1":
                    return _cp(argv, 0, {"resources": [{"name": "nodepools"}]})
                if raw == "/apis/snapshot.storage.k8s.io":
                    if eks_class:
                        return _cp(argv, 0, {"preferredVersion": {"version": "v1"}})
                    return _cp(argv, 1, "", "Error from server (NotFound): 404 page not found")
                if raw == "/apis/snapshot.storage.k8s.io/v1":
                    return _cp(argv, 0, {"resources": [{"name": "volumesnapshots"}, {"name": "volumesnapshotclasses"}]})
                if raw == "/apis/agentgateway.dev":
                    if gateway_crd_present:
                        return _cp(argv, 0, {"preferredVersion": {"version": "v1alpha1"}})
                    return _cp(argv, 1, "", "Error from server (NotFound): 404 page not found")
                if raw == "/apis/agentgateway.dev/v1alpha1":
                    return _cp(argv, 0, {"resources": [{"name": "agentgatewaypolicies"}]})
                if "/proxy/configz" in raw:
                    if plant_fault == "w30_configz_forbidden":
                        return _cp(argv, 1, "", "Error from server (Forbidden): 403 Forbidden")
                    return _cp(argv, 0, {"kubeletconfig": {"podPidsLimit": 0 if plant_fault == "w30_pids" else 1024}})
                if "/proxy/healthz" in raw or "/proxy/readyz" in raw:
                    return _cp(argv, 0, "ok")
                return _cp(argv, 1, "", f"404 unknown raw path {raw}")

            if args[:2] == ["auth", "whoami"] and not is_vc:
                return _cp(argv, 0, {"status": {"userInfo": {"username": "system:admin", "groups": ["system:masters"]}}})

            if args[:2] == ["auth", "can-i"] and not is_vc:
                return _cp(argv, 0, "yes\n")

            if args[:2] == ["auth", "whoami"] and is_vc:
                state["whoami_calls"].append(list(argv))
                if kubeconfig_used and Path(kubeconfig_used).exists():
                    state["oidc_kubeconfigs"].append(yaml.safe_load(Path(kubeconfig_used).read_text(encoding="utf-8")))
                if plant_fault == "u12_reject_token":
                    return _cp(argv, 1, "", "Unauthorized")
                if plant_fault == "u12_admin_cert_whoami":
                    return _cp(argv, 0, {"status": {"userInfo": {"username": "kubernetes-admin"}}})
                return _cp(argv, 0, {"status": {"userInfo": {"username": "oidc:alice"}}})

            if args[0] == "scale":
                target = args[1]
                rep = int(next(a.split("=", 1)[1] for a in args if a.startswith("--replicas=")))
                state["scale_history"].append((target, rep))
                if "idp" in target:
                    if rep == 0 and plant_fault == "u12_scale_identity_crash":
                        raise RuntimeError("injected identity scale failure")
                    state["identity_replicas"] = rep
                else:
                    state["cp_replicas"] = rep
                    if rep == 1:
                        state["cp_uid_seq"] += 1
                return _cp(argv, 0, "scaled")

            if args[0] == "patch" and args[1] == "statefulset":
                p_idx = args.index("-p")
                state["last_sts_patch"] = json.loads(args[p_idx + 1])
                state["cp_upgraded"] = True
                return _cp(argv, 0, "patched")

            if args[:2] == ["rollout", "status"]:
                return _cp(argv, 1, "", "rollout failed") if plant_fault == "u18_rollout_fail" else _cp(argv, 0, "successfully rolled out")

            if args[0] == "apply":
                f_idx = args.index("-f")
                doc = json.loads(Path(args[f_idx + 1]).read_text(encoding="utf-8"))
                if doc.get("kind") == "PersistentVolumeClaim":
                    if plant_fault == "u16_restore_crash":
                        raise RuntimeError("injected restore PVC crash")
                    state["restore_pvcs_applied"].append(doc)
                return _cp(argv, 0, "applied")

            if args[0] == "annotate":
                if plant_fault != "u17_restore_timeout":
                    state["u17_app_deleted"] = False
                return _cp(argv, 0, "annotated")

            if args[0] == "delete" and args[1] == "application.argoproj.io":
                state["u17_app_deleted"] = True
                return _cp(argv, 0, "deleted")

            if args[0] == "delete" and args[1] == "pvc":
                state["restore_pvcs_deleted"].append(args[2])
                return _cp(argv, 0, "deleted")

            if args[0] == "exec":
                if "uname" in args:
                    return _cp(argv, 0, "6.12.10-host" if plant_fault == "u15_same_kernel" else "6.12.10-kata-guest")
                if "sqlite3" in args:
                    return _cp(argv, 0, "1\ncorrupt\n" if plant_fault == "sqlite_corrupt" else "1\nok\n")
                return _cp(argv, 0, "")

            if args[0] == "get":
                res = args[1]
                ns = args[args.index("-n") + 1] if "-n" in args else None
                name = args[2] if len(args) > 2 and not args[2].startswith("-") else None

                # Virtual cluster sentinel reads
                if is_vc:
                    if res == "configmap" and name == "u17-sentinel":
                        if state["u17_app_deleted"] and plant_fault == "u17_deletes_vcm":
                            return _cp(argv, 1, "", "NotFound")
                        return _cp(argv, 0, {"data": {"marker": "intact"}})
                    if res == "configmap" and name == "u18-sentinel":
                        val = "corrupted" if (state["cp_upgraded"] and plant_fault == "u18_corrupt_cm") else "intact"
                        return _cp(argv, 0, {"data": {"marker": val}})
                    return _cp(argv, 0, {"metadata": {"name": name or "sentinel"}})

                # Identity Deployment replicas
                if res in {"deployment", "statefulset"} and ns == "id-sys":
                    rep = state["identity_replicas"]
                    return _cp(argv, 0, {"spec": {"replicas": rep}, "status": {"readyReplicas": rep}})

                # RuntimeClass / Karpenter / VolumeSnapshot / Gateway CRD presence
                if res == "runtimeclass":
                    return _cp(argv, 0 if eks_class else 1, {} if eks_class else "", "" if eks_class else "NotFound")
                if res in {"volumesnapshots.snapshot.storage.k8s.io", "volumesnapshotclasses.snapshot.storage.k8s.io"}:
                    if not eks_class:
                        return _cp(argv, 1, "", "the server doesn't have a resource type")
                    if name:
                        return _cp(argv, 0, {"metadata": {"name": name}, "status": {"readyToUse": True}})
                    ts = "2020-01-01T00:00:00Z" if plant_fault == "w39_stale" else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    return _cp(argv, 0, {"items": [{"metadata": {"name": "snap-1", "creationTimestamp": ts}, "status": {"readyToUse": True}}]})
                if res == "agentgatewaypolicies.agentgateway.dev":
                    if not gateway_crd_present:
                        return _cp(argv, 1, "", "the server doesn't have a resource type")
                    items: list[dict[str, Any]] = []
                    for f in self.plan_nw.streams:
                        items.append({"metadata": {"name": f"workspace-stream-{f.name}", "namespace": gw_ns}})
                        if data_classes.index(f.declaration["stream"]["dataClass"]) > clearance_idx:
                            items.append(
                                {
                                    "metadata": {"name": f"workspace-stream-{f.name}-hosted-deny", "namespace": gw_ns},
                                    "spec": {"traffic": {"directResponse": {"status": 403}}},
                                }
                            )
                    return _cp(argv, 0, {"items": items})

                if res == "nodes":
                    if "-l" in args and "karpenter.sh/nodepool=" in args[args.index("-l") + 1]:
                        state["nodepool_selectors"].append(args[args.index("-l") + 1])
                        return _cp(argv, 0, {"items": []})
                    if eks_class:
                        node_a_labels: dict[str, str] = {
                            "topology.kubernetes.io/zone": "eu-central-1a",
                            "node.kubernetes.io/instance-type": eks_instance_type,
                            "karpenter.k8s.aws/ec2nodeclass": inst["pools"]["own"]["sandboxedNodeClass"],
                        }
                        if eks_sandboxed_runtime_label is not None:
                            node_a_labels[f"{prefix}/runtime"] = eks_sandboxed_runtime_label
                        return _cp(
                            argv,
                            0,
                            {
                                "items": [
                                    {
                                        "metadata": {
                                            "name": "node-az-a",
                                            "labels": node_a_labels,
                                        },
                                        "status": {"nodeInfo": {"kernelVersion": "6.12.10-host"}},
                                    },
                                    {
                                        "metadata": {
                                            "name": "node-az-b",
                                            "labels": {"topology.kubernetes.io/zone": "eu-central-1b"},
                                        },
                                        "status": {"nodeInfo": {"kernelVersion": "6.12.10-host"}},
                                    },
                                ]
                            },
                        )
                    return _cp(
                        argv,
                        0,
                        {"items": [{"metadata": {"name": "k3s-single", "labels": {}}, "status": {"nodeInfo": {"kernelVersion": "6.8.0"}}}]},
                    )

                if res == "node" and name:
                    single_node_labels: dict[str, str] = {
                        "topology.kubernetes.io/zone": "eu-central-1a",
                        "node.kubernetes.io/instance-type": eks_instance_type,
                        "karpenter.k8s.aws/ec2nodeclass": inst["pools"]["own"]["sandboxedNodeClass"],
                    }
                    if eks_sandboxed_runtime_label is not None:
                        single_node_labels[f"{prefix}/runtime"] = eks_sandboxed_runtime_label
                    return _cp(
                        argv,
                        0,
                        {
                            "metadata": {
                                "name": name,
                                "labels": single_node_labels,
                            },
                            "status": {"nodeInfo": {"kernelVersion": "6.12.10-host"}},
                        },
                    )

                if res == "validatingadmissionpolicies.admissionregistration.k8s.io":
                    names = [
                        "workspace-admission-a1-placement",
                        "workspace-admission-a2-runtime",
                        "workspace-admission-a3-priority",
                        "workspace-admission-a4-services",
                        "workspace-admission-a5-task-label",
                        "workspace-admission-a6-namespace-guard",
                        "workspace-admission-a7-grace-period",
                        "workspace-admission-a8-pod-security-csi",
                        "workspace-admission-delivery-secrets",
                    ]
                    return _cp(argv, 0, {"items": [{"metadata": {"name": n}} for n in names]})

                if res == "validatingadmissionpolicybindings.admissionregistration.k8s.io":
                    names = [
                        "workspace-admission-a1-placement",
                        "workspace-admission-a2-runtime",
                        "workspace-admission-a3-priority",
                        "workspace-admission-a4-services",
                        "workspace-admission-a5-task-label",
                        "workspace-admission-a6-namespace-guard",
                        "workspace-admission-a7-grace-period",
                        "workspace-admission-a8-pod-security-csi",
                        "workspace-admission-delivery-secrets",
                    ]
                    return _cp(
                        argv,
                        0,
                        {"items": [{"spec": {"policyName": n, "validationActions": ["Deny"]}} for n in names]},
                    )

                if res == "prioritylevelconfigurations.flowcontrol.apiserver.k8s.io" and name == "workspace-syncers":
                    borrow = 10 if plant_fault == "w27_apf_borrow" else 0
                    return _cp(
                        argv,
                        0,
                        {"spec": {"type": "Limited", "limited": {"borrowingLimitPercent": borrow, "lendablePercent": 0}}},
                    )

                if res == "flowschemas.flowcontrol.apiserver.k8s.io" and name:
                    sname = name.removeprefix("workspace-syncer-")
                    f = by_name[sname]
                    return _cp(
                        argv,
                        0,
                        {
                            "spec": {
                                "priorityLevelConfiguration": {"name": "workspace-syncers"},
                                "distinguisherMethod": {"type": "ByUser"},
                                "rules": [
                                    {
                                        "subjects": [
                                            {
                                                "kind": "ServiceAccount",
                                                "serviceAccount": {"name": f.release_name, "namespace": f.namespace},
                                            }
                                        ]
                                    }
                                ],
                            }
                        },
                    )

                if res == "clusterspiffeids.spire.spiffe.io" and name:
                    sname = name.removeprefix("workspace-stream-")
                    f = by_name[sname]
                    tmpl = f"spiffe://{trust_domain}/stream/{f.name}/extra" if plant_fault == "w17_3seg" else f"spiffe://{trust_domain}/stream/{f.name}"
                    pod_sel = {} if plant_fault == "w17_broad_sel" else {"vcluster.loft.sh/managed-by": f.release_name}
                    return _cp(
                        argv,
                        0,
                        {
                            "spec": {
                                "spiffeIDTemplate": tmpl,
                                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": f.namespace}},
                                "podSelector": {"matchLabels": pod_sel},
                            }
                        },
                    )

                if res == "clusterrolebindings.rbac.authorization.k8s.io":
                    if plant_fault == "w29_no_crbs":
                        return _cp(argv, 0, {"items": []})
                    items_crb = []
                    for f in self.plan_nw.streams:
                        role_name = (
                            "cluster-admin"
                            if plant_fault in {"w29_cluster_admin", "w29_vc_vc_cluster_admin"}
                            else f"vc-{f.name}-cr"
                        )
                        sa_name = f"vc-{f.release_name}" if plant_fault == "w29_vc_vc_cluster_admin" else f.release_name
                        items_crb.append(
                            {
                                "metadata": {"name": f"vc-{f.name}-crb"},
                                "roleRef": {"kind": "ClusterRole", "name": role_name},
                                "subjects": [{"kind": "ServiceAccount", "name": sa_name, "namespace": f.namespace}],
                            }
                        )
                    return _cp(argv, 0, {"items": items_crb})

                if res == "clusterroles.rbac.authorization.k8s.io" and name:
                    if plant_fault == "w29_secrets":
                        rules = [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}]
                    elif plant_fault == "w29_nodes":
                        rules = [{"apiGroups": [""], "resources": ["nodes", "storageclasses"], "verbs": ["get", "list"]}]
                    else:
                        rules = [{"apiGroups": [""], "resources": ["services", "endpoints"], "verbs": ["get", "list", "watch"]}]
                    return _cp(argv, 0, {"metadata": {"name": name}, "rules": rules})

                if res == "rolebindings.rbac.authorization.k8s.io":
                    if plant_fault == "w29_wildcard_role" and ns in by_ns:
                        f = by_ns[ns]
                        return _cp(
                            argv,
                            0,
                            {
                                "items": [
                                    {
                                        "metadata": {"name": f"{f.release_name}-rb"},
                                        "roleRef": {"kind": "Role", "name": f"{f.release_name}-role"},
                                        "subjects": [{"kind": "ServiceAccount", "name": f.release_name, "namespace": ns}],
                                    }
                                ]
                            },
                        )
                    return _cp(argv, 0, {"items": []})

                if res == "roles.rbac.authorization.k8s.io" and name:
                    return _cp(
                        argv,
                        0,
                        {
                            "metadata": {"name": name},
                            "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}],
                        },
                    )

                if res == "ciliumnetworkpolicies.cilium.io":
                    clean_id_host = identity_host.rstrip(".").lower()
                    expected_names = list(
                        dict.fromkeys(
                            c
                            for c in (
                                clean_id_host,
                                f"{clean_id_host}.{ns}.svc.cluster.local",
                                f"{clean_id_host}.svc.cluster.local",
                                f"{clean_id_host}.cluster.local",
                            )
                            if len(c) <= 253
                        )
                    )
                    f_obj = by_ns.get(ns)
                    rel = f_obj.release_name if f_obj else f"vc-{ns.removeprefix('stream-')}"
                    dns_entries: list[dict[str, str]] = [{"matchName": n} for n in expected_names]
                    if plant_fault == "w26_cnp_wildcard":
                        dns_entries.append({"matchPattern": "*.svc"})
                    elif plant_fault == "w26_cnp_missing_ndots":
                        dns_entries = [{"matchName": clean_id_host}]
                    ep_sel: dict[str, Any] = (
                        {}
                        if plant_fault == "w26_cnp_broad_selector"
                        else {
                            "matchLabels": {"app": "vcluster", "release": rel},
                            "matchExpressions": [
                                {"key": "vcluster.loft.sh/managed-by", "operator": "DoesNotExist"}
                            ],
                        }
                    )
                    cp_cnp = {
                        "metadata": {"name": "allow-control-plane-cni-egress", "namespace": ns},
                        "spec": {
                            "endpointSelector": ep_sel,
                            "egress": [{"toPorts": [{"rules": {"dns": dns_entries}}]}],
                        },
                    }
                    if name == "allow-control-plane-cni-egress":
                        return _cp(argv, 0, cp_cnp)
                    items = [cp_cnp]
                    if plant_fault == "w26_cnp_rogue_policy":
                        items.append(
                            {
                                "metadata": {"name": "rogue-open-dns", "namespace": ns},
                                "spec": {"endpointSelector": {}, "egress": [{"toEntities": ["world"]}]},
                            }
                        )
                    return _cp(argv, 0, {"items": items})

                if res == "tlsroutes.gateway.networking.k8s.io":
                    if ns and ns in by_ns:
                        f = by_ns[ns]
                        host = "wrong.example.org" if plant_fault == "w24_bad_tlsroute" else f"{f.name}.{inst['entry']['domain']}"
                        return _cp(
                            argv,
                            0,
                            {
                                "items": [
                                    {
                                        "metadata": {"name": f.release_name, "namespace": ns},
                                        "spec": {
                                            "hostnames": [host],
                                            "parentRefs": [{"name": entry_gw_name, "namespace": entry_gw_ns}],
                                        },
                                    }
                                ]
                            },
                        )
                    return _cp(argv, 0, {"items": []})

                if res == "namespace" and name in by_ns:
                    f = by_ns[name]
                    psa = "privileged" if plant_fault == "w4_psa" else "restricted"
                    labels = {
                        "pod-security.kubernetes.io/enforce": psa,
                        "pod-security.kubernetes.io/audit": "restricted",
                        "pod-security.kubernetes.io/warn": "restricted",
                        "app.kubernetes.io/part-of": "workspace-boundary",
                        f"{prefix}/stream": f.name,
                        f"{prefix}/pool": f.declaration["stream"]["pool"],
                        f"{prefix}/uses-kernel": str(bool(f.declaration["stream"]["usesKernel"])).lower(),
                    }
                    if plant_fault == "w13_missing_label":
                        labels.pop("app.kubernetes.io/part-of")
                    return _cp(
                        argv,
                        0,
                        {
                            "metadata": {
                                "name": name,
                                "uid": f"uid-ns-{name}",
                                "annotations": {"argocd.argoproj.io/sync-options": "Prune=false,Delete=false"},
                                "labels": labels,
                            }
                        },
                    )

                if res == "limitrange" and ns in by_ns:
                    return _cp(argv, 0, {"items": [] if plant_fault == "w4_no_lr" else [{"metadata": {"name": "workload-defaults"}}]})

                if res == "resourcequota" and ns in by_ns:
                    storage_hard: dict[str, str] = {"services.loadbalancers": "0", "services.nodeports": "0"}
                    if plant_fault == "w23_ephemeral_quota":
                        storage_hard["requests.ephemeral-storage"] = "10Gi"
                    return _cp(
                        argv,
                        0,
                        {
                            "items": [
                                {
                                    "metadata": {"name": "control-plane-quota"},
                                    "spec": {
                                        "scopeSelector": {
                                            "matchExpressions": [
                                                {"scopeName": "PriorityClass", "operator": "In", "values": ["workspace-control-plane"]}
                                            ]
                                        }
                                    },
                                },
                                {
                                    "metadata": {"name": "workload-quota"},
                                    "spec": {
                                        "scopeSelector": {
                                            "matchExpressions": [
                                                {"scopeName": "PriorityClass", "operator": "NotIn", "values": ["workspace-control-plane"]}
                                            ]
                                        }
                                    },
                                },
                                {"metadata": {"name": "storage-objects-quota"}, "spec": {"hard": storage_hard}},
                            ]
                        },
                    )

                if res == "networkpolicy" and ns in by_ns:
                    f = by_ns[ns]
                    items_np: list[dict[str, Any]] = [
                        {
                            "metadata": {"name": "default-deny-all", "labels": {"app.kubernetes.io/part-of": "workspace-layer"}},
                            "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
                        },
                        {
                            "metadata": {"name": "allow-workload-to-control-plane"},
                            "spec": {
                                "podSelector": {"matchLabels": {"vcluster.loft.sh/managed-by": f.release_name}},
                                "egress": [{"to": [{"podSelector": {"matchLabels": {"app": "vcluster"}}}], "ports": [{"port": 8443}]}],
                            },
                        },
                        {
                            "metadata": {"name": "allow-workload-to-coredns"},
                            "spec": {
                                "podSelector": {"matchLabels": {"vcluster.loft.sh/managed-by": f.release_name}},
                                "egress": [{"to": [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": "coredns"}}}], "ports": [{"port": 1053}]}],
                            },
                        },
                    ]
                    if plant_fault == "w24_synced_np":
                        items_np.append(
                            {
                                "metadata": {
                                    "name": "tenant-netpol-x-default",
                                    "labels": {"vcluster.loft.sh/managed-by": f.release_name},
                                },
                                "spec": {},
                            }
                        )
                    if plant_fault == "w26_host_dns":
                        items_np.append(
                            {
                                "metadata": {"name": "rogue-dns-egress"},
                                "spec": {
                                    "podSelector": {"matchLabels": {"vcluster.loft.sh/managed-by": f.release_name}},
                                    "egress": [
                                        {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}]}
                                    ],
                                },
                            }
                        )
                    if plant_fault == "w26_broad_selector":
                        items_np.append(
                            {
                                "metadata": {"name": "rogue-broad-egress"},
                                "spec": {
                                    "podSelector": {},
                                    "egress": [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}],
                                },
                            }
                        )
                    if plant_fault == "w26_empty_peer":
                        items_np.append(
                            {
                                "metadata": {"name": "rogue-empty-peer"},
                                "spec": {
                                    "podSelector": {"matchLabels": {"vcluster.loft.sh/managed-by": f.release_name}},
                                    "egress": [{"to": [{}]}],
                                },
                            }
                        )
                    return _cp(argv, 0, {"items": items_np})

                if res == "configmap" and ns in by_ns and name:
                    f = by_ns[ns]
                    st = f.declaration["stream"]
                    if name == "coredns":
                        corefile = ".:1053 {\n  forward . /etc/resolv.conf\n}" if plant_fault == "w27_forward" else ".:1053 {\n  kubernetes cluster.local\n}"
                        return _cp(argv, 0, {"data": {"Corefile": corefile}})
                    if name == f"{f.release_name}-oidc-auth":
                        aud = inst["core"]["kernelAudience"] if plant_fault == "w23_bad_aud" else f.namespace
                        cfg = {
                            "apiVersion": "apiserver.config.k8s.io/v1",
                            "kind": "AuthenticationConfiguration",
                            "jwt": [
                                {
                                    "issuer": {"url": inst["identity"]["issuer"], "audiences": [aud]},
                                    "claimMappings": {"username": {"claim": "sub", "prefix": "oidc:"}, "groups": {"claim": inst["identity"]["groupClaim"], "prefix": ""}},
                                }
                            ],
                        }
                        return _cp(argv, 0, {"data": {"authentication-config.yaml": yaml.safe_dump(cfg)}})
                    if name == f"workspace-gateway-{f.name}":
                        allowed = data_classes.index(st["dataClass"]) <= clearance_idx
                        if plant_fault == "w10_allow_elevated" and not allowed:
                            allowed = True
                        pol = {
                            "stream": f.name,
                            "dataClass": st["dataClass"],
                            "hostedModelClearance": clearance,
                            "hostedModelsAllowed": allowed,
                            "modelTokensPerDay": st["modelTokensPerDay"],
                            "installationModelTokensPerDay": inst["modelTokensPerDay"],
                            "spiffeId": f"spiffe://{trust_domain}/stream/{f.name}",
                            "bindingAdapterRoutesDenied": True,
                            "stepGrantRequired": bool(st["usesKernel"]),
                        }
                        return _cp(argv, 0, {"data": {"policy.yaml": yaml.safe_dump(pol)}})

                if res == "statefulset" and ns in by_ns and name:
                    f = by_ns[ns]
                    sa_iss = f"--service-account-issuer=https://sa.{f.name}.{inst['entry']['domain']}"
                    sa_name = f"vc-{f.release_name}" if plant_fault == "w29_vc_vc_cluster_admin" else f.release_name
                    return _cp(
                        argv,
                        0,
                        {
                            "metadata": {"name": name, "uid": f"uid-sts-{name}"},
                            "spec": {
                                "replicas": 1,
                                "template": {
                                    "spec": {
                                        "serviceAccountName": sa_name,
                                        "priorityClassName": "workspace-control-plane",
                                        "volumes": [{"name": "oidc-auth", "configMap": {"name": f"{f.release_name}-oidc-auth"}}],
                                        "containers": [
                                            {
                                                "name": "syncer",
                                                "image": "registry.nordwerk.example.org/mirror/loft-sh/vcluster-oss:0.37.7@sha256:" + "3" * 64,
                                                "args": [sa_iss],
                                            }
                                        ],
                                    }
                                },
                            },
                            "status": {"readyReplicas": 1},
                        },
                    )

                if res == "deployment" and ns in by_ns and name == "coredns":
                    return _cp(argv, 0, {"spec": {"replicas": 1}, "status": {"readyReplicas": 1}})

                if res == "deployments" and ns == ctrl_ns:
                    return _cp(
                        argv,
                        0,
                        {
                            "items": [
                                {
                                    "metadata": {"name": "workspace-controller"},
                                    "spec": {"template": {"spec": {"containers": [{"env": [{"name": "WORKSPACE_CONTROLLER_KERNEL_URL", "value": "https://kern"}]}]}}},
                                    "status": {"readyReplicas": 2},
                                }
                            ]
                        },
                    )

                if res == "service" and ns in by_ns:
                    if name:
                        return _cp(argv, 0, {"metadata": {"name": name, "uid": f"uid-svc-{name}"}, "spec": {"type": "ClusterIP"}})
                    return _cp(argv, 0, {"items": [{"metadata": {"name": by_ns[ns].release_name, "uid": f"uid-svc-{ns}"}, "spec": {"type": "ClusterIP"}}]})

                if res == "pvc" and ns in by_ns:
                    if name and name.startswith("u16-restore-"):
                        return _cp(argv, 0, {"metadata": {"name": name}, "status": {"phase": "Bound"}})
                    return _cp(argv, 0, {"items": [{"metadata": {"name": f"data-{by_ns[ns].release_name}-0", "uid": f"uid-pvc-{ns}"}}]})

                if res == "secret" and ns in by_ns and name == f"{by_ns[ns].release_name}-access":
                    return _cp(argv, 0, {"data": {"config": fake_kc_b64}})

                if res == "secret" and ns in {del_ns, ctrl_ns} and name:
                    return _cp(argv, 0, {"metadata": {"name": name}})

                if res == "applicationset.argoproj.io" and ns == del_ns and name == "workspace-streams":
                    return _cp(
                        argv,
                        0,
                        {
                            "metadata": {"name": name, "namespace": del_ns},
                            "spec": {"syncPolicy": {"preserveResourcesOnDeletion": True}},
                        },
                    )

                if res == "application.argoproj.io" and ns == del_ns and name:
                    if state["u17_app_deleted"]:
                        return _cp(argv, 1, "", "NotFound")
                    return _cp(
                        argv,
                        0,
                        {
                            "metadata": {"name": name, "namespace": del_ns, "finalizers": []},
                            "spec": {"syncPolicy": {"automated": {"prune": True, "selfHeal": True}}},
                        },
                    )

                if res == "cronjobs.batch" and ns in by_ns:
                    return _cp(argv, 0, {"items": [{"metadata": {"name": "control-plane-snapshot"}, "spec": {"concurrencyPolicy": "Forbid"}}]})

                if res == "jobs.batch" and ns in by_ns:
                    return _cp(
                        argv,
                        0,
                        {
                            "items": [
                                {
                                    "metadata": {"name": "cp-presync-snap", "annotations": {"argocd.argoproj.io/hook": "PreSync"}},
                                    "status": {"succeeded": 1},
                                }
                            ]
                        },
                    )

                if res == "pod" and ns in by_ns and name:
                    if state["cp_replicas"] == 0:
                        return _cp(argv, 1, "", "NotFound")
                    return _cp(
                        argv,
                        0,
                        {
                            "metadata": {
                                "name": name,
                                "uid": f"uid-cp-{ns}-{state['cp_uid_seq']}",
                                "creationTimestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                            },
                            "spec": {"nodeName": "node-az-a"},
                            "status": {"phase": "Running", "containerStatuses": [{"ready": True, "restartCount": 0}]},
                        },
                    )

                if res == "pods" and ns == ctrl_ns:
                    return _cp(
                        argv,
                        0,
                        {
                            "items": [
                                {
                                    "metadata": {"name": "workspace-controller-0"},
                                    "spec": {
                                        "containers": [
                                            {"name": "controller", "image": "registry.nordwerk.example.org/workspace-controller@sha256:" + "1" * 64}
                                        ]
                                    },
                                    "status": {"phase": "Running", "containerStatuses": [{"ready": True, "restartCount": 0}]},
                                }
                            ]
                        },
                    )

                if res == "pods" and ns in by_ns:
                    if plant_fault == "empty_pods":
                        return _cp(argv, 0, {"items": []})
                    f = by_ns[ns]
                    st = f.declaration["stream"]
                    node_sel = {f"{prefix}/pool": f.name} if st["pool"] == "own" else dict(inst["pools"]["shared"]["nodeSelector"])
                    wl_labels = {"vcluster.loft.sh/managed-by": f.release_name}
                    if st["usesKernel"]:
                        wl_labels[f"{prefix}/task"] = "app-task-1"
                    wl_c_sc: dict[str, Any] = {
                        "runAsNonRoot": True,
                        "allowPrivilegeEscalation": False,
                        "capabilities": {"drop": ["ALL"]},
                        "seccompProfile": {"type": "RuntimeDefault"},
                    }
                    if plant_fault == "w5_omit_escalation":
                        wl_c_sc.pop("allowPrivilegeEscalation")
                    wl_pod = {
                        "metadata": {"name": f"wl-{f.slug}-0", "labels": wl_labels},
                        "spec": {
                            "nodeName": "node-az-a",
                            "priorityClassName": "workspace-workload",
                            "nodeSelector": node_sel,
                            "runtimeClassName": inst["runtimes"]["sandboxed"] if st["runtime"] == "sandboxed" else None,
                            "terminationGracePeriodSeconds": 45 if plant_fault == "w30_tgp_45" else 30,
                            "securityContext": {
                                "runAsNonRoot": True,
                                "runAsUser": 65532,
                                "seccompProfile": {"type": "RuntimeDefault"},
                            },
                            "containers": [
                                {
                                    "name": "app",
                                    "image": "registry.nordwerk.example.org/app@sha256:" + "4" * 64,
                                    "securityContext": wl_c_sc,
                                }
                            ],
                        },
                        "status": {"phase": "Running", "containerStatuses": [{"ready": True, "restartCount": 0}]},
                    }
                    if "-l" in args:
                        return _cp(argv, 0, {"items": [wl_pod]})
                    cp_labels = {"app": "vcluster", f"{prefix}/task": "betrieb"}
                    if plant_fault == "w17_cp_synced_label":
                        cp_labels["vcluster.loft.sh/managed-by"] = f.release_name
                    cp_pod = {
                        "metadata": {"name": f"{f.release_name}-0", "labels": cp_labels},
                        "spec": {
                            "securityContext": {
                                "runAsNonRoot": True,
                                "runAsUser": 65532,
                                "seccompProfile": {"type": "RuntimeDefault"},
                            },
                            "containers": [
                                {
                                    "name": "syncer",
                                    "image": "registry.nordwerk.example.org/vcluster-oss@sha256:" + "3" * 64,
                                    "securityContext": {
                                        "runAsNonRoot": True,
                                        "allowPrivilegeEscalation": False,
                                        "capabilities": {"drop": ["ALL"]},
                                    },
                                }
                            ],
                        },
                        "status": {"phase": "Running", "containerStatuses": [{"ready": True, "restartCount": 0}]},
                    }
                    return _cp(argv, 0, {"items": [cp_pod, wl_pod]})

            return _cp(argv, 1, "", f"unexpected kubectl command: {args}")

        def _http(url: str, **kwargs: Any) -> HttpProbeResponse:
            if state["identity_replicas"] == 0:
                return HttpProbeResponse(status_code=503, body="", error="identity down")
            if ".well-known/openid-configuration" in url:
                return HttpProbeResponse(
                    status_code=200,
                    body=json.dumps({"issuer": inst["identity"]["issuer"], "jwks_uri": f"{inst['identity']['issuer']}/jwks"}),
                )
            if url.endswith("/jwks"):
                return HttpProbeResponse(status_code=200, body=json.dumps({"keys": [{"kid": "k1", "kty": "RSA"}]}))
            return HttpProbeResponse(status_code=404, body="")

        return LiveProbeBackend(
            kubeconfig="/tmp/fake-kc.yaml",
            executor=_exec,
            http_requester=_http,
            poll_interval_seconds=0.0,
            oidc_token_provider=oidc_token_provider,
        )

    def test_live_probe_u18_host_prerequisites_pass_and_fail(self) -> None:
        ok_backend = self._build_live_probe_backend(host_major="1", host_minor="35")
        res = ok_backend.verify_host_u18_prerequisites()
        self.assertTrue(res.ok, msg=res.detail)
        self.assertEqual(res.evidence["hostMinor"], "1.35")
        self.assertTrue(res.evidence["validatingAdmissionPolicyV1"])
        self.assertTrue(res.evidence["apfV1"])

        bad_ver = self._build_live_probe_backend(host_major="1", host_minor="30")
        self.assertFalse(bad_ver.verify_host_u18_prerequisites().ok)

        no_vap = self._build_live_probe_backend(vap_ga=False)
        self.assertFalse(no_vap.verify_host_u18_prerequisites().ok)

        no_apf = self._build_live_probe_backend(apf_ga=False)
        self.assertFalse(no_apf.verify_host_u18_prerequisites().ok)

    def test_live_probe_verify_requirement_ws3b_and_all_non_aws_requirements_pass(self) -> None:
        backend = self._build_live_probe_backend(eks_class=False, gateway_crd_present=False)
        non_aws_reqs = (
            "W4", "W5", "W12", "W15", "W16", "W17",
            "W22", "W23", "W24", "W25", "W27", "W28", "W29", "W30",
            "W32", "W33", "W34", "W35",
        )
        for req_id in non_aws_reqs:
            with self.subTest(req=req_id):
                entry = backend.verify_requirement(req_id, self.plan_nw, self.nordwerk)
                self.assertEqual(entry.status, "PASS", msg=entry.detail)

        # W26 returns structured needs_eks_class_host when Cilium CRD is absent, and PASS when Cilium is present!
        w26_k3s = backend.verify_requirement("W26", self.plan_nw, self.nordwerk)
        self.assertEqual(w26_k3s.status, "SKIPPED", msg=w26_k3s.detail)
        self.assertIn(OUTCOME_NEEDS_EKS_HOST, w26_k3s.detail)
        eks_backend = self._build_live_probe_backend(eks_class=True, gateway_crd_present=False)
        w26_eks = eks_backend.verify_requirement("W26", self.plan_nw, self.nordwerk)
        self.assertEqual(w26_eks.status, "PASS", msg=w26_eks.detail)

        # W13 returns structured needs_eks_class_host after live host label verification.
        w13 = backend.verify_requirement("W13", self.plan_nw, self.nordwerk)
        self.assertEqual(w13.status, "SKIPPED")
        self.assertIn(OUTCOME_NEEDS_EKS_HOST, w13.detail)

        # W9-W11 validate ConfigMaps live and mark gateway CRD runtime blocked_on_owner_decision (#11).
        for gw_req in ("W9", "W10", "W11"):
            entry = backend.verify_requirement(gw_req, self.plan_nw, self.nordwerk)
            self.assertEqual(entry.status, "SKIPPED", msg=entry.detail)
            self.assertIn(OUTCOME_BLOCKED_OWNER, entry.detail)

        # When owner-approved AgentgatewayPolicy CRD IS installed, W9-W11 pass live!
        gw_backend = self._build_live_probe_backend(gateway_crd_present=True)
        for gw_req in ("W9", "W10", "W11"):
            entry = gw_backend.verify_requirement(gw_req, self.plan_nw, self.nordwerk)
            self.assertEqual(entry.status, "PASS", msg=entry.detail)

    def test_live_probe_verify_requirement_catches_ws3b_planted_faults(self) -> None:
        fault_cases = (
            ("W4", "w4_psa", "restricted"),
            ("W4", "w4_no_lr", "LimitRange"),
            ("W5", "w5_omit_escalation", "allowPrivilegeEscalation"),
            ("W10", "w10_allow_elevated", "hostedModelsAllowed"),
            ("W13", "w13_missing_label", "workspace-boundary"),
            ("W17", "w17_3seg", "spiffeIDTemplate"),
            ("W17", "w17_broad_sel", "synced pods only"),
            ("W17", "w17_cp_synced_label", "W17 violation"),
            ("W23", "w23_ephemeral_quota", "ephemeral-storage"),
            ("W23", "w23_bad_aud", "audiences"),
            ("W24", "w24_synced_np", "W24 violation"),
            ("W24", "w24_bad_tlsroute", "TLSRoute"),
            ("W26", "w26_host_dns", "host DNS"),
            ("W26", "w26_broad_selector", "0.0.0.0/0"),
            ("W26", "w26_empty_peer", "empty peer"),
            ("W26", "w26_cnp_wildcard", "hasPattern=True"),
            ("W26", "w26_cnp_missing_ndots", "dns matchName="),
            ("W26", "w26_cnp_broad_selector", "broad/invalid endpointSelector"),
            ("W26", "w26_cnp_rogue_policy", "unexpected CiliumNetworkPolicy"),
            ("W27", "w27_forward", "forward"),
            ("W27", "w27_apf_borrow", "borrowingLimitPercent"),
            ("W29", "w29_cluster_admin", "cluster-admin"),
            ("W29", "w29_vc_vc_cluster_admin", "cluster-admin"),
            ("W29", "w29_no_crbs", "expected >= 1 ClusterRoleBinding"),
            ("W29", "w29_secrets", "secrets"),
            ("W29", "w29_nodes", "disallowed cluster resources"),
            ("W29", "w29_wildcard_role", "forbidden verbs"),
            ("W30", "w30_pids", "podPidsLimit"),
            ("W30", "w30_tgp_45", "must be in [0, 30]"),
            ("W35", "w35_open_webhook", "expected 401/403"),
            ("W35", "w35_404_webhook", "HTTP 404"),
            ("W35", "w35_405_webhook", "HTTP 405"),
        )
        for req_id, fault, expected_msg in fault_cases:
            with self.subTest(req=req_id, fault=fault):
                backend = self._build_live_probe_backend(
                    plant_fault=fault,
                    eks_class=fault.startswith("w26_cnp_"),
                )
                entry = backend.verify_requirement(req_id, self.plan_nw, self.nordwerk)
                self.assertEqual(entry.status, "FAIL", msg=f"{req_id}/{fault}: got {entry}")
                self.assertIn(expected_msg, entry.detail)

    def test_live_probe_u12_u17_u18_pass_and_fail_paths(self) -> None:
        # U12 PASS with live OIDC token provider (and stripped kubeconfig / no --token in argv, B3)
        u12_state: dict[str, Any] = {}
        u12_backend = self._build_live_probe_backend(
            oidc_token_provider=lambda iss, aud: _make_fake_jwt(iss, aud),
            state_out=u12_state,
        )
        u12_res = probe_u12_oidc_recovery_without_cp_restart(
            self.plan_nw, self.nordwerk, u12_backend, identity_target=self.targets_nw[0]
        )
        self.assertTrue(u12_res.ok, msg=u12_res.detail)
        self.assertTrue(u12_state["whoami_calls"])
        for argv_call in u12_state["whoami_calls"]:
            self.assertFalse(any("--token" in a for a in argv_call), msg=f"--token leaked in argv: {argv_call}")
        for kc_doc in u12_state["oidc_kubeconfigs"]:
            user_obj = kc_doc["users"][0]["user"]
            self.assertIn("token", user_obj)
            self.assertNotIn("client-certificate-data", user_obj)
            self.assertNotIn("client-key-data", user_obj)

        # U12 FAIL CLOSED when virtual API returns non-OIDC kubernetes-admin identity (B3)
        u12_admin = self._build_live_probe_backend(
            plant_fault="u12_admin_cert_whoami",
            oidc_token_provider=lambda iss, aud: _make_fake_jwt(iss, aud),
        )
        u12_admin_res = probe_u12_oidc_recovery_without_cp_restart(
            self.plan_nw, self.nordwerk, u12_admin, identity_target=self.targets_nw[0]
        )
        self.assertFalse(u12_admin_res.ok)
        self.assertIn("non-OIDC", u12_admin_res.detail)

        # U12 FAIL CLOSED when no OIDC credentials provided (never raises NotImplementedError!)
        u12_no_creds = self._build_live_probe_backend(oidc_token_provider=None)
        with mock.patch.dict("os.environ", {}, clear=False):
            u12_fail = probe_u12_oidc_recovery_without_cp_restart(
                self.plan_nw, self.nordwerk, u12_no_creds, identity_target=self.targets_nw[0]
            )
        self.assertFalse(u12_fail.ok)
        self.assertIn("no OIDC test token", u12_fail.detail)
        self.assertEqual(u12_no_creds.get_identity_replicas(self.targets_nw[0]), (2, 2))

        # U17 PASS (preserveResourcesOnDeletion read from ApplicationSet, H1) and FAIL
        u17_ok = probe_u17_application_removal_preserves_resources(
            self.plan_nw, self.nordwerk, self._build_live_probe_backend()
        )
        self.assertTrue(u17_ok.ok, msg=u17_ok.detail)
        u17_fail = probe_u17_application_removal_preserves_resources(
            self.plan_nw, self.nordwerk, self._build_live_probe_backend(plant_fault="u17_deletes_vcm")
        )
        self.assertFalse(u17_fail.ok)
        self.assertIn("VirtualConfigMap", u17_fail.detail)

        # U18 PASS (patches real `kubernetes` initContainer, H2) and FAIL
        u18_state: dict[str, Any] = {}
        u18_ok = probe_u18_ring_upgrade_minor_versions(
            self.plan_nw, self.nordwerk, self._build_live_probe_backend(state_out=u18_state)
        )
        self.assertTrue(u18_ok.ok, msg=u18_ok.detail)
        init_containers = u18_state["last_sts_patch"]["spec"]["template"]["spec"]["initContainers"]
        self.assertEqual(init_containers[0]["name"], "kubernetes")
        u18_fail = probe_u18_ring_upgrade_minor_versions(
            self.plan_nw, self.nordwerk, self._build_live_probe_backend(plant_fault="u18_corrupt_cm")
        )
        self.assertFalse(u18_fail.ok)
        self.assertIn("data loss", u18_fail.detail)

    def test_live_probe_single_node_k3s_returns_structured_needs_eks_class_host_and_eks_passes(self) -> None:
        # On single-node k3s (eks_class=False): U15, U16, W39 return explicit structured needs_eks_class_host!
        k3s_backend = self._build_live_probe_backend(eks_class=False)
        u15_k3s = probe_u15_sandboxed_kata_microvm(self.plan_nw, self.nordwerk, k3s_backend)
        self.assertFalse(u15_k3s.ok)
        self.assertEqual(u15_k3s.outcome, OUTCOME_NEEDS_EKS_HOST)
        self.assertEqual(u15_k3s.to_evidence_entry().status, "SKIPPED")
        self.assertIn(OUTCOME_NEEDS_EKS_HOST, u15_k3s.to_evidence_entry().detail)

        u16_k3s = probe_u16_snapshot_restore_cross_zone(self.plan_nw, self.nordwerk, k3s_backend)
        self.assertFalse(u16_k3s.ok)
        self.assertEqual(u16_k3s.outcome, OUTCOME_NEEDS_EKS_HOST)
        self.assertEqual(u16_k3s.to_evidence_entry().status, "SKIPPED")

        admin_stream = next(f for f in self.plan_nw.streams if f.declaration["stream"]["access"] == "admin")
        with self.assertRaises(HostCapabilityRequiredError) as ctx:
            k3s_backend.verify_w39_schedule_and_presync(admin_stream, self.nordwerk)
        self.assertEqual(ctx.exception.outcome, OUTCOME_NEEDS_EKS_HOST)

        # On EKS-class host (eks_class=True): U15, U16, W39 run live and PASS (and fail on planted faults)!
        eks_state: dict[str, Any] = {}
        eks_backend = self._build_live_probe_backend(eks_class=True, state_out=eks_state)
        u15_eks = probe_u15_sandboxed_kata_microvm(self.plan_nw, self.nordwerk, eks_backend)
        self.assertTrue(u15_eks.ok, msg=u15_eks.detail)
        # B9: verify U15 queried real Karpenter NodePool label `workspace-own-<stream>`!
        self.assertTrue(
            any(sel.startswith("karpenter.sh/nodepool=workspace-own-") for sel in eks_state["nodepool_selectors"]),
            msg=f"expected workspace-own-<name> selector, got {eks_state['nodepool_selectors']}",
        )
        u15_fault = probe_u15_sandboxed_kata_microvm(
            self.plan_nw, self.nordwerk, self._build_live_probe_backend(eks_class=True, plant_fault="u15_same_kernel")
        )
        self.assertFalse(u15_fault.ok)
        self.assertIn("kernel/runtime separation", u15_fault.detail)

        # Nested-virtualization EKS host (m7i.xlarge + <labelPrefix>/runtime: "sandboxed") passes U15 when
        # installation.pools.own.sandboxedNestedVirtualization is true, and fails closed on missing label,
        # wrong instance family, or when sandboxedNestedVirtualization is false/omitted.
        nv_inst = copy.deepcopy(self.nordwerk)
        nv_inst["installation"]["pools"]["own"]["sandboxedInstanceFamilies"] = ["m7i"]
        nv_inst["installation"]["pools"]["own"]["sandboxedNestedVirtualization"] = True
        nv_backend_ok = self._build_live_probe_backend(
            eks_class=True,
            eks_instance_type="m7i.xlarge",
            eks_sandboxed_runtime_label="sandboxed",
        )
        u15_nv_ok = probe_u15_sandboxed_kata_microvm(self.plan_nw, nv_inst, nv_backend_ok)
        self.assertTrue(u15_nv_ok.ok, msg=u15_nv_ok.detail)

        # Bare-metal installation (sandboxedNestedVirtualization omitted) must still reject non-.metal m7i.xlarge.
        u15_bm_rejects_nv = probe_u15_sandboxed_kata_microvm(self.plan_nw, self.nordwerk, nv_backend_ok)
        self.assertFalse(u15_bm_rejects_nv.ok)
        self.assertEqual(u15_bm_rejects_nv.outcome, OUTCOME_NEEDS_EKS_HOST)

        # Missing <labelPrefix>/runtime: "sandboxed" label on m7i.xlarge is rejected even with nested virt enabled.
        nv_backend_no_lbl = self._build_live_probe_backend(
            eks_class=True,
            eks_instance_type="m7i.xlarge",
            eks_sandboxed_runtime_label=None,
        )
        u15_nv_no_lbl = probe_u15_sandboxed_kata_microvm(self.plan_nw, nv_inst, nv_backend_no_lbl)
        self.assertFalse(u15_nv_no_lbl.ok)
        self.assertEqual(u15_nv_no_lbl.outcome, OUTCOME_NEEDS_EKS_HOST)

        # Disallowed instance family (c7i.xlarge when sandboxedInstanceFamilies: ["m7i"]) fails own-pool check.
        nv_backend_wrong_fam = self._build_live_probe_backend(
            eks_class=True,
            eks_instance_type="c7i.xlarge",
            eks_sandboxed_runtime_label="sandboxed",
        )
        u15_nv_wrong_fam = probe_u15_sandboxed_kata_microvm(self.plan_nw, nv_inst, nv_backend_wrong_fam)
        self.assertFalse(u15_nv_wrong_fam.ok)
        self.assertIn("non-virtualization-capable", u15_nv_wrong_fam.detail)

        u16_eks = probe_u16_snapshot_restore_cross_zone(self.plan_nw, self.nordwerk, eks_backend)
        self.assertTrue(u16_eks.ok, msg=u16_eks.detail)
        # B4: verify U16 created a real restore PVC referencing VolumeSnapshot and cleaned it up in finally!
        self.assertEqual(len(eks_state["restore_pvcs_applied"]), 1)
        self.assertEqual(eks_state["restore_pvcs_applied"][0]["spec"]["dataSource"]["kind"], "VolumeSnapshot")
        self.assertEqual(len(eks_state["restore_pvcs_deleted"]), 1)

        w39_eks = eks_backend.verify_w39_schedule_and_presync(admin_stream, self.nordwerk)
        self.assertTrue(w39_eks.ok, msg=w39_eks.detail)
        w39_stale = self._build_live_probe_backend(eks_class=True, plant_fault="w39_stale").verify_w39_schedule_and_presync(
            admin_stream, self.nordwerk
        )
        self.assertFalse(w39_stale.ok)

        # Namespace-scoped live boundary inspection helper (runs cleanly on namespace-scoped k3s slots).
        ns_report = k3s_backend.verify_namespace_boundary_live(self.plan_nw.streams[0].namespace)
        self.assertTrue(ns_report["ok"], msg=ns_report)

    # ------------------------------------------------------------------
    # Adversarial review regression tests (B1-B9, H3, H5, M5, M6)
    # ------------------------------------------------------------------

    def test_regression_b1_b2_h5_outage_drill_pod_ip_webhook_and_standalone(self) -> None:
        # B1: pod IP `10.244.0.15` in kubectl stderr on rc=1 MUST NOT be parsed as HTTP 244 (2xx)!
        b1_backend, b1_reps = self._build_live_outage_harness(workload_ip_error=True)
        b1_tx = run_zentrale_outage_drill(
            self.plan_nw, self.nordwerk, b1_backend, targets=self.targets_nw, scale_timeout_seconds=1.0
        )
        self.assertFalse(b1_tx.ok)
        self.assertTrue(b1_tx.restoration_complete)
        self.assertTrue(all(v > 0 for v in b1_reps.values()))
        self.assertTrue(any("serving=False" in e for e in b1_tx.errors), msg=b1_tx.errors)

        # B2: 404, 405, and 0 ready controller pods MUST all fail Check 4!
        for label, kwargs in (
            ("webhook_404", {"webhook_override": (1, "", "Error from server (NotFound): 404 page not found")}),
            ("webhook_405", {"webhook_override": (1, "", "Error from server: 405 Method Not Allowed")}),
            ("zero_ctrl_pods", {"zero_controller_pods": True}),
        ):
            with self.subTest(case=label):
                be, reps = self._build_live_outage_harness(**kwargs)
                tx = run_zentrale_outage_drill(
                    self.plan_nw, self.nordwerk, be, targets=self.targets_nw, scale_timeout_seconds=1.0
                )
                self.assertFalse(tx.ok, msg=f"{label} should fail Check 4")
                self.assertTrue(tx.restoration_complete)
                self.assertTrue(all(v > 0 for v in reps.values()))

        # H5: standalone installation skips Check 2 (core SPIFFE/kernel) cleanly and passes!
        sa_backend, sa_reps = self._build_live_outage_harness(
            installation_doc=self.standalone, plan=self.plan_sa, targets=self.targets_sa
        )
        sa_tx = run_zentrale_outage_drill(
            self.plan_sa, self.standalone, sa_backend, targets=self.targets_sa, scale_timeout_seconds=1.0
        )
        self.assertTrue(sa_tx.ok, msg=f"standalone outage drill failed: {sa_tx.errors}")
        self.assertTrue(sa_tx.restoration_complete)
        self.assertIsNone(sa_tx.spiffe_kernel_check)
        self.assertTrue(all(v > 0 for v in sa_reps.values()))

    def test_regression_b4_u12_and_u16_always_restart_cp_in_finally(self) -> None:
        # U12 crash during scale_identity(0) MUST restart CP back to 1 in finally!
        u12_state: dict[str, Any] = {}
        u12_be = self._build_live_probe_backend(plant_fault="u12_scale_identity_crash", state_out=u12_state)
        u12_res = probe_u12_oidc_recovery_without_cp_restart(
            self.plan_nw, self.nordwerk, u12_be, identity_target=self.targets_nw[0]
        )
        self.assertFalse(u12_res.ok)
        self.assertEqual(u12_state["cp_replicas"], 1, msg=f"U12 left CP scaled down: {u12_state['scale_history']}")

        # U16 crash during restore PVC creation MUST restart CP back to 1 in finally!
        u16_state: dict[str, Any] = {}
        u16_be = self._build_live_probe_backend(eks_class=True, plant_fault="u16_restore_crash", state_out=u16_state)
        u16_res = probe_u16_snapshot_restore_cross_zone(self.plan_nw, self.nordwerk, u16_be)
        self.assertFalse(u16_res.ok)
        self.assertEqual(u16_state["cp_replicas"], 1, msg=f"U16 left CP scaled down: {u16_state['scale_history']}")

    def test_regression_b5_b7_h3_m5_m6_teardown_empty_pods_crd_and_standalone(self) -> None:
        # B5: fallback CloudTeardownAuditResult scan_errors tuple concatenation does not crash on >= 2 errors
        class _FailingTeardownProbeBackend(MockProbeBackend):
            def teardown_matrix(self, plan: MatrixPlan, installation_doc: Mapping[str, Any]) -> Any:
                raise RuntimeError("teardown failed stage A")

        with mock.patch(
            "harness.probes.full.probes.audit_throwaway_teardown",
            side_effect=RuntimeError("cloud audit boom"),
        ):
            res = run_full_throwaway_probe(
                installation_doc=self.nordwerk,
                pr_number=23,
                cluster_name="ws-throwaway-pr23",
                dry_run=True,
                probe_backend=_FailingTeardownProbeBackend(),
            )
        self.assertEqual(res.exit_code, 1)
        scan_errors = res.report["teardown"]["scanErrors"]
        self.assertGreaterEqual(len(scan_errors), 2)
        self.assertTrue(all(isinstance(e, str) and len(e) > 5 for e in scan_errors))

        # B7: empty pods in active Stream namespaces MUST fail W4, W5, W12, W22, W30, W32!
        empty_be = self._build_live_probe_backend(plant_fault="empty_pods")
        for req_id in ("W4", "W5", "W12", "W22", "W30", "W32"):
            with self.subTest(empty_pods_req=req_id):
                entry = empty_be.verify_requirement(req_id, self.plan_nw, self.nordwerk)
                self.assertEqual(entry.status, "FAIL", msg=f"{req_id} vacuously passed on 0 pods: {entry}")

        # B7: W30 returns structured SKIPPED (needs_eks_class_host) when configz is Forbidden (never silent PASS)
        w30_skip = self._build_live_probe_backend(plant_fault="w30_configz_forbidden").verify_requirement(
            "W30", self.plan_nw, self.nordwerk
        )
        self.assertEqual(w30_skip.status, "SKIPPED", msg=w30_skip.detail)
        self.assertIn(OUTCOME_NEEDS_EKS_HOST, w30_skip.detail)

        # H3: _crd_exists MUST return False on 403 Forbidden (never True!)
        forb_be = self._build_live_probe_backend(plant_fault="crd_forbidden")
        self.assertFalse(forb_be._crd_exists("nodepools.karpenter.sh"))

        # M6: standalone W9 and W34 emit [standalone_mode] (NOT blocked_on_owner_decision)
        sa_be = self._build_live_probe_backend()
        for req_id in ("W9", "W34"):
            entry = sa_be.verify_requirement(req_id, self.plan_sa, self.standalone)
            self.assertEqual(entry.status, "SKIPPED")
            self.assertIn("[standalone_mode]", entry.detail)
            self.assertNotIn(OUTCOME_BLOCKED_OWNER, entry.detail)

        # M5: AwsCliCloudTeardownBackend.list_secrets queries kubernetes.io/cluster/<name> and eks:cluster-name
        seen_filters: list[str] = []

        def _fake_aws_exec(argv: Sequence[str]) -> SubprocessOutput:
            seen_filters.append(" ".join(argv))
            return SubprocessOutput(returncode=0, stdout='{"SecretList": []}', stderr="")

        aws_be = AwsCliCloudTeardownBackend(region="eu-central-1", executor=_fake_aws_exec)
        aws_be.list_secrets(DEFAULT_CLUSTER_TAG_KEY, "ws-throwaway-pr23")
        joined = "\n".join(seen_filters)
        self.assertIn("kubernetes.io/cluster/ws-throwaway-pr23", joined)
        self.assertIn("eks:cluster-name", joined)

        # B5: LiveProbeBackend.teardown_matrix wires allowed_namespaces + lifecycle_updater + drain_checker
        td_calls: list[list[str]] = []

        def _td_exec(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
            td_calls.append(list(argv))
            args = list(argv)[1:]
            while len(args) >= 2 and args[0] in {"--kubeconfig", "--context"}:
                args = args[2:]
            if args[0] == "get":
                if "-o" in args and any(a.startswith("jsonpath=") for a in args):
                    return _cp(argv, 0, "")
                return _cp(argv, 0, {"items": []})
            return _cp(argv, 0, "ok")

        td_live = LiveProbeBackend(
            kubeconfig="/tmp/fake-kc.yaml",
            executor=_td_exec,
            poll_interval_seconds=0.0,
        )
        td_res = td_live.teardown_matrix(self.plan_nw, self.nordwerk)
        self.assertTrue(td_res.ok, msg=f"LiveProbeBackend.teardown_matrix failed: {td_res.scan_errors}")
        self.assertTrue(any("label" in c and "namespace" in c for c in td_calls))

    def test_live_throwaway_host_regressions_coredns_sqlite_w16_w26_w35_u12(self) -> None:
        import base64
        from datetime import datetime, timezone
        import io
        import sqlite3
        import tarfile
        from harness.probes.full.probes import ControlPlanePodState

        # 1. Layer-owned CoreDNS allows NET_BIND_SERVICE ONLY; synced tenant pod spoofing app.kubernetes.io/name=coredns is rejected.
        coredns_pod = {
            "metadata": {"name": "coredns-0", "labels": {"app.kubernetes.io/name": "coredns"}},
            "spec": {
                "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
                "containers": [{
                    "name": "coredns",
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "runAsNonRoot": True,
                        "runAsUser": 65532,
                        "capabilities": {"drop": ["ALL"], "add": ["NET_BIND_SERVICE"]},
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                }],
            },
        }
        self.assertTrue(LiveProbeBackend._is_layer_coredns_pod(coredns_pod))
        self.assertEqual(
            LiveProbeBackend._audit_pod_restricted_pss(coredns_pod, allowed_capabilities=frozenset({"NET_BIND_SERVICE"})),
            [],
        )
        spoofed_synced = copy.deepcopy(coredns_pod)
        spoofed_synced["metadata"]["labels"]["vcluster.loft.sh/managed-by"] = "vc-alpha"
        self.assertFalse(LiveProbeBackend._is_layer_coredns_pod(spoofed_synced))
        self.assertTrue(LiveProbeBackend._audit_pod_restricted_pss(spoofed_synced))

        # 2. _check_sqlite_integrity falls back to tar|base64 + stdlib sqlite3 when sqlite3 binary is absent,
        #    and strictly rejects 0-byte DBs, empty-schema DBs, non-SQLite headers, invalid base64, and duplicate tar members.
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "state.db"
            conn = sqlite3.connect(str(db_path))
            conn.execute("CREATE TABLE kine (id INTEGER PRIMARY KEY, val TEXT)")
            conn.execute("INSERT INTO kine VALUES (1, 'ok')")
            conn.commit()
            conn.close()
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tf:
                tf.add(db_path, arcname="state.db")
            good_b64 = base64.b64encode(buf.getvalue()).decode("ascii")

            bad_buf = io.BytesIO()
            with tarfile.open(fileobj=bad_buf, mode="w") as tf:
                ti = tarfile.TarInfo("state.db")
                corrupt = b"not-a-valid-sqlite-database"
                ti.size = len(corrupt)
                tf.addfile(ti, io.BytesIO(corrupt))
            bad_b64 = base64.b64encode(bad_buf.getvalue()).decode("ascii")

            zero_buf = io.BytesIO()
            with tarfile.open(fileobj=zero_buf, mode="w") as tf:
                ti = tarfile.TarInfo("state.db")
                ti.size = 0
                tf.addfile(ti, io.BytesIO(b""))
            zero_b64 = base64.b64encode(zero_buf.getvalue()).decode("ascii")

            dup_buf = io.BytesIO()
            with tarfile.open(fileobj=dup_buf, mode="w") as tf:
                tf.add(db_path, arcname="state.db")
                tf.add(db_path, arcname="state.db")
            dup_b64 = base64.b64encode(dup_buf.getvalue()).decode("ascii")

        def _make_sqlite_exec(payload_b64: str) -> Callable[[Sequence[str]], subprocess.CompletedProcess[str]]:
            def _exec(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
                if "sqlite3" in argv:
                    return _cp(argv, 126, "", 'exec: "sqlite3": executable file not found in $PATH')
                return _cp(argv, 0, payload_b64, "")
            return _exec

        fixture = self.plan_nw.streams[0]
        self.assertTrue(LiveProbeBackend(executor=_make_sqlite_exec(good_b64))._check_sqlite_integrity(fixture))
        self.assertFalse(LiveProbeBackend(executor=_make_sqlite_exec(bad_b64))._check_sqlite_integrity(fixture))
        self.assertFalse(LiveProbeBackend(executor=_make_sqlite_exec(zero_b64))._check_sqlite_integrity(fixture))
        self.assertFalse(LiveProbeBackend(executor=_make_sqlite_exec(dup_b64))._check_sqlite_integrity(fixture))
        self.assertFalse(LiveProbeBackend(executor=_make_sqlite_exec("!!!not-valid-base64!!!"))._check_sqlite_integrity(fixture))
        # In-pod sqlite3 returning 0 tables + ok (0-byte file) must FAIL.
        self.assertFalse(
            LiveProbeBackend(executor=lambda argv: _cp(argv, 0, "0\nok\n"))._check_sqlite_integrity(fixture)
        )

        # 3. _kubectl_raw_post verifies authenticated host `kubectl auth whoami` (rejecting expired/anonymous sessions
        #    even if /readyz returns 200), rejects host RBAC pods/proxy 403s, and ignores non-HTTP 3-digit numbers.
        def _proxy_401_exec(
            whoami_mode: str,
            *,
            raw_err: str = "error: You must be logged in to the server (the server has asked for the client to provide credentials)",
            can_i_proxy: bool = True,
        ) -> Callable[[Sequence[str]], subprocess.CompletedProcess[str]]:
            def _exec(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
                if "whoami" in argv:
                    if whoami_mode == "admin":
                        return _cp(argv, 0, {"status": {"userInfo": {"username": "system:admin", "groups": ["system:masters"]}}})
                    if whoami_mode == "anonymous":
                        return _cp(argv, 0, {"status": {"userInfo": {"username": "system:anonymous", "groups": ["system:unauthenticated"]}}})
                    return _cp(argv, 1, "", "error: You must be logged in to the server")
                if "can-i" in argv:
                    return _cp(argv, 0 if can_i_proxy else 1, "yes\n" if can_i_proxy else "no\n")
                if "/readyz" in argv:
                    return _cp(argv, 0, "ok")
                return _cp(argv, 1, "", raw_err)
            return _exec

        proxy_path = "/api/v1/namespaces/ws-ctrl/pods/ctrl-0:8080/proxy/webhooks/git"
        self.assertEqual(LiveProbeBackend(executor=_proxy_401_exec("admin"))._kubectl_raw_post(proxy_path, {})[0], 401)
        self.assertEqual(LiveProbeBackend(executor=_proxy_401_exec("expired"))._kubectl_raw_post(proxy_path, {})[0], 0)
        self.assertEqual(LiveProbeBackend(executor=_proxy_401_exec("anonymous"))._kubectl_raw_post(proxy_path, {})[0], 0)
        # Even explicit "Unauthorized" must fail closed when host session is unauthenticated.
        self.assertEqual(
            LiveProbeBackend(executor=_proxy_401_exec("expired", raw_err="Error from server (Unauthorized): 401 Unauthorized"))._kubectl_raw_post(proxy_path, {})[0],
            0,
        )
        # Host RBAC pods/proxy denial must NEVER masquerade as pod 403.
        self.assertEqual(
            LiveProbeBackend(
                executor=_proxy_401_exec(
                    "admin",
                    raw_err='Error from server (Forbidden): pods "ctrl-0" is forbidden: User "ci" cannot create resource "pods/proxy" in API group "" in the namespace "ws-ctrl"',
                )
            )._kubectl_raw_post(proxy_path, {})[0],
            0,
        )
        self.assertEqual(
            LiveProbeBackend(executor=_proxy_401_exec("admin", raw_err="403 Forbidden", can_i_proxy=False))._kubectl_raw_post(proxy_path, {})[0],
            0,
        )
        # Non-HTTP 3-digit numbers (ports/pod suffixes) must NOT match _HTTP_ERROR_STATUS_RE.
        self.assertEqual(
            LiveProbeBackend(executor=_proxy_401_exec("admin", raw_err="dial tcp 10.244.0.15:503: connection refused"))._kubectl_raw_post(proxy_path, {})[0],
            0,
        )

        self.assertEqual(LiveOutageDrillBackend(executor=_proxy_401_exec("admin"))._kubectl_raw_post(proxy_path, b"{}")[0], 401)
        self.assertEqual(LiveOutageDrillBackend(executor=_proxy_401_exec("expired"))._kubectl_raw_post(proxy_path, b"{}")[0], 0)
        self.assertEqual(LiveOutageDrillBackend(executor=_proxy_401_exec("anonymous"))._kubectl_raw_post(proxy_path, b"{}")[0], 0)
        # _kubectl_raw_proxy (GET) must NOT rewrite "You must be logged in to the server" to 401.
        self.assertEqual(LiveOutageDrillBackend(executor=_proxy_401_exec("admin"))._kubectl_raw_proxy(proxy_path)[0], 0)

        # 4. W16 accepts exact --service-account-issuer inside Secret/vc-config-<release> (vCluster 0.37.7)
        #    and rejects hostile suffixes, commented-out YAML lines, and tenant-synced ConfigMaps.
        domain = self.nordwerk["installation"]["entry"]["domain"]

        def _make_w16_exec(cfg_builder: Callable[[str], str], *, synced_cm_only: bool = False) -> Callable[[Sequence[str]], subprocess.CompletedProcess[str]]:
            def _exec(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
                args = list(argv)[1:]
                if args[:2] == ["get", "statefulset"]:
                    return _cp(argv, 0, {"metadata": {"name": args[2]}, "spec": {"template": {"spec": {"containers": [{"name": "syncer"}]}}}})
                if args[:2] == ["get", "configmap"]:
                    if synced_cm_only:
                        ns = args[args.index("-n") + 1]
                        sname = ns.removeprefix("stream-")
                        return _cp(
                            argv,
                            0,
                            {
                                "items": [{
                                    "metadata": {"name": "evil-cm", "labels": {"vcluster.loft.sh/managed-by": f"vc-{sname}"}},
                                    "data": {"config.yaml": cfg_builder(sname)},
                                }]
                            },
                        )
                    return _cp(argv, 0, {"items": []})
                if args[:2] == ["get", "secret"] and args[2].startswith("vc-config-"):
                    if synced_cm_only:
                        return _cp(argv, 1, "", "not found")
                    sname = args[2].removeprefix("vc-config-vc-")
                    cfg = cfg_builder(sname)
                    return _cp(argv, 0, {"data": {"config.yaml": base64.b64encode(cfg.encode()).decode()}})
                if args[:2] == ["get", "secret"]:
                    return _cp(argv, 0, {"metadata": {"name": args[2]}, "data": {"config": "e30="}})
                return _cp(argv, 1, "", "not found")
            return _exec

        valid_cfg = lambda s: f"controlPlane:\n  distro:\n    k8s:\n      apiServer:\n        extraArgs:\n          - --service-account-issuer=https://sa.{s}.{domain}\n"
        evil_suffix_cfg = lambda s: f"controlPlane:\n  distro:\n    k8s:\n      apiServer:\n        extraArgs:\n          - --service-account-issuer=https://sa.{s}.{domain}.evil.invalid\n"
        commented_cfg = lambda s: f"controlPlane:\n  distro:\n    k8s:\n      apiServer:\n        extraArgs:\n          # - --service-account-issuer=https://sa.{s}.{domain}\n          - --tls-min-version=VersionTLS13\n"

        self.assertEqual(LiveProbeBackend(executor=_make_w16_exec(valid_cfg)).verify_requirement("W16", self.plan_nw, self.nordwerk).status, "PASS")
        self.assertEqual(LiveProbeBackend(executor=_make_w16_exec(evil_suffix_cfg)).verify_requirement("W16", self.plan_nw, self.nordwerk).status, "FAIL")
        self.assertEqual(LiveProbeBackend(executor=_make_w16_exec(commented_cfg)).verify_requirement("W16", self.plan_nw, self.nordwerk).status, "FAIL")
        self.assertEqual(LiveProbeBackend(executor=_make_w16_exec(valid_cfg, synced_cm_only=True)).verify_requirement("W16", self.plan_nw, self.nordwerk).status, "FAIL")

        # 5. W26 allows usesKernel=false egress to shared core namespace ONLY when podSelector is disjoint from core.kernel.podSelector,
        #    and fails closed on any workload ipBlock, namespaceSelector.matchExpressions, or custom namespace labels.
        shared_ns_inst = copy.deepcopy(self.nordwerk)
        shared_ns_inst["installation"]["core"]["kernel"]["service"] = "ws-core/nexus-core-node"
        shared_ns_inst["installation"]["core"]["kernel"]["podSelector"] = {"app.kubernetes.io/name": "nexus-kernel"}
        shared_ns_inst["installation"]["core"]["gateway"]["service"] = "ws-core/model-gateway"
        shared_ns_inst["installation"]["core"]["gateway"]["podSelector"] = {"app.kubernetes.io/name": "model-gateway"}
        stand_only_plan = copy.deepcopy(self.plan_nw)
        non_kern = next(s for s in self.plan_nw.streams if not s.declaration["stream"]["usesKernel"])
        stand_only_plan = MatrixPlan(**{**stand_only_plan.__dict__, "streams": (non_kern,)})

        def _w26_exec_peer(peer: dict[str, Any]) -> Callable[[Sequence[str]], subprocess.CompletedProcess[str]]:
            nps = [
                {"metadata": {"name": "default-deny-all"}, "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}},
                {"metadata": {"name": "allow-workload-to-control-plane"}, "spec": {"podSelector": {"matchLabels": {"vcluster.loft.sh/managed-by": non_kern.release_name}}, "egress": [{"to": [{"podSelector": {"matchLabels": {"app": "vcluster"}}}], "ports": [{"port": 8443}]}]}},
                {"metadata": {"name": "allow-workload-to-coredns"}, "spec": {"podSelector": {"matchLabels": {"vcluster.loft.sh/managed-by": non_kern.release_name}}, "egress": [{"to": [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": "coredns"}}}], "ports": [{"port": 1053}]}]}},
                {"metadata": {"name": "allow-workload-to-core"}, "spec": {"podSelector": {"matchLabels": {"vcluster.loft.sh/managed-by": non_kern.release_name}}, "egress": [{"to": [peer], "ports": [{"port": 8443}]}]}},
            ]
            def _exec(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
                if "crd" in argv:
                    return _cp(argv, 1, "", "not found")
                if "networkpolicy" in argv:
                    return _cp(argv, 0, {"items": nps})
                return _cp(argv, 0, {"items": []})
            return _exec

        w26_disjoint = LiveProbeBackend(
            executor=_w26_exec_peer({
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "ws-core"}},
                "podSelector": {"matchLabels": {"app.kubernetes.io/name": "model-gateway"}},
            })
        ).verify_requirement("W26", stand_only_plan, shared_ns_inst)
        self.assertEqual(w26_disjoint.status, "SKIPPED", msg=w26_disjoint.detail)  # SKIPPED needs_eks_class_host after std NetPols pass
        for bad_peer in (
            {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "ws-core"}}, "podSelector": {"matchLabels": {"app.kubernetes.io/name": "nexus-kernel"}}},
            {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "ws-core"}}},
            {"namespaceSelector": {"matchExpressions": [{"key": "kubernetes.io/metadata.name", "operator": "In", "values": ["kube-system"]}]}},
            {"namespaceSelector": {"matchLabels": {"tier": "core"}}},
            {"ipBlock": {"cidr": "169.254.169.254/32"}},
            {"ipBlock": {"cidr": "0.0.0.0/1"}},
        ):
            w26_bad = LiveProbeBackend(executor=_w26_exec_peer(bad_peer)).verify_requirement("W26", stand_only_plan, shared_ns_inst)
            self.assertEqual(w26_bad.status, "FAIL", msg=f"expected FAIL for peer {bad_peer!r}, got {w26_bad}")

        # 6. U12 same-second Kubernetes 1-second creationTimestamp truncation passes while older pod fails;
        #    and attempt_oidc_login rejects tokens missing iss/aud/sub without silently defaulting them.
        fixed_down = datetime(2026, 11, 24, 19, 4, 46, 62850, tzinfo=timezone.utc)
        same_sec_be = MockProbeBackend()
        same_sec_be.start_virtual_control_plane = lambda s: ControlPlanePodState(  # type: ignore[method-assign]
            pod_name=f"{s.release_name}-0",
            ready=True,
            pod_uid="uid-same-sec",
            restart_count=0,
            created_at="2026-11-24T19:04:46Z",
        )
        same_sec_be.get_virtual_control_plane_state = same_sec_be.start_virtual_control_plane  # type: ignore[method-assign]
        with mock.patch("harness.probes.full.probes.utc_now", return_value=fixed_down):
            u12_same = probe_u12_oidc_recovery_without_cp_restart(self.plan_nw, self.nordwerk, same_sec_be)
        self.assertTrue(u12_same.ok, msg=u12_same.detail)

        older_be = MockProbeBackend()
        older_be.start_virtual_control_plane = lambda s: ControlPlanePodState(  # type: ignore[method-assign]
            pod_name=f"{s.release_name}-0",
            ready=True,
            pod_uid="uid-older",
            restart_count=0,
            created_at="2026-11-24T19:04:45Z",
        )
        older_be.get_virtual_control_plane_state = older_be.start_virtual_control_plane  # type: ignore[method-assign]
        with mock.patch("harness.probes.full.probes.utc_now", return_value=fixed_down):
            u12_older = probe_u12_oidc_recovery_without_cp_restart(self.plan_nw, self.nordwerk, older_be)
        self.assertFalse(u12_older.ok)
        self.assertIn("predates identity outage", u12_older.detail)

        # Missing iss/aud claims must be rejected fail-closed (no silent fallback to expected issuer/audience).
        hdr = base64.urlsafe_b64encode(b'{"alg":"RS256"}').rstrip(b"=").decode("ascii")
        body_missing = base64.urlsafe_b64encode(b'{"sub":"alice"}').rstrip(b"=").decode("ascii")
        bad_jwt = f"{hdr}.{body_missing}.sig"
        bad_oidc_be = self._build_live_probe_backend(oidc_token_provider=lambda _iss, _aud: bad_jwt)
        attempt_missing = bad_oidc_be.attempt_oidc_login(
            self.plan_nw.streams[0],
            self.nordwerk,
            audience=self.plan_nw.streams[0].namespace,
        )
        self.assertFalse(attempt_missing.accepted)
        self.assertIn("missing required JWT claims", attempt_missing.detail)


if __name__ == "__main__":
    unittest.main()
