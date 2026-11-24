#!/usr/bin/env python3
# Feature: WS10b
"""Offline tests for W42 alert_eval CLI/PromQL engine, U14 scale_harness dry-run & analysis,
and U13/W13/W21 sanitized AWS CUR 2.0 / K3 reconciler across nordwerk and suedlicht fixtures.
"""

from __future__ import annotations

import contextlib
import copy
import csv
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any
import unittest

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "fixtures"
CHART_DIR = REPO_ROOT / "charts" / "installation"
SCALE_DIR = REPO_ROOT / "harness" / "probes" / "scale"


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


ALERT_EVAL = _load_module("nexus_ws10b_h_alert_eval", SCALE_DIR / "alert_eval.py")
SCALE_HARNESS = _load_module("nexus_ws10b_h_scale_harness", SCALE_DIR / "scale_harness.py")
CUR_RECONCILE = _load_module("nexus_ws10b_h_cur_reconcile", SCALE_DIR / "cur_reconcile.py")


def _build_sanitized_cur_and_k3_for_fixture(
    fixture_name: str,
    *,
    hour_utc: str = "2026-11-24T01Z",
) -> tuple[dict[str, Any], dict[str, dict[str, Any]], set[str], list[dict[str, Any]], list[dict[str, Any]]]:
    """Constructs realistic sanitized CUR 2.0 / SCAD records and matching K3 usage records for a fixture."""
    base = FIXTURES_DIR / fixture_name
    inst_doc = yaml.safe_load((base / "installation.yaml").read_text(encoding="utf-8"))
    inst = inst_doc["installation"]
    streams = CUR_RECONCILE.load_streams_from_dir(base / "streams")
    tb_doc = yaml.safe_load((base / "tombstones.yaml").read_text(encoding="utf-8"))
    tombstones = {str(x) for x in tb_doc["tombstones"]}

    prefix = inst["labelPrefix"]
    factory = inst["factory"]
    del_ns = inst["delivery"]["namespace"]
    tel_ns = inst["core"]["telemetry"]["service"].split("/", 1)[0]
    usage_kinds = inst["core"]["usageKinds"]
    shared_pool_val = next(iter(inst["pools"]["shared"]["nodeSelector"].values()))

    cur_rows: list[dict[str, Any]] = []
    k3_rows: list[dict[str, Any]] = []
    line_idx = 0

    # Installation-shared core/Zentrale/system lines & SPEC.md §9 not-covered lines (must NOT be flagged!)
    cur_rows.extend(
        [
            {
                "identity_line_item_id": "sys-delivery-pod",
                "bill_payer_account_id": "REDACTED_PAYER",
                "line_item_usage_account_id": "REDACTED_USAGE",
                "line_item_product_code": "AmazonEKS",
                "line_item_usage_type": "EUC1-EKS-EC2-vCPU-Hours",
                "split_line_item_split_usage": "1.25",
                "split_line_item_split_cost": "0.08",
                "line_item_resource_id": "arn:aws:eks:eu-central-1:REDACTED:pod/delivery-ctrl-0",
                "resource_tags": {"aws:eks:namespace": del_ns},
            },
            {
                "identity_line_item_id": "sys-telemetry-vol",
                "bill_payer_account_id": "REDACTED_PAYER",
                "line_item_usage_account_id": "REDACTED_USAGE",
                "line_item_product_code": "AmazonEC2",
                "line_item_usage_type": "EUC1-EBS:VolumeUsage.gp3",
                "line_item_usage_amount": "50.0",
                "line_item_unblended_cost": "0.10",
                "line_item_resource_id": "vol-0a1b2c3d4e5f00001",
                "resource_tags": {"kubernetes.io/created-for/pvc/namespace": tel_ns},
            },
            {
                "identity_line_item_id": "sys-shared-idle-node",
                "bill_payer_account_id": "REDACTED_PAYER",
                "line_item_usage_account_id": "REDACTED_USAGE",
                "line_item_product_code": "AmazonEC2",
                "line_item_usage_type": "EUC1-BoxUsage:m6i.2xlarge",
                "line_item_usage_amount": "1.0",
                "line_item_unblended_cost": "0.42",
                "line_item_resource_id": "i-0a1b2c3d4e5f00002",
                "resource_tags": {"karpenter.sh/nodepool": shared_pool_val},
            },
            {
                "identity_line_item_id": "spec-not-covered-nat",
                "bill_payer_account_id": "REDACTED_PAYER",
                "line_item_usage_account_id": "REDACTED_USAGE",
                "line_item_product_code": "AmazonEC2",
                "line_item_usage_type": "EUC1-NatGateway-Bytes",
                "line_item_usage_amount": "12.5",
                "line_item_unblended_cost": "0.56",
                "line_item_resource_id": "nat-0a1b2c3d4e5f00003",
                "resource_tags": {},
            },
        ]
    )

    for s_name, st in sorted(streams.items()):
        lifecycle = st["lifecycle"]
        pool = st["pool"]
        awake = lifecycle in {"active", "draining"}

        # Every non-deleted Stream retains its control-plane EBS volume across all 4 lifecycles (SPEC.md §4.6).
        line_idx += 1
        cur_rows.append(
            {
                "identity_line_item_id": f"ws-vol-{line_idx}",
                "bill_payer_account_id": "REDACTED_PAYER",
                "line_item_usage_account_id": "REDACTED_USAGE",
                "line_item_product_code": "AmazonEC2",
                "line_item_usage_type": "EUC1-EBS:VolumeUsage.gp3",
                "line_item_usage_amount": "5.0",
                "line_item_unblended_cost": "0.02",
                "line_item_resource_id": f"vol-0000{line_idx:04d}abcdef01",
                "resource_tags": {
                    "kubernetes.io/created-for/pvc/namespace": f"stream-{s_name}",
                    f"{prefix}/stream": s_name,
                },
            }
        )
        k3_rows.append(
            {
                "idempotency_key": f"host-usage/{s_name}/{hour_utc}/{usage_kinds['storage']['name']}",
                "factory": factory,
                "stream": s_name,
                "task": f"betrieb/{s_name}",
                "hour_utc": hour_utc,
                "usage_kind": usage_kinds["storage"]["name"],
                "quantity": 5,
            }
        )

        if awake:
            # SCAD pod compute (CPU + memory) attributed via aws:eks:namespace=stream-<name>
            line_idx += 1
            cur_rows.append(
                {
                    "identity_line_item_id": f"ws-pod-cpu-{line_idx}",
                    "bill_payer_account_id": "REDACTED_PAYER",
                    "line_item_usage_account_id": "REDACTED_USAGE",
                    "line_item_product_code": "AmazonEKS",
                    "line_item_usage_type": "EUC1-EKS-EC2-vCPU-Hours",
                    "split_line_item_split_usage": "1.50",
                    "split_line_item_split_cost": "0.09",
                    "line_item_resource_id": f"arn:aws:eks:eu-central-1:REDACTED:pod/stream-{s_name}/vc-{s_name}-0",
                    "resource_tags": {"aws:eks:namespace": f"stream-{s_name}"},
                }
            )
            line_idx += 1
            cur_rows.append(
                {
                    "identity_line_item_id": f"ws-pod-mem-{line_idx}",
                    "bill_payer_account_id": "REDACTED_PAYER",
                    "line_item_usage_account_id": "REDACTED_USAGE",
                    "line_item_product_code": "AmazonEKS",
                    "line_item_usage_type": "EUC1-EKS-EC2-GB-Hours",
                    "split_line_item_split_usage": "3.00",
                    "split_line_item_split_cost": "0.04",
                    "line_item_resource_id": f"arn:aws:eks:eu-central-1:REDACTED:pod/stream-{s_name}/vc-{s_name}-0",
                    "resource_tags": {"aws:eks:namespace": f"stream-{s_name}"},
                }
            )
            k3_rows.extend(
                [
                    {
                        "idempotency_key": f"host-usage/{s_name}/{hour_utc}/{usage_kinds['cpu']['name']}",
                        "factory": factory,
                        "stream": s_name,
                        "task": f"betrieb/{s_name}",
                        "hour_utc": hour_utc,
                        "usage_kind": usage_kinds["cpu"]["name"],
                        "quantity": 1500,
                    },
                    {
                        "idempotency_key": f"host-usage/{s_name}/{hour_utc}/{usage_kinds['memory']['name']}",
                        "factory": factory,
                        "stream": s_name,
                        "task": f"betrieb/{s_name}",
                        "hour_utc": hour_utc,
                        "usage_kind": usage_kinds["memory"]["name"],
                        "quantity": 3072,
                    },
                ]
            )

            if pool == "own":
                line_idx += 1
                cur_rows.append(
                    {
                        "identity_line_item_id": f"ws-own-node-{line_idx}",
                        "bill_payer_account_id": "REDACTED_PAYER",
                        "line_item_usage_account_id": "REDACTED_USAGE",
                        "line_item_product_code": "AmazonEC2",
                        "line_item_usage_type": "EUC1-BoxUsage:m6i.xlarge",
                        "line_item_usage_amount": "1.0",
                        "line_item_unblended_cost": "0.21",
                        "line_item_resource_id": f"i-0000{line_idx:04d}abcdef02",
                        "resource_tags": {
                            "karpenter.sh/nodepool": f"stream-{s_name}",
                            f"{prefix}/stream": s_name,
                        },
                    }
                )
                k3_rows.append(
                    {
                        "idempotency_key": f"host-usage/{s_name}/{hour_utc}/{usage_kinds['ownNode']['name']}",
                        "factory": factory,
                        "stream": s_name,
                        "task": f"betrieb/{s_name}",
                        "hour_utc": hour_utc,
                        "usage_kind": usage_kinds["ownNode"]["name"],
                        "quantity": 1,
                    }
                )

    return inst, streams, tombstones, cur_rows, k3_rows


def _rows_to_flat_cur_csv(rows: list[dict[str, Any]], label_prefix: str) -> str:
    stream_flat_col = f"resource_tags_user_{CUR_RECONCILE._sanitize_cur_tag_key(f'{label_prefix}/stream')}"
    fieldnames = [
        "identity_line_item_id",
        "bill_payer_account_id",
        "line_item_usage_account_id",
        "line_item_product_code",
        "line_item_usage_type",
        "line_item_usage_amount",
        "line_item_unblended_cost",
        "split_line_item_split_usage",
        "split_line_item_split_cost",
        "line_item_resource_id",
        "resource_tags_aws_eks_namespace",
        "resource_tags_user_karpenter_sh_nodepool",
        "resource_tags_user_kubernetes_io_created_for_pvc_namespace",
        stream_flat_col,
    ]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for row in rows:
        tags = row.get("resource_tags", {})
        flat = {k: row.get(k, "") for k in fieldnames}
        flat["resource_tags_aws_eks_namespace"] = tags.get("aws:eks:namespace", "")
        flat["resource_tags_user_karpenter_sh_nodepool"] = tags.get("karpenter.sh/nodepool", "")
        flat["resource_tags_user_kubernetes_io_created_for_pvc_namespace"] = tags.get(
            "kubernetes.io/created-for/pvc/namespace", ""
        )
        flat[stream_flat_col] = tags.get(f"{label_prefix}/stream", "")
        writer.writerow(flat)
    return buf.getvalue()


class AlertEvalEngineTests(unittest.TestCase):
    def test_rate_counter_reset_and_many_to_many_error(self) -> None:
        # Counter drops from 100 -> 20 between t=700 and t=1000 => reset delta = 20 / 300.
        ds = [
            ALERT_EVAL.TimeSeries("my_counter_total", {"job": "a"}, ((700.0, 100.0), (850.0, 130.0), (1000.0, 20.0))),
        ]
        res = ALERT_EVAL.evaluate_promql("rate(my_counter_total[5m])", ds, eval_time=1000.0)
        self.assertEqual(len(res), 1)
        self.assertAlmostEqual(res[0].value, (30.0 + 20.0) / 300.0, places=6)

        # Many-to-many without group_left/group_right must raise PromQLEvalError.
        dup_ds = [
            ALERT_EVAL.TimeSeries("lhs_metric", {"k": "1", "a": "x"}, ((1000.0, 2.0),)),
            ALERT_EVAL.TimeSeries("lhs_metric", {"k": "1", "a": "y"}, ((1000.0, 3.0),)),
            ALERT_EVAL.TimeSeries("rhs_metric", {"k": "1", "b": "p"}, ((1000.0, 4.0),)),
            ALERT_EVAL.TimeSeries("rhs_metric", {"k": "1", "b": "q"}, ((1000.0, 5.0),)),
        ]
        with self.assertRaises(ALERT_EVAL.PromQLEvalError):
            ALERT_EVAL.evaluate_promql("lhs_metric / on(k) rhs_metric", dup_ds, eval_time=1000.0)

    def test_alert_eval_cli_end_to_end(self) -> None:
        if shutil.which("helm") is None:
            self.skipTest("helm CLI unavailable")
        inst_path = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        proc = subprocess.run(
            ["helm", "template", "cli-test", str(CHART_DIR), "-f", str(inst_path)],
            capture_output=True,
            text=True,
            check=True,
        )
        with tempfile.TemporaryDirectory(prefix="ws10b-alert-cli-") as tmp_dir:
            rules_file = Path(tmp_dir) / "rendered.yaml"
            rules_file.write_text(proc.stdout, encoding="utf-8")
            stdout_buf, stderr_buf = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                rc = ALERT_EVAL.main(["--rules", str(rules_file), "--installation", str(inst_path), "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(stdout_buf.getvalue())
            self.assertTrue(payload["passed"])
            self.assertEqual(payload["rules_checked"], 8)
            self.assertEqual(len(payload["ceilings_covered"]), 6)


class ScaleHarnessTests(unittest.TestCase):
    def test_dry_run_across_nordwerk_and_suedlicht_universal_and_valid_promql(self) -> None:
        for fixture_name in ("nordwerk", "suedlicht"):
            with self.subTest(fixture=fixture_name):
                inst_path = FIXTURES_DIR / fixture_name / "installation.yaml"
                inst = yaml.safe_load(inst_path.read_text(encoding="utf-8"))["installation"]
                cfg = SCALE_HARNESS.config_from_installation_file(
                    inst_path,
                    steps=(1, 4, 8),
                    own_pool_ratio=0.25,
                    run_id="u14dry",
                )
                report = SCALE_HARNESS.run_dry_run(cfg)
                self.assertEqual(report.mode, "dry-run")
                self.assertFalse(report.spec_update_ready)
                self.assertEqual(report.installation_name, inst["name"])
                self.assertEqual(report.delivery_namespace, inst["delivery"]["namespace"])
                self.assertEqual(report.telemetry_namespace, inst["core"]["telemetry"]["service"].split("/", 1)[0])
                self.assertEqual(len(report.step_plans), 3)
                self.assertEqual(report.measurements, ())
                self.assertIsNone(report.analysis)

                # All generated Stream names satisfy RFC 1035 <= 35 chars and declared size classes match installation.
                seen_names: set[str] = set()
                for plan in report.step_plans:
                    self.assertEqual(set(plan.size_distribution.keys()), set(inst["sizes"].keys()))
                    for st in plan.streams_to_add:
                        self.assertLessEqual(len(st.name), 35)
                        self.assertRegex(st.name, SCALE_HARNESS.STREAM_NAME_RE)
                        self.assertNotIn(st.name, seen_names)
                        seen_names.add(st.name)
                        self.assertIn(st.size, inst["sizes"])

                    # Every PromQL query in the plan must parse cleanly with our PromQL parser.
                    for q_name, promql in plan.promql_queries.items():
                        ALERT_EVAL.parse_promql(promql)
                        if fixture_name == "nordwerk":
                            self.assertNotIn("suedlicht", promql)
                        else:
                            self.assertNotIn("nordwerk", promql)

                self.assertEqual(len(seen_names), 8)

                md = SCALE_HARNESS.render_markdown_report(report)
                self.assertIn("DRY-RUN TEMPLATE", md)
                self.assertIn("Do NOT remove `*(Vorschlag)*` marks", md)
                self.assertIn(inst["name"], md)

    def test_cli_dry_run_writes_json_and_markdown(self) -> None:
        inst_path = FIXTURES_DIR / "suedlicht" / "installation.yaml"
        with tempfile.TemporaryDirectory(prefix="ws10b-scale-dry-") as tmp_dir:
            json_out = Path(tmp_dir) / "plan.json"
            md_out = Path(tmp_dir) / "plan.md"
            rc = SCALE_HARNESS.main(
                [
                    "--installation",
                    str(inst_path),
                    "--steps",
                    "1,3,6",
                    "--dry-run",
                    "--json-out",
                    str(json_out),
                    "--markdown-out",
                    str(md_out),
                ]
            )
            self.assertEqual(rc, 0)
            payload = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(payload["mode"], "dry-run")
            self.assertFalse(payload["spec_update_ready"])
            self.assertEqual(len(payload["step_plans"]), 3)
            self.assertIn("DRY-RUN TEMPLATE", md_out.read_text(encoding="utf-8"))

    def test_live_mode_refuses_without_explicit_throwaway_confirmation_and_safe_context(self) -> None:
        inst_path = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        # Missing --confirm-throwaway-host
        err1 = io.StringIO()
        with contextlib.redirect_stderr(err1):
            rc1 = SCALE_HARNESS.main(["--installation", str(inst_path), "--live", "--throwaway-context", "u14-throwaway-01"])
        self.assertEqual(rc1, 3)
        self.assertIn("--confirm-throwaway-host", err1.getvalue())

        # Missing --throwaway-context
        err2 = io.StringIO()
        with contextlib.redirect_stderr(err2):
            rc2 = SCALE_HARNESS.main(["--installation", str(inst_path), "--live", "--confirm-throwaway-host"])
        self.assertEqual(rc2, 3)
        self.assertIn("--throwaway-context", err2.getvalue())

        # Forbidden non-throwaway context names
        for bad_ctx in ("prod-eu-01", "standing-dev-host", "production", "zentrale-core"):
            with self.subTest(bad_ctx=bad_ctx):
                with self.assertRaises(SCALE_HARNESS.ThrowawayHostGuardError):
                    SCALE_HARNESS.enforce_throwaway_host_guard(
                        live=True,
                        confirm_throwaway_host=True,
                        throwaway_context=bad_ctx,
                    )

    def test_empirical_ceiling_analysis_and_mocked_throwaway_collector(self) -> None:
        inst_path = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        cfg = SCALE_HARNESS.config_from_installation_file(inst_path, steps=(5, 10, 15), own_pool_ratio=0.25)

        step_counter = {"n": 0}

        def fake_apply(plan: Any) -> list[float]:
            step_counter["n"] = plan.step_active_streams
            return [4.2, 5.1, 6.0]

        def fake_query(promql: str) -> list[tuple[dict[str, str], float]]:
            n = step_counter["n"]
            if "container_memory_working_set_bytes" in promql and "resource_limits" in promql:
                # Breaches 0.80 at step 15!
                return [({"namespace": "argocd-sys", "pod": "ctrl-0"}, 0.30 if n == 5 else (0.65 if n == 10 else 0.86))]
            if "argocd_app_reconcile_bucket" in promql:
                return [({"namespace": "argocd-sys"}, 4.0 if n <= 10 else 36.5)]
            if "apiserver_watch_cache_read_wait_seconds_bucket" in promql:
                return [({"resource": "pods"}, 0.08 if n <= 10 else 0.25)]
            if "kube_node_status_allocatable" in promql and "workspace-control-plane" in promql:
                return [({"resource": "cpu"}, 0.04 * (n / 5.0)), ({"resource": "memory"}, 0.05 * (n / 5.0))]
            if "aws_vpc_subnet_available_ip_addresses" in promql:
                return [({"subnet_id": "sub-a"}, 900.0), ({"subnet_id": "sub-b"}, 700.0 - n * 10)]
            if 'label_ws_nordwerk_example_org_pool="own"' in promql:
                return [({}, float(n // 4))]
            if "label_karpenter_sh_nodepool" in promql:
                return [({}, 0.25)]
            if 'label_ws_nordwerk_example_org_lifecycle=~"active|draining"' in promql:
                return [({}, float(n))]
            if "container_cpu_usage_seconds_total" in promql:
                return [({"namespace": f"stream-s-u14-{i:03d}"}, 280.0 + i * 5.0) for i in range(1, n + 1)]
            if "1024 * 1024" in promql:
                return [({"namespace": f"stream-s-u14-{i:03d}"}, 520.0 + i * 10.0) for i in range(1, n + 1)]
            raise AssertionError(f"unexpected PromQL query: {promql}")

        def fake_sqlite_probe(_stream: Any, _ops: int) -> list[float]:
            return [3.1, 4.4, 7.8, 11.2]

        report = SCALE_HARNESS.run_live_throwaway(
            cfg,
            confirm_throwaway_host=True,
            throwaway_context="throwaway-u14-test",
            step_apply_fn=fake_apply,
            query_fn=fake_query,
            sqlite_probe_fn=fake_sqlite_probe,
        )
        self.assertEqual(report.mode, "live-throwaway")
        self.assertTrue(report.spec_update_ready)
        self.assertIsNotNone(report.analysis)
        assert report.analysis is not None
        self.assertEqual(report.analysis.empirical_safe_active_streams, 10)
        self.assertEqual(report.analysis.first_breach_step, 15)
        self.assertEqual(
            report.analysis.breached_ceilings,
            ("ceiling-1-delivery-controller:memory", "ceiling-1-delivery-controller:sync-lag"),
        )
        self.assertEqual(len(report.analysis.size_recommendations), 3)
        md = SCALE_HARNESS.render_markdown_report(report)
        self.assertNotIn("DRY-RUN TEMPLATE", md)
        self.assertIn("Safe active-Stream ceiling", md)


class CurReconcileTests(unittest.TestCase):
    def test_sanitized_cur_json_and_csv_reconciliation_across_nordwerk_and_suedlicht(self) -> None:
        for fixture_name in ("nordwerk", "suedlicht"):
            with self.subTest(fixture=fixture_name):
                inst, streams, tombstones, cur_rows, k3_rows = _build_sanitized_cur_and_k3_for_fixture(fixture_name)

                # 1. JSON CUR 2.0 input
                cur_json_items = CUR_RECONCILE.parse_cur_json_text(json.dumps({"records": cur_rows}))
                k3_parsed = CUR_RECONCILE.parse_k3_records(k3_rows, inst)
                report_json = CUR_RECONCILE.reconcile_cur_with_k3(
                    inst, streams, cur_json_items, k3_parsed, tombstones=tombstones
                )
                self.assertTrue(report_json.passed, f"{fixture_name} JSON anomalies: {report_json.anomalies}")
                self.assertEqual(report_json.tag_coverage_ratio, 1.0)
                self.assertEqual(report_json.untagged_workspace_lines, 0)
                self.assertEqual(report_json.excluded_installation_lines, 3)
                self.assertEqual(report_json.not_covered_spec_lines, 1)
                self.assertEqual(len(report_json.per_stream), len(streams))
                self.assertTrue(all(s.parity_ok for s in report_json.per_stream))

                # 2. Flat CSV CUR 2.0 input
                csv_text = _rows_to_flat_cur_csv(cur_rows, inst["labelPrefix"])
                cur_csv_items = CUR_RECONCILE.parse_cur_csv_text(csv_text)
                report_csv = CUR_RECONCILE.reconcile_cur_with_k3(
                    inst, streams, cur_csv_items, k3_parsed, tombstones=tombstones
                )
                self.assertTrue(report_csv.passed, f"{fixture_name} CSV anomalies: {report_csv.anomalies}")
                self.assertEqual(report_csv.per_stream, report_json.per_stream)

    def test_k3_idempotent_replay_and_conflict_rejection(self) -> None:
        inst, _streams, _tb, _cur_rows, k3_rows = _build_sanitized_cur_and_k3_for_fixture("nordwerk")

        # Exact replay of identical key/payload is idempotent and does not double-count.
        replayed = list(k3_rows) + [copy.deepcopy(k3_rows[0])]
        parsed = CUR_RECONCILE.parse_k3_records(replayed, inst)
        self.assertEqual(len(parsed), len(k3_rows))

        # Replaying same idempotency_key with different quantity fails closed.
        conflicting = list(k3_rows) + [copy.deepcopy(k3_rows[0])]
        conflicting[-1]["quantity"] += 1
        with self.assertRaises(CUR_RECONCILE.K3ContractError) as ctx:
            CUR_RECONCILE.parse_k3_records(conflicting, inst)
        self.assertIn("K3_IDEMPOTENCY_CONFLICT", str(ctx.exception))

    def test_planted_fault_unredacted_aws_account_id_and_arn_rejected_fail_closed(self) -> None:
        # Synthesize 12-digit test account ID dynamically so tracked test source holds zero literal account numbers.
        fake_acct = "".join(("1234", "5678", "9012"))
        fake_arn = f"arn:aws:ec2:eu-central-1:{fake_acct}:volume/vol-test"
        fake_ecr = f"{fake_acct}.dkr.ecr.eu-central-1.amazonaws.com/repo:tag"
        fake_ak = "".join(("AK", "IA", "0" * 16))

        inst, _streams, _tb, cur_rows, _k3_rows = _build_sanitized_cur_and_k3_for_fixture("nordwerk")

        with self.subTest(fault="bare 12-digit account ID in JSON account column"):
            bad = copy.deepcopy(cur_rows)
            bad[0]["bill_payer_account_id"] = fake_acct
            with self.assertRaises(CUR_RECONCILE.UnsanitizedBillingInputError) as ctx:
                CUR_RECONCILE.parse_cur_json_text(json.dumps(bad))
            self.assertNotIn(fake_acct, str(ctx.exception))

        with self.subTest(fault="12-digit account ID embedded in AWS ARN in CSV"):
            bad = copy.deepcopy(cur_rows)
            bad[0]["line_item_resource_id"] = fake_arn
            csv_text = _rows_to_flat_cur_csv(bad, inst["labelPrefix"])
            with self.assertRaises(CUR_RECONCILE.UnsanitizedBillingInputError) as ctx:
                CUR_RECONCILE.parse_cur_csv_text(csv_text)
            self.assertIn("UNREDACTED_AWS_ARN", str(ctx.exception))
            self.assertNotIn(fake_acct, str(ctx.exception))

        with self.subTest(fault="12-digit ECR hostname in CUR payload"):
            bad = copy.deepcopy(cur_rows)
            bad[0]["line_item_resource_id"] = fake_ecr
            with self.assertRaises(CUR_RECONCILE.UnsanitizedBillingInputError):
                CUR_RECONCILE.parse_cur_json_text(json.dumps(bad))

        with self.subTest(fault="hyphenated 12-digit account ID in account column"):
            bad = copy.deepcopy(cur_rows)
            bad[0]["line_item_usage_account_id"] = f"{fake_acct[:4]}-{fake_acct[4:8]}-{fake_acct[8:]}"
            with self.assertRaises(CUR_RECONCILE.UnsanitizedBillingInputError) as ctx:
                CUR_RECONCILE.assert_sanitized_records(bad)
            self.assertIn("UNREDACTED_ACCOUNT_COLUMN", str(ctx.exception))

        with self.subTest(fault="AWS access key literal in CUR payload"):
            bad = copy.deepcopy(cur_rows)
            bad[0]["line_item_resource_id"] = fake_ak
            with self.assertRaises(CUR_RECONCILE.UnsanitizedBillingInputError):
                CUR_RECONCILE.parse_cur_json_text(json.dumps(bad))

    def test_planted_fault_missing_stream_tags_and_tag_conflicts_fail(self) -> None:
        inst, streams, tombstones, cur_rows, k3_rows = _build_sanitized_cur_and_k3_for_fixture("nordwerk")
        prefix = inst["labelPrefix"]
        k3_parsed = CUR_RECONCILE.parse_k3_records(k3_rows, inst)

        with self.subTest(fault="omitted aws:eks:namespace tag on active Stream pod compute"):
            bad = copy.deepcopy(cur_rows)
            for row in bad:
                if row["resource_tags"].get("aws:eks:namespace") == "stream-lagerplanung":
                    row["resource_tags"].pop("aws:eks:namespace", None)
            items = CUR_RECONCILE.parse_cur_json_text(json.dumps(bad))
            report = CUR_RECONCILE.reconcile_cur_with_k3(inst, streams, items, k3_parsed, tombstones=tombstones)
            self.assertFalse(report.passed)
            self.assertLess(report.tag_coverage_ratio, 1.0)
            self.assertTrue(any("UNTAGGED_STREAM_RESOURCE" in a for a in report.anomalies))
            self.assertTrue(any("PARITY_MISSING_CUR_POD_COMPUTE" in a for a in report.anomalies))

        with self.subTest(fault="omitted <labelPrefix>/stream tag on own-pool EC2 node"):
            bad = copy.deepcopy(cur_rows)
            for row in bad:
                if row["resource_tags"].get("karpenter.sh/nodepool") == "stream-versand":
                    row["resource_tags"].pop(f"{prefix}/stream", None)
            items = CUR_RECONCILE.parse_cur_json_text(json.dumps(bad))
            report = CUR_RECONCILE.reconcile_cur_with_k3(inst, streams, items, k3_parsed, tombstones=tombstones)
            self.assertFalse(report.passed)
            self.assertTrue(any("PARTIAL_OWN_NODE_TAGS" in a for a in report.anomalies))
            self.assertTrue(any("PARITY_OWN_NODE_MISMATCH" in a for a in report.anomalies))

        with self.subTest(fault="omitted EBS volume tags on Stream PVC"):
            bad = copy.deepcopy(cur_rows)
            for row in bad:
                if row["resource_tags"].get("kubernetes.io/created-for/pvc/namespace") == "stream-werkstatt":
                    row["resource_tags"].clear()
            items = CUR_RECONCILE.parse_cur_json_text(json.dumps(bad))
            report = CUR_RECONCILE.reconcile_cur_with_k3(inst, streams, items, k3_parsed, tombstones=tombstones)
            self.assertFalse(report.passed)
            self.assertTrue(any("UNTAGGED_STREAM_RESOURCE" in a for a in report.anomalies))
            self.assertTrue(any("PARITY_MISSING_CUR_STORAGE" in a for a in report.anomalies))

        with self.subTest(fault="conflicting Karpenter nodepool and stream tags"):
            bad = copy.deepcopy(cur_rows)
            for row in bad:
                if row["resource_tags"].get("karpenter.sh/nodepool") == "stream-versand":
                    row["resource_tags"][f"{prefix}/stream"] = "lagerplanung"
            items = CUR_RECONCILE.parse_cur_json_text(json.dumps(bad))
            report = CUR_RECONCILE.reconcile_cur_with_k3(inst, streams, items, k3_parsed, tombstones=tombstones)
            self.assertFalse(report.passed)
            self.assertTrue(any("TAG_CONFLICT" in a for a in report.anomalies))

        with self.subTest(fault="tombstoned Stream billed in CUR"):
            bad = copy.deepcopy(cur_rows)
            tomb_name = next(iter(sorted(tombstones)))
            bad.append(
                {
                    "identity_line_item_id": "ws-tomb-leak",
                    "bill_payer_account_id": "REDACTED_PAYER",
                    "line_item_usage_account_id": "REDACTED_USAGE",
                    "line_item_product_code": "AmazonEC2",
                    "line_item_usage_type": "EUC1-EBS:VolumeUsage.gp3",
                    "line_item_usage_amount": "5.0",
                    "line_item_unblended_cost": "0.02",
                    "line_item_resource_id": "vol-tomb-leak",
                    "resource_tags": {"kubernetes.io/created-for/pvc/namespace": f"stream-{tomb_name}"},
                }
            )
            items = CUR_RECONCILE.parse_cur_json_text(json.dumps(bad))
            report = CUR_RECONCILE.reconcile_cur_with_k3(inst, streams, items, k3_parsed, tombstones=tombstones)
            self.assertFalse(report.passed)
            self.assertTrue(any("TOMBSTONED_STREAM_ACTIVE" in a for a in report.anomalies))

    def test_planted_fault_w21_price_field_in_k3_record_fails(self) -> None:
        inst, _streams, _tb, _cur_rows, k3_rows = _build_sanitized_cur_and_k3_for_fixture("suedlicht")
        for forbidden_key in ("unit_price", "cost_usd", "currency"):
            with self.subTest(forbidden_key=forbidden_key):
                bad_k3 = copy.deepcopy(k3_rows)
                bad_k3[0][forbidden_key] = "0.05"
                with self.assertRaises(CUR_RECONCILE.K3ContractError) as ctx:
                    CUR_RECONCILE.parse_k3_records(bad_k3, inst)
                self.assertIn("W21_PRICE_IN_K3_RECORD", str(ctx.exception))

    def test_cur_reconcile_cli_pass_and_reject_codes(self) -> None:
        inst, _streams, _tb, cur_rows, k3_rows = _build_sanitized_cur_and_k3_for_fixture("suedlicht")
        base = FIXTURES_DIR / "suedlicht"
        with tempfile.TemporaryDirectory(prefix="ws10b-cur-cli-") as tmp_dir:
            cur_csv_path = Path(tmp_dir) / "cur.csv"
            k3_json_path = Path(tmp_dir) / "k3.json"
            cur_csv_path.write_text(_rows_to_flat_cur_csv(cur_rows, inst["labelPrefix"]), encoding="utf-8")
            k3_json_path.write_text(json.dumps({"records": k3_rows}), encoding="utf-8")

            out_ok, err_ok = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out_ok), contextlib.redirect_stderr(err_ok):
                rc_ok = CUR_RECONCILE.main(
                    [
                        "--installation",
                        str(base / "installation.yaml"),
                        "--streams-dir",
                        str(base / "streams"),
                        "--cur",
                        str(cur_csv_path),
                        "--k3",
                        str(k3_json_path),
                        "--tombstones",
                        str(base / "tombstones.yaml"),
                        "--json",
                    ]
                )
            self.assertEqual(rc_ok, 0)
            ok_payload = json.loads(out_ok.getvalue())
            self.assertTrue(ok_payload["passed"])
            self.assertEqual(ok_payload["tag_coverage_ratio"], 1.0)

            # Leaked 12-digit account ID causes exit code 3 and never echoes the raw account ID
            fake_acct = "".join(("9988", "7766", "5544"))
            bad_cur = copy.deepcopy(cur_rows)
            bad_cur[0]["bill_payer_account_id"] = fake_acct
            bad_csv_path = Path(tmp_dir) / "bad_cur.csv"
            bad_csv_path.write_text(_rows_to_flat_cur_csv(bad_cur, inst["labelPrefix"]), encoding="utf-8")
            err_rej = io.StringIO()
            with contextlib.redirect_stderr(err_rej):
                rc_rej = CUR_RECONCILE.main(
                    [
                        "--installation",
                        str(base / "installation.yaml"),
                        "--streams-dir",
                        str(base / "streams"),
                        "--cur",
                        str(bad_csv_path),
                        "--k3",
                        str(k3_json_path),
                    ]
                )
            self.assertEqual(rc_rej, 3)
            self.assertIn("UNREDACTED_AWS_ACCOUNT_ID", err_rej.getvalue())
            self.assertNotIn(fake_acct, err_rej.getvalue())


if __name__ == "__main__":
    unittest.main()
