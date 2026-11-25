#!/usr/bin/env python3
# Feature: WS10b
"""Offline tests for W42 alert_eval CLI/PromQL engine, U14 scale_harness dry-run/guards/analysis,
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


def _render_prom_rule_for_fixture(fixture_name: str) -> dict[str, Any]:
    if shutil.which("helm") is None:
        raise RuntimeError("helm CLI is required for harness/tests/test_scale_and_cost.py")
    inst_path = FIXTURES_DIR / fixture_name / "installation.yaml"
    proc = subprocess.run(
        [
            "helm",
            "template",
            f"scale-test-{fixture_name}",
            str(CHART_DIR),
            "-f",
            str(inst_path),
            "--set",
            "controller.image.digest=sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "--set",
            "controller.spire.helperImage.digest=sha256:2222222222222222222222222222222222222222222222222222222222222222",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    docs = [d for d in yaml.safe_load_all(proc.stdout) if d is not None and d.get("kind") == "PrometheusRule"]
    assert len(docs) == 1
    return docs[0]


def _k3_expected_int(role: str, cur_amount: float, unit: str) -> int:
    converted = CUR_RECONCILE._convert_cur_usage_to_k3_units(role, cur_amount, unit)
    assert converted is not None, f"unsupported unit {unit!r} for role {role!r}"
    return int(round(converted))


def _build_sanitized_cur_and_k3_for_fixture(
    fixture_name: str,
    *,
    hour_utc: str = "2026-11-24T01:00:00Z",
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
    hour_short = CUR_RECONCILE.parse_valid_utc_hour(hour_utc)

    cur_rows: list[dict[str, Any]] = []
    k3_rows: list[dict[str, Any]] = []
    line_idx = 0

    # Installation-shared core/Zentrale/managed-nodegroup lines & SPEC.md §9 not-covered lines.
    cur_rows.extend(
        [
            {
                "identity_line_item_id": "sys-delivery-pod",
                "bill_payer_account_id": "REDACTED_PAYER",
                "line_item_usage_account_id": "REDACTED_USAGE",
                "line_item_usage_start_date": hour_utc,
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
                "line_item_usage_start_date": hour_utc,
                "line_item_product_code": "AmazonEC2",
                "line_item_usage_type": "EUC1-EBS:VolumeUsage.gp3",
                "line_item_usage_amount": "50.0",
                "line_item_unblended_cost": "0.10",
                "line_item_resource_id": "vol-0a1b2c3d4e5f00001",
                "resource_tags": {"kubernetes.io/created-for/pvc/namespace": tel_ns},
            },
            {
                "identity_line_item_id": "sys-managed-nodegroup-node",
                "bill_payer_account_id": "REDACTED_PAYER",
                "line_item_usage_account_id": "REDACTED_USAGE",
                "line_item_usage_start_date": hour_utc,
                "line_item_product_code": "AmazonEC2",
                "line_item_usage_type": "EUC1-BoxUsage:m6i.2xlarge",
                "line_item_usage_amount": "1.0",
                "line_item_unblended_cost": "0.42",
                "line_item_resource_id": "i-0a1b2c3d4e5f00002",
                "resource_tags": {"eks:nodegroup-name": "shared-system-mng"},
            },
            {
                "identity_line_item_id": "spec-not-covered-nat",
                "bill_payer_account_id": "REDACTED_PAYER",
                "line_item_usage_account_id": "REDACTED_USAGE",
                "line_item_usage_start_date": hour_utc,
                "line_item_product_code": "AmazonEC2",
                "line_item_usage_type": "EUC1-NatGateway-Bytes",
                "line_item_usage_amount": "12." + "123456" + "789012",  # 12 fractional digits must NOT false-positive (M4)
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
        vol_gb_h = 24.0
        line_idx += 1
        cur_rows.append(
            {
                "identity_line_item_id": f"ws-vol-{line_idx}",
                "bill_payer_account_id": "REDACTED_PAYER",
                "line_item_usage_account_id": "REDACTED_USAGE",
                "line_item_usage_start_date": hour_utc,
                "line_item_product_code": "AmazonEC2",
                "line_item_usage_type": "EUC1-EBS:VolumeUsage.gp3",
                "line_item_usage_amount": str(vol_gb_h),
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
                "idempotency_key": f"host-usage.{factory}.{s_name}.{hour_short}.{usage_kinds['storage']['name']}",
                "factory": factory,
                "stream": s_name,
                "task": f"betrieb/{s_name}",
                "hour_utc": hour_short,
                "usage_kind": usage_kinds["storage"]["name"],
                "quantity": _k3_expected_int("storage", vol_gb_h, usage_kinds["storage"]["unit"]),
            }
        )

        if awake:
            own_instance_id = f"i-0000{line_idx:04d}abcdef02" if pool == "own" else ""
            if pool == "own":
                line_idx += 1
                cur_rows.append(
                    {
                        "identity_line_item_id": f"ws-own-node-{line_idx}",
                        "bill_payer_account_id": "REDACTED_PAYER",
                        "line_item_usage_account_id": "REDACTED_USAGE",
                        "line_item_usage_start_date": hour_utc,
                        "line_item_product_code": "AmazonEC2",
                        "line_item_usage_type": "EUC1-BoxUsage:m6i.xlarge",
                        "line_item_usage_amount": "1.0",
                        "line_item_unblended_cost": "0.21",
                        "line_item_resource_id": own_instance_id,
                        "resource_tags": {
                            "karpenter.sh/nodepool": f"workspace-own-{s_name}",
                            f"{prefix}/pool": s_name,
                            f"{prefix}/stream": s_name,
                        },
                    }
                )
                k3_rows.append(
                    {
                        "idempotency_key": f"host-usage.{factory}.{s_name}.{hour_short}.{usage_kinds['ownNode']['name']}",
                        "factory": factory,
                        "stream": s_name,
                        "task": f"betrieb/{s_name}",
                        "hour_utc": hour_short,
                        "usage_kind": usage_kinds["ownNode"]["name"],
                        "quantity": _k3_expected_int("ownNode", 1.0, usage_kinds["ownNode"]["unit"]),
                    }
                )

            # SCAD pod compute (CPU + memory) attributed via aws:eks:namespace=stream-<name>
            # On own-pool Streams, split_line_item_parent_resource_id references the own EC2 instance so M2 deduplicates cost!
            cpu_vcpu_h = 1.5
            mem_gb_h = 3.0
            line_idx += 1
            pod_cpu_row: dict[str, Any] = {
                "identity_line_item_id": f"ws-pod-cpu-{line_idx}",
                "bill_payer_account_id": "REDACTED_PAYER",
                "line_item_usage_account_id": "REDACTED_USAGE",
                "line_item_usage_start_date": hour_utc,
                "line_item_product_code": "AmazonEKS",
                "line_item_usage_type": "EUC1-EKS-EC2-vCPU-Hours",
                "split_line_item_split_usage": str(cpu_vcpu_h),
                "split_line_item_split_cost": "0.09",
                "line_item_resource_id": f"arn:aws:eks:eu-central-1:REDACTED:pod/stream-{s_name}/vc-{s_name}-0",
                "resource_tags": {"aws:eks:namespace": f"stream-{s_name}"},
            }
            if own_instance_id:
                pod_cpu_row["split_line_item_parent_resource_id"] = own_instance_id
            cur_rows.append(pod_cpu_row)

            line_idx += 1
            pod_mem_row: dict[str, Any] = {
                "identity_line_item_id": f"ws-pod-mem-{line_idx}",
                "bill_payer_account_id": "REDACTED_PAYER",
                "line_item_usage_account_id": "REDACTED_USAGE",
                "line_item_usage_start_date": hour_utc,
                "line_item_product_code": "AmazonEKS",
                "line_item_usage_type": "EUC1-EKS-EC2-GB-Hours",
                "split_line_item_split_usage": str(mem_gb_h),
                "split_line_item_split_cost": "0.04",
                "line_item_resource_id": f"arn:aws:eks:eu-central-1:REDACTED:pod/stream-{s_name}/vc-{s_name}-0",
                "resource_tags": {"aws:eks:namespace": f"stream-{s_name}"},
            }
            if own_instance_id:
                pod_mem_row["split_line_item_parent_resource_id"] = own_instance_id
            cur_rows.append(pod_mem_row)

            k3_rows.extend(
                [
                    {
                        "idempotency_key": f"host-usage.{factory}.{s_name}.{hour_short}.{usage_kinds['cpu']['name']}",
                        "factory": factory,
                        "stream": s_name,
                        "task": f"betrieb/{s_name}",
                        "hour_utc": hour_short,
                        "usage_kind": usage_kinds["cpu"]["name"],
                        "quantity": _k3_expected_int("cpu", cpu_vcpu_h, usage_kinds["cpu"]["unit"]),
                    },
                    {
                        "idempotency_key": f"host-usage.{factory}.{s_name}.{hour_short}.{usage_kinds['memory']['name']}",
                        "factory": factory,
                        "stream": s_name,
                        "task": f"betrieb/{s_name}",
                        "hour_utc": hour_short,
                        "usage_kind": usage_kinds["memory"]["name"],
                        "quantity": _k3_expected_int("memory", mem_gb_h, usage_kinds["memory"]["unit"]),
                    },
                ]
            )

    return inst, streams, tombstones, cur_rows, k3_rows


def _rows_to_flat_cur_csv(rows: list[dict[str, Any]], label_prefix: str) -> str:
    stream_flat_col = f"resource_tags_user_{CUR_RECONCILE._sanitize_cur_tag_key(f'{label_prefix}/stream')}"
    pool_flat_col = f"resource_tags_user_{CUR_RECONCILE._sanitize_cur_tag_key(f'{label_prefix}/pool')}"
    fieldnames = [
        "identity_line_item_id",
        "bill_payer_account_id",
        "line_item_usage_account_id",
        "line_item_usage_start_date",
        "line_item_product_code",
        "line_item_usage_type",
        "line_item_usage_amount",
        "line_item_unblended_cost",
        "split_line_item_split_usage",
        "split_line_item_split_cost",
        "split_line_item_parent_resource_id",
        "line_item_resource_id",
        "resource_tags_aws_eks_namespace",
        "resource_tags_aws_eks_nodegroup_name",
        "resource_tags_user_karpenter_sh_nodepool",
        "resource_tags_user_kubernetes_io_created_for_pvc_namespace",
        stream_flat_col,
        pool_flat_col,
    ]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for row in rows:
        tags = row.get("resource_tags", {})
        flat = {k: row.get(k, "") for k in fieldnames}
        flat["resource_tags_aws_eks_namespace"] = tags.get("aws:eks:namespace", "")
        flat["resource_tags_aws_eks_nodegroup_name"] = tags.get("eks:nodegroup-name", "")
        flat["resource_tags_user_karpenter_sh_nodepool"] = tags.get("karpenter.sh/nodepool", "")
        flat["resource_tags_user_kubernetes_io_created_for_pvc_namespace"] = tags.get(
            "kubernetes.io/created-for/pvc/namespace", ""
        )
        flat[stream_flat_col] = tags.get(f"{label_prefix}/stream", "")
        flat[pool_flat_col] = tags.get(f"{label_prefix}/pool", "")
        writer.writerow(flat)
    return buf.getvalue()


class AlertEvalEngineTests(unittest.TestCase):
    def test_rate_counter_reset_absent_and_many_to_many_error(self) -> None:
        ds = [
            ALERT_EVAL.TimeSeries("my_counter_total", {"job": "a"}, ((730.0, 100.0), (865.0, 130.0), (1000.0, 20.0))),
        ]
        res = ALERT_EVAL.evaluate_promql("rate(my_counter_total[5m])", ds, eval_time=1000.0)
        self.assertEqual(len(res), 1)
        self.assertAlmostEqual(res[0].value, (30.0 + 20.0) / 270.0, places=6)

        # absent() fires on missing metric and stays silent on present metric
        absent_miss = ALERT_EVAL.evaluate_promql('absent(nonexistent_metric{env="x"})', ds)
        self.assertEqual(len(absent_miss), 1)
        self.assertEqual(absent_miss[0].labels, {"env": "x"})
        self.assertEqual(absent_miss[0].value, 1.0)
        self.assertEqual(ALERT_EVAL.evaluate_promql('absent(my_counter_total{job="a"})', ds), [])

        dup_ds = [
            ALERT_EVAL.TimeSeries("lhs_metric", {"k": "1", "a": "x"}, ((1000.0, 2.0),)),
            ALERT_EVAL.TimeSeries("lhs_metric", {"k": "1", "a": "y"}, ((1000.0, 3.0),)),
            ALERT_EVAL.TimeSeries("rhs_metric", {"k": "1", "b": "p"}, ((1000.0, 4.0),)),
            ALERT_EVAL.TimeSeries("rhs_metric", {"k": "1", "b": "q"}, ((1000.0, 5.0),)),
        ]
        with self.assertRaises(ALERT_EVAL.PromQLEvalError):
            ALERT_EVAL.evaluate_promql("lhs_metric / on(k) rhs_metric", dup_ds, eval_time=1000.0)

    def test_increase_counter_reset_window_and_edge_semantics(self) -> None:
        # Monotonic increase within half-open (700.0, 1000.0] [5m] window.
        ds_mono = [
            ALERT_EVAL.TimeSeries(
                "awscni_no_available_ip_addresses",
                {"node": "n1"},
                ((730.0, 2.0), (865.0, 5.0), (1000.0, 9.0)),
            )
        ]
        res_mono = ALERT_EVAL.evaluate_promql(
            'sum by (node) (increase(awscni_no_available_ip_addresses{node!=""}[5m]))', ds_mono, eval_time=1000.0
        )
        self.assertEqual(len(res_mono), 1)
        self.assertEqual(res_mono[0].labels, {"node": "n1"})
        self.assertAlmostEqual(res_mono[0].value, 7.0, places=6)

        # Counter reset with increments both before and after reset: (13 - 10) + 0 + (2 - 0) = 5.
        ds_reset = [
            ALERT_EVAL.TimeSeries(
                "awscni_no_available_ip_addresses",
                {"node": "n1"},
                ((730.0, 10.0), (850.0, 13.0), (920.0, 0.0), (1000.0, 2.0)),
            )
        ]
        res_reset = ALERT_EVAL.evaluate_promql(
            "increase(awscni_no_available_ip_addresses[5m])", ds_reset, eval_time=1000.0
        )
        self.assertEqual(len(res_reset), 1)
        self.assertAlmostEqual(res_reset[0].value, 5.0, places=6)

        # Counter reset to 0 with zero subsequent increments (pod restart without failures) -> 0.0 (no false alarm).
        ds_restart_clean = [
            ALERT_EVAL.TimeSeries(
                "awscni_no_available_ip_addresses",
                {"node": "n1"},
                ((730.0, 5.0), (850.0, 5.0), (920.0, 0.0), (1000.0, 0.0)),
            )
        ]
        res_clean = ALERT_EVAL.evaluate_promql(
            "increase(awscni_no_available_ip_addresses[5m])", ds_restart_clean, eval_time=1000.0
        )
        self.assertEqual(len(res_clean), 1)
        self.assertAlmostEqual(res_clean[0].value, 0.0, places=6)

        # Multiple resets in one window, including direct reset to non-zero: (12-10) + 1 + (4-1) + 0 + 3 = 9.
        ds_multi = [
            ALERT_EVAL.TimeSeries(
                "awscni_no_available_ip_addresses",
                {"node": "n1"},
                ((730.0, 10.0), (800.0, 12.0), (850.0, 1.0), (900.0, 4.0), (950.0, 0.0), (1000.0, 3.0)),
            )
        ]
        res_multi = ALERT_EVAL.evaluate_promql(
            "increase(awscni_no_available_ip_addresses[5m])", ds_multi, eval_time=1000.0
        )
        self.assertEqual(len(res_multi), 1)
        self.assertAlmostEqual(res_multi[0].value, 9.0, places=6)

        # Prometheus 3.x half-open (T - d, T] boundary: sample at exact t == T - 300s (700.0) is excluded,
        # so the pre-window jump 0 -> 5 before 730.0 does not count as an in-window increase.
        ds_old = [
            ALERT_EVAL.TimeSeries(
                "awscni_no_available_ip_addresses",
                {"node": "n1"},
                ((500.0, 0.0), (700.0, 0.0), (730.0, 5.0), (1000.0, 5.0)),
            )
        ]
        res_old = ALERT_EVAL.evaluate_promql(
            "increase(awscni_no_available_ip_addresses[5m])", ds_old, eval_time=1000.0
        )
        self.assertEqual(len(res_old), 1)
        self.assertAlmostEqual(res_old[0].value, 0.0, places=6)

        # Only 1 sample strictly inside (700.0, 1000.0] (plus one excluded at exact 700.0) -> empty vector.
        ds_boundary_single = [
            ALERT_EVAL.TimeSeries(
                "awscni_no_available_ip_addresses",
                {"node": "n1"},
                ((700.0, 0.0), (1000.0, 3.0)),
            )
        ]
        self.assertEqual(
            ALERT_EVAL.evaluate_promql("increase(awscni_no_available_ip_addresses[5m])", ds_boundary_single, eval_time=1000.0),
            [],
        )

        # Single sample in window yields empty vector (matching Prometheus semantics).
        ds_single = [ALERT_EVAL.TimeSeries("awscni_no_available_ip_addresses", {"node": "n1"}, ((1000.0, 3.0),))]
        self.assertEqual(
            ALERT_EVAL.evaluate_promql("increase(awscni_no_available_ip_addresses[5m])", ds_single, eval_time=1000.0),
            [],
        )

        # Duplicate timestamps (identical endpoints or interior collision) fail closed rather than causing spurious resets.
        for dup_samples in (
            ((1000.0, 1.0), (1000.0, 2.0)),
            ((730.0, 1.0), (850.0, 3.0), (850.0, 2.0), (1000.0, 3.0)),
        ):
            ds_dup = [ALERT_EVAL.TimeSeries("awscni_no_available_ip_addresses", {"node": "n1"}, dup_samples)]
            with self.assertRaises(ALERT_EVAL.PromQLEvalError):
                ALERT_EVAL.evaluate_promql("increase(awscni_no_available_ip_addresses[5m])", ds_dup, eval_time=1000.0)

        # Non-range vector passed to increase() fails closed.
        with self.assertRaises(ALERT_EVAL.PromQLEvalError):
            ALERT_EVAL.evaluate_promql("increase(awscni_no_available_ip_addresses)", ds_mono, eval_time=1000.0)

    def test_alert_eval_cli_end_to_end(self) -> None:
        if shutil.which("helm") is None:
            raise RuntimeError("helm CLI is required for test_alert_eval_cli_end_to_end")
        inst_path = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        proc = subprocess.run(
            [
                "helm",
                "template",
                "cli-test",
                str(CHART_DIR),
                "-f",
                str(inst_path),
                "--set",
                "controller.image.digest=sha256:1111111111111111111111111111111111111111111111111111111111111111",
                "--set",
                "controller.spire.helperImage.digest=sha256:2222222222222222222222222222222222222222222222222222222222222222",
            ],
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
            self.assertEqual(payload["rules_checked"], len(ALERT_EVAL.REQUIRED_ALERT_NAMES))
            self.assertEqual(len(payload["ceilings_covered"]), 6)


class ScaleHarnessTests(unittest.TestCase):
    def test_harness_queries_and_thresholds_match_rendered_alerts_without_drift_m8(self) -> None:
        for fixture_name in ("nordwerk", "suedlicht"):
            with self.subTest(fixture=fixture_name):
                inst_path = FIXTURES_DIR / fixture_name / "installation.yaml"
                cfg = SCALE_HARNESS.config_from_installation_file(inst_path, steps=(1, 4))
                prom_rule = _render_prom_rule_for_fixture(fixture_name)
                derived_queries, derived_thresholds = SCALE_HARNESS.extract_queries_and_thresholds_from_prometheus_rule(
                    prom_rule
                )
                self.assertEqual(derived_thresholds, SCALE_HARNESS.DEFAULT_CEILING_THRESHOLDS)
                built_queries = SCALE_HARNESS.build_metric_queries(cfg)
                for q_key, derived_promql in derived_queries.items():
                    self.assertEqual(
                        ALERT_EVAL.parse_promql(built_queries[q_key]),
                        ALERT_EVAL.parse_promql(derived_promql),
                        f"{fixture_name}: PromQL drift detected on {q_key}",
                    )

    def test_dry_run_across_nordwerk_and_suedlicht_universal_and_valid_promql(self) -> None:
        for fixture_name in ("nordwerk", "suedlicht"):
            with self.subTest(fixture=fixture_name):
                inst_path = FIXTURES_DIR / fixture_name / "installation.yaml"
                inst = yaml.safe_load(inst_path.read_text(encoding="utf-8"))["installation"]
                prom_rule = _render_prom_rule_for_fixture(fixture_name)
                cfg = SCALE_HARNESS.config_from_installation_file(
                    inst_path,
                    steps=(1, 4, 8),
                    own_pool_ratio=0.25,
                    run_id="u14dry",
                )
                report = SCALE_HARNESS.run_dry_run(cfg, prom_rule_doc=prom_rule)
                self.assertEqual(report.mode, "dry-run")
                self.assertFalse(report.spec_update_ready)
                self.assertEqual(report.installation_name, inst["name"])
                self.assertEqual(report.delivery_namespace, inst["delivery"]["namespace"])
                self.assertEqual(report.telemetry_namespace, inst["core"]["telemetry"]["service"].split("/", 1)[0])
                self.assertEqual(len(report.step_plans), 3)
                self.assertEqual(report.measurements, ())
                self.assertIsNone(report.analysis)

                seen_names: set[str] = set()
                for plan in report.step_plans:
                    self.assertEqual(set(plan.size_distribution.keys()), set(inst["sizes"].keys()))
                    for st in plan.streams_to_add:
                        self.assertLessEqual(len(st.name), 35)
                        self.assertRegex(st.name, SCALE_HARNESS.STREAM_NAME_RE)
                        self.assertNotIn(st.name, seen_names)
                        seen_names.add(st.name)
                        self.assertIn(st.size, inst["sizes"])

                    for promql in plan.promql_queries.values():
                        ALERT_EVAL.parse_promql(promql)
                        if fixture_name == "nordwerk":
                            self.assertNotIn("suedlicht", promql)
                        else:
                            self.assertNotIn("nordwerk", promql)

                self.assertEqual(len(seen_names), 8)
                md = SCALE_HARNESS.render_markdown_report(report)
                self.assertIn("DRY-RUN TEMPLATE", md)
                self.assertIn("Do NOT remove `*(Vorschlag)*` marks", md)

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

    def test_positive_throwaway_host_guard_h6_and_live_fail_closed_h5(self) -> None:
        inst_path = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        inst = yaml.safe_load(inst_path.read_text(encoding="utf-8"))["installation"]
        prod_metrics = inst["core"]["metricsQuery"]

        # CLI missing --confirm-throwaway-host
        err1 = io.StringIO()
        with contextlib.redirect_stderr(err1):
            rc1 = SCALE_HARNESS.main(
                [
                    "--installation",
                    str(inst_path),
                    "--live",
                    "--throwaway-context",
                    "u14-throwaway-01",
                    "--throwaway-metrics-url",
                    "https://throwaway-metrics.example.invalid/api/v1/query",
                ]
            )
        self.assertEqual(rc1, 3)
        self.assertIn("--confirm-throwaway-host", err1.getvalue())

        # Positive allowlist rejects contexts without 'throwaway' segment AND prod substrings with digits (H6)
        for bad_ctx in ("nordwerk-eu", "dev-host", "eks-prod1", "throwaway-prod1", "standing-throwaway", "zentrale-throwaway"):
            with self.subTest(bad_ctx=bad_ctx):
                with self.assertRaises(SCALE_HARNESS.ThrowawayHostGuardError):
                    SCALE_HARNESS.enforce_throwaway_host_guard(
                        live=True,
                        confirm_throwaway_host=True,
                        throwaway_context=bad_ctx,
                        throwaway_metrics_url="https://throwaway.example.invalid/api/v1/query",
                        installation_metrics_url=prod_metrics,
                    )

        # Refuses --throwaway-metrics-url equal to installation.core.metricsQuery (H6)
        with self.assertRaises(SCALE_HARNESS.ThrowawayHostGuardError):
            SCALE_HARNESS.enforce_throwaway_host_guard(
                live=True,
                confirm_throwaway_host=True,
                throwaway_context="u14-throwaway-01",
                throwaway_metrics_url=prod_metrics,
                installation_metrics_url=prod_metrics,
            )

        # CLI --live refuses without rollout driver step_apply_fn (H5)
        err2 = io.StringIO()
        with contextlib.redirect_stderr(err2):
            rc2 = SCALE_HARNESS.main(
                [
                    "--installation",
                    str(inst_path),
                    "--live",
                    "--confirm-throwaway-host",
                    "--throwaway-context",
                    "u14-throwaway-01",
                    "--throwaway-metrics-url",
                    "https://throwaway-metrics.example.invalid/api/v1/query",
                ]
            )
        self.assertEqual(rc2, 3)
        self.assertIn("step_apply_fn", err2.getvalue())

        # H5: empty percentile or empty Prometheus vector raises fail-closed (never turns missing data into 0.0!)
        with self.assertRaises(ValueError):
            SCALE_HARNESS.compute_percentile([], 99.0)

        cfg = SCALE_HARNESS.config_from_installation_file(inst_path, steps=(3,))
        plan = SCALE_HARNESS.build_scale_plan(cfg)[0]
        with self.assertRaises(SCALE_HARNESS.MissingMetricError):
            SCALE_HARNESS.collect_step_measurement_from_prometheus(
                plan,
                list(plan.streams_to_add),
                query_fn=lambda _q: [],
                sqlite_latencies_ms_by_stream={s.name: [4.0] for s in plan.streams_to_add},
                wake_convergence_seconds=[2.0],
            )

    def test_non_circular_empirical_ceiling_analysis_and_mocked_throwaway_collector_m9(self) -> None:
        inst_path = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        # M9: scale past guessed starting ceiling 20 (steps 10, 25, 30) where saturation only hits at 30!
        cfg = SCALE_HARNESS.config_from_installation_file(inst_path, steps=(10, 25, 30), own_pool_ratio=0.25)
        prom_rule = _render_prom_rule_for_fixture("nordwerk")

        step_counter = {"n": 0}

        def fake_apply(plan: Any) -> list[float]:
            step_counter["n"] = plan.step_active_streams
            return [4.2, 5.1, 6.0]

        def fake_query(promql: str) -> list[tuple[dict[str, str], float]]:
            n = step_counter["n"]
            if "container_memory_working_set_bytes" in promql and "resource_limits" in promql:
                return [({"namespace": "argocd-sys", "pod": "ctrl-0"}, 0.40 if n == 10 else (0.72 if n == 25 else 0.88))]
            if "argocd_app_reconcile_bucket" in promql:
                return [({"namespace": "argocd-sys"}, 2.5 if n <= 25 else 11.4)]
            if "apiserver_watch_cache_read_wait_seconds_bucket" in promql:
                return [({"resource": "pods"}, 0.08 if n <= 25 else 0.25)]
            if "kube_node_status_allocatable" in promql and "workspace-control-plane" in promql:
                return [({"resource": "cpu"}, 0.05 * (n / 10.0)), ({"resource": "memory"}, 0.05 * (n / 10.0))]
            if "awscni_assigned_ip_addresses" in promql and "awscni_ip_max" in promql:
                return [({"node": "node-a"}, 0.35), ({"node": "node-b"}, 0.20 + n * 0.015)]
            if "awscni_no_available_ip_addresses" in promql:
                return [({"node": "node-a"}, 0.0), ({"node": "node-b"}, 0.0)]
            if 'label_ws_nordwerk_example_org_pool="own"' in promql:
                return [({}, float(n // 4))]
            if "label_karpenter_sh_nodepool" in promql:
                return [({}, 0.25)]
            if 'label_ws_nordwerk_example_org_lifecycle=~"active|draining"' in promql:
                return [({}, float(n))]
            if "container_cpu_usage_seconds_total" in promql:
                return [({"namespace": f"stream-s-u14-{i:03d}"}, 280.0 + i * 2.0) for i in range(1, n + 1)]
            if "1024 * 1024" in promql:
                return [({"namespace": f"stream-s-u14-{i:03d}"}, 520.0 + i * 5.0) for i in range(1, n + 1)]
            raise AssertionError(f"unexpected PromQL query: {promql}")

        report = SCALE_HARNESS.run_live_throwaway(
            cfg,
            confirm_throwaway_host=True,
            throwaway_context="u14-throwaway-probe",
            throwaway_metrics_url="https://throwaway-metrics.example.invalid/api/v1/query",
            step_apply_fn=fake_apply,
            prom_rule_doc=prom_rule,
            cluster_guard_fn=lambda _ctx: None,
            query_fn=fake_query,
            sqlite_probe_fn=lambda _st, _ops: [3.1, 4.4, 7.8, 11.2],
        )
        self.assertEqual(report.mode, "live-throwaway")
        self.assertTrue(report.spec_update_ready)
        self.assertIsNotNone(report.analysis)
        assert report.analysis is not None
        # M9: Safe active-Stream ceiling is 25 (NOT circularly capped at guessed 20!), saturation hits at 30!
        self.assertEqual(report.analysis.empirical_safe_active_streams, 25)
        self.assertEqual(report.analysis.first_saturation_breach_step, 30)
        self.assertEqual(
            report.analysis.first_saturation_breaches,
            ("ceiling-1-delivery-controller:memory", "ceiling-1-delivery-controller:sync-lag"),
        )
        self.assertIn("ceiling-6-active-streams", report.analysis.per_step_advisory_count_crossings[25])
        self.assertEqual(len(report.analysis.size_recommendations), 3)
        md = SCALE_HARNESS.render_markdown_report(report)
        self.assertNotIn("DRY-RUN TEMPLATE", md)
        self.assertIn("Safe active-Stream ceiling", md)
        self.assertIn("Max Node Pod IP Util", md)
        self.assertIn("Pod IP Exhaustion (5m)", md)

        # Ceiling 4 saturation breaches: utilization > 0.80 and fractional/tiny exhaustion increase > 0.0 both detected,
        # and isolated empty vectors for either Ceiling 4 query fail closed with MissingMetricError (L2).
        base_step = report.measurements[0]
        util_breach = SCALE_HARNESS.StepMeasurement(
            active_streams=base_step.active_streams,
            delivery_memory_ratio=0.40,
            delivery_sync_lag_p95_seconds=2.0,
            host_apiserver_watch_latency_p99_seconds=0.08,
            control_plane_cpu_share=0.05,
            control_plane_memory_share=0.05,
            host_node_pod_ip_utilization_max=0.85,
            host_pod_ip_exhaustion_failures_5m=0.0,
            own_node_pools_count=2,
            own_node_pools_underutilized_share=0.25,
            wake_convergence_p95_seconds=4.0,
            control_plane_by_size=base_step.control_plane_by_size,
        )
        self.assertEqual(
            SCALE_HARNESS.evaluate_step_saturation_breaches(util_breach),
            ("ceiling-4-host-node-pod-ips:utilization",),
        )
        exhaust_breach = SCALE_HARNESS.StepMeasurement(
            active_streams=base_step.active_streams,
            delivery_memory_ratio=0.40,
            delivery_sync_lag_p95_seconds=2.0,
            host_apiserver_watch_latency_p99_seconds=0.08,
            control_plane_cpu_share=0.05,
            control_plane_memory_share=0.05,
            host_node_pod_ip_utilization_max=0.45,
            host_pod_ip_exhaustion_failures_5m=1e-7,
            own_node_pools_count=2,
            own_node_pools_underutilized_share=0.25,
            wake_convergence_p95_seconds=4.0,
            control_plane_by_size=base_step.control_plane_by_size,
        )
        self.assertEqual(
            SCALE_HARNESS.evaluate_step_saturation_breaches(exhaust_breach),
            ("ceiling-4-host-node-pod-ips:exhausted",),
        )
        tiny_report = SCALE_HARNESS.ScaleRunReport(
            mode="live-throwaway",
            installation_name=report.installation_name,
            factory=report.factory,
            label_prefix=report.label_prefix,
            delivery_namespace=report.delivery_namespace,
            telemetry_namespace=report.telemetry_namespace,
            metrics_query_url=report.metrics_query_url,
            cluster_context=report.cluster_context,
            spec_update_ready=True,
            step_plans=report.step_plans[:1],
            measurements=(exhaust_breach,),
            analysis=SCALE_HARNESS.analyze_scale_measurements((exhaust_breach,)),
        )
        tiny_md = SCALE_HARNESS.render_markdown_report(tiny_report)
        self.assertIn("1e-07", tiny_md)

        step_counter["n"] = 10
        plan_10 = report.step_plans[0]
        for drop_token, expected_key in (
            ("awscni_assigned_ip_addresses", "host_node_pod_ip_utilization"),
            ("awscni_no_available_ip_addresses", "host_pod_ip_exhaustion_5m"),
        ):
            with self.subTest(missing_ceiling4_query=expected_key):
                with self.assertRaises(SCALE_HARNESS.MissingMetricError) as ctx:
                    SCALE_HARNESS.collect_step_measurement_from_prometheus(
                        plan_10,
                        list(plan_10.streams_to_add),
                        query_fn=lambda q, tok=drop_token: [] if tok in q else fake_query(q),
                        sqlite_latencies_ms_by_stream={s.name: [4.0] for s in plan_10.streams_to_add},
                        wake_convergence_seconds=[4.0],
                    )
                self.assertIn(expected_key, str(ctx.exception))


class CurReconcileTests(unittest.TestCase):
    def test_sanitized_cur_json_and_csv_reconciliation_with_scad_dedup_across_both_fixtures(self) -> None:
        for fixture_name in ("nordwerk", "suedlicht"):
            with self.subTest(fixture=fixture_name):
                inst, streams, tombstones, cur_rows, k3_rows = _build_sanitized_cur_and_k3_for_fixture(fixture_name)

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
                # M2: Awake own-pool Stream (versand in nordwerk, beacon-lab in suedlicht) had 2 SCAD child rows deduplicated!
                self.assertEqual(report_json.scad_deduplicated_child_lines, 2)
                own_awake = [s for s in report_json.per_stream if s.pool == "own" and s.lifecycle == "active"]
                self.assertEqual(len(own_awake), 1)
                # Net attributed cost equals own_node_cost (0.21) + storage_cost (0.02) = 0.23, NOT double-counting pod_cost (0.13)!
                self.assertAlmostEqual(own_awake[0].cur_net_attributed_cost, 0.23, places=6)
                self.assertAlmostEqual(own_awake[0].cur_pod_compute_cost, 0.13, places=6)

                csv_text = _rows_to_flat_cur_csv(cur_rows, inst["labelPrefix"])
                cur_csv_items = CUR_RECONCILE.parse_cur_csv_text(csv_text)
                report_csv = CUR_RECONCILE.reconcile_cur_with_k3(
                    inst, streams, cur_csv_items, k3_parsed, tombstones=tombstones
                )
                self.assertTrue(report_csv.passed, f"{fixture_name} CSV anomalies: {report_csv.anomalies}")
                self.assertEqual(report_csv.per_stream, report_json.per_stream)

    def test_m1_quantity_drift_hour_mismatch_and_m3_ebs_snapshot_classification(self) -> None:
        inst, streams, tombstones, cur_rows, k3_rows = _build_sanitized_cur_and_k3_for_fixture("nordwerk")

        # M1: K3 quantity of 1 against CUR normalized 1500 MUST fail with PARITY_QUANTITY_DRIFT!
        bad_qty_k3 = copy.deepcopy(k3_rows)
        for rec in bad_qty_k3:
            if rec["stream"] == "lagerplanung" and rec["usage_kind"] == inst["core"]["usageKinds"]["cpu"]["name"]:
                rec["quantity"] = 1
        items = CUR_RECONCILE.parse_cur_json_text(json.dumps(cur_rows))
        report_drift = CUR_RECONCILE.reconcile_cur_with_k3(
            inst, streams, items, CUR_RECONCILE.parse_k3_records(bad_qty_k3, inst), tombstones=tombstones
        )
        self.assertFalse(report_drift.passed)
        self.assertTrue(any("PARITY_QUANTITY_DRIFT" in a for a in report_drift.anomalies))

        # M1: Mismatched UTC hour between CUR and K3 MUST fail with PARITY_HOUR_MISMATCH!
        bad_hr_k3 = copy.deepcopy(k3_rows)
        for rec in bad_hr_k3:
            if rec["stream"] == "lagerplanung":
                rec["hour_utc"] = "2026-11-24T02Z"
                rec["idempotency_key"] = rec["idempotency_key"].replace("2026-11-24T01Z", "2026-11-24T02Z")
        report_hr = CUR_RECONCILE.reconcile_cur_with_k3(
            inst, streams, items, CUR_RECONCILE.parse_k3_records(bad_hr_k3, inst), tombstones=tombstones
        )
        self.assertFalse(report_hr.passed)
        self.assertTrue(any("PARITY_HOUR_MISMATCH" in a for a in report_hr.anomalies))

        # WS-INST-2: Non-canonical declared usageKind unit MUST fail closed (never silently skip parity)!
        bad_unit_inst = copy.deepcopy(inst)
        bad_unit_inst["core"]["usageKinds"]["cpu"]["unit"] = "mcpu-hour"
        report_bad_unit = CUR_RECONCILE.reconcile_cur_with_k3(
            bad_unit_inst, streams, items, CUR_RECONCILE.parse_k3_records(k3_rows, bad_unit_inst), tombstones=tombstones
        )
        self.assertFalse(report_bad_unit.passed)
        self.assertTrue(any("PARITY_NON_CANONICAL_UNIT" in a for a in report_bad_unit.anomalies))

        # M3: EBS:SnapshotUsage classified as storage (never own_node)!
        snap_row = {
            "identity_line_item_id": "ws-snap-1",
            "bill_payer_account_id": "REDACTED_PAYER",
            "line_item_usage_account_id": "REDACTED_USAGE",
            "line_item_usage_start_date": "2026-11-24T01:00:00Z",
            "line_item_product_code": "AmazonEC2",
            "line_item_usage_type": "EUC1-EBS:SnapshotUsage",
            "line_item_usage_amount": "1.0",
            "line_item_unblended_cost": "0.01",
            "line_item_resource_id": "snap-00001111abcdef",
            "resource_tags": {f"{inst['labelPrefix']}/stream": "versand"},
        }
        snap_item = CUR_RECONCILE.parse_cur_json_text(json.dumps([snap_row]))[0]
        self.assertEqual(CUR_RECONCILE._classify_line_category(snap_item), "storage")

    def test_k3_idempotent_replay_suffix_binding_m5_and_calendar_validation(self) -> None:
        inst, _streams, _tb, _cur_rows, k3_rows = _build_sanitized_cur_and_k3_for_fixture("nordwerk")

        replayed = list(k3_rows) + [copy.deepcopy(k3_rows[0])]
        parsed = CUR_RECONCILE.parse_k3_records(replayed, inst)
        self.assertEqual(len(parsed), len(k3_rows))

        conflicting = list(k3_rows) + [copy.deepcopy(k3_rows[0])]
        conflicting[-1]["quantity"] += 1
        with self.assertRaises(CUR_RECONCILE.K3ContractError) as ctx:
            CUR_RECONCILE.parse_k3_records(conflicting, inst)
        self.assertIn("K3_IDEMPOTENCY_CONFLICT", str(ctx.exception))

        # M5: single-segment batch form `host-usage.<factory>.<stream>.<hour>` across multiple usage kinds
        batch_rows = copy.deepcopy(k3_rows)
        for rec in batch_rows:
            rec["idempotency_key"] = f"host-usage.{rec['factory']}.{rec['stream']}.{rec['hour_utc']}"
        parsed_batch = CUR_RECONCILE.parse_k3_records(batch_rows, inst)
        self.assertEqual(len(parsed_batch), len(k3_rows))

        # Conflicting replay in batch form (same batch key + kind, different quantity) MUST fail
        batch_conflict = list(batch_rows) + [copy.deepcopy(batch_rows[0])]
        batch_conflict[-1]["quantity"] += 1
        with self.assertRaises(CUR_RECONCILE.K3ContractError) as batch_ctx:
            CUR_RECONCILE.parse_k3_records(batch_conflict, inst)
        self.assertIn("K3_IDEMPOTENCY_CONFLICT", str(batch_ctx.exception))

        # Mixing batch and per-kind forms for the same (factory, stream, hour, kind) MUST fail (no double count)
        mixed_forms = list(batch_rows) + [copy.deepcopy(k3_rows[0])]
        with self.assertRaises(CUR_RECONCILE.K3ContractError) as mixed_ctx:
            CUR_RECONCILE.parse_k3_records(mixed_forms, inst)
        self.assertIn("K3_IDEMPOTENCY_CONFLICT", str(mixed_ctx.exception))

        # M5: idempotency_key suffix must equal exact usage_kind and legacy slash keys are rejected
        bad_suffix = copy.deepcopy(k3_rows)
        bad_suffix[0]["idempotency_key"] = bad_suffix[0]["idempotency_key"].rsplit(".", 1)[0] + ".wrong_kind"
        with self.assertRaises(CUR_RECONCILE.K3ContractError):
            CUR_RECONCILE.parse_k3_records(bad_suffix, inst)

        for legacy_key in (
            f"host-usage/{k3_rows[0]['stream']}/{k3_rows[0]['hour_utc']}",
            f"host-usage/{k3_rows[0]['factory']}/{k3_rows[0]['stream']}/{k3_rows[0]['hour_utc']}",
        ):
            legacy_rows = copy.deepcopy(k3_rows)
            legacy_rows[0]["idempotency_key"] = legacy_key
            with self.assertRaises(CUR_RECONCILE.K3ContractError):
                CUR_RECONCILE.parse_k3_records(legacy_rows, inst)

        # Low: impossible calendar dates/hours rejected
        for bad_ts in ("2026-13-01T01Z", "2026-11-32T01Z", "2026-11-24T25Z"):
            with self.subTest(bad_ts=bad_ts):
                with self.assertRaises(ValueError):
                    CUR_RECONCILE.parse_valid_utc_hour(bad_ts)

    def test_planted_fault_unredacted_aws_identifiers_pii_and_secrets_rejected_m4(self) -> None:
        fake_acct = "".join(("1234", "5678", "9012"))
        fake_arn = f"arn:aws:ec2:eu-central-1:{fake_acct}:volume/vol-test"
        fake_ecr = f"{fake_acct}.dkr.ecr.eu-central-1.amazonaws.com/repo:tag"
        fake_ak = "".join(("AK", "IA", "0" * 16))
        fake_gh = "".join(("gh", "p_", "A" * 24))

        inst, _streams, _tb, cur_rows, _k3_rows = _build_sanitized_cur_and_k3_for_fixture("nordwerk")

        for label, mutator, expected_code in (
            ("bare 12-digit account ID", lambda r: r[0].update({"bill_payer_account_id": fake_acct}), "UNREDACTED_AWS_ACCOUNT_ID"),
            ("12-digit account ARN", lambda r: r[0].update({"line_item_resource_id": fake_arn}), "UNREDACTED_AWS_ARN"),
            ("12-digit ECR hostname", lambda r: r[0].update({"line_item_resource_id": fake_ecr}), "UNREDACTED_AWS_ECR"),
            ("AWS access key", lambda r: r[0].update({"line_item_resource_id": fake_ak}), "UNREDACTED_SECRET"),
            ("GitHub token", lambda r: r[0].update({"line_item_resource_id": fake_gh}), "UNREDACTED_SECRET"),
            ("unredacted account name", lambda r: r[0].update({"bill_payer_account_name": "Acme Corp"}), "UNREDACTED_BILLING_IDENTITY"),
            ("unredacted invoice id", lambda r: r[0].update({"bill_invoice_id": "INV-2026-0099"}), "UNREDACTED_BILLING_IDENTITY"),
            ("email in tag", lambda r: r[0]["resource_tags"].update({"owner": "alice@example.org"}), "UNREDACTED_EMAIL"),
        ):
            with self.subTest(fault=label):
                bad = copy.deepcopy(cur_rows)
                mutator(bad)
                with self.assertRaises(CUR_RECONCILE.UnsanitizedBillingInputError) as ctx:
                    CUR_RECONCILE.parse_cur_json_text(json.dumps(bad))
                self.assertIn(expected_code, str(ctx.exception))
                self.assertNotIn(fake_acct, str(ctx.exception))

        # Hyphenated 12-digit account ID in account column
        bad_hyph = copy.deepcopy(cur_rows)
        bad_hyph[0]["line_item_usage_account_id"] = f"{fake_acct[:4]}-{fake_acct[4:8]}-{fake_acct[8:]}"
        with self.assertRaises(CUR_RECONCILE.UnsanitizedBillingInputError) as ctx:
            CUR_RECONCILE.assert_sanitized_records(bad_hyph)
        self.assertIn("UNREDACTED_ACCOUNT_COLUMN", str(ctx.exception))

        # CSV ARN rejection
        bad_csv_rows = copy.deepcopy(cur_rows)
        bad_csv_rows[0]["line_item_resource_id"] = fake_arn
        with self.assertRaises(CUR_RECONCILE.UnsanitizedBillingInputError) as ctx:
            CUR_RECONCILE.parse_cur_csv_text(_rows_to_flat_cur_csv(bad_csv_rows, inst["labelPrefix"]))
        self.assertIn("UNREDACTED_AWS_ARN", str(ctx.exception))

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

        with self.subTest(fault="omitted Stream/pool tags on own-pool EC2 node"):
            bad = copy.deepcopy(cur_rows)
            for row in bad:
                if row["resource_tags"].get("karpenter.sh/nodepool") == "workspace-own-versand":
                    row["resource_tags"].pop(f"{prefix}/stream", None)
                    row["resource_tags"].pop(f"{prefix}/pool", None)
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
                if row["resource_tags"].get("karpenter.sh/nodepool") == "workspace-own-versand":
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
                    "line_item_usage_start_date": "2026-11-24T01:00:00Z",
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

    def test_planted_fault_w21_strict_k3_allowlist_rejects_prices_german_keys_and_extras_h7(self) -> None:
        inst, _streams, _tb, _cur_rows, k3_rows = _build_sanitized_cur_and_k3_for_fixture("suedlicht")
        for forbidden_key, val, expected_code in (
            ("unit_price", "0.05", "W21_PRICE_IN_K3_RECORD"),
            ("cost_usd", 1.23, "W21_PRICE_IN_K3_RECORD"),
            ("currency", "EUR", "W21_PRICE_IN_K3_RECORD"),
            ("preis", 9.99, "W21_PRICE_IN_K3_RECORD"),
            ("kosten", {"eur": 4.2}, "W21_PRICE_IN_K3_RECORD"),
            ("tarif", "std", "W21_PRICE_IN_K3_RECORD"),
            ("extra_metadata", {"nested": "value"}, "W21_UNEXPECTED_K3_FIELD"),
        ):
            with self.subTest(forbidden_key=forbidden_key):
                bad_k3 = copy.deepcopy(k3_rows)
                bad_k3[0][forbidden_key] = val
                with self.assertRaises(CUR_RECONCILE.K3ContractError) as ctx:
                    CUR_RECONCILE.parse_k3_records(bad_k3, inst)
                self.assertIn(expected_code, str(ctx.exception))

    def test_cur_reconcile_cli_pass_reject_and_missing_tombstones_error(self) -> None:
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

            # Nonexistent --tombstones path fails closed with exit code 2
            err_tb = io.StringIO()
            with contextlib.redirect_stderr(err_tb):
                rc_tb = CUR_RECONCILE.main(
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
                        str(Path(tmp_dir) / "does-not-exist.yaml"),
                    ]
                )
            self.assertEqual(rc_tb, 2)

            # Leaked 12-digit account ID causes exit code 3 and never echoes raw account ID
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
