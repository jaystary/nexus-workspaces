#!/usr/bin/env python3
# Feature: WS10b
"""Offline PrometheusRule schema, W7/W18/W42 seeded threshold firing, full 8-rule boundary,
absent-signal guard, limit-less delivery fallback, and planted-fault tests for
charts/installation/templates/alerts.yaml.
"""

from __future__ import annotations

import copy
import importlib.util
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any
import unittest

import jsonschema
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "charts" / "installation"
FIXTURES_DIR = REPO_ROOT / "fixtures"
CHECK_RULES_PATH = REPO_ROOT / "tools" / "check-rules" / "check_rules.py"
ALERT_EVAL_PATH = REPO_ROOT / "harness" / "probes" / "scale" / "alert_eval.py"


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


CHECK_RULES = _load_module("nexus_ws10b_check_rules", CHECK_RULES_PATH)
ALERT_EVAL = _load_module("nexus_ws10b_alert_eval", ALERT_EVAL_PATH)


PROMETHEUS_RULE_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "required": ["apiVersion", "kind", "metadata", "spec"],
    "properties": {
        "apiVersion": {"const": "monitoring.coreos.com/v1"},
        "kind": {"const": "PrometheusRule"},
        "metadata": {
            "type": "object",
            "additionalProperties": False,
            "required": ["name", "namespace", "labels"],
            "properties": {
                "name": {"type": "string", "minLength": 1, "maxLength": 253},
                "namespace": {"type": "string", "minLength": 1, "maxLength": 63},
                "labels": {"type": "object", "additionalProperties": {"type": "string"}},
                "annotations": {"type": "object", "additionalProperties": {"type": "string"}},
            },
        },
        "spec": {
            "type": "object",
            "additionalProperties": False,
            "required": ["groups"],
            "properties": {
                "groups": {
                    "type": "array",
                    "minItems": 1,
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["name", "rules"],
                        "properties": {
                            "name": {"type": "string", "minLength": 1},
                            "interval": {"type": "string", "pattern": "^[0-9]+(ms|s|m|h)$"},
                            "rules": {
                                "type": "array",
                                "minItems": 1,
                                "items": {
                                    "type": "object",
                                    "additionalProperties": False,
                                    "required": ["alert", "expr", "for", "labels", "annotations"],
                                    "properties": {
                                        "alert": {"type": "string", "pattern": "^[A-Z][A-Za-z0-9_]+$"},
                                        "expr": {"type": "string", "minLength": 1},
                                        "for": {"type": "string", "pattern": "^[0-9]+(s|m|h|d)$"},
                                        "labels": {
                                            "type": "object",
                                            "minProperties": 1,
                                            "propertyNames": {"pattern": "^[a-zA-Z_][a-zA-Z0-9_]*$"},
                                            "additionalProperties": {"type": "string", "minLength": 1},
                                        },
                                        "annotations": {
                                            "type": "object",
                                            "minProperties": 1,
                                            "propertyNames": {"pattern": "^[a-zA-Z_][a-zA-Z0-9_]*$"},
                                            "additionalProperties": {"type": "string", "minLength": 1},
                                        },
                                    },
                                },
                            },
                        },
                    },
                }
            },
        },
    },
}


def render_chart(
    values_file: Path | None = None,
    *,
    release_name: str = "alerts-test",
) -> list[dict[str, Any]]:
    cmd = [
        "helm",
        "template",
        release_name,
        str(CHART_DIR),
        "--set",
        "controller.image.digest=sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "--set",
        "controller.spire.helperImage.digest=sha256:2222222222222222222222222222222222222222222222222222222222222222",
    ]
    if values_file is not None:
        cmd.extend(["-f", str(values_file)])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"helm template failed ({proc.returncode}):\n{proc.stderr}\n{proc.stdout}")
    return [d for d in yaml.safe_load_all(proc.stdout) if d is not None]


def extract_prometheus_rule(docs: list[dict[str, Any]]) -> dict[str, Any]:
    matches = [d for d in docs if d.get("kind") == "PrometheusRule"]
    if len(matches) != 1:
        raise AssertionError(f"expected exactly 1 PrometheusRule, found {len(matches)}")
    return matches[0]


def _canonicalize_alert_for_w7(text: str, installation: dict[str, Any]) -> str:
    tel_ns = installation["core"]["telemetry"]["service"].split("/", 1)[0]
    prom_prefix = re.sub(r"[^a-zA-Z0-9_]", "_", installation["labelPrefix"])
    replacements = [
        (installation["labelPrefix"], "<LABEL_PREFIX>"),
        (prom_prefix, "<PROM_LABEL_PREFIX>"),
        (installation["name"], "<INSTALL_NAME>"),
        (installation["delivery"]["namespace"], "<DELIVERY_NS>"),
        (tel_ns, "<TELEMETRY_NS>"),
    ]
    for idx, (k, v) in enumerate(sorted(installation["delivery"]["podSelector"].items())):
        prom_k = "label_" + re.sub(r"[^a-zA-Z0-9_]", "_", k)
        replacements.append((f'{prom_k}="{v}"', f'label_<DEL_SEL_KEY_{idx}>="<DEL_SEL_VAL_{idx}>"'))
    out = text
    for old, new in sorted(replacements, key=lambda kv: len(kv[0]), reverse=True):
        out = out.replace(old, new)
    return out


class InstallationAlertsChartTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("helm") is None:
            raise RuntimeError("helm CLI is required for charts/tests/test_installation_alerts.py")
        jsonschema.Draft202012Validator.check_schema(PROMETHEUS_RULE_SCHEMA)
        cls.prom_validator = jsonschema.Draft202012Validator(PROMETHEUS_RULE_SCHEMA)

        cls.nordwerk_path = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        cls.suedlicht_path = FIXTURES_DIR / "suedlicht" / "installation.yaml"
        cls.swap_path = FIXTURES_DIR / "nordwerk" / "zentrale-swap" / "installation.yaml"

        cls.default_doc = yaml.safe_load((CHART_DIR / "values.yaml").read_text(encoding="utf-8"))
        cls.nordwerk_doc = yaml.safe_load(cls.nordwerk_path.read_text(encoding="utf-8"))
        cls.suedlicht_doc = yaml.safe_load(cls.suedlicht_path.read_text(encoding="utf-8"))
        cls.swap_doc = yaml.safe_load(cls.swap_path.read_text(encoding="utf-8"))

        cls.default_rule = extract_prometheus_rule(render_chart(None, release_name="pre-ci-check"))
        cls.nordwerk_rule = extract_prometheus_rule(render_chart(cls.nordwerk_path, release_name="nw-install"))
        cls.suedlicht_rule = extract_prometheus_rule(render_chart(cls.suedlicht_path, release_name="sl-install"))
        cls.swap_rule = extract_prometheus_rule(render_chart(cls.swap_path, release_name="nw-swap"))

    def test_prometheus_rule_schema_and_seeded_w42_firing_across_all_fixtures(self) -> None:
        cases = (
            ("default", self.default_doc["installation"], self.default_rule),
            ("nordwerk", self.nordwerk_doc["installation"], self.nordwerk_rule),
            ("suedlicht", self.suedlicht_doc["installation"], self.suedlicht_rule),
            ("zentrale-swap", self.swap_doc["installation"], self.swap_rule),
        )
        for label, inst, prom_rule in cases:
            with self.subTest(fixture=label):
                errs = list(self.prom_validator.iter_errors(prom_rule))
                self.assertEqual(errs, [], f"{label} PrometheusRule schema errors: {[e.message for e in errs]}")

                report = ALERT_EVAL.evaluate_seeded_alerts(prom_rule, inst)
                self.assertTrue(
                    report.passed,
                    f"{label} W42 alert evaluation failed: violations={report.violations}",
                )
                self.assertEqual(report.rules_checked, len(ALERT_EVAL.REQUIRED_ALERT_NAMES))
                self.assertEqual(len(report.ceilings_covered), 6)
                self.assertEqual(set(report.ceilings_covered), set(ALERT_EVAL.REQUIRED_CEILINGS.keys()))
                for outcome in report.per_rule_results:
                    self.assertFalse(outcome.healthy_fired, f"{label}/{outcome.alert} false positive on healthy baseline")
                    self.assertTrue(outcome.breach_fired, f"{label}/{outcome.alert} did not fire on seeded breach")
                    self.assertEqual(outcome.spurious_alerts_on_breach, ())

        bad_rule = copy.deepcopy(self.nordwerk_rule)
        bad_rule["spec"]["unknownField"] = True
        self.assertTrue(list(self.prom_validator.iter_errors(bad_rule)))

    def test_w7_disjoint_vocabulary_zero_leaks_and_structural_isomorphism(self) -> None:
        nw_text = yaml.safe_dump(self.nordwerk_rule, sort_keys=True, width=10_000)
        sl_text = yaml.safe_dump(self.suedlicht_rule, sort_keys=True, width=10_000)

        for forbidden in ("suedlicht", "deploy-ctrl", "tele-sys", "mesh_suedlicht", "delivery-agent", "example.invalid"):
            self.assertNotIn(forbidden, nw_text)
        for forbidden in (
            "nordwerk",
            "argocd-sys",
            "obs-sys",
            "ws_nordwerk",
            "argocd-application-controller",
            "example.invalid",
        ):
            self.assertNotIn(forbidden, sl_text)

        self.assertEqual(self.nordwerk_rule["metadata"]["namespace"], "obs-sys")
        self.assertEqual(self.suedlicht_rule["metadata"]["namespace"], "tele-sys")
        self.assertEqual(
            _canonicalize_alert_for_w7(nw_text, self.nordwerk_doc["installation"]),
            _canonicalize_alert_for_w7(sl_text, self.suedlicht_doc["installation"]),
        )

        w7_findings = [
            f for f in CHECK_RULES.check_w7_universality(REPO_ROOT) if f.path.startswith("charts/installation/")
        ]
        self.assertEqual(w7_findings, [], [f.format() for f in w7_findings])

    def test_w18_zentrale_swap_updates_delivery_alerts_without_touching_telemetry_namespace(self) -> None:
        self.assertEqual(self.nordwerk_rule["metadata"]["namespace"], "obs-sys")
        self.assertEqual(self.swap_rule["metadata"]["namespace"], "obs-sys")

        nw_rules = {r["alert"]: r for r in self.nordwerk_rule["spec"]["groups"][0]["rules"]}
        sw_rules = {r["alert"]: r for r in self.swap_rule["spec"]["groups"][0]["rules"]}
        delivery_scoped = set(ALERT_EVAL.REQUIRED_CEILINGS["ceiling-1-delivery-controller"]) | {
            ALERT_EVAL.SIGNAL_HEALTH_ALERT_NAME
        }
        for alert_name in ALERT_EVAL.REQUIRED_ALERT_NAMES:
            if alert_name in delivery_scoped:
                self.assertIn('namespace="argocd-sys"', nw_rules[alert_name]["expr"])
                self.assertIn('namespace="gitops-alt"', sw_rules[alert_name]["expr"])
                self.assertNotIn("argocd-sys", sw_rules[alert_name]["expr"])
            else:
                self.assertEqual(nw_rules[alert_name], sw_rules[alert_name])
        self.assertIn('label_app_kubernetes_io_component="gitops-reconciler"', sw_rules["WorkspaceDeliveryControllerMemoryHigh"]["expr"])
        self.assertNotIn("argocd-application-controller", sw_rules["WorkspaceDeliveryControllerMemoryHigh"]["expr"])

    def test_delivery_memory_limitless_fallback_and_absent_signal_guard_for_all_signals(self) -> None:
        inst = self.nordwerk_doc["installation"]
        rules = {r["alert"]: r for r in self.nordwerk_rule["spec"]["groups"][0]["rules"]}

        # M6: Argo CD default has NO container memory limit; 4 GiB fallback must fire above 3.2 GiB (0.80 * 4 GiB).
        ds_nolimit = [
            ts
            for ts in ALERT_EVAL.build_healthy_dataset(inst)
            if not (ts.metric == "kube_pod_container_resource_limits" and ts.labels.get("pod") == "delivery-ctrl-0")
        ]
        # 2.0 GiB without limit -> 0.50 <= 0.80 -> silent
        ds_nolimit_ok = [
            ts
            for ts in ds_nolimit
            if not (ts.metric == "container_memory_working_set_bytes" and ts.labels.get("pod") == "delivery-ctrl-0")
        ]
        ds_nolimit_ok.append(
            ALERT_EVAL.TimeSeries(
                "container_memory_working_set_bytes",
                {"namespace": "argocd-sys", "pod": "delivery-ctrl-0", "container": "controller", "image": "mirror/delivery:1"},
                ((1000.0, 2.0 * (1024**3)),),
            )
        )
        self.assertEqual(
            ALERT_EVAL.evaluate_promql(rules["WorkspaceDeliveryControllerMemoryHigh"]["expr"], ds_nolimit_ok),
            [],
        )
        # 3.5 GiB without limit -> 0.875 > 0.80 -> fires!
        ds_nolimit_high = [
            ts
            for ts in ds_nolimit
            if not (ts.metric == "container_memory_working_set_bytes" and ts.labels.get("pod") == "delivery-ctrl-0")
        ]
        ds_nolimit_high.append(
            ALERT_EVAL.TimeSeries(
                "container_memory_working_set_bytes",
                {"namespace": "argocd-sys", "pod": "delivery-ctrl-0", "container": "controller", "image": "mirror/delivery:1"},
                ((1000.0, 3.5 * (1024**3)),),
            )
        )
        fired_fallback = ALERT_EVAL.evaluate_promql(rules["WorkspaceDeliveryControllerMemoryHigh"]["expr"], ds_nolimit_high)
        self.assertEqual(len(fired_fallback), 1)
        self.assertAlmostEqual(fired_fallback[0].value, 0.875, places=4)

        # H3: Dropping ANY ONE of the 6 core telemetry metrics fires WorkspaceHostCeilingMetricsAbsent!
        for dropped_metric in (
            "container_memory_working_set_bytes",
            "argocd_app_reconcile_bucket",
            "apiserver_watch_cache_read_wait_seconds_bucket",
            "kube_node_status_allocatable",
            "aws_vpc_subnet_available_ip_addresses",
            "kube_namespace_labels",
        ):
            with self.subTest(missing_signal=dropped_metric):
                ds_missing = [ts for ts in ALERT_EVAL.build_healthy_dataset(inst) if ts.metric != dropped_metric]
                res = ALERT_EVAL.evaluate_promql(rules["WorkspaceHostCeilingMetricsAbsent"]["expr"], ds_missing)
                self.assertTrue(res, f"WorkspaceHostCeilingMetricsAbsent failed to fire when {dropped_metric} is absent")

    def test_exact_threshold_boundaries_for_all_eight_threshold_rules(self) -> None:
        inst = self.nordwerk_doc["installation"]
        rules = {r["alert"]: r for r in self.nordwerk_rule["spec"]["groups"][0]["rules"]}
        prom_prefix = ALERT_EVAL.sanitize_prom_label_prefix(inst["labelPrefix"])
        del_ns = inst["delivery"]["namespace"]

        # 1a. Delivery controller memory ratio: 0.80 silent vs 0.801 fires
        for mem_bytes, should_fire in ((800_000_000.0, False), (801_000_000.0, True)):
            ds = [
                ts
                for ts in ALERT_EVAL.build_healthy_dataset(inst)
                if not (ts.metric == "container_memory_working_set_bytes" and ts.labels.get("pod") == "delivery-ctrl-0")
            ]
            ds.append(
                ALERT_EVAL.TimeSeries(
                    "container_memory_working_set_bytes",
                    {"namespace": del_ns, "pod": "delivery-ctrl-0", "container": "controller", "image": "mirror/delivery:1"},
                    ((1000.0, mem_bytes),),
                )
            )
            res = ALERT_EVAL.evaluate_promql(rules["WorkspaceDeliveryControllerMemoryHigh"]["expr"], ds)
            self.assertEqual(bool(res), should_fire, f"delivery_mem={mem_bytes}")

        # 1b. Delivery reconcile duration p95 (Argo CD real buckets): exact 8.0s silent vs 8.4s fires
        for b8, b16, should_fire in ((95.0, 100.0, False), (94.0, 100.0, True)):
            ds = ALERT_EVAL._histogram_series(
                "argocd_app_reconcile_bucket",
                {"namespace": del_ns},
                [("0.25", 10.0), ("0.5", 20.0), ("1", 40.0), ("2", 60.0), ("4", 80.0), ("8", b8), ("16", b16), ("+Inf", 100.0)],
            )
            res = ALERT_EVAL.evaluate_promql(rules["WorkspaceDeliverySyncLagHigh"]["expr"], ds)
            self.assertEqual(bool(res), should_fire, f"argocd_b8={b8}")

        # 2. Host apiserver watch latency p99: exact 0.5s silent vs > 0.5s fires
        for b05, should_fire in ((99.0, False), (98.0, True)):
            ds = ALERT_EVAL._histogram_series(
                "apiserver_watch_cache_read_wait_seconds_bucket",
                {"resource": "pods"},
                [("0.005", 10.0), ("0.025", 30.0), ("0.05", 50.0), ("0.1", 70.0), ("0.25", 90.0), ("0.5", b05), ("1", 100.0), ("+Inf", 100.0)],
            )
            res = ALERT_EVAL.evaluate_promql(rules["WorkspaceHostApiserverWatchLatencyHigh"]["expr"], ds)
            self.assertEqual(bool(res), should_fire, f"apiserver_b05={b05}")

        # 3. Control-plane capacity share: exact 0.20 (9.6/48 CPU) silent vs 0.205 fires; also memory-only breach
        for alpha_cpu, should_fire in ((7.1, False), (7.5, True)):  # other 5 streams = 2.5 CPU -> 9.6/48=0.20 vs 10.0/48=0.208
            ds = [
                ts
                for ts in ALERT_EVAL.build_healthy_dataset(inst)
                if not (
                    ts.metric == "kube_pod_container_resource_requests"
                    and ts.labels.get("namespace") == "stream-alpha"
                    and ts.labels.get("resource") == "cpu"
                )
            ]
            ds.append(
                ALERT_EVAL.TimeSeries(
                    "kube_pod_container_resource_requests",
                    {"namespace": "stream-alpha", "pod": "vc-alpha-0", "container": "vcluster", "resource": "cpu"},
                    ((1000.0, alpha_cpu),),
                )
            )
            res = ALERT_EVAL.evaluate_promql(rules["WorkspaceControlPlaneCapacityShareHigh"]["expr"], ds)
            self.assertEqual(bool(res), should_fire, f"cp_alpha_cpu={alpha_cpu}")

        # Memory-only breach on ceiling 3
        ds_mem = [
            ts
            for ts in ALERT_EVAL.build_healthy_dataset(inst)
            if not (
                ts.metric == "kube_pod_container_resource_requests"
                and ts.labels.get("namespace") == "stream-alpha"
                and ts.labels.get("resource") == "memory"
            )
        ]
        ds_mem.append(
            ALERT_EVAL.TimeSeries(
                "kube_pod_container_resource_requests",
                {"namespace": "stream-alpha", "pod": "vc-alpha-0", "container": "vcluster", "resource": "memory"},
                ((1000.0, 22.0 * (1024**3)),),
            )
        )
        fired_mem = ALERT_EVAL.evaluate_promql(rules["WorkspaceControlPlaneCapacityShareHigh"]["expr"], ds_mem)
        self.assertEqual(len(fired_mem), 1)
        self.assertEqual(fired_mem[0].labels.get("resource"), "memory")

        # 4. Subnet free pod IPs: exact 256 silent vs 255 fires
        for ip_count, should_fire in ((256.0, False), (255.0, True)):
            ds_ip = [ALERT_EVAL.TimeSeries("aws_vpc_subnet_available_ip_addresses", {"subnet_id": "s1"}, ((1000.0, ip_count),))]
            res = ALERT_EVAL.evaluate_promql(rules["WorkspaceHostSubnetFreePodIpsLow"]["expr"], ds_ip)
            self.assertEqual(bool(res), should_fire, f"free_ips={ip_count}")

        # 5a. Own node pools count: exact 20 silent vs 21 fires
        for pool_count, should_fire in ((20, False), (21, True)):
            ds_np = [
                ALERT_EVAL.TimeSeries(
                    "kube_namespace_labels",
                    {
                        "namespace": f"stream-op-{i:02d}",
                        f"label_{prom_prefix}_pool": "own",
                        f"label_{prom_prefix}_lifecycle": "active",
                    },
                    ((1000.0, 1.0),),
                )
                for i in range(pool_count)
            ]
            res = ALERT_EVAL.evaluate_promql(rules["WorkspaceOwnNodePoolsCountHigh"]["expr"], ds_np)
            self.assertEqual(bool(res), should_fire, f"own_pools={pool_count}")

        # 5b. Own node pools underutilized share: exact 0.50 (2/4) silent vs 0.75 (3/4) fires; 0 own nodes silent
        ds_half = [
            ts
            for ts in ALERT_EVAL.build_healthy_dataset(inst)
            if not (ts.metric in {"kube_pod_container_resource_requests", "kube_pod_info"} and ts.labels.get("pod") == "workload-own-01-0")
        ]
        # own-node-1 (0%) + own-node-4 (25%) = 2/4 = 0.50 -> silent
        self.assertEqual(
            ALERT_EVAL.evaluate_promql(rules["WorkspaceOwnNodePoolsUnderutilized"]["expr"], ds_half),
            [],
        )
        ds_empty = [ts for ts in ALERT_EVAL.build_healthy_dataset(inst) if ts.metric != "kube_node_labels"]
        self.assertEqual(
            ALERT_EVAL.evaluate_promql(rules["WorkspaceOwnNodePoolsUnderutilized"]["expr"], ds_empty),
            [],
        )

        # 6. Active streams count: exact 20 silent vs 21 fires (uniform strict `>`)
        for count_n, should_fire in ((20, False), (21, True)):
            ds_cnt = [
                ALERT_EVAL.TimeSeries(
                    "kube_namespace_labels",
                    {
                        "namespace": f"stream-st-{i:02d}",
                        f"label_{prom_prefix}_stream": f"st-{i:02d}",
                        f"label_{prom_prefix}_lifecycle": "active",
                    },
                    ((1000.0, 1.0),),
                )
                for i in range(count_n)
            ]
            res = ALERT_EVAL.evaluate_promql(rules["WorkspaceActiveStreamsCeilingNear"]["expr"], ds_cnt)
            self.assertEqual(bool(res), should_fire, f"active_streams={count_n}")

    def test_fail_closed_chart_rendering_on_invalid_telemetry_service(self) -> None:
        for bad_svc in ("obs-sys-no-slash", "OBS/otel", "obs-sys/1bad-svc", ""):
            with self.subTest(bad_telemetry_service=bad_svc):
                mutated = copy.deepcopy(self.nordwerk_doc)
                mutated["installation"]["core"]["telemetry"]["service"] = bad_svc
                with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as fh:
                    yaml.safe_dump(mutated, fh, sort_keys=False)
                    tmp_path = Path(fh.name)
                try:
                    with self.assertRaises(RuntimeError):
                        render_chart(tmp_path, release_name="bad-tel")
                finally:
                    tmp_path.unlink(missing_ok=True)

    def test_planted_fault_dropping_any_ceiling_or_signal_guard_fails(self) -> None:
        inst = self.nordwerk_doc["installation"]
        for ceiling_id, alert_names in ALERT_EVAL.REQUIRED_CEILINGS.items():
            with self.subTest(dropped_ceiling=ceiling_id):
                mutated = copy.deepcopy(self.nordwerk_rule)
                mutated["spec"]["groups"][0]["rules"] = [
                    r for r in mutated["spec"]["groups"][0]["rules"] if r["alert"] not in alert_names
                ]
                report = ALERT_EVAL.evaluate_seeded_alerts(mutated, inst)
                self.assertFalse(report.passed)
                self.assertTrue(
                    any(v.startswith("W42_MISSING_ALERT:") for v in report.violations),
                    f"expected W42_MISSING_ALERT when dropping {ceiling_id}, got {report.violations}",
                )

        with self.subTest(dropped_signal_guard=ALERT_EVAL.SIGNAL_HEALTH_ALERT_NAME):
            mutated = copy.deepcopy(self.nordwerk_rule)
            mutated["spec"]["groups"][0]["rules"] = [
                r for r in mutated["spec"]["groups"][0]["rules"] if r["alert"] != ALERT_EVAL.SIGNAL_HEALTH_ALERT_NAME
            ]
            report = ALERT_EVAL.evaluate_seeded_alerts(mutated, inst)
            self.assertFalse(report.passed)
            self.assertTrue(any("W42_MISSING_SIGNAL_GUARD" in v for v in report.violations))

    def test_planted_fault_broken_unreachable_thresholds_including_argocd_16s_cap_fail(self) -> None:
        inst = self.nordwerk_doc["installation"]
        # B1 planted fault: Argo CD sync lag threshold >= 16s is unreachable with real {0.25..16} buckets!
        mutated_b1 = copy.deepcopy(self.nordwerk_rule)
        for rule in mutated_b1["spec"]["groups"][0]["rules"]:
            if rule["alert"] == "WorkspaceDeliverySyncLagHigh":
                rule["expr"] = rule["expr"].replace("> 8", "> 30")
                rule["labels"]["threshold"] = "30"
                rule["annotations"]["threshold"] = "30"
        report_b1 = ALERT_EVAL.evaluate_seeded_alerts(mutated_b1, inst)
        self.assertFalse(report_b1.passed)
        self.assertTrue(any("B1_UNREACHABLE_ARGOCD_BUCKET" in v for v in report_b1.violations))
        self.assertTrue(any("W42_BREACH_NOT_DETECTED_WorkspaceDeliverySyncLagHigh" in v for v in report_b1.violations))

        # Unreachable subnet IP threshold (< 0) with matching metadata still caught by seeded breach test.
        mutated_b = copy.deepcopy(self.nordwerk_rule)
        for rule in mutated_b["spec"]["groups"][0]["rules"]:
            if rule["alert"] == "WorkspaceHostSubnetFreePodIpsLow":
                rule["expr"] = rule["expr"].replace("< 256", "< 0")
                rule["labels"]["threshold"] = "0"
                rule["annotations"]["threshold"] = "0"
        report_b = ALERT_EVAL.evaluate_seeded_alerts(mutated_b, inst)
        self.assertFalse(report_b.passed)
        self.assertTrue(any("W42_BREACH_NOT_DETECTED_WorkspaceHostSubnetFreePodIpsLow" in v for v in report_b.violations))

    def test_planted_fault_inverted_comparator_or_syntax_error_or_wrong_ns_fails(self) -> None:
        inst = self.nordwerk_doc["installation"]

        with self.subTest(fault="inverted comparator fires on healthy baseline"):
            mutated = copy.deepcopy(self.nordwerk_rule)
            for rule in mutated["spec"]["groups"][0]["rules"]:
                if rule["alert"] == "WorkspaceHostApiserverWatchLatencyHigh":
                    rule["expr"] = rule["expr"].replace("> 0.5", "< 0.5")
            report = ALERT_EVAL.evaluate_seeded_alerts(mutated, inst)
            self.assertFalse(report.passed)
            self.assertTrue(any("W42_HEALTHY_FALSE_POSITIVE" in v for v in report.violations))

        with self.subTest(fault="broken PromQL syntax"):
            mutated = copy.deepcopy(self.nordwerk_rule)
            mutated["spec"]["groups"][0]["rules"][1]["expr"] = "max by (namespace (broken_metric > 0.80"
            report = ALERT_EVAL.evaluate_seeded_alerts(mutated, inst)
            self.assertFalse(report.passed)
            self.assertTrue(any("PROMQL_SYNTAX" in v for v in report.violations))

        with self.subTest(fault="hardcoded wrong delivery namespace"):
            mutated = copy.deepcopy(self.nordwerk_rule)
            for rule in mutated["spec"]["groups"][0]["rules"]:
                if rule["alert"] == "WorkspaceDeliverySyncLagHigh":
                    rule["expr"] = rule["expr"].replace('namespace="argocd-sys"', 'namespace="wrong-ns"')
            report = ALERT_EVAL.evaluate_seeded_alerts(mutated, inst)
            self.assertFalse(report.passed)
            self.assertTrue(any("W7_DELIVERY_SCOPE" in v for v in report.violations))

        with self.subTest(fault="missing Vorschlag status annotation"):
            mutated = copy.deepcopy(self.nordwerk_rule)
            mutated["spec"]["groups"][0]["rules"][1]["annotations"]["threshold_status"] = "final"
            report = ALERT_EVAL.evaluate_seeded_alerts(mutated, inst)
            self.assertFalse(report.passed)
            self.assertTrue(any("VORSCHLAG" in v for v in report.violations))

    def test_standalone_installation_without_core_keeps_w42_prometheus_rule_in_controller_namespace(self) -> None:
        sa_path = FIXTURES_DIR / "standalone" / "installation.yaml"
        sa_doc = yaml.safe_load(sa_path.read_text(encoding="utf-8"))
        sa_inst = sa_doc["installation"]
        self.assertNotIn("core", sa_inst)

        docs = render_chart(sa_path, release_name="sa-install")
        sa_rule = extract_prometheus_rule(docs)
        self.assertEqual(sa_rule["metadata"]["namespace"], sa_inst["controller"]["namespace"])
        self.assertEqual(list(self.prom_validator.iter_errors(sa_rule)), [])

        report = ALERT_EVAL.evaluate_seeded_alerts(sa_rule, sa_inst)
        self.assertTrue(report.passed, f"standalone W42 evaluation failed: {report.violations}")
        self.assertEqual(report.rules_checked, len(ALERT_EVAL.REQUIRED_ALERT_NAMES))
        self.assertEqual(len(report.ceilings_covered), 6)

    def test_fail_closed_on_empty_or_partial_core_in_installation_chart(self) -> None:
        sa_doc = yaml.safe_load((FIXTURES_DIR / "standalone" / "installation.yaml").read_text(encoding="utf-8"))
        partial_core = {
            "kernel": copy.deepcopy(self.nordwerk_doc["installation"]["core"]["kernel"]),
            "gateway": copy.deepcopy(self.nordwerk_doc["installation"]["core"]["gateway"]),
        }
        for label, bad_core in (
            ("null", None),
            ("empty_map", {}),
            ("non_map", "invalid"),
            ("partial_core_missing_telemetry_and_trust_domain", partial_core),
        ):
            with self.subTest(bad_core=label):
                mutated = copy.deepcopy(sa_doc)
                mutated["installation"]["core"] = bad_core
                with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as fh:
                    yaml.safe_dump(mutated, fh, sort_keys=False)
                    tmp_path = Path(fh.name)
                try:
                    with self.assertRaises(RuntimeError):
                        render_chart(tmp_path, release_name="bad-core")
                finally:
                    tmp_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
