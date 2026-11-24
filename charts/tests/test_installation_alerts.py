#!/usr/bin/env python3
# Feature: WS10b
"""Offline PrometheusRule schema, W7/W18/W42 seeded threshold firing, boundary, and planted-fault tests
for charts/installation/templates/alerts.yaml.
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


# Strict Draft 2020-12 JSON Schema for monitoring.coreos.com/v1 PrometheusRule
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
    cmd = ["helm", "template", release_name, str(CHART_DIR)]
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

        # Strictness: unknown PrometheusRule spec field must fail schema validation.
        bad_rule = copy.deepcopy(self.nordwerk_rule)
        bad_rule["spec"]["unknownField"] = True
        self.assertTrue(list(self.prom_validator.iter_errors(bad_rule)))

    def test_w7_disjoint_vocabulary_zero_leaks_and_structural_isomorphism(self) -> None:
        nw_text = yaml.safe_dump(self.nordwerk_rule, sort_keys=True, width=10_000)
        sl_text = yaml.safe_dump(self.suedlicht_rule, sort_keys=True, width=10_000)

        for forbidden in ("suedlicht", "deploy-ctrl", "tele-sys", "mesh_suedlicht", "example.invalid"):
            self.assertNotIn(forbidden, nw_text)
        for forbidden in ("nordwerk", "argocd-sys", "obs-sys", "ws_nordwerk", "example.invalid"):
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
        for alert_name in ALERT_EVAL.REQUIRED_ALERT_NAMES:
            if alert_name in ALERT_EVAL.REQUIRED_CEILINGS["ceiling-1-delivery-controller"]:
                self.assertIn('namespace="argocd-sys"', nw_rules[alert_name]["expr"])
                self.assertIn('namespace="gitops-alt"', sw_rules[alert_name]["expr"])
                self.assertNotIn("argocd-sys", sw_rules[alert_name]["expr"])
            else:
                self.assertEqual(nw_rules[alert_name], sw_rules[alert_name])

    def test_exact_threshold_boundaries_and_memory_cp_breach(self) -> None:
        inst = self.nordwerk_doc["installation"]
        rules = {r["alert"]: r for r in self.nordwerk_rule["spec"]["groups"][0]["rules"]}

        # Control-plane capacity share must also fire on memory-only breach (> 20% memory, CPU healthy).
        ds_mem = copy.deepcopy(ALERT_EVAL.build_healthy_dataset(inst))
        ds_mem = [
            ts
            for ts in ds_mem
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
                ((1000.0, 22.0 * (1024**3)),),  # 27 / 96 GiB = 28.1% > 20%
            )
        )
        fired = ALERT_EVAL.evaluate_promql(rules["WorkspaceControlPlaneCapacityShareHigh"]["expr"], ds_mem)
        self.assertEqual(len(fired), 1)
        self.assertEqual(fired[0].labels.get("resource"), "memory")

        # Subnet free pod IPs boundary: exactly 256 is silent, 255 fires.
        for ip_count, should_fire in ((256.0, False), (255.0, True)):
            ds_ip = [ALERT_EVAL.TimeSeries("aws_vpc_subnet_available_ip_addresses", {"subnet_id": "s1"}, ((1000.0, ip_count),))]
            res = ALERT_EVAL.evaluate_promql(rules["WorkspaceHostSubnetFreePodIpsLow"]["expr"], ds_ip)
            self.assertEqual(bool(res), should_fire, f"free IPs={ip_count}")

        # Active streams boundary: 19 is silent, 20 fires (>= 20).
        prom_prefix = ALERT_EVAL.sanitize_prom_label_prefix(inst["labelPrefix"])
        for count_n, should_fire in ((19, False), (20, True)):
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

        # Zero own-pool nodes must remain silent on WorkspaceOwnNodePoolsUnderutilized.
        ds_empty = [
            ts
            for ts in ALERT_EVAL.build_healthy_dataset(inst)
            if ts.metric != "kube_node_labels"
        ]
        self.assertEqual(
            ALERT_EVAL.evaluate_promql(rules["WorkspaceOwnNodePoolsUnderutilized"]["expr"], ds_empty),
            [],
        )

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

    def test_planted_fault_dropping_any_of_the_six_ceilings_fails(self) -> None:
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

    def test_planted_fault_broken_unreachable_threshold_fails(self) -> None:
        inst = self.nordwerk_doc["installation"]
        # Case A: expr threshold raised to unreachable value while metadata stays old -> BOTH mismatch and non-firing caught!
        mutated_a = copy.deepcopy(self.nordwerk_rule)
        for rule in mutated_a["spec"]["groups"][0]["rules"]:
            if rule["alert"] == "WorkspaceDeliveryControllerMemoryHigh":
                rule["expr"] = rule["expr"].replace("> 0.80", "> 999.0")
        report_a = ALERT_EVAL.evaluate_seeded_alerts(mutated_a, inst)
        self.assertFalse(report_a.passed)
        self.assertTrue(any("THRESHOLD_MISMATCH" in v for v in report_a.violations))
        self.assertTrue(any("W42_BREACH_NOT_DETECTED_WorkspaceDeliveryControllerMemoryHigh" in v for v in report_a.violations))

        # Case B: expr AND metadata both changed to unreachable threshold -> seeded breach test STILL catches it!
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
            mutated["spec"]["groups"][0]["rules"][0]["expr"] = "max by (namespace (broken_metric > 0.80"
            report = ALERT_EVAL.evaluate_seeded_alerts(mutated, inst)
            self.assertFalse(report.passed)
            self.assertTrue(any("PROMQL_SYNTAX" in v for v in report.violations))

        with self.subTest(fault="hardcoded wrong delivery namespace"):
            mutated = copy.deepcopy(self.nordwerk_rule)
            mutated["spec"]["groups"][0]["rules"][0]["expr"] = mutated["spec"]["groups"][0]["rules"][0]["expr"].replace(
                'namespace="argocd-sys"', 'namespace="wrong-ns"'
            )
            report = ALERT_EVAL.evaluate_seeded_alerts(mutated, inst)
            self.assertFalse(report.passed)
            self.assertTrue(any("W7_DELIVERY_SCOPE" in v for v in report.violations))

        with self.subTest(fault="missing Vorschlag status annotation"):
            mutated = copy.deepcopy(self.nordwerk_rule)
            mutated["spec"]["groups"][0]["rules"][0]["annotations"]["threshold_status"] = "final"
            report = ALERT_EVAL.evaluate_seeded_alerts(mutated, inst)
            self.assertFalse(report.passed)
            self.assertTrue(any("VORSCHLAG" in v for v in report.violations))


if __name__ == "__main__":
    unittest.main()
