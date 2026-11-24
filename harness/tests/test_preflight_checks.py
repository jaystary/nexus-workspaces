# Feature: WS0c
"""Schema, read-only invariant, doc-parity, hygiene, preflight CLI, and planted-fault tests."""

from __future__ import annotations

import contextlib
import copy
from datetime import date
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Sequence

import yaml
from jsonschema import Draft202012Validator

HARNESS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = HARNESS_DIR.parent
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import preflight  # noqa: E402

SCHEMA_PATH = preflight.DEFAULT_SCHEMA_PATH
CHECKS_PATH = preflight.DEFAULT_CHECKS_PATH
DOC_PATH = preflight.DEFAULT_DOC_PATH
PREFLIGHT_SCRIPT_PATH = HARNESS_DIR / "preflight.py"
SELF_PATH = Path(__file__).resolve()

# Hygiene patterns constructed without embedding raw forbidden literals in source.
_BRAND_TOKENS: tuple[str, ...] = tuple(
    "".join(parts)
    for parts in (
        ("cl", "aude"),
        ("chat", "gpt"),
        ("cop", "ilot"),
        ("co", "dex"),
        ("gem", "ini"),
        ("anti", "gravity"),
        ("wind", "surf"),
        ("deep", "mind"),
        ("son", "net"),
        ("op", "us"),
        ("anthro", "pic"),
        ("open", "ai"),
    )
)
_HARDCODED_INSTALL_TOKENS: tuple[str, ...] = tuple(
    "".join(parts)
    for parts in (
        ("nord", "werk"),
        ("sued", "licht"),
        ("unter", "nehmen"),
        ("pi", "lot"),
    )
)

HYGIENE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws-account-id", re.compile(r"(?<![0-9a-fA-F])\d{12}(?![0-9a-fA-F])")),
    ("home-path", re.compile(r"/(?:Us" + r"ers|ho" + r"me)/[A-Za-z0-9._-]+")),
    ("ipv4-address", re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")),
    ("legacy-cell-name", re.compile(r"\b" + "bau" + r"-eu-[a-z0-9-]+\b|\bCell\s+0[1-9]\b")),
    (
        "hardcoded-installation-name",
        re.compile(
            r"(?i)(?<![a-z0-9])(?:"
            + "|".join(re.escape(tok) for tok in _HARDCODED_INSTALL_TOKENS)
            + r")(?![a-z0-9])"
        ),
    ),
    ("legacy-domain", re.compile(r"\bfab" + r"rik\.example\.org\b")),
    (
        "ai-attribution",
        re.compile(
            r"(?i)\b(?:co-authored-"
            + r"by|generated\s+by|"
            + "|".join(re.escape(tok) for tok in _BRAND_TOKENS)
            + r")\b"
        ),
    ),
    (
        "secret-literal",
        re.compile(
            r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|BEGIN\s+(?:[A-Z0-9 ]+ )?"
            + "PRIVATE"
            + r"\s+KEY)\b"
        ),
    ),
)


def check_hygiene(text: str, label: str) -> list[str]:
    findings: list[str] = []
    for rule_name, pattern in HYGIENE_RULES:
        for match in pattern.finditer(text):
            findings.append(f"{label}: hygiene violation ({rule_name}): {match.group(0)!r}")
    return findings


def make_mock_sandbox_runner(
    *,
    namespace: str = "sandbox-slot",
    k8s_major: str = "1",
    k8s_minor: str = "35",
    k8s_git: str = "v1.35.10+k3s1",
    quota_hard: dict[str, str] | None = None,
    quota_used: dict[str, str] | None = None,
    quota_scopes: list[str] | None = None,
    include_quota: bool = True,
    include_limitrange: bool = True,
    ns_labels: dict[str, str] | None = None,
    ns_get_forbidden: bool = False,
    denied_ns_perms: set[tuple[str, str]] | None = None,
    allowed_cluster_perms: set[tuple[str, str]] | None = None,
    helm_out: str = "v3.22.1+gd6c1a0e\n",
    helm_rc: int = 0,
    vcluster_out: str = "vcluster version 0.37.7\n",
    vcluster_rc: int = 0,
) -> tuple[preflight.CommandRunner, list[list[str]]]:
    recorded: list[list[str]] = []
    hard = (
        quota_hard
        if quota_hard is not None
        else {
            "requests.cpu": "8",
            "limits.cpu": "16",
            "requests.memory": "8Gi",
            "limits.memory": "12Gi",
            "pods": "100",
            "persistentvolumeclaims": "20",
            "requests.storage": "200Gi",
            "services.nodeports": "0",
            "services.loadbalancers": "0",
        }
    )
    used = quota_used if quota_used is not None else {k: "0" for k in hard}
    labels = (
        ns_labels
        if ns_labels is not None
        else {
            "pod-security.kubernetes.io/enforce": "baseline",
            "pod-security.kubernetes.io/warn": "restricted",
        }
    )
    denied_ns = denied_ns_perms or set()
    allowed_cluster = allowed_cluster_perms or set()

    def _runner(argv: Sequence[str]) -> preflight.CommandResult:
        preflight.assert_readonly_argv(argv)
        cmd = list(argv)
        recorded.append(cmd)

        if cmd[:3] == ["kubectl", "config", "view"]:
            return preflight.CommandResult(0, f"{namespace}\n", "")

        if cmd == ["kubectl", "get", "--raw", "/version"]:
            payload = {"major": k8s_major, "minor": k8s_minor, "gitVersion": k8s_git}
            return preflight.CommandResult(0, json.dumps(payload), "")

        if cmd[:3] == ["kubectl", "get", "resourcequota,limitrange"]:
            items: list[dict[str, Any]] = []
            if include_quota:
                rq_spec: dict[str, Any] = {"hard": hard}
                if quota_scopes:
                    rq_spec["scopes"] = quota_scopes
                items.append(
                    {
                        "apiVersion": "v1",
                        "kind": "ResourceQuota",
                        "metadata": {"name": "slot", "namespace": namespace},
                        "spec": rq_spec,
                        "status": {"hard": hard, "used": used},
                    }
                )
            if include_limitrange:
                items.append(
                    {
                        "apiVersion": "v1",
                        "kind": "LimitRange",
                        "metadata": {"name": "defaults", "namespace": namespace},
                        "spec": {
                            "limits": [
                                {
                                    "type": "Container",
                                    "default": {"cpu": "2", "memory": "2Gi"},
                                    "defaultRequest": {"cpu": "100m", "memory": "256Mi"},
                                }
                            ]
                        },
                    }
                )
            return preflight.CommandResult(0, json.dumps({"apiVersion": "v1", "items": items}), "")

        if cmd[:3] == ["kubectl", "get", "namespace"]:
            if ns_get_forbidden:
                return preflight.CommandResult(
                    1, "", f'Error from server (Forbidden): namespaces "{namespace}" is forbidden'
                )
            return preflight.CommandResult(
                0,
                json.dumps(
                    {
                        "apiVersion": "v1",
                        "kind": "Namespace",
                        "metadata": {"name": namespace, "labels": labels},
                    }
                ),
                "",
            )

        if cmd[:4] == ["kubectl", "auth", "can-i", "--list"]:
            return preflight.CommandResult(0, "Resources   Verbs\n*.*         [*]\n", "")

        if cmd[:3] == ["kubectl", "auth", "can-i"]:
            verb = cmd[3]
            resource = cmd[4]
            if "--all-namespaces" in cmd:
                if (verb, resource) in allowed_cluster:
                    return preflight.CommandResult(0, "yes\n", "")
                return preflight.CommandResult(1, "no\n", "")
            if (verb, resource) in denied_ns:
                return preflight.CommandResult(1, "no\n", "")
            return preflight.CommandResult(0, "yes\n", "")

        if cmd[:2] == ["helm", "version"]:
            return preflight.CommandResult(helm_rc, helm_out, "" if helm_rc == 0 else "helm error")

        if cmd == ["vcluster", "--version"]:
            return preflight.CommandResult(
                vcluster_rc, vcluster_out, "" if vcluster_rc == 0 else "vcluster error"
            )

        raise AssertionError(f"unexpected command in mock runner: {cmd!r}")

    return _runner, recorded


class TestPreflightChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = preflight.load_schema()
        cls.data = preflight.load_checks()
        cls.doc_text = DOC_PATH.read_text(encoding="utf-8")

    def test_schema_valid_draft_2020_12_and_strict(self) -> None:
        Draft202012Validator.check_schema(self.schema)
        self.assertEqual(
            self.schema.get("$schema"),
            "https://json-schema.org/draft/2020-12/schema",
        )
        violations = preflight.collect_object_schemas_without_strict_additional_properties(
            self.schema
        )
        self.assertEqual(
            violations, [], f"object schemas missing additionalProperties: false -> {violations}"
        )

    def test_preflight_yaml_passes_all_invariants(self) -> None:
        errors = preflight.validate_preflight_dataset(self.data, self.schema)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_doc_and_yaml_traceability_1_to_1_parity(self) -> None:
        errors = preflight.validate_doc_parity(self.doc_text, self.data)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_spec_v3_host_contract_alignments(self) -> None:
        by_id = {c["id"]: c for c in self.data["checks"]}

        # 1. VolumeSnapshotClass uses deletionPolicy Delete (while StorageClass stays Retain).
        vsc = by_id["storage-volume-snapshot-class"]
        self.assertIn("deletionPolicy Delete", vsc["expectedInvariant"])
        self.assertNotIn("deletionPolicy Retain", vsc["expectedInvariant"])
        self.assertIn("reclaimPolicy Retain", by_id["storage-encrypted-gp3-class"]["expectedInvariant"])
        self.assertIn("deletionPolicy: Delete", self.doc_text)
        self.assertNotIn("deletionPolicy: Retain", self.doc_text)

        # 2. host.cniPolicyKind and host.dns are required in both cniEntity and cidrs modes.
        cni = by_id["cni-apiserver-egress-contract"]
        self.assertIn("host.cniPolicyKind", cni["expectedInvariant"])
        self.assertIn("host.dns", cni["expectedInvariant"])
        self.assertIn("both host.apiServerEgress modes", cni["expectedInvariant"])
        self.assertIn("host.cniPolicyKind", self.doc_text)
        self.assertIn("host.dns", self.doc_text)

        # 3. Syncer marker label matches Helm release name vc-<name>.
        spire = by_id["core-spire-controller-manager-crd"]
        self.assertIn("vcluster.loft.sh/managed-by: vc-<name>", spire["expectedInvariant"])
        self.assertIn("vcluster.loft.sh/managed-by: vc-<name>", self.doc_text)
        self.assertNotIn("vcluster.loft.sh/managed-by: <name>", self.doc_text)

    def test_all_ws0c_files_pass_hygiene_and_feature_headers(self) -> None:
        targets = (DOC_PATH, CHECKS_PATH, SCHEMA_PATH, PREFLIGHT_SCRIPT_PATH, SELF_PATH)
        all_findings: list[str] = []
        for path in targets:
            all_findings.extend(check_hygiene(path.read_text(encoding="utf-8"), path.name))
        self.assertEqual(all_findings, [], "\n".join(all_findings))

        ws0c_py_files = (PREFLIGHT_SCRIPT_PATH, SELF_PATH)
        for py_path in ws0c_py_files:
            first_line = py_path.read_text(encoding="utf-8").splitlines()[0]
            self.assertEqual(
                first_line,
                "# Feature: WS0c",
                f"{py_path.relative_to(REPO_ROOT)} must start with '# Feature: WS0c'",
            )

        py_files = sorted(HARNESS_DIR.rglob("*.py"))
        self.assertGreaterEqual(len(py_files), 2)
        for py_path in py_files:
            lines = py_path.read_text(encoding="utf-8").splitlines()
            self.assertTrue(
                any(line.startswith("# Feature: WS") for line in lines[:5]),
                f"{py_path.relative_to(REPO_ROOT)} must declare '# Feature: WS...' in its header",
            )

    # --- CLI --dry-run tests ---

    def test_preflight_cli_dry_run_exits_zero(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PREFLIGHT_SCRIPT_PATH), "--dry-run"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("preflight --dry-run: OK", proc.stdout)

    def test_preflight_cli_dry_run_namespace_sandbox_json(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = preflight.main(["--dry-run", "--profile", "namespace-sandbox", "--json"])
        self.assertEqual(rc, 0)
        report = json.loads(buf.getvalue())
        self.assertEqual(report["status"], "OK")
        self.assertEqual(report["profile"], "namespace-sandbox")
        self.assertEqual(
            report["applicableChecks"],
            [
                "k8s-version-window",
                "sandbox-namespace-quotas-and-psa",
                "sandbox-namespace-rbac-boundary",
                "sandbox-helm-cli-version",
                "sandbox-vcluster-cli-version",
            ],
        )
        self.assertEqual(report["applicableCount"], 5)
        self.assertEqual(report["skippedCount"], report["totalChecks"] - 5)
        self.assertGreaterEqual(report["skippedCount"], 20)

    def test_preflight_cli_dry_run_rejects_planted_invalid_catalog_without_traceback(self) -> None:
        broken = copy.deepcopy(self.data)
        del broken["checks"][0]["id"]
        broken["checks"][1]["probe"]["command"] = "vcluster create sneaky -n slot"
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_yaml = Path(tmpdir) / "bad.yaml"
            bad_yaml.write_text(yaml.safe_dump(broken), encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(PREFLIGHT_SCRIPT_PATH),
                    "--dry-run",
                    "--checks",
                    str(bad_yaml),
                    "--doc",
                    str(DOC_PATH),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("FAILED", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    def test_preflight_malformed_schema_returns_clean_error(self) -> None:
        bad_schema = {
            "$schema": preflight.DRAFT_2020_12_URI,
            "type": 123,
        }
        errors = preflight.validate_preflight_dataset(self.data, bad_schema)
        self.assertTrue(any("invalid Draft 2020-12 schema" in e for e in errors), errors)

    # --- Live namespace-sandbox profile tests (mocked read-only runner) ---

    def test_namespace_sandbox_profile_passes_and_skips_cluster_checks(self) -> None:
        runner, recorded = make_mock_sandbox_runner()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = preflight.main(
                ["--profile", "namespace-sandbox", "--today", "2026-11-23", "--json"],
                runner=runner,
            )
        self.assertEqual(rc, 0, buf.getvalue())
        report = json.loads(buf.getvalue())
        self.assertEqual(report["namespace"], "sandbox-slot")
        self.assertEqual(report["summary"]["pass"], 5)
        self.assertEqual(report["summary"]["fail"], 0)
        self.assertEqual(report["summary"]["skipped"], len(self.data["checks"]) - 5)
        self.assertTrue(len(recorded) > 0)
        for cmd in recorded:
            preflight.assert_readonly_argv(cmd)

    def test_namespace_sandbox_fails_closed_when_namespace_get_forbidden(self) -> None:
        runner, _ = make_mock_sandbox_runner(ns_get_forbidden=True)
        _, outcomes = preflight.run_namespace_sandbox_profile(
            self.data, runner=runner, today=date(2026, 11, 23)
        )
        by_id = {o.id: o for o in outcomes}
        self.assertEqual(by_id["sandbox-namespace-quotas-and-psa"].status, "FAIL")
        self.assertIn("fail-closed", by_id["sandbox-namespace-quotas-and-psa"].detail)

    def test_namespace_sandbox_planted_fault_nodeport_and_loadbalancer_rejected(self) -> None:
        for key in ("services.nodeports", "services.loadbalancers"):
            with self.subTest(quota_key=key):
                bad_hard = {
                    "requests.cpu": "8",
                    "limits.cpu": "16",
                    "requests.memory": "8Gi",
                    "limits.memory": "12Gi",
                    "pods": "100",
                    "persistentvolumeclaims": "20",
                    "requests.storage": "200Gi",
                    "services.nodeports": "0",
                    "services.loadbalancers": "0",
                }
                bad_hard[key] = "1"
                runner, _ = make_mock_sandbox_runner(quota_hard=bad_hard)
                _, outcomes = preflight.run_namespace_sandbox_profile(
                    self.data, runner=runner, today=date(2026, 11, 23)
                )
                by_id = {o.id: o for o in outcomes}
                self.assertEqual(by_id["sandbox-namespace-quotas-and-psa"].status, "FAIL")
                self.assertIn(key, by_id["sandbox-namespace-quotas-and-psa"].detail)

    def test_namespace_sandbox_planted_fault_below_baseline_and_missing_limitrange_rejected(
        self,
    ) -> None:
        small_hard = {
            "requests.cpu": "4",
            "limits.cpu": "16",
            "requests.memory": "8Gi",
            "limits.memory": "12Gi",
            "pods": "100",
            "persistentvolumeclaims": "20",
            "requests.storage": "200Gi",
            "services.nodeports": "0",
            "services.loadbalancers": "0",
        }
        runner, _ = make_mock_sandbox_runner(quota_hard=small_hard, include_limitrange=False)
        _, outcomes = preflight.run_namespace_sandbox_profile(
            self.data, runner=runner, today=date(2026, 11, 23)
        )
        detail = {o.id: o for o in outcomes}["sandbox-namespace-quotas-and-psa"].detail
        self.assertEqual({o.id: o for o in outcomes}["sandbox-namespace-quotas-and-psa"].status, "FAIL")
        self.assertIn("below sandbox baseline", detail)
        self.assertIn("LimitRange", detail)

    def test_namespace_sandbox_planted_fault_scoped_only_or_missing_quota_rejected(self) -> None:
        for kwargs in ({"include_quota": False}, {"quota_scopes": ["BestEffort"]}):
            with self.subTest(kwargs=kwargs):
                runner, _ = make_mock_sandbox_runner(**kwargs)
                _, outcomes = preflight.run_namespace_sandbox_profile(
                    self.data, runner=runner, today=date(2026, 11, 23)
                )
                by_id = {o.id: o for o in outcomes}
                self.assertEqual(by_id["sandbox-namespace-quotas-and-psa"].status, "FAIL")
                self.assertIn("no unscoped ResourceQuota", by_id["sandbox-namespace-quotas-and-psa"].detail)

    def test_namespace_sandbox_planted_fault_privileged_psa_rejected(self) -> None:
        runner, _ = make_mock_sandbox_runner(
            ns_labels={"pod-security.kubernetes.io/enforce": "privileged"}
        )
        _, outcomes = preflight.run_namespace_sandbox_profile(
            self.data, runner=runner, today=date(2026, 11, 23)
        )
        by_id = {o.id: o for o in outcomes}
        self.assertEqual(by_id["sandbox-namespace-quotas-and-psa"].status, "FAIL")
        self.assertIn("enforce", by_id["sandbox-namespace-quotas-and-psa"].detail)

    def test_namespace_sandbox_planted_fault_missing_ns_rbac_rejected(self) -> None:
        runner, _ = make_mock_sandbox_runner(denied_ns_perms={("create", "statefulsets.apps")})
        _, outcomes = preflight.run_namespace_sandbox_profile(
            self.data, runner=runner, today=date(2026, 11, 23)
        )
        by_id = {o.id: o for o in outcomes}
        self.assertEqual(by_id["sandbox-namespace-rbac-boundary"].status, "FAIL")
        self.assertIn("statefulsets.apps", by_id["sandbox-namespace-rbac-boundary"].detail)

    def test_namespace_sandbox_planted_fault_leaked_cluster_rbac_rejected(self) -> None:
        for leaked in (
            ("create", "clusterroles.rbac.authorization.k8s.io"),
            ("get", "secrets"),
            ("create", "pods"),
            ("*", "*"),
            ("impersonate", "users"),
        ):
            with self.subTest(leaked=leaked):
                runner, _ = make_mock_sandbox_runner(allowed_cluster_perms={leaked})
                _, outcomes = preflight.run_namespace_sandbox_profile(
                    self.data, runner=runner, today=date(2026, 11, 23)
                )
                by_id = {o.id: o for o in outcomes}
                self.assertEqual(by_id["sandbox-namespace-rbac-boundary"].status, "FAIL")
                self.assertIn("unexpected cluster-scoped", by_id["sandbox-namespace-rbac-boundary"].detail)

    def test_namespace_sandbox_k8s_window_and_pinned_cli_versions(self) -> None:
        # Too old and too new k8s minor versions both fail bounded window 1.33-1.37.
        for bad_minor, bad_git in (("31", "v1.31.4"), ("38", "v1.38.0")):
            with self.subTest(k8s=bad_git):
                runner, _ = make_mock_sandbox_runner(k8s_minor=bad_minor, k8s_git=bad_git)
                _, outcomes = preflight.run_namespace_sandbox_profile(
                    self.data, runner=runner, today=date(2026, 11, 23)
                )
                self.assertEqual({o.id: o for o in outcomes}["k8s-version-window"].status, "FAIL")

        # Older helm and unpinned/pre-cutoff vcluster fail; 0.38.0 passes on 2026-11-24.
        runner, _ = make_mock_sandbox_runner(
            helm_out="v3.20.0\n", vcluster_out="vcluster version 0.37.6\n"
        )
        _, outcomes = preflight.run_namespace_sandbox_profile(
            self.data, runner=runner, today=date(2026, 11, 23)
        )
        by_id = {o.id: o for o in outcomes}
        self.assertEqual(by_id["sandbox-helm-cli-version"].status, "FAIL")
        self.assertEqual(by_id["sandbox-vcluster-cli-version"].status, "FAIL")

        runner_038, _ = make_mock_sandbox_runner(vcluster_out="vcluster version 0.38.0\n")
        _, before_cutoff = preflight.run_namespace_sandbox_profile(
            self.data, runner=runner_038, today=date(2026, 11, 23)
        )
        self.assertEqual(
            {o.id: o for o in before_cutoff}["sandbox-vcluster-cli-version"].status, "FAIL"
        )
        _, on_cutoff = preflight.run_namespace_sandbox_profile(
            self.data, runner=runner_038, today=date(2026, 11, 24)
        )
        self.assertEqual({o.id: o for o in on_cutoff}["sandbox-vcluster-cli-version"].status, "PASS")

    def test_namespace_sandbox_invalid_or_empty_namespace_rejected(self) -> None:
        for bad_ns in ("", "../escape", "INVALID_NS"):
            with self.subTest(namespace=bad_ns):
                runner, _ = make_mock_sandbox_runner(namespace=bad_ns)
                ns, outcomes = preflight.run_namespace_sandbox_profile(
                    self.data, runner=runner, today=date(2026, 11, 23)
                )
                self.assertIsNone(ns)
                self.assertEqual(len(outcomes), 1)
                self.assertEqual(outcomes[0].status, "FAIL")

    # --- Runtime read-only guard and quantity parser tests ---

    def test_runtime_readonly_argv_guard_blocks_mutating_and_impersonation_commands(self) -> None:
        mutating_argvs = [
            ["kubectl", "delete", "pod", "demo"],
            ["kubectl", "apply", "-f", "manifest.yaml"],
            ["kubectl", "--as", "get", "delete", "ns", "demo"],
            ["kubectl", "--as=system:admin", "get", "pods"],
            ["kubectl", "auth", "reconcile", "-f", "rbac.yaml"],
            ["kubectl", "config", "set-context", "--current"],
            ["helm", "install", "demo", "chart"],
            ["helm", "--kubeconfig", "version", "install", "demo", "chart"],
            ["vcluster", "create", "demo", "-n", "slot"],
            ["vcluster", "delete", "demo", "-n", "slot"],
            ["rm", "-rf", "/tmp/demo"],
        ]
        for bad_argv in mutating_argvs:
            with self.subTest(argv=bad_argv):
                with self.assertRaises(preflight.ReadOnlyViolationError):
                    preflight.assert_readonly_argv(bad_argv)

    def test_k8s_quantity_parsers(self) -> None:
        self.assertEqual(preflight.parse_k8s_cpu_millicores("8"), 8000)
        self.assertEqual(preflight.parse_k8s_cpu_millicores("500m"), 500)
        self.assertEqual(preflight.parse_k8s_cpu_millicores("0.5"), 500)
        self.assertEqual(preflight.parse_k8s_bytes("8Gi"), 8 * 1024**3)
        self.assertEqual(preflight.parse_k8s_bytes("8192Mi"), 8 * 1024**3)
        self.assertEqual(preflight.parse_k8s_bytes("200Gi"), 200 * 1024**3)
        self.assertEqual(preflight.parse_k8s_count("0"), 0)
        self.assertEqual(preflight.parse_k8s_count("100"), 100)
        with self.assertRaises(ValueError):
            preflight.parse_k8s_bytes("-5Gi")
        with self.assertRaises(ValueError):
            preflight.parse_k8s_cpu_millicores("not-a-quantity")

    # --- Planted-fault catalog tests ---

    def test_planted_fault_invalid_schema_extra_property_rejected(self) -> None:
        broken = copy.deepcopy(self.data)
        broken["checks"][0]["unexpectedField"] = "boom"
        errors = preflight.validate_preflight_dataset(broken, self.schema)
        self.assertTrue(any("Additional properties are not allowed" in e for e in errors), errors)

    def test_planted_fault_invalid_schema_bad_category_and_readonly_false_rejected(self) -> None:
        broken = copy.deepcopy(self.data)
        broken["checks"][0]["category"] = "nonexistent-category"
        broken["checks"][0]["probe"]["readOnly"] = False
        errors = preflight.validate_preflight_dataset(broken, self.schema)
        self.assertTrue(any("nonexistent-category" in e for e in errors), errors)
        self.assertTrue(any("readOnly" in e for e in errors), errors)

    def test_planted_fault_missing_unverified_flag_on_u_fact_rejected(self) -> None:
        broken = copy.deepcopy(self.data)
        broken["checks"][0].pop("unverified", None)
        errors = preflight.validate_preflight_dataset(broken, self.schema)
        self.assertTrue(any("without unverified: true" in e for e in errors), errors)

    def test_planted_fault_missing_required_requirement_id_rejected(self) -> None:
        broken = copy.deepcopy(self.data)
        for check in broken["checks"]:
            check["requirements"] = [r for r in check["requirements"] if r != "U23"]
        errors = preflight.validate_preflight_dataset(broken, self.schema)
        self.assertTrue(any("U23" in e and "missing required" in e for e in errors), errors)

    def test_planted_fault_duplicate_check_id_rejected(self) -> None:
        broken = copy.deepcopy(self.data)
        dup = copy.deepcopy(broken["checks"][0])
        broken["checks"].append(dup)
        errors = preflight.validate_preflight_dataset(broken, self.schema)
        self.assertTrue(any("duplicate check id" in e for e in errors), errors)

    def test_planted_fault_mutating_verb_rejected(self) -> None:
        for bad_verb in ("apply", "delete", "patch", "create"):
            with self.subTest(verb=bad_verb):
                broken = copy.deepcopy(self.data)
                broken["checks"][0]["probe"]["verb"] = bad_verb
                errors = preflight.validate_preflight_dataset(broken, self.schema)
                self.assertTrue(
                    any("schema error" in e and "verb" in e for e in errors),
                    f"schema failed to reject verb {bad_verb}: {errors}",
                )
                self.assertTrue(
                    any("mutating or unknown verb" in e for e in errors),
                    f"semantic validator failed to reject verb {bad_verb}: {errors}",
                )

    def test_planted_fault_mutating_or_secret_command_with_get_verb_rejected(self) -> None:
        sneaky_commands = [
            "kubectl -n kube-system delete pod target-pod",
            "kubectl --as get delete ns target-ns",
            "kubectl --as=system:admin get pods",
            "kubectl apply -f manifest.yaml",
            "kubectl auth reconcile -f rbac.yaml",
            "helm install demo chart",
            "vcluster create sneaky -n slot",
            "vcluster delete sneaky -n slot",
            "curl -fsS -X POST https://example.org/mutate",
            "curl -fsS -XPOST https://example.org/mutate",
            "curl -fsSXPOST https://example.org/mutate",
            "curl -fsSX DELETE https://example.org/mutate",
            "curl -fsSd 'x=1' https://example.org/mutate",
            "curl -fsS --data 'x=1' https://example.org/mutate",
            "curl -fsS --data-ascii 'x=1' https://example.org/mutate",
            "curl -fsS --json '{}' https://example.org/mutate",
            "curl -fsS -K /tmp/req.cfg https://example.org/mutate",
            "curl -fsS --config /tmp/req.cfg https://example.org/mutate",
            "curl -fsS -k https://example.org/insecure",
            "aws ec2 create-snapshot --volume-id vol-01234567",
            "aws --region eu-central-1 ec2 create-snapshot --volume-id vol-01234567",
            "aws secretsmanager get-secret-value --secret-id prod/db",
            "aws ssm get-parameter --name /prod/key --with-decryption",
            "aws ecr get-login-password --region eu-central-1",
            "kubectl get nodes > output.txt",
        ]
        for bad_cmd in sneaky_commands:
            with self.subTest(command=bad_cmd):
                broken = copy.deepcopy(self.data)
                broken["checks"][0]["probe"]["verb"] = "get"
                broken["checks"][0]["probe"]["command"] = bad_cmd
                broken["checks"][0]["probe"]["parameters"] = []
                schema_errors = list(Draft202012Validator(self.schema).iter_errors(broken))
                self.assertTrue(schema_errors, f"JSON Schema failed to reject: {bad_cmd}")
                cmd_errors = preflight.validate_readonly_command(bad_cmd)
                self.assertTrue(cmd_errors, f"command validator failed to reject: {bad_cmd}")

    def test_planted_fault_placeholder_mismatch_rejected(self) -> None:
        broken = copy.deepcopy(self.data)
        broken["checks"][0]["probe"]["command"] = "kubectl get node {{node.name}}"
        broken["checks"][0]["probe"]["parameters"] = []
        errors = preflight.validate_preflight_dataset(broken, self.schema)
        self.assertTrue(any("placeholders" in e for e in errors), errors)

    def test_planted_fault_doc_parity_drift_rejected(self) -> None:
        drifted_doc = self.doc_text.replace("`k8s-pod-security-admission`", "`wrong-check-id`")
        errors = preflight.validate_doc_parity(drifted_doc, self.data)
        self.assertTrue(any("traceability mismatch for U7" in e for e in errors), errors)

    def test_planted_fault_hygiene_violations_rejected(self) -> None:
        samples = [
            ("aws-account-id", "account " + "123456" + "789012"),
            ("home-path", "/" + "Users" + "/alice/repo"),
            ("ipv4-address", "host " + "10." + "20.30.40"),
            ("legacy-cell-name", "cluster " + "bau" + "-eu-" + "central-1-01"),
            ("hardcoded-installation-name", "tenant " + "nord" + "werk"),
            ("legacy-domain", "label " + "fabrik." + "example.org/stream"),
            ("ai-attribution", "Co-Authored-" + "By: Model"),
        ]
        for expected_rule, text in samples:
            with self.subTest(rule=expected_rule):
                findings = check_hygiene(text, "synthetic")
                self.assertTrue(
                    any(expected_rule in f for f in findings),
                    f"hygiene checker missed {expected_rule}: {findings}",
                )


if __name__ == "__main__":
    unittest.main()
