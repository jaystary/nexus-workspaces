#!/usr/bin/env python3
# Feature: WS1d, WS-UX-3a
"""Strict recursive parity and PodSecurity restricted:latest tests between charts/installation ApplicationSet and charts/vcluster-values."""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any
import unittest

import jsonschema
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
VCLUSTER_VALUES_CHART = REPO_ROOT / "charts" / "vcluster-values"
FIXTURES_DIR = REPO_ROOT / "fixtures"
SCHEMAS_DIR = REPO_ROOT / "charts" / "tests" / "schemas"
VCLUSTER_VALUES_SCHEMA_PATH = SCHEMAS_DIR / "vcluster-v0.38.0-values.schema.json"

TEST_INSTALL_PATH = REPO_ROOT / "charts" / "tests" / "test_installation_argocd.py"
TEST_BOUNDARY_PATH = REPO_ROOT / "charts" / "tests" / "test_boundary.py"
TEST_BOUNDARY_COMPLETE_PATH = REPO_ROOT / "charts" / "tests" / "test_boundary_complete.py"
TEST_SUPPLY_CHAIN_PATH = REPO_ROOT / "charts" / "tests" / "test_supply_chain.py"


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


INSTALL = _load_module("nexus_parity_install", TEST_INSTALL_PATH)
BOUNDARY = _load_module("nexus_parity_boundary", TEST_BOUNDARY_PATH)
BOUNDARY_COMPLETE = _load_module("nexus_parity_boundary_complete", TEST_BOUNDARY_COMPLETE_PATH)
SUPPLY_CHAIN = _load_module("nexus_parity_supply_chain", TEST_SUPPLY_CHAIN_PATH)


def diff_recursive(left: Any, right: Any, path: str = "") -> list[str]:
    """Returns a deterministic list of human-readable differences between two YAML/JSON structures."""
    diffs: list[str] = []
    if type(left) is not type(right):
        diffs.append(f"{path or '<root>'}: type/value mismatch: appset={left!r} != vcluster-values={right!r}")
        return diffs
    if isinstance(left, dict):
        for key in sorted(set(left.keys()) | set(right.keys())):
            sub = f"{path}.{key}" if path else str(key)
            if key not in left:
                diffs.append(f"{sub}: missing in ApplicationSet (vcluster-values={right[key]!r})")
            elif key not in right:
                diffs.append(f"{sub}: extra in ApplicationSet (appset={left[key]!r})")
            else:
                diffs.extend(diff_recursive(left[key], right[key], sub))
    elif isinstance(left, list):
        if len(left) != len(right):
            diffs.append(f"{path}: list length mismatch ({len(left)} != {len(right)}): appset={left!r} vs vcluster-values={right!r}")
        else:
            for idx, (l_item, r_item) in enumerate(zip(left, right)):
                diffs.extend(diff_recursive(l_item, r_item, f"{path}[{idx}]"))
    elif left != right:
        diffs.append(f"{path}: value mismatch: appset={left!r} != vcluster-values={right!r}")
    return diffs


RESTRICTED_VOLUME_TYPES: frozenset[str] = frozenset(
    {
        "configMap",
        "csi",
        "downwardAPI",
        "emptyDir",
        "ephemeral",
        "persistentVolumeClaim",
        "projected",
        "secret",
    }
)


def audit_pod_spec_restricted_pss(pod_spec: dict[str, Any], *, label: str) -> list[str]:
    """Audits a rendered Kubernetes PodSpec against Kubernetes PodSecurity `restricted:latest`."""
    violations: list[str] = []
    for host_ns_field in ("hostNetwork", "hostPID", "hostIPC"):
        if pod_spec.get(host_ns_field) is True:
            violations.append(f"{label}: {host_ns_field} must not be true under restricted PSS")
    for vol in pod_spec.get("volumes") or []:
        vol_types = [k for k in vol.keys() if k != "name"]
        disallowed_vols = [vt for vt in vol_types if vt not in RESTRICTED_VOLUME_TYPES]
        if disallowed_vols:
            violations.append(
                f"{label}: volume {vol.get('name', '<unnamed>')!r} uses disallowed restricted volume type(s) {disallowed_vols!r}"
            )

    pod_sc = pod_spec.get("securityContext") or {}
    pod_non_root = pod_sc.get("runAsNonRoot")
    pod_uid = pod_sc.get("runAsUser")
    pod_seccomp = (pod_sc.get("seccompProfile") or {}).get("type")

    if pod_uid == 0:
        violations.append(f"{label}: pod securityContext must not set runAsUser=0")
    if pod_seccomp not in ("RuntimeDefault", "Localhost"):
        violations.append(f"{label}: pod securityContext.seccompProfile.type must be RuntimeDefault/Localhost, got {pod_seccomp!r}")

    all_containers = [
        ("initContainer", c) for c in (pod_spec.get("initContainers") or [])
    ] + [
        ("container", c) for c in (pod_spec.get("containers") or [])
    ]
    if not all_containers:
        violations.append(f"{label}: pod spec has no containers")

    for kind, container in all_containers:
        cname = container.get("name", "<unnamed>")
        csc = container.get("securityContext") or {}
        if csc.get("allowPrivilegeEscalation") is not False:
            violations.append(f"{label} {kind} {cname!r}: allowPrivilegeEscalation must be false, got {csc.get('allowPrivilegeEscalation')!r}")
        if csc.get("privileged") is True:
            violations.append(f"{label} {kind} {cname!r}: privileged must not be true")
        eff_non_root = csc.get("runAsNonRoot") if "runAsNonRoot" in csc else pod_non_root
        if eff_non_root is not True:
            violations.append(f"{label} {kind} {cname!r}: runAsNonRoot must be true (effective={eff_non_root!r})")
        eff_uid = csc.get("runAsUser") if "runAsUser" in csc else pod_uid
        if eff_uid == 0:
            violations.append(f"{label} {kind} {cname!r}: must not set runAsUser=0")
        caps = csc.get("capabilities") or {}
        dropped = caps.get("drop") or []
        if "ALL" not in dropped:
            violations.append(f"{label} {kind} {cname!r}: capabilities.drop must include 'ALL', got {dropped!r}")
        added = caps.get("add") or []
        disallowed_adds = [cap for cap in added if cap != "NET_BIND_SERVICE"]
        if disallowed_adds:
            violations.append(f"{label} {kind} {cname!r}: disallowed capabilities.add {disallowed_adds!r}")
        eff_seccomp = (csc.get("seccompProfile") or {}).get("type") or pod_seccomp
        if eff_seccomp not in ("RuntimeDefault", "Localhost"):
            violations.append(f"{label} {kind} {cname!r}: seccompProfile.type must be RuntimeDefault/Localhost, got {eff_seccomp!r}")

    return violations


def _effective_pod_resources(pod_spec: dict[str, Any]) -> tuple[dict[str, int], dict[str, int]]:
    """Computes effective Kubernetes pod requests and limits: max(sum(containers), max(initContainers))."""
    def _parse(res_key: str, raw: str) -> int:
        if res_key == "cpu":
            return BOUNDARY_COMPLETE._parse_cpu_milli(raw)
        return BOUNDARY._parse_byte_quantity(raw)

    eff_req: dict[str, int] = {}
    eff_lim: dict[str, int] = {}
    for res_key in ("cpu", "memory", "ephemeral-storage"):
        c_req = sum(_parse(res_key, str((c.get("resources") or {}).get("requests", {})[res_key])) for c in (pod_spec.get("containers") or []))
        c_lim = sum(_parse(res_key, str((c.get("resources") or {}).get("limits", {})[res_key])) for c in (pod_spec.get("containers") or []))
        ic_req = max(
            (_parse(res_key, str((c.get("resources") or {}).get("requests", {})[res_key])) for c in (pod_spec.get("initContainers") or [])),
            default=0,
        )
        ic_lim = max(
            (_parse(res_key, str((c.get("resources") or {}).get("limits", {})[res_key])) for c in (pod_spec.get("initContainers") or [])),
            default=0,
        )
        eff_req[res_key] = max(c_req, ic_req)
        eff_lim[res_key] = max(c_lim, ic_lim)
    return eff_req, eff_lim


def render_vcluster_values_from_dicts(inst_doc: dict[str, Any], stream_doc: dict[str, Any]) -> dict[str, Any]:
    stream_name = stream_doc["stream"]["name"]
    with tempfile.TemporaryDirectory(prefix="ws-vc-parity-") as tmp:
        tmp_dir = Path(tmp)
        inst_p = tmp_dir / "installation.yaml"
        stream_p = tmp_dir / "stream.yaml"
        inst_p.write_text(yaml.safe_dump(inst_doc, sort_keys=False), encoding="utf-8")
        stream_p.write_text(yaml.safe_dump(stream_doc, sort_keys=False), encoding="utf-8")
        _, parsed = BOUNDARY.render_vcluster_values([inst_p, stream_p], release_name=f"vc-{stream_name}")
        return parsed


def render_appset_from_inst_dict(inst_doc: dict[str, Any], release_name: str = "parity-inst") -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="ws-appset-parity-") as tmp:
        inst_p = Path(tmp) / "installation.yaml"
        inst_p.write_text(yaml.safe_dump(inst_doc, sort_keys=False), encoding="utf-8")
        manifests = INSTALL.render_chart(inst_p, release_name=release_name)
        return INSTALL.extract_manifest_by_kind(manifests, "ApplicationSet")


class ApplicationSetVClusterParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("helm") is None:
            raise RuntimeError("helm CLI is required for ApplicationSet parity tests")
        cls.app_validator = INSTALL.load_argocd_validator("argocd-application-v1alpha1.openapi.json")
        vcluster_schema = json.loads(VCLUSTER_VALUES_SCHEMA_PATH.read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator.check_schema(vcluster_schema)
        cls.vcluster_values_validator = jsonschema.Draft202012Validator(vcluster_schema)
        cls.pins = SUPPLY_CHAIN.load_ring_defaults()
        cls.compliance = cls.pins["ossCompliance"]

    def _assert_exact_parity(
        self,
        *,
        case_label: str,
        appset: dict[str, Any],
        inst_doc: dict[str, Any],
        stream_doc: dict[str, Any],
        stream_filename: str,
        short_repos: dict[str, str] | None = None,
        run_boundary_audit: bool = True,
    ) -> dict[str, Any]:
        app = INSTALL.render_generated_application(appset, inst_doc, stream_doc, stream_filename)
        app_errors = list(self.app_validator.iter_errors(app))
        self.assertEqual(app_errors, [], f"{case_label}: Application CRD errors: {[e.message for e in app_errors]}")

        appset_vc = app["spec"]["sources"][0]["helm"]["valuesObject"]
        chart_vc = render_vcluster_values_from_dicts(inst_doc, stream_doc)

        diffs = diff_recursive(appset_vc, chart_vc)
        self.assertEqual(
            diffs,
            [],
            f"{case_label}: ApplicationSet valuesObject diverged from charts/vcluster-values:\n" + "\n".join(diffs),
        )
        self.assertEqual(appset_vc, chart_vc)

        schema_errors = list(self.vcluster_values_validator.iter_errors(appset_vc))
        self.assertEqual(
            schema_errors,
            [],
            f"{case_label}: vCluster v0.38.0 values.schema.json errors: {[e.message for e in schema_errors]}",
        )

        if run_boundary_audit:
            boundary_violations = BOUNDARY.audit_rendered_vcluster_values(
                appset_vc,
                inst_doc["installation"],
                stream_doc["stream"],
                self.compliance,
                allowed_short_mirror_repos=short_repos,
            )
            self.assertEqual(boundary_violations, [], f"{case_label}: vcluster-values audit failed: {boundary_violations}")

            if short_repos is None:
                complete_violations = BOUNDARY_COMPLETE.audit_complete_vcluster_values(
                    appset_vc,
                    inst_doc["installation"],
                    stream_doc["stream"],
                    vcluster_values_validator=self.vcluster_values_validator,
                    compliance=self.compliance,
                )
                self.assertEqual(
                    complete_violations,
                    [],
                    f"{case_label}: complete vcluster-values audit failed: {complete_violations}",
                )

        return appset_vc

    def test_exact_parity_across_all_fixtures_combinations_and_optional_fields(self) -> None:
        suedlicht_short_repos = {
            "vcluster": "library/vcluster-oss",
            "kubernetes": "library/kubernetes",
        }
        fixture_sets = (
            ("nordwerk", FIXTURES_DIR / "nordwerk" / "installation.yaml", FIXTURES_DIR / "nordwerk" / "streams", None),
            (
                "nordwerk-zentrale-swap",
                FIXTURES_DIR / "nordwerk" / "zentrale-swap" / "installation.yaml",
                FIXTURES_DIR / "nordwerk" / "streams",
                None,
            ),
            ("suedlicht", FIXTURES_DIR / "suedlicht" / "installation.yaml", FIXTURES_DIR / "suedlicht" / "streams", suedlicht_short_repos),
            ("standalone", FIXTURES_DIR / "standalone" / "installation.yaml", FIXTURES_DIR / "standalone" / "streams", None),
            ("private-ca", FIXTURES_DIR / "private-ca" / "installation.yaml", FIXTURES_DIR / "private-ca" / "streams", None),
        )

        # 1. Every fixture installation x every fixture stream.
        for env_label, inst_path, streams_dir, short_repos in fixture_sets:
            inst_doc = yaml.safe_load(inst_path.read_text(encoding="utf-8"))
            manifests = INSTALL.render_chart(inst_path, release_name=f"par-{env_label}")
            appset = INSTALL.extract_manifest_by_kind(manifests, "ApplicationSet")
            for stream_path in sorted(streams_dir.glob("*.yaml")):
                stream_doc = yaml.safe_load(stream_path.read_text(encoding="utf-8"))
                with self.subTest(case=f"{env_label}/{stream_path.stem}"):
                    self._assert_exact_parity(
                        case_label=f"{env_label}/{stream_path.stem}",
                        appset=appset,
                        inst_doc=inst_doc,
                        stream_doc=stream_doc,
                        stream_filename=stream_path.name,
                        short_repos=short_repos,
                    )

        # 2. Explicit matrix over pool/runtime/lifecycle/usesKernel/offers/reaches + optional installation blocks.
        nw_inst = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        sa_inst = yaml.safe_load((FIXTURES_DIR / "standalone" / "installation.yaml").read_text(encoding="utf-8"))
        nw_base_stream = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8"))
        sa_base_stream = yaml.safe_load((FIXTURES_DIR / "standalone" / "streams" / "atelier.yaml").read_text(encoding="utf-8"))

        nw_appset = render_appset_from_inst_dict(nw_inst, "par-nw-matrix")

        matrix_cases = (
            ("shared-default-active-kernel", "shared", "default", "active", True, True),
            ("shared-default-active-nokernel", "shared", "default", "active", False, False),
            ("own-default-active-nokernel", "own", "default", "active", False, True),
            ("own-sandboxed-active-kernel", "own", "sandboxed", "active", True, False),
            ("shared-default-sleeping-kernel", "shared", "default", "sleeping", True, False),
            ("own-sandboxed-draining-nokernel", "own", "sandboxed", "draining", False, True),
            ("own-default-detached-kernel", "own", "default", "detached", True, False),
        )
        for label, pool, runtime, lifecycle, uses_kernel, keep_offers_reaches in matrix_cases:
            s_doc = copy.deepcopy(nw_base_stream)
            s_doc["stream"]["pool"] = pool
            s_doc["stream"]["runtime"] = runtime
            s_doc["stream"]["lifecycle"] = lifecycle
            s_doc["stream"]["usesKernel"] = uses_kernel
            if not keep_offers_reaches:
                s_doc["stream"]["offers"] = []
                s_doc["stream"]["reaches"] = []
            with self.subTest(matrix=label):
                self._assert_exact_parity(
                    case_label=f"matrix/{label}",
                    appset=nw_appset,
                    inst_doc=nw_inst,
                    stream_doc=s_doc,
                    stream_filename="lagerplanung.yaml",
                )

        # 3. With pools.controlPlane.tolerations + pools.own.sandboxedInstanceFamilies + sandboxedNestedVirtualization
        #    across BOTH kernel-integrated (nordwerk) and standalone installations.
        sample_tolerations = [
            {"key": "fabrik.example.org/pool", "operator": "Equal", "value": "steuerung", "effect": "NoSchedule"},
            {"key": "node-role.kubernetes.io/control-plane", "operator": "Exists", "effect": "PreferNoSchedule"},
        ]
        for label, base_inst, base_stream, fname in (
            ("nordwerk-cp-tol-and-nv", nw_inst, nw_base_stream, "lagerplanung.yaml"),
            ("standalone-cp-tol-and-nv", sa_inst, sa_base_stream, "atelier.yaml"),
        ):
            mut_inst = copy.deepcopy(base_inst)
            mut_inst["installation"]["pools"]["controlPlane"]["tolerations"] = copy.deepcopy(sample_tolerations)
            mut_inst["installation"]["pools"]["own"]["sandboxedInstanceFamilies"] = ["m7i", "c7i"]
            mut_inst["installation"]["pools"]["own"]["sandboxedNestedVirtualization"] = True
            mut_appset = render_appset_from_inst_dict(mut_inst, f"par-{label}")
            for pool, runtime, lifecycle in (("shared", "default", "active"), ("own", "sandboxed", "sleeping")):
                mut_stream = copy.deepcopy(base_stream)
                mut_stream["stream"]["pool"] = pool
                mut_stream["stream"]["runtime"] = runtime
                mut_stream["stream"]["lifecycle"] = lifecycle
                with self.subTest(variant=f"{label}/{pool}-{runtime}-{lifecycle}"):
                    self._assert_exact_parity(
                        case_label=f"{label}/{pool}-{runtime}-{lifecycle}",
                        appset=mut_appset,
                        inst_doc=mut_inst,
                        stream_doc=mut_stream,
                        stream_filename=fname,
                    )

        # 4. With rings[ring].images.rewriteHosts omitted vs empty vs explicit null, plus float stream.ring parity.
        for rw_case, rw_action, is_schema_valid in (
            ("omitted", "pop", True),
            ("empty-string", "empty", False),
            ("explicit-null", "none", False),
        ):
            mut_inst = copy.deepcopy(nw_inst)
            if rw_action == "pop":
                mut_inst["installation"]["rings"]["1"]["images"].pop("rewriteHosts", None)
            elif rw_action == "empty":
                mut_inst["installation"]["rings"]["1"]["images"]["rewriteHosts"] = ""
            else:
                mut_inst["installation"]["rings"]["1"]["images"]["rewriteHosts"] = None
            mut_appset = render_appset_from_inst_dict(mut_inst, f"par-rw-{rw_case}")
            with self.subTest(rewriteHosts=rw_case):
                vc_vals = self._assert_exact_parity(
                    case_label=f"rewriteHosts-{rw_case}",
                    appset=mut_appset,
                    inst_doc=mut_inst,
                    stream_doc=nw_base_stream,
                    stream_filename="lagerplanung.yaml",
                    run_boundary_audit=is_schema_valid,
                )
                self.assertEqual(vc_vals["sync"]["toHost"]["pods"]["rewriteHosts"], {"enabled": False})

        # 5. Declared applications (SPEC.md section 5.9): one toHost entry `app-<service>` per application
        #    after the offers, with and without offers, in the ApplicationSet exactly as in the chart.
        apps = [
            {"namespace": "lager", "service": "lager-ui", "port": 8081, "path": "/"},
            {"namespace": "lager", "service": "lager-bff", "port": 8082, "path": "/api/"},
        ]
        for label, keep_offers in (("apps-with-offers", True), ("apps-only", False)):
            apps_stream = copy.deepcopy(nw_base_stream)
            apps_stream["stream"]["applications"] = copy.deepcopy(apps)
            apps_stream["stream"]["applicationRoles"] = ["planung"]
            if not keep_offers:
                apps_stream["stream"]["offers"] = []
            with self.subTest(applications=label):
                vc_vals = self._assert_exact_parity(
                    case_label=label,
                    appset=nw_appset,
                    inst_doc=nw_inst,
                    stream_doc=apps_stream,
                    stream_filename="lagerplanung.yaml",
                    run_boundary_audit=False,
                )
                self.assertEqual(
                    vc_vals["networking"]["replicateServices"]["toHost"][-2:],
                    [
                        {"from": "lager/lager-ui", "to": "app-lager-ui"},
                        {"from": "lager/lager-bff", "to": "app-lager-bff"},
                    ],
                )

        with self.subTest(ring="float-1.0"):
            float_stream = copy.deepcopy(nw_base_stream)
            float_stream["stream"]["ring"] = 1.0
            self._assert_exact_parity(
                case_label="float-ring-1.0",
                appset=nw_appset,
                inst_doc=nw_inst,
                stream_doc=float_stream,
                stream_filename="lagerplanung.yaml",
                run_boundary_audit=False,
            )

    def test_applicationset_rendered_vcluster_manifests_satisfy_restricted_pss_and_quota(self) -> None:
        nw_inst_path = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        nw_inst_doc = yaml.safe_load(nw_inst_path.read_text(encoding="utf-8"))
        sa_inst_path = FIXTURES_DIR / "standalone" / "installation.yaml"
        sa_inst_doc = yaml.safe_load(sa_inst_path.read_text(encoding="utf-8"))

        # Always verify control-plane-quota (small: 500m / 1Gi / 4 pods) and LimitRange (Pod max 2Gi ephemeral-storage)
        # headroom for ApplicationSet's vCluster values alongside boundary CoreDNS + scheduled & PreSync snapshot pods.
        versand_small = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml").read_text(encoding="utf-8"))
        versand_small["stream"]["size"] = "small"
        nw_appset = render_appset_from_inst_dict(nw_inst_doc, "par-quota-inst")
        versand_app = INSTALL.render_generated_application(nw_appset, nw_inst_doc, versand_small, "versand.yaml")
        versand_vc = versand_app["spec"]["sources"][0]["helm"]["valuesObject"]
        versand_bd_vals = versand_app["spec"]["sources"][1]["helm"]["valuesObject"]
        with tempfile.TemporaryDirectory(prefix="ws-quota-check-") as qtmp:
            bd_vf = Path(qtmp) / "bd.yaml"
            bd_vf.write_text(yaml.safe_dump(versand_bd_vals, sort_keys=False), encoding="utf-8")
            _, bd_docs = BOUNDARY.render_boundary([bd_vf], release_name="boundary-versand")

        cp_quota = next(d for d in bd_docs if d["kind"] == "ResourceQuota" and d["metadata"]["name"] == "control-plane-quota")
        limit_range = next(d for d in bd_docs if d["kind"] == "LimitRange")
        pod_max_ephem = BOUNDARY._parse_byte_quantity(
            next(item["max"]["ephemeral-storage"] for item in limit_range["spec"]["limits"] if item["type"] == "Pod")
        )
        coredns_spec = next(d for d in bd_docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "coredns")["spec"]["template"]["spec"]
        cron_spec = next(d for d in bd_docs if d["kind"] == "CronJob")["spec"]["jobTemplate"]["spec"]["template"]["spec"]
        presync_spec = next(d for d in bd_docs if d["kind"] == "Job")["spec"]["template"]["spec"]

        # Verify boundary pods themselves satisfy restricted:latest.
        for bd_label, bd_spec in (
            ("boundary/coredns", coredns_spec),
            ("boundary/snapshot-cronjob", cron_spec),
            ("boundary/snapshot-presync", presync_spec),
        ):
            self.assertEqual(audit_pod_spec_restricted_pss(bd_spec, label=bd_label), [])

        def _assert_cp_quota_and_limitrange(vc_pod_spec: dict[str, Any], tag: str) -> None:
            for c in [*(vc_pod_spec.get("initContainers") or []), *(vc_pod_spec.get("containers") or [])]:
                res = c.get("resources") or {}
                for section in ("requests", "limits"):
                    for rk in ("cpu", "memory", "ephemeral-storage"):
                        self.assertIn(rk, res.get(section) or {}, f"{tag}: {c.get('name')} missing resources.{section}.{rk}")
            all_cp_specs = [vc_pod_spec, coredns_spec, cron_spec, presync_spec]
            hard = cp_quota["spec"]["hard"]
            self.assertLessEqual(len(all_cp_specs), int(hard["pods"]), f"{tag}: exceeds control-plane-quota pods cap")
            totals_req = {"cpu": 0, "memory": 0}
            totals_lim = {"cpu": 0, "memory": 0}
            for spec in all_cp_specs:
                req, lim = _effective_pod_resources(spec)
                totals_req["cpu"] += req["cpu"]
                totals_req["memory"] += req["memory"]
                totals_lim["cpu"] += lim["cpu"]
                totals_lim["memory"] += lim["memory"]
                self.assertLessEqual(lim["ephemeral-storage"], pod_max_ephem, f"{tag}: pod exceeds LimitRange ephemeral-storage")
            self.assertLessEqual(totals_req["cpu"], BOUNDARY_COMPLETE._parse_cpu_milli(str(hard["requests.cpu"])))
            self.assertLessEqual(totals_lim["cpu"], BOUNDARY_COMPLETE._parse_cpu_milli(str(hard["limits.cpu"])))
            self.assertLessEqual(totals_req["memory"], BOUNDARY._parse_byte_quantity(str(hard["requests.memory"])))
            self.assertLessEqual(totals_lim["memory"], BOUNDARY._parse_byte_quantity(str(hard["limits.memory"])))

        # Offline pod-spec check from ApplicationSet valuesObject (runs unconditionally even without archive).
        offline_vc_pod_spec = {
            "securityContext": versand_vc["controlPlane"]["statefulSet"]["security"]["podSecurityContext"],
            "initContainers": [
                {
                    "name": "kubernetes",
                    "securityContext": versand_vc["controlPlane"]["distro"]["k8s"]["securityContext"],
                    "resources": versand_vc["controlPlane"]["distro"]["k8s"]["resources"],
                }
            ],
            "containers": [
                {
                    "name": "syncer",
                    "securityContext": versand_vc["controlPlane"]["statefulSet"]["security"]["containerSecurityContext"],
                    "resources": versand_vc["controlPlane"]["statefulSet"]["resources"],
                }
            ],
        }
        self.assertEqual(audit_pod_spec_restricted_pss(offline_vc_pod_spec, label="offline-appset-vc"), [])
        _assert_cp_quota_and_limitrange(offline_vc_pod_spec, "offline-appset-vc")

        with tempfile.TemporaryDirectory(prefix="ws-vcluster-archive-") as tmp_dir:
            archive = BOUNDARY_COMPLETE._resolve_verified_vcluster_archive(self.pins, Path(tmp_dir))
            if archive is None:
                return

            cases = (
                ("nordwerk-active", nw_inst_doc, FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml"),
                ("standalone-active", sa_inst_doc, FIXTURES_DIR / "standalone" / "streams" / "atelier.yaml"),
            )
            for label, inst_doc, stream_path in cases:
                stream_doc = yaml.safe_load(stream_path.read_text(encoding="utf-8"))
                stream_name = stream_doc["stream"]["name"]
                release = f"vc-{stream_name}"
                ns = f"stream-{stream_name}"
                appset = render_appset_from_inst_dict(inst_doc, f"par-pss-{label}")
                app = INSTALL.render_generated_application(appset, inst_doc, stream_doc, stream_path.name)
                vc_vals = app["spec"]["sources"][0]["helm"]["valuesObject"]

                with self.subTest(case=label):
                    vals_path = Path(tmp_dir) / f"{label}-values.yaml"
                    vals_path.write_text(yaml.safe_dump(vc_vals, sort_keys=False), encoding="utf-8")
                    proc = subprocess.run(
                        ["helm", "template", release, str(archive), "--namespace", ns, "-f", str(vals_path)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 0, f"vCluster helm template failed:\n{proc.stderr}")
                    docs = [d for d in yaml.safe_load_all(proc.stdout) if d is not None]
                    sts = next(d for d in docs if d.get("kind") == "StatefulSet")
                    pod_spec = sts["spec"]["template"]["spec"]

                    # 1. Both initContainer `kubernetes` and container `syncer` satisfy restricted:latest.
                    pss_violations = audit_pod_spec_restricted_pss(pod_spec, label=f"{label}/StatefulSet")
                    self.assertEqual(pss_violations, [], f"{label}: PodSecurity restricted violations: {pss_violations}")

                    # 2. Rendered StatefulSet pod fits inside small control-plane-quota & LimitRange alongside CoreDNS + snapshots.
                    _assert_cp_quota_and_limitrange(pod_spec, f"{label}/StatefulSet")

                    # 3. ServiceAccount name matches FlowSchema subject `vc-<name>` (not `vc-vc-<name>`).
                    self.assertEqual(pod_spec["serviceAccountName"], release)
                    sa_names = [d["metadata"]["name"] for d in docs if d.get("kind") == "ServiceAccount"]
                    self.assertIn(release, sa_names)

                    # 4. Negative proof: dropping controlPlane.statefulSet.security or distro.k8s.securityContext
                    #    immediately triggers restricted PSS violations on the rendered StatefulSet.
                    for fault_label, drop_fn in (
                        ("drop-statefulSet-security", lambda v: v["controlPlane"]["statefulSet"].pop("security", None)),
                        ("drop-k8s-securityContext", lambda v: v["controlPlane"]["distro"]["k8s"].pop("securityContext", None)),
                    ):
                        mut_vals = copy.deepcopy(vc_vals)
                        drop_fn(mut_vals)
                        bad_path = Path(tmp_dir) / f"{label}-{fault_label}.yaml"
                        bad_path.write_text(yaml.safe_dump(mut_vals, sort_keys=False), encoding="utf-8")
                        bad_proc = subprocess.run(
                            ["helm", "template", release, str(archive), "--namespace", ns, "-f", str(bad_path)],
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(bad_proc.returncode, 0, bad_proc.stderr)
                        bad_docs = [d for d in yaml.safe_load_all(bad_proc.stdout) if d is not None]
                        bad_sts = next(d for d in bad_docs if d.get("kind") == "StatefulSet")
                        bad_violations = audit_pod_spec_restricted_pss(
                            bad_sts["spec"]["template"]["spec"], label=f"{label}/{fault_label}"
                        )
                        self.assertTrue(
                            bad_violations,
                            f"{label}/{fault_label}: removing security block must violate restricted PSS",
                        )

    def test_smallest_size_holds_every_control_plane_pod_with_applications(self) -> None:
        # SPEC.md sections 5.1 and 5.9: on size `small`, the admin Stream's control plane, CoreDNS, both
        # snapshot pods and the applications' login proxy all fit quota 1, which grows by the proxy only.
        inst_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        inst_doc["installation"]["entry"]["appDomain"] = "apps.nordwerk.example.org"
        stream_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml").read_text(encoding="utf-8"))
        self.assertEqual(stream_doc["stream"]["access"], "admin")
        stream_doc["stream"]["size"] = "small"
        stream_doc["stream"]["applications"] = [{"namespace": "versand", "service": "versand-ui", "port": 8081, "path": "/"}]
        stream_doc["stream"]["applicationRoles"] = ["planung"]
        appset = render_appset_from_inst_dict(inst_doc, "par-quota-apps")
        app = INSTALL.render_generated_application(appset, inst_doc, stream_doc, "versand.yaml")
        vc = app["spec"]["sources"][0]["helm"]["valuesObject"]
        bd_vals = app["spec"]["sources"][1]["helm"]["valuesObject"]
        # The one oauth2-proxy pin: the installation chart's connect.proxy.image.
        self.assertRegex(bd_vals["loginProxyImage"], r"/oauth2-proxy/oauth2-proxy:v7\.15\.6@sha256:[0-9a-f]{64}$")
        with tempfile.TemporaryDirectory(prefix="ws-quota-apps-") as qtmp:
            bd_vf = Path(qtmp) / "bd.yaml"
            bd_vf.write_text(yaml.safe_dump(bd_vals, sort_keys=False), encoding="utf-8")
            _, bd_docs = BOUNDARY.render_boundary([bd_vf], release_name="boundary-versand")

        def pod(kind: str, name: str | None = None) -> dict[str, Any]:
            d = next(d for d in bd_docs if d["kind"] == kind and (name is None or d["metadata"]["name"] == name))
            spec = d["spec"]["jobTemplate"]["spec"] if kind == "CronJob" else d["spec"]
            return spec["template"]["spec"]

        vc_pod = {
            "initContainers": [{"resources": vc["controlPlane"]["distro"]["k8s"]["resources"]}],
            "containers": [{"resources": vc["controlPlane"]["statefulSet"]["resources"]}],
        }
        specs = [vc_pod, pod("Deployment", "coredns"), pod("CronJob"), pod("Job"), pod("Deployment", "apps-login")]
        hard = next(d for d in bd_docs if d["kind"] == "ResourceQuota" and d["metadata"]["name"] == "control-plane-quota")["spec"]["hard"]
        small = inst_doc["installation"]["sizes"]["small"]["controlPlane"]
        self.assertEqual(int(hard["pods"]), len(specs))
        self.assertEqual(
            BOUNDARY_COMPLETE._parse_cpu_milli(str(hard["limits.cpu"])),
            BOUNDARY_COMPLETE._parse_cpu_milli(str(small["cpu"])) + 25,
        )
        self.assertEqual(
            BOUNDARY._parse_byte_quantity(str(hard["limits.memory"])),
            BOUNDARY._parse_byte_quantity(str(small["memory"])) + 64 * 1024 * 1024,
        )
        for section, index in (("requests", 0), ("limits", 1)):
            totals = [_effective_pod_resources(s)[index] for s in specs]
            self.assertLessEqual(
                sum(t["cpu"] for t in totals), BOUNDARY_COMPLETE._parse_cpu_milli(str(hard[f"{section}.cpu"])), section
            )
            self.assertLessEqual(
                sum(t["memory"] for t in totals), BOUNDARY._parse_byte_quantity(str(hard[f"{section}.memory"])), section
            )

    def test_planted_drift_and_invalid_enums_fail_closed(self) -> None:
        nw_inst = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        s_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8"))
        appset = render_appset_from_inst_dict(nw_inst, "par-planted")
        app = INSTALL.render_generated_application(appset, nw_inst, s_doc, "lagerplanung.yaml")
        as_vc = app["spec"]["sources"][0]["helm"]["valuesObject"]
        ref_vc = render_vcluster_values_from_dicts(nw_inst, s_doc)
        self.assertEqual(diff_recursive(as_vc, ref_vc), [])

        # Planted drift on any critical key must be reported by diff_recursive.
        drift_cases = (
            ("missing-security", lambda d: d["controlPlane"]["statefulSet"].pop("security")),
            ("missing-k8s-sc", lambda d: d["controlPlane"]["distro"]["k8s"].pop("securityContext")),
            ("oversized-resources", lambda d: d["controlPlane"]["statefulSet"]["resources"]["limits"].update({"cpu": "500m"})),
            ("missing-sa", lambda d: d["controlPlane"]["advanced"].pop("serviceAccount")),
            ("bool-clusterRole", lambda d: d["rbac"]["clusterRole"].update({"enabled": True})),
        )
        for fault_label, mutate in drift_cases:
            with self.subTest(planted_drift=fault_label):
                drifted = copy.deepcopy(as_vc)
                mutate(drifted)
                self.assertTrue(diff_recursive(drifted, ref_vc), f"planted drift {fault_label} was not caught")

        # Fail-closed enum and gateway coordinate validation in ApplicationSet templatePatch.
        for bad_label, mut_inst, mut_stream, expected in (
            ("invalid-lifecycle", nw_inst, {**copy.deepcopy(s_doc), "stream": {**s_doc["stream"], "lifecycle": "paused"}}, "invalid stream.lifecycle"),
            ("invalid-pool", nw_inst, {**copy.deepcopy(s_doc), "stream": {**s_doc["stream"], "pool": "dedicated"}}, "invalid stream.pool"),
            ("invalid-runtime", nw_inst, {**copy.deepcopy(s_doc), "stream": {**s_doc["stream"], "runtime": "firecracker"}}, "invalid stream.runtime"),
            *[
                (
                    f"malformed-entry-gateway-{gw_tag}",
                    {
                        **copy.deepcopy(nw_inst),
                        "installation": {
                            **copy.deepcopy(nw_inst["installation"]),
                            "entry": {**nw_inst["installation"]["entry"], "gateway": bad_gw},
                        },
                    },
                    s_doc,
                    "installation.entry.gateway must be namespace/name",
                )
                for gw_tag, bad_gw in (
                    ("missing-slash", "missing-slash"),
                    ("leading-slash", "/gw"),
                    ("trailing-slash", "ns/"),
                    ("extra-slash", "a/b/c"),
                )
            ],
        ):
            with self.subTest(fail_closed=bad_label):
                with self.assertRaises(RuntimeError) as ctx:
                    INSTALL.render_generated_application(appset, mut_inst, mut_stream, "lagerplanung.yaml")
                self.assertIn(expected, str(ctx.exception))

    def test_push_broker_applicationset_vcluster_values_exact_parity_and_offer_refusal(self) -> None:
        nw_inst = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        s_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8"))
        td = nw_inst["installation"]["core"]["trustDomain"]
        pb_stream = copy.deepcopy(s_doc)
        pb_stream["stream"].update(
            {
                "name": "dokument-leser",
                "runtime": "sandboxed",
                "pool": "own",
                "usesKernel": False,
                "modelTokensPerDay": 0,
                "offers": [],
                "reaches": [],
                "pushBroker": {
                    "zeroEgress": True,
                    "ingressPort": 8443,
                    "allowedCallerNamespace": "adapter-doc-broker",
                    "allowedCallerPodSelector": {"app.kubernetes.io/name": "binding-adapter"},
                    "allowedCallerSpiffeIds": [f"spiffe://{td}/adapter/doc-broker"],
                },
            }
        )
        appset = render_appset_from_inst_dict(nw_inst, "par-push-broker")
        appset_vc = self._assert_exact_parity(
            case_label="nordwerk/push-broker-dokument-leser",
            appset=appset,
            inst_doc=nw_inst,
            stream_doc=pb_stream,
            stream_filename="dokument-leser.yaml",
            run_boundary_audit=False,
        )
        self.assertNotIn("configMaps", appset_vc["sync"]["fromHost"])
        self.assertEqual(appset_vc["networking"]["replicateServices"]["toHost"], [])
        self.assertEqual(
            [r["to"] for r in appset_vc["networking"]["replicateServices"]["fromHost"]],
            ["kube-system/kube-dns"],
        )
        # Push-broker delivers ConfigMap/push-broker-authz natively inside the virtual cluster's
        # `default` namespace via vCluster v0.38.0 `experimental.deploy.vcluster.manifests` while
        # keeping `sync.fromHost.configMaps` omitted (W29 zero cluster-wide host ConfigMap RBAC).
        self.assertEqual(list(self.vcluster_values_validator.iter_errors(appset_vc)), [])
        vc_manifest_str = appset_vc["experimental"]["deploy"]["vcluster"]["manifests"]
        vc_authz_cm = yaml.safe_load(vc_manifest_str)
        self.assertEqual(vc_authz_cm["kind"], "ConfigMap")
        self.assertEqual(vc_authz_cm["metadata"]["name"], "push-broker-authz")
        self.assertEqual(vc_authz_cm["metadata"]["namespace"], "default")
        self.assertEqual(
            json.loads(vc_authz_cm["data"]["allowed-caller-spiffe-ids.json"]),
            [f"spiffe://{td}/adapter/doc-broker"],
        )
        self.assertEqual(
            json.loads(vc_authz_cm["data"]["profile.json"]),
            {
                "allowedCallerNamespace": "adapter-doc-broker",
                "allowedCallerSpiffeIds": [f"spiffe://{td}/adapter/doc-broker"],
                "ingressPort": 8443,
                "zeroEgress": True,
            },
        )

        # explicit `pushBroker: null` MUST fail closed in ApplicationSet templatePatch
        # (where Argo CD Git files generator preserves null keys; Helm CoalesceTables strips null
        # keys before template execution while JSON Schema & workspace-controller reject null).
        bad_null_pb = copy.deepcopy(pb_stream)
        bad_null_pb["stream"]["pushBroker"] = None
        with self.assertRaises(RuntimeError) as ctx_null:
            INSTALL.render_generated_application(appset, nw_inst, bad_null_pb, "dokument-leser.yaml")
        self.assertIn("must be a non-empty mapping", str(ctx_null.exception))

        # malformed/empty/non-map pushBroker and every invalid pushBroker field MUST fail closed
        # across BOTH ApplicationSet templatePatch AND charts/vcluster-values!
        for bad_label, mut, expected_msg in (
            ("offers", lambda d: d["stream"].__setitem__("offers", [{"namespace": "default", "service": "doc", "port": 8443}]), "forbids stream.offers"),
            ("runtime-default", lambda d: d["stream"].__setitem__("runtime", "default"), 'requires stream.runtime == "sandboxed"'),
            ("uses-kernel-true", lambda d: d["stream"].__setitem__("usesKernel", True), "requires stream.usesKernel == false"),
            ("nonzero-tokens", lambda d: d["stream"].__setitem__("modelTokensPerDay", 500), "requires stream.modelTokensPerDay == 0"),
            ("zero-egress-false", lambda d: d["stream"]["pushBroker"].__setitem__("zeroEgress", False), "pushBroker.zeroEgress must be true"),
            ("pushbroker-empty", lambda d: d["stream"].__setitem__("pushBroker", {}), "must be a non-empty mapping"),
            ("pushbroker-string", lambda d: d["stream"].__setitem__("pushBroker", "invalid"), "must be a non-empty mapping"),
            ("pushbroker-list", lambda d: d["stream"].__setitem__("pushBroker", ["invalid"]), "must be a non-empty mapping"),
            ("pushbroker-unknown-key", lambda d: d["stream"]["pushBroker"].__setitem__("extra", 1), "unexpected property"),
            ("bad-port-zero", lambda d: d["stream"]["pushBroker"].__setitem__("ingressPort", 0), "ingressPort must be in 1..65535"),
            ("bad-port-string", lambda d: d["stream"]["pushBroker"].__setitem__("ingressPort", "8443"), "ingressPort must be an integer"),
            ("bad-caller-ns-stream", lambda d: d["stream"]["pushBroker"].__setitem__("allowedCallerNamespace", "stream-evil"), "must not start with stream-"),
            ("bad-selector-cilium", lambda d: d["stream"]["pushBroker"].__setitem__("allowedCallerPodSelector", {"io.cilium.k8s.policy.cluster": "x"}), "forbids reserved Kubernetes/Cilium"),
            ("bad-selector-k8s", lambda d: d["stream"]["pushBroker"].__setitem__("allowedCallerPodSelector", {"io.kubernetes.pod.namespace": "x"}), "forbids reserved Kubernetes/Cilium"),
            ("bad-spiffe-stream-mixedcase", lambda d: d["stream"]["pushBroker"].__setitem__("allowedCallerSpiffeIds", [f"spiffe://{td}/StReAm/evil"]), "must not name a /stream/* identity"),
            ("bad-spiffe-foreign-td", lambda d: d["stream"]["pushBroker"].__setitem__("allowedCallerSpiffeIds", ["spiffe://evil.example.net/adapter/x"]), "must lie under"),
            ("bad-spiffe-duplicate", lambda d: d["stream"]["pushBroker"].__setitem__("allowedCallerSpiffeIds", [f"spiffe://{td}/adapter/a", f"spiffe://{td}/adapter/a"]), "duplicate"),
        ):
            with self.subTest(bad_pb=bad_label):
                bad_pb = copy.deepcopy(pb_stream)
                mut(bad_pb)
                with self.assertRaises(RuntimeError) as ctx_as:
                    INSTALL.render_generated_application(appset, nw_inst, bad_pb, "dokument-leser.yaml")
                self.assertIn(expected_msg, str(ctx_as.exception))
                with self.assertRaises((RuntimeError, AssertionError)) as ctx_vc:
                    render_vcluster_values_from_dicts(nw_inst, bad_pb)
                self.assertIn(expected_msg, str(ctx_vc.exception))

    def test_ux1a_stream_mcp_applicationset_vcluster_values_exact_parity(self) -> None:
        nw_inst = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        nw_inst["installation"]["entry"]["appDomain"] = "apps.nordwerk.example.org"
        s_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8"))
        mcp_stream = copy.deepcopy(s_doc)
        mcp_stream["stream"].update(
            {
                "applicationRoles": ["admin"],
                "applications": [
                    {
                        "namespace": "ui-app",
                        "service": "ui-http",
                        "port": 8080,
                        "path": "/",
                    }
                ],
                "isolatedConfirmationOrigin": True,
                "mcp": {
                    "namespace": "mcp-gw",
                    "service": "mcp-server",
                    "port": 8443,
                    "allowedScopes": ["nexus:mcp:read", "nexus:mcp:draft"],
                },
            }
        )
        appset = render_appset_from_inst_dict(nw_inst, "par-mcp")
        appset_vc = self._assert_exact_parity(
            case_label="nordwerk/mcp-lagerplanung",
            appset=appset,
            inst_doc=nw_inst,
            stream_doc=mcp_stream,
            stream_filename="lagerplanung.yaml",
            run_boundary_audit=False,
        )
        to_host = appset_vc["networking"]["replicateServices"]["toHost"]
        self.assertIn({"from": "ui-app/ui-http", "to": "app-ui-http"}, to_host)
        self.assertIn({"from": "mcp-gw/mcp-server", "to": "app-mcp-server"}, to_host)

        # SF-3: detached lifecycle omits mcp from replicateServices.toHost in BOTH charts with exact parity.
        detached_mcp = copy.deepcopy(mcp_stream)
        detached_mcp["stream"]["lifecycle"] = "detached"
        detached_vc = self._assert_exact_parity(
            case_label="nordwerk/mcp-lagerplanung-detached",
            appset=appset,
            inst_doc=nw_inst,
            stream_doc=detached_mcp,
            stream_filename="lagerplanung.yaml",
            run_boundary_audit=False,
        )
        self.assertNotIn(
            {"from": "mcp-gw/mcp-server", "to": "app-mcp-server"},
            detached_vc["networking"]["replicateServices"]["toHost"],
        )

        # Fail-closed: stream.mcp combined with stream.pushBroker is rejected across BOTH charts.
        td = nw_inst["installation"]["core"]["trustDomain"]
        bad_combo = copy.deepcopy(mcp_stream)
        bad_combo["stream"].update(
            {
                "runtime": "sandboxed",
                "pool": "own",
                "usesKernel": False,
                "modelTokensPerDay": 0,
                "offers": [],
                "reaches": [],
                "pushBroker": {
                    "zeroEgress": True,
                    "ingressPort": 8443,
                    "allowedCallerNamespace": "adapter-doc",
                    "allowedCallerPodSelector": {"app": "a"},
                    "allowedCallerSpiffeIds": [f"spiffe://{td}/adapter/doc"],
                },
            }
        )
        bad_combo["stream"].pop("applications", None)
        bad_combo["stream"].pop("isolatedConfirmationOrigin", None)
        with self.assertRaises(RuntimeError) as ctx_as:
            INSTALL.render_generated_application(appset, nw_inst, bad_combo, "lagerplanung.yaml")
        self.assertIn("mcp", str(ctx_as.exception))
        with self.assertRaises((RuntimeError, AssertionError)) as ctx_vc:
            render_vcluster_values_from_dicts(nw_inst, bad_combo)
        self.assertIn("mcp", str(ctx_vc.exception))

        # MF-4: both service-replication charts refuse stream.mcp.namespace == "kube-system"
        # and stream.mcp.service == "mcp-ingress" (matching charts/boundary).
        for field_name, bad_val, expected_err in (
            ("namespace", "kube-system", "kube-system"),
            ("service", "mcp-ingress", "mcp-ingress"),
        ):
            bad_mcp = copy.deepcopy(mcp_stream)
            bad_mcp["stream"]["mcp"][field_name] = bad_val
            with self.subTest(bad_mcp_field=field_name):
                with self.assertRaises(RuntimeError) as ctx_as:
                    INSTALL.render_generated_application(appset, nw_inst, bad_mcp, "lagerplanung.yaml")
                self.assertIn(expected_err, str(ctx_as.exception))
                with self.assertRaises((RuntimeError, AssertionError)) as ctx_vc:
                    render_vcluster_values_from_dicts(nw_inst, bad_mcp)
                self.assertIn(expected_err, str(ctx_vc.exception))

    def test_ws_ux3a_stream_terminal_applicationset_vcluster_values_exact_parity(self) -> None:
        nw_inst = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        nw_inst["installation"]["entry"]["appDomain"] = "apps.nordwerk.example.org"
        s_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8"))
        appset = render_appset_from_inst_dict(nw_inst, "par-terminal")

        # 1. Terminal-only Stream (no applications) + exact recursive parity.
        term_only = copy.deepcopy(s_doc)
        term_only["stream"]["offers"] = []
        term_only["stream"]["terminal"] = {
            "namespace": "terminal-wb",
            "service": "terminal-broker",
            "port": 7681,
            "roles": ["dev"],
        }
        vc_only = self._assert_exact_parity(
            case_label="nordwerk/terminal-only",
            appset=appset,
            inst_doc=nw_inst,
            stream_doc=term_only,
            stream_filename="lagerplanung.yaml",
            run_boundary_audit=False,
        )
        self.assertEqual(
            vc_only["networking"]["replicateServices"]["toHost"],
            [{"from": "terminal-wb/terminal-broker", "to": "app-terminal-broker"}],
        )

        # 2. Applications + terminal together -> both replicated in exact order with parity.
        term_combo = copy.deepcopy(s_doc)
        term_combo["stream"].update(
            {
                "applicationRoles": ["planung", "dev"],
                "applications": [
                    {"namespace": "ui-app", "service": "ui-http", "port": 8080, "path": "/"}
                ],
                "terminal": {
                    "namespace": "terminal-wb",
                    "service": "terminal-broker",
                    "port": 7681,
                    "path": "/terminal/",
                    "roles": ["dev"],
                },
            }
        )
        vc_combo = self._assert_exact_parity(
            case_label="nordwerk/terminal-with-apps",
            appset=appset,
            inst_doc=nw_inst,
            stream_doc=term_combo,
            stream_filename="lagerplanung.yaml",
            run_boundary_audit=False,
        )
        to_host = vc_combo["networking"]["replicateServices"]["toHost"]
        self.assertIn({"from": "ui-app/ui-http", "to": "app-ui-http"}, to_host)
        self.assertIn({"from": "terminal-wb/terminal-broker", "to": "app-terminal-broker"}, to_host)

        # 3. Detached Stream omits terminal from replicateServices.toHost in BOTH charts with exact parity.
        det_term = copy.deepcopy(term_only)
        det_term["stream"]["lifecycle"] = "detached"
        vc_det = self._assert_exact_parity(
            case_label="nordwerk/terminal-detached",
            appset=appset,
            inst_doc=nw_inst,
            stream_doc=det_term,
            stream_filename="lagerplanung.yaml",
            run_boundary_audit=False,
        )
        self.assertEqual(vc_det["networking"]["replicateServices"]["toHost"], [])

        # 4. Fail-closed across BOTH ApplicationSet templatePatch and charts/vcluster-values.
        td = nw_inst["installation"]["core"]["trustDomain"]
        for label, base, mutate, expected_err in (
            ("kube-system", term_only, lambda d: d["stream"]["terminal"].__setitem__("namespace", "kube-system"), "kube-system"),
            ("mcp-ingress", term_only, lambda d: d["stream"]["terminal"].__setitem__("service", "mcp-ingress"), "mcp-ingress"),
            ("isolated-origin", term_combo, lambda d: d["stream"].__setitem__("isolatedConfirmationOrigin", True), "isolatedConfirmationOrigin"),
            ("app-svc-collision", term_combo, lambda d: d["stream"]["terminal"].__setitem__("service", "ui-http"), "applications[].service"),
            ("app-ns-collision", term_combo, lambda d: d["stream"]["terminal"].__setitem__("namespace", "ui-app"), "applications[].namespace"),
            (
                "offer-ns-collision",
                s_doc,
                lambda d: d["stream"].__setitem__(
                    "terminal",
                    {"namespace": d["stream"]["offers"][0]["namespace"], "service": "terminal-broker", "port": 7681, "roles": ["dev"]},
                ),
                "offers[].namespace",
            ),
            (
                "push-broker",
                term_only,
                lambda d: d["stream"].update(
                    {
                        "runtime": "sandboxed",
                        "pool": "own",
                        "usesKernel": False,
                        "modelTokensPerDay": 0,
                        "offers": [],
                        "reaches": [],
                        "pushBroker": {
                            "zeroEgress": True,
                            "ingressPort": 8443,
                            "allowedCallerNamespace": "adapter-doc",
                            "allowedCallerPodSelector": {"app": "a"},
                            "allowedCallerSpiffeIds": [f"spiffe://{td}/adapter/doc"],
                        },
                    }
                ),
                "terminal",
            ),
        ):
            with self.subTest(bad_terminal_parity=label):
                bad = copy.deepcopy(base)
                mutate(bad)
                with self.assertRaises(RuntimeError) as ctx_as:
                    INSTALL.render_generated_application(appset, nw_inst, bad, "lagerplanung.yaml")
                self.assertIn(expected_err, str(ctx_as.exception))
                with self.assertRaises((RuntimeError, AssertionError)) as ctx_vc:
                    render_vcluster_values_from_dicts(nw_inst, bad)
                self.assertIn(expected_err, str(ctx_vc.exception))

        # Explicit `terminal: null` fails closed in ApplicationSet templatePatch.
        bad_null = copy.deepcopy(term_only)
        bad_null["stream"]["terminal"] = None
        with self.assertRaises(RuntimeError) as ctx_null:
            INSTALL.render_generated_application(appset, nw_inst, bad_null, "lagerplanung.yaml")
        self.assertIn("must be a non-empty mapping", str(ctx_null.exception))

    def test_core_host_services_applicationset_vcluster_and_boundary_values_parity(self) -> None:
        nw_inst = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        ab_stream = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "abrechnung.yaml").read_text(encoding="utf-8"))
        vs_stream = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml").read_text(encoding="utf-8"))

        # 1. When hostServices is omitted, boundary valuesObject omits `hostServices` completely (zero drift).
        base_appset = render_appset_from_inst_dict(nw_inst, "par-hs-base")
        base_app = INSTALL.render_generated_application(base_appset, nw_inst, ab_stream, "abrechnung.yaml")
        self.assertNotIn("hostServices", base_app["spec"]["sources"][1]["helm"]["valuesObject"])

        # 2. With core.hostServices[] (one stream-scoped + one unscoped), matching Stream gets both in
        #    vCluster fromHost AND boundary valuesObject, while non-matching Stream gets only the unscoped entry,
        #    and usesKernel: false Stream gets neither!
        hs_inst = copy.deepcopy(nw_inst)
        scoped_hs = {
            "alias": "catalog-api",
            "service": "platform-mod/catalog-svc",
            "port": 8443,
            "podLabels": {"app.kubernetes.io/name": "catalog-svc"},
            "streams": ["abrechnung"],
            "workloadNamespace": "apps",
            "audience": "mod-catalog-api",
        }
        shared_hs = {
            "alias": "shared-helper",
            "service": "platform-mod/helper-svc",
            "port": 9443,
            "podLabels": {"app": "helper"},
        }
        hs_inst["installation"]["core"]["hostServices"] = [scoped_hs, shared_hs]
        hs_appset = render_appset_from_inst_dict(hs_inst, "par-hs-full")

        vc_ab = self._assert_exact_parity(
            case_label="nordwerk/hostServices-abrechnung",
            appset=hs_appset,
            inst_doc=hs_inst,
            stream_doc=ab_stream,
            stream_filename="abrechnung.yaml",
            run_boundary_audit=False,
        )
        from_host_ab = vc_ab["networking"]["replicateServices"]["fromHost"]
        self.assertIn({"from": "platform-mod/catalog-svc", "to": "workspace/catalog-api"}, from_host_ab)
        self.assertIn({"from": "platform-mod/helper-svc", "to": "workspace/shared-helper"}, from_host_ab)
        self.assertEqual(list(self.vcluster_values_validator.iter_errors(vc_ab)), [])

        app_ab = INSTALL.render_generated_application(hs_appset, hs_inst, ab_stream, "abrechnung.yaml")
        bd_vals_ab = app_ab["spec"]["sources"][1]["helm"]["valuesObject"]
        # M3: boundary reads solely from `installation.core.hostServices`; ApplicationSet never emits redundant top-level `hostServices`.
        self.assertNotIn("hostServices", bd_vals_ab)
        with tempfile.TemporaryDirectory(prefix="ws-hs-bd-") as tmp_dir:
            vf = Path(tmp_dir) / "bd.yaml"
            vf.write_text(yaml.safe_dump(bd_vals_ab, sort_keys=False), encoding="utf-8")
            _, bd_docs = BOUNDARY.render_boundary([vf], release_name="boundary-abrechnung")
        hs_np_names = sorted(
            d["metadata"]["name"]
            for d in bd_docs
            if d["kind"] == "NetworkPolicy" and "host-services" in d["metadata"]["name"]
        )
        self.assertEqual(hs_np_names, ["allow-workload-to-host-services", "allow-workload-to-host-services-apps"])

        # Non-matching stream `versand` gets ONLY `shared-helper`, NOT `catalog-api`.
        vc_vs = self._assert_exact_parity(
            case_label="nordwerk/hostServices-versand",
            appset=hs_appset,
            inst_doc=hs_inst,
            stream_doc=vs_stream,
            stream_filename="versand.yaml",
            run_boundary_audit=False,
        )
        from_host_vs = vc_vs["networking"]["replicateServices"]["fromHost"]
        self.assertNotIn({"from": "platform-mod/catalog-svc", "to": "workspace/catalog-api"}, from_host_vs)
        self.assertIn({"from": "platform-mod/helper-svc", "to": "workspace/shared-helper"}, from_host_vs)
        app_vs = INSTALL.render_generated_application(hs_appset, hs_inst, vs_stream, "versand.yaml")
        bd_vals_vs = app_vs["spec"]["sources"][1]["helm"]["valuesObject"]
        self.assertNotIn("hostServices", bd_vals_vs)
        with tempfile.TemporaryDirectory(prefix="ws-hs-bd-vs-") as tmp_dir:
            vf = Path(tmp_dir) / "bd.yaml"
            vf.write_text(yaml.safe_dump(bd_vals_vs, sort_keys=False), encoding="utf-8")
            _, bd_docs_vs = BOUNDARY.render_boundary([vf], release_name="boundary-versand")
        self.assertEqual(
            [d["metadata"]["name"] for d in bd_docs_vs if d["kind"] == "NetworkPolicy" and "host-services" in d["metadata"]["name"]],
            ["allow-workload-to-host-services"],
        )

        # usesKernel: false Stream gets ZERO hostServices in BOTH vCluster and boundary.
        no_kern = copy.deepcopy(ab_stream)
        no_kern["stream"]["usesKernel"] = False
        vc_nk = self._assert_exact_parity(
            case_label="nordwerk/hostServices-nokern",
            appset=hs_appset,
            inst_doc=hs_inst,
            stream_doc=no_kern,
            stream_filename="abrechnung.yaml",
            run_boundary_audit=False,
        )
        from_host_nk = vc_nk["networking"]["replicateServices"]["fromHost"]
        self.assertNotIn({"from": "platform-mod/catalog-svc", "to": "workspace/catalog-api"}, from_host_nk)
        self.assertNotIn({"from": "platform-mod/helper-svc", "to": "workspace/shared-helper"}, from_host_nk)
        app_nk = INSTALL.render_generated_application(hs_appset, hs_inst, no_kern, "abrechnung.yaml")
        self.assertNotIn("hostServices", app_nk["spec"]["sources"][1]["helm"]["valuesObject"])

        # 3. L7: Single shared negative matrix enforced across ALL FOUR chart renderers
        #    (charts/installation, ApplicationSet templatePatch, charts/vcluster-values, charts/boundary).
        nw_with_app = copy.deepcopy(nw_inst)
        nw_with_app["installation"]["entry"]["appDomain"] = "apps.nordwerk.example.org"
        for bad_label, base_doc, bad_hs, expected_err, check_installation_chart in (
            ("reserved-alias", nw_inst, [{**scoped_hs, "alias": "kernel"}], "reserved workspace alias", True),
            ("service-leading-digit", nw_inst, [{**scoped_hs, "service": "platform-mod/1catalog"}], "RFC 1035", True),
            ("reserved-ns-default", nw_inst, [{**scoped_hs, "service": "default/kubernetes"}], "reserved or installation-protected", True),
            ("reserved-ns-kube-public", nw_inst, [{**scoped_hs, "service": "kube-public/svc"}], "reserved or installation-protected", True),
            ("reserved-ns-stream", nw_inst, [{**scoped_hs, "service": "stream-x/svc"}], "reserved or installation-protected", True),
            ("reserved-ns-adapter", nw_inst, [{**scoped_hs, "service": "adapter-erp/proxy"}], "reserved or installation-protected", True),
            ("reserved-ns-scheduler", nw_inst, [{**scoped_hs, "service": "scheduler-main/worker"}], "reserved or installation-protected", True),
            ("nordwerk-identity-ns", nw_inst, [{**scoped_hs, "service": "id-sys/idp-http"}], "reserved or installation-protected", True),
            ("nordwerk-kernel-ns", nw_inst, [{**scoped_hs, "service": "kern-sys/kernel-api"}], "reserved or installation-protected", True),
            ("nordwerk-trust-ns", nw_inst, [{**scoped_hs, "service": "trust-root/spire-server"}], "reserved or installation-protected", True),
            ("nordwerk-gateway-ns", nw_inst, [{**scoped_hs, "service": "edge-gw/other-svc"}], "reserved or installation-protected", True),
            ("nordwerk-telemetry-ns", nw_inst, [{**scoped_hs, "service": "obs-sys/otel"}], "reserved or installation-protected", True),
            ("nordwerk-entry-ns", nw_inst, [{**scoped_hs, "service": "edge-entry/gw"}], "reserved or installation-protected", True),
            ("audience-stream-prefix", nw_inst, [{**scoped_hs, "audience": "stream-abrechnung"}], "D19", True),
            ("audience-kc-realm-management", nw_inst, [{**scoped_hs, "audience": "realm-management"}], "D19", True),
            ("audience-kc-account", nw_inst, [{**scoped_hs, "audience": "account"}], "D19", True),
            ("audience-mcp-uri-undeclared", nw_with_app, [{**scoped_hs, "audience": "https://ledger-mcp.apps.nordwerk.example.org/mcp"}], "MCP resource URI", True),
            ("reach-collision", nw_inst, [{**scoped_hs, "alias": "lagerplanung-lager-api"}], "collides with stream.reaches", False),
        ):
            with self.subTest(bad_hs_all_renderers=bad_label):
                bad_inst = copy.deepcopy(base_doc)
                bad_inst["installation"]["core"]["hostServices"] = bad_hs
                with self.assertRaises(RuntimeError) as ctx_as:
                    INSTALL.render_generated_application(base_appset, bad_inst, ab_stream, "abrechnung.yaml")
                self.assertIn(expected_err, str(ctx_as.exception))
                with self.assertRaises((RuntimeError, AssertionError)) as ctx_vc:
                    render_vcluster_values_from_dicts(bad_inst, ab_stream)
                self.assertIn(expected_err, str(ctx_vc.exception))
                with tempfile.TemporaryDirectory(prefix="ws-hs-bad-bd-") as tmp_dir:
                    vf_inst = Path(tmp_dir) / "inst.yaml"
                    vf_stream = Path(tmp_dir) / "stream.yaml"
                    vf_inst.write_text(yaml.safe_dump(bad_inst, sort_keys=False), encoding="utf-8")
                    vf_stream.write_text(yaml.safe_dump(ab_stream, sort_keys=False), encoding="utf-8")
                    with self.assertRaises((RuntimeError, AssertionError)) as ctx_bd:
                        BOUNDARY.render_boundary([vf_inst, vf_stream], release_name="boundary-bad")
                    self.assertIn(expected_err, str(ctx_bd.exception))
                if check_installation_chart:
                    with self.assertRaises(RuntimeError) as ctx_inst:
                        render_appset_from_inst_dict(bad_inst, f"par-bad-{bad_label[:16].rstrip('-')}")
                    self.assertIn(expected_err, str(ctx_inst.exception))


if __name__ == "__main__":
    unittest.main()
