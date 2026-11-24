#!/usr/bin/env python3
# Feature: WS9
"""Offline manifest, RBAC, PSS, W6/W7/W32/W39, planted-fault, SQLite WAL, and mock PreSync tests for admin Stream snapshots."""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import importlib.util
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any
import unittest

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
BOUNDARY_CHART = REPO_ROOT / "charts" / "boundary"
FIXTURES_DIR = REPO_ROOT / "fixtures"
CHECK_RULES_PATH = REPO_ROOT / "tools" / "check-rules" / "check_rules.py"
SUPPLY_CHAIN_TEST_PATH = REPO_ROOT / "charts" / "tests" / "test_supply_chain.py"
SNAPSHOT_DRILL_PATH = REPO_ROOT / "harness" / "probes" / "snapshots" / "snapshot_drill.py"

SHA256_IMAGE_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
SNAPSHOT_KINDS: frozenset[str] = frozenset({"ServiceAccount", "Role", "RoleBinding", "CronJob", "Job"})
FORBIDDEN_RBAC_RESOURCES: frozenset[str] = frozenset(
    {"secrets", "configmaps", "namespaces", "persistentvolumes", "nodes", "clusterroles", "*"}
)


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


CHECK_RULES = _load_module("nexus_ws9_check_rules", CHECK_RULES_PATH)
SUPPLY_CHAIN = _load_module("nexus_ws9_supply_chain", SUPPLY_CHAIN_TEST_PATH)
DRILL = _load_module("nexus_ws9_snapshot_drill", SNAPSHOT_DRILL_PATH)


def render_boundary(value_files: list[Path], release_name: str) -> tuple[str, list[dict[str, Any]]]:
    cmd = ["helm", "template", release_name, str(BOUNDARY_CHART)]
    for vf in value_files:
        cmd.extend(["-f", str(vf)])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise AssertionError(f"helm template failed (rc={proc.returncode}):\n{proc.stderr}")
    docs = [d for d in yaml.safe_load_all(proc.stdout) if d is not None]
    return proc.stdout, docs


def expected_cron_schedule(every_hours: int) -> str:
    if every_hours == 1:
        return "0 * * * *"
    if 2 <= every_hours <= 23:
        return f"0 */{every_hours} * * *"
    if every_hours == 24:
        return "0 0 * * *"
    if every_hours > 24 and every_hours % 24 == 0 and (every_hours // 24) <= 31:
        return f"0 0 */{every_hours // 24} * *"
    raise ValueError(f"unsupported everyHours={every_hours}")


def expected_snapshot_image(inst: dict[str, Any], python_pin: str) -> str:
    raw = inst["registry"]["url"].rstrip("/")
    if raw.startswith("https://"):
        host_path = raw[len("https://") :]
    elif raw.startswith("oci://"):
        host_path = raw[len("oci://") :]
    else:
        raise ValueError(f"unsupported registry.url {raw!r}")
    return f"{host_path}/library/python:{python_pin}"


def _audit_snapshot_pod_template(
    tmpl: dict[str, Any],
    *,
    inst: dict[str, Any],
    stream: dict[str, Any],
    expected_component: str,
    expected_mode: str,
    expected_image: str,
    forbidden_patterns: list[str],
    context: str,
) -> list[str]:
    violations: list[str] = []
    name = stream["name"]
    ns = f"stream-{name}"
    release = f"vc-{name}"
    prefix = inst["labelPrefix"]
    sa_name = f"{release}-snapshot"
    ring = inst["rings"][str(stream["ring"])]

    labels = (tmpl.get("metadata") or {}).get("labels") or {}
    if "vcluster.loft.sh/managed-by" in labels or "vcluster.loft.sh/namespace" in labels:
        violations.append(f"U3_W17_MARKER_LABEL {context}: snapshot pod must never carry vCluster syncer labels")
    if labels.get("app.kubernetes.io/name") != "control-plane-snapshot":
        violations.append(f"NP_SELECTOR_NAME {context}: expected app.kubernetes.io/name=control-plane-snapshot")
    if labels.get("app.kubernetes.io/instance") != release:
        violations.append(f"NP_SELECTOR_INSTANCE {context}: expected app.kubernetes.io/instance={release}")
    if labels.get("app.kubernetes.io/component") != expected_component:
        violations.append(f"SNAP_COMPONENT_LABEL {context}: expected {expected_component!r}, found {labels.get('app.kubernetes.io/component')!r}")
    if labels.get(f"{prefix}/task") != "betrieb":
        violations.append(f"W12_A5_TASK_LABEL {context}: expected {prefix}/task=betrieb")
    if labels.get(f"{prefix}/stream") != name:
        violations.append(f"SNAP_STREAM_LABEL {context}: expected {prefix}/stream={name}")

    pspec = tmpl.get("spec") or {}
    if pspec.get("serviceAccountName") != sa_name:
        violations.append(f"SNAP_SA_NAME {context}: expected {sa_name!r}, found {pspec.get('serviceAccountName')!r}")
    if pspec.get("automountServiceAccountToken") is not True:
        violations.append(f"SNAP_SA_TOKEN {context}: snapshot pod must opt in to automountServiceAccountToken: true")
    if pspec.get("restartPolicy") != "Never":
        violations.append(f"SNAP_RESTART_POLICY {context}: expected Never, found {pspec.get('restartPolicy')!r}")
    if pspec.get("priorityClassName") != "workspace-control-plane":
        violations.append(f"A3_PRIORITY_CLASS {context}: must use workspace-control-plane")
    if pspec.get("nodeSelector") != inst["pools"]["controlPlane"]["nodeSelector"]:
        violations.append(f"A1_NODE_SELECTOR {context}: must use pools.controlPlane.nodeSelector")
    if "nodeName" in pspec:
        violations.append(f"A1_NODE_NAME {context}: pod must not set spec.nodeName")

    pod_sc = pspec.get("securityContext") or {}
    if pod_sc.get("runAsNonRoot") is not True or not isinstance(pod_sc.get("runAsUser"), int) or pod_sc["runAsUser"] <= 0:
        violations.append(f"U7_POD_NONROOT {context}: invalid pod securityContext {pod_sc!r}")
    if (pod_sc.get("seccompProfile") or {}).get("type") != "RuntimeDefault":
        violations.append(f"U7_POD_SECCOMP {context}: must set RuntimeDefault")

    containers = pspec.get("containers") or []
    if len(containers) != 1:
        violations.append(f"SNAP_CONTAINERS {context}: expected 1 container, found {len(containers)}")
        return violations

    c = containers[0]
    img = str(c.get("image", ""))
    if img != expected_image:
        violations.append(f"W32_SNAP_IMAGE {context}: expected {expected_image!r}, found {img!r}")
    if not SHA256_IMAGE_RE.search(img):
        violations.append(f"W32_SNAP_UNPINNED {context}: image {img!r} must pin @sha256")
    if SUPPLY_CHAIN._image_matches_forbidden(img, forbidden_patterns):
        violations.append(f"W32_SNAP_FORBIDDEN_IMAGE {context}: {img!r}")

    sc = c.get("securityContext") or {}
    if sc.get("allowPrivilegeEscalation") is not False:
        violations.append(f"U7_PRIV_ESC {context}: allowPrivilegeEscalation must be false")
    if sc.get("readOnlyRootFilesystem") is not True:
        violations.append(f"U7_RO_ROOTFS {context}: readOnlyRootFilesystem must be true")
    if sc.get("runAsNonRoot") is not True or not isinstance(sc.get("runAsUser"), int) or sc["runAsUser"] <= 0:
        violations.append(f"U7_CONTAINER_NONROOT {context}: invalid container securityContext {sc!r}")
    if (sc.get("capabilities") or {}).get("drop") != ["ALL"]:
        violations.append(f"U7_CAPS_DROP_ALL {context}: capabilities.drop must be ['ALL']")
    if (sc.get("seccompProfile") or {}).get("type") != "RuntimeDefault":
        violations.append(f"U7_CONTAINER_SECCOMP {context}: seccompProfile must be RuntimeDefault")

    env_map = {e.get("name"): e.get("value") for e in (c.get("env") or []) if isinstance(e, dict)}
    expected_env = {
        "MODE": expected_mode,
        "STREAM_NAME": name,
        "STREAM_NAMESPACE": ns,
        "STREAM_LIFECYCLE": stream["lifecycle"],
        "RELEASE_NAME": release,
        "PVC_NAME": f"data-{release}-0",
        "CONTROL_PLANE_POD": f"{release}-0",
        "SNAPSHOT_CLASS": inst["storage"]["volumeSnapshotClass"],
        "SNAPSHOT_KEEP": str(inst["snapshots"]["keep"]),
        "LABEL_PREFIX": prefix,
        "TARGET_VCLUSTER_IMAGE": ring["images"]["vcluster"],
        "TARGET_KUBERNETES_IMAGE": ring["images"]["kubernetes"],
        "TARGET_KUBERNETES_VERSION": ring["kubernetesVersion"],
    }
    for ek, ev in expected_env.items():
        if env_map.get(ek) != ev:
            violations.append(f"SNAP_ENV {context}.{ek}: expected {ev!r}, found {env_map.get(ek)!r}")

    res = c.get("resources") or {}
    for section in ("requests", "limits"):
        block = res.get(section) or {}
        for rk in ("cpu", "memory", "ephemeral-storage"):
            if rk not in block:
                violations.append(f"W23_SNAP_RESOURCES {context}.{section}.{rk}: missing")

    return violations


def audit_snapshot_manifests(
    docs: list[dict[str, Any]],
    inst: dict[str, Any],
    stream: dict[str, Any],
    compliance: dict[str, Any],
    python_pin: str,
) -> list[str]:
    """Audits all snapshot objects in rendered charts/boundary manifests (W4, W6, W7, W17, W23, W32, W39, U16)."""
    violations: list[str] = []
    name = stream["name"]
    ns = f"stream-{name}"
    release = f"vc-{name}"
    sa_name = f"{release}-snapshot"
    presync_name = f"{release}-presync-snapshot"
    should_render = stream["access"] == "admin" and stream["lifecycle"] != "detached"
    forbidden_patterns = [str(p) for p in compliance.get("forbiddenImagePatterns", [])]

    snap_docs = [d for d in docs if d.get("kind") in SNAPSHOT_KINDS]
    if not should_render:
        for d in snap_docs:
            violations.append(
                f"SNAP_UNEXPECTED_FOR_NON_ADMIN {d.get('kind')}/{(d.get('metadata') or {}).get('name')}: "
                f"must not render when access={stream['access']} lifecycle={stream['lifecycle']}"
            )
        return sorted(violations)

    expected_keys = {
        ("ServiceAccount", sa_name),
        ("Role", sa_name),
        ("RoleBinding", sa_name),
        ("CronJob", sa_name),
        ("Job", presync_name),
    }
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for d in snap_docs:
        kind = str(d.get("kind", ""))
        meta = d.get("metadata") or {}
        obj_name = str(meta.get("name", ""))
        if meta.get("namespace") != ns:
            violations.append(f"SNAP_NAMESPACE {kind}/{obj_name}: expected {ns!r}, found {meta.get('namespace')!r}")
        if kind in ("ClusterRole", "ClusterRoleBinding"):
            violations.append(f"SNAP_CLUSTER_RBAC {kind}/{obj_name}: snapshot RBAC must be namespace-scoped")
        by_key[(kind, obj_name)] = d

    for extra in sorted(set(by_key.keys()) - expected_keys):
        violations.append(f"SNAP_EXTRA_OBJECT: {extra[0]}/{extra[1]}")
    for missing in sorted(expected_keys - set(by_key.keys())):
        violations.append(f"SNAP_MISSING_OBJECT: {missing[0]}/{missing[1]}")

    # 1. ServiceAccount.
    sa = by_key.get(("ServiceAccount", sa_name))
    if sa is not None and sa.get("automountServiceAccountToken") is not False:
        violations.append("SNAP_SA_DEFAULT_AUTOMOUNT: ServiceAccount should default automountServiceAccountToken: false")

    # 2. Minimal resourceNames-scoped Role (SPEC.md §5.6, W6, U16).
    role = by_key.get(("Role", sa_name))
    if role is not None:
        rules = role.get("rules") or []
        expected_rules = [
            (["apps"], ["statefulsets"], [release], ["get"]),
            ([""], ["persistentvolumeclaims"], [f"data-{release}-0"], ["get"]),
            (["batch"], ["jobs"], None, ["list"]),
            ([""], ["pods"], [f"{release}-0"], ["get"]),
            ([""], ["pods/exec"], [f"{release}-0"], ["get", "create"]),
            (["snapshot.storage.k8s.io"], ["volumesnapshots"], None, ["get", "list", "create", "delete"]),
        ]
        seen_rules: set[tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...] | None, tuple[str, ...]]] = set()
        for idx, rule in enumerate(rules):
            groups = tuple(rule.get("apiGroups") or [])
            resources = tuple(rule.get("resources") or [])
            res_names = tuple(rule["resourceNames"]) if "resourceNames" in rule else None
            verbs = tuple(rule.get("verbs") or [])

            for r in resources:
                if r.lower() in FORBIDDEN_RBAC_RESOURCES:
                    violations.append(f"RBAC_FORBIDDEN_RESOURCE rule[{idx}]: resource {r!r} is forbidden")
            if "statefulsets" in resources and (set(verbs) - {"get"}):
                violations.append(f"W6_RBAC_MUTATE_STATEFULSET rule[{idx}]: statefulsets verbs={verbs!r} (get only)")
            if ("pods" in resources or "pods/exec" in resources) and res_names != (f"{release}-0",):
                violations.append(f"RBAC_UNSCOPED_PODS rule[{idx}]: must scope resourceNames to [{release}-0]")
            if "persistentvolumeclaims" in resources and res_names != (f"data-{release}-0",):
                violations.append(f"RBAC_UNSCOPED_PVC rule[{idx}]: must scope resourceNames to [data-{release}-0]")
            if "*" in groups or "*" in verbs:
                violations.append(f"RBAC_WILDCARD rule[{idx}]: wildcard apiGroups/verbs forbidden")
            seen_rules.add((groups, resources, res_names, verbs))

        expected_set = {
            (tuple(g), tuple(r), tuple(rn) if rn is not None else None, tuple(v))
            for g, r, rn, v in expected_rules
        }
        if seen_rules != expected_set:
            violations.append(f"RBAC_RULE_SET_MISMATCH: expected {sorted(expected_set)!r}, found {sorted(seen_rules)!r}")

    # 3. RoleBinding.
    rb = by_key.get(("RoleBinding", sa_name))
    if rb is not None:
        if rb.get("subjects") != [{"kind": "ServiceAccount", "name": sa_name, "namespace": ns}]:
            violations.append(f"RBAC_SUBJECT_MISMATCH: {rb.get('subjects')!r}")
        if rb.get("roleRef") != {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": sa_name}:
            violations.append(f"RBAC_ROLEREF_MISMATCH: {rb.get('roleRef')!r}")

    exp_img = expected_snapshot_image(inst, python_pin)

    # 4. Scheduled CronJob.
    cj = by_key.get(("CronJob", sa_name))
    if cj is not None:
        if len(sa_name) > 52:
            violations.append(f"CRONJOB_NAME_LEN: {sa_name!r} exceeds Kubernetes 52-char CronJob limit")
        cjspec = cj.get("spec") or {}
        exp_sched = expected_cron_schedule(int(inst["snapshots"]["everyHours"]))
        if cjspec.get("schedule") != exp_sched:
            violations.append(f"CRONJOB_SCHEDULE: expected {exp_sched!r}, found {cjspec.get('schedule')!r}")
        if cjspec.get("timeZone") != "Etc/UTC":
            violations.append(f"CRONJOB_TIMEZONE: expected 'Etc/UTC', found {cjspec.get('timeZone')!r}")
        if cjspec.get("concurrencyPolicy") != "Forbid":
            violations.append(f"CRONJOB_CONCURRENCY: expected 'Forbid', found {cjspec.get('concurrencyPolicy')!r}")
        if cjspec.get("successfulJobsHistoryLimit") != 1:
            violations.append(f"CRONJOB_SUCCESS_HISTORY: expected 1, found {cjspec.get('successfulJobsHistoryLimit')!r}")
        if cjspec.get("failedJobsHistoryLimit") != 3:
            violations.append(f"CRONJOB_FAILED_HISTORY: expected 3, found {cjspec.get('failedJobsHistoryLimit')!r}")
        jtmpl = (cjspec.get("jobTemplate") or {}).get("spec") or {}
        violations.extend(
            _audit_snapshot_pod_template(
                jtmpl.get("template") or {},
                inst=inst,
                stream=stream,
                expected_component="scheduled-snapshot",
                expected_mode="scheduled",
                expected_image=exp_img,
                forbidden_patterns=forbidden_patterns,
                context="CronJob",
            )
        )

    # 5. Argo CD PreSync hook Job.
    job = by_key.get(("Job", presync_name))
    if job is not None:
        if len(presync_name) > 58:
            violations.append(f"PRESYNC_NAME_LEN: {presync_name!r} leaves <5 chars for pod suffix")
        ann = (job.get("metadata") or {}).get("annotations") or {}
        if ann.get("argocd.argoproj.io/hook") != "PreSync":
            violations.append(f"PRESYNC_HOOK_ANNOTATION: expected 'PreSync', found {ann.get('argocd.argoproj.io/hook')!r}")
        if ann.get("argocd.argoproj.io/hook-delete-policy") != "BeforeHookCreation":
            violations.append(
                f"PRESYNC_DELETE_POLICY: expected 'BeforeHookCreation', found {ann.get('argocd.argoproj.io/hook-delete-policy')!r}"
            )
        jspec = job.get("spec") or {}
        if jspec.get("backoffLimit") != 0:
            violations.append(f"PRESYNC_BACKOFF_LIMIT: expected 0 so failures block sync fast, found {jspec.get('backoffLimit')!r}")
        violations.extend(
            _audit_snapshot_pod_template(
                jspec.get("template") or {},
                inst=inst,
                stream=stream,
                expected_component="presync-snapshot",
                expected_mode="presync",
                expected_image=exp_img,
                forbidden_patterns=forbidden_patterns,
                context="PreSyncJob",
            )
        )

    return sorted(violations)


def _substitute_tokens(obj: Any, replacements: list[tuple[str, str]]) -> Any:
    if isinstance(obj, str):
        out = obj
        for old, new in replacements:
            out = out.replace(old, new)
        return out
    if isinstance(obj, list):
        return [_substitute_tokens(item, replacements) for item in obj]
    if isinstance(obj, dict):
        return {
            _substitute_tokens(k, replacements): _substitute_tokens(v, replacements)
            for k, v in obj.items()
        }
    return obj


class AdminSnapshotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pins = SUPPLY_CHAIN.load_ring_defaults()
        cls.compliance = cls.pins["ossCompliance"]
        cls.today = datetime.now(timezone.utc).date()
        cls.dep_entries, cls.dep_findings = CHECK_RULES.parse_deps_ledger(REPO_ROOT, cls.today)
        py_entries = [e for e in cls.dep_entries if e.kind == "image" and e.name == "docker.io/library/python"]
        if len(py_entries) != 1:
            raise AssertionError(f"expected exactly 1 docker.io/library/python entry in deps.txt, found {len(py_entries)}")
        cls.python_entry = py_entries[0]
        cls.python_pin = cls.python_entry.pin

    def _render_from_dicts(self, inst_doc: dict[str, Any], stream_doc: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        rel = f"vc-{stream_doc['stream']['name']}"
        with tempfile.TemporaryDirectory() as tmp:
            ip = Path(tmp) / "inst.yaml"
            sp = Path(tmp) / "stream.yaml"
            ip.write_text(yaml.safe_dump(inst_doc, sort_keys=False), encoding="utf-8")
            sp.write_text(yaml.safe_dump(stream_doc, sort_keys=False), encoding="utf-8")
            return render_boundary([ip, sp], rel)

    def test_python_runner_image_passes_d8_maintenance_gate_in_deps_txt(self) -> None:
        self.assertEqual(self.dep_findings, [])
        self.assertEqual(self.python_entry.status, "pass")
        self.assertGreaterEqual(self.python_entry.stars, 1000)
        self.assertFalse(CHECK_RULES.license_is_forbidden(self.python_entry.license))
        self.assertGreaterEqual(self.today - self.python_entry.release_date, timedelta(days=7))
        self.assertRegex(self.python_pin, SHA256_IMAGE_RE)

    def test_all_nordwerk_and_suedlicht_fixtures_plus_admin_detached_and_draining(self) -> None:
        fixture_sets = [
            ("nordwerk", FIXTURES_DIR / "nordwerk" / "installation.yaml", FIXTURES_DIR / "nordwerk" / "streams"),
            ("suedlicht", FIXTURES_DIR / "suedlicht" / "installation.yaml", FIXTURES_DIR / "suedlicht" / "streams"),
        ]
        admin_rendered = 0
        non_admin_or_detached = 0

        for label, inst_p, streams_dir in fixture_sets:
            inst_doc = yaml.safe_load(inst_p.read_text(encoding="utf-8"))
            inst = inst_doc["installation"]
            for sp in sorted(streams_dir.glob("*.yaml")):
                stream_doc = yaml.safe_load(sp.read_text(encoding="utf-8"))
                stream = stream_doc["stream"]
                with self.subTest(fixture=label, stream=stream["name"], access=stream["access"], lc=stream["lifecycle"]):
                    _, docs = render_boundary([inst_p, sp], f"vc-{stream['name']}")
                    violations = audit_snapshot_manifests(docs, inst, stream, self.compliance, self.python_pin)
                    self.assertEqual(violations, [], f"snapshot violations: {violations}")
                    if stream["access"] == "admin" and stream["lifecycle"] != "detached":
                        admin_rendered += 1
                    else:
                        non_admin_or_detached += 1

            # Synthesize admin+detached (must omit all 5 snapshot objects) and admin+draining (must render all 5).
            base_admin_stream = next(
                yaml.safe_load(p.read_text(encoding="utf-8"))
                for p in sorted(streams_dir.glob("*.yaml"))
                if yaml.safe_load(p.read_text(encoding="utf-8"))["stream"]["access"] == "admin"
            )
            for synth_lc in ("detached", "draining"):
                with self.subTest(fixture=label, synthesized_admin_lifecycle=synth_lc):
                    s_copy = copy.deepcopy(base_admin_stream)
                    s_copy["stream"]["lifecycle"] = synth_lc
                    _, docs = self._render_from_dicts(inst_doc, s_copy)
                    violations = audit_snapshot_manifests(docs, inst, s_copy["stream"], self.compliance, self.python_pin)
                    self.assertEqual(violations, [], f"synthesized {synth_lc} violations: {violations}")
                    snap_docs = [d for d in docs if d.get("kind") in SNAPSHOT_KINDS]
                    if synth_lc == "detached":
                        self.assertEqual(snap_docs, [])
                    else:
                        self.assertEqual(len(snap_docs), 5)

        self.assertGreaterEqual(admin_rendered, 4)
        self.assertGreaterEqual(non_admin_or_detached, 6)

    def test_max_35_char_stream_name_fits_k8s_cronjob_and_job_name_limits(self) -> None:
        inst_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        stream_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml").read_text(encoding="utf-8"))
        stream_doc["stream"]["name"] = "a" + "b123456789" * 3 + "cd35"  # exactly 35 chars
        self.assertEqual(len(stream_doc["stream"]["name"]), 35)
        _, docs = self._render_from_dicts(inst_doc, stream_doc)
        violations = audit_snapshot_manifests(docs, inst_doc["installation"], stream_doc["stream"], self.compliance, self.python_pin)
        self.assertEqual(violations, [])

    def test_helm_lint_passes_with_admin_stream_values(self) -> None:
        proc = subprocess.run(
            [
                "helm",
                "lint",
                str(BOUNDARY_CHART),
                "-f",
                str(FIXTURES_DIR / "nordwerk" / "installation.yaml"),
                "-f",
                str(FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"helm lint failed for admin stream:\n{proc.stdout}\n{proc.stderr}")

    def test_schedule_derivation_and_fail_closed_invalid_snapshot_inputs(self) -> None:
        base_inst = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        base_stream = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml").read_text(encoding="utf-8"))

        for hours, expected in ((1, "0 * * * *"), (6, "0 */6 * * *"), (12, "0 */12 * * *"), (24, "0 0 * * *"), (48, "0 0 */2 * *"), (168, "0 0 */7 * *")):
            with self.subTest(everyHours=hours):
                inst = copy.deepcopy(base_inst)
                inst["installation"]["snapshots"]["everyHours"] = hours
                _, docs = self._render_from_dicts(inst, base_stream)
                cj = next(d for d in docs if d["kind"] == "CronJob")
                self.assertEqual(cj["spec"]["schedule"], expected)

        bad_cases: list[tuple[str, Any, str]] = [
            ("everyHours_zero", lambda i, s: i["installation"]["snapshots"].__setitem__("everyHours", 0), "everyHours"),
            ("everyHours_25", lambda i, s: i["installation"]["snapshots"].__setitem__("everyHours", 25), "everyHours=25"),
            ("everyHours_negative", lambda i, s: i["installation"]["snapshots"].__setitem__("everyHours", -4), "everyHours=-4"),
            ("keep_zero", lambda i, s: i["installation"]["snapshots"].__setitem__("keep", 0), "keep"),
            ("keep_negative", lambda i, s: i["installation"]["snapshots"].__setitem__("keep", -1), "keep=-1"),
            ("invalid_access", lambda i, s: s["stream"].__setitem__("access", "superadmin"), "invalid stream.access"),
            ("bad_registry_scheme", lambda i, s: i["installation"]["registry"].__setitem__("url", "http://bad.example"), "https:// or oci://"),
        ]
        for case_name, mutate, expected_err in bad_cases:
            with self.subTest(invalid_case=case_name):
                i_doc = copy.deepcopy(base_inst)
                s_doc = copy.deepcopy(base_stream)
                mutate(i_doc, s_doc)
                with tempfile.TemporaryDirectory() as tmp:
                    ip = Path(tmp) / "inst.yaml"
                    sp = Path(tmp) / "stream.yaml"
                    ip.write_text(yaml.safe_dump(i_doc, sort_keys=False), encoding="utf-8")
                    sp.write_text(yaml.safe_dump(s_doc, sort_keys=False), encoding="utf-8")
                    p = subprocess.run(
                        ["helm", "template", "vc-bad", str(BOUNDARY_CHART), "-f", str(ip), "-f", str(sp)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(p.returncode, 0, f"expected helm template failure for {case_name}")
                    self.assertIn(expected_err, p.stderr)

    def test_w7_disjoint_vocabulary_structural_equivalence_for_admin_snapshots(self) -> None:
        nw_inst = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        nw_stream = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml").read_text(encoding="utf-8"))

        replacements = sorted(
            [
                ("ws.nordwerk.example.org", "tenancy.meridian.example.invalid"),
                ("registry.nordwerk.example.org", "oci.meridian.example.invalid"),
                ("nw.example.org", "node.meridian.example.invalid"),
                ("ebs-vsc-delete", "csi-vsc-prune"),
                ("nordwerk-eu", "meridian-west"),
                ("nordwerk", "meridian"),
                ("versand", "dispatch-core"),
                ("status-feed", "event-feed"),
                ("fracht", "cargo-ns"),
                ("gp3-retain", "nvme-retain"),
            ],
            key=lambda pair: -len(pair[0]),
        )

        inst_beta = _substitute_tokens(copy.deepcopy(nw_inst), replacements)
        inst_beta["installation"]["pools"]["controlPlane"]["nodeSelector"] = {
            "node.meridian.example.invalid/pool": "cp-tier"
        }
        stream_beta = _substitute_tokens(copy.deepcopy(nw_stream), replacements)

        _, docs_alpha = self._render_from_dicts(nw_inst, nw_stream)
        _, docs_beta = self._render_from_dicts(inst_beta, stream_beta)

        snap_alpha = [d for d in docs_alpha if d.get("kind") in SNAPSHOT_KINDS]
        snap_beta = [d for d in docs_beta if d.get("kind") in SNAPSHOT_KINDS]
        self.assertEqual(len(snap_alpha), 5)
        self.assertEqual(len(snap_beta), 5)

        s = yaml.safe_dump(snap_alpha, sort_keys=True)
        for old, new in replacements:
            s = s.replace(old, new)
        s = s.replace(
            "node.meridian.example.invalid/pool: control-plane",
            "node.meridian.example.invalid/pool: cp-tier",
        )
        self.assertEqual(yaml.safe_load(s), snap_beta, "snapshot manifests differed outside input-derived fields (W7)")

    def test_planted_faults_are_rejected(self) -> None:
        nw_inst_p = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        nw_inst = yaml.safe_load(nw_inst_p.read_text(encoding="utf-8"))["installation"]
        admin_p = FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml"
        admin_stream = yaml.safe_load(admin_p.read_text(encoding="utf-8"))["stream"]
        gitops_p = FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml"
        gitops_stream = yaml.safe_load(gitops_p.read_text(encoding="utf-8"))["stream"]

        _, admin_docs = render_boundary([nw_inst_p, admin_p], "vc-versand")
        _, gitops_docs = render_boundary([nw_inst_p, gitops_p], "vc-lagerplanung")
        self.assertEqual(audit_snapshot_manifests(admin_docs, nw_inst, admin_stream, self.compliance, self.python_pin), [])
        self.assertEqual(audit_snapshot_manifests(gitops_docs, nw_inst, gitops_stream, self.compliance, self.python_pin), [])

        with self.subTest(fault="render snapshot CronJob for gitops Stream"):
            mutated = copy.deepcopy(gitops_docs)
            mutated.append(copy.deepcopy(next(d for d in admin_docs if d["kind"] == "CronJob")))
            v = audit_snapshot_manifests(mutated, nw_inst, gitops_stream, self.compliance, self.python_pin)
            self.assertTrue(any("SNAP_UNEXPECTED_FOR_NON_ADMIN" in m for m in v), v)

        with self.subTest(fault="render snapshot Job for detached admin Stream"):
            detached_stream = copy.deepcopy(admin_stream)
            detached_stream["lifecycle"] = "detached"
            v = audit_snapshot_manifests(admin_docs, nw_inst, detached_stream, self.compliance, self.python_pin)
            self.assertTrue(any("SNAP_UNEXPECTED_FOR_NON_ADMIN" in m for m in v), v)

        with self.subTest(fault="omit PreSync hook annotation"):
            mutated = copy.deepcopy(admin_docs)
            job = next(d for d in mutated if d["kind"] == "Job")
            del job["metadata"]["annotations"]["argocd.argoproj.io/hook"]
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance, self.python_pin)
            self.assertTrue(any("PRESYNC_HOOK_ANNOTATION" in m for m in v), v)

        with self.subTest(fault="grant update on statefulsets (W6 violation)"):
            mutated = copy.deepcopy(admin_docs)
            role = next(d for d in mutated if d["kind"] == "Role")
            sts_rule = next(r for r in role["rules"] if "statefulsets" in r["resources"])
            sts_rule["verbs"].append("update")
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance, self.python_pin)
            self.assertTrue(any("W6_RBAC_MUTATE_STATEFULSET" in m for m in v), v)

        with self.subTest(fault="grant get on secrets in snapshot Role"):
            mutated = copy.deepcopy(admin_docs)
            role = next(d for d in mutated if d["kind"] == "Role")
            role["rules"].append({"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]})
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance, self.python_pin)
            self.assertTrue(any("RBAC_FORBIDDEN_RESOURCE" in m for m in v), v)

        with self.subTest(fault="remove resourceNames scope from pods/exec"):
            mutated = copy.deepcopy(admin_docs)
            role = next(d for d in mutated if d["kind"] == "Role")
            exec_rule = next(r for r in role["rules"] if "pods/exec" in r["resources"])
            del exec_rule["resourceNames"]
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance, self.python_pin)
            self.assertTrue(any("RBAC_UNSCOPED_PODS" in m for m in v), v)

        with self.subTest(fault="remove resourceNames scope from persistentvolumeclaims"):
            mutated = copy.deepcopy(admin_docs)
            role = next(d for d in mutated if d["kind"] == "Role")
            pvc_rule = next(r for r in role["rules"] if "persistentvolumeclaims" in r["resources"])
            del pvc_rule["resourceNames"]
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance, self.python_pin)
            self.assertTrue(any("RBAC_UNSCOPED_PVC" in m for m in v), v)

        with self.subTest(fault="omit workspace-control-plane priorityClassName"):
            mutated = copy.deepcopy(admin_docs)
            cj = next(d for d in mutated if d["kind"] == "CronJob")
            cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]["priorityClassName"] = "workspace-workload"
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance, self.python_pin)
            self.assertTrue(any("A3_PRIORITY_CLASS" in m for m in v), v)

        with self.subTest(fault="inject vcluster.loft.sh/managed-by marker label on snapshot pod (U3/W17)"):
            mutated = copy.deepcopy(admin_docs)
            job = next(d for d in mutated if d["kind"] == "Job")
            job["spec"]["template"]["metadata"]["labels"]["vcluster.loft.sh/managed-by"] = "vc-versand"
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance, self.python_pin)
            self.assertTrue(any("U3_W17_MARKER_LABEL" in m for m in v), v)

        with self.subTest(fault="set concurrencyPolicy Allow on CronJob"):
            mutated = copy.deepcopy(admin_docs)
            cj = next(d for d in mutated if d["kind"] == "CronJob")
            cj["spec"]["concurrencyPolicy"] = "Allow"
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance, self.python_pin)
            self.assertTrue(any("CRONJOB_CONCURRENCY" in m for m in v), v)

        with self.subTest(fault="weaken restricted PSS readOnlyRootFilesystem"):
            mutated = copy.deepcopy(admin_docs)
            job = next(d for d in mutated if d["kind"] == "Job")
            job["spec"]["template"]["spec"]["containers"][0]["securityContext"]["readOnlyRootFilesystem"] = False
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance, self.python_pin)
            self.assertTrue(any("U7_RO_ROOTFS" in m for m in v), v)

        with self.subTest(fault="unpinned container image digest"):
            mutated = copy.deepcopy(admin_docs)
            cj = next(d for d in mutated if d["kind"] == "CronJob")
            cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["image"] = "registry.nordwerk.example.org/library/python:3.14-alpine"
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance, self.python_pin)
            self.assertTrue(any("W32_SNAP_UNPINNED" in m for m in v), v)

    def test_dry_run_drill_sqlite_wal_and_mock_presync_runner(self) -> None:
        report = DRILL.run_dry_run_drill()
        self.assertEqual(report["status"], "pass")
        self.assertEqual(report["sqlite_wal_online_backup"]["integrity_check"], "ok")
        self.assertTrue(report["sqlite_wal_online_backup"]["wal_present_during_backup"])
        for scenario, outcome in report["runner_scenarios"].items():
            self.assertEqual(outcome, "pass", f"scenario {scenario} failed")


if __name__ == "__main__":
    unittest.main()
