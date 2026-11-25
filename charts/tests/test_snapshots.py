#!/usr/bin/env python3
# Feature: WS9
"""Offline manifest, RBAC, PreSync wave ordering, quota-headroom, W6/W7/W32/W39, planted-fault, and mock runner tests."""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import importlib.util
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any
import unittest

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
BOUNDARY_CHART = REPO_ROOT / "charts" / "boundary"
VCLUSTER_VALUES_CHART = REPO_ROOT / "charts" / "vcluster-values"
FIXTURES_DIR = REPO_ROOT / "fixtures"
CHECK_RULES_PATH = REPO_ROOT / "tools" / "check-rules" / "check_rules.py"
SUPPLY_CHAIN_TEST_PATH = REPO_ROOT / "charts" / "tests" / "test_supply_chain.py"
SNAPSHOT_DRILL_PATH = REPO_ROOT / "harness" / "probes" / "snapshots" / "snapshot_drill.py"

SHA256_IMAGE_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
SNAPSHOT_KINDS: frozenset[str] = frozenset({"ServiceAccount", "Role", "RoleBinding", "CronJob", "Job"})
FORBIDDEN_RBAC_RESOURCES: frozenset[str] = frozenset(
    {"secrets", "configmaps", "namespaces", "persistentvolumes", "nodes", "clusterroles", "*"}
)


def _is_controller_stream_rbac(doc: dict[str, Any], expected_ns: str) -> bool:
    meta = doc.get("metadata") or {}
    labels = meta.get("labels") or {}
    annotations = meta.get("annotations") or {}
    return (
        doc.get("kind") in ("Role", "RoleBinding")
        and meta.get("name") == "workspace-controller"
        and meta.get("namespace") == expected_ns
        and labels.get("app.kubernetes.io/component") == "workspace-controller"
        and labels.get("app.kubernetes.io/name") != "control-plane-snapshot"
        and "argocd.argoproj.io/hook" not in annotations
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


def render_chart(chart_dir: Path, value_files: list[Path], release_name: str) -> tuple[str, list[dict[str, Any]]]:
    cmd = ["helm", "template", release_name, str(chart_dir)]
    for vf in value_files:
        cmd.extend(["-f", str(vf)])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise AssertionError(f"helm template failed (rc={proc.returncode}):\n{proc.stderr}")
    docs = [d for d in yaml.safe_load_all(proc.stdout) if d is not None]
    return proc.stdout, docs


def render_boundary(value_files: list[Path], release_name: str) -> tuple[str, list[dict[str, Any]]]:
    return render_chart(BOUNDARY_CHART, value_files, release_name)


def parse_cpu_millicores(qty: str) -> int:
    s = str(qty).strip()
    if s.endswith("m"):
        return int(s[:-1])
    return round(float(s) * 1000)


def parse_byte_quantity(qty: str) -> int:
    multipliers = {
        "Ki": 1024,
        "Mi": 1024**2,
        "Gi": 1024**3,
        "Ti": 1024**4,
        "k": 1000,
        "M": 1000**2,
        "G": 1000**3,
        "T": 1000**4,
        "": 1,
    }
    m = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)([A-Za-z]*)", str(qty).strip())
    if not m or m.group(2) not in multipliers:
        raise ValueError(f"invalid byte quantity {qty!r}")
    return round(float(m.group(1)) * multipliers[m.group(2)])


def effective_pod_resources(containers: list[dict[str, Any]], init_containers: list[dict[str, Any]] | None = None) -> dict[str, dict[str, int]]:
    """Computes Kubernetes effective Pod requests/limits = max(sum(containers), max(initContainers))."""
    out: dict[str, dict[str, int]] = {"requests": {"cpu": 0, "memory": 0}, "limits": {"cpu": 0, "memory": 0}}
    for section in ("requests", "limits"):
        c_cpu = sum(parse_cpu_millicores((c.get("resources") or {}).get(section, {}).get("cpu", "0")) for c in containers)
        c_mem = sum(parse_byte_quantity((c.get("resources") or {}).get(section, {}).get("memory", "0")) for c in containers)
        i_cpu = max(
            (parse_cpu_millicores((c.get("resources") or {}).get(section, {}).get("cpu", "0")) for c in (init_containers or [])),
            default=0,
        )
        i_mem = max(
            (parse_byte_quantity((c.get("resources") or {}).get(section, {}).get("memory", "0")) for c in (init_containers or [])),
            default=0,
        )
        out[section]["cpu"] = max(c_cpu, i_cpu)
        out[section]["memory"] = max(c_mem, i_mem)
    return out


def expected_cron_schedule_and_gate(every_hours: int) -> tuple[str, str]:
    if every_hours == 1:
        return "0 * * * *", "false"
    if 1 < every_hours < 24 and 24 % every_hours == 0:
        return f"0 */{every_hours} * * *", "false"
    if every_hours == 24:
        return "0 0 * * *", "false"
    return "0 * * * *", "true"


def expected_snapshot_image(inst: dict[str, Any], stream: dict[str, Any]) -> str:
    return str(inst["rings"][str(stream["ring"])]["images"]["snapshot"])


def _audit_role_rules(
    role: dict[str, Any],
    *,
    release: str,
    context: str,
) -> list[str]:
    violations: list[str] = []
    rules = role.get("rules") or []
    expected_rules: list[tuple[list[str], list[str], list[str] | None, list[str]]] = [
        (["apps"], ["statefulsets"], [release], ["get"]),
        ([""], ["persistentvolumeclaims"], [f"data-{release}-0"], ["get"]),
        ([""], ["pods"], [f"{release}-0"], ["get"]),
        ([""], ["pods/exec"], [f"{release}-0"], ["get", "create"]),
        (["snapshot.storage.k8s.io"], ["volumesnapshots"], None, ["get", "list", "create", "delete"]),
        (["coordination.k8s.io"], ["leases"], None, ["create"]),
        (["coordination.k8s.io"], ["leases"], [f"{release}-snapshot-lock"], ["get", "update", "delete"]),
    ]

    seen_rules: set[tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...] | None, tuple[str, ...]]] = set()
    for idx, rule in enumerate(rules):
        groups = tuple(rule.get("apiGroups") or [])
        resources = tuple(rule.get("resources") or [])
        res_names = tuple(rule["resourceNames"]) if "resourceNames" in rule else None
        verbs = tuple(rule.get("verbs") or [])

        for r in resources:
            if r.lower() in FORBIDDEN_RBAC_RESOURCES:
                violations.append(f"RBAC_FORBIDDEN_RESOURCE {context}.rule[{idx}]: resource {r!r} is forbidden")
        if "statefulsets" in resources and (set(verbs) - {"get"}):
            violations.append(f"W6_RBAC_MUTATE_STATEFULSET {context}.rule[{idx}]: statefulsets verbs={verbs!r} (get only)")
        if ("pods" in resources or "pods/exec" in resources) and res_names != (f"{release}-0",):
            violations.append(f"RBAC_UNSCOPED_PODS {context}.rule[{idx}]: must scope resourceNames to [{release}-0]")
        if "leases" in resources and set(verbs) - {"create"} and res_names != (f"{release}-snapshot-lock",):
            violations.append(f"RBAC_UNSCOPED_LEASE {context}.rule[{idx}]: must scope resourceNames to [{release}-snapshot-lock]")
        if "persistentvolumeclaims" in resources and res_names != (f"data-{release}-0",):
            violations.append(f"RBAC_UNSCOPED_PVC {context}.rule[{idx}]: must scope resourceNames to [data-{release}-0]")
        if "*" in groups or "*" in verbs:
            violations.append(f"RBAC_WILDCARD {context}.rule[{idx}]: wildcard apiGroups/verbs forbidden")
        seen_rules.add((groups, resources, res_names, verbs))

    expected_set = {
        (tuple(g), tuple(r), tuple(rn) if rn is not None else None, tuple(v))
        for g, r, rn, v in expected_rules
    }
    if seen_rules != expected_set:
        violations.append(f"RBAC_RULE_SET_MISMATCH {context}: expected {sorted(expected_set, key=repr)!r}, found {sorted(seen_rules, key=repr)!r}")
    return violations


def _audit_snapshot_pod_template(
    tmpl: dict[str, Any],
    *,
    inst: dict[str, Any],
    stream: dict[str, Any],
    expected_sa: str,
    expected_component: str,
    expected_mode: str,
    expected_interval_gate: str,
    expected_image: str,
    forbidden_patterns: list[str],
    context: str,
) -> list[str]:
    violations: list[str] = []
    name = stream["name"]
    ns = f"stream-{name}"
    release = f"vc-{name}"
    prefix = inst["labelPrefix"]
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
    if pspec.get("serviceAccountName") != expected_sa:
        violations.append(f"SNAP_SA_NAME {context}: expected {expected_sa!r}, found {pspec.get('serviceAccountName')!r}")
    if pspec.get("automountServiceAccountToken") is not True:
        violations.append(f"SNAP_SA_TOKEN {context}: snapshot pod must opt in to automountServiceAccountToken: true")
    if pspec.get("restartPolicy") != "Never":
        violations.append(f"SNAP_RESTART_POLICY {context}: expected Never, found {pspec.get('restartPolicy')!r}")
    if pspec.get("priorityClassName") != "workspace-control-plane":
        violations.append(f"A3_PRIORITY_CLASS {context}: must use workspace-control-plane")
    if pspec.get("nodeSelector") != inst["pools"]["controlPlane"]["nodeSelector"]:
        violations.append(f"A1_NODE_SELECTOR {context}: must use pools.controlPlane.nodeSelector")
    expected_cp_tols = inst["pools"]["controlPlane"].get("tolerations")
    if expected_cp_tols:
        if pspec.get("tolerations") != expected_cp_tols:
            violations.append(
                f"U10_SNAP_TOLERATIONS {context}: expected {expected_cp_tols!r}, found {pspec.get('tolerations')!r}"
            )
    elif "tolerations" in pspec:
        violations.append(
            f"U10_SNAP_UNEXPECTED_TOLERATIONS {context}: expected omitted tolerations, found {pspec.get('tolerations')!r}"
        )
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
        "SNAPSHOT_EVERY_HOURS": str(inst["snapshots"]["everyHours"]),
        "SNAPSHOT_INTERVAL_GATE": expected_interval_gate,
        "LABEL_PREFIX": prefix,
        "TARGET_VCLUSTER_IMAGE": ring["images"]["vcluster"],
        "TARGET_KUBERNETES_IMAGE": ring["images"]["kubernetes"],
        "TARGET_KUBERNETES_VERSION": ring["kubernetesVersion"],
        "LOCK_NAME": f"{release}-snapshot-lock",
        "INSTALLATION_NAME": inst["name"],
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


def _audit_run_budget(job_spec: dict[str, Any], context: str) -> list[str]:
    """Every bounded wait of one run fits activeDeadlineSeconds, and the Lease outlives a killed run (SPEC.md section 10.1)."""
    containers = (((job_spec.get("template") or {}).get("spec") or {}).get("containers")) or [{}]
    env = {e.get("name"): e.get("value") for e in containers[0].get("env") or []}
    try:
        lock_wait, stage, wait = (float(env[k]) for k in ("LOCK_WAIT_SECONDS", "STAGE_TIMEOUT_SECONDS", "WAIT_TIMEOUT_SECONDS"))
        lock_seconds = float(env["LOCK_SECONDS"])
    except (KeyError, TypeError, ValueError):
        return [f"RUN_BUDGET_ENV {context}: Lease and wait bounds missing from env"]
    deadline = float(job_spec.get("activeDeadlineSeconds") or 0)
    problems = []
    if lock_wait + stage + 60 + wait > deadline:
        problems.append(f"RUN_BUDGET {context}: waits {lock_wait}+{stage}+60+{wait}s exceed activeDeadlineSeconds={deadline}")
    if lock_seconds <= deadline:
        problems.append(f"RUN_LEASE {context}: Lease duration {lock_seconds}s must outlive activeDeadlineSeconds={deadline}")
    return problems


def audit_snapshot_manifests(
    docs: list[dict[str, Any]],
    inst: dict[str, Any],
    stream: dict[str, Any],
    compliance: dict[str, Any],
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

    excluded_ctrl_rbac = [d for d in docs if _is_controller_stream_rbac(d, ns)]
    ctrl_roles = [d for d in excluded_ctrl_rbac if d.get("kind") == "Role"]
    ctrl_rbs = [d for d in excluded_ctrl_rbac if d.get("kind") == "RoleBinding"]
    if len(ctrl_roles) > 1:
        violations.append(f"SNAP_DUPLICATE_CTRL_ROLE: found {len(ctrl_roles)} workspace-controller Roles")
    if len(ctrl_rbs) > 1:
        violations.append(f"SNAP_DUPLICATE_CTRL_RB: found {len(ctrl_rbs)} workspace-controller RoleBindings")

    snap_docs = [d for d in docs if d.get("kind") in SNAPSHOT_KINDS and not _is_controller_stream_rbac(d, ns)]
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
        ("ServiceAccount", presync_name),
        ("Role", presync_name),
        ("RoleBinding", presync_name),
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

    # 1. Sync-phase CronJob RBAC.
    for obj_kind, obj_name in (("ServiceAccount", sa_name), ("ServiceAccount", presync_name)):
        sa = by_key.get((obj_kind, obj_name))
        if sa is not None and sa.get("automountServiceAccountToken") is not False:
            violations.append(f"SNAP_SA_DEFAULT_AUTOMOUNT {obj_name}: must default automountServiceAccountToken: false")

    cron_role = by_key.get(("Role", sa_name))
    if cron_role is not None:
        violations.extend(_audit_role_rules(cron_role, release=release, context="CronRole"))
    presync_role = by_key.get(("Role", presync_name))
    if presync_role is not None:
        violations.extend(_audit_role_rules(presync_role, release=release, context="PreSyncRole"))

    for rb_name in (sa_name, presync_name):
        rb = by_key.get(("RoleBinding", rb_name))
        if rb is not None:
            if rb.get("subjects") != [{"kind": "ServiceAccount", "name": rb_name, "namespace": ns}]:
                violations.append(f"RBAC_SUBJECT_MISMATCH {rb_name}: {rb.get('subjects')!r}")
            if rb.get("roleRef") != {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": rb_name}:
                violations.append(f"RBAC_ROLEREF_MISMATCH {rb_name}: {rb.get('roleRef')!r}")

    # 2. PreSync hook-phase RBAC ordering annotations (wave -1 before wave 0 Job, fixing B1).
    for hook_kind in ("ServiceAccount", "Role", "RoleBinding"):
        obj = by_key.get((hook_kind, presync_name))
        if obj is not None:
            ann = (obj.get("metadata") or {}).get("annotations") or {}
            if ann.get("argocd.argoproj.io/hook") != "PreSync":
                violations.append(f"PRESYNC_RBAC_HOOK {hook_kind}/{presync_name}: missing hook: PreSync")
            if ann.get("argocd.argoproj.io/hook-delete-policy") != "BeforeHookCreation,HookSucceeded,HookFailed":
                violations.append(
                    f"PRESYNC_RBAC_DELETE_POLICY {hook_kind}/{presync_name}: hook RBAC must go after every sync "
                    "(BeforeHookCreation,HookSucceeded,HookFailed)"
                )
            if ann.get("argocd.argoproj.io/sync-wave") != "-1":
                violations.append(f"PRESYNC_RBAC_WAVE {hook_kind}/{presync_name}: expected sync-wave '-1'")

    exp_img = expected_snapshot_image(inst, stream)
    exp_sched, exp_gate = expected_cron_schedule_and_gate(int(inst["snapshots"]["everyHours"]))

    # 3. Scheduled CronJob.
    cj = by_key.get(("CronJob", sa_name))
    if cj is not None:
        if len(sa_name) > 52:
            violations.append(f"CRONJOB_NAME_LEN: {sa_name!r} exceeds Kubernetes 52-char CronJob limit")
        cjspec = cj.get("spec") or {}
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
        violations.extend(_audit_run_budget(jtmpl, "CronJob"))
        if "ttlSecondsAfterFinished" in jtmpl:
            violations.append("CRONJOB_TTL_SHADOWS_HISTORY: omit ttlSecondsAfterFinished so failedJobsHistoryLimit retains evidence")
        violations.extend(
            _audit_snapshot_pod_template(
                jtmpl.get("template") or {},
                inst=inst,
                stream=stream,
                expected_sa=sa_name,
                expected_component="scheduled-snapshot",
                expected_mode="scheduled",
                expected_interval_gate=exp_gate,
                expected_image=exp_img,
                forbidden_patterns=forbidden_patterns,
                context="CronJob",
            )
        )

    # 4. Argo CD PreSync hook Job (wave 0).
    job = by_key.get(("Job", presync_name))
    if job is not None:
        if len(presync_name) > 58:
            violations.append(f"PRESYNC_NAME_LEN: {presync_name!r} leaves <5 chars for pod suffix")
        ann = (job.get("metadata") or {}).get("annotations") or {}
        if ann.get("argocd.argoproj.io/hook") != "PreSync":
            violations.append(f"PRESYNC_HOOK_ANNOTATION: expected 'PreSync', found {ann.get('argocd.argoproj.io/hook')!r}")
        if ann.get("argocd.argoproj.io/hook-delete-policy") != "BeforeHookCreation,HookSucceeded":
            violations.append(
                "PRESYNC_DELETE_POLICY: expected 'BeforeHookCreation,HookSucceeded', "
                f"found {ann.get('argocd.argoproj.io/hook-delete-policy')!r}"
            )
        if ann.get("argocd.argoproj.io/sync-wave") != "0":
            violations.append(f"PRESYNC_JOB_WAVE: expected sync-wave '0', found {ann.get('argocd.argoproj.io/sync-wave')!r}")
        jspec = job.get("spec") or {}
        violations.extend(_audit_run_budget(jspec, "PreSyncJob"))
        if not isinstance(jspec.get("ttlSecondsAfterFinished"), int) or jspec["ttlSecondsAfterFinished"] <= 0:
            violations.append("PRESYNC_TTL: a failed hook Job must expire (ttlSecondsAfterFinished), also after a detach")
        if jspec.get("backoffLimit") != 0:
            violations.append(f"PRESYNC_BACKOFF_LIMIT: expected 0 so failures block sync fast, found {jspec.get('backoffLimit')!r}")
        violations.extend(
            _audit_snapshot_pod_template(
                jspec.get("template") or {},
                inst=inst,
                stream=stream,
                expected_sa=presync_name,
                expected_component="presync-snapshot",
                expected_mode="presync",
                expected_interval_gate="false",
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
                    violations = audit_snapshot_manifests(docs, inst, stream, self.compliance)
                    self.assertEqual(violations, [], f"snapshot violations: {violations}")
                    if stream["access"] == "admin" and stream["lifecycle"] != "detached":
                        admin_rendered += 1
                    else:
                        non_admin_or_detached += 1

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
                    violations = audit_snapshot_manifests(docs, inst, s_copy["stream"], self.compliance)
                    self.assertEqual(violations, [], f"synthesized {synth_lc} violations: {violations}")
                    synth_ns = f"stream-{s_copy['stream']['name']}"
                    snap_docs = [
                        d for d in docs if d.get("kind") in SNAPSHOT_KINDS and not _is_controller_stream_rbac(d, synth_ns)
                    ]
                    if synth_lc == "detached":
                        self.assertEqual(snap_docs, [])
                    else:
                        self.assertEqual(len(snap_docs), 8)

        self.assertGreaterEqual(admin_rendered, 4)
        self.assertGreaterEqual(non_admin_or_detached, 6)

    def test_runner_image_comes_only_from_ring_snapshot_image(self) -> None:
        """SPEC.md section 4.2: rings[ring].images.snapshot is the sole source of the runner image."""
        template = (BOUNDARY_CHART / "templates" / "snapshots.yaml").read_text(encoding="utf-8")
        self.assertNotRegex(template, r"sha256:[0-9a-f]{64}", "snapshots.yaml must not carry a literal image digest")
        self.assertNotIn("python:", template)

        nw_inst = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        nw_stream = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml").read_text(encoding="utf-8"))
        ring_key = str(nw_stream["stream"]["ring"])
        custom_img = f"registry.nordwerk.example.org/custom/python:{self.python_pin}"
        nw_inst["installation"]["rings"][ring_key]["images"]["snapshot"] = custom_img
        _, custom_docs = self._render_from_dicts(nw_inst, nw_stream)
        self.assertEqual(audit_snapshot_manifests(custom_docs, nw_inst["installation"], nw_stream["stream"], self.compliance), [])
        for kind in ("CronJob", "Job"):
            obj = next(d for d in custom_docs if d["kind"] == kind)
            spec = obj["spec"]["jobTemplate"]["spec"]["template"]["spec"] if kind == "CronJob" else obj["spec"]["template"]["spec"]
            self.assertEqual(spec["containers"][0]["image"], custom_img)

        def render_err(inst_doc: dict[str, Any], stream_doc: dict[str, Any]) -> str:
            with self.assertRaises(AssertionError) as ctx:
                self._render_from_dicts(inst_doc, stream_doc)
            return str(ctx.exception)

        with self.subTest(fault="admin Stream on a ring without images.snapshot"):
            missing = copy.deepcopy(nw_inst)
            del missing["installation"]["rings"][ring_key]["images"]["snapshot"]
            self.assertIn(f"installation.rings[{ring_key}].images.snapshot is required", render_err(missing, nw_stream))
        with self.subTest(fault="tag-only images.snapshot"):
            tagged = copy.deepcopy(nw_inst)
            tagged["installation"]["rings"][ring_key]["images"]["snapshot"] = "registry.nordwerk.example.org/custom/python:3.14"
            self.assertIn("must include an immutable @sha256", render_err(tagged, nw_stream))
        with self.subTest(fault="image without a registry host, or with text around it"):
            for bad in ("python@sha256:" + "a" * 64, "x registry.nordwerk.example.org/p@sha256:" + "a" * 64):
                broken = copy.deepcopy(nw_inst)
                broken["installation"]["rings"][ring_key]["images"]["snapshot"] = bad
                self.assertIn("must include an immutable @sha256", render_err(broken, nw_stream))
        with self.subTest(fault="counter-example fixture fixtures/snapshot-image-invalid (check refuses it first, W39)"):
            bad_dir = FIXTURES_DIR / "snapshot-image-invalid"
            bad_inst = yaml.safe_load((bad_dir / "installation.yaml").read_text(encoding="utf-8"))
            studio = yaml.safe_load((bad_dir / "streams" / "studio.yaml").read_text(encoding="utf-8"))
            self.assertEqual(studio["stream"]["access"], "admin")
            self.assertIn("images.snapshot is required", render_err(bad_inst, studio))
        with self.subTest(case="gitops Stream needs no images.snapshot"):
            gitops = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "lagerplanung.yaml").read_text(encoding="utf-8"))
            self.assertEqual(gitops["stream"]["access"], "gitops")
            missing = copy.deepcopy(nw_inst)
            for ring in missing["installation"]["rings"].values():
                ring["images"].pop("snapshot", None)
            _, docs = self._render_from_dicts(missing, gitops)
            self.assertFalse(any(d.get("kind") in ("CronJob", "Job") for d in docs))

    def test_control_plane_quota_headroom_across_all_sizes_for_4_pods(self) -> None:
        """Verifies SPEC.md §5.1 / W23: CP + CoreDNS + CronJob + PreSync effective limits fit every size with headroom."""
        for fixture_name, stream_file in (("nordwerk", "versand.yaml"), ("suedlicht", "beacon-lab.yaml")):
            inst_doc = yaml.safe_load((FIXTURES_DIR / fixture_name / "installation.yaml").read_text(encoding="utf-8"))
            stream_doc = yaml.safe_load((FIXTURES_DIR / fixture_name / "streams" / stream_file).read_text(encoding="utf-8"))
            for size_name in sorted(inst_doc["installation"]["sizes"].keys()):
                with self.subTest(fixture=fixture_name, size=size_name):
                    s_copy = copy.deepcopy(stream_doc)
                    s_copy["stream"]["size"] = size_name
                    rel = f"vc-{s_copy['stream']['name']}"
                    with tempfile.TemporaryDirectory() as tmp:
                        ip = Path(tmp) / "inst.yaml"
                        sp = Path(tmp) / "stream.yaml"
                        ip.write_text(yaml.safe_dump(inst_doc, sort_keys=False), encoding="utf-8")
                        sp.write_text(yaml.safe_dump(s_copy, sort_keys=False), encoding="utf-8")
                        _, b_docs = render_chart(BOUNDARY_CHART, [ip, sp], rel)
                        _, v_docs = render_chart(VCLUSTER_VALUES_CHART, [ip, sp], rel)

                    v_vals = v_docs[0]
                    cp_quota = next(d for d in b_docs if d["kind"] == "ResourceQuota" and d["metadata"]["name"] == "control-plane-quota")
                    hard = cp_quota["spec"]["hard"]

                    cp_pod = effective_pod_resources(
                        [{"resources": v_vals["controlPlane"]["statefulSet"]["resources"]}],
                        [{"resources": v_vals["controlPlane"]["distro"]["k8s"]["resources"]}],
                    )
                    coredns_dep = next(d for d in b_docs if d["kind"] == "Deployment" and d["metadata"]["name"] == "coredns")
                    coredns_pod = effective_pod_resources(coredns_dep["spec"]["template"]["spec"]["containers"])
                    cj = next(d for d in b_docs if d["kind"] == "CronJob")
                    cj_pod = effective_pod_resources(cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"])
                    job = next(d for d in b_docs if d["kind"] == "Job")
                    job_pod = effective_pod_resources(job["spec"]["template"]["spec"]["containers"])

                    all_pods = [cp_pod, coredns_pod, cj_pod, job_pod]
                    self.assertLessEqual(len(all_pods), int(hard["pods"]))
                    for sec in ("requests", "limits"):
                        total_cpu = sum(p[sec]["cpu"] for p in all_pods)
                        total_mem = sum(p[sec]["memory"] for p in all_pods)
                        quota_cpu = parse_cpu_millicores(hard[f"{sec}.cpu"])
                        quota_mem = parse_byte_quantity(hard[f"{sec}.memory"])
                        self.assertLess(
                            total_cpu,
                            quota_cpu,
                            f"{fixture_name}/{size_name} {sec}.cpu={total_cpu}m leaves zero headroom against quota {quota_cpu}m",
                        )
                        self.assertLess(
                            total_mem,
                            quota_mem,
                            f"{fixture_name}/{size_name} {sec}.memory={total_mem} leaves zero headroom against quota {quota_mem}",
                        )

    def test_max_35_char_stream_name_fits_k8s_cronjob_and_job_name_limits(self) -> None:
        inst_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "installation.yaml").read_text(encoding="utf-8"))
        stream_doc = yaml.safe_load((FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml").read_text(encoding="utf-8"))
        stream_doc["stream"]["name"] = "a" + "b123456789" * 3 + "cd35"  # exactly 35 chars
        self.assertEqual(len(stream_doc["stream"]["name"]), 35)
        _, docs = self._render_from_dicts(inst_doc, stream_doc)
        violations = audit_snapshot_manifests(docs, inst_doc["installation"], stream_doc["stream"], self.compliance)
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

        for hours, expected_sched, expected_gate in (
            (1, "0 * * * *", "false"),
            (6, "0 */6 * * *", "false"),
            (12, "0 */12 * * *", "false"),
            (24, "0 0 * * *", "false"),
            (5, "0 * * * *", "true"),
            (23, "0 * * * *", "true"),
            (36, "0 * * * *", "true"),
            (168, "0 * * * *", "true"),
        ):
            with self.subTest(everyHours=hours):
                inst = copy.deepcopy(base_inst)
                inst["installation"]["snapshots"]["everyHours"] = hours
                _, docs = self._render_from_dicts(inst, base_stream)
                cj = next(d for d in docs if d["kind"] == "CronJob")
                self.assertEqual(cj["spec"]["schedule"], expected_sched)
                env_map = {e["name"]: e["value"] for e in cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["env"]}
                self.assertEqual(env_map["SNAPSHOT_INTERVAL_GATE"], expected_gate)
                self.assertEqual(env_map["SNAPSHOT_EVERY_HOURS"], str(hours))

        bad_cases: list[tuple[str, Any, str]] = [
            ("everyHours_zero", lambda i, s: i["installation"]["snapshots"].__setitem__("everyHours", 0), "everyHours"),
            ("everyHours_negative", lambda i, s: i["installation"]["snapshots"].__setitem__("everyHours", -4), "everyHours=-4"),
            ("keep_zero", lambda i, s: i["installation"]["snapshots"].__setitem__("keep", 0), "keep"),
            ("keep_negative", lambda i, s: i["installation"]["snapshots"].__setitem__("keep", -1), "keep=-1"),
            ("invalid_access", lambda i, s: s["stream"].__setitem__("access", "superadmin"), "invalid stream.access"),
            ("bad_registry_scheme", lambda i, s: i["installation"]["registry"].__setitem__("url", "http://bad.example"), "https:// or oci://"),
            (
                "unpinned_explicit_snapshot_image",
                lambda i, s: i["installation"]["rings"]["0"]["images"].__setitem__("snapshot", "registry.nordwerk.example.org/mirror/library/python:3.14"),
                "immutable @sha256",
            ),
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

        alpha_ns = f"stream-{nw_stream['stream']['name']}"
        beta_ns = f"stream-{stream_beta['stream']['name']}"
        snap_alpha = [
            d for d in docs_alpha if d.get("kind") in SNAPSHOT_KINDS and not _is_controller_stream_rbac(d, alpha_ns)
        ]
        snap_beta = [
            d for d in docs_beta if d.get("kind") in SNAPSHOT_KINDS and not _is_controller_stream_rbac(d, beta_ns)
        ]
        self.assertEqual(len(snap_alpha), 8)
        self.assertEqual(len(snap_beta), 8)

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
        self.assertEqual(audit_snapshot_manifests(admin_docs, nw_inst, admin_stream, self.compliance), [])
        self.assertEqual(audit_snapshot_manifests(gitops_docs, nw_inst, gitops_stream, self.compliance), [])

        with self.subTest(fault="render snapshot CronJob for gitops Stream"):
            mutated = copy.deepcopy(gitops_docs)
            mutated.append(copy.deepcopy(next(d for d in admin_docs if d["kind"] == "CronJob")))
            v = audit_snapshot_manifests(mutated, nw_inst, gitops_stream, self.compliance)
            self.assertTrue(any("SNAP_UNEXPECTED_FOR_NON_ADMIN" in m for m in v), v)

        with self.subTest(fault="render snapshot Job for detached admin Stream"):
            detached_stream = copy.deepcopy(admin_stream)
            detached_stream["lifecycle"] = "detached"
            v = audit_snapshot_manifests(admin_docs, nw_inst, detached_stream, self.compliance)
            self.assertTrue(any("SNAP_UNEXPECTED_FOR_NON_ADMIN" in m for m in v), v)

        with self.subTest(fault="omit PreSync hook annotation on Job"):
            mutated = copy.deepcopy(admin_docs)
            job = next(d for d in mutated if d["kind"] == "Job")
            del job["metadata"]["annotations"]["argocd.argoproj.io/hook"]
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance)
            self.assertTrue(any("PRESYNC_HOOK_ANNOTATION" in m for m in v), v)

        with self.subTest(fault="omit PreSync wave -1 annotation on hook ServiceAccount (B1 regression)"):
            mutated = copy.deepcopy(admin_docs)
            sa = next(d for d in mutated if d["kind"] == "ServiceAccount" and d["metadata"]["name"] == "vc-versand-presync-snapshot")
            del sa["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"]
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance)
            self.assertTrue(any("PRESYNC_RBAC_WAVE" in m for m in v), v)

        with self.subTest(fault="hook Role kept after a sync (orphaned on detach)"):
            mutated = copy.deepcopy(admin_docs)
            role = next(d for d in mutated if d["kind"] == "Role" and d["metadata"]["name"] == "vc-versand-presync-snapshot")
            role["metadata"]["annotations"]["argocd.argoproj.io/hook-delete-policy"] = "BeforeHookCreation"
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance)
            self.assertTrue(any("PRESYNC_RBAC_DELETE_POLICY" in m for m in v), v)

        with self.subTest(fault="failed hook Job never expires"):
            mutated = copy.deepcopy(admin_docs)
            del next(d for d in mutated if d["kind"] == "Job")["spec"]["ttlSecondsAfterFinished"]
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance)
            self.assertTrue(any("PRESYNC_TTL" in m for m in v), v)

        with self.subTest(fault="grant update on statefulsets (W6 violation)"):
            mutated = copy.deepcopy(admin_docs)
            role = next(d for d in mutated if d["kind"] == "Role" and d["metadata"]["name"] == "vc-versand-snapshot")
            sts_rule = next(r for r in role["rules"] if "statefulsets" in r["resources"])
            sts_rule["verbs"].append("update")
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance)
            self.assertTrue(any("W6_RBAC_MUTATE_STATEFULSET" in m for m in v), v)

        with self.subTest(fault="grant get on secrets in PreSync Role"):
            mutated = copy.deepcopy(admin_docs)
            role = next(d for d in mutated if d["kind"] == "Role" and d["metadata"]["name"] == "vc-versand-presync-snapshot")
            role["rules"].append({"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]})
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance)
            self.assertTrue(any("RBAC_FORBIDDEN_RESOURCE" in m for m in v), v)

        with self.subTest(fault="disguised snapshot or PreSync Role named workspace-controller cannot evade audit"):
            for label_mode, extra_meta in (
                ("snapshot-label", {"labels": {"app.kubernetes.io/component": "workspace-controller", "app.kubernetes.io/name": "control-plane-snapshot"}}),
                ("presync-hook", {"labels": {"app.kubernetes.io/component": "workspace-controller"}, "annotations": {"argocd.argoproj.io/hook": "PreSync"}}),
                ("wrong-namespace", {"namespace": "stream-other", "labels": {"app.kubernetes.io/component": "workspace-controller"}}),
            ):
                mutated = copy.deepcopy(gitops_docs)
                fake_role: dict[str, Any] = {
                    "apiVersion": "rbac.authorization.k8s.io/v1",
                    "kind": "Role",
                    "metadata": {"name": "workspace-controller", "namespace": "stream-lagerplanung", **extra_meta},
                    "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}],
                }
                mutated.append(fake_role)
                v = audit_snapshot_manifests(mutated, nw_inst, gitops_stream, self.compliance)
                self.assertTrue(
                    any("SNAP_UNEXPECTED_FOR_NON_ADMIN" in m for m in v),
                    f"{label_mode} disguised Role should be flagged: {v}",
                )

            dup_ctrl = copy.deepcopy(gitops_docs)
            ctrl_role = copy.deepcopy(
                next(d for d in dup_ctrl if d["kind"] == "Role" and d["metadata"]["name"] == "workspace-controller")
            )
            dup_ctrl.append(ctrl_role)
            v_dup = audit_snapshot_manifests(dup_ctrl, nw_inst, gitops_stream, self.compliance)
            self.assertTrue(any("SNAP_DUPLICATE_CTRL_ROLE" in m for m in v_dup), v_dup)

        with self.subTest(fault="remove resourceNames scope from pods/exec"):
            mutated = copy.deepcopy(admin_docs)
            role = next(d for d in mutated if d["kind"] == "Role" and d["metadata"]["name"] == "vc-versand-snapshot")
            exec_rule = next(r for r in role["rules"] if "pods/exec" in r["resources"])
            del exec_rule["resourceNames"]
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance)
            self.assertTrue(any("RBAC_UNSCOPED_PODS" in m for m in v), v)

        with self.subTest(fault="remove resourceNames scope from persistentvolumeclaims"):
            mutated = copy.deepcopy(admin_docs)
            role = next(d for d in mutated if d["kind"] == "Role" and d["metadata"]["name"] == "vc-versand-snapshot")
            pvc_rule = next(r for r in role["rules"] if "persistentvolumeclaims" in r["resources"])
            del pvc_rule["resourceNames"]
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance)
            self.assertTrue(any("RBAC_UNSCOPED_PVC" in m for m in v), v)

        with self.subTest(fault="omit workspace-control-plane priorityClassName"):
            mutated = copy.deepcopy(admin_docs)
            cj = next(d for d in mutated if d["kind"] == "CronJob")
            cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]["priorityClassName"] = "workspace-workload"
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance)
            self.assertTrue(any("A3_PRIORITY_CLASS" in m for m in v), v)

        with self.subTest(fault="inject vcluster.loft.sh/managed-by marker label on snapshot pod (U3/W17)"):
            mutated = copy.deepcopy(admin_docs)
            job = next(d for d in mutated if d["kind"] == "Job")
            job["spec"]["template"]["metadata"]["labels"]["vcluster.loft.sh/managed-by"] = "vc-versand"
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance)
            self.assertTrue(any("U3_W17_MARKER_LABEL" in m for m in v), v)

        with self.subTest(fault="set concurrencyPolicy Allow on CronJob"):
            mutated = copy.deepcopy(admin_docs)
            cj = next(d for d in mutated if d["kind"] == "CronJob")
            cj["spec"]["concurrencyPolicy"] = "Allow"
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance)
            self.assertTrue(any("CRONJOB_CONCURRENCY" in m for m in v), v)

        with self.subTest(fault="weaken restricted PSS readOnlyRootFilesystem"):
            mutated = copy.deepcopy(admin_docs)
            job = next(d for d in mutated if d["kind"] == "Job")
            job["spec"]["template"]["spec"]["containers"][0]["securityContext"]["readOnlyRootFilesystem"] = False
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance)
            self.assertTrue(any("U7_RO_ROOTFS" in m for m in v), v)

        with self.subTest(fault="unpinned container image digest"):
            mutated = copy.deepcopy(admin_docs)
            cj = next(d for d in mutated if d["kind"] == "CronJob")
            cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["image"] = "registry.nordwerk.example.org/mirror/library/python:3.14-alpine"
            v = audit_snapshot_manifests(mutated, nw_inst, admin_stream, self.compliance)
            self.assertTrue(any("W32_SNAP_UNPINNED" in m for m in v), v)

    def test_dry_run_drill_and_edge_case_runner_scenarios(self) -> None:
        for fixture_arg in (None, FIXTURES_DIR / "suedlicht"):
            with self.subTest(fixture_dir=fixture_arg):
                report = DRILL.run_dry_run_drill(fixture_dir=fixture_arg)
                self.assertEqual(report["status"], "pass")
                self.assertEqual(report["sqlite_wal_background_sanity"]["integrity_check"], "ok")
                self.assertTrue(report["sqlite_wal_background_sanity"]["wal_present_during_backup"])
                for scenario, outcome in report["runner_scenarios"].items():
                    self.assertEqual(outcome, "pass", f"scenario {scenario} failed")

        # Additional L4 / M2 / L1 edge-case runner tests against mock TLS + WebSocket K8s API.
        inst_p = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        active_p = FIXTURES_DIR / "nordwerk" / "streams" / "versand.yaml"
        docs = DRILL.render_boundary_docs(inst_p, active_p, "vc-versand")
        presync_script, presync_env = DRILL.extract_runner_script(docs, "Job")
        sched_script, sched_env = DRILL.extract_runner_script(docs, "CronJob")

        old_sts = {
            "metadata": {"name": "vc-versand", "generation": 4},
            "spec": {
                "replicas": 1,
                "template": {
                    "spec": {
                        "initContainers": [{"name": "kubernetes", "image": "old-k8s@sha256:" + "0" * 64}],
                        "containers": [{"name": "syncer", "image": presync_env["TARGET_VCLUSTER_IMAGE"]}],
                    }
                },
            },
            "status": {"observedGeneration": 4, "readyReplicas": 1},
        }
        ready_pod = {
            "metadata": {"name": "vc-versand-0"},
            "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]},
        }
        bound_pvc = {"metadata": {"name": "data-vc-versand-0"}, "status": {"phase": "Bound"}}

        with tempfile.TemporaryDirectory(prefix="ws9-edge-") as tmp:
            tmp_dir = Path(tmp)
            cert_p, key_p = DRILL.generate_self_signed_tls(tmp_dir)

            with self.subTest(edge="transient CSI error recovers within grace period (M2)"):
                st = DRILL.MockClusterState(
                    statefulset=old_sts,
                    pvc=bound_pvc,
                    pod=ready_pod,
                    snapshot_error="transient EBS throttle",
                    snapshot_error_polls=1,
                    snapshot_ready_after_polls=2,
                )
                p = DRILL.execute_rendered_runner(presync_script, presync_env, st, tmp_dir, cert_p, key_p, extra_env={"ERROR_GRACE_SECONDS": "2"})
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(len(st.created_snapshots), 1)
                self.assertEqual(st.deleted_snapshots, [])

            with self.subTest(edge="stale unready snapshot older than threshold is pruned on success (M2)"):
                st = DRILL.MockClusterState(
                    statefulset=old_sts,
                    pvc=bound_pvc,
                    pod=ready_pod,
                    snapshots={
                        "vc-versand-stale-unready": {
                            "metadata": {"name": "vc-versand-stale-unready", "creationTimestamp": "2026-01-01T00:00:00Z"},
                            "status": {"readyToUse": False},
                        }
                    },
                )
                p = DRILL.execute_rendered_runner(presync_script, presync_env, st, tmp_dir, cert_p, key_p)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertIn("vc-versand-stale-unready", st.deleted_snapshots)

            lock = presync_env["LOCK_NAME"]
            with self.subTest(edge="PreSync bounds its wait for a Lease a scheduled run holds"):
                st = DRILL.MockClusterState(
                    statefulset=old_sts, pvc=bound_pvc, pod=ready_pod, leases={lock: DRILL.held_lease(lock, "scheduled/stuck")}
                )
                p = DRILL.execute_rendered_runner(presync_script, presync_env, st, tmp_dir, cert_p, key_p, extra_env={"LOCK_WAIT_SECONDS": "0.08"})
                self.assertNotEqual(p.returncode, 0)
                self.assertIn("ERROR[lock-busy]", p.stderr)
                self.assertEqual((st.created_snapshots, st.exec_calls, st.lease_ops), ([], [], []))

            with self.subTest(edge="the expired Lease of a killed run is taken over and released"):
                st = DRILL.MockClusterState(
                    statefulset=old_sts,
                    pvc=bound_pvc,
                    pod=ready_pod,
                    leases={lock: DRILL.held_lease(lock, "scheduled/killed", age_seconds=3000, duration=2160)},
                )
                p = DRILL.execute_rendered_runner(presync_script, presync_env, st, tmp_dir, cert_p, key_p)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual(st.lease_ops, ["takeover presync", "release"])
                self.assertEqual((len(st.created_snapshots), st.leases), (1, {}))

            with self.subTest(edge="an orphaned exec holding the staging lock fails typed, Lease released"):
                st = DRILL.MockClusterState(statefulset=old_sts, pvc=bound_pvc, pod=ready_pod, exec_exit_code=75)
                p = DRILL.execute_rendered_runner(presync_script, presync_env, st, tmp_dir, cert_p, key_p)
                self.assertNotEqual(p.returncode, 0)
                self.assertIn("ERROR[stage-lock-busy]", p.stderr)
                self.assertEqual((st.created_snapshots, st.leases), ([], {}))

            with self.subTest(edge="a stalled exec stream ends at the exec deadline"):
                st = DRILL.MockClusterState(statefulset=old_sts, pvc=bound_pvc, pod=ready_pod, exec_stall=True)
                p = DRILL.execute_rendered_runner(
                    presync_script, presync_env, st, tmp_dir, cert_p, key_p,
                    extra_env={"STAGE_TIMEOUT_SECONDS": "0", "EXEC_SLACK_SECONDS": "0.5"},
                )
                self.assertNotEqual(p.returncode, 0)
                self.assertIn("ERROR[exec-deadline]", p.stderr)
                self.assertEqual((st.created_snapshots, st.leases), ([], {}))

            with self.subTest(edge="SIGTERM while waiting for readiness deletes the unready snapshot and releases the Lease"):
                st = DRILL.MockClusterState(statefulset=old_sts, pvc=bound_pvc, pod=ready_pod, snapshot_ready_after_polls=10**6)
                token_path = tmp_dir / "sa.token"
                token_path.write_text(st.expected_token, encoding="utf-8")
                with DRILL.MockK8sServer(st, cert_p, key_p) as srv:
                    env = {
                        **os.environ, **presync_env,
                        "KUBERNETES_SERVICE_HOST": "127.0.0.1", "KUBERNETES_SERVICE_PORT": str(srv.port),
                        "K8S_CA_PATH": str(cert_p), "K8S_TOKEN_PATH": str(token_path), "POLL_INTERVAL_SECONDS": "0.02",
                    }
                    proc = subprocess.Popen([sys.executable, "-c", presync_script], env=env, stderr=subprocess.PIPE, text=True)
                    deadline = time.monotonic() + 20
                    while not st.created_snapshots and time.monotonic() < deadline:
                        time.sleep(0.05)
                    proc.send_signal(signal.SIGTERM)
                    _, err = proc.communicate(timeout=20)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("ERROR[terminated]", err)
                self.assertEqual(len(st.created_snapshots), 1)
                self.assertEqual((st.deleted_snapshots, st.leases), (st.created_snapshots, {}))

            with self.subTest(edge="a missing claim of a running control plane fails, a stopped one skips"):
                st = DRILL.MockClusterState(statefulset=old_sts, pvc=None, pod=ready_pod)
                p = DRILL.execute_rendered_runner(presync_script, presync_env, st, tmp_dir, cert_p, key_p)
                self.assertNotEqual(p.returncode, 0)
                self.assertIn("ERROR[pvc-missing]", p.stderr)
                stopped = copy.deepcopy(old_sts)
                stopped["spec"]["replicas"] = 0
                st = DRILL.MockClusterState(statefulset=stopped, pvc=None, pod=None)
                p = DRILL.execute_rendered_runner(sched_script, sched_env, st, tmp_dir, cert_p, key_p)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual((st.created_snapshots, st.leases), ([], {}))

            with self.subTest(edge="Pod not Ready aborts online snapshot (L4)"):
                unready_pod = {
                    "metadata": {"name": "vc-versand-0"},
                    "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "False"}]},
                }
                st = DRILL.MockClusterState(statefulset=old_sts, pvc=bound_pvc, pod=unready_pod)
                p = DRILL.execute_rendered_runner(presync_script, presync_env, st, tmp_dir, cert_p, key_p)
                self.assertNotEqual(p.returncode, 0)
                self.assertIn("not Running/Ready", p.stderr)

            with self.subTest(edge="PVC Pending aborts snapshot (L4)"):
                st = DRILL.MockClusterState(
                    statefulset=old_sts,
                    pvc={"metadata": {"name": "data-vc-versand-0"}, "status": {"phase": "Pending"}},
                    pod=ready_pod,
                )
                p = DRILL.execute_rendered_runner(presync_script, presync_env, st, tmp_dir, cert_p, key_p)
                self.assertNotEqual(p.returncode, 0)
                self.assertIn("expected 'Bound'", p.stderr)

            with self.subTest(edge="replicas=0 with Pod still present refuses dirty stopped-volume snapshot (L4)"):
                stopped_sts = {
                    "metadata": {"name": "vc-versand", "generation": 5},
                    "spec": {"replicas": 0, "template": {"spec": {"containers": [], "initContainers": []}}},
                    "status": {"observedGeneration": 5, "readyReplicas": 0},
                }
                st = DRILL.MockClusterState(statefulset=stopped_sts, pvc=bound_pvc, pod=ready_pod)
                p = DRILL.execute_rendered_runner(sched_script, sched_env, st, tmp_dir, cert_p, key_p)
                self.assertNotEqual(p.returncode, 0)
                self.assertIn("refusing dirty stopped-volume snapshot", p.stderr)

            with self.subTest(edge="non-divisor everyHours interval gate skips recent snapshot and snapshots when due (L1)"):
                recent_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                st_recent = DRILL.MockClusterState(
                    statefulset=old_sts,
                    pvc=bound_pvc,
                    pod=ready_pod,
                    snapshots={
                        "vc-versand-recent": {
                            "metadata": {"name": "vc-versand-recent", "creationTimestamp": recent_ts},
                            "status": {"readyToUse": True},
                        }
                    },
                )
                p_skip = DRILL.execute_rendered_runner(
                    sched_script,
                    sched_env,
                    st_recent,
                    tmp_dir,
                    cert_p,
                    key_p,
                    extra_env={"SNAPSHOT_EVERY_HOURS": "36", "SNAPSHOT_INTERVAL_GATE": "true"},
                )
                self.assertEqual(p_skip.returncode, 0, p_skip.stderr)
                self.assertEqual(st_recent.created_snapshots, [])

                old_ts = (datetime.now(timezone.utc) - timedelta(hours=37)).strftime("%Y-%m-%dT%H:%M:%SZ")
                st_due = DRILL.MockClusterState(
                    statefulset=old_sts,
                    pvc=bound_pvc,
                    pod=ready_pod,
                    snapshots={
                        "vc-versand-old": {
                            "metadata": {"name": "vc-versand-old", "creationTimestamp": old_ts},
                            "status": {"readyToUse": True},
                        }
                    },
                )
                p_due = DRILL.execute_rendered_runner(
                    sched_script,
                    sched_env,
                    st_due,
                    tmp_dir,
                    cert_p,
                    key_p,
                    extra_env={"SNAPSHOT_EVERY_HOURS": "36", "SNAPSHOT_INTERVAL_GATE": "true"},
                )
                self.assertEqual(p_due.returncode, 0, p_due.stderr)
                self.assertEqual(len(st_due.created_snapshots), 1)

            with self.subTest(edge="a snapshot cut late in the previous due tick does not push the next one a tick later"):
                now = datetime.now(timezone.utc)
                if now.minute == 59 and now.second > 45:
                    time.sleep(16)  # keep the test's hour and the runner's hour the same
                tick = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
                late_ts = (tick - timedelta(hours=5) + timedelta(minutes=59)).strftime("%Y-%m-%dT%H:%M:%SZ")
                st_late = DRILL.MockClusterState(
                    statefulset=old_sts,
                    pvc=bound_pvc,
                    pod=ready_pod,
                    snapshots={
                        "vc-versand-late": {
                            "metadata": {"name": "vc-versand-late", "creationTimestamp": late_ts},
                            "status": {"readyToUse": True},
                        }
                    },
                )
                p_late = DRILL.execute_rendered_runner(
                    sched_script, sched_env, st_late, tmp_dir, cert_p, key_p,
                    extra_env={"SNAPSHOT_EVERY_HOURS": "5", "SNAPSHOT_INTERVAL_GATE": "true"},
                )
                self.assertEqual(p_late.returncode, 0, p_late.stderr)
                self.assertEqual(len(st_late.created_snapshots), 1, p_late.stderr)

    def test_restore_pod_builder_satisfies_restricted_pss_and_cross_zone_affinity(self) -> None:
        common = dict(
            namespace="stream-sample",
            stream="sample",
            release="vc-sample",
            installation="sample-inst",
            label_prefix="tenancy.example.invalid",
            cp_node_selector={"pool.example.invalid/tier": "cp"},
            vcluster_image="reg.example.invalid/mirror/loft-sh/vcluster-oss:0.37.7@sha256:" + "a" * 64,
            k8s_image="reg.example.invalid/mirror/loft-sh/kubernetes:v1.36.6@sha256:" + "b" * 64,
        )
        pod = DRILL.build_restore_pod_manifest(**common, target_zone="eu-central-1b")
        self.assertEqual(pod["spec"]["priorityClassName"], "workspace-control-plane")
        self.assertEqual(pod["spec"]["nodeSelector"]["topology.kubernetes.io/zone"], "eu-central-1b")
        self.assertNotIn("tolerations", pod["spec"])
        self.assertNotIn("vcluster.loft.sh/managed-by", pod["metadata"]["labels"])
        self.assertEqual(pod["spec"]["containers"][0]["securityContext"]["capabilities"]["drop"], ["ALL"])
        cp_tols = [
            {"key": "pool.example.invalid/tier", "operator": "Equal", "value": "cp", "effect": "NoSchedule"},
            {"key": "node-role.kubernetes.io/control-plane", "operator": "Exists", "effect": "NoSchedule"},
        ]
        pod_with_tols = DRILL.build_restore_pod_manifest(**common, cp_tolerations=cp_tols)
        self.assertEqual(pod_with_tols["spec"]["tolerations"], cp_tols)
        pod_empty_tols = DRILL.build_restore_pod_manifest(**common, cp_tolerations=[])
        self.assertNotIn("tolerations", pod_empty_tols["spec"])
        moved = DRILL.build_restore_pod_manifest(**common, move_from="other-inst/sample")
        for manifest, source, cmd_end in ((pod, "sample-inst/sample", "exec /vcluster restore"), (moved, "other-inst/sample", "exec /vcluster restore --new-vcluster")):
            c = manifest["spec"]["containers"][0]
            env = {e["name"]: e["value"] for e in c["env"]}
            self.assertEqual(env["EXPECTED_SOURCE"], source)
            self.assertTrue(c["command"][2].endswith(cmd_end), c["command"])

        # The guard runs as written: a matching archive proceeds to restore, a foreign one is refused (planted fault).
        with tempfile.TemporaryDirectory() as tmp:
            script = pod["spec"]["containers"][0]["command"][2].replace("/data/snapshot-staging/source", f"{tmp}/source")
            script = script.replace("exec /vcluster restore", "echo restoring")
            for found, want_rc in (("sample-inst/sample", 0), ("other-inst/sample", 3), (None, 3)):
                if found is None:
                    Path(tmp, "source").unlink(missing_ok=True)
                else:
                    Path(tmp, "source").write_text(found + "\n", encoding="utf-8")
                proc = subprocess.run(["sh", "-c", script], env={"EXPECTED_SOURCE": "sample-inst/sample"}, capture_output=True, text=True)
                self.assertEqual(proc.returncode, want_rc, (found, proc.stderr))


if __name__ == "__main__":
    unittest.main()
