#!/usr/bin/env python3
# Feature: WS-UX-3 — Terminal Workbench Runtime (WS-UX-3b, #173)
"""Offline Helm lint/template, restricted PSS, A4/A5/A7/A8 admission parity, narrow RBAC,
ConfigMap single-source-of-truth parity, NetworkPolicy isolation, Containerfile pin, and
W7 universality tests for charts/terminal-workbench.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Any
import unittest

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "charts" / "terminal-workbench"
WORKBENCH_DIR = REPO_ROOT / "tools" / "terminal-workbench"
CONTAINERFILE = WORKBENCH_DIR / "Containerfile"
DEPS_PATH = REPO_ROOT / "deps.txt"
CHECK_RULES_PATH = REPO_ROOT / "tools" / "check-rules" / "check_rules.py"

VANILLA_PYTHON_BASE_DIGEST = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd"
LEGACY_VANILLA_PYTHON_BASE_DIGEST = "sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67"

sys.path.insert(0, str(WORKBENCH_DIR))
from k8s_backend import SessionPodConfig, build_warm_pod_manifest  # noqa: E402


def _load_check_rules() -> Any:
    spec = importlib.util.spec_from_file_location("nexus_twb_check_rules", CHECK_RULES_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {CHECK_RULES_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


CHECK_RULES = _load_check_rules()


def _helm_lint(values_file: Path | None = None) -> tuple[int, str, str]:
    cmd = ["helm", "lint", str(CHART_DIR)]
    if values_file is not None:
        cmd.extend(["-f", str(values_file)])
    proc = subprocess.run(cmd, capture_output=True, text=True)
    return proc.returncode, proc.stdout, proc.stderr


def _helm_template(
    values: dict[str, Any] | Path | None = None,
    *,
    release: str = "twb-test",
) -> tuple[int, list[dict[str, Any]], str]:
    cmd = ["helm", "template", release, str(CHART_DIR)]
    tmp_path: Path | None = None
    try:
        if isinstance(values, dict):
            with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tmp:
                yaml.safe_dump(values, tmp, sort_keys=False)
                tmp_path = Path(tmp.name)
            cmd.extend(["-f", str(tmp_path)])
        elif isinstance(values, Path):
            cmd.extend(["-f", str(values)])
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            return proc.returncode, [], proc.stderr
        docs = [d for d in yaml.safe_load_all(proc.stdout) if isinstance(d, dict)]
        return 0, docs, proc.stderr
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _by_kind_name(docs: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    return {(str(d["kind"]), str(d["metadata"]["name"])): d for d in docs}


def _assert_restricted_pod_spec(test: unittest.TestCase, pod_spec: dict[str, Any], label: str) -> None:
    test.assertFalse(pod_spec.get("hostNetwork", False), f"{label}: hostNetwork must be false")
    test.assertFalse(pod_spec.get("hostPID", False), f"{label}: hostPID must be false")
    test.assertFalse(pod_spec.get("hostIPC", False), f"{label}: hostIPC must be false")
    test.assertFalse(pod_spec.get("enableServiceLinks", True), f"{label}: enableServiceLinks must be false")
    grace = pod_spec.get("terminationGracePeriodSeconds")
    test.assertIsInstance(grace, int, f"{label}: terminationGracePeriodSeconds required (A7)")
    test.assertTrue(0 <= grace <= 30, f"{label}: terminationGracePeriodSeconds must be 0..30 (A7), got {grace}")

    psc = pod_spec.get("securityContext") or {}
    test.assertIs(psc.get("runAsNonRoot"), True, f"{label}: runAsNonRoot must be true")
    test.assertGreater(int(psc.get("runAsUser", 0)), 0, f"{label}: runAsUser must be non-zero")
    test.assertEqual((psc.get("seccompProfile") or {}).get("type"), "RuntimeDefault", f"{label}: seccompProfile required")

    containers = pod_spec.get("containers") or []
    test.assertGreater(len(containers), 0, f"{label}: must define at least one container")
    for c in containers:
        img = str(c.get("image", ""))
        test.assertRegex(img, r"@sha256:[0-9a-f]{64}$", f"{label}/{c['name']}: image must be digest-pinned")
        test.assertNotIn(VANILLA_PYTHON_BASE_DIGEST, img, f"{label}/{c['name']}: must not use vanilla base digest")
        test.assertNotIn(LEGACY_VANILLA_PYTHON_BASE_DIGEST, img, f"{label}/{c['name']}: must not use legacy vanilla base digest")
        csc = c.get("securityContext") or {}
        test.assertIs(csc.get("runAsNonRoot"), True)
        test.assertIs(csc.get("allowPrivilegeEscalation"), False)
        test.assertIs(csc.get("readOnlyRootFilesystem"), True)
        test.assertEqual((csc.get("capabilities") or {}).get("drop"), ["ALL"])
        test.assertEqual((csc.get("seccompProfile") or {}).get("type"), "RuntimeDefault")


class TestTerminalWorkbenchChart(unittest.TestCase):
    """Verifies charts/terminal-workbench and tools/terminal-workbench/Containerfile."""

    def test_helm_lint_ci_overlays_pass_and_bare_values_fails_closed(self) -> None:
        # Default values.yaml leaves image.digest and factoryName empty and MUST fail closed (H1/H2).
        rc_bare, _docs, err_bare = _helm_template(None)
        self.assertNotEqual(rc_bare, 0, "bare values.yaml without image.digest/factoryName must fail closed")
        self.assertTrue("factoryName" in err_bare or "image.digest" in err_bare)

        for vf in (
            CHART_DIR / "ci" / "default-values.yaml",
            CHART_DIR / "ci" / "kata-values.yaml",
            CHART_DIR / "ci" / "desktop-values.yaml",
            CHART_DIR / "ci" / "desktop-gateway-pvc-values.yaml",
        ):
            rc, out, err = _helm_lint(vf)
            self.assertEqual(rc, 0, f"helm lint failed for {vf}: {out}\n{err}")

    def test_default_render_restricted_pss_narrow_rbac_and_networkpolicies(self) -> None:
        rc, docs, err = _helm_template(CHART_DIR / "ci" / "default-values.yaml")
        self.assertEqual(rc, 0, f"helm template failed: {err}")
        objs = _by_kind_name(docs)

        # C2: Chart must NEVER render a ReplicaSet or dead placeholder PodTemplate (broker is sole warm-pool manager).
        replicasets = [d for d in docs if d["kind"] == "ReplicaSet"]
        pod_templates = [d for d in docs if d["kind"] == "PodTemplate"]
        self.assertEqual(replicasets, [], "chart must never emit a warm-pool ReplicaSet (C2)")
        self.assertEqual(pod_templates, [], "chart must not emit a dead placeholder PodTemplate")

        # 1. ServiceAccounts: broker mounts token for narrow pod+secret RBAC; session holds zero K8s credentials.
        sa_broker = objs[("ServiceAccount", "terminal-broker")]
        sa_session = objs[("ServiceAccount", "terminal-session")]
        self.assertIs(sa_broker["automountServiceAccountToken"], True)
        self.assertIs(sa_session["automountServiceAccountToken"], False)

        # 2. Strictly namespace-scoped Role + RoleBinding ONLY (zero ClusterRole, write-only Secrets — C1).
        cluster_rbac = [d for d in docs if d["kind"] in ("ClusterRole", "ClusterRoleBinding")]
        self.assertEqual(cluster_rbac, [], "chart must never emit ClusterRole or ClusterRoleBinding")
        role = objs[("Role", "terminal-broker-warm-pool")]
        self.assertEqual(role["metadata"]["namespace"], "terminal-workbench")
        rules_by_res = {tuple(r["resources"]): set(r["verbs"]) for r in role["rules"]}
        self.assertEqual(rules_by_res[("pods",)], {"get", "list", "watch", "create", "patch", "delete"})
        self.assertEqual(rules_by_res[("secrets",)], {"create", "delete"})
        for forbidden_verb in ("get", "list", "watch", "update", "patch"):
            self.assertNotIn(forbidden_verb, rules_by_res[("secrets",)])

        # 3. Broker Deployment: replicas=1, Recreate strategy, checksum/config, ConfigMap --config-file, restricted PSS.
        dep = objs[("Deployment", "terminal-broker")]
        self.assertEqual(dep["spec"]["replicas"], 1)
        self.assertEqual(dep["spec"]["strategy"]["type"], "Recreate")
        dep_anns = dep["spec"]["template"]["metadata"]["annotations"]
        self.assertRegex(dep_anns["checksum/config"], r"^[0-9a-f]{64}$")
        dep_labels = dep["spec"]["template"]["metadata"]["labels"]
        self.assertEqual(dep_labels["component"], "terminal-broker")
        self.assertEqual(dep_labels["workspace.example.invalid/task"], "terminal")
        self.assertNotIn("workspace.example.invalid/component", dep_labels)
        _assert_restricted_pod_spec(self, dep["spec"]["template"]["spec"], "terminal-broker")
        broker_container = dep["spec"]["template"]["spec"]["containers"][0]
        self.assertIn("/spiegel/nexus-workspaces/terminal-workbench:", broker_container["image"])
        env_map = {e["name"]: e["value"] for e in broker_container["env"]}
        self.assertEqual(env_map["NEXUS_CLUSTER_MODE"], "1")
        self.assertIn("--config-file", broker_container["args"])
        self.assertIn("/etc/terminal-workbench/config.json", broker_container["args"])
        self.assertNotIn("--dev-login", broker_container["args"])

        # 4. ClusterIP Service on port 7681 (A4 compliant).
        svc = objs[("Service", "terminal-broker")]
        self.assertEqual(svc["spec"]["type"], "ClusterIP")
        self.assertEqual(svc["spec"]["ports"][0]["port"], 7681)

        # 5. NetworkPolicies: default-deny-all + apps-login -> broker + broker -> session (zero lateral session ingress).
        np_deny = objs[("NetworkPolicy", "default-deny-all")]
        self.assertEqual(np_deny["spec"]["podSelector"], {})
        self.assertEqual(set(np_deny["spec"]["policyTypes"]), {"Ingress", "Egress"})

        np_broker_in = objs[("NetworkPolicy", "allow-terminal-broker-ingress")]
        self.assertEqual(np_broker_in["spec"]["podSelector"]["matchLabels"], {"component": "terminal-broker"})
        self.assertEqual(np_broker_in["spec"]["ingress"][0]["ports"][0]["port"], 7681)

        np_sess_iso = objs[("NetworkPolicy", "allow-terminal-session-isolation")]
        self.assertEqual(np_sess_iso["spec"]["podSelector"]["matchLabels"], {"component": "terminal-session"})
        self.assertEqual(
            np_sess_iso["spec"]["ingress"][0]["from"],
            [{"podSelector": {"matchLabels": {"component": "terminal-broker"}}}],
        )
        self.assertEqual(np_sess_iso["spec"]["ingress"][0]["ports"][0]["port"], 7682)

        # 7. ConfigMap single-source-of-truth JSON parses cleanly into SessionPodConfig -> build_warm_pod_manifest (H1/H3).
        cm = objs[("ConfigMap", "terminal-broker-config")]
        cfg = json.loads(cm["data"]["config.json"])
        self.assertEqual(cfg["port"], 7681)
        self.assertEqual(cfg["agentPort"], 7682)
        self.assertEqual(cfg["warmPoolSize"], 3)
        self.assertEqual(cfg["maxWsLifetimeSeconds"], 900)
        self.assertEqual(cfg["factoryName"], "sample-factory")
        self.assertEqual(cfg["groupScheme"], "/{factory}/{stream}/{role}")
        pod_cfg = SessionPodConfig.from_config_dict(cfg)
        manifest = build_warm_pod_manifest(
            pod_name="term-warm-check01",
            namespace=cfg["namespace"],
            secret_name="term-warm-check01-secret",
            pod_config=pod_cfg,
            label_prefix=cfg["labelPrefix"],
        )
        self.assertEqual(manifest["metadata"]["labels"]["workspace.example.invalid/warm-pool"], "ready")
        self.assertEqual(manifest["spec"]["activeDeadlineSeconds"], 28800)
        self.assertEqual(manifest["spec"]["restartPolicy"], "Never")
        self.assertIs(manifest["spec"]["automountServiceAccountToken"], False)
        _assert_restricted_pod_spec(self, manifest["spec"], "broker-spawned-pod")
        vol_map = {v["name"]: v for v in manifest["spec"]["volumes"]}
        self.assertEqual(vol_map["agent-secret"]["secret"]["defaultMode"], 0o440)
        self.assertNotIn("NEXUS_AGENT_SECRET", {e["name"] for e in manifest["spec"]["containers"][0]["env"]})

    def test_kata_multiarch_overlay_flows_tolerations_runtimeclass_and_no_replicaset(self) -> None:
        rc, docs, err = _helm_template(CHART_DIR / "ci" / "kata-values.yaml")
        self.assertEqual(rc, 0, f"kata overlay failed: {err}")
        objs = _by_kind_name(docs)

        # C2: Zero ReplicaSet in Kata overlay too.
        self.assertEqual([d for d in docs if d["kind"] == "ReplicaSet"], [])

        dep = objs[("Deployment", "terminal-broker")]
        self.assertEqual(dep["spec"]["template"]["spec"]["nodeSelector"], {"kubernetes.io/arch": "arm64"})

        # H3: ConfigMap single-source-of-truth carries Kata runtimeClass, nodeSelector, tolerations, resources, activeDeadlineSeconds.
        cm = objs[("ConfigMap", "terminal-broker-config")]
        cfg = json.loads(cm["data"]["config.json"])
        pod_cfg = SessionPodConfig.from_config_dict(cfg)
        manifest = build_warm_pod_manifest(
            pod_name="term-warm-kata01",
            namespace=cfg["namespace"],
            secret_name="term-warm-kata01-secret",
            pod_config=pod_cfg,
            label_prefix=cfg["labelPrefix"],
        )
        mspec = manifest["spec"]
        self.assertEqual(mspec["runtimeClassName"], "kata-clh-runtime-rs")
        self.assertEqual(mspec["nodeSelector"], {"kubernetes.io/arch": "amd64"})
        self.assertEqual(mspec["activeDeadlineSeconds"], 14400)
        self.assertEqual(
            mspec["tolerations"],
            [{"key": "workspace.example.invalid/kata-pool", "operator": "Equal", "value": "terminal", "effect": "NoSchedule"}],
        )
        self.assertIs(mspec["automountServiceAccountToken"], False)
        _assert_restricted_pod_spec(self, mspec, "kata-broker-spawned-pod")

    def test_fail_closed_invalid_configurations_rejected(self) -> None:
        base = yaml.safe_load((CHART_DIR / "values.yaml").read_text(encoding="utf-8"))
        overlay = yaml.safe_load((CHART_DIR / "ci" / "default-values.yaml").read_text(encoding="utf-8"))

        def _deep_merge(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
            out = copy.deepcopy(a)
            for k, val in b.items():
                if isinstance(val, dict) and isinstance(out.get(k), dict):
                    out[k] = _deep_merge(out[k], val)
                else:
                    out[k] = copy.deepcopy(val)
            return out

        valid_base = _deep_merge(base, overlay)
        bad_cases: list[tuple[str, dict[str, Any]]] = []

        def _mut(name: str, fn: Any) -> None:
            v = copy.deepcopy(valid_base)
            fn(v)
            bad_cases.append((name, v))

        _mut("devLogin-enabled", lambda v: v.__setitem__("devLogin", True))
        _mut("empty-factory-name", lambda v: v.__setitem__("factoryName", ""))
        _mut("bad-group-scheme", lambda v: v.__setitem__("groupScheme", "/{stream}/{role}"))
        _mut("kube-system-ns", lambda v: v["terminal"].__setitem__("namespace", "kube-system"))
        _mut("reserved-mcp-ingress-svc", lambda v: v["terminal"].__setitem__("service", "mcp-ingress"))
        _mut("oauth2-path", lambda v: v["terminal"].__setitem__("path", "/oauth2/terminal/"))
        _mut("path-gt-256", lambda v: v["terminal"].__setitem__("path", "/" + ("a" * 260) + "/"))
        _mut("empty-roles", lambda v: v["terminal"].__setitem__("roles", []))
        _mut("too-many-roles-33", lambda v: v["terminal"].__setitem__("roles", [f"r{i}" for i in range(33)]))
        _mut("total-lt-per-user", lambda v: (v["terminal"].__setitem__("maxSessionsPerUser", 6), v["terminal"].__setitem__("maxTotalSessions", 4)))
        _mut("warm-gt-total", lambda v: (v["terminal"].__setitem__("maxSessionsPerUser", 2), v["terminal"].__setitem__("maxTotalSessions", 2), v["terminal"].__setitem__("warmPoolSize", 3)))
        _mut("max-ws-lifetime-gt-900", lambda v: v["terminal"].__setitem__("maxWsLifetimeSeconds", 1800))
        _mut("max-ws-lifetime-lt-60", lambda v: v["terminal"].__setitem__("maxWsLifetimeSeconds", 30))
        _mut("broker-replicas-0", lambda v: v["broker"].__setitem__("replicas", 0))
        _mut("broker-replicas-2", lambda v: v["broker"].__setitem__("replicas", 2))
        _mut("replicaset-warm-pool-mode", lambda v: v["warmPool"].__setitem__("mode", "replicaset"))
        _mut("betrieb-task-label", lambda v: v.__setitem__("taskLabel", "betrieb"))
        _mut("grace-gt-30", lambda v: v["sessionPod"].__setitem__("terminationGracePeriodSeconds", 45))
        _mut("active-deadline-too-low", lambda v: v["sessionPod"].__setitem__("activeDeadlineSeconds", 60))
        _mut("active-deadline-too-high", lambda v: v["sessionPod"].__setitem__("activeDeadlineSeconds", 100000))
        _mut("empty-digest", lambda v: v["image"].__setitem__("digest", ""))
        _mut("zero-digest", lambda v: v["image"].__setitem__("digest", "sha256:" + ("0" * 64)))
        _mut("vanilla-python-base-digest", lambda v: v["image"].__setitem__("digest", VANILLA_PYTHON_BASE_DIGEST))
        _mut("legacy-vanilla-python-base-digest", lambda v: v["image"].__setitem__("digest", LEGACY_VANILLA_PYTHON_BASE_DIGEST))
        _mut("unpinned-digest", lambda v: v["image"].__setitem__("digest", "latest"))
        _mut("agent-port-equals-broker-port", lambda v: v["terminal"].__setitem__("agentPort", 7681))

        for name, values in bad_cases:
            rc, _docs, _err = _helm_template(values)
            self.assertNotEqual(rc, 0, f"charts/terminal-workbench unexpectedly admitted invalid case {name}")

        # Verify explicit 0 terminationGracePeriodSeconds is preserved (not swallowed by Helm default).
        zero_grace = copy.deepcopy(valid_base)
        zero_grace["broker"]["terminationGracePeriodSeconds"] = 0
        zero_grace["sessionPod"]["terminationGracePeriodSeconds"] = 0
        rc_z, docs_z, err_z = _helm_template(zero_grace)
        self.assertEqual(rc_z, 0, f"zero grace period should be admitted (A7 0..30): {err_z}")
        objs_z = _by_kind_name(docs_z)
        self.assertEqual(objs_z[("Deployment", "terminal-broker")]["spec"]["template"]["spec"]["terminationGracePeriodSeconds"], 0)
        cfg_z = json.loads(objs_z[("ConfigMap", "terminal-broker-config")]["data"]["config.json"])
        self.assertEqual(cfg_z["sessionPod"]["terminationGracePeriodSeconds"], 0)

    def test_containerfile_matches_deps_txt_pin_and_nonroot(self) -> None:
        text = CONTAINERFILE.read_text(encoding="utf-8")
        deps_text = DEPS_PATH.read_text(encoding="utf-8")
        from_matches = re.findall(r"^FROM\s+(\S+)", text, flags=re.MULTILINE)
        self.assertEqual(len(from_matches), 1)
        base_img = from_matches[0]
        self.assertRegex(base_img, r"@sha256:[0-9a-f]{64}$")
        repo, pin = base_img.split(":", 1)
        self.assertIn(f"image | {repo} | {pin}", deps_text)
        self.assertIn("USER 65532:65532", text)
        self.assertIn("PYTHONDONTWRITEBYTECODE=1", text)
        self.assertNotIn("apk add", text)

    def test_desktop_disabled_parity_and_desktop_enabled_restricted_pss(self) -> None:
        # 1. Default render (desktop omitted) MUST be bit-identical to explicit `desktop.enabled: false`.
        rc_a, docs_a, err_a = _helm_template(CHART_DIR / "ci" / "default-values.yaml")
        self.assertEqual(rc_a, 0, f"default render failed: {err_a}")
        base_vals = yaml.safe_load((CHART_DIR / "ci" / "default-values.yaml").read_text(encoding="utf-8"))
        disabled_vals = copy.deepcopy(base_vals)
        disabled_vals["desktop"] = {"enabled": False, "path": "/desktop/"}
        rc_b, docs_b, err_b = _helm_template(disabled_vals)
        self.assertEqual(rc_b, 0, f"desktop-disabled render failed: {err_b}")
        self.assertEqual(docs_a, docs_b, "desktop.enabled: false must render bit-identically to omitted desktop")
        cfg_a = json.loads(_by_kind_name(docs_a)[("ConfigMap", "terminal-broker-config")]["data"]["config.json"])
        self.assertNotIn("desktop", cfg_a)
        self.assertNotIn("workDir", cfg_a["sessionPod"])

        # 2. Desktop-enabled overlay renders desktop config + /work emptyDir mount under restricted PSS (A1-A8).
        rc_d, docs_d, err_d = _helm_template(CHART_DIR / "ci" / "desktop-values.yaml")
        self.assertEqual(rc_d, 0, f"desktop overlay render failed: {err_d}")
        objs_d = _by_kind_name(docs_d)
        _assert_restricted_pod_spec(self, objs_d[("Deployment", "terminal-broker")]["spec"]["template"]["spec"], "desktop-broker")
        cfg_d = json.loads(objs_d[("ConfigMap", "terminal-broker-config")]["data"]["config.json"])
        self.assertIs(cfg_d["desktop"]["enabled"], True)
        self.assertEqual(cfg_d["desktop"]["path"], "/desktop/")
        self.assertEqual(cfg_d["desktop"]["storageMode"], "ephemeral")
        self.assertEqual(cfg_d["desktop"]["routingJudge"], "table-only")
        self.assertEqual(cfg_d["sessionPod"]["workDir"], "/work")

        pod_cfg = SessionPodConfig.from_config_dict(cfg_d)
        manifest = build_warm_pod_manifest(
            pod_name="term-warm-desk01",
            namespace=cfg_d["namespace"],
            secret_name="term-warm-desk01-secret",
            pod_config=pod_cfg,
            label_prefix=cfg_d["labelPrefix"],
        )
        _assert_restricted_pod_spec(self, manifest["spec"], "desktop-session-pod")
        args = manifest["spec"]["containers"][0]["args"]
        self.assertIn("--work-dir", args)
        self.assertIn("/work", args)
        mounts = {m["name"]: m["mountPath"] for m in manifest["spec"]["containers"][0]["volumeMounts"]}
        self.assertEqual(mounts["work-scratch"], "/work")

        # 3. Fail-closed validation of invalid desktop settings.
        desktop_base = yaml.safe_load((CHART_DIR / "ci" / "desktop-values.yaml").read_text(encoding="utf-8"))
        bad_desktop_cases: list[tuple[str, dict[str, Any]]] = []
        for label, mut in (
            ("desktop-root-path", lambda v: v["desktop"].__setitem__("path", "/")),
            ("desktop-collides-terminal", lambda v: v["desktop"].__setitem__("path", "/terminal/")),
            ("desktop-nested-terminal", lambda v: v["desktop"].__setitem__("path", "/terminal/desktop/")),
            ("desktop-oauth2-path", lambda v: v["desktop"].__setitem__("path", "/oauth2/desktop/")),
            ("desktop-bad-storage", lambda v: v["desktop"].__setitem__("storageMode", "disk-local")),
            ("desktop-bad-judge", lambda v: v["desktop"].__setitem__("routingJudge", "external-http")),
            ("desktop-workdir-tmp", lambda v: v["desktop"].__setitem__("workDir", "/tmp")),
            ("desktop-workdir-etc", lambda v: v["desktop"].__setitem__("workDir", "/etc")),
            ("desktop-workdir-var-run", lambda v: v["desktop"].__setitem__("workDir", "/var/run")),
            ("desktop-workdir-opt", lambda v: v["desktop"].__setitem__("workDir", "/opt/terminal-workbench")),
            ("desktop-workdir-double-slash", lambda v: v["desktop"].__setitem__("workDir", "/work//sub")),
            ("desktop-workdir-traversal", lambda v: v["desktop"].__setitem__("workDir", "/work/../etc")),
        ):
            cand = copy.deepcopy(desktop_base)
            mut(cand)
            bad_desktop_cases.append((label, cand))
        for label, vals in bad_desktop_cases:
            rc_bad, _docs_bad, _err_bad = _helm_template(vals)
            self.assertNotEqual(rc_bad, 0, f"charts/terminal-workbench unexpectedly admitted {label}")

    def test_desktop_gateway_pvc_rbac_csi_spiffe_and_fail_closed_guards(self) -> None:
        # 1. Default & ephemeral desktop overlays MUST NOT grant PVC RBAC, spiffe-helper ConfigMap, or session egress NP.
        for overlay_name in ("default-values.yaml", "desktop-values.yaml"):
            rc_e, docs_e, err_e = _helm_template(CHART_DIR / "ci" / overlay_name)
            self.assertEqual(rc_e, 0, f"{overlay_name} failed: {err_e}")
            objs_e = _by_kind_name(docs_e)
            role_e = objs_e[("Role", "terminal-broker-warm-pool")]
            res_e = {tuple(r["resources"]) for r in role_e["rules"]}
            self.assertNotIn(("persistentvolumeclaims",), res_e)
            self.assertNotIn(("ConfigMap", "terminal-spiffe-helper"), objs_e)
            self.assertNotIn(("NetworkPolicy", "allow-terminal-session-egress"), objs_e)

        # 2. Persistent-per-user + SPIFFE gateway overlay adds narrow PVC RBAC (no list), spiffe-helper CM,
        # narrow session egress NP, and UID-65533 sidecar isolation (zero csi.spiffe.io on user session-agent!).
        rc, docs, err = _helm_template(CHART_DIR / "ci" / "desktop-gateway-pvc-values.yaml")
        self.assertEqual(rc, 0, f"desktop-gateway-pvc-values.yaml failed: {err}")
        objs = _by_kind_name(docs)
        self.assertEqual([d for d in docs if d["kind"] in ("ClusterRole", "ClusterRoleBinding")], [])
        role = objs[("Role", "terminal-broker-warm-pool")]
        self.assertEqual(role["metadata"]["namespace"], "terminal-workbench")
        rules_by_res = {tuple(r["resources"]): set(r["verbs"]) for r in role["rules"]}
        self.assertEqual(rules_by_res[("persistentvolumeclaims",)], {"get", "create", "delete"})
        self.assertNotIn("list", rules_by_res[("persistentvolumeclaims",)])

        # Canonical spiffe-helper ConfigMap (SPEC.md:761)
        cm_sh = objs[("ConfigMap", "terminal-spiffe-helper")]
        helper_conf = cm_sh["data"]["helper.conf"]
        self.assertIn('agent_address = "/spiffe-workload-api/spire-agent.sock"', helper_conf)
        self.assertIn('svid_bundle_file_name = "svid_bundle.pem"', helper_conf)
        self.assertIn("key_file_mode = 0600", helper_conf)

        # R2-C1 + R2-H2: Zero terminal-session -> terminal-broker:7681 ingress/egress, and every
        # non-DNS egress rule in allow-terminal-session-egress carries explicit `to:` selectors (never 0.0.0.0/0!).
        np_broker_in = objs[("NetworkPolicy", "allow-terminal-broker-ingress")]
        self.assertEqual(len(np_broker_in["spec"]["ingress"]), 1)
        for rule in np_broker_in["spec"]["ingress"]:
            for peer in rule.get("from", []):
                sel = (peer.get("podSelector") or {}).get("matchLabels") or {}
                self.assertNotEqual(sel.get("component"), "terminal-session")

        np_egress = objs[("NetworkPolicy", "allow-terminal-session-egress")]
        self.assertEqual(np_egress["spec"]["podSelector"]["matchLabels"], {"component": "terminal-session"})
        egress_ports = {
            (p["protocol"], p["port"])
            for rule in np_egress["spec"]["egress"]
            for p in rule.get("ports", [])
        }
        self.assertIn(("UDP", 53), egress_ports)
        self.assertIn(("TCP", 53), egress_ports)
        self.assertIn(("TCP", 8443), egress_ports)
        self.assertIn(("TCP", 443), egress_ports)
        self.assertNotIn(("TCP", 7681), egress_ports)
        for rule in np_egress["spec"]["egress"]:
            rule_ports = {p["port"] for p in rule.get("ports", [])}
            if rule_ports != {53}:
                self.assertTrue(rule.get("to"), f"non-DNS egress rule must carry explicit `to:` selector: {rule}")

        np_iso = objs[("NetworkPolicy", "allow-terminal-session-isolation")]
        iso_ports = {p["port"] for p in np_iso["spec"]["ingress"][0]["ports"]}
        self.assertEqual(iso_ports, {7682, 18081})

        # R2-M1: delegated-actor-key mounts at disjoint /var/run/nexus-actor-key (NEVER nested under /etc/terminal-workbench!).
        dep = objs[("Deployment", "terminal-broker")]
        broker_mounts = {m["name"]: m for m in dep["spec"]["template"]["spec"]["containers"][0]["volumeMounts"]}
        self.assertEqual(broker_mounts["delegated-actor-key"]["mountPath"], "/var/run/nexus-actor-key")
        self.assertIs(broker_mounts["delegated-actor-key"]["readOnly"], True)
        broker_vols = {v["name"]: v for v in dep["spec"]["template"]["spec"]["volumes"]}
        self.assertEqual(
            broker_vols["delegated-actor-key"]["secret"]["items"],
            [{"key": "key", "path": "key"}],
        )

        cfg = json.loads(objs[("ConfigMap", "terminal-broker-config")]["data"]["config.json"])
        self.assertEqual(cfg["warmPoolSize"], 0)
        self.assertEqual(cfg["maxSessionsPerUser"], 1)
        self.assertEqual(cfg["desktop"]["codexMode"], "pod")
        self.assertEqual(cfg["desktop"]["routeTier"], "self-hosted")
        self.assertEqual(cfg["sessionPod"]["routeTier"], "self-hosted")
        self.assertNotIn("brokerUrl", cfg["sessionPod"])
        self.assertEqual(cfg["desktop"]["dataClass"], "confidential")
        self.assertEqual(cfg["desktop"]["workVolume"]["mode"], "persistent-per-user")
        self.assertEqual(cfg["desktop"]["workVolume"]["size"], "10Gi")
        self.assertEqual(cfg["desktop"]["workVolume"]["storageClassName"], "gp3-delete")
        self.assertIs(cfg["desktop"]["gateway"]["enabled"], True)
        self.assertEqual(cfg["desktop"]["gateway"]["delegatedActorKeyFile"], "/var/run/nexus-actor-key/key")
        self.assertEqual(cfg["desktop"]["gateway"]["delegatedActorAlg"], "EdDSA")
        self.assertEqual(cfg["desktop"]["git"]["allowedHost"], "git.example.invalid")

        pod_cfg = SessionPodConfig.from_config_dict(cfg)
        self.assertEqual(pod_cfg.route_tier, "self-hosted")
        manifest = build_warm_pod_manifest(
            pod_name="term-work-a1b2c3d4-01",
            namespace=cfg["namespace"],
            secret_name="term-work-a1b2c3d4-01-secret",
            pod_config=pod_cfg,
            label_prefix=cfg["labelPrefix"],
            work_pvc_name="work-a1b2c3d4e5f6",
            owner_sub_hash="a1b2c3d4e5f6",
            session_id="tui-desk01",
        )
        _assert_restricted_pod_spec(self, manifest["spec"], "desktop-gateway-pvc-pod")
        # L4: OnRootMismatch avoids slow recursive chown on persistent /work PVC mounts.
        self.assertEqual(manifest["spec"]["securityContext"]["fsGroupChangePolicy"], "OnRootMismatch")

        vols = {v["name"]: v for v in manifest["spec"]["volumes"]}
        containers_by_name = {c["name"]: c for c in manifest["spec"]["containers"]}
        inits_by_name = {c["name"]: c for c in manifest["spec"].get("initContainers", [])}

        # R1-C1 + R2-C1 + R2-H1: User session-agent (UID 65532) mounts ZERO SPIFFE volumes, receives --route-tier, and has NO --broker-url!
        agent_c = containers_by_name["session-agent"]
        agent_mounts = {m["name"]: m for m in agent_c["volumeMounts"]}
        self.assertEqual(agent_c["securityContext"]["runAsUser"], 65532)
        self.assertNotIn("--broker-url", agent_c["args"])
        self.assertNotIn("--pod-name", agent_c["args"])
        self.assertIn("--route-tier", agent_c["args"])
        self.assertEqual(agent_c["args"][agent_c["args"].index("--route-tier") + 1], "self-hosted")
        self.assertEqual(vols["user-work-pvc"]["persistentVolumeClaim"]["claimName"], "work-a1b2c3d4e5f6")
        self.assertEqual(agent_mounts["user-work-pvc"]["mountPath"], "/work")
        for forbidden_mount in ("spiffe-workload-socket", "spiffe-svid", "spiffe-helper-config", "gateway-control-secret"):
            self.assertNotIn(forbidden_mount, agent_mounts)

        # R1-C1 + L1: spiffe-helper initContainer + native sidecar exclusively mount csi.spiffe.io (UID/GID 65533).
        self.assertEqual(set(inits_by_name.keys()), {"spiffe-svid-init", "spiffe-svid"})
        self.assertEqual(inits_by_name["spiffe-svid"].get("restartPolicy"), "Always")
        self.assertEqual(vols["spiffe-workload-socket"]["csi"]["driver"], "csi.spiffe.io")
        self.assertIs(vols["spiffe-workload-socket"]["csi"]["readOnly"], True)
        for init_c in inits_by_name.values():
            self.assertEqual(init_c["securityContext"]["runAsUser"], 65533)
            self.assertEqual(init_c["securityContext"]["runAsGroup"], 65533)
            imounts = {m["name"]: m for m in init_c["volumeMounts"]}
            self.assertEqual(imounts["spiffe-workload-socket"]["mountPath"], "/spiffe-workload-api")
            self.assertIs(imounts["spiffe-workload-socket"]["readOnly"], True)
            self.assertEqual(imounts["spiffe-svid"]["mountPath"], "/var/run/spiffe")

        # R1-C1 + R2-H1 + L1: Dedicated gateway-bridge sidecar (UID/GID 65533) mounts ONLY read-only SVID emptyDir + control secret + --route-tier!
        gw_c = containers_by_name["gateway-bridge"]
        gw_mounts = {m["name"]: m for m in gw_c["volumeMounts"]}
        self.assertEqual(gw_c["securityContext"]["runAsUser"], 65533)
        self.assertEqual(gw_c["securityContext"]["runAsGroup"], 65533)
        self.assertIn("--route-tier", gw_c["args"])
        self.assertEqual(gw_c["args"][gw_c["args"].index("--route-tier") + 1], "self-hosted")
        self.assertEqual(gw_mounts["spiffe-svid"]["mountPath"], "/var/run/spiffe")
        self.assertIs(gw_mounts["spiffe-svid"]["readOnly"], True)
        self.assertIs(gw_mounts["gateway-control-secret"]["readOnly"], True)
        self.assertNotIn("spiffe-workload-socket", gw_mounts)
        self.assertNotIn("user-work-pvc", gw_mounts)
        self.assertNotIn("agent-secret", gw_mounts)

        env_names = {e["name"] for e in agent_c["env"]}
        self.assertNotIn("OPENAI_API_KEY", env_names)
        self.assertNotIn("TYPESAFE_API_KEY", env_names)

        # 3. Fail-closed chart guards (R1-M3, R1-M4, R1-M7, R1-C1).
        base = yaml.safe_load((CHART_DIR / "ci" / "desktop-gateway-pvc-values.yaml").read_text(encoding="utf-8"))
        for label, mut in (
            ("confidential-browser-cache", lambda v: v["desktop"].__setitem__("storageMode", "browser-cache")),
            (
                "browser-cache-missing-dataclass",
                lambda v: (
                    v["desktop"].__setitem__("storageMode", "browser-cache"),
                    v["desktop"].__setitem__("dataClass", ""),
                ),
            ),
            ("duplicate-dataclasses", lambda v: v["desktop"].__setitem__("dataClasses", ["normal", "normal"])),
            (
                "standalone-confidential-browser-cache",
                lambda v: (
                    v["desktop"].__setitem__("hostedModelClearance", ""),
                    v["desktop"].__setitem__("dataClass", "confidential"),
                    v["desktop"].__setitem__("storageMode", "browser-cache"),
                ),
            ),
            ("bad_codex_mode", lambda v: v["desktop"].__setitem__("codexMode", "remote-ssh")),
            ("pvc-with-warm-pool", lambda v: v["terminal"].__setitem__("warmPoolSize", 1)),
            ("pvc-with-multi-session-per-user", lambda v: v["terminal"].__setitem__("maxSessionsPerUser", 2)),
            ("pvc-missing-size", lambda v: v["desktop"]["workVolume"].__setitem__("size", "")),
            ("pvc-too-small", lambda v: v["desktop"]["workVolume"].__setitem__("size", "512Mi")),
            ("pvc-too-large", lambda v: v["desktop"]["workVolume"].__setitem__("size", "101Gi")),
            (
                "ephemeral-with-size",
                lambda v: (
                    v["desktop"]["workVolume"].__setitem__("mode", "ephemeral"),
                    v["desktop"]["workVolume"].__setitem__("size", "10Gi"),
                ),
            ),
            ("gateway-http-url", lambda v: v["desktop"]["gateway"].__setitem__("url", "http://model-gateway:8080")),
            ("gateway-url-with-path", lambda v: v["desktop"]["gateway"].__setitem__("url", "https://model-gateway.svc/v1")),
            ("gateway-url-bad-port", lambda v: v["desktop"]["gateway"].__setitem__("url", "https://model-gateway.svc:70000")),
            ("gateway-missing-spiffe-helper", lambda v: v["desktop"]["gateway"].__setitem__("spiffeHelperImage", "")),
            ("gateway-missing-td", lambda v: v["desktop"]["gateway"].__setitem__("trustDomain", "")),
            ("gateway-missing-actor-secret", lambda v: v["desktop"]["gateway"].__setitem__("delegatedActorKeySecret", "")),
            ("gateway-invalid-actor-secret", lambda v: v["desktop"]["gateway"].__setitem__("delegatedActorKeySecret", "BAD_SECRET!")),
            ("gateway-wildcard-egress-cidr", lambda v: v["desktop"]["gateway"].__setitem__("egressCidrs", ["0.0.0.0/0"])),
            ("gateway-zero-prefix-cidr", lambda v: v["desktop"]["gateway"].__setitem__("egressCidrs", ["10.0.0.0/0"])),
            ("gateway-leading-zero-cidr", lambda v: v["desktop"]["gateway"].__setitem__("egressCidrs", ["0.0.0.0/00"])),
            ("gateway-overbroad-v4-cidr", lambda v: v["desktop"]["gateway"].__setitem__("egressCidrs", ["10.0.0.0/4"])),
            ("gateway-overbroad-v6-cidr", lambda v: v["desktop"]["gateway"].__setitem__("egressCidrs", ["::0/0"])),
            ("gateway-ipv4-mapped-v6-cidr", lambda v: v["desktop"]["gateway"].__setitem__("egressCidrs", ["::ffff:0.0.0.0/96"])),
            ("gateway-ipv4-mapped-v6-hex-cidr", lambda v: v["desktop"]["gateway"].__setitem__("egressCidrs", ["::ffff:0:0/96"])),
            ("gateway-spiffe-tmp", lambda v: v["desktop"]["gateway"].__setitem__("spiffeMountPath", "/tmp")),
            ("git-raw-ip", lambda v: v["desktop"]["git"].__setitem__("allowedHost", "192.0.2.10")),
            ("git-localhost", lambda v: v["desktop"]["git"].__setitem__("allowedHost", "git.localhost")),
            ("git-bad-port", lambda v: v["desktop"]["git"].__setitem__("allowedHost", "git.example.invalid:70000")),
            ("git-wildcard-egress-cidr", lambda v: v["desktop"]["git"].__setitem__("egressCidrs", ["::/0"])),
            ("git-zero-prefix-cidr", lambda v: v["desktop"]["git"].__setitem__("egressCidrs", ["192.0.2.0/0"])),
            ("git-ipv4-mapped-v6-cidr", lambda v: v["desktop"]["git"].__setitem__("egressCidrs", ["::ffff:0.0.0.0/96"])),
        ):
            cand = copy.deepcopy(base)
            mut(cand)
            rc_bad, _docs_bad, _err_bad = _helm_template(cand)
            self.assertNotEqual(rc_bad, 0, f"charts/terminal-workbench unexpectedly admitted {label}")

        # Verify explicit standalone hostedModelClearance="" + dataClass="normal" + storageMode="browser-cache" is admitted.
        standalone_ok = copy.deepcopy(base)
        standalone_ok["desktop"]["hostedModelClearance"] = ""
        standalone_ok["desktop"]["dataClass"] = "normal"
        standalone_ok["desktop"]["storageMode"] = "browser-cache"
        rc_ok, docs_ok, err_ok = _helm_template(standalone_ok)
        self.assertEqual(rc_ok, 0, f"standalone cleared browser-cache should pass: {err_ok}")
        cfg_ok = json.loads(_by_kind_name(docs_ok)[("ConfigMap", "terminal-broker-config")]["data"]["config.json"])
        self.assertEqual(cfg_ok["desktop"]["hostedModelClearance"], "")

    def test_containerfile_desktop_matches_deps_txt_pin_and_nonroot(self) -> None:
        desktop_cf = WORKBENCH_DIR / "Containerfile.desktop"
        text = desktop_cf.read_text(encoding="utf-8")
        deps_text = DEPS_PATH.read_text(encoding="utf-8")
        from_matches = re.findall(r"^FROM\s+(\S+)", text, flags=re.MULTILINE)
        self.assertEqual(len(from_matches), 1)
        base_img = from_matches[0]
        self.assertRegex(base_img, r"@sha256:[0-9a-f]{64}$")
        repo, pin = base_img.split(":", 1)
        self.assertIn(f"image | {repo} | {pin}", deps_text)
        self.assertIn("USER 65532:65532", text)
        self.assertIn("sha256sums.json", text)
        for required_file in (
            "desktop/delegated_actor.py",
            "desktop/gateway_bridge.py",
            "desktop/nexus-gateway-token",
            "desktop/git_credential.py",
            "desktop/git-credential-nexus",
            "desktop/pvc_manager.py",
            "desktop/storage_guard.py",
            "/usr/local/bin/git-credential-nexus",
            "/usr/local/bin/nexus-gateway-token",
            "/usr/local/bin/nexus-exec",
        ):
            self.assertIn(required_file, text)
        for forbidden in ("apk add", "apt-get", "npm ", "pnpm ", "curl ", "wget ", "sshd"):
            self.assertNotIn(forbidden, text)

    def test_connect_url_helm_validation_and_bit_identical_default(self) -> None:
        base_vals = yaml.safe_load((CHART_DIR / "ci" / "default-values.yaml").read_text(encoding="utf-8"))
        rc_default, docs_default, err_default = _helm_template(base_vals)
        self.assertEqual(rc_default, 0, f"default template failed: {err_default}")
        cfg_default = json.loads(
            _by_kind_name(docs_default)[("ConfigMap", "terminal-broker-config")]["data"]["config.json"]
        )
        self.assertNotIn("connectUrl", cfg_default, "default config.json must omit connectUrl when unset")

        # Explicit valid HTTPS connectUrl renders cleanly into config.json.
        with_connect = copy.deepcopy(base_vals)
        with_connect["connectUrl"] = "https://connect.example.invalid/"
        rc_ok, docs_ok, err_ok = _helm_template(with_connect)
        self.assertEqual(rc_ok, 0, f"valid connectUrl failed: {err_ok}")
        cfg_ok = json.loads(
            _by_kind_name(docs_ok)[("ConfigMap", "terminal-broker-config")]["data"]["config.json"]
        )
        self.assertEqual(cfg_ok["connectUrl"], "https://connect.example.invalid/")

        # Invalid connectUrl schemes, credentials, query/fragment, degenerate hosts, traversal, or bad ports fail closed (M7).
        for label, bad_url in (
            ("http-scheme", "http://connect.example.invalid/"),
            ("js-scheme", "javascript:alert(1)"),
            ("proto-relative", "//evil.com"),
            ("ctrl-tab", "/\t/x"),
            ("degenerate-hyphen-host", "https://-/"),
            ("degenerate-dots-host", "https://../"),
            ("double-dot-host", "https://a..b.example.invalid/"),
            ("path-traversal", "https://connect.example.invalid/../secret"),
            ("path-traversal-end", "https://connect.example.invalid/a/.."),
            ("userinfo", "https://user:pass@connect.example.invalid/"),
            ("query", "https://connect.example.invalid/?foo=bar"),
            ("fragment", "https://connect.example.invalid/#top"),
            ("bad-port", "https://connect.example.invalid:70000/"),
            ("whitespace", "https://connect.example.invalid/ bad"),
        ):
            cand = copy.deepcopy(base_vals)
            cand["connectUrl"] = bad_url
            rc_bad, _docs_bad, _err_bad = _helm_template(cand)
            self.assertNotEqual(rc_bad, 0, f"charts/terminal-workbench unexpectedly admitted connectUrl {label}")

    def _assert_valid_dockerfile_syntax(self, cf_path: Path) -> None:
        """Validates Dockerfile/Containerfile instruction syntax and rejects post-heredoc continuations (C1)."""
        valid_instructions = {
            "ADD",
            "ARG",
            "CMD",
            "COPY",
            "ENTRYPOINT",
            "ENV",
            "EXPOSE",
            "FROM",
            "HEALTHCHECK",
            "LABEL",
            "MAINTAINER",
            "ONBUILD",
            "RUN",
            "SHELL",
            "STOPSIGNAL",
            "USER",
            "VOLUME",
            "WORKDIR",
        }
        lines = cf_path.read_text(encoding="utf-8").splitlines()
        i = 0
        while i < len(lines):
            raw = lines[i]
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                i += 1
                continue
            # Assemble a logical instruction across trailing backslash continuations.
            start_line = i + 1
            logical = raw
            heredoc_delim: str | None = None
            while True:
                m_hd = re.search(r"<<-?\s*(?:'([^']+)'|\"([^\"]+)\"|([A-Za-z_][A-Za-z0-9_]*))", logical)
                if m_hd and heredoc_delim is None:
                    heredoc_delim = m_hd.group(1) or m_hd.group(2) or m_hd.group(3)
                if logical.rstrip().endswith("\\") and heredoc_delim is None:
                    i += 1
                    self.assertLess(
                        i, len(lines), f"{cf_path.name}:{start_line}: dangling line continuation at EOF"
                    )
                    logical = logical.rstrip()[:-1] + " " + lines[i].lstrip()
                else:
                    break
            first_tok = logical.strip().split(None, 1)[0].upper()
            self.assertIn(
                first_tok,
                valid_instructions,
                f"{cf_path.name}:{start_line}: unknown/invalid Dockerfile instruction {first_tok!r}",
            )
            if heredoc_delim is not None:
                i += 1
                found_end = False
                while i < len(lines):
                    if lines[i].strip() == heredoc_delim:
                        found_end = True
                        break
                    i += 1
                self.assertTrue(found_end, f"{cf_path.name}:{start_line}: unterminated heredoc {heredoc_delim!r}")
                # Reject C1 bug: no continuation (`&&`, `||`, `;`, `\`) may follow a heredoc terminator.
                next_idx = i + 1
                while next_idx < len(lines) and (
                    not lines[next_idx].strip() or lines[next_idx].strip().startswith("#")
                ):
                    next_idx += 1
                if next_idx < len(lines):
                    nxt_tok = lines[next_idx].strip().split(None, 1)[0].upper()
                    self.assertIn(
                        nxt_tok,
                        valid_instructions,
                        f"{cf_path.name}:{next_idx + 1}: invalid line after heredoc terminator {heredoc_delim!r}: {lines[next_idx]!r}",
                    )
            i += 1

    def test_containerfile_harness_matches_deps_txt_pin_nonroot_and_integrity(self) -> None:
        for cf_name in ("Containerfile", "Containerfile.desktop", "Containerfile.harness"):
            self._assert_valid_dockerfile_syntax(WORKBENCH_DIR / cf_name)

        harness_cf = WORKBENCH_DIR / "Containerfile.harness"
        self.assertTrue(harness_cf.is_file(), "Containerfile.harness must exist")
        text = harness_cf.read_text(encoding="utf-8")
        deps_text = DEPS_PATH.read_text(encoding="utf-8")
        from_matches = re.findall(r"^FROM\s+(\S+)(?:\s+AS\s+(\S+))?", text, flags=re.MULTILINE)
        self.assertEqual(len(from_matches), 2, "Containerfile.harness must use a 2-stage multi-stage build (H1)")
        self.assertEqual(from_matches[0][1], "harness-builder")
        self.assertEqual(from_matches[1][1], "", "final runtime stage must be unnamed")
        for base_img, _alias in from_matches:
            self.assertRegex(base_img, r"@sha256:[0-9a-f]{64}$")
            repo, pin = base_img.split(":", 1)
            self.assertIn(f"image | {repo} | {pin}", deps_text)

        # Split builder vs final runtime stages so we enforce zero curl/npm in final image (H1).
        stage_parts = re.split(r"(?m)^FROM\s+", text)
        self.assertEqual(len(stage_parts), 3)
        builder_stage = "FROM " + stage_parts[1]
        final_stage = "FROM " + stage_parts[2]

        final_stage_code = "\n".join(
            ln for ln in final_stage.splitlines() if not ln.lstrip().startswith("#")
        )
        self.assertIn("USER 65532:65532", final_stage_code)
        self.assertIn("sha256sums.json", final_stage_code)
        self.assertIn('command -v "$bname"', final_stage_code)
        for forbidden_runtime in ("curl", "npm ", "npm=", "pnpm", "sshd", "OPENAI_API_KEY"):
            self.assertNotIn(
                forbidden_runtime,
                final_stage_code,
                f"final runtime stage instructions must not contain {forbidden_runtime!r}",
            )

        # Every `apk add` package across both stages must carry an explicit `=<version>` pin (H1).
        for stage_label, stage_txt in (("builder", builder_stage), ("runtime", final_stage)):
            joined = re.sub(r"\\\n\s*", " ", stage_txt)
            apk_blocks = re.findall(r"apk add --no-cache\s+([^&\n;]+)", joined)
            self.assertTrue(apk_blocks, f"expected pinned apk add block in {stage_label} stage")
            for blk in apk_blocks:
                pkgs = [tok for tok in blk.split() if not tok.startswith("-")]
                self.assertTrue(pkgs)
                for pkg in pkgs:
                    self.assertRegex(
                        pkg,
                        r"^[A-Za-z0-9._+-]+=[0-9][A-Za-z0-9._+-]*$",
                        f"{stage_label} stage apk package must be exact-version pinned, got {pkg!r}",
                    )

        # Verify locked harness-package.json + harness-package-lock.json with SRI hashes on every dep (H1).
        pkg_json_path = WORKBENCH_DIR / "harness-package.json"
        lock_json_path = WORKBENCH_DIR / "harness-package-lock.json"
        self.assertTrue(pkg_json_path.is_file(), "harness-package.json must exist")
        self.assertTrue(lock_json_path.is_file(), "harness-package-lock.json must exist")
        pkg_doc = json.loads(pkg_json_path.read_text(encoding="utf-8"))
        deps_map = pkg_doc.get("dependencies") or {}
        self.assertEqual(deps_map.get("@earendil-works/pi-coding-agent"), "1.6.0")
        self.assertIn("tool | @earendil-works/pi-coding-agent | 1.6.0 |", deps_text)
        for dep_name, dep_ver in deps_map.items():
            self.assertRegex(
                str(dep_ver),
                r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$",
                f"harness-package.json dependency {dep_name!r} must use an exact version pin, got {dep_ver!r}",
            )
        lock_doc = json.loads(lock_json_path.read_text(encoding="utf-8"))
        self.assertEqual(lock_doc.get("lockfileVersion"), 3)
        lock_pkgs = lock_doc.get("packages") or {}
        self.assertGreater(len(lock_pkgs), 10)
        self.assertIn("node_modules/@earendil-works/pi-coding-agent", lock_pkgs)
        for pkg_key, meta in lock_pkgs.items():
            if not pkg_key:
                continue
            integrity = str(meta.get("integrity") or "")
            resolved = str(meta.get("resolved") or "")
            self.assertRegex(integrity, r"^sha512-[A-Za-z0-9+/=]{40,}$", f"missing sha512 SRI on {pkg_key}")
            self.assertTrue(resolved.startswith("https://registry.npmjs.org/"), f"unexpected registry on {pkg_key}: {resolved}")

        for required_token in (
            "NPM_CONFIG_CACHE=/tmp/.npm-cache npm ci",
            "--omit=optional",
            "--ignore-scripts",
            "XDG_CACHE_HOME=/tmp/.cache",
            "NEXUS_WORK_DIR=/work",
            "/usr/local/bin/pi",
            "install_extra_agent.py",
            "EXTRA_AGENT_TARBALL_URL",
            "EXTRA_AGENT_TARBALL_SHA256",
            "EXTRA_AGENT_BIN",
            "desktop/delegated_actor.py",
            "desktop/gateway_bridge.py",
            "desktop/git-credential-nexus",
            "/usr/local/bin/nexus-exec",
        ):
            self.assertIn(required_token, text)
        self.assertNotIn("sshd", text)
        self.assertNotIn("OPENAI_API_KEY", text)

        # Unit-test `install_extra_agent.py` fail-closed guards (H1).
        import install_extra_agent as extra_mod  # noqa: E402

        def _make_tar(tmp_path: Path, name: str, members: list[tuple[str, bytes, int, str]]) -> tuple[Path, str]:
            archive = tmp_path / name
            with tarfile.open(archive, "w:gz") as tf:
                for mname, content, mode, kind in members:
                    ti = tarfile.TarInfo(mname)
                    ti.mode = mode
                    if kind == "symlink":
                        ti.type = tarfile.SYMTYPE
                        ti.linkname = "/etc/passwd"
                        tf.addfile(ti)
                    else:
                        ti.size = len(content)
                        tf.addfile(ti, io.BytesIO(content))
            return archive, hashlib.sha256(archive.read_bytes()).hexdigest()

        with tempfile.TemporaryDirectory(prefix="nexus-extra-agent-test-") as td:
            td_path = Path(td)
            existing_dir = td_path / "usr-local-bin"
            existing_dir.mkdir()
            (existing_dir / "existing-tool").write_bytes(b"\x7fELFexisting")

            # Valid ELF and `#!` binaries install with 0755 permissions.
            elf_tar, elf_sha = _make_tar(td_path, "elf.tar.gz", [("bin/my-agent", b"\x7fELF\x02\x01\x01\x00test", 0o755, "file")])
            out_dir = td_path / "out"
            installed = extra_mod.install_from_archive(
                elf_tar, bin_name="my-agent", expected_sha256=elf_sha, dest_dir=out_dir, existing_bin_dir=existing_dir
            )
            self.assertEqual(installed, out_dir / "my-agent")
            self.assertEqual(installed.stat().st_mode & 0o777, 0o755)

            sh_tar, sh_sha = _make_tar(td_path, "sh.tar.gz", [("helper-cli", b"#!/bin/sh\necho ok\n", 0o755, "file")])
            installed_sh = extra_mod.install_from_archive(
                sh_tar, bin_name="helper-cli", expected_sha256=sh_sha, dest_dir=out_dir, existing_bin_dir=existing_dir
            )
            self.assertTrue(installed_sh.is_file())

            # Refuse overwriting existing `/usr/local/bin/<name>` or reserved harness binaries.
            with self.assertRaises(FileExistsError):
                extra_mod.install_from_archive(
                    elf_tar, bin_name="existing-tool", expected_sha256=elf_sha, dest_dir=out_dir, existing_bin_dir=existing_dir
                )
            with self.assertRaises(FileExistsError):
                extra_mod.install_from_archive(
                    elf_tar, bin_name="pi", expected_sha256=elf_sha, dest_dir=out_dir, existing_bin_dir=existing_dir
                )

            # Refuse SHA-256 mismatch.
            with self.assertRaises(ValueError):
                extra_mod.install_from_archive(
                    elf_tar, bin_name="other-agent", expected_sha256="0" * 64, dest_dir=out_dir, existing_bin_dir=existing_dir
                )

            # Refuse non-ELF / non-shebang payloads.
            txt_tar, txt_sha = _make_tar(td_path, "txt.tar.gz", [("plain-tool", b"just plain text", 0o755, "file")])
            with self.assertRaises(ValueError):
                extra_mod.install_from_archive(
                    txt_tar, bin_name="plain-tool", expected_sha256=txt_sha, dest_dir=out_dir, existing_bin_dir=existing_dir
                )

            # Refuse shadowing standard runtime /usr/bin tools via RESERVED_BIN_NAMES (R2-L5).
            for shadow_name in ("git", "node", "sh", "zsh", "tmux", "rg"):
                with self.assertRaises(FileExistsError):
                    extra_mod.install_from_archive(
                        elf_tar,
                        bin_name=shadow_name,
                        expected_sha256=elf_sha,
                        dest_dir=out_dir,
                        existing_bin_dir=existing_dir,
                    )

            # Refuse oversized binary exceeding max_bytes cap.
            big_tar, big_sha = _make_tar(td_path, "big.tar.gz", [("big-tool", b"\x7fELF" + b"A" * 2048, 0o755, "file")])
            with self.assertRaises(ValueError):
                extra_mod.install_from_archive(
                    big_tar,
                    bin_name="big-tool",
                    expected_sha256=big_sha,
                    dest_dir=out_dir,
                    existing_bin_dir=existing_dir,
                    max_bytes=1024,
                )

            # Refuse symlink or path-traversal members inside archive.
            sym_tar, sym_sha = _make_tar(td_path, "sym.tar.gz", [("bad-link", b"", 0o777, "symlink")])
            with self.assertRaises(ValueError):
                extra_mod.install_from_archive(
                    sym_tar, bin_name="bad-link", expected_sha256=sym_sha, dest_dir=out_dir, existing_bin_dir=existing_dir
                )
            trav_tar, trav_sha = _make_tar(td_path, "trav.tar.gz", [("../escape", b"\x7fELF1234", 0o755, "file")])
            with self.assertRaises(ValueError):
                extra_mod.install_from_archive(
                    trav_tar, bin_name="escape", expected_sha256=trav_sha, dest_dir=out_dir, existing_bin_dir=existing_dir
                )

        # Run `docker buildx build --check` when Docker + Buildx daemon is available (C1).
        docker_bin = shutil.which("docker")
        if docker_bin:
            bx_ver = subprocess.run(
                [docker_bin, "buildx", "version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if bx_ver.returncode == 0:
                bx_chk = subprocess.run(
                    [docker_bin, "buildx", "build", "--check", "-f", str(harness_cf), str(WORKBENCH_DIR)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                # Ignore daemon-not-running errors on offline hosts; fail on real Dockerfile syntax errors.
                if bx_chk.returncode != 0 and "Cannot connect to the Docker daemon" not in bx_chk.stderr and "Is the docker daemon running" not in bx_chk.stderr and "failed to connect to the docker API" not in bx_chk.stderr:
                    self.fail(f"docker buildx build --check failed for Containerfile.harness:\n{bx_chk.stdout}\n{bx_chk.stderr}")

        # Verify build-image.sh --harness --verify-bundle-only (clean env) and push script --flavor harness --dry-run.
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("EXTRA_AGENT_")
            and not k.startswith("HARNESS_")
            and not k.startswith("TERMINAL_WORKBENCH_")
        }
        verify_res = subprocess.run(
            ["sh", str(WORKBENCH_DIR / "build-image.sh"), "--harness", "--verify-bundle-only"],
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(verify_res.returncode, 0, verify_res.stderr)
        self.assertIn("verified extra agent pin codex", verify_res.stdout)
        push_res = subprocess.run(
            [
                "bash",
                str(REPO_ROOT / "deploy" / "sample-terminal" / "push-terminal-artifacts.sh"),
                "--registry",
                "registry.example.invalid",
                "--flavor",
                "harness",
                "--image-tag",
                "3.15.2-alpine3.24-deadbeef0001",
                "--dry-run",
            ],
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(push_res.returncode, 0, push_res.stderr)
        self.assertIn("dry-run: flavor=harness", push_res.stdout)
        self.assertIn("TERMINAL_WORKBENCH_FLAVOR=harness", push_res.stdout)

    def test_codex_agent_env_pin_validation_and_build_image_wiring(self) -> None:
        from unittest import mock

        import install_extra_agent as extra_mod  # noqa: E402

        codex_env = WORKBENCH_DIR / "codex-agent.env"
        self.assertTrue(codex_env.is_file() and not codex_env.is_symlink(), "codex-agent.env must be a tracked regular file")

        # 1. Tracked codex-agent.env parses cleanly, validates for both linux/amd64 and linux/arm64,
        #    and stays synced with the deps.txt maintenance-gate entry.
        parsed = extra_mod.parse_agent_env_file(codex_env)
        validated = extra_mod.validate_extra_agent_config(
            parsed, platforms="linux/amd64,linux/arm64", require_configured=True
        )
        self.assertEqual(validated["EXTRA_AGENT_BIN"], "codex")
        self.assertRegex(
            validated["EXTRA_AGENT_TARBALL_URL_AMD64"],
            r"^https://github\.com/openai/codex/releases/download/rust-v[0-9]+\.[0-9]+\.[0-9]+/codex-x86_64-unknown-linux-musl\.tar\.gz$",
        )
        self.assertRegex(
            validated["EXTRA_AGENT_TARBALL_URL_ARM64"],
            r"^https://github\.com/openai/codex/releases/download/rust-v[0-9]+\.[0-9]+\.[0-9]+/codex-aarch64-unknown-linux-musl\.tar\.gz$",
        )
        self.assertRegex(validated["EXTRA_AGENT_TARBALL_SHA256_AMD64"], r"^[0-9a-f]{64}$")
        self.assertRegex(validated["EXTRA_AGENT_TARBALL_SHA256_ARM64"], r"^[0-9a-f]{64}$")
        self.assertNotEqual(validated["EXTRA_AGENT_TARBALL_SHA256_AMD64"], validated["EXTRA_AGENT_TARBALL_SHA256_ARM64"])
        self.assertEqual(extra_mod.MAX_EXTRA_AGENT_BYTES, 512 * 1024 * 1024)

        m_ver = re.search(r"/download/rust-v([0-9]+\.[0-9]+\.[0-9]+)/", validated["EXTRA_AGENT_TARBALL_URL_AMD64"])
        self.assertIsNotNone(m_ver)
        assert m_ver is not None
        pinned_ver = m_ver.group(1)
        self.assertIn(f"/download/rust-v{pinned_ver}/", validated["EXTRA_AGENT_TARBALL_URL_ARM64"])
        deps_text = DEPS_PATH.read_text(encoding="utf-8")
        self.assertIn(f"tool | openai/codex | {pinned_ver} |", deps_text)
        self.assertIn(f"https://github.com/openai/codex/releases/tag/rust-v{pinned_ver}", deps_text)

        # 2. Containerfile.harness stage-2 extra-bin verification snippet actually fails closed
        #    inside a POSIX `sh -eu && ... && true` chain on non-executable or missing binaries (M1, L5).
        harness_cf_text = (WORKBENCH_DIR / "Containerfile.harness").read_text(encoding="utf-8")
        self.assertIn("CODEX_HOME=/home/nonroot/.codex", harness_cf_text)
        self.assertIn("codex-wrapper.sh", harness_cf_text)
        self.assertIn("ln -s /opt/terminal-workbench/codex-wrapper.sh /usr/local/bin/codex || exit 1", harness_cf_text)
        self.assertIn('ln -s "$extra" "/usr/local/bin/$bname" || exit 1', harness_cf_text)
        self.assertIn('test -x "/usr/local/bin/$bname" || exit 1', harness_cf_text)
        self.assertIn('test "$found_extra" -eq 1 || exit 1', harness_cf_text)
        self.assertIn('test -x "/usr/local/bin/${EXTRA_AGENT_BIN}" || exit 1', harness_cf_text)
        self.assertIn('/usr/local/bin/codex --version || exit 1', harness_cf_text)
        self.assertIn('/usr/local/bin/codex features list >/dev/null || exit 1', harness_cf_text)
        self.assertIn('"--strict-config"', harness_cf_text)
        self.assertIn('pty.openpty()', harness_cf_text)
        self.assertIn('no complete local package', harness_cf_text)
        self.assertIn('smoke_home="$(mktemp -d)"', harness_cf_text)

        def _elf64_header(e_machine: int) -> bytes:
            hdr = bytearray(64)
            hdr[0:4] = b"\x7fELF"
            hdr[4] = 2  # ELFCLASS64
            hdr[5] = 1  # ELFDATA2LSB
            hdr[6] = 1  # EV_CURRENT
            hdr[16:18] = (2).to_bytes(2, "little")  # ET_EXEC
            hdr[18:20] = e_machine.to_bytes(2, "little")
            return bytes(hdr)

        def _make_tar_bytes(member_name: str, payload: bytes, mode: int = 0o755) -> tuple[bytes, str]:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                ti = tarfile.TarInfo(member_name)
                ti.mode = mode
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
            raw = buf.getvalue()
            return raw, hashlib.sha256(raw).hexdigest()

        with tempfile.TemporaryDirectory(prefix="nexus-codex-env-test-") as td:
            td_path = Path(td)

            # Behavioral check for Containerfile.harness stage-2 shell guards inside `&& ... && true` (M1).
            stage2_guard_tpl = (
                "set -eu && found_extra=0 "
                '&& for extra in "{extra_dir}"/*; do '
                '  [ -f "$extra" ] || continue; '
                '  bname="$(basename -- "$extra")" || exit 1; '
                '  ln -s "$extra" "{bin_dir}/$bname" || exit 1; '
                '  test -x "{bin_dir}/$bname" || exit 1; '
                "  found_extra=1; "
                "done "
                '&& if [ -n "{expected_bin}" ]; then '
                '  test "$found_extra" -eq 1 || exit 1; '
                '  test -x "{bin_dir}/{expected_bin}" || exit 1; '
                '  if [ "{expected_bin}" = "codex" ]; then true; fi; '
                "fi && true"
            )
            nonexec_extra = td_path / "stage2-nonexec-extra"
            nonexec_bin = td_path / "stage2-nonexec-bin"
            nonexec_extra.mkdir()
            nonexec_bin.mkdir()
            bad_file = nonexec_extra / "custom-cli"
            bad_file.write_bytes(b"#!/bin/sh\necho hi\n")
            os.chmod(bad_file, 0o644)
            nonexec_res = subprocess.run(
                [
                    "sh",
                    "-c",
                    stage2_guard_tpl.format(
                        extra_dir=nonexec_extra, bin_dir=nonexec_bin, expected_bin="custom-cli"
                    ),
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(nonexec_res.returncode, 0, "non-executable extra binary must fail stage-2 check")

            missing_extra = td_path / "stage2-missing-extra"
            missing_bin = td_path / "stage2-missing-bin"
            missing_extra.mkdir()
            missing_bin.mkdir()
            missing_res = subprocess.run(
                [
                    "sh",
                    "-c",
                    stage2_guard_tpl.format(
                        extra_dir=missing_extra, bin_dir=missing_bin, expected_bin="custom-cli"
                    ),
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(missing_res.returncode, 0, "missing expected extra binary must fail stage-2 check")

            ok_extra = td_path / "stage2-ok-extra"
            ok_bin = td_path / "stage2-ok-bin"
            ok_extra.mkdir()
            ok_bin.mkdir()
            good_file = ok_extra / "custom-cli"
            good_file.write_bytes(b"#!/bin/sh\necho hi\n")
            os.chmod(good_file, 0o755)
            ok_stage2 = subprocess.run(
                [
                    "sh",
                    "-c",
                    stage2_guard_tpl.format(extra_dir=ok_extra, bin_dir=ok_bin, expected_bin="custom-cli"),
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(ok_stage2.returncode, 0, ok_stage2.stderr)

            # 3. End-to-end `install_extra_agent.main()` test for BOTH amd64 and arm64 (M4):
            #    verifies arch URL/SHA selection, single-member rename `codex-<arch>-unknown-linux-musl` -> `codex`,
            #    and fail-closed ELF64 `e_machine` mismatch refusal.
            amd64_tar, amd64_sha = _make_tar_bytes("codex-x86_64-unknown-linux-musl", _elf64_header(0x3E))
            arm64_tar, arm64_sha = _make_tar_bytes("codex-aarch64-unknown-linux-musl", _elf64_header(0xB7))
            fake_urls = {
                "https://example.invalid/codex-amd64.tar.gz": amd64_tar,
                "https://example.invalid/codex-arm64.tar.gz": arm64_tar,
            }
            fetched_urls: list[str] = []

            def _fake_curl(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
                self.assertEqual(cmd[0], "curl")
                self.assertIn("--proto", cmd)
                self.assertIn("=https", cmd)
                out_idx = cmd.index("-o") + 1
                url = cmd[-1]
                fetched_urls.append(url)
                Path(cmd[out_idx]).write_bytes(fake_urls[url])
                return subprocess.CompletedProcess(cmd, 0)

            with mock.patch.object(extra_mod.subprocess, "run", side_effect=_fake_curl):
                for arch_name, expected_url, expected_hdr in (
                    ("amd64", "https://example.invalid/codex-amd64.tar.gz", _elf64_header(0x3E)),
                    ("arm64", "https://example.invalid/codex-arm64.tar.gz", _elf64_header(0xB7)),
                ):
                    arch_dest = td_path / f"install-{arch_name}"
                    arch_existing = td_path / f"existing-{arch_name}"
                    arch_existing.mkdir()
                    rc = extra_mod.main(
                        [
                            "--target-arch",
                            arch_name,
                            "--dest-dir",
                            str(arch_dest),
                            "--existing-bin-dir",
                            str(arch_existing),
                            "--bin-name",
                            "codex",
                            "--url-amd64",
                            "https://example.invalid/codex-amd64.tar.gz",
                            "--url-arm64",
                            "https://example.invalid/codex-arm64.tar.gz",
                            "--sha256-amd64",
                            amd64_sha,
                            "--sha256-arm64",
                            arm64_sha,
                        ]
                    )
                    self.assertEqual(rc, 0)
                    self.assertEqual(fetched_urls[-1], expected_url)
                    installed_bin = arch_dest / "codex"
                    self.assertTrue(installed_bin.is_file())
                    self.assertEqual(installed_bin.stat().st_mode & 0o777, 0o755)
                    self.assertEqual(installed_bin.read_bytes(), expected_hdr)

                # Swapped ELF architecture (arm64 binary fed to amd64 target) MUST fail closed!
                swapped_dest = td_path / "install-swapped"
                swapped_existing = td_path / "existing-swapped"
                swapped_existing.mkdir()
                with self.assertRaises(ValueError):
                    extra_mod.main(
                        [
                            "--target-arch",
                            "amd64",
                            "--dest-dir",
                            str(swapped_dest),
                            "--existing-bin-dir",
                            str(swapped_existing),
                            "--bin-name",
                            "codex",
                            "--url-amd64",
                            "https://example.invalid/codex-arm64.tar.gz",
                            "--sha256-amd64",
                            arm64_sha,
                        ]
                    )

            # 4. Fail-closed parser & validator guards for malformed/unsafe .env files (including globs & non-ASCII, L1).
            sym_env = td_path / "sym.env"
            sym_env.symlink_to(codex_env)
            with self.assertRaises(ValueError):
                extra_mod.parse_agent_env_file(sym_env)

            for bad_name, bad_body in (
                ("empty.env", "# only comments\n"),
                ("unknown-key.env", "FOO=bar\n"),
                ("shell-inject.env", "EXTRA_AGENT_BIN=$(id)\n"),
                ("quoted-val.env", 'EXTRA_AGENT_BIN="codex"\n'),
                ("glob-val.env", "EXTRA_AGENT_TARBALL_URL=https://example.invalid/*.tar.gz\n"),
                ("non-ascii.env", "EXTRA_AGENT_BIN=cod\u00e9x\n"),
                (
                    "dup-key.env",
                    "EXTRA_AGENT_BIN=codex\nEXTRA_AGENT_BIN=other\n",
                ),
            ):
                p = td_path / bad_name
                p.write_text(bad_body, encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"expected parse failure for {bad_name}"):
                    extra_mod.parse_agent_env_file(p)

            base_valid = dict(validated)
            for label, mutated in (
                ("http-url", {**base_valid, "EXTRA_AGENT_TARBALL_URL_AMD64": "http://example.invalid/a.tar.gz"}),
                ("zero-sha", {**base_valid, "EXTRA_AGENT_TARBALL_SHA256_ARM64": "0" * 64}),
                ("missing-arm64", {k: v for k, v in base_valid.items() if not k.endswith("_ARM64")}),
                ("bad-bin", {**base_valid, "EXTRA_AGENT_BIN": "../evil"}),
            ):
                with self.assertRaises(ValueError, msg=f"expected validation failure for {label}"):
                    extra_mod.validate_extra_agent_config(mutated, platforms="linux/amd64,linux/arm64", require_configured=True)
            with self.assertRaises(FileExistsError):
                extra_mod.validate_extra_agent_config(
                    {**base_valid, "EXTRA_AGENT_BIN": "pi"}, platforms="linux/amd64,linux/arm64", require_configured=True
                )

            # 5. build-image.sh CLI flags, HARNESS_* env vars, relative paths, narrowed platforms,
            #    non-harness flavor isolation (L2), fail-closed errors, and stub-docker build-arg forwarding.
            build_sh = WORKBENCH_DIR / "build-image.sh"
            base_env = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith("EXTRA_AGENT_")
                and not k.startswith("HARNESS_")
                and not k.startswith("TERMINAL_WORKBENCH_")
            }

            for ok_args in (
                ["--harness", "--with-codex", "--verify-bundle-only"],
                ["--with-codex", "--verify-bundle-only"],
                ["--harness", "--no-extra-agent", "--verify-bundle-only"],
                ["--harness", "--agent-env", str(codex_env), "--verify-bundle-only"],
            ):
                res = subprocess.run(
                    ["sh", str(build_sh), *ok_args],
                    env=base_env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, f"failed for {ok_args}: {res.stderr}")

            # Relative `--agent-env` resolved against caller working directory (M3, L7).
            rel_env_file = td_path / "local-agent.env"
            rel_env_file.write_text(
                "EXTRA_AGENT_BIN=rel-cli\n"
                "EXTRA_AGENT_TARBALL_URL_AMD64=https://example.invalid/rel-amd64.tar.gz\n"
                f"EXTRA_AGENT_TARBALL_SHA256_AMD64={'b' * 64}\n",
                encoding="utf-8",
            )
            res_rel_narrow = subprocess.run(
                ["sh", str(build_sh), "--harness", "--agent-env", "local-agent.env", "--verify-bundle-only"],
                cwd=str(td_path),
                env={**base_env, "TERMINAL_WORKBENCH_PLATFORMS": "linux/amd64"},
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res_rel_narrow.returncode, 0, res_rel_narrow.stderr)
            self.assertIn("verified extra agent pin rel-cli", res_rel_narrow.stdout)
            # Same amd64-only env fails closed for multi-arch default platforms.
            res_rel_multi = subprocess.run(
                ["sh", str(build_sh), "--harness", "--agent-env", "local-agent.env", "--verify-bundle-only"],
                cwd=str(td_path),
                env=base_env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(res_rel_multi.returncode, 0, "amd64-only pin must fail multi-arch validation")

            # HARNESS_AGENT_ENV_FILE and HARNESS_NO_EXTRA_AGENT env forms, invalid value, and L2 non-harness ignore.
            res_env_file = subprocess.run(
                ["sh", str(build_sh), "--harness", "--verify-bundle-only"],
                env={**base_env, "HARNESS_AGENT_ENV_FILE": str(codex_env)},
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res_env_file.returncode, 0, res_env_file.stderr)
            res_env_no_extra = subprocess.run(
                ["sh", str(build_sh), "--harness", "--verify-bundle-only"],
                env={**base_env, "HARNESS_NO_EXTRA_AGENT": "1"},
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res_env_no_extra.returncode, 0, res_env_no_extra.stderr)
            self.assertNotIn("verified extra agent pin", res_env_no_extra.stdout)
            res_env_bad = subprocess.run(
                ["sh", str(build_sh), "--harness", "--verify-bundle-only"],
                env={**base_env, "HARNESS_NO_EXTRA_AGENT": "yes"},
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(res_env_bad.returncode, 0, "invalid HARNESS_NO_EXTRA_AGENT=yes must fail closed")

            # L2: ambient HARNESS_* env vars must NOT break --desktop builds.
            res_desktop_ambient = subprocess.run(
                ["sh", str(build_sh), "--desktop", "--verify-bundle-only"],
                env={**base_env, "HARNESS_NO_EXTRA_AGENT": "1", "HARNESS_AGENT_ENV_FILE": str(codex_env)},
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res_desktop_ambient.returncode, 0, res_desktop_ambient.stderr)

            for bad_args in (
                ["--desktop", "--with-codex", "--verify-bundle-only"],
                ["--with-codex", "--no-extra-agent", "--verify-bundle-only"],
                ["--harness", "--agent-env", str(codex_env), "--no-extra-agent", "--verify-bundle-only"],
                ["--desktop", "--no-extra-agent", "--verify-bundle-only"],
                ["--desktop", "--agent-env", str(codex_env), "--verify-bundle-only"],
                ["--harness", "--agent-env", str(sym_env), "--verify-bundle-only"],
            ):
                res = subprocess.run(
                    ["sh", str(build_sh), *bad_args],
                    env=base_env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertNotEqual(res.returncode, 0, f"expected failure for {bad_args}")

            # Broken partial ambient EXTRA_AGENT_BIN without URL/SHA fails closed.
            bad_ambient = {**base_env, "EXTRA_AGENT_BIN": "partial-agent"}
            res_partial = subprocess.run(
                ["sh", str(build_sh), "--harness", "--verify-bundle-only"],
                env=bad_ambient,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(res_partial.returncode, 0, "partial ambient EXTRA_AGENT_BIN must fail closed")

            # Stub `docker` proving exact `--build-arg` forwarding for default `--harness`, `--no-extra-agent`,
            # and explicit caller ambient override.
            stub_bin = td_path / "stub-bin"
            stub_bin.mkdir()
            args_log = td_path / "docker-args.log"
            stub_docker = stub_bin / "docker"
            stub_docker.write_text(
                "#!/bin/sh\n"
                f'printf "%s\\n" "$@" > "{args_log}"\n'
                "exit 0\n",
                encoding="utf-8",
            )
            os.chmod(stub_docker, 0o755)

            stub_env = {
                **base_env,
                "PATH": f"{stub_bin}:{base_env.get('PATH', '/usr/bin:/bin')}",
                "TERMINAL_WORKBENCH_IMAGE_OUT": str(td_path / "out.oci.tar"),
            }
            res_default = subprocess.run(
                ["sh", str(build_sh), "--harness"],
                env=stub_env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res_default.returncode, 0, res_default.stderr)
            default_argv = args_log.read_text(encoding="utf-8").splitlines()
            self.assertIn("EXTRA_AGENT_BIN=codex", default_argv)
            self.assertIn(f"EXTRA_AGENT_TARBALL_URL_AMD64={validated['EXTRA_AGENT_TARBALL_URL_AMD64']}", default_argv)
            self.assertIn(f"EXTRA_AGENT_TARBALL_URL_ARM64={validated['EXTRA_AGENT_TARBALL_URL_ARM64']}", default_argv)
            self.assertIn(f"EXTRA_AGENT_TARBALL_SHA256_AMD64={validated['EXTRA_AGENT_TARBALL_SHA256_AMD64']}", default_argv)
            self.assertIn(f"EXTRA_AGENT_TARBALL_SHA256_ARM64={validated['EXTRA_AGENT_TARBALL_SHA256_ARM64']}", default_argv)

            # `--no-extra-agent` omits all EXTRA_AGENT_* build-args even when ambient env vars exist.
            res_no_extra = subprocess.run(
                ["sh", str(build_sh), "--harness", "--no-extra-agent"],
                env={**stub_env, "EXTRA_AGENT_BIN": "should-be-cleared"},
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res_no_extra.returncode, 0, res_no_extra.stderr)
            no_extra_argv = args_log.read_text(encoding="utf-8").splitlines()
            self.assertFalse(any(a.startswith("EXTRA_AGENT_") for a in no_extra_argv), no_extra_argv)

            # Explicit ambient EXTRA_AGENT_* overrides default codex-agent.env without mixing pins.
            custom_sha = "a" * 64
            res_ambient = subprocess.run(
                ["sh", str(build_sh), "--harness"],
                env={
                    **stub_env,
                    "EXTRA_AGENT_BIN": "custom-cli",
                    "EXTRA_AGENT_TARBALL_URL": "https://example.invalid/custom-cli.tar.gz",
                    "EXTRA_AGENT_TARBALL_SHA256": custom_sha,
                },
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res_ambient.returncode, 0, res_ambient.stderr)
            ambient_argv = args_log.read_text(encoding="utf-8").splitlines()
            self.assertIn("EXTRA_AGENT_BIN=custom-cli", ambient_argv)
            self.assertIn(f"EXTRA_AGENT_TARBALL_SHA256={custom_sha}", ambient_argv)
            self.assertNotIn("EXTRA_AGENT_BIN=codex", ambient_argv)
            self.assertFalse(any(a.startswith("EXTRA_AGENT_TARBALL_URL_AMD64=") for a in ambient_argv), ambient_argv)

    def test_w7_universality_and_check_rules_clean(self) -> None:
        findings = [
            f
            for f in CHECK_RULES.check_w7_universality(REPO_ROOT)
            if f.path.startswith("charts/terminal-workbench/")
        ]
        self.assertEqual(findings, [], f"W7 violations in charts/terminal-workbench: {findings}")


if __name__ == "__main__":
    unittest.main()
