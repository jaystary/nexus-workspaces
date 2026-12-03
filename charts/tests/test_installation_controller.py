#!/usr/bin/env python3
# Feature: WS-INST-1
"""Offline Helm render, standalone vs kernel-integrated, Rust env-var parity, restricted PSS,
least-privilege RBAC, NetworkPolicy, ClusterSPIFFEID, W7 universality, fail-closed validation,
and reproducible Containerfile hygiene tests for workspace-controller deployment manifests.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from typing import Any
import unittest
import urllib.parse

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "charts" / "installation"
FIXTURES_DIR = REPO_ROOT / "fixtures"
CONTROLLER_DIR = REPO_ROOT / "controller"
CONTAINERFILE_PATH = CONTROLLER_DIR / "Containerfile"
DOCKERIGNORE_PATH = CONTROLLER_DIR / "Containerfile.dockerignore"
RUST_TOOLCHAIN_PATH = REPO_ROOT / "rust-toolchain.toml"
MAKEFILE_PATH = REPO_ROOT / "Makefile"
CHECK_RULES_PATH = REPO_ROOT / "tools" / "check-rules" / "check_rules.py"

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
IMAGE_WITH_DIGEST_RE = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")
ENV_LITERAL_RE = re.compile(r'"(WORKSPACE_CONTROLLER_[A-Z0-9_]+|OTEL_[A-Z0-9_]+|POD_[A-Z0-9_]+|HOSTNAME)"')
FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+\S+)?\s*$", re.IGNORECASE)

# Exact mirror of Cilium v1.20.5 pkg/fqdn/matchpattern/matchpattern.go, pkg/policy/api/fqdn.go,
# pkg/fqdn/dns/dns.go, and pkg/fqdn/dnsproxy/proxy.go (GeneratePattern).
CILIUM_MAX_FQDN_LENGTH = 255
CILIUM_ALLOWED_DNS_CHARS = "[-a-zA-Z0-9_]"
CILIUM_DNS_WILDCARD_RE_GROUP = f"({CILIUM_ALLOWED_DNS_CHARS}+([.]{CILIUM_ALLOWED_DNS_CHARS}+){{0,}})[.]"
CILIUM_DNS_WILDCARD_RE = re.compile(r"^[*]{1,}[.]?$")
CILIUM_ALLOWED_PATTERN_CHARS_RE = re.compile(r"^[-a-zA-Z0-9_.*]+$")
CILIUM_ALLOWED_MATCH_NAME_CHARS_RE = re.compile(r"^[-a-zA-Z0-9_.]+$")
CILIUM_CRD_MATCH_NAME_RE = re.compile(r"^([-a-zA-Z0-9_]+[.]?)+$")
CILIUM_CRD_MATCH_PATTERN_RE = re.compile(r"^([-a-zA-Z0-9_*]+[.]?)+$")
CILIUM_SUBDOMAIN_WILDCARD_PREFIX_RE = re.compile(r"^[*]{2,}\[\.\]")
CILIUM_WILDCARD_SPECIFIER_RE = re.compile(r"[*]{1,}")
CILIUM_MATCH_ALL_UNANCHORED = ".*"
CILIUM_MATCH_ALL_ANCHORED = "(?:)"


def cilium_fqdn(name: str) -> str:
    """Mirrors Cilium v1.20.5 pkg/fqdn/dns/dns.go FQDN()."""
    low = name.lower()
    if low.endswith("."):
        return low
    return low + "."


def cilium_sanitize_match_pattern(pattern: str) -> str:
    """Mirrors Cilium v1.20.5 pkg/fqdn/matchpattern/matchpattern.go Sanitize()."""
    if CILIUM_DNS_WILDCARD_RE.match(pattern):
        return pattern
    return cilium_fqdn(pattern)


def cilium_escape_regexp_characters(pattern: str) -> str:
    """Mirrors Cilium v1.20.5 pkg/fqdn/matchpattern/matchpattern.go escapeRegexpCharacters()."""
    pattern = pattern.replace(".", "[.]")
    pattern = CILIUM_SUBDOMAIN_WILDCARD_PREFIX_RE.sub(CILIUM_DNS_WILDCARD_RE_GROUP, pattern)
    pattern = CILIUM_WILDCARD_SPECIFIER_RE.sub(f"{CILIUM_ALLOWED_DNS_CHARS}*", pattern)
    return pattern


def cilium_to_anchored_regexp(pattern: str) -> str:
    """Mirrors Cilium v1.20.5 pkg/fqdn/matchpattern/matchpattern.go ToAnchoredRegexp().

    Note: In Python `re`, `$` matches before a trailing `\\n`, whereas Go RE2 `$` only matches
    end-of-string without `(?m)`. `cilium_compile_dns_rules()` therefore anchors with `\\A...\\Z`.
    """
    pattern = pattern.strip().lower()
    if CILIUM_DNS_WILDCARD_RE.match(pattern):
        return f"(^({CILIUM_ALLOWED_DNS_CHARS}+[.])+$)|(^[.]$)"
    return f"^{cilium_escape_regexp_characters(pattern)}$"


def cilium_to_unanchored_regexp(pattern: str) -> str:
    """Mirrors Cilium v1.20.5 pkg/fqdn/matchpattern/matchpattern.go ToUnAnchoredRegexp()."""
    pattern = pattern.strip().lower()
    if CILIUM_DNS_WILDCARD_RE.match(pattern):
        return CILIUM_MATCH_ALL_UNANCHORED
    return cilium_escape_regexp_characters(pattern)


def cilium_validate_dns_rule(rule: dict[str, Any]) -> None:
    """Mirrors Cilium v1.20.5 PortRuleDNS CRD OpenAPI markers + matchpattern.Validate()."""
    has_name = "matchName" in rule and bool(rule["matchName"])
    has_pattern = "matchPattern" in rule and bool(rule["matchPattern"])
    if has_name == has_pattern:
        raise ValueError(f"PortRuleDNS must set exactly one of matchName or matchPattern: {rule!r}")
    if has_name:
        val = str(rule["matchName"])
        if len(val) > CILIUM_MAX_FQDN_LENGTH:
            raise ValueError(f"matchName exceeds CRD maxLength {CILIUM_MAX_FQDN_LENGTH}: {val!r}")
        if len(cilium_fqdn(val)) > 254:
            raise ValueError(f"matchName FQDN exceeds RFC 1035 253+1 limit: {val!r}")
        if not CILIUM_ALLOWED_MATCH_NAME_CHARS_RE.fullmatch(val) or not CILIUM_CRD_MATCH_NAME_RE.fullmatch(val):
            raise ValueError(f"invalid Cilium v1.20.5 matchName: {val!r}")
        re.compile(cilium_to_anchored_regexp(cilium_fqdn(val)))
    else:
        val = str(rule["matchPattern"])
        if len(val) > CILIUM_MAX_FQDN_LENGTH:
            raise ValueError(f"matchPattern exceeds CRD maxLength {CILIUM_MAX_FQDN_LENGTH}: {val!r}")
        if not CILIUM_ALLOWED_PATTERN_CHARS_RE.fullmatch(val) or not CILIUM_CRD_MATCH_PATTERN_RE.fullmatch(val):
            raise ValueError(f"invalid Cilium v1.20.5 matchPattern: {val!r}")
        re.compile(cilium_to_anchored_regexp(cilium_sanitize_match_pattern(val)))


def cilium_compile_dns_rules(dns_rules: list[dict[str, Any]]) -> re.Pattern[str]:
    """Mirrors Cilium v1.20.5 pkg/fqdn/dnsproxy/proxy.go GeneratePattern() with Go RE2 end-of-string `\\Z`."""
    if not dns_rules:
        return re.compile(CILIUM_MATCH_ALL_ANCHORED)
    re_strings: list[str] = []
    for rule in dns_rules:
        cilium_validate_dns_rule(rule)
        if rule.get("matchName"):
            re_strings.append(cilium_to_unanchored_regexp(cilium_fqdn(str(rule["matchName"]))))
        if rule.get("matchPattern"):
            sanitized = cilium_sanitize_match_pattern(str(rule["matchPattern"]))
            as_re = cilium_to_unanchored_regexp(sanitized)
            if as_re == CILIUM_MATCH_ALL_UNANCHORED:
                return re.compile(CILIUM_MATCH_ALL_ANCHORED)
            re_strings.append(as_re)
    return re.compile(r"\A(?:" + "|".join(re_strings) + r")\Z")

CONTROLLER_KINDS: frozenset[str] = frozenset(
    {
        "ConfigMap",
        "ServiceAccount",
        "Role",
        "RoleBinding",
        "ClusterRole",
        "ClusterRoleBinding",
        "Deployment",
        "PodDisruptionBudget",
        "Service",
        "NetworkPolicy",
        "CiliumNetworkPolicy",
        "ClusterSPIFFEID",
    }
)

TEST_CTRL_DIGEST = "sha256:" + "1" * 64
TEST_HELPER_DIGEST = "sha256:" + "2" * 64


def _load_check_rules() -> Any:
    spec = importlib.util.spec_from_file_location("nexus_ws_inst_1_check_rules", CHECK_RULES_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {CHECK_RULES_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


CHECK_RULES = _load_check_rules()


def render_chart(
    values_file: Path | None = None,
    *,
    release_name: str = "inst-ctrl-test",
    extra_args: list[str] | None = None,
    include_default_digests: bool = True,
) -> list[dict[str, Any]]:
    cmd = ["helm", "template", release_name, str(CHART_DIR)]
    if include_default_digests:
        cmd.extend(
            [
                "--set",
                f"controller.image.digest={TEST_CTRL_DIGEST}",
                "--set",
                f"controller.spire.helperImage.digest={TEST_HELPER_DIGEST}",
            ]
        )
    if values_file is not None:
        cmd.extend(["-f", str(values_file)])
    if extra_args:
        cmd.extend(extra_args)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"helm template failed ({proc.returncode}):\n{proc.stderr}\n{proc.stdout}")
    return [d for d in yaml.safe_load_all(proc.stdout) if d is not None]


def render_mutated(
    doc: dict[str, Any],
    *,
    extra_args: list[str] | None = None,
    include_default_digests: bool = True,
) -> list[dict[str, Any]]:
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as fh:
        yaml.safe_dump(doc, fh, sort_keys=False)
        tmp_path = Path(fh.name)
    try:
        return render_chart(
            tmp_path,
            release_name="mutated-ctrl",
            extra_args=extra_args,
            include_default_digests=include_default_digests,
        )
    finally:
        tmp_path.unlink(missing_ok=True)


def extract_rust_controller_env_vars() -> set[str]:
    """Extracts every exact env-var constant read by `workspace-model` and `workspace-controller` Rust sources."""
    found: set[str] = set()
    crates_dir = CONTROLLER_DIR / "crates"
    for rs_path in sorted(crates_dir.rglob("*.rs")):
        if "tests" in rs_path.relative_to(crates_dir).parts:
            continue
        text = rs_path.read_text(encoding="utf-8")
        found.update(ENV_LITERAL_RE.findall(text))
    return found


def by_kind(docs: list[dict[str, Any]], kind: str) -> list[dict[str, Any]]:
    return [d for d in docs if d.get("kind") == kind]


def one_by_kind(docs: list[dict[str, Any]], kind: str) -> dict[str, Any]:
    matches = by_kind(docs, kind)
    if len(matches) != 1:
        raise AssertionError(f"expected exactly 1 {kind}, found {len(matches)}")
    return matches[0]


def env_map(container: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {item["name"]: item for item in container.get("env", [])}


def _normalize_docker_image_name(raw_ref: str) -> tuple[str, str]:
    """Splits `<image>:<tag>@<digest>` into canonical `(deps_name, tag@digest)`."""
    if "@" not in raw_ref:
        raise AssertionError(f"image ref missing @sha256 digest: {raw_ref!r}")
    before_at, digest = raw_ref.split("@", 1)
    last_slash = before_at.rfind("/")
    last_colon = before_at.rfind(":")
    if last_colon <= last_slash:
        raise AssertionError(f"image ref missing explicit tag before digest: {raw_ref!r}")
    repo = before_at[:last_colon]
    tag = before_at[last_colon + 1 :]
    if "/" not in repo:
        canonical_repo = f"docker.io/library/{repo}"
    else:
        canonical_repo = repo
    return canonical_repo, f"{tag}@{digest}"


class InstallationControllerChartTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("helm") is None:
            raise RuntimeError("helm CLI is required for charts/tests/test_installation_controller.py")

        cls.standalone_path = FIXTURES_DIR / "standalone" / "installation.yaml"
        cls.nordwerk_path = FIXTURES_DIR / "nordwerk" / "installation.yaml"
        cls.suedlicht_path = FIXTURES_DIR / "suedlicht" / "installation.yaml"
        cls.swap_path = FIXTURES_DIR / "nordwerk" / "zentrale-swap" / "installation.yaml"

        cls.standalone_doc = yaml.safe_load(cls.standalone_path.read_text(encoding="utf-8"))
        cls.nordwerk_doc = yaml.safe_load(cls.nordwerk_path.read_text(encoding="utf-8"))
        cls.suedlicht_doc = yaml.safe_load(cls.suedlicht_path.read_text(encoding="utf-8"))
        cls.swap_doc = yaml.safe_load(cls.swap_path.read_text(encoding="utf-8"))
        cls.default_doc = yaml.safe_load((CHART_DIR / "values.yaml").read_text(encoding="utf-8"))

        cls.standalone_docs = render_chart(cls.standalone_path, release_name="sa-ctrl")
        cls.nordwerk_docs = render_chart(cls.nordwerk_path, release_name="nw-ctrl")
        cls.suedlicht_docs = render_chart(cls.suedlicht_path, release_name="sl-ctrl")
        cls.swap_docs = render_chart(cls.swap_path, release_name="sw-ctrl")
        cls.default_docs = render_chart(None, release_name="pre-ci-check")

        cls.rust_env_vars = extract_rust_controller_env_vars()

    def _assert_common_hardening(self, docs: list[dict[str, Any]], inst: dict[str, Any]) -> None:
        ctrl_ns = inst["controller"]["namespace"]
        ctrl_sa = inst["controller"]["serviceAccount"]
        ctrl_sel = inst["controller"]["podSelector"]
        webhook_secret = inst["controller"]["webhookSecretName"]

        # 1. ServiceAccount
        sa = one_by_kind(docs, "ServiceAccount")
        self.assertEqual(sa["metadata"]["name"], ctrl_sa)
        self.assertEqual(sa["metadata"]["namespace"], ctrl_ns)
        self.assertIs(sa["automountServiceAccountToken"], True)

        # 2. Deployment hardening & probes & env-var parity
        dep = one_by_kind(docs, "Deployment")
        self.assertEqual(dep["metadata"]["name"], "workspace-controller")
        self.assertEqual(dep["metadata"]["namespace"], ctrl_ns)
        self.assertEqual(dep["spec"]["replicas"], 2)
        self.assertEqual(dep["spec"]["selector"]["matchLabels"], ctrl_sel)

        pod_tmpl = dep["spec"]["template"]
        pod_labels = pod_tmpl["metadata"]["labels"]
        for k, v in ctrl_sel.items():
            self.assertEqual(pod_labels.get(k), v)
        self.assertEqual(pod_labels.get(f"{inst['labelPrefix']}/installation"), inst["name"])
        self.assertEqual(pod_labels.get("app.kubernetes.io/part-of"), "workspace-layer")

        pod_spec = pod_tmpl["spec"]
        self.assertEqual(pod_spec["serviceAccountName"], ctrl_sa)
        self.assertIs(pod_spec["automountServiceAccountToken"], True)
        self.assertEqual(pod_spec["terminationGracePeriodSeconds"], 30)
        self.assertFalse(pod_spec.get("hostNetwork", False))
        self.assertFalse(pod_spec.get("hostPID", False))
        self.assertFalse(pod_spec.get("hostIPC", False))
        self.assertEqual(
            pod_spec["securityContext"],
            {
                "runAsNonRoot": True,
                "runAsUser": 65532,
                "runAsGroup": 65532,
                "fsGroup": 65532,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
        )

        containers = pod_spec["containers"]
        expected_containers = 2 if "core" in inst else 1
        self.assertEqual(len(containers), expected_containers)
        for ctr in containers:
            self.assertRegex(ctr["image"], IMAGE_WITH_DIGEST_RE)
            self.assertEqual(
                ctr["securityContext"],
                {
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "capabilities": {"drop": ["ALL"]},
                },
            )
        c = containers[0]
        self.assertEqual(c["name"], "workspace-controller")
        self.assertEqual(c["args"], ["serve"])
        self.assertEqual(
            c["livenessProbe"]["httpGet"],
            {"path": "/healthz", "port": "probes"},
        )
        self.assertEqual(
            c["readinessProbe"]["httpGet"],
            {"path": "/readyz", "port": "probes"},
        )

        # Every single env var name rendered in Deployment MUST exist verbatim in the Rust controller source!
        envs = env_map(c)
        unknown_envs = sorted(set(envs.keys()) - self.rust_env_vars)
        self.assertEqual(
            unknown_envs,
            [],
            f"Deployment defines env vars not read by workspace-controller Rust source: {unknown_envs}",
        )
        self.assertEqual(envs["POD_NAME"]["valueFrom"]["fieldRef"]["fieldPath"], "metadata.name")
        self.assertEqual(envs["POD_NAMESPACE"]["valueFrom"]["fieldRef"]["fieldPath"], "metadata.namespace")
        self.assertEqual(envs["WORKSPACE_CONTROLLER_INSTALLATION_NAME"]["value"], inst["name"])
        self.assertEqual(envs["WORKSPACE_CONTROLLER_FACTORY_NAME"]["value"], inst["factory"])
        self.assertEqual(envs["WORKSPACE_CONTROLLER_LABEL_PREFIX"]["value"], inst["labelPrefix"])
        self.assertEqual(envs["WORKSPACE_CONTROLLER_DELIVERY_NAMESPACE"]["value"], inst["delivery"]["namespace"])
        self.assertEqual(envs["WORKSPACE_CONTROLLER_LIFECYCLE_ENABLED"]["value"], "true")
        self.assertEqual(envs["WORKSPACE_CONTROLLER_GROUP_SCHEME"]["value"], inst["identity"]["groupScheme"])
        self.assertEqual(envs["WORKSPACE_CONTROLLER_IDENTITY_GROUP_CLAIM"]["value"], inst["identity"]["groupClaim"])
        self.assertEqual(envs["WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL"]["value"], inst["identity"]["adminUrl"])
        self.assertEqual(envs["WORKSPACE_CONTROLLER_IDENTITY_ISSUER"]["value"], inst["identity"]["issuer"])
        self.assertEqual(
            envs.get("WORKSPACE_CONTROLLER_IDENTITY_WORKLOAD_SUBJECT", {}).get("value"),
            inst["identity"].get("workloadSubject"),
        )
        self.assertEqual(envs["WORKSPACE_CONTROLLER_ENTRY_DOMAIN"]["value"], inst["entry"]["domain"])
        self.assertEqual(
            envs.get("WORKSPACE_CONTROLLER_APP_DOMAIN", {}).get("value"),
            inst["entry"].get("appDomain"),
        )
        self.assertEqual(envs["WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID"]["value"], inst["controller"]["identityClientId"])
        self.assertEqual(envs["WORKSPACE_CONTROLLER_IDENTITY_RESYNC_SECS"]["value"], "3600")
        self.assertEqual(envs["WORKSPACE_CONTROLLER_GIT_API_URL"]["value"], inst["git"]["apiUrl"])
        self.assertEqual(envs["WORKSPACE_CONTROLLER_GIT_DECLARATION_REPO"]["value"], inst["git"]["declarationRepo"])
        self.assertEqual(envs["WORKSPACE_CONTROLLER_GIT_STATUS_CONTEXT"]["value"], inst["git"]["statusContext"])
        self.assertEqual(envs["WORKSPACE_CONTROLLER_WEBHOOK_SECRET_DIR"]["value"], "/var/run/nexus/webhook-secrets")
        self.assertEqual(envs["WORKSPACE_CONTROLLER_SA_TOKEN_FILE"]["value"], "/var/run/secrets/tokens/controller-jwt")

        # Mandatory read-only webhook secret + projected OIDC SA token volumes
        vols = {v["name"]: v for v in pod_spec["volumes"]}
        mounts = {m["name"]: m for m in c["volumeMounts"]}
        self.assertEqual(vols["webhook-secrets"], {"name": "webhook-secrets", "secret": {"secretName": webhook_secret}})
        self.assertTrue(mounts["webhook-secrets"]["readOnly"])
        self.assertEqual(mounts["webhook-secrets"]["mountPath"], "/var/run/nexus/webhook-secrets")
        sa_tok_src = vols["oidc-sa-token"]["projected"]["sources"][0]["serviceAccountToken"]
        self.assertEqual(sa_tok_src["audience"], inst["identity"]["issuer"])
        self.assertEqual(sa_tok_src["expirationSeconds"], 600)
        self.assertEqual(sa_tok_src["path"], "controller-jwt")
        self.assertTrue(mounts["oidc-sa-token"]["readOnly"])

        # 3. PodDisruptionBudget
        pdb = one_by_kind(docs, "PodDisruptionBudget")
        self.assertEqual(pdb["metadata"]["namespace"], ctrl_ns)
        self.assertEqual(pdb["spec"]["minAvailable"], 1)
        self.assertEqual(pdb["spec"]["selector"]["matchLabels"], ctrl_sel)

        # 4. ClusterIP Service
        svc = one_by_kind(docs, "Service")
        self.assertEqual(svc["metadata"]["namespace"], ctrl_ns)
        self.assertEqual(svc["spec"]["type"], "ClusterIP")
        self.assertEqual(svc["spec"]["selector"], ctrl_sel)
        ports = {p["name"]: p for p in svc["spec"]["ports"]}
        self.assertEqual(ports["webhook"]["port"], 8080)
        self.assertEqual(ports["webhook"]["targetPort"], "webhook")
        self.assertEqual(ports["metrics"]["port"], 8081)
        self.assertEqual(ports["metrics"]["targetPort"], "probes")

        # 5. Least-privilege RBAC (SPEC.md §5.6 items 2–4; zero cluster-admin, zero wildcards, zero cluster Secret access)
        roles = {r["metadata"]["name"]: r for r in by_kind(docs, "Role")}
        rbs = {rb["metadata"]["name"]: rb for rb in by_kind(docs, "RoleBinding")}
        cr = one_by_kind(docs, "ClusterRole")
        crb = one_by_kind(docs, "ClusterRoleBinding")

        self.assertEqual(set(roles.keys()), {"workspace-controller-local", "workspace-controller-delivery"})
        self.assertEqual(set(rbs.keys()), {"workspace-controller-local", "workspace-controller-delivery"})
        self.assertNotEqual(cr["metadata"]["name"], "cluster-admin")
        self.assertNotEqual(crb["roleRef"]["name"], "cluster-admin")

        # No wildcard '*' anywhere in RBAC rules
        for rbac_obj in (roles["workspace-controller-local"], roles["workspace-controller-delivery"], cr):
            for rule in rbac_obj["rules"]:
                for field in ("apiGroups", "resources", "verbs"):
                    for entry in rule.get(field, []):
                        self.assertNotIn("*", entry, f"wildcard forbidden in {rbac_obj['metadata']['name']} {field}")

        # Local Role in controller.namespace: Leases, resourceNames-pinned webhook Secret (read-only), ConfigMaps (read-only)
        local_role = roles["workspace-controller-local"]
        self.assertEqual(local_role["metadata"]["namespace"], ctrl_ns)
        secret_rules = [r for r in local_role["rules"] if "secrets" in r["resources"]]
        self.assertEqual(len(secret_rules), 1)
        self.assertEqual(secret_rules[0]["resourceNames"], [webhook_secret])
        self.assertEqual(set(secret_rules[0]["verbs"]), {"get", "watch"})
        lease_rules = [r for r in local_role["rules"] if "leases" in r["resources"]]
        self.assertEqual(len(lease_rules), 1)
        self.assertEqual(lease_rules[0]["apiGroups"], ["coordination.k8s.io"])
        self.assertTrue({"get", "list", "watch", "create", "update", "patch"}.issubset(set(lease_rules[0]["verbs"])))

        # Delivery Role in delivery.namespace: Applications/AppProjects read-only; Secrets write-only (NO get/list/watch!)
        del_role = roles["workspace-controller-delivery"]
        self.assertEqual(del_role["metadata"]["namespace"], inst["delivery"]["namespace"])
        del_secret_rules = [r for r in del_role["rules"] if "secrets" in r["resources"]]
        self.assertEqual(len(del_secret_rules), 1)
        self.assertEqual(set(del_secret_rules[0]["verbs"]), {"create", "patch", "delete"})
        self.assertTrue(set(del_secret_rules[0]["verbs"]).isdisjoint({"get", "list", "watch"}))
        del_app_rules = [
            r for r in del_role["rules"] if "argoproj.io" in r["apiGroups"] and "applications" in r["resources"]
        ]
        self.assertEqual(len(del_app_rules), 1)
        expected_app_verbs = {"get", "list", "watch"} if "core" in inst else {"get", "list"}
        self.assertEqual(set(del_app_rules[0]["verbs"]), expected_app_verbs)
        del_proj_rules = [
            r for r in del_role["rules"] if "argoproj.io" in r["apiGroups"] and "appprojects" in r["resources"]
        ]
        self.assertEqual(len(del_proj_rules), 1)
        self.assertEqual(set(del_proj_rules[0]["verbs"]), {"get", "list"})

        # ClusterRole: strictly read-only (`get`, `list`, `watch`), ZERO secrets, ZERO delete/write (W37)
        for rule in cr["rules"]:
            self.assertTrue(
                set(rule["verbs"]).issubset({"get", "list", "watch"}),
                f"ClusterRole must be strictly read-only, found {rule}",
            )
            self.assertNotIn("secrets", rule["resources"], "ClusterRole must never grant cluster-wide Secret access")

        # 6. Default-deny + allow NetworkPolicies (never default-open ingress; DNS lives exclusively in CiliumNetworkPolicy)
        nps = {np["metadata"]["name"]: np for np in by_kind(docs, "NetworkPolicy")}
        self.assertEqual(set(nps.keys()), {"workspace-controller-default-deny", "workspace-controller-allow"})
        deny_np = nps["workspace-controller-default-deny"]
        self.assertEqual(deny_np["metadata"]["namespace"], ctrl_ns)
        self.assertEqual(deny_np["spec"]["podSelector"]["matchLabels"], ctrl_sel)
        self.assertEqual(deny_np["spec"]["policyTypes"], ["Ingress", "Egress"])
        self.assertNotIn("ingress", deny_np["spec"])
        self.assertNotIn("egress", deny_np["spec"])

        allow_np = nps["workspace-controller-allow"]
        for ing_rule in allow_np["spec"].get("ingress", []):
            peers = ing_rule.get("from")
            self.assertIsInstance(peers, list, f"NetworkPolicy ingress rule missing explicit from list: {ing_rule}")
            self.assertGreater(len(peers), 0, f"NetworkPolicy ingress rule must not have empty from: {ing_rule}")
            for peer in peers:
                self.assertIsInstance(peer, dict)
                self.assertGreater(len(peer), 0, f"NetworkPolicy ingress peer must not be empty {{}}: {ing_rule}")

        # Host DNS is NEVER opened at L4 in standard NetworkPolicy (lives exclusively in CiliumNetworkPolicy L7 rules)
        dns_ns = inst["host"]["dns"]["namespace"]
        dns_port = inst["host"]["dns"]["port"]
        for eg_rule in allow_np["spec"].get("egress", []):
            ports_set = {(p.get("protocol"), p.get("port")) for p in eg_rule.get("ports", [])}
            self.assertNotIn(("UDP", dns_port), ports_set, f"standard NetworkPolicy must not open L4 UDP DNS: {eg_rule}")
            for peer in eg_rule.get("to", []):
                ns_match = peer.get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name")
                if ns_match == dns_ns:
                    self.assertNotIn(("TCP", dns_port), ports_set, f"standard NetworkPolicy must not open L4 TCP DNS: {eg_rule}")

    def test_standalone_installation_omits_all_kernel_and_spire_resources_mounts_and_envs(self) -> None:
        for label, inst, docs in (
            ("standalone-fixture", self.standalone_doc["installation"], self.standalone_docs),
            ("default-values", self.default_doc["installation"], self.default_docs),
        ):
            with self.subTest(case=label):
                self.assertNotIn("core", inst)
                self._assert_common_hardening(docs, inst)

                # ZERO ClusterSPIFFEID, ZERO spiffe-helper ConfigMap, ZERO installation gateway CRDs
                self.assertEqual(by_kind(docs, "ClusterSPIFFEID"), [])
                self.assertEqual(by_kind(docs, "ConfigMap"), [])
                self.assertEqual(by_kind(docs, "HTTPRoute"), [])
                self.assertEqual(by_kind(docs, "AgentgatewayPolicy"), [])

                dep = one_by_kind(docs, "Deployment")
                pod_spec = dep["spec"]["template"]["spec"]
                self.assertEqual(len(pod_spec["containers"]), 1)
                c = pod_spec["containers"][0]
                envs = env_map(c)

                # ZERO kernel, SPIFFE, gateway, metering, or OTLP exporter env vars
                for name in envs:
                    self.assertFalse(name.startswith("WORKSPACE_CONTROLLER_KERNEL_"), f"standalone leaked {name}")
                    self.assertFalse(name.startswith("WORKSPACE_CONTROLLER_SPIFFE_"), f"standalone leaked {name}")
                self.assertNotIn("WORKSPACE_CONTROLLER_GATEWAY_NAMESPACE", envs)
                self.assertNotIn("WORKSPACE_CONTROLLER_METRICS_QUERY_URL", envs)
                self.assertNotIn("WORKSPACE_CONTROLLER_METRICS_CA_BUNDLE_FILE", envs)
                self.assertNotIn("WORKSPACE_CONTROLLER_USAGE_KINDS_JSON", envs)
                self.assertNotIn("OTEL_EXPORTER_OTLP_ENDPOINT", envs)
                self.assertNotIn("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", envs)

                # ZERO SPIRE CSI or Cell key-list volumes / volumeMounts
                for vol in pod_spec["volumes"]:
                    self.assertNotIn("csi", vol, f"standalone must not mount CSI volume: {vol}")
                    self.assertNotIn("spiffe", vol["name"])
                    self.assertNotIn("kernel", vol["name"])
                for mount in c["volumeMounts"]:
                    self.assertNotIn("spire", mount["mountPath"])
                    self.assertNotIn("kernel", mount["mountPath"])

                # ZERO spire.spiffe.io or agentgateway.dev/httproutes RBAC rules in standalone
                cr = one_by_kind(docs, "ClusterRole")
                for rule in cr["rules"]:
                    self.assertNotIn("spire.spiffe.io", rule["apiGroups"])
                    self.assertNotIn("agentgateway.dev", rule["apiGroups"])
                    self.assertNotIn("httproutes", rule["resources"])

                # ZERO default-open ingress AND ZERO core.kernel / core.telemetry / metricsQuery NetworkPolicy rules
                allow_np = {np["metadata"]["name"]: np for np in by_kind(docs, "NetworkPolicy")}[
                    "workspace-controller-allow"
                ]
                self.assertEqual(allow_np["spec"]["policyTypes"], ["Egress"])
                self.assertNotIn("ingress", allow_np["spec"])
                # Standalone egress in standard NetworkPolicy has exactly Stream control planes (8443) and Identity (2 rules; DNS is CiliumNetworkPolicy-only)
                self.assertEqual(len(allow_np["spec"]["egress"]), 2)
                cni_np = one_by_kind(docs, "CiliumNetworkPolicy")
                fqdn_rules = [e for e in cni_np["spec"]["egress"] if "toFQDNs" in e]
                self.assertEqual(len(fqdn_rules), 1)
                self.assertEqual(
                    fqdn_rules[0]["toFQDNs"][0]["matchName"],
                    inst["git"]["apiUrl"].split("://", 1)[1].split("/", 1)[0].split(":", 1)[0],
                )

        # Standalone rendering MUST succeed without controller.spire.helperImage.digest
        sa_no_helper = render_chart(
            self.standalone_path,
            release_name="sa-only-ctrl-digest",
            extra_args=["--set", f"controller.image.digest={TEST_CTRL_DIGEST}"],
            include_default_digests=False,
        )
        self.assertEqual(by_kind(sa_no_helper, "ClusterSPIFFEID"), [])
        self.assertEqual(len(one_by_kind(sa_no_helper, "Deployment")["spec"]["template"]["spec"]["containers"]), 1)

    def test_kernel_integrated_fixtures_wire_spire_csi_key_list_kernel_envs_spiffe_and_network_policies(self) -> None:
        cases = (
            ("nordwerk", self.nordwerk_doc["installation"], self.nordwerk_docs),
            ("suedlicht", self.suedlicht_doc["installation"], self.suedlicht_docs),
            ("zentrale-swap", self.swap_doc["installation"], self.swap_docs),
        )
        for label, inst, docs in cases:
            with self.subTest(fixture=label):
                self._assert_common_hardening(docs, inst)
                core = inst["core"]
                ctrl_ns = inst["controller"]["namespace"]
                ctrl_sa = inst["controller"]["serviceAccount"]
                ctrl_sel = inst["controller"]["podSelector"]

                kern_ns, kern_svc = core["kernel"]["service"].split("/", 1)
                tel_ns, tel_svc = core["telemetry"]["service"].split("/", 1)
                expected_kernel_url = f"https://{kern_svc}.{kern_ns}.svc:{core['kernel']['port']}"
                expected_tel_url = f"http://{tel_svc}.{tel_ns}.svc:{core['telemetry']['port']}"

                dep = one_by_kind(docs, "Deployment")
                pod_spec = dep["spec"]["template"]["spec"]
                c = pod_spec["containers"][0]
                envs = env_map(c)

                # Exact kernel, gateway, SPIFFE, metering, and OTLP env vars matching Rust source constants
                gw_ns, _ = core["gateway"]["service"].split("/", 1)
                self.assertEqual(envs["WORKSPACE_CONTROLLER_GATEWAY_NAMESPACE"]["value"], gw_ns)
                self.assertEqual(envs["WORKSPACE_CONTROLLER_KERNEL_API_URL"]["value"], expected_kernel_url)
                self.assertEqual(envs["WORKSPACE_CONTROLLER_KERNEL_URL"]["value"], expected_kernel_url)
                self.assertEqual(
                    envs["WORKSPACE_CONTROLLER_KERNEL_AUDIENCE"]["value"], core["kernelAudience"]
                )
                self.assertEqual(
                    envs["WORKSPACE_CONTROLLER_KERNEL_KEY_LIST_FILE"]["value"],
                    "/var/run/nexus/kernel-keys/key-list.json",
                )
                self.assertEqual(
                    envs["WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE"]["value"], "/var/run/spire/svid/svid.pem"
                )
                self.assertEqual(
                    envs["WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE"]["value"], "/var/run/spire/svid/svid.key"
                )
                self.assertEqual(
                    envs["WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE"]["value"],
                    "/var/run/spire/svid/bundle.pem",
                )
                self.assertEqual(envs["WORKSPACE_CONTROLLER_SPIFFE_CONTROLLER_ID"]["value"], core["controllerSpiffeId"])
                self.assertEqual(envs["WORKSPACE_CONTROLLER_SPIFFE_KERNEL_ID"]["value"], core["kernelSpiffeId"])
                self.assertEqual(envs["WORKSPACE_CONTROLLER_METRICS_QUERY_URL"]["value"], core["metricsQuery"])
                self.assertEqual(
                    json.loads(envs["WORKSPACE_CONTROLLER_USAGE_KINDS_JSON"]["value"]),
                    core["usageKinds"],
                )
                self.assertEqual(envs["OTEL_EXPORTER_OTLP_ENDPOINT"]["value"], expected_tel_url)
                # Production mode NEVER emits retired pre-N51a Bearer/auth-mode env vars
                for retired_env in (
                    "WORKSPACE_CONTROLLER_KERNEL_AUTH_MODE",
                    "WORKSPACE_CONTROLLER_KERNEL_BEARER_TOKEN_FILE",
                    "WORKSPACE_CONTROLLER_KERNEL_CA_BUNDLE_FILE",
                    "WORKSPACE_CONTROLLER_KERNEL_CALLER_SUBJECT",
                ):
                    self.assertNotIn(retired_env, envs)

                # SPIRE Workload API socket (csi.spiffe.io, readOnly) mounted ONLY into hardened spiffe-helper sidecar;
                # workspace-controller reads rotating PEMs read-only from in-memory emptyDir + Cell key-list ConfigMap.
                helper_cm = one_by_kind(docs, "ConfigMap")
                self.assertEqual(helper_cm["metadata"]["name"], "workspace-controller-spiffe-helper")
                self.assertEqual(helper_cm["metadata"]["namespace"], ctrl_ns)
                hcl_conf = helper_cm["data"]["helper.conf"]
                self.assertIn('agent_address = "/var/run/spire/sockets/spire-agent.sock"', hcl_conf)
                self.assertIn('cert_dir = "/var/run/spire/svid"', hcl_conf)
                self.assertIn('svid_file_name = "svid.pem"', hcl_conf)
                self.assertIn('svid_key_file_name = "svid.key"', hcl_conf)
                self.assertIn('svid_bundle_file_name = "bundle.pem"', hcl_conf)
                self.assertIn("daemon_mode = true", hcl_conf)

                helper_c = pod_spec["containers"][1]
                self.assertEqual(helper_c["name"], "spiffe-helper")
                self.assertEqual(helper_c["args"], ["-config", "/etc/spiffe-helper/helper.conf", "-daemon-mode=true"])
                helper_mounts = {m["name"]: m for m in helper_c["volumeMounts"]}
                self.assertEqual(
                    helper_mounts["spiffe-workload-socket"],
                    {"name": "spiffe-workload-socket", "mountPath": "/var/run/spire/sockets", "readOnly": True},
                )
                self.assertEqual(
                    helper_mounts["spiffe-svid-files"],
                    {"name": "spiffe-svid-files", "mountPath": "/var/run/spire/svid", "readOnly": False},
                )
                self.assertTrue(helper_mounts["spiffe-helper-config"]["readOnly"])

                vols = {v["name"]: v for v in pod_spec["volumes"]}
                mounts = {m["name"]: m for m in c["volumeMounts"]}
                self.assertEqual(
                    vols["spiffe-workload-socket"],
                    {"name": "spiffe-workload-socket", "csi": {"driver": "csi.spiffe.io", "readOnly": True}},
                )
                self.assertNotIn("nodePublishSecretRef", vols["spiffe-workload-socket"]["csi"])
                self.assertEqual(
                    vols["spiffe-svid-files"],
                    {"name": "spiffe-svid-files", "emptyDir": {"medium": "Memory", "sizeLimit": "1Mi"}},
                )
                self.assertNotIn("spiffe-workload-socket", mounts)
                self.assertEqual(
                    mounts["spiffe-svid-files"],
                    {"name": "spiffe-svid-files", "mountPath": "/var/run/spire/svid", "readOnly": True},
                )
                self.assertEqual(vols["kernel-key-list"]["configMap"]["name"], "nexus-cell-key-list")
                self.assertTrue(mounts["kernel-key-list"]["readOnly"])

                # Controller ClusterSPIFFEID matching installation.core.controllerSpiffeId, namespace, SA, and podSelector
                spiffe = one_by_kind(docs, "ClusterSPIFFEID")
                self.assertEqual(spiffe["apiVersion"], "spire.spiffe.io/v1alpha1")
                self.assertEqual(spiffe["spec"]["spiffeIDTemplate"], core["controllerSpiffeId"])
                self.assertEqual(spiffe["spec"]["workloadSelectorTemplates"], [f"k8s:sa:{ctrl_sa}"])
                self.assertEqual(
                    spiffe["spec"]["namespaceSelector"]["matchLabels"],
                    {"kubernetes.io/metadata.name": ctrl_ns},
                )
                self.assertEqual(spiffe["spec"]["podSelector"]["matchLabels"], ctrl_sel)

                # ClusterRole includes read-only spire.spiffe.io/clusterspiffeids and agentgateway/httproute detached-prune rules
                cr = one_by_kind(docs, "ClusterRole")
                spiffe_rules = [r for r in cr["rules"] if "spire.spiffe.io" in r["apiGroups"]]
                self.assertEqual(len(spiffe_rules), 1)
                self.assertEqual(spiffe_rules[0]["resources"], ["clusterspiffeids"])
                self.assertEqual(set(spiffe_rules[0]["verbs"]), {"get", "list", "watch"})
                agw_rules = [r for r in cr["rules"] if "agentgateway.dev" in r["apiGroups"]]
                self.assertEqual(len(agw_rules), 1)
                self.assertEqual(agw_rules[0]["resources"], ["agentgatewaypolicies"])
                self.assertEqual(set(agw_rules[0]["verbs"]), {"get", "list", "watch"})
                hr_rules = [
                    r
                    for r in cr["rules"]
                    if "gateway.networking.k8s.io" in r["apiGroups"] and "httproutes" in r["resources"]
                ]
                self.assertEqual(len(hr_rules), 1)
                self.assertEqual(set(hr_rules[0]["verbs"]), {"get", "list", "watch"})

                # Installation-level agentgateway PreRouting + OIDC token proxy route & policy (WS2c, SPEC.md §5.2, U21 2A)
                gw_cfg = core["gateway"]
                gw_hrs = by_kind(docs, "HTTPRoute")
                gw_pols = {p["metadata"]["name"]: p for p in by_kind(docs, "AgentgatewayPolicy")}
                self.assertEqual(len(gw_hrs), 1)
                token_hr = gw_hrs[0]
                self.assertEqual(token_hr["metadata"]["name"], "workspace-identity-token-proxy")
                self.assertEqual(token_hr["metadata"]["namespace"], gw_ns)
                self.assertEqual(
                    token_hr["spec"]["parentRefs"],
                    [
                        {
                            "group": "gateway.networking.k8s.io",
                            "kind": "Gateway",
                            "name": gw_cfg["gatewayName"],
                            "sectionName": "stream-mtls",
                        }
                    ],
                )
                self.assertEqual(
                    token_hr["spec"]["rules"][0]["matches"],
                    [{"path": {"type": "Exact", "value": inst["identity"]["tokenProxyPath"]}, "method": "POST"}],
                )
                self.assertEqual(
                    token_hr["spec"]["rules"][0]["backendRefs"],
                    [{"group": "agentgateway.dev", "kind": "AgentgatewayBackend", "name": gw_cfg["identityBackend"]}],
                )
                self.assertEqual(set(gw_pols.keys()), {"workspace-gateway-prerouting", "workspace-identity-token-proxy"})
                pre = gw_pols["workspace-gateway-prerouting"]
                self.assertEqual(pre["metadata"]["namespace"], gw_ns)
                self.assertEqual(pre["spec"]["traffic"]["phase"], "PreRouting")
                pre_req = pre["spec"]["traffic"]["transformation"]["request"]
                # Crucial: x-agw-verified-stream MUST NOT be in `remove` (agentgateway runs `set` before `remove`!).
                self.assertNotIn("x-agw-verified-stream", pre_req["remove"])
                for spoof_hdr in (
                    "x-workspace-stream",
                    "x-forwarded-for",
                    "x-forwarded-client-cert",
                    "x-forwarded-host",
                    "x-forwarded-proto",
                    "forwarded",
                ):
                    self.assertIn(spoof_hdr, pre_req["remove"])
                self.assertEqual(pre_req["set"][0]["name"], "x-agw-verified-stream")
                self.assertIn(f"spiffe://{core['trustDomain']}/stream/", pre_req["set"][0]["value"])
                tok_pol = gw_pols["workspace-identity-token-proxy"]
                self.assertEqual(tok_pol["metadata"]["namespace"], gw_ns)
                tok_expr = tok_pol["spec"]["traffic"]["authorization"]["policy"]["matchExpressions"][0]
                self.assertNotIn("!has(source.spiffeId)", tok_expr)
                self.assertIn(f"spiffe://{core['trustDomain']}/stream/", tok_expr)

                # NetworkPolicy includes core.kernel + core.telemetry egress AND metrics scrape from telemetryNs
                allow_np = {np["metadata"]["name"]: np for np in by_kind(docs, "NetworkPolicy")}[
                    "workspace-controller-allow"
                ]
                egress = allow_np["spec"]["egress"]
                self.assertTrue(
                    any(
                        any(
                            peer.get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name")
                            == kern_ns
                            and peer.get("podSelector", {}).get("matchLabels") == core["kernel"]["podSelector"]
                            for peer in rule.get("to", [])
                        )
                        and rule.get("ports") == [{"protocol": "TCP", "port": core["kernel"]["port"]}]
                        for rule in egress
                    ),
                    f"{label}: missing core.kernel egress rule",
                )
                self.assertTrue(
                    any(
                        any(
                            peer.get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name")
                            == tel_ns
                            and peer.get("podSelector", {}).get("matchLabels") == core["telemetry"]["podSelector"]
                            for peer in rule.get("to", [])
                        )
                        and rule.get("ports") == [{"protocol": "TCP", "port": core["telemetry"]["port"]}]
                        for rule in egress
                    ),
                    f"{label}: missing core.telemetry egress rule",
                )

                # Verify host.apiServerEgress & identity topology parity per fixture
                cni_np = one_by_kind(docs, "CiliumNetworkPolicy")
                if inst["host"]["apiServerEgress"] == "cniEntity":
                    self.assertTrue(any(e.get("toEntities") == ["kube-apiserver"] for e in cni_np["spec"]["egress"]))
                else:
                    self.assertFalse(any(e.get("toEntities") == ["kube-apiserver"] for e in cni_np["spec"]["egress"]))
                    expected_cidrs = [{"ipBlock": {"cidr": c}} for c in inst["host"]["apiServerCidrs"]]
                    self.assertTrue(
                        any(
                            rule.get("to") == expected_cidrs
                            and rule.get("ports") == [{"protocol": "TCP", "port": inst["host"]["apiServerPort"]}]
                            for rule in egress
                        ),
                        f"{label}: missing apiServerCidrs NetworkPolicy egress rule",
                    )

                # Metrics query egress in CiliumNetworkPolicy: toServices for in-cluster *.svc, toFQDNs for external hosts
                expected_metrics_host = core["metricsQuery"].split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
                if ".svc" in expected_metrics_host:
                    svc_name, svc_ns = expected_metrics_host.split(".", 2)[:2]
                    self.assertTrue(
                        any(
                            e.get("toServices") == [{"k8sService": {"namespace": svc_ns, "serviceName": svc_name}}]
                            for e in cni_np["spec"]["egress"]
                        ),
                        f"{label}: expected in-cluster metricsQuery toServices egress for {svc_ns}/{svc_name}",
                    )
                    self.assertFalse(
                        any(
                            e.get("toFQDNs") == [{"matchName": expected_metrics_host}]
                            for e in cni_np["spec"]["egress"]
                        ),
                        f"{label}: in-cluster *.svc metricsQuery must not rely on broken toFQDNs",
                    )
                else:
                    self.assertTrue(
                        any(
                            e.get("toFQDNs") == [{"matchName": expected_metrics_host}]
                            for e in cni_np["spec"]["egress"]
                        ),
                        f"{label}: missing external metricsQuery toFQDNs egress rule",
                    )

    def test_single_replica_omits_pdb_and_explicit_image_repository_and_digest_override_works(self) -> None:
        custom_digest = "sha256:" + "a" * 64
        docs = render_chart(
            self.standalone_path,
            release_name="single-rep",
            extra_args=[
                "--set",
                "controller.replicas=1",
                "--set",
                "controller.image.repository=registry.custom.example.org/ops/workspace-controller",
                "--set",
                "controller.image.tag=1.2.3",
                "--set",
                f"controller.image.digest={custom_digest}",
            ],
        )
        self.assertEqual(by_kind(docs, "PodDisruptionBudget"), [])
        dep = one_by_kind(docs, "Deployment")
        self.assertEqual(dep["spec"]["replicas"], 1)
        resync = render_chart(
            self.standalone_path,
            release_name="resync",
            extra_args=["--set", "controller.identityResyncSeconds=120"],
        )
        resync_envs = {
            e["name"]: e for e in one_by_kind(resync, "Deployment")["spec"]["template"]["spec"]["containers"][0]["env"]
        }
        self.assertEqual(resync_envs["WORKSPACE_CONTROLLER_IDENTITY_RESYNC_SECS"]["value"], "120")
        self.assertEqual(
            dep["spec"]["template"]["spec"]["containers"][0]["image"],
            f"registry.custom.example.org/ops/workspace-controller:1.2.3@{custom_digest}",
        )

    def test_fail_closed_on_missing_or_malformed_image_digest_and_invalid_controller_values(self) -> None:
        # Rendering ANY installation without supplying controller.image.digest MUST fail closed
        for label, fixture_path in (("standalone", self.standalone_path), ("nordwerk", self.nordwerk_path)):
            with self.subTest(missing_digest=label):
                with self.assertRaises(RuntimeError):
                    render_chart(fixture_path, release_name="no-digest", include_default_digests=False)

        # Rendering kernel-integrated spiffe-helper mode without helperImage.digest MUST fail closed
        with self.subTest(missing_digest="kernel-missing-helper-digest"):
            with self.assertRaises(RuntimeError):
                render_chart(
                    self.nordwerk_path,
                    release_name="no-helper-digest",
                    extra_args=["--set", f"controller.image.digest={TEST_CTRL_DIGEST}"],
                    include_default_digests=False,
                )

        bad_set_cases = (
            ("empty-digest", ["controller.image.digest="]),
            ("all-zero-digest", [f"controller.image.digest=sha256:{'0' * 64}"]),
            ("all-zero-helper-digest", [f"controller.spire.helperImage.digest=sha256:{'0' * 64}"]),
            ("tag-instead-of-digest", ["controller.image.digest=latest"]),
            ("short-digest", ["controller.image.digest=sha256:abcd"]),
            ("uppercase-hex-digest", [f"controller.image.digest=sha256:{'A' * 64}"]),
            ("repo-with-embedded-tag", ["controller.image.repository=reg.example.org/ctrl:v1"]),
            ("zero-replicas", ["controller.replicas=0"]),
            ("invalid-log-level", ["controller.logLevel=trace"]),
            ("same-webhook-and-probes-port", ["controller.ports.webhook=8081", "controller.ports.probes=8081"]),
            ("sa-token-ttl-below-600", ["controller.saTokenExpirationSeconds=599"]),
            ("sa-token-ttl-above-900", ["controller.saTokenExpirationSeconds=901"]),
            ("sa-token-ttl-3600", ["controller.saTokenExpirationSeconds=3600"]),
            ("sa-token-ttl-fractional", ["controller.saTokenExpirationSeconds=600.5"]),
            ("sa-token-ttl-bool", ["controller.saTokenExpirationSeconds=true"]),
            ("identity-resync-zero", ["controller.identityResyncSeconds=0"]),
            ("identity-resync-above-a-day", ["controller.identityResyncSeconds=86401"]),
            ("identity-resync-fractional", ["controller.identityResyncSeconds=60.5"]),
            ("identity-resync-string", ["controller.identityResyncSeconds=hourly"]),
            ("disallowed-spire-csi-driver", ["controller.spire.csiDriver=ebs.csi.aws.com"]),
            ("invalid-spire-mode", ["controller.spire.mode=raw-socket"]),
            ("csi-files-with-socket-only-driver", ["controller.spire.mode=csi-files", "controller.spire.csiDriver=csi.spiffe.io"]),
            ("csi-files-with-disallowed-driver", ["controller.spire.mode=csi-files", "controller.spire.csiDriver=ebs.csi.aws.com"]),
            ("svid-path-outside-mount-dir", ["controller.spire.svidCertFile=/tmp/svid.pem"]),
        )
        for label, set_args in bad_set_cases:
            with self.subTest(fault=label):
                extra: list[str] = []
                for arg in set_args:
                    extra.extend(["--set", arg])
                with self.assertRaises(RuntimeError, msg=f"expected Helm render failure for {label}"):
                    render_chart(self.nordwerk_path, release_name="fail-closed", extra_args=extra)

        # Empty NetworkPolicyPeer `{}` in webhookIngressFrom / metricsIngressFrom MUST fail closed
        for field in ("webhookIngressFrom", "metricsIngressFrom"):
            with self.subTest(fault=f"empty-peer-in-{field}"):
                mutated = copy.deepcopy(self.standalone_doc)
                mutated["controller"] = {"networkPolicy": {field: [{}]}}
                with self.assertRaises(RuntimeError):
                    render_mutated(mutated)

        # Bad controllerSpiffeId (wrong trustDomain, /stream/ path, or identical to kernelSpiffeId)
        for label, bad_id in (
            ("wrong-trust-domain", "spiffe://other.example.org/core/workspace-controller"),
            ("reserved-stream-prefix", "spiffe://trust.nordwerk.example.org/stream/controller"),
            ("same-as-kernel", self.nordwerk_doc["installation"]["core"]["kernelSpiffeId"]),
        ):
            with self.subTest(bad_spiffe=label):
                mutated = copy.deepcopy(self.nordwerk_doc)
                mutated["installation"]["core"]["controllerSpiffeId"] = bad_id
                with self.assertRaises(RuntimeError):
                    render_mutated(mutated)

        # Conflicting identity.service + identity.egressCidrs fails closed
        with self.subTest(fault="conflicting-identity-service-and-cidrs"):
            mutated = copy.deepcopy(self.nordwerk_doc)
            mutated["installation"]["identity"]["egressCidrs"] = ["198.51.100.0/24"]
            with self.assertRaises(RuntimeError):
                render_mutated(mutated)

    def test_ca_bundles_set_oidc_and_metrics_ca_envs_and_fail_closed_in_standalone(self) -> None:
        docs = render_chart(
            self.nordwerk_path,
            release_name="ca-bundles",
            extra_args=[
                "--set",
                "controller.caBundles.gitConfigMap=git-ca",
                "--set",
                "controller.caBundles.identityConfigMap=idp-ca",
                "--set",
                "controller.caBundles.metricsConfigMap=prom-ca",
            ],
        )
        dep = one_by_kind(docs, "Deployment")
        c = dep["spec"]["template"]["spec"]["containers"][0]
        envs = env_map(c)
        self.assertEqual(envs["WORKSPACE_CONTROLLER_GIT_CA_BUNDLE_FILE"]["value"], "/var/run/nexus/ca/git/ca.crt")
        self.assertEqual(
            envs["WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE"]["value"], "/var/run/nexus/ca/identity/ca.crt"
        )
        self.assertEqual(
            envs["WORKSPACE_CONTROLLER_OIDC_CA_BUNDLE_FILE"]["value"], "/var/run/nexus/ca/identity/ca.crt"
        )
        self.assertEqual(
            envs["WORKSPACE_CONTROLLER_METRICS_CA_BUNDLE_FILE"]["value"], "/var/run/nexus/ca/metrics/ca.crt"
        )
        mounts = {m["name"]: m for m in c["volumeMounts"]}
        for vol_name, path in (
            ("git-ca-bundle", "/var/run/nexus/ca/git"),
            ("identity-ca-bundle", "/var/run/nexus/ca/identity"),
            ("metrics-ca-bundle", "/var/run/nexus/ca/metrics"),
        ):
            self.assertEqual(mounts[vol_name], {"name": vol_name, "mountPath": path, "readOnly": True})

        # metricsConfigMap in standalone mode MUST fail closed
        with self.assertRaises(RuntimeError):
            render_chart(
                self.standalone_path,
                release_name="ca-standalone-fail",
                extra_args=["--set", "controller.caBundles.metricsConfigMap=prom-ca"],
            )

    def test_spire_csi_files_mode_mounts_cert_manager_csi_without_sidecar(self) -> None:
        docs = render_chart(
            self.nordwerk_path,
            release_name="csi-files",
            extra_args=[
                "--set",
                f"controller.image.digest={TEST_CTRL_DIGEST}",
                "--set",
                "controller.spire.mode=csi-files",
                "--set",
                "controller.spire.csiDriver=spiffe.csi.cert-manager.io",
                "--set",
                "controller.spire.mountPath=/var/run/spire",
                "--set",
                "controller.spire.svidCertFile=/var/run/spire/tls.crt",
                "--set",
                "controller.spire.svidKeyFile=/var/run/spire/tls.key",
                "--set",
                "controller.spire.trustBundleFile=/var/run/spire/ca.crt",
            ],
            include_default_digests=False,
        )
        self.assertEqual(by_kind(docs, "ConfigMap"), [])
        dep = one_by_kind(docs, "Deployment")
        pod_spec = dep["spec"]["template"]["spec"]
        self.assertEqual(len(pod_spec["containers"]), 1)
        c = pod_spec["containers"][0]
        envs = env_map(c)
        self.assertEqual(envs["WORKSPACE_CONTROLLER_SPIFFE_SVID_CERT_FILE"]["value"], "/var/run/spire/tls.crt")
        self.assertEqual(envs["WORKSPACE_CONTROLLER_SPIFFE_SVID_KEY_FILE"]["value"], "/var/run/spire/tls.key")
        self.assertEqual(envs["WORKSPACE_CONTROLLER_SPIFFE_TRUST_BUNDLE_FILE"]["value"], "/var/run/spire/ca.crt")
        vols = {v["name"]: v for v in pod_spec["volumes"]}
        self.assertEqual(
            vols["spiffe-workload-svid"],
            {"name": "spiffe-workload-svid", "csi": {"driver": "spiffe.csi.cert-manager.io", "readOnly": True}},
        )

    def test_network_policy_explicit_ingress_peers_and_oidc_token_endpoint_override(self) -> None:
        mutated = copy.deepcopy(self.standalone_doc)
        mutated["controller"] = {
            "oidcTokenEndpoint": "https://sso-token.example.net:8443/oauth2/token",
            "networkPolicy": {
                "webhookIngressFrom": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "git-gw"}}}],
                "metricsIngressFrom": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "obs-prom"}}}],
            },
        }
        docs = render_mutated(mutated)
        allow_np = {np["metadata"]["name"]: np for np in by_kind(docs, "NetworkPolicy")}["workspace-controller-allow"]
        self.assertEqual(allow_np["spec"]["policyTypes"], ["Ingress", "Egress"])
        self.assertEqual(len(allow_np["spec"]["ingress"]), 2)
        self.assertEqual(
            allow_np["spec"]["ingress"][0]["from"],
            [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "git-gw"}}}],
        )
        self.assertEqual(
            allow_np["spec"]["ingress"][1]["from"],
            [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "obs-prom"}}}],
        )
        cni_np = one_by_kind(docs, "CiliumNetworkPolicy")
        dns_names = [
            entry["matchName"]
            for rule in cni_np["spec"]["egress"]
            for tp in rule.get("toPorts", [])
            for entry in tp.get("rules", {}).get("dns", [])
            if "matchName" in entry
        ]
        self.assertIn("sso-token.example.net", dns_names)
        self.assertTrue(
            any(
                e.get("toFQDNs") == [{"matchName": "sso-token.example.net"}]
                and e.get("toPorts") == [{"ports": [{"port": "8443", "protocol": "TCP"}]}]
                for e in cni_np["spec"]["egress"]
            )
        )

        # In-cluster *.svc OIDC token endpoint override renders toServices instead of toFQDNs
        mutated_svc = copy.deepcopy(self.standalone_doc)
        mutated_svc["controller"] = {"oidcTokenEndpoint": "http://token-proxy.auth-ns.svc:8080/token"}
        docs_svc = render_mutated(mutated_svc)
        cni_svc = one_by_kind(docs_svc, "CiliumNetworkPolicy")
        self.assertTrue(
            any(
                e.get("toServices") == [{"k8sService": {"namespace": "auth-ns", "serviceName": "token-proxy"}}]
                and e.get("toPorts") == [{"ports": [{"port": "8080", "protocol": "TCP"}]}]
                for e in cni_svc["spec"]["egress"]
            )
        )

    def test_standard_namespaces_with_custom_selectors_strip_values_yaml_placeholders(self) -> None:
        mutated = copy.deepcopy(self.nordwerk_doc)
        mutated["installation"]["host"]["dns"]["namespace"] = "kube-system"
        mutated["installation"]["host"]["dns"]["podSelector"] = {"app.kubernetes.io/name": "coredns"}
        mutated["installation"]["controller"]["namespace"] = "workspace-controller"
        mutated["installation"]["controller"]["podSelector"] = {"custom.example.org/app": "reconciler"}
        mutated["installation"]["identity"]["service"] = "id-system/idp-http"
        mutated["installation"]["identity"]["podSelector"] = {"custom.example.org/app": "keycloak"}

        docs = render_mutated(mutated)
        dep = one_by_kind(docs, "Deployment")
        self.assertEqual(dep["spec"]["selector"]["matchLabels"], {"custom.example.org/app": "reconciler"})
        cni_np = one_by_kind(docs, "CiliumNetworkPolicy")
        dns_rule = cni_np["spec"]["egress"][0]
        self.assertEqual(
            dns_rule["toEndpoints"][0]["matchLabels"],
            {
                "k8s:io.kubernetes.pod.namespace": "kube-system",
                "k8s:app.kubernetes.io/name": "coredns",
            },
        )
        allow_np = {np["metadata"]["name"]: np for np in by_kind(docs, "NetworkPolicy")}["workspace-controller-allow"]
        id_egress = [
            rule
            for rule in allow_np["spec"]["egress"]
            if any(
                p.get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name") == "id-system"
                for p in rule.get("to", [])
            )
        ]
        self.assertEqual(len(id_egress), 1)
        self.assertEqual(
            id_egress[0]["to"][0]["podSelector"]["matchLabels"],
            {"custom.example.org/app": "keycloak"},
        )

    def test_w7_zero_leaks_and_structural_isomorphism_across_disjoint_controller_manifests(self) -> None:
        nw_ctrl = [d for d in self.nordwerk_docs if d.get("kind") in CONTROLLER_KINDS]
        sl_ctrl = [d for d in self.suedlicht_docs if d.get("kind") in CONTROLLER_KINDS]
        nw_text = yaml.safe_dump_all(nw_ctrl, sort_keys=True, width=10_000)
        sl_text = yaml.safe_dump_all(sl_ctrl, sort_keys=True, width=10_000)

        for forbidden in (
            "suedlicht",
            "reconcile-ns",
            "layer-agent-sa",
            "example.invalid",
            "id-system",
            "node-dns",
            "dns-system",
        ):
            self.assertNotIn(forbidden, nw_text)
        for forbidden in (
            "nordwerk",
            "ws-ctrl",
            "ws-controller-sa",
            "example.invalid",
            "id-system",
            "idp-core",
            "kube-dns",
            "app.kubernetes.io/name: workspace-controller",
        ):
            self.assertNotIn(forbidden, sl_text)

        # Structural W7 isomorphism on two completely disjoint installations sharing cniEntity + in-cluster identity
        alpha = copy.deepcopy(self.nordwerk_doc)
        alpha["installation"]["labelPrefix"] = "ws.alpha.example.org"
        alpha["installation"]["controller"]["podSelector"] = {"ws.alpha.example.org/role": "controller"}
        alpha["installation"]["identity"]["podSelector"] = {"ws.alpha.example.org/app": "idp-core"}
        alpha["installation"]["core"]["kernel"]["podSelector"] = {"ws.alpha.example.org/app": "kernel-node"}
        alpha["installation"]["core"]["telemetry"]["podSelector"] = {"ws.alpha.example.org/app": "otel-collector"}

        beta = copy.deepcopy(self.nordwerk_doc)
        beta["installation"]["name"] = "solaris-us"
        beta["installation"]["factory"] = "solaris"
        beta["installation"]["labelPrefix"] = "ws.solaris.example.net"
        beta["installation"]["delivery"]["namespace"] = "cd-solaris"
        beta["installation"]["controller"]["namespace"] = "ctrl-solaris"
        beta["installation"]["controller"]["serviceAccount"] = "solaris-sa"
        beta["installation"]["controller"]["identityClientId"] = "solaris-client"
        beta["installation"]["controller"]["webhookSecretName"] = "solaris-hook"
        beta["installation"]["controller"]["podSelector"] = {"ws.solaris.example.net/role": "reconciler"}
        beta["installation"]["identity"]["issuer"] = "https://id.solaris.example.net/realms/solaris"
        beta["installation"]["identity"]["adminUrl"] = "https://id.solaris.example.net/admin/realms/solaris"
        beta["installation"]["identity"]["service"] = "auth-solaris/authn-svc"
        beta["installation"]["identity"]["podSelector"] = {"ws.solaris.example.net/app": "authn-pod"}
        beta["installation"]["git"]["declarationRepo"] = "https://git.solaris.example.net/solaris/decls.git"
        beta["installation"]["git"]["apiUrl"] = "https://git.solaris.example.net/api/v1"
        beta["installation"]["git"]["statusContext"] = "solaris-ws"
        beta["installation"]["registry"]["url"] = "https://reg.solaris.example.net"
        beta["installation"]["entry"]["domain"] = "streams.solaris.example.net"
        beta["installation"]["core"]["kernel"]["service"] = "k-solaris/k-api"
        beta["installation"]["core"]["kernel"]["podSelector"] = {"ws.solaris.example.net/app": "k-node"}
        beta["installation"]["core"]["gateway"]["service"] = "gw-solaris/gw-svc"
        beta["installation"]["core"]["telemetry"]["service"] = "obs-solaris/obs-svc"
        beta["installation"]["core"]["telemetry"]["podSelector"] = {"ws.solaris.example.net/app": "obs-pod"}
        beta["installation"]["core"]["kernelAudience"] = "solaris-core-aud"
        beta["installation"]["core"]["trustDomain"] = "trust.solaris.example.net"
        beta["installation"]["core"]["kernelSpiffeId"] = "spiffe://trust.solaris.example.net/core/k"
        beta["installation"]["core"]["controllerSpiffeId"] = "spiffe://trust.solaris.example.net/core/ctrl"
        beta["installation"]["core"]["metricsQuery"] = "https://prom.solaris.example.net/api/v1/query"
        for rk in ("0", "1"):
            beta["installation"]["rings"][rk]["vclusterChart"] = beta["installation"]["rings"][rk]["vclusterChart"].replace(
                "registry.nordwerk.example.org", "reg.solaris.example.net"
            )
            beta["installation"]["rings"][rk]["boundaryChart"] = beta["installation"]["rings"][rk]["boundaryChart"].replace(
                "registry.nordwerk.example.org", "reg.solaris.example.net"
            )

        alpha_ctrl = [d for d in render_mutated(alpha) if d.get("kind") in CONTROLLER_KINDS]
        beta_ctrl = [d for d in render_mutated(beta) if d.get("kind") in CONTROLLER_KINDS]
        self.assertEqual([d["kind"] for d in alpha_ctrl], [d["kind"] for d in beta_ctrl])
        self.assertEqual(len(alpha_ctrl), 15)

        beta_text = yaml.safe_dump_all(beta_ctrl, sort_keys=True, width=10_000)
        for leaked in ("nordwerk", "ws-ctrl", "ws-controller-sa", "idp-core", "kern-sys", "kernel-api", "obs-sys"):
            self.assertNotIn(leaked, beta_text)

        def canonicalize_node(node: Any, replacements: list[tuple[str, str]]) -> Any:
            if isinstance(node, str):
                out = node
                for old, new in replacements:
                    out = out.replace(old, new)
                return out
            if isinstance(node, list):
                return [canonicalize_node(item, replacements) for item in node]
            if isinstance(node, dict):
                return {
                    canonicalize_node(k, replacements): canonicalize_node(v, replacements)
                    for k, v in node.items()
                }
            return node

        def canonicalize(docs: list[dict[str, Any]], replacements: list[tuple[str, str]]) -> Any:
            ordered = sorted(replacements, key=lambda kv: len(kv[0]), reverse=True)
            return canonicalize_node(docs, ordered)

        alpha_canon = canonicalize(
            alpha_ctrl,
            [
                ("spiffe://trust.nordwerk.example.org/core/workspace-controller", "<CTRL_SPIFFE>"),
                ("spiffe://trust.nordwerk.example.org/core/kernel", "<KERN_SPIFFE>"),
                ("https://id.nordwerk.example.org/realms/nordwerk", "<IDP_ISSUER>"),
                ("https://id.nordwerk.example.org/admin/realms/nordwerk", "<IDP_ADMIN>"),
                ("https://git.nordwerk.example.org/nordwerk/declarations.git", "<GIT_REPO>"),
                ("https://git.nordwerk.example.org/api/v1", "<GIT_API>"),
                ("https://metrics.nordwerk.example.org/api/v1/query", "<METRICS_QUERY>"),
                ("metrics.nordwerk.example.org", "<METRICS_HOST>"),
                ("registry.nordwerk.example.org", "<REG_HOST>"),
                ("id.nordwerk.example.org", "<IDP_HOST>"),
                ("git.nordwerk.example.org", "<GIT_HOST>"),
                ("streams.nordwerk.example.org", "<ENTRY_DOMAIN>"),
                ("trust.nordwerk.example.org", "<TRUST_DOMAIN>"),
                ("ws.alpha.example.org/role", "<CTRL_SEL_KEY>"),
                ("ws.alpha.example.org/app", "<APP_SEL_KEY>"),
                ("ws.alpha.example.org", "<LABEL_PREFIX>"),
                ("nordwerk-ws-controller", "<IDP_CLIENT>"),
                ("nordwerk-kernel-api", "<KERNEL_AUD>"),
                ("nordwerk-eu", "<INST_NAME>"),
                ("ws-controller-sa", "<CTRL_SA>"),
                ("git-hook-hmac", "<WEBHOOK_SECRET>"),
                ("ws-ctrl", "<CTRL_NS>"),
                ("argocd-sys", "<DELIVERY_NS>"),
                ("id-sys", "<IDP_NS>"),
                ("idp-core", "<IDP_APP>"),
                ("kern-sys", "<KERN_NS>"),
                ("kernel-api", "<KERN_SVC>"),
                ("kernel-node", "<KERN_APP>"),
                ("edge-gw", "<GW_NS>"),
                ("obs-sys", "<OTEL_NS>"),
                ("otel-collector", "<OTEL_SVC>"),
                ("nordwerk", "<FACTORY>"),
            ],
        )
        # Normalize the two fixture-specific literal values that are shorter substrings (`controller`, `workspace`)
        for doc in alpha_canon:
            for env in (
                doc.get("spec", {})
                .get("template", {})
                .get("spec", {})
                .get("containers", [{}])[0]
                .get("env", [])
            ):
                if env.get("name") == "WORKSPACE_CONTROLLER_GIT_STATUS_CONTEXT":
                    env["value"] = "<STATUS_CTX>"
        beta_canon = canonicalize(
            beta_ctrl,
            [
                ("spiffe://trust.solaris.example.net/core/ctrl", "<CTRL_SPIFFE>"),
                ("spiffe://trust.solaris.example.net/core/k", "<KERN_SPIFFE>"),
                ("https://id.solaris.example.net/realms/solaris", "<IDP_ISSUER>"),
                ("https://id.solaris.example.net/admin/realms/solaris", "<IDP_ADMIN>"),
                ("https://git.solaris.example.net/solaris/decls.git", "<GIT_REPO>"),
                ("https://git.solaris.example.net/api/v1", "<GIT_API>"),
                ("https://prom.solaris.example.net/api/v1/query", "<METRICS_QUERY>"),
                ("prom.solaris.example.net", "<METRICS_HOST>"),
                ("reg.solaris.example.net", "<REG_HOST>"),
                ("id.solaris.example.net", "<IDP_HOST>"),
                ("git.solaris.example.net", "<GIT_HOST>"),
                ("streams.solaris.example.net", "<ENTRY_DOMAIN>"),
                ("trust.solaris.example.net", "<TRUST_DOMAIN>"),
                ("ws.solaris.example.net/role", "<CTRL_SEL_KEY>"),
                ("ws.solaris.example.net/app", "<APP_SEL_KEY>"),
                ("ws.solaris.example.net", "<LABEL_PREFIX>"),
                ("solaris-core-aud", "<KERNEL_AUD>"),
                ("solaris-client", "<IDP_CLIENT>"),
                ("solaris-us", "<INST_NAME>"),
                ("solaris-ws", "<STATUS_CTX>"),
                ("solaris-sa", "<CTRL_SA>"),
                ("solaris-hook", "<WEBHOOK_SECRET>"),
                ("ctrl-solaris", "<CTRL_NS>"),
                ("cd-solaris", "<DELIVERY_NS>"),
                ("auth-solaris", "<IDP_NS>"),
                ("authn-svc", "<IDP_APP>"),
                ("authn-pod", "<IDP_APP>"),
                ("k-solaris", "<KERN_NS>"),
                ("k-api", "<KERN_SVC>"),
                ("k-node", "<KERN_APP>"),
                ("gw-solaris", "<GW_NS>"),
                ("obs-solaris", "<OTEL_NS>"),
                ("obs-svc", "<OTEL_SVC>"),
                ("obs-pod", "<OTEL_SVC>"),
                ("reconciler", "controller"),
                ("solaris", "<FACTORY>"),
            ],
        )
        self.assertEqual(alpha_canon, beta_canon)

    def test_containerfile_pins_all_from_digests_matches_deps_txt_and_hardens_runtime(self) -> None:
        self.assertTrue(CONTAINERFILE_PATH.is_file(), "missing controller/Containerfile")
        self.assertTrue(DOCKERIGNORE_PATH.is_file(), "missing controller/Containerfile.dockerignore")
        cf_text = CONTAINERFILE_PATH.read_text(encoding="utf-8")

        self.assertTrue(
            any(line.strip() == "# Feature: WS-INST-1" for line in cf_text.splitlines()),
            "controller/Containerfile must declare `# Feature: WS-INST-1`",
        )

        # Parse rust-toolchain.toml channel
        tc = tomllib.loads(RUST_TOOLCHAIN_PATH.read_text(encoding="utf-8"))
        rust_ver = tc["toolchain"]["channel"]

        # Parse every FROM image and cross-check against deps.txt (including >= 7-day age & pass status)
        from_refs = [m.group(1) for line in cf_text.splitlines() if (m := FROM_RE.match(line))]
        self.assertEqual(len(from_refs), 2, f"expected multi-stage builder + distroless runtime, got {from_refs}")

        today = datetime.now(timezone.utc).date()
        dep_entries, dep_findings = CHECK_RULES.parse_deps_ledger(REPO_ROOT, today)
        self.assertEqual(dep_findings, [], [f.format() for f in dep_findings])
        image_deps = {e.name: e for e in dep_entries if e.kind == "image"}

        for idx, ref in enumerate(from_refs):
            self.assertRegex(ref, IMAGE_WITH_DIGEST_RE, f"FROM stage {idx} must be pinned by @sha256: {ref!r}")
            repo_name, pin_val = _normalize_docker_image_name(ref)
            self.assertIn(repo_name, image_deps, f"Containerfile FROM image {repo_name!r} missing from deps.txt")
            dep = image_deps[repo_name]
            self.assertEqual(dep.pin, pin_val, f"Containerfile FROM {ref!r} differs from deps.txt pin {dep.pin!r}")
            self.assertEqual(dep.status, "pass")
            self.assertGreaterEqual(today - dep.release_date, timedelta(days=7))

        # Builder matches rust-toolchain.toml; runtime is distroless nonroot
        self.assertIn(f"rust:{rust_ver}-slim-trixie@sha256:", from_refs[0])
        self.assertIn("gcr.io/distroless/cc-debian13:nonroot@sha256:", from_refs[1])

        # Reproducible build & runtime hardening checks
        self.assertIn("ARG SOURCE_DATE_EPOCH", cf_text)
        self.assertIn(f"ENV RUSTUP_TOOLCHAIN={rust_ver}", cf_text)
        self.assertRegex(cf_text, r"cargo\s+build\s+--locked\s+--release\s+--bin\s+workspace-controller")
        self.assertIn("USER 65532:65532", cf_text)
        self.assertIn('ENTRYPOINT ["/usr/local/bin/workspace-controller"]', cf_text)
        self.assertIn('CMD ["serve"]', cf_text)
        # Zero apt-get / curl / wget instructions in Containerfile
        instruction_text = "\n".join(
            line for line in cf_text.splitlines() if line.strip() and not line.lstrip().startswith("#")
        )
        for forbidden in ("apt-get", "curl ", "wget "):
            self.assertNotIn(forbidden, instruction_text)

        # Makefile defines controller-image outside pre-ci
        mk_text = MAKEFILE_PATH.read_text(encoding="utf-8")
        self.assertRegex(mk_text, r"(?m)^controller-image:")
        pre_ci_line = next(line for line in mk_text.splitlines() if line.startswith("pre-ci:"))
        self.assertNotIn("controller-image", pre_ci_line)

    def test_ws_inst_2_usage_kinds_non_canonical_unit_fails_closed(self) -> None:
        def _render_expect_fail(mutated_doc: dict[str, Any], expected_err: str, label: str) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                vp = Path(tmp) / "inst.yaml"
                vp.write_text(yaml.safe_dump(mutated_doc, sort_keys=False), encoding="utf-8")
                proc = subprocess.run(
                    [
                        "helm",
                        "template",
                        "bad-unit",
                        str(CHART_DIR),
                        "-f",
                        str(vp),
                        "--set",
                        f"controller.image.digest={TEST_CTRL_DIGEST}",
                        "--set",
                        f"controller.spire.helperImage.digest={TEST_HELPER_DIGEST}",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
            self.assertNotEqual(proc.returncode, 0, f"expected helm template failure for {label}")
            self.assertIn(expected_err, proc.stderr, f"unexpected stderr for {label}: {proc.stderr}")

        for kind_key, bad_unit, expected_unit in (
            ("cpu", "mcpu-hour", "mcpu-s"),
            ("memory", "mib-hour", "mib-s"),
            ("storage", "gib-hour", "gib-h"),
            ("ownNode", "node-hour", "node-s"),
        ):
            with self.subTest(kind=kind_key, bad_unit=bad_unit):
                bad_doc = copy.deepcopy(self.nordwerk_doc)
                bad_doc["installation"]["core"]["usageKinds"][kind_key]["unit"] = bad_unit
                _render_expect_fail(bad_doc, expected_unit, f"{kind_key}={bad_unit}")

        # W21 / additionalProperties parity: extra child key (pricePerUnit) must fail closed at Helm render time!
        with self.subTest(case="w21_extra_child_price_field"):
            bad_doc = copy.deepcopy(self.nordwerk_doc)
            bad_doc["installation"]["core"]["usageKinds"]["cpu"]["pricePerUnit"] = 0.05
            _render_expect_fail(bad_doc, "only name and unit are allowed", "w21_extra_child_price_field")

        with self.subTest(case="extra_top_level_usage_kind"):
            bad_doc = copy.deepcopy(self.nordwerk_doc)
            bad_doc["installation"]["core"]["usageKinds"]["gpu"] = {"name": "host_gpu", "unit": "gpu-s"}
            _render_expect_fail(bad_doc, 'unexpected key "gpu"', "extra_top_level_usage_kind")

        with self.subTest(case="duplicate_usage_kind_name"):
            bad_doc = copy.deepcopy(self.nordwerk_doc)
            bad_doc["installation"]["core"]["usageKinds"]["memory"]["name"] = bad_doc["installation"]["core"][
                "usageKinds"
            ]["cpu"]["name"]
            _render_expect_fail(bad_doc, "four distinct names", "duplicate_usage_kind_name")

        with self.subTest(case="missing_own_node_kind"):
            bad_doc = copy.deepcopy(self.nordwerk_doc)
            del bad_doc["installation"]["core"]["usageKinds"]["ownNode"]
            _render_expect_fail(bad_doc, "usageKinds.ownNode is required", "missing_own_node_kind")

        for label, bad_val in (("int_unit", 123), ("bool_false_unit", False)):
            with self.subTest(case=label):
                bad_doc = copy.deepcopy(self.nordwerk_doc)
                bad_doc["installation"]["core"]["usageKinds"]["cpu"]["unit"] = bad_val
                _render_expect_fail(bad_doc, "must be a string", label)

        with self.subTest(case="bool_false_name"):
            bad_doc = copy.deepcopy(self.nordwerk_doc)
            bad_doc["installation"]["core"]["usageKinds"]["cpu"]["name"] = False
            _render_expect_fail(bad_doc, "must be a string", "bool_false_name")

    def test_cilium_v1_20_5_dns_matchpattern_semantics_and_ndots_search_paths(self) -> None:
        # 1. Self-check against Cilium v1.20.5 pkg/fqdn/matchpattern/matchpattern_test.go vectors
        #    and prove the legacy broken `*.svc` / `*.svc.*` rules fail real cluster-local lookups.
        self.assertEqual(
            cilium_to_anchored_regexp(cilium_sanitize_match_pattern("*.cilium.io")),
            "^[-a-zA-Z0-9_]*[.]cilium[.]io[.]$",
        )
        self.assertEqual(
            cilium_to_anchored_regexp(cilium_sanitize_match_pattern("**.cilium.io")),
            "^([-a-zA-Z0-9_]+([.][-a-zA-Z0-9_]+){0,})[.]cilium[.]io[.]$",
        )
        self.assertEqual(
            cilium_to_anchored_regexp(cilium_sanitize_match_pattern("test.**.cilium.io")),
            "^test[.][-a-zA-Z0-9_]*[.]cilium[.]io[.]$",
        )
        legacy_broken = cilium_compile_dns_rules([{"matchPattern": "*.svc"}, {"matchPattern": "*.svc.*"}])
        for broken_target in (
            "vc-alpha.stream-alpha.svc.",
            "vc-alpha.stream-alpha.svc.cluster.local.",
            "keycloak.zentrale.svc.cluster.local.",
            "kubernetes.default.svc.cluster.local.",
        ):
            self.assertIsNone(
                legacy_broken.search(broken_target),
                f"legacy broken patterns must NOT match {broken_target} under Cilium v1.20.5",
            )

        # 2. Validate every rendered fixture (standalone, default, nordwerk, suedlicht, swap)
        #    plus an in-cluster `.svc.cluster.local` installation and external `.svc.<domain>` host.
        in_cluster_doc = copy.deepcopy(self.nordwerk_doc)
        in_cluster_doc["installation"]["identity"]["issuer"] = "https://keycloak.zentrale.svc.cluster.local:8443/realms/f"
        in_cluster_doc["installation"]["identity"]["adminUrl"] = (
            "https://keycloak.zentrale.svc.cluster.local:8443/admin/realms/f"
        )
        in_cluster_doc["installation"]["git"]["apiUrl"] = "https://forgejo.zentrale.svc.cluster.local:3000/api/v1"
        in_cluster_doc["installation"]["core"]["metricsQuery"] = (
            "http://prometheus.obs-sys.svc.cluster.local:9090/api/v1/query"
        )
        in_cluster_docs = render_mutated(in_cluster_doc)

        # External domain whose 3rd label happens to be `svc` MUST render toFQDNs (never hijacked into toServices!)
        # and MUST appear in rules.dns matchName.
        ext_svc_label_doc = copy.deepcopy(self.standalone_doc)
        ext_svc_label_doc["installation"]["git"]["apiUrl"] = "https://api.prod.svc.example.com:8443/api/v1"
        ext_svc_label_docs = render_mutated(ext_svc_label_doc)
        ext_svc_cnp = one_by_kind(ext_svc_label_docs, "CiliumNetworkPolicy")
        self.assertTrue(
            any(e.get("toFQDNs") == [{"matchName": "api.prod.svc.example.com"}] for e in ext_svc_cnp["spec"]["egress"]),
            "external api.prod.svc.example.com must use toFQDNs, not be hijacked as k8sService",
        )
        self.assertFalse(
            any("toServices" in e for e in ext_svc_cnp["spec"]["egress"]),
            "external api.prod.svc.example.com must not emit k8sService toServices",
        )

        # Mixed-case / trailing-dot in-cluster OIDC override MUST normalize and emit toServices (not broken toFQDNs).
        mixed_case_doc = copy.deepcopy(self.standalone_doc)
        mixed_case_doc["controller"] = {"oidcTokenEndpoint": "https://Keycloak.id-sys.svc.cluster.local.:8443/token"}
        mixed_case_docs = render_mutated(mixed_case_doc)
        mixed_case_cnp = one_by_kind(mixed_case_docs, "CiliumNetworkPolicy")
        self.assertTrue(
            any(
                e.get("toServices") == [{"k8sService": {"namespace": "id-sys", "serviceName": "keycloak"}}]
                for e in mixed_case_cnp["spec"]["egress"]
            ),
            "mixed-case trailing-dot *.svc.cluster.local. must normalize to toServices",
        )

        # Over-253-char URL hostname MUST fail closed at Helm render time (Cilium MaxFQDNLength / RFC 1035 guard).
        overlong_doc = copy.deepcopy(self.standalone_doc)
        overlong_host = f"{'a' * 60}.{'b' * 60}.{'c' * 60}.{'d' * 60}.example.org"  # 255 chars > 253
        overlong_doc["installation"]["git"]["apiUrl"] = f"https://{overlong_host}/api/v1"
        with self.assertRaises(RuntimeError):
            render_mutated(overlong_doc)

        fixture_cases = (
            (
                "standalone",
                self.standalone_doc["installation"],
                self.standalone_docs,
                ("git.meridian.example.org", "id.meridian.example.org"),
            ),
            (
                "default-values",
                self.default_doc["installation"],
                self.default_docs,
                ("git.example.invalid", "id.example.invalid"),
            ),
            (
                "nordwerk",
                self.nordwerk_doc["installation"],
                self.nordwerk_docs,
                ("git.nordwerk.example.org", "id.nordwerk.example.org", "metrics.nordwerk.example.org"),
            ),
            (
                "suedlicht",
                self.suedlicht_doc["installation"],
                self.suedlicht_docs,
                ("code.suedlicht.example.net", "auth.suedlicht.example.net"),
            ),
            (
                "zentrale-swap",
                self.swap_doc["installation"],
                self.swap_docs,
                ("sso.alt-id.nordwerk.example.org", "scm.alt-git.nordwerk.example.org"),
            ),
            (
                "in-cluster-svc",
                in_cluster_doc["installation"],
                in_cluster_docs,
                (
                    "keycloak.zentrale.svc.cluster.local",
                    "forgejo.zentrale.svc.cluster.local",
                    "prometheus.obs-sys.svc.cluster.local",
                ),
            ),
            (
                "external-svc-label",
                ext_svc_label_doc["installation"],
                ext_svc_label_docs,
                ("api.prod.svc.example.com", "id.meridian.example.org"),
            ),
        )

        for label, inst, docs, configured_hosts in fixture_cases:
            with self.subTest(fixture=label):
                ctrl_ns = inst["controller"]["namespace"]
                cni_np = one_by_kind(docs, "CiliumNetworkPolicy")
                dns_rules = [
                    entry
                    for rule in cni_np["spec"]["egress"]
                    for tp in rule.get("toPorts", [])
                    for entry in tp.get("rules", {}).get("dns", [])
                ]
                self.assertGreaterEqual(len(dns_rules), 1)

                # Exactly one scoped matchPattern (`**.svc.cluster.local`); NEVER bare `*.svc` / `*.*.svc`
                # (which host CoreDNS forwards upstream) or `**.cluster.local` (pod DNS recon) or `*` / `**`.
                patterns = [r["matchPattern"] for r in dns_rules if "matchPattern" in r]
                self.assertEqual(patterns, ["**.svc.cluster.local"])
                for rule in dns_rules:
                    cilium_validate_dns_rule(rule)
                    if "matchPattern" in rule:
                        self.assertIsNone(
                            CILIUM_DNS_WILDCARD_RE.match(rule["matchPattern"]),
                            f"{label}: catch-all DNS wildcard forbidden: {rule!r}",
                        )

                compiled = cilium_compile_dns_rules(dns_rules)
                self.assertNotEqual(compiled.pattern, CILIUM_MATCH_ALL_ANCHORED)

                must_match = [
                    "vc-alpha.stream-alpha.svc.cluster.local.",
                    "keycloak.zentrale.svc.cluster.local.",
                    "forgejo.zentrale.svc.cluster.local.",
                    "kubernetes.default.svc.cluster.local.",
                    "prom.tele-sys.svc.cluster.local.",
                    f"vc-alpha.stream-alpha.svc.{ctrl_ns}.svc.cluster.local.",
                    "vc-alpha.stream-alpha.svc.svc.cluster.local.",
                    f"keycloak.zentrale.svc.cluster.local.{ctrl_ns}.svc.cluster.local.",
                    "keycloak.zentrale.svc.cluster.local.svc.cluster.local.",
                ]
                for host in configured_hosts:
                    must_match.extend(
                        [
                            f"{host}.",
                            f"{host}.{ctrl_ns}.svc.cluster.local.",
                            f"{host}.svc.cluster.local.",
                            f"{host}.cluster.local.",
                        ]
                    )
                for qname in must_match:
                    self.assertIsNotNone(
                        compiled.search(qname),
                        f"{label}: Cilium v1.20.5 regex must allow {qname!r} (regex={compiled.pattern})",
                    )

                must_refuse = [
                    "example.org.",
                    "attacker.com.",
                    "svc.attacker.com.",
                    "cluster.local.attacker.com.",
                    "svc.cluster.local.attacker.com.",
                    # Bare `.svc.` is NOT authoritative in CoreDNS and would be forwarded upstream (exfil channel);
                    # under ClusterFirst ndots:5, `<svc>.<ns>.svc` resolves via `<svc>.<ns>.svc.cluster.local.`.
                    "vc-alpha.stream-alpha.svc.",
                    "exfil1.exfil2.svc.",
                    "single.svc.",
                    "a.b.c.svc.",
                    "svc.",
                    # Non-Service `.cluster.local.` records (pod DNS recon) must also be refused.
                    "10-244-0-5.kube-system.pod.cluster.local.",
                    "arbitrary.cluster.local.",
                    "cluster.local.",
                    "svc.cluster.local.",
                    "evil.example.org.",
                    # Trailing newline must NOT match (Go RE2 `$` fidelity via `\Z`).
                    "vc-alpha.stream-alpha.svc.cluster.local.\n",
                ]
                for host in configured_hosts:
                    if not host.endswith(".svc.cluster.local"):
                        must_refuse.append(f"sub.{host}.")
                for qname in must_refuse:
                    self.assertIsNone(
                        compiled.search(qname),
                        f"{label}: Cilium v1.20.5 regex must REFUSE {qname!r} (regex={compiled.pattern})",
                    )

    def test_inline_identity_ca_renders_configmap_checksum_and_wires_controller_and_login_redirects(self) -> None:
        ca_path = FIXTURES_DIR / "private-ca" / "installation.yaml"
        ca_doc = yaml.safe_load(ca_path.read_text(encoding="utf-8"))
        expected_ca = ca_doc["installation"]["identity"]["certificateAuthority"].strip()

        # 1. Standalone installation with inline identity.certificateAuthority + loginRedirectUris.
        docs = render_chart(ca_path, release_name="private-ca-ctrl")
        ca_cm = one_by_kind(docs, "ConfigMap")
        self.assertEqual(ca_cm["metadata"]["name"], "workspace-controller-identity-ca")
        self.assertEqual(ca_cm["metadata"]["namespace"], ca_doc["installation"]["controller"]["namespace"])
        self.assertEqual(ca_cm["data"]["ca.crt"].strip(), expected_ca)

        dep = one_by_kind(docs, "Deployment")
        annotations = dep["spec"]["template"]["metadata"].get("annotations", {})
        self.assertIn("checksum/identity-ca", annotations)
        self.assertRegex(annotations["checksum/identity-ca"], r"^[0-9a-f]{64}$")

        c = dep["spec"]["template"]["spec"]["containers"][0]
        envs = env_map(c)
        self.assertEqual(envs["WORKSPACE_CONTROLLER_IDENTITY_GROUP_CLAIM"]["value"], "roles_groups")
        self.assertEqual(
            envs["WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE"]["value"],
            "/var/run/nexus/ca/identity/ca.crt",
        )
        self.assertEqual(
            envs["WORKSPACE_CONTROLLER_OIDC_CA_BUNDLE_FILE"]["value"],
            "/var/run/nexus/ca/identity/ca.crt",
        )
        self.assertEqual(
            json.loads(envs["WORKSPACE_CONTROLLER_IDENTITY_LOGIN_REDIRECT_URIS_JSON"]["value"]),
            ca_doc["installation"]["identity"]["loginRedirectUris"],
        )
        mounts = {m["name"]: m for m in c["volumeMounts"]}
        self.assertEqual(
            mounts["identity-ca-bundle"],
            {"name": "identity-ca-bundle", "mountPath": "/var/run/nexus/ca/identity", "readOnly": True},
        )
        vols = {v["name"]: v for v in dep["spec"]["template"]["spec"]["volumes"]}
        self.assertEqual(
            vols["identity-ca-bundle"],
            {"name": "identity-ca-bundle", "configMap": {"name": "workspace-controller-identity-ca"}},
        )

        # Changing the CA changes the rollout checksum annotation.
        rotated_doc = copy.deepcopy(ca_doc)
        rotated_doc["installation"]["identity"]["certificateAuthority"] = (
            expected_ca + "\n" + expected_ca + "\n"
        )
        rotated_docs = render_mutated(rotated_doc)
        rotated_dep = one_by_kind(rotated_docs, "Deployment")
        self.assertNotEqual(
            rotated_dep["spec"]["template"]["metadata"]["annotations"]["checksum/identity-ca"],
            annotations["checksum/identity-ca"],
        )

        # 2. Explicit controller.caBundles.identityConfigMap takes precedence (no duplicate ConfigMap).
        override_docs = render_chart(
            ca_path,
            release_name="private-ca-override",
            extra_args=["--set", "controller.caBundles.identityConfigMap=custom-idp-ca"],
        )
        self.assertEqual(by_kind(override_docs, "ConfigMap"), [])
        override_dep = one_by_kind(override_docs, "Deployment")
        self.assertNotIn("checksum/identity-ca", override_dep["spec"]["template"]["metadata"].get("annotations", {}))
        override_vols = {v["name"]: v for v in override_dep["spec"]["template"]["spec"]["volumes"]}
        self.assertEqual(
            override_vols["identity-ca-bundle"],
            {"name": "identity-ca-bundle", "configMap": {"name": "custom-idp-ca"}},
        )

        # 3. Kernel-integrated installation with inline CA renders BOTH spiffe-helper and identity-ca ConfigMaps.
        nw_with_ca = copy.deepcopy(self.nordwerk_doc)
        nw_with_ca["installation"]["identity"]["certificateAuthority"] = ca_doc["installation"]["identity"][
            "certificateAuthority"
        ]
        nw_ca_docs = render_mutated(nw_with_ca)
        cm_names = sorted(cm["metadata"]["name"] for cm in by_kind(nw_ca_docs, "ConfigMap"))
        self.assertEqual(cm_names, ["workspace-controller-identity-ca", "workspace-controller-spiffe-helper"])

        # 4. Fail-closed on private key / malformed CA PEM (even when identityConfigMap is also set!).
        pk_hdr = "-----BEGIN " + "PRIVATE KEY-----"
        pk_ftr = "-----END " + "PRIVATE KEY-----"
        for label, bad_ca in (
            ("private-key", f"{pk_hdr}\nMIIBVQ==\n{pk_ftr}\n"),
            ("malformed-pem", "not-a-cert"),
            ("empty-string", ""),
            ("explicit-null", None),
            ("bare-cr-between-certs", f"{expected_ca}\r{expected_ca}\n"),
            ("concatenated-end-begin", f"{expected_ca}{expected_ca}\n"),
            ("padded-begin-header", f"  {expected_ca}\n"),
        ):
            with self.subTest(bad_ca=label):
                mutated = copy.deepcopy(ca_doc)
                mutated["installation"]["identity"]["certificateAuthority"] = bad_ca
                with self.assertRaises(RuntimeError):
                    render_mutated(mutated)
                with self.assertRaises(RuntimeError):
                    render_mutated(
                        mutated,
                        extra_args=["--set", "controller.caBundles.identityConfigMap=custom-idp-ca"],
                    )

        # 5. Fail-closed on invalid loginRedirectUris.
        overlong_host = ".".join(["a" * 50] * 5) + ".example.org"
        for label, bad_uris in (
            ("empty-list", []),
            ("wildcard", ["http://localhost:*"]),
            ("non-loopback-http", ["http://connect.kiesel.example.org/cb"]),
            ("duplicate", ["http://localhost:8000", "http://localhost:8000"]),
            ("path-traversal", ["https://connect.kiesel.example.org/a/../b"]),
            ("double-slash", ["https://connect.kiesel.example.org/a//b"]),
            ("overlong-host", [f"https://{overlong_host}/cb"]),
            ("over-16", [f"http://localhost:{8000 + i}" for i in range(17)]),
        ):
            with self.subTest(bad_redirect=label):
                mutated = copy.deepcopy(ca_doc)
                mutated["installation"]["identity"]["loginRedirectUris"] = bad_uris
                with self.assertRaises(RuntimeError):
                    render_mutated(mutated)

    def test_git_token_secret_default_omitted_preserves_oidc_and_zero_diff(self) -> None:
        for label, inst, docs, fixture_path in (
            ("standalone", self.standalone_doc["installation"], self.standalone_docs, self.standalone_path),
            ("nordwerk", self.nordwerk_doc["installation"], self.nordwerk_docs, self.nordwerk_path),
        ):
            with self.subTest(fixture=label):
                dep = one_by_kind(docs, "Deployment")
                pod_spec = dep["spec"]["template"]["spec"]
                c = pod_spec["containers"][0]
                envs = env_map(c)
                expected_ep = f"{inst['identity']['issuer'].rstrip('/')}/protocol/openid-connect/token"
                self.assertEqual(envs["WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT"]["value"], expected_ep)
                self.assertNotIn("WORKSPACE_CONTROLLER_GIT_TOKEN_FILE", envs)
                self.assertNotIn("git-token", {v["name"] for v in pod_spec["volumes"]})
                self.assertNotIn("git-token", {m["name"] for m in c["volumeMounts"]})

                # Explicit empty controller.gitTokenSecret.name produces byte-identical manifests to omitted default
                explicit_empty = render_chart(
                    fixture_path,
                    release_name="sa-ctrl" if label == "standalone" else "nw-ctrl",
                    extra_args=["--set", "controller.gitTokenSecret.name="],
                )
                self.assertEqual(explicit_empty, docs)

    def test_git_token_secret_mounts_readonly_0440_omits_oidc_endpoint_in_standalone_and_kernel(self) -> None:
        cases = (
            ("standalone-default-key", self.standalone_path, self.standalone_doc["installation"], "forgejo-ctrl-token", None, "token"),
            ("standalone-custom-key", self.standalone_path, self.standalone_doc["installation"], "forgejo.api-token", "api.token_1", "api.token_1"),
            ("kernel-default-key", self.nordwerk_path, self.nordwerk_doc["installation"], "forgejo-ctrl-token", None, "token"),
            ("kernel-custom-key", self.nordwerk_path, self.nordwerk_doc["installation"], "forgejo-ctrl-token", "forgejo-pat", "forgejo-pat"),
        )
        for label, fixture_path, inst, secret_name, key_override, expected_key in cases:
            with self.subTest(case=label):
                extra = [
                    "--set",
                    f"controller.gitTokenSecret.name={secret_name}",
                    "--set",
                    "controller.caBundles.identityConfigMap=idp-ca",
                ]
                if key_override is not None:
                    extra.extend(["--set", f"controller.gitTokenSecret.key={key_override}"])
                docs = render_chart(fixture_path, release_name="git-tok-test", extra_args=extra)
                dep = one_by_kind(docs, "Deployment")
                pod_spec = dep["spec"]["template"]["spec"]
                c = pod_spec["containers"][0]
                envs = env_map(c)

                # Every rendered env var name exists in Rust controller source
                self.assertEqual(sorted(set(envs.keys()) - self.rust_env_vars), [])

                # Git uses mounted token file; OIDC token endpoint (and OIDC CA var) omitted
                self.assertEqual(envs["WORKSPACE_CONTROLLER_GIT_TOKEN_FILE"]["value"], "/var/run/nexus/git-token/token")
                self.assertNotIn("WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT", envs)
                self.assertNotIn("WORKSPACE_CONTROLLER_OIDC_CA_BUNDLE_FILE", envs)

                # Identity subsystem vars & projected SA token remain intact for Keycloak RFC 7523
                self.assertEqual(envs["WORKSPACE_CONTROLLER_IDENTITY_ISSUER"]["value"], inst["identity"]["issuer"])
                self.assertEqual(envs["WORKSPACE_CONTROLLER_IDENTITY_ADMIN_URL"]["value"], inst["identity"]["adminUrl"])
                self.assertEqual(envs["WORKSPACE_CONTROLLER_IDENTITY_CLIENT_ID"]["value"], inst["controller"]["identityClientId"])
                self.assertEqual(envs["WORKSPACE_CONTROLLER_SA_TOKEN_FILE"]["value"], "/var/run/secrets/tokens/controller-jwt")
                self.assertEqual(envs["WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE"]["value"], "/var/run/nexus/ca/identity/ca.crt")

                # Secret volume mounted read-only with mode 0440 (decimal 288, matching fsGroup 65532) and projected path `token`
                vols = {v["name"]: v for v in pod_spec["volumes"]}
                mounts = {m["name"]: m for m in c["volumeMounts"]}
                self.assertEqual(
                    vols["git-token"],
                    {
                        "name": "git-token",
                        "secret": {
                            "secretName": secret_name,
                            "defaultMode": 288,
                            "items": [{"key": expected_key, "path": "token"}],
                        },
                    },
                )
                self.assertEqual(
                    mounts["git-token"],
                    {"name": "git-token", "mountPath": "/var/run/nexus/git-token", "readOnly": True},
                )

                # Standalone vs kernel invariants preserved 100%
                if "core" in inst:
                    self.assertEqual(len(pod_spec["containers"]), 2)
                    helper_mounts = {m["name"] for m in pod_spec["containers"][1]["volumeMounts"]}
                    self.assertNotIn("git-token", helper_mounts, "spiffe-helper sidecar must never mount git-token")
                    self.assertEqual(len(by_kind(docs, "ClusterSPIFFEID")), 1)
                else:
                    self.assertEqual(len(pod_spec["containers"]), 1)
                    self.assertEqual(by_kind(docs, "ClusterSPIFFEID"), [])
                    for name in envs:
                        self.assertFalse(name.startswith("WORKSPACE_CONTROLLER_KERNEL_"))
                        self.assertFalse(name.startswith("WORKSPACE_CONTROLLER_SPIFFE_"))

                # Zero extra Kubernetes RBAC Secret permissions added on controller ServiceAccount
                local_role = {r["metadata"]["name"]: r for r in by_kind(docs, "Role")}["workspace-controller-local"]
                secret_rules = [r for r in local_role["rules"] if "secrets" in r["resources"]]
                self.assertEqual(len(secret_rules), 1)
                self.assertEqual(secret_rules[0]["resourceNames"], [inst["controller"]["webhookSecretName"]])

        # Combined with inline installation.identity.certificateAuthority + loginRedirectUris (PR #91):
        # preserves rendered identity CA ConfigMap, checksum annotation, identity CA env, and login redirect URIs
        # while omitting WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT and WORKSPACE_CONTROLLER_OIDC_CA_BUNDLE_FILE.
        with self.subTest(case="private-ca-inline-with-git-token-secret"):
            ca_path = FIXTURES_DIR / "private-ca" / "installation.yaml"
            ca_doc = yaml.safe_load(ca_path.read_text(encoding="utf-8"))
            ca_docs = render_chart(
                ca_path,
                release_name="private-ca-git-tok",
                extra_args=["--set", "controller.gitTokenSecret.name=forgejo-ctrl-token"],
            )
            ca_cm = one_by_kind(ca_docs, "ConfigMap")
            self.assertEqual(ca_cm["metadata"]["name"], "workspace-controller-identity-ca")
            dep = one_by_kind(ca_docs, "Deployment")
            self.assertIn("checksum/identity-ca", dep["spec"]["template"]["metadata"]["annotations"])
            c = dep["spec"]["template"]["spec"]["containers"][0]
            envs = env_map(c)
            self.assertEqual(envs["WORKSPACE_CONTROLLER_GIT_TOKEN_FILE"]["value"], "/var/run/nexus/git-token/token")
            self.assertEqual(
                envs["WORKSPACE_CONTROLLER_IDENTITY_CA_BUNDLE_FILE"]["value"], "/var/run/nexus/ca/identity/ca.crt"
            )
            self.assertEqual(
                json.loads(envs["WORKSPACE_CONTROLLER_IDENTITY_LOGIN_REDIRECT_URIS_JSON"]["value"]),
                ca_doc["installation"]["identity"]["loginRedirectUris"],
            )
            self.assertNotIn("WORKSPACE_CONTROLLER_OIDC_TOKEN_ENDPOINT", envs)
            self.assertNotIn("WORKSPACE_CONTROLLER_OIDC_CA_BUNDLE_FILE", envs)

    def test_git_token_secret_fail_closed_on_invalid_name_key_extra_fields_or_dual_oidc_endpoint(self) -> None:
        bad_set_cases = (
            ("invalid-secret-name-uppercase", ["controller.gitTokenSecret.name=BadSecret"]),
            ("invalid-secret-name-leading-dash", ["controller.gitTokenSecret.name=-bad-secret"]),
            ("invalid-secret-name-slash", ["controller.gitTokenSecret.name=ns/secret"]),
            ("invalid-secret-name-traversal", ["controller.gitTokenSecret.name=../secret"]),
            ("empty-key", ["controller.gitTokenSecret.name=forgejo-tok", "controller.gitTokenSecret.key="]),
            ("empty-key-with-empty-name", ["controller.gitTokenSecret.key="]),
            ("key-path-traversal", ["controller.gitTokenSecret.name=forgejo-tok", "controller.gitTokenSecret.key=../etc/passwd"]),
            ("key-path-traversal-with-empty-name", ["controller.gitTokenSecret.key=../etc/passwd"]),
            ("key-double-dot", ["controller.gitTokenSecret.name=forgejo-tok", "controller.gitTokenSecret.key=a..b"]),
            ("key-single-dot", ["controller.gitTokenSecret.name=forgejo-tok", "controller.gitTokenSecret.key=."]),
            ("key-slash", ["controller.gitTokenSecret.name=forgejo-tok", "controller.gitTokenSecret.key=dir/token"]),
            ("key-space", ["controller.gitTokenSecret.name=forgejo-tok", "controller.gitTokenSecret.key=bad key"]),
            ("unexpected-key-secretName", ["controller.gitTokenSecret.secretName=forgejo-tok"]),
            ("unexpected-key-inline-token", ["controller.gitTokenSecret.token=leaked"]),
            (
                "dual-git-token-secret-and-oidc-endpoint",
                [
                    "controller.gitTokenSecret.name=forgejo-tok",
                    "controller.oidcTokenEndpoint=https://id.example.org/oauth2/token",
                ],
            ),
        )
        for label, set_args in bad_set_cases:
            for mode, fixture_path in (("standalone", self.standalone_path), ("kernel", self.nordwerk_path)):
                with self.subTest(fault=label, mode=mode):
                    extra: list[str] = []
                    for arg in set_args:
                        extra.extend(["--set", arg])
                    with self.assertRaises(RuntimeError, msg=f"expected fail-closed render for {label} ({mode})"):
                        render_chart(fixture_path, release_name="bad-git-tok", extra_args=extra)

        # Colliding controller.gitTokenSecret.name with installation.controller.webhookSecretName MUST fail closed
        for mode, fixture_path, doc in (
            ("standalone", self.standalone_path, self.standalone_doc),
            ("kernel", self.nordwerk_path, self.nordwerk_doc),
        ):
            webhook_secret = doc["installation"]["controller"]["webhookSecretName"]
            with self.subTest(fault="collides-with-webhook-secret", mode=mode):
                with self.assertRaises(RuntimeError, msg=f"expected fail-closed on webhookSecretName collision ({mode})"):
                    render_chart(
                        fixture_path,
                        release_name="bad-git-tok-collide",
                        extra_args=["--set", f"controller.gitTokenSecret.name={webhook_secret}"],
                    )

        # Structured non-string / null / non-map YAML fault cases
        yaml_faults: tuple[tuple[str, Any], ...] = (
            ("gitTokenSecret-string", "forgejo-tok"),
            ("name-int", {"name": 123, "key": "token"}),
            ("name-bool", {"name": True, "key": "token"}),
            ("key-null", {"name": "forgejo-tok", "key": None}),
            ("key-int", {"name": "forgejo-tok", "key": 42}),
            ("key-int-with-empty-name", {"name": "", "key": 42}),
        )
        for label, gts_val in yaml_faults:
            with self.subTest(yaml_fault=label):
                mutated = copy.deepcopy(self.standalone_doc)
                mutated["controller"] = {"gitTokenSecret": gts_val}
                with self.assertRaises(RuntimeError, msg=f"expected fail-closed render for {label}"):
                    render_mutated(mutated)

        # U24 / #92: controller.oidcScope positive and fail-closed negative cases
        for mode, fixture_path in (("standalone", self.standalone_path), ("kernel", self.nordwerk_path)):
            with self.subTest(oidc_scope_valid=mode):
                docs_scope = render_chart(
                    fixture_path,
                    release_name="oidc-scope-ok",
                    extra_args=["--set", "controller.oidcScope=forgejo-api"],
                )
                dep = one_by_kind(docs_scope, "Deployment")
                envs = env_map(dep["spec"]["template"]["spec"]["containers"][0])
                self.assertEqual(sorted(set(envs.keys()) - self.rust_env_vars), [])
                self.assertEqual(envs["WORKSPACE_CONTROLLER_OIDC_SCOPE"]["value"], "forgejo-api")
                self.assertNotIn("WORKSPACE_CONTROLLER_GIT_TOKEN_FILE", envs)

                docs_multi = render_chart(
                    fixture_path,
                    release_name="oidc-scope-multi",
                    extra_args=["--set", "controller.oidcScope=forgejo-api read:repo"],
                )
                envs_multi = env_map(one_by_kind(docs_multi, "Deployment")["spec"]["template"]["spec"]["containers"][0])
                self.assertEqual(envs_multi["WORKSPACE_CONTROLLER_OIDC_SCOPE"]["value"], "forgejo-api read:repo")

        for label, set_args in (
            ("kc-admin-api-sole", ["controller.oidcScope=kc-admin-api"]),
            ("kc-admin-api-mixed", ["controller.oidcScope=forgejo-api kc-admin-api"]),
            ("invalid-whitespace-only", ["controller.oidcScope=   "]),
            ("invalid-double-space", ["controller.oidcScope=forgejo-api  extra"]),
            ("invalid-quote-char", ['controller.oidcScope=forgejo"api']),
            ("overlong-scope", [f"controller.oidcScope={'a' * 257}"]),
            (
                "mutually-exclusive-with-git-token-secret",
                ["controller.oidcScope=forgejo-api", "controller.gitTokenSecret.name=forgejo-tok"],
            ),
        ):
            for mode, fixture_path in (("standalone", self.standalone_path), ("kernel", self.nordwerk_path)):
                with self.subTest(oidc_scope_fault=label, mode=mode):
                    extra_args: list[str] = []
                    for arg in set_args:
                        extra_args.extend(["--set", arg])
                    with self.assertRaises(RuntimeError, msg=f"expected fail-closed render for {label} ({mode})"):
                        render_chart(fixture_path, release_name="bad-oidc-scope", extra_args=extra_args)

        # W5 / D19: kernelAudience and kernelExchangeSubject in controller-deployment.yaml.
        for label, bad_aud in (
            ("d19-stream-prefix", "stream-versand"),
            ("whitespace-in-audience", "bad audience"),
            ("overlong-audience", "a" * 257),
        ):
            with self.subTest(kernel_audience_fault=label):
                mutated = copy.deepcopy(self.nordwerk_doc)
                mutated["installation"]["core"]["kernelAudience"] = bad_aud
                with self.assertRaises(RuntimeError, msg=f"expected fail-closed render for {label}"):
                    render_mutated(mutated)

        # Valid distinct kernelExchangeSubject renders WORKSPACE_CONTROLLER_IDENTITY_KERNEL_EXCHANGE_SUBJECT.
        custom_ke = copy.deepcopy(self.nordwerk_doc)
        custom_ke["installation"]["identity"]["kernelExchangeSubject"] = "system:serviceaccount:app:bff"
        ke_docs = render_mutated(custom_ke)
        ke_dep = one_by_kind(ke_docs, "Deployment")
        ke_envs = env_map(ke_dep["spec"]["template"]["spec"]["containers"][0])
        self.assertEqual(
            ke_envs["WORKSPACE_CONTROLLER_IDENTITY_KERNEL_EXCHANGE_SUBJECT"]["value"],
            "system:serviceaccount:app:bff",
        )

        # Standalone mode rejects kernelExchangeSubject (including falsy empty/false values);
        # kernel mode rejects falsy, kube-system, or workloadSubject collision.
        for label, bad_sa_val in (
            ("standalone-valid-sub", "system:serviceaccount:app:bff"),
            ("standalone-empty-sub", ""),
            ("standalone-bool-false", False),
        ):
            with self.subTest(standalone_kernel_exchange_subject=label):
                standalone_ke = copy.deepcopy(self.standalone_doc)
                standalone_ke["installation"]["identity"]["kernelExchangeSubject"] = bad_sa_val
                with self.assertRaises(RuntimeError, msg=f"standalone mode must reject {label}"):
                    render_mutated(standalone_ke)

        for label, wl_sub, ke_sub in (
            ("empty-kernel-exchange-sub", "system:serviceaccount:default:workload", ""),
            ("bool-false-kernel-exchange-sub", "system:serviceaccount:default:workload", False),
            ("kube-system-kernel-exchange-sub", "system:serviceaccount:default:workload", "system:serviceaccount:kube-system:coredns"),
            ("explicit-subject-collision", "system:serviceaccount:default:workload", "system:serviceaccount:default:workload"),
            ("default-subject-collision", "system:serviceaccount:default:kernel-exchange", None),
        ):
            with self.subTest(kernel_exchange_subject_fault=label):
                mutated = copy.deepcopy(self.nordwerk_doc)
                mutated["installation"]["identity"]["workloadSubject"] = wl_sub
                if ke_sub is not None:
                    mutated["installation"]["identity"]["kernelExchangeSubject"] = ke_sub
                else:
                    mutated["installation"]["identity"].pop("kernelExchangeSubject", None)
                with self.assertRaises(RuntimeError, msg=f"expected fail-closed render for {label}"):
                    render_mutated(mutated)

    def test_chart_version_bumped_to_0_1_6_for_controller_spread_and_budgets(self) -> None:
        chart_meta = yaml.safe_load((CHART_DIR / "Chart.yaml").read_text(encoding="utf-8"))
        self.assertEqual(chart_meta["name"], "installation")
        self.assertEqual(chart_meta["version"], "0.1.6")

    def test_connect_omitted_renders_zero_connect_objects_and_zero_drift(self) -> None:
        for label, docs in (
            ("standalone", self.standalone_docs),
            ("default", self.default_docs),
            ("nordwerk", self.nordwerk_docs),
            ("suedlicht", self.suedlicht_docs),
        ):
            with self.subTest(fixture=label):
                for doc in docs:
                    name = doc.get("metadata", {}).get("name", "")
                    self.assertNotIn("connect", name, f"{label}: unexpected connect resource {name}")
                dep = one_by_kind(docs, "Deployment")
                containers = {c["name"]: c for c in dep["spec"]["template"]["spec"]["containers"]}
                self.assertNotIn("oauth2-proxy", containers)
                c = containers["workspace-controller"]
                envs = env_map(c)
                for env_name in envs:
                    self.assertFalse(
                        env_name.startswith("WORKSPACE_CONTROLLER_CONNECT_"),
                        f"{label}: leaked connect env {env_name}",
                    )
                self.assertNotIn("WORKSPACE_CONTROLLER_GIT_PROVIDER", envs)
                self.assertEqual([p["name"] for p in c["ports"]], ["webhook", "probes"])
                vols = {v["name"] for v in dep["spec"]["template"]["spec"]["volumes"]}
                self.assertNotIn("oauth2-secrets", vols)
                self.assertNotIn("oauth2-templates", vols)
                self.assertNotIn(
                    "checksum/oauth2-proxy-templates",
                    dep["spec"]["template"]["metadata"].get("annotations", {}),
                )

    def test_connect_enabled_renders_hardened_sidecar_route_policies_and_envs_in_standalone_and_kernel(self) -> None:
        deps_entries, dep_findings = CHECK_RULES.parse_deps_ledger(REPO_ROOT, datetime.now(timezone.utc).date())
        self.assertEqual(dep_findings, [])
        oauth2_entry = next(
            (e for e in deps_entries if e.kind == "image" and e.name == "quay.io/oauth2-proxy/oauth2-proxy"),
            None,
        )
        self.assertIsNotNone(oauth2_entry, "deps.txt must pin quay.io/oauth2-proxy/oauth2-proxy")
        expected_proxy_pin = oauth2_entry.pin

        private_ca_doc = yaml.safe_load((FIXTURES_DIR / "private-ca" / "installation.yaml").read_text(encoding="utf-8"))

        cases = (
            ("standalone-default-host", self.standalone_doc, {"clientId": "workspace-connect"}, False, False),
            (
                "standalone-private-ca-custom-host",
                private_ca_doc,
                {
                    "clientId": "workspace-connect-ca",
                    "hostname": f"portal.{private_ca_doc['installation']['entry']['domain']}",
                    "entryPort": 8443,
                },
                True,
                False,
            ),
            (
                "kernel-nordwerk-rights-file",
                self.nordwerk_doc,
                {
                    "clientId": "workspace-connect-nw",
                    "rightsFile": "enterprise/nordwerk.yaml",
                },
                False,
                True,
            ),
            (
                "kernel-suedlicht-egress-cidrs",
                self.suedlicht_doc,
                {
                    "clientId": "workspace-connect-sl",
                    "identityGroupUrlTemplate": "https://auth.suedlicht.example.net/groups/{factory}/{stream}",
                    "components": [],
                },
                False,
                True,
            ),
            (
                "kernel-nordwerk-components",
                self.nordwerk_doc,
                {
                    "clientId": "workspace-connect-comp",
                    "rightsFile": "enterprise/nordwerk.yaml",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Rules & Standards Catalog",
                            "url": "https://portal.apps.nordwerk.example.org/catalog/",
                            "description": "Browse signed \"v1\" policies & timelines.",
                            "category": "Governance",
                        },
                        {
                            "id": "ledger",
                            "label": "Ledger",
                            "url": "https://ledger.nordwerk.example.org:8443/overview",
                        },
                    ],
                },
                False,
                True,
            ),
            (
                "standalone-16-max-components-ampersand-raw-json",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect-max",
                    "components": [
                        {
                            "id": f"comp-{i:02d}",
                            "label": "A&B " * 15 + "End",
                            "url": f"https://c{i:02d}.example.org/" + ("a&b/" * 500),
                            "description": "D&E " * 39 + "End",
                            "category": "C&G " * 7 + "End",
                        }
                        for i in range(16)
                    ],
                },
                False,
                False,
            ),
        )

        for label, base_doc, connect_cfg, has_inline_ca, has_core in cases:
            with self.subTest(case=label):
                mutated = copy.deepcopy(base_doc)
                mutated["installation"]["connect"] = copy.deepcopy(connect_cfg)
                inst = mutated["installation"]
                ctrl_ns = inst["controller"]["namespace"]
                expected_host = connect_cfg.get("hostname", f"connect.{inst['entry']['domain']}")

                docs = render_mutated(mutated)

                # 1. Single Deployment (`workspace-controller`, ZERO separate proxy Deployment or PDB).
                deps = {d["metadata"]["name"]: d for d in by_kind(docs, "Deployment")}
                self.assertEqual(set(deps.keys()), {"workspace-controller"})
                pdbs = {p["metadata"]["name"]: p for p in by_kind(docs, "PodDisruptionBudget")}
                self.assertEqual(set(pdbs.keys()), {"workspace-controller"})

                ctrl_dep = deps["workspace-controller"]
                pod_spec = ctrl_dep["spec"]["template"]["spec"]
                containers = {c["name"]: c for c in pod_spec["containers"]}
                expected_containers = (
                    {"workspace-controller", "spiffe-helper", "oauth2-proxy"}
                    if has_core
                    else {"workspace-controller", "oauth2-proxy"}
                )
                self.assertEqual(set(containers.keys()), expected_containers)

                ctrl_c = containers["workspace-controller"]
                ctrl_envs = env_map(ctrl_c)
                # Every rendered env var on controller MUST exist in Rust source!
                self.assertEqual(sorted(set(ctrl_envs.keys()) - self.rust_env_vars), [])
                # Connect listener MUST bind strictly to pod loopback 127.0.0.1:8082 and expose NO connect port!
                self.assertEqual(ctrl_envs["WORKSPACE_CONTROLLER_CONNECT_LISTEN_ADDR"]["value"], "127.0.0.1:8082")
                self.assertEqual(ctrl_envs["WORKSPACE_CONTROLLER_CONNECT_HOSTNAME"]["value"], expected_host)
                self.assertEqual(
                    ctrl_envs["WORKSPACE_CONTROLLER_CONNECT_ENTRY_PORT"]["value"],
                    str(connect_cfg.get("entryPort", 443)),
                )
                self.assertEqual(ctrl_envs["WORKSPACE_CONTROLLER_GIT_PROVIDER"]["value"], inst["git"]["provider"])
                if "rightsFile" in connect_cfg:
                    self.assertEqual(
                        ctrl_envs["WORKSPACE_CONTROLLER_CONNECT_RIGHTS_FILE"]["value"],
                        connect_cfg["rightsFile"],
                    )
                else:
                    self.assertNotIn("WORKSPACE_CONTROLLER_CONNECT_RIGHTS_FILE", ctrl_envs)
                if connect_cfg.get("components"):
                    self.assertIn("WORKSPACE_CONTROLLER_CONNECT_COMPONENTS_JSON", ctrl_envs)
                    raw_comp_json = ctrl_envs["WORKSPACE_CONTROLLER_CONNECT_COMPONENTS_JSON"]["value"]
                    self.assertNotIn("\\u0026", raw_comp_json)
                    self.assertLessEqual(len(raw_comp_json.encode("utf-8")), 48 * 1024)
                    self.assertEqual(
                        json.loads(raw_comp_json),
                        connect_cfg["components"],
                    )
                else:
                    self.assertNotIn("WORKSPACE_CONTROLLER_CONNECT_COMPONENTS_JSON", ctrl_envs)
                self.assertEqual([p["name"] for p in ctrl_c["ports"]], ["webhook", "probes"])
                # Controller container MUST NOT mount oauth2-proxy's client/cookie secrets or error templates!
                ctrl_mounts = {vm["name"] for vm in ctrl_c["volumeMounts"]}
                self.assertNotIn("oauth2-secrets", ctrl_mounts)
                self.assertNotIn("oauth2-templates", ctrl_mounts)

                # Standalone vs kernel invariants preserved on controller Deployment.
                if not has_core:
                    self.assertEqual(by_kind(docs, "ClusterSPIFFEID"), [])
                    for name in ctrl_envs:
                        self.assertFalse(name.startswith("WORKSPACE_CONTROLLER_KERNEL_"))
                        self.assertFalse(name.startswith("WORKSPACE_CONTROLLER_SPIFFE_"))

                # Controller ServiceAccount gains ZERO new Secret/cluster permissions.
                local_role = {r["metadata"]["name"]: r for r in by_kind(docs, "Role")}["workspace-controller-local"]
                secret_rules = [r for r in local_role["rules"] if "secrets" in r["resources"]]
                self.assertEqual(len(secret_rules), 1)
                self.assertEqual(secret_rules[0]["resourceNames"], [inst["controller"]["webhookSecretName"]])

                # 2. Hardened oauth2-proxy sidecar container inside Deployment/workspace-controller.
                self.assertEqual(
                    pod_spec["securityContext"],
                    {
                        "runAsNonRoot": True,
                        "runAsUser": 65532,
                        "runAsGroup": 65532,
                        "fsGroup": 65532,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                )
                pc = containers["oauth2-proxy"]
                reg_prefix = inst["registry"]["url"].split("://", 1)[1].rstrip("/")
                self.assertEqual(pc["image"], f"{reg_prefix}/oauth2-proxy/oauth2-proxy:{expected_proxy_pin}")
                self.assertRegex(pc["image"], IMAGE_WITH_DIGEST_RE)
                self.assertEqual(
                    pc["securityContext"],
                    {
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                        "capabilities": {"drop": ["ALL"]},
                    },
                )
                self.assertEqual(
                    pc["ports"],
                    [{"name": "connect-proxy", "containerPort": 4180, "protocol": "TCP"}],
                )
                args = pc["args"]
                entry_port = connect_cfg.get("entryPort", 443)
                expected_origin = (
                    f"https://{expected_host}"
                    if entry_port == 443
                    else f"https://{expected_host}:{entry_port}"
                )
                expected_redirect = f"{expected_origin}/oauth2/callback"
                expected_whitelist = urllib.parse.urlsplit(inst["identity"]["issuer"]).netloc
                self.assertEqual(
                    ctrl_envs["WORKSPACE_CONTROLLER_CONNECT_CLIENT_ID"]["value"],
                    connect_cfg["clientId"],
                )
                self.assertFalse(any(a.startswith("--user-id-claim=") for a in args))
                self.assertFalse(any(a.startswith("--backend-logout-url=") for a in args))
                for required_arg in (
                    "--provider=oidc",
                    f"--oidc-issuer-url={inst['identity']['issuer']}",
                    f"--client-id={connect_cfg['clientId']}",
                    "--client-secret-file=/var/run/oauth2-proxy/secrets/client-secret",
                    "--cookie-secret-file=/var/run/oauth2-proxy/secrets/cookie-secret",
                    f"--redirect-url={expected_redirect}",
                    f"--whitelist-domain={expected_whitelist}",
                    "--oidc-email-claim=sub",
                    f"--oidc-groups-claim={inst['identity']['groupClaim']}",
                    "--code-challenge-method=S256",
                    "--insecure-oidc-skip-nonce=false",
                    "--skip-auth-strip-headers=true",
                    "--pass-user-headers=true",
                    "--pass-basic-auth=false",
                    "--pass-access-token=false",
                    "--pass-authorization-header=false",
                    "--session-cookie-minimal=true",
                    "--proxy-websockets=false",
                    "--disable-keep-alives=true",
                    "--cookie-name=__Host-ws_connect",
                    "--cookie-secure=true",
                    "--cookie-httponly=true",
                    "--cookie-samesite=lax",
                    "--cookie-csrf-per-request=true",
                    "--cookie-csrf-per-request-limit=5",
                    "--cookie-csrf-expire=15m",
                    "--cookie-expire=15m",
                    "--approval-prompt=auto",
                    "--custom-templates-dir=/etc/oauth2-proxy/templates",
                    "--reverse-proxy=true",
                    "--http-address=0.0.0.0:4180",
                    "--upstream=http://127.0.0.1:8082",
                ):
                    self.assertIn(required_arg, args, f"{label}: missing oauth2-proxy flag {required_arg}")
                self.assertNotIn("--cookie-csrf-expire=5m", args)
                # D-05 (#217): Connect Portal uses --session-cookie-minimal=true (zero OAuth tokens in cookies),
                # which oauth2-proxy v7.15.6 forbids combining with --cookie-refresh > 0; instead cookieExpire is capped <= 15m.
                self.assertFalse(any(a.startswith("--cookie-refresh") for a in args))
                # Credentials mounted read-only mode 0440 (288) and custom error.html templates mounted read-only mode 0444 (292) ONLY on oauth2-proxy sidecar.
                pod_vols = {v["name"]: v for v in pod_spec["volumes"]}
                self.assertEqual(pod_vols["oauth2-secrets"]["secret"]["defaultMode"], 288)
                self.assertEqual(
                    pod_vols["oauth2-secrets"]["secret"]["secretName"],
                    "workspace-connect-oauth2",
                )
                self.assertIn("oauth2-secrets", {vm["name"] for vm in pc["volumeMounts"]})
                self.assertEqual(
                    pod_vols["oauth2-templates"]["configMap"],
                    {"name": "workspace-connect-oauth2-templates", "defaultMode": 0o444},
                )
                self.assertIn(
                    {"name": "oauth2-templates", "mountPath": "/etc/oauth2-proxy/templates", "readOnly": True},
                    pc["volumeMounts"],
                )
                cms = {cm["metadata"]["name"]: cm for cm in by_kind(docs, "ConfigMap")}
                self.assertIn("workspace-connect-oauth2-templates", cms)
                connect_error_html = cms["workspace-connect-oauth2-templates"]["data"]["error.html"]
                self.assertEqual(
                    ctrl_dep["spec"]["template"]["metadata"]["annotations"]["checksum/oauth2-proxy-templates"],
                    hashlib.sha256(connect_error_html.encode("utf-8")).hexdigest(),
                )
                self.assertNotRegex(
                    connect_error_html,
                    r"(?i)<script|javascript:|\bon[a-z]+\s*=|https?://|//|url\s*\(|@import|<link\b|<form\b|user-scalable\s*=\s*no|\{\{\s*\.(?:Redirect|Version|Footer)\b",
                )
                self.assertIn(
                    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src \'none\'; base-uri \'none\'; form-action \'none\'">',
                    connect_error_html,
                )
                self.assertIn("#0b101b", connect_error_html)
                self.assertIn('href="/">Continue / Sign in again</a>', connect_error_html)
                self.assertIn('href="{{.ProxyPrefix}}/sign_in">Start fresh sign-in</a>', connect_error_html)
                self.assertIn("Service temporarily unavailable", connect_error_html)
                self.assertIn("{{.StatusCode}}", connect_error_html)
                self.assertTrue(connect_error_html.startswith('{{define "error.html"}}'))
                self.assertEqual(
                    len(re.findall(r"\{\{\s*(?:define|if)\b", connect_error_html)),
                    len(re.findall(r"\{\{\s*end\s*\}\}", connect_error_html)),
                    "Go template define/if blocks must balance end markers",
                )
                if has_inline_ca:
                    self.assertIn("--provider-ca-file=/var/run/oauth2-proxy/ca/identity/ca.crt", args)
                    self.assertIn("--use-system-trust-store=false", args)
                    self.assertIn("checksum/identity-ca", ctrl_dep["spec"]["template"]["metadata"]["annotations"])
                    self.assertIn("identity-ca-bundle", pod_vols)
                    self.assertIn("identity-ca-bundle", {vm["name"] for vm in pc["volumeMounts"]})
                else:
                    self.assertFalse(any(a.startswith("--provider-ca-file=") for a in args))

                # 3. Services & HTTPRoute: controller Service has NO connect port; workspace-connect targets controller pods' connect-proxy port.
                svcs = {s["metadata"]["name"]: s for s in by_kind(docs, "Service")}
                self.assertEqual(set(svcs.keys()), {"workspace-controller", "workspace-connect"})
                ctrl_svc_ports = {p["name"]: p for p in svcs["workspace-controller"]["spec"]["ports"]}
                self.assertEqual(set(ctrl_svc_ports.keys()), {"webhook", "metrics"})
                conn_svc = svcs["workspace-connect"]
                self.assertEqual(
                    conn_svc["spec"]["selector"],
                    svcs["workspace-controller"]["spec"]["selector"],
                )
                self.assertEqual(
                    conn_svc["spec"]["ports"],
                    [{"name": "http", "protocol": "TCP", "port": 4180, "targetPort": "connect-proxy"}],
                )

                hrs = {h["metadata"]["name"]: h for h in by_kind(docs, "HTTPRoute")}
                self.assertIn("workspace-connect", hrs)
                conn_hr = hrs["workspace-connect"]
                self.assertEqual(conn_hr["metadata"]["namespace"], ctrl_ns)
                self.assertEqual(conn_hr["spec"]["hostnames"], [expected_host])
                gw_ns, gw_name = inst["entry"]["gateway"].split("/", 1)
                self.assertEqual(conn_hr["spec"]["parentRefs"][0]["name"], gw_name)
                self.assertEqual(conn_hr["spec"]["parentRefs"][0]["namespace"], gw_ns)
                self.assertEqual(conn_hr["spec"]["rules"][0]["backendRefs"][0]["name"], "workspace-connect")
                self.assertEqual(conn_hr["spec"]["rules"][0]["backendRefs"][0]["port"], 4180)

                # 4. Strict NetworkPolicies: NO separate proxy policies, NO :8082 ingress rule;
                #    controller accepts :4180 ingress ONLY from installation.entry data-plane pods;
                #    ZERO L4 DNS in standard NetworkPolicy; Cilium L7 DNS resolves identity.issuer.
                nps = {np["metadata"]["name"]: np for np in by_kind(docs, "NetworkPolicy")}
                self.assertEqual(
                    set(nps.keys()),
                    {
                        "workspace-controller-default-deny",
                        "workspace-controller-allow",
                    },
                )
                ctrl_allow = nps["workspace-controller-allow"]
                self.assertIn("Ingress", ctrl_allow["spec"]["policyTypes"])
                # Port 8082 MUST NOT be opened in NetworkPolicy (loopback-only).
                self.assertEqual(
                    [r for r in ctrl_allow["spec"]["ingress"] if r.get("ports") == [{"protocol": "TCP", "port": 8082}]],
                    [],
                )
                proxy_ing = [
                    r for r in ctrl_allow["spec"]["ingress"] if r.get("ports") == [{"protocol": "TCP", "port": 4180}]
                ]
                self.assertEqual(len(proxy_ing), 1)
                self.assertEqual(len(proxy_ing[0]["from"]), 1)
                self.assertEqual(
                    proxy_ing[0]["from"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
                    inst["entry"]["dataPlaneNamespace"],
                )
                self.assertEqual(
                    proxy_ing[0]["from"][0]["podSelector"]["matchLabels"],
                    inst["entry"]["podSelector"],
                )
                # Zero L4 DNS on controller allow NetworkPolicy.
                dns_port = inst["host"]["dns"]["port"]
                for eg_rule in ctrl_allow["spec"]["egress"]:
                    ports_set = {(p.get("protocol"), p.get("port")) for p in eg_rule.get("ports", [])}
                    self.assertNotIn(("UDP", dns_port), ports_set)

                # Single CiliumNetworkPolicy covers controller + sidecar DNS for identity.issuer cleanly.
                cnps = {c["metadata"]["name"]: c for c in by_kind(docs, "CiliumNetworkPolicy")}
                self.assertEqual(set(cnps.keys()), {"workspace-controller-cni-egress"})
                ctrl_cnp = cnps["workspace-controller-cni-egress"]
                ctrl_dns_rules = [
                    entry
                    for rule in ctrl_cnp["spec"]["egress"]
                    for tp in rule.get("toPorts", [])
                    for entry in tp.get("rules", {}).get("dns", [])
                ]
                compiled = cilium_compile_dns_rules(ctrl_dns_rules)
                issuer_host = inst["identity"]["issuer"].split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
                self.assertIsNotNone(compiled.search(f"{issuer_host}."))
                self.assertIsNone(compiled.search("attacker.example.com."))

    def test_connect_fail_closed_validation(self) -> None:
        # 1. Invalid installation.connect values fail closed.
        bad_inst_cases = (
            ("null-connect", self.standalone_doc, None),
            ("empty-connect", self.standalone_doc, {}),
            ("unknown-key", self.standalone_doc, {"clientId": "workspace-connect", "extra": "x"}),
            (
                "clientid-collides-controller",
                self.standalone_doc,
                {"clientId": self.standalone_doc["installation"]["controller"]["identityClientId"]},
            ),
            (
                "clientid-collides-kernel-audience",
                self.nordwerk_doc,
                {"clientId": self.nordwerk_doc["installation"]["core"]["kernelAudience"]},
            ),
            (
                "hostname-outside-domain",
                self.standalone_doc,
                {"clientId": "workspace-connect", "hostname": "connect.other.example.org"},
            ),
            (
                "hostname-multi-label-prefix",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "hostname": f"a.b.{self.standalone_doc['installation']['entry']['domain']}",
                },
            ),
            (
                "rights-file-in-standalone",
                self.standalone_doc,
                {"clientId": "workspace-connect", "rightsFile": "enterprise/meridian.yaml"},
            ),
            (
                "rights-file-bad-path",
                self.nordwerk_doc,
                {"clientId": "workspace-connect", "rightsFile": "streams/alpha.yaml"},
            ),
            ("entry-port-zero", self.standalone_doc, {"clientId": "workspace-connect", "entryPort": 0}),
            ("entry-port-overflow", self.standalone_doc, {"clientId": "workspace-connect", "entryPort": 70000}),
            (
                "group-url-http",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "identityGroupUrlTemplate": "http://id.example.org/groups/{stream}",
                },
            ),
            (
                "group-url-single-quote",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "identityGroupUrlTemplate": "https://id.example.org/groups/'{stream}'",
                },
            ),
            (
                "group-url-ipv4-literal",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "identityGroupUrlTemplate": "https://169.254.169.254/groups/{stream}",
                },
            ),
            (
                "group-url-traversal",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "identityGroupUrlTemplate": "https://id.example.org/groups/../admin",
                },
            ),
            ("components-null", self.standalone_doc, {"clientId": "workspace-connect", "components": None}),
            ("components-map", self.standalone_doc, {"clientId": "workspace-connect", "components": {}}),
            (
                "components-over-max-16",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {"id": f"comp-{i}", "label": f"Comp {i}", "url": f"https://c{i}.example.org/"}
                        for i in range(17)
                    ],
                },
            ),
            (
                "components-duplicate-id",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {"id": "catalog", "label": "Catalog A", "url": "https://a.example.org/"},
                        {"id": "catalog", "label": "Catalog B", "url": "https://b.example.org/"},
                    ],
                },
            ),
            (
                "component-unknown-key",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {"id": "catalog", "label": "Catalog", "url": "https://a.example.org/", "extra": True}
                    ],
                },
            ),
            (
                "component-bad-id",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [{"id": "Bad_Id", "label": "Catalog", "url": "https://a.example.org/"}],
                },
            ),
            (
                "component-bad-label-space",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [{"id": "catalog", "label": " Catalog", "url": "https://a.example.org/"}],
                },
            ),
            (
                "component-url-http",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [{"id": "catalog", "label": "Catalog", "url": "http://a.example.org/"}],
                },
            ),
            (
                "component-url-localhost",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [{"id": "catalog", "label": "Catalog", "url": "https://app.localhost/"}],
                },
            ),
            (
                "component-url-ipv4",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [{"id": "catalog", "label": "Catalog", "url": "https://169.254.169.254/"}],
                },
            ),
            (
                "component-url-numeric-alias",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [{"id": "catalog", "label": "Catalog", "url": "https://127.1/"}],
                },
            ),
            (
                "component-url-bare-0x-alias",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [{"id": "catalog", "label": "Catalog", "url": "https://a.0x/"}],
                },
            ),
            (
                "component-id-secret-marker",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {"id": "client-key-data", "label": "Catalog", "url": "https://a.example.org/"}
                    ],
                },
            ),
            (
                "component-label-secret-marker",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Rotate API token: monthly",
                            "url": "https://a.example.org/",
                        }
                    ],
                },
            ),
            (
                "component-url-secret-marker",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Catalog",
                            "url": "https://a.example.org/id_token/callback",
                        }
                    ],
                },
            ),
            (
                "component-description-jwt-marker",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Catalog",
                            "url": "https://a.example.org/",
                            "description": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sig12345678",
                        }
                    ],
                },
            ),
            (
                "component-category-secret-marker",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Catalog",
                            "url": "https://a.example.org/",
                            "category": "access_token",
                        }
                    ],
                },
            ),
            (
                "component-url-stream-service",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [{"id": "catalog", "label": "Catalog", "url": "https://svc.stream-alpha.svc/"}],
                },
            ),
            (
                "component-url-traversal",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [{"id": "catalog", "label": "Catalog", "url": "https://a.example.org/x/../y"}],
                },
            ),
            (
                "component-url-encoded-slash",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [{"id": "catalog", "label": "Catalog", "url": "https://a.example.org/%2fadmin"}],
                },
            ),
            (
                "component-url-query",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [{"id": "catalog", "label": "Catalog", "url": "https://a.example.org/?x=1"}],
                },
            ),
            (
                "component-description-invalid",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Catalog",
                            "url": "https://a.example.org/",
                            "description": "bad\nline",
                        }
                    ],
                },
            ),
            (
                "component-category-invalid",
                self.standalone_doc,
                {
                    "clientId": "workspace-connect",
                    "components": [
                        {
                            "id": "catalog",
                            "label": "Catalog",
                            "url": "https://a.example.org/",
                            "category": "a" * 33,
                        }
                    ],
                },
            ),
        )
        for label, base_doc, connect_val in bad_inst_cases:
            with self.subTest(bad_inst_connect=label):
                mutated = copy.deepcopy(base_doc)
                mutated["installation"]["connect"] = connect_val
                with self.assertRaises(RuntimeError, msg=f"expected fail-closed for {label}"):
                    render_mutated(mutated)

        # 2. Invalid chart `connect.*` values fail closed when installation.connect is enabled.
        sa_with_connect = copy.deepcopy(self.standalone_doc)
        sa_with_connect["installation"]["connect"] = {"clientId": "workspace-connect"}
        webhook_secret = sa_with_connect["installation"]["controller"]["webhookSecretName"]
        bad_chart_sets = (
            ("creds-collides-webhook", [f"connect.credentialsSecret.name={webhook_secret}"]),
            (
                "creds-collides-git-token",
                [
                    "controller.gitTokenSecret.name=shared-secret",
                    "connect.credentialsSecret.name=shared-secret",
                ],
            ),
            ("creds-keys-identical", ["connect.credentialsSecret.cookieSecretKey=client-secret"]),
            ("creds-key-empty", ["connect.credentialsSecret.clientSecretKey="]),
            ("controller-port-zero", ["connect.controllerPort=0"]),
            ("proxy-port-zero", ["connect.proxyPort=0"]),
            ("controller-port-collides-webhook", ["connect.controllerPort=8080"]),
            ("controller-port-collides-probes", ["connect.controllerPort=8081"]),
            ("proxy-port-collides-webhook", ["connect.proxyPort=8080"]),
            ("proxy-port-collides-probes", ["connect.proxyPort=8081"]),
            ("proxy-port-collides-controller", ["connect.proxyPort=8082"]),
            ("empty-proxy-digest", ["connect.proxy.image.digest="]),
            ("bad-proxy-digest", ["connect.proxy.image.digest=sha256:short"]),
            ("removed-connect-replicas-key", ["connect.replicas=2"]),
            ("unknown-connect-chart-key", ["connect.unexpectedFlag=true"]),
            ("unknown-connect-proxy-key", ["connect.proxy.unexpectedFlag=true"]),
            ("cookie-expire-empty", ["connect.proxy.cookieExpire="]),
            ("cookie-expire-zero", ["connect.proxy.cookieExpire=0m"]),
            ("cookie-expire-too-short", ["connect.proxy.cookieExpire=30s"]),
            ("cookie-expire-exceeds-15m-minutes", ["connect.proxy.cookieExpire=16m"]),
            ("cookie-expire-exceeds-15m-seconds", ["connect.proxy.cookieExpire=901s"]),
            ("cookie-expire-exceeds-15m-hours", ["connect.proxy.cookieExpire=1h"]),
            ("cookie-expire-exceeds-15m-25h", ["connect.proxy.cookieExpire=25h"]),
            ("cookie-expire-bad", ["connect.proxy.cookieExpire=notaduration"]),
        )
        for label, set_args in bad_chart_sets:
            with self.subTest(bad_chart_connect=label):
                extra: list[str] = []
                for arg in set_args:
                    extra.extend(["--set", arg])
                with self.assertRaises(RuntimeError, msg=f"expected fail-closed for {label}"):
                    render_mutated(sa_with_connect, extra_args=extra)

    def test_connect_sidecar_cookie_expire_bounds_and_minimal_session_hygiene(self) -> None:
        # D-05 (#217): Connect Portal oauth2-proxy sidecar uses --session-cookie-minimal=true
        # (stripping OAuth tokens from cookies; incompatible with --cookie-refresh > 0 in oauth2-proxy v7.15.6)
        # and strictly bounds --cookie-expire to 60s..=15m (default 15m).
        sa_with_connect = copy.deepcopy(self.standalone_doc)
        sa_with_connect["installation"]["connect"] = {"clientId": "workspace-connect"}

        for valid_val in ("60s", "2m", "900s", "15m"):
            with self.subTest(valid_cookie_expire=valid_val):
                docs = render_mutated(
                    sa_with_connect,
                    extra_args=["--set", f"connect.proxy.cookieExpire={valid_val}"],
                )
                dep = one_by_kind(docs, "Deployment")
                containers = {c["name"]: c for c in dep["spec"]["template"]["spec"]["containers"]}
                args = containers["oauth2-proxy"]["args"]
                self.assertEqual(
                    [a for a in args if a.startswith("--cookie-expire=")],
                    [f"--cookie-expire={valid_val}"],
                )
                self.assertIn("--session-cookie-minimal=true", args)
                self.assertIn("--pass-access-token=false", args)
                self.assertIn("--pass-authorization-header=false", args)
                self.assertIn("--pass-basic-auth=false", args)
                self.assertIn("--skip-auth-strip-headers=true", args)
                self.assertFalse(any(a.startswith("--cookie-refresh") for a in args))
                ctrl_mounts = {vm["name"] for vm in containers["workspace-controller"]["volumeMounts"]}
                self.assertNotIn("oauth2-secrets", ctrl_mounts)

    def test_forgejo_revocation_reconciler_chart_wiring_and_fail_closed_guards(self) -> None:
        # D-05 (#217): controller.forgejoRevocation is dormant by default and renders every
        # WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_* env var + optional 0440 token mount when enabled.
        default_docs = render_chart(self.standalone_path, release_name="rev-default")
        default_dep = one_by_kind(default_docs, "Deployment")
        default_ctrl = default_dep["spec"]["template"]["spec"]["containers"][0]
        default_env_names = {e["name"] for e in default_ctrl["env"]}
        self.assertFalse(
            any(n.startswith("WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_") for n in default_env_names)
        )
        self.assertNotIn(
            "forgejo-revocation-token",
            {vm["name"] for vm in default_ctrl["volumeMounts"]},
        )

        # 1. Enabled with keycloak-group source + dedicated OIDC scope (distinct from controller.oidcScope).
        oidc_docs = render_mutated(
            self.standalone_doc,
            extra_args=[
                "--set", "controller.oidcScope=forgejo-api",
                "--set", "controller.forgejoRevocation.enabled=true",
                "--set", "controller.forgejoRevocation.source=keycloak-group",
                "--set", "controller.forgejoRevocation.keycloakGroupPath=/forgejo",
                "--set", "controller.forgejoRevocation.org=acme-org",
                "--set", "controller.forgejoRevocation.managedTeams={platform,developers,Platform}",
                "--set", "controller.forgejoRevocation.authSourceId=2",
                "--set", "controller.forgejoRevocation.protectedUsernames={svc-mirror}",
                "--set", "controller.forgejoRevocation.intervalSeconds=4",
                "--set", "controller.forgejoRevocation.confirmationDelayMs=500",
                "--set", "controller.forgejoRevocation.maxRevocationsPerPass=5",
                "--set", "controller.forgejoRevocation.suspendUsers=true",
                "--set", "controller.forgejoRevocation.oidcScope=forgejo-revocation-admin",
            ],
        )
        oidc_dep = one_by_kind(oidc_docs, "Deployment")
        oidc_ctrl = oidc_dep["spec"]["template"]["spec"]["containers"][0]
        oidc_env = {e["name"]: e["value"] for e in oidc_ctrl["env"] if "value" in e}
        self.assertEqual(oidc_env["WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_ENABLED"], "true")
        self.assertEqual(oidc_env["WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_SOURCE"], "keycloak-group")
        self.assertEqual(
            oidc_env["WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_KEYCLOAK_GROUP_PATH"], "/forgejo"
        )
        self.assertEqual(oidc_env["WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_ORG"], "acme-org")
        self.assertEqual(
            oidc_env["WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_MANAGED_TEAMS"], "platform,developers"
        )
        self.assertEqual(oidc_env["WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_AUTH_SOURCE_ID"], "2")
        self.assertEqual(
            oidc_env["WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_PROTECTED_USERS"], "svc-mirror"
        )
        self.assertEqual(oidc_env["WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_INTERVAL_SECS"], "4")
        self.assertEqual(
            oidc_env["WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_CONFIRMATION_DELAY_MS"], "500"
        )
        self.assertEqual(oidc_env["WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_MAX_PER_PASS"], "5")
        self.assertEqual(oidc_env["WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_SUSPEND_USERS"], "true")
        self.assertEqual(
            oidc_env["WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_OIDC_SCOPE"],
            "forgejo-revocation-admin",
        )
        self.assertNotIn("WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_TOKEN_FILE", oidc_env)
        self.assertNotIn(
            "forgejo-revocation-token",
            {vm["name"] for vm in oidc_ctrl["volumeMounts"]},
        )

        # 2. Enabled with declaration-authority source + dedicated 0440 token Secret mount.
        tok_docs = render_mutated(
            self.standalone_doc,
            extra_args=[
                "--set", "controller.forgejoRevocation.enabled=true",
                "--set", "controller.forgejoRevocation.source=declaration-authority",
                "--set", "controller.forgejoRevocation.declarationBranch=main",
                "--set", "controller.forgejoRevocation.org=acme-org",
                "--set", "controller.forgejoRevocation.managedTeams={developers}",
                "--set", "controller.forgejoRevocation.authSourceId=3",
                "--set", "controller.forgejoRevocation.suspendUsers=false",
                "--set", "controller.forgejoRevocation.tokenSecret.name=forgejo-revocation-admin",
                "--set", "controller.forgejoRevocation.tokenSecret.key=admin-token",
            ],
        )
        tok_dep = one_by_kind(tok_docs, "Deployment")
        tok_pod = tok_dep["spec"]["template"]["spec"]
        tok_ctrl = tok_pod["containers"][0]
        tok_env = {e["name"]: e["value"] for e in tok_ctrl["env"] if "value" in e}
        self.assertEqual(
            tok_env["WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_SOURCE"], "declaration-authority"
        )
        self.assertEqual(
            tok_env["WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_DECLARATION_BRANCH"], "main"
        )
        self.assertEqual(
            tok_env["WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_TOKEN_FILE"],
            "/var/run/nexus/forgejo-revocation-token/token",
        )
        self.assertEqual(tok_env["WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_SUSPEND_USERS"], "false")
        self.assertNotIn("WORKSPACE_CONTROLLER_FORGEJO_REVOCATION_OIDC_SCOPE", tok_env)
        rev_mounts = [
            vm for vm in tok_ctrl["volumeMounts"] if vm["name"] == "forgejo-revocation-token"
        ]
        self.assertEqual(len(rev_mounts), 1)
        self.assertEqual(rev_mounts[0]["mountPath"], "/var/run/nexus/forgejo-revocation-token")
        self.assertTrue(rev_mounts[0]["readOnly"])
        rev_vols = [v for v in tok_pod["volumes"] if v["name"] == "forgejo-revocation-token"]
        self.assertEqual(len(rev_vols), 1)
        self.assertEqual(rev_vols[0]["secret"]["secretName"], "forgejo-revocation-admin")
        self.assertEqual(rev_vols[0]["secret"]["defaultMode"], 0o440)
        self.assertEqual(
            rev_vols[0]["secret"]["items"], [{"key": "admin-token", "path": "token"}]
        )

        # 3. Fail-closed validation matrix.
        base_valid = [
            "controller.forgejoRevocation.enabled=true",
            "controller.forgejoRevocation.source=keycloak-group",
            "controller.forgejoRevocation.keycloakGroupPath=/forgejo",
            "controller.forgejoRevocation.org=acme-org",
            "controller.forgejoRevocation.managedTeams={developers}",
            "controller.forgejoRevocation.authSourceId=2",
            "controller.forgejoRevocation.oidcScope=forgejo-revocation-admin",
        ]
        bad_cases = (
            ("configured-while-disabled", ["controller.forgejoRevocation.org=acme-org"], "enabled is false"),
            ("unknown-key", [*base_valid, "controller.forgejoRevocation.extraFlag=true"], "unexpected key"),
            ("missing-org", [a for a in base_valid if not a.endswith("org=acme-org")], "org must be a valid"),
            ("traversal-org", [*base_valid, "controller.forgejoRevocation.org=../escape"], "org must be a valid"),
            ("empty-teams", [a for a in base_valid if "managedTeams=" not in a], "managedTeams must be a list of 1..=32"),
            ("blank-team-entry", [*base_valid, "controller.forgejoRevocation.managedTeams={}"], "managedTeams[0] must be a non-empty printable team name"),
            ("owners-team-forbidden", [*base_valid, "controller.forgejoRevocation.managedTeams={Owners}"], "Owners"),
            ("zero-auth-source-id", [*base_valid, "controller.forgejoRevocation.authSourceId=0"], "authSourceId must be an integer >= 1"),
            ("interval-exceeds-8s", [*base_valid, "controller.forgejoRevocation.intervalSeconds=9"], "intervalSeconds must be an integer in 1..=8"),
            ("confirm-exceeds-2s", [*base_valid, "controller.forgejoRevocation.confirmationDelayMs=2001"], "confirmationDelayMs must be an integer in 50..=2000"),
            (
                "sla-headroom-budget-exceeded",
                [
                    *base_valid,
                    "controller.forgejoRevocation.intervalSeconds=8",
                    "controller.forgejoRevocation.confirmationDelayMs=1500",
                ],
                "<= 9000ms",
            ),
            ("max-per-pass-zero", [*base_valid, "controller.forgejoRevocation.maxRevocationsPerPass=0"], "maxRevocationsPerPass must be an integer in 1..=50"),
            ("max-per-pass-over-50", [*base_valid, "controller.forgejoRevocation.maxRevocationsPerPass=51"], "maxRevocationsPerPass must be an integer in 1..=50"),
            ("bad-group-path", [*base_valid, "controller.forgejoRevocation.keycloakGroupPath=forgejo"], "keycloakGroupPath must be a canonical"),
            (
                "missing-dedicated-credential",
                [a for a in base_valid if "oidcScope=" not in a],
                "dedicated credential",
            ),
            (
                "both-oidc-and-token-secret",
                [*base_valid, "controller.forgejoRevocation.tokenSecret.name=rev-tok"],
                "mutually exclusive",
            ),
            (
                "kc-admin-scope-forbidden",
                [*base_valid, "controller.forgejoRevocation.oidcScope=kc-admin-api"],
                "kc-admin-api",
            ),
            (
                "realm-management-scope-forbidden",
                [*base_valid, "controller.forgejoRevocation.oidcScope=realm-management"],
                "kc-admin-api / realm-management",
            ),
            (
                "reused-gate-oidc-scope",
                [*base_valid, "controller.oidcScope=forgejo-revocation-admin"],
                "distinct from controller.oidcScope",
            ),
            (
                "token-collides-webhook-secret",
                [
                    *[a for a in base_valid if "oidcScope=" not in a],
                    "controller.forgejoRevocation.tokenSecret.name="
                    + self.standalone_doc["installation"]["controller"]["webhookSecretName"],
                ],
                "distinct from installation.controller.webhookSecretName",
            ),
            (
                "token-collides-git-token-secret",
                [
                    *[a for a in base_valid if "oidcScope=" not in a],
                    "controller.gitTokenSecret.name=shared-git-tok",
                    "controller.forgejoRevocation.tokenSecret.name=shared-git-tok",
                ],
                "distinct from controller.gitTokenSecret.name",
            ),
        )
        for label, set_args, expected_err in bad_cases:
            with self.subTest(bad_forgejo_revocation=label):
                extra: list[str] = []
                for arg in set_args:
                    extra.extend(["--set", arg])
                with self.assertRaises(RuntimeError, msg=f"expected fail-closed for {label}") as ctx:
                    render_mutated(self.standalone_doc, extra_args=extra)
                self.assertIn(expected_err, str(ctx.exception))

        # Token secret collision with connect.credentialsSecret.name must also fail closed.
        sa_with_connect = copy.deepcopy(self.standalone_doc)
        sa_with_connect["installation"]["connect"] = {"clientId": "workspace-connect"}
        with self.assertRaises(RuntimeError) as ctx:
            render_mutated(
                sa_with_connect,
                extra_args=[
                    "--set", "controller.forgejoRevocation.enabled=true",
                    "--set", "controller.forgejoRevocation.keycloakGroupPath=/forgejo",
                    "--set", "controller.forgejoRevocation.org=acme-org",
                    "--set", "controller.forgejoRevocation.managedTeams={developers}",
                    "--set", "controller.forgejoRevocation.authSourceId=2",
                    "--set", "controller.forgejoRevocation.tokenSecret.name=workspace-connect-oauth2",
                ],
            )
        self.assertIn("distinct from controller.forgejoRevocation.tokenSecret.name", str(ctx.exception))

    def test_controller_topology_spread_constraints_default_and_rendered(self) -> None:
        # Default renders identically to before: no topologySpreadConstraints key, preferred anti-affinity intact.
        default_docs = render_chart(self.standalone_path, release_name="tsc-default")
        default_dep = one_by_kind(default_docs, "Deployment")
        default_pod_spec = default_dep["spec"]["template"]["spec"]
        self.assertNotIn("topologySpreadConstraints", default_pod_spec)
        self.assertIn("affinity", default_pod_spec)

        # Explicit hostname spread reaches Deployment/workspace-controller verbatim.
        constraints = [
            {
                "maxSkew": 1,
                "topologyKey": "kubernetes.io/hostname",
                "whenUnsatisfiable": "DoNotSchedule",
                "nodeTaintsPolicy": "Honor",
                "minDomains": 2,
                "matchLabelKeys": ["pod-template-hash"],
                "labelSelector": {
                    "matchLabels": {"app.kubernetes.io/name": "workspace-controller"},
                },
            }
        ]
        mutated = copy.deepcopy(self.standalone_doc)
        mutated["controller"] = {"topologySpreadConstraints": constraints}
        rendered_docs = render_mutated(mutated)
        rendered_dep = one_by_kind(rendered_docs, "Deployment")
        rendered_pod_spec = rendered_dep["spec"]["template"]["spec"]
        self.assertEqual(rendered_pod_spec.get("topologySpreadConstraints"), constraints)
        self.assertIn("affinity", rendered_pod_spec)

        # matchExpressions form also renders cleanly.
        expr_constraints = [
            {
                "maxSkew": 1,
                "topologyKey": "topology.kubernetes.io/zone",
                "whenUnsatisfiable": "ScheduleAnyway",
                "nodeAffinityPolicy": "Honor",
                "labelSelector": {
                    "matchExpressions": [
                        {
                            "key": "app.kubernetes.io/name",
                            "operator": "In",
                            "values": ["workspace-controller"],
                        },
                        {
                            "key": "app.kubernetes.io/part-of",
                            "operator": "Exists",
                        },
                    ]
                },
            }
        ]
        mutated_expr = copy.deepcopy(self.nordwerk_doc)
        mutated_expr["controller"] = {"topologySpreadConstraints": expr_constraints}
        expr_dep = one_by_kind(render_mutated(mutated_expr), "Deployment")
        self.assertEqual(
            expr_dep["spec"]["template"]["spec"].get("topologySpreadConstraints"),
            expr_constraints,
        )

        # Omitted `labelSelector` defaults automatically to the controller's effective selector (S8).
        no_sel_constraint = [
            {
                "maxSkew": 1,
                "topologyKey": "topology.kubernetes.io/zone",
                "whenUnsatisfiable": "ScheduleAnyway",
            }
        ]
        mutated_default_sel = copy.deepcopy(self.standalone_doc)
        mutated_default_sel["controller"] = {"topologySpreadConstraints": no_sel_constraint}
        default_sel_dep = one_by_kind(render_mutated(mutated_default_sel), "Deployment")
        rendered_default_tsc = default_sel_dep["spec"]["template"]["spec"]["topologySpreadConstraints"]
        self.assertEqual(len(rendered_default_tsc), 1)
        self.assertEqual(
            rendered_default_tsc[0]["labelSelector"],
            {"matchLabels": default_sel_dep["spec"]["selector"]["matchLabels"]},
        )

    def test_controller_topology_spread_constraints_fail_closed(self) -> None:
        base_constraint = {
            "maxSkew": 1,
            "topologyKey": "kubernetes.io/hostname",
            "whenUnsatisfiable": "DoNotSchedule",
            "labelSelector": {
                "matchLabels": {"app.kubernetes.io/name": "workspace-controller"},
            },
        }
        bad_cases: list[tuple[str, Any]] = [
            ("not-a-list", {"maxSkew": 1}),
            ("too-many-items", [copy.deepcopy(base_constraint) for _ in range(9)]),
            ("item-not-map", ["kubernetes.io/hostname"]),
            ("unknown-key", [{**base_constraint, "extraField": "bad"}]),
            ("missing-maxSkew", [{k: v for k, v in base_constraint.items() if k != "maxSkew"}]),
            ("zero-maxSkew", [{**base_constraint, "maxSkew": 0}]),
            ("float-maxSkew", [{**base_constraint, "maxSkew": 1.5}]),
            ("missing-topologyKey", [{k: v for k, v in base_constraint.items() if k != "topologyKey"}]),
            ("bad-topologyKey", [{**base_constraint, "topologyKey": "not a valid key!"}]),
            (
                "missing-whenUnsatisfiable",
                [{k: v for k, v in base_constraint.items() if k != "whenUnsatisfiable"}],
            ),
            ("bad-whenUnsatisfiable", [{**base_constraint, "whenUnsatisfiable": "Never"}]),
            ("zero-minDomains", [{**base_constraint, "minDomains": 0}]),
            (
                "minDomains-with-ScheduleAnyway",
                [{**base_constraint, "whenUnsatisfiable": "ScheduleAnyway", "minDomains": 2}],
            ),
            ("bad-nodeTaintsPolicy", [{**base_constraint, "nodeTaintsPolicy": "Drop"}]),
            ("bad-nodeAffinityPolicy", [{**base_constraint, "nodeAffinityPolicy": "Drop"}]),
            ("empty-matchLabelKeys", [{**base_constraint, "matchLabelKeys": []}]),
            ("empty-labelSelector", [{**base_constraint, "labelSelector": {}}]),
            ("unknown-labelSelector-key", [{**base_constraint, "labelSelector": {"foo": "bar"}}]),
            (
                "bad-matchExpression-operator",
                [
                    {
                        **base_constraint,
                        "labelSelector": {
                            "matchExpressions": [
                                {"key": "app", "operator": "Equals", "values": ["x"]}
                            ]
                        },
                    }
                ],
            ),
            (
                "exists-with-values",
                [
                    {
                        **base_constraint,
                        "labelSelector": {
                            "matchExpressions": [
                                {"key": "app", "operator": "Exists", "values": ["x"]}
                            ]
                        },
                    }
                ],
            ),
            (
                "in-without-values",
                [
                    {
                        **base_constraint,
                        "labelSelector": {
                            "matchExpressions": [{"key": "app", "operator": "In"}]
                        },
                    }
                ],
            ),
        ]
        for label, value in bad_cases:
            with self.subTest(bad_tsc=label):
                mutated = copy.deepcopy(self.standalone_doc)
                mutated["controller"] = {"topologySpreadConstraints": value}
                with self.assertRaises(RuntimeError, msg=f"expected fail-closed for {label}"):
                    render_mutated(mutated)

    def test_budgets_omitted_renders_zero_budget_objects_and_zero_drift(self) -> None:
        for label, docs in (
            ("standalone", self.standalone_docs),
            ("default", self.default_docs),
            ("nordwerk", self.nordwerk_docs),
            ("suedlicht", self.suedlicht_docs),
        ):
            with self.subTest(fixture=label):
                roles = {r["metadata"]["name"] for r in by_kind(docs, "Role")}
                self.assertNotIn("workspace-controller-gateway-budget", roles)
                dep = one_by_kind(docs, "Deployment")
                ctrl_c = next(
                    c for c in dep["spec"]["template"]["spec"]["containers"] if c["name"] == "workspace-controller"
                )
                envs = env_map(ctrl_c)
                for env_name in envs:
                    self.assertFalse(
                        env_name.startswith("WORKSPACE_CONTROLLER_BUDGET"),
                        f"{label}: leaked budget env {env_name}",
                    )
                self.assertNotIn("WORKSPACE_CONTROLLER_BOARD_REPO", envs)

    def test_budgets_enabled_renders_env_and_conditional_gateway_rbac_in_standalone_and_kernel(self) -> None:
        # 1. Standalone with installation.budgets -> emits budget envs, ZERO gateway Role/envs.
        sa = copy.deepcopy(self.standalone_doc)
        sa["installation"]["budgets"] = {
            "required": True,
            "spendConfigMap": {"namespace": "kosten", "name": "workspace-epic-spend"},
        }
        sa_docs = render_mutated(sa)
        sa_roles = {r["metadata"]["name"]: r for r in by_kind(sa_docs, "Role")}
        self.assertEqual(set(sa_roles.keys()), {"workspace-controller-local", "workspace-controller-delivery"})
        sa_vaps = {v["metadata"]["name"] for v in by_kind(sa_docs, "ValidatingAdmissionPolicy")}
        self.assertNotIn("workspace-admission-gateway-budget-policies", sa_vaps)
        sa_dep = one_by_kind(sa_docs, "Deployment")
        sa_c = next(c for c in sa_dep["spec"]["template"]["spec"]["containers"] if c["name"] == "workspace-controller")
        sa_envs = env_map(sa_c)
        self.assertEqual(sorted(set(sa_envs.keys()) - self.rust_env_vars), [])
        self.assertEqual(sa_envs["WORKSPACE_CONTROLLER_BUDGETS_REQUIRED"]["value"], "true")
        self.assertEqual(sa_envs["WORKSPACE_CONTROLLER_BUDGET_SPEND_CM_NAMESPACE"]["value"], "kosten")
        self.assertEqual(sa_envs["WORKSPACE_CONTROLLER_BUDGET_SPEND_CM_NAME"]["value"], "workspace-epic-spend")
        self.assertNotIn("WORKSPACE_CONTROLLER_BUDGET_TRUST_DOMAIN", sa_envs)
        self.assertNotIn("WORKSPACE_CONTROLLER_BUDGET_INSTALLATION_TOKENS_PER_DAY", sa_envs)

        # 2. Kernel-integrated with installation.budgets -> emits gateway Role/RoleBinding + gateway budget envs.
        nw = copy.deepcopy(self.nordwerk_doc)
        nw["installation"]["budgets"] = {"required": True}
        nw["installation"]["board"] = {"repo": "nordwerk/board", "epicLabel": "epic", "taskLabel": "task"}
        nw_docs = render_mutated(nw)
        nw_roles = {r["metadata"]["name"]: r for r in by_kind(nw_docs, "Role")}
        self.assertIn("workspace-controller-gateway-budget", nw_roles)
        gw_ns = nw["installation"]["core"]["gateway"]["service"].split("/", 1)[0]
        gw_role = nw_roles["workspace-controller-gateway-budget"]
        self.assertEqual(gw_role["metadata"]["namespace"], gw_ns)
        self.assertEqual(
            gw_role["rules"],
            [
                {
                    "apiGroups": ["agentgateway.dev"],
                    "resources": ["agentgatewaypolicies"],
                    "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"],
                }
            ],
        )
        nw_rbs = {rb["metadata"]["name"]: rb for rb in by_kind(nw_docs, "RoleBinding")}
        self.assertIn("workspace-controller-gateway-budget", nw_rbs)
        self.assertEqual(nw_rbs["workspace-controller-gateway-budget"]["metadata"]["namespace"], gw_ns)
        nw_vaps = {v["metadata"]["name"]: v for v in by_kind(nw_docs, "ValidatingAdmissionPolicy")}
        nw_vapbs = {b["metadata"]["name"]: b for b in by_kind(nw_docs, "ValidatingAdmissionPolicyBinding")}
        self.assertIn("workspace-admission-gateway-budget-policies", nw_vaps)
        self.assertIn("workspace-admission-gateway-budget-policies", nw_vapbs)
        gw_vap = nw_vaps["workspace-admission-gateway-budget-policies"]
        self.assertEqual(gw_vap["spec"]["failurePolicy"], "Fail")
        self.assertEqual(
            gw_vap["spec"]["matchConstraints"]["namespaceSelector"]["matchLabels"],
            {"kubernetes.io/metadata.name": gw_ns},
        )
        self.assertEqual(
            nw_vapbs["workspace-admission-gateway-budget-policies"]["spec"]["validationActions"],
            ["Deny"],
        )
        nw_dep = one_by_kind(nw_docs, "Deployment")
        nw_c = next(c for c in nw_dep["spec"]["template"]["spec"]["containers"] if c["name"] == "workspace-controller")
        nw_envs = env_map(nw_c)
        self.assertEqual(sorted(set(nw_envs.keys()) - self.rust_env_vars), [])
        self.assertEqual(nw_envs["WORKSPACE_CONTROLLER_BUDGETS_REQUIRED"]["value"], "true")
        self.assertEqual(nw_envs["WORKSPACE_CONTROLLER_BUDGET_SPEND_CM_NAMESPACE"]["value"], "kosten")
        self.assertEqual(nw_envs["WORKSPACE_CONTROLLER_BUDGET_SPEND_CM_NAME"]["value"], "workspace-epic-spend")
        self.assertEqual(nw_envs["WORKSPACE_CONTROLLER_BOARD_REPO"]["value"], "nordwerk/board")
        self.assertEqual(
            nw_envs["WORKSPACE_CONTROLLER_BUDGET_TRUST_DOMAIN"]["value"],
            nw["installation"]["core"]["trustDomain"],
        )
        rls = nw["installation"]["core"]["gateway"]["tokenLimitService"]
        self.assertEqual(nw_envs["WORKSPACE_CONTROLLER_BUDGET_RLS_NAME"]["value"], rls["name"])
        self.assertEqual(nw_envs["WORKSPACE_CONTROLLER_BUDGET_RLS_PORT"]["value"], str(rls["port"]))
        self.assertEqual(nw_envs["WORKSPACE_CONTROLLER_BUDGET_RLS_DOMAIN"]["value"], rls["domain"])
        self.assertEqual(
            nw_envs["WORKSPACE_CONTROLLER_BUDGET_INSTALLATION_TOKENS_PER_DAY"]["value"],
            str(nw["installation"]["modelTokensPerDay"]),
        )

    def test_budgets_invalid_configuration_fails_closed(self) -> None:
        bad_cases: list[tuple[str, dict[str, Any], Any]] = [
            ("empty-map", self.standalone_doc, {}),
            ("null-budgets", self.standalone_doc, None),
            ("unknown-key", self.standalone_doc, {"required": True, "extra": 1}),
            ("non-bool-required", self.standalone_doc, {"required": "true"}),
            ("spend-cm-not-map", self.standalone_doc, {"required": True, "spendConfigMap": "kosten/cm"}),
            ("spend-cm-unknown-key", self.nordwerk_doc, {"required": True, "spendConfigMap": {"key": "mtd.json"}}),
            (
                "reserved-stream-namespace",
                self.nordwerk_doc,
                {"required": True, "spendConfigMap": {"namespace": "stream-a", "name": "cm"}},
            ),
            (
                "reserved-adapter-namespace",
                self.nordwerk_doc,
                {"required": True, "spendConfigMap": {"namespace": "adapter-a", "name": "cm"}},
            ),
            (
                "invalid-cm-name",
                self.nordwerk_doc,
                {"required": True, "spendConfigMap": {"name": "BAD_NAME"}},
            ),
        ]
        for label, base, budgets_val in bad_cases:
            with self.subTest(bad_budgets=label):
                mutated = copy.deepcopy(base)
                mutated["installation"]["budgets"] = budgets_val
                with self.assertRaises(RuntimeError, msg=f"expected fail-closed for {label}"):
                    render_mutated(mutated)

    def test_ux1a_mcp_exchange_subject_and_clearance_envs(self) -> None:
        # 1. Default fixtures without entry.appDomain omit clearance envs and mcpExchangeSubject.
        for label, docs in (("standalone", self.standalone_docs), ("nordwerk", self.nordwerk_docs)):
            with self.subTest(fixture_zero_drift=label):
                dep = one_by_kind(docs, "Deployment")
                ctrl_c = next(c for c in dep["spec"]["template"]["spec"]["containers"] if c["name"] == "workspace-controller")
                envs = env_map(ctrl_c)
                self.assertNotIn("WORKSPACE_CONTROLLER_IDENTITY_MCP_EXCHANGE_SUBJECT", envs)
                self.assertNotIn("WORKSPACE_CONTROLLER_LOWEST_DATA_CLASS", envs)
                self.assertNotIn("WORKSPACE_CONTROLLER_HOSTED_MODEL_CLEARANCE", envs)

        # 2. Setting entry.appDomain + identity.mcpExchangeSubject emits all three Rust-paired envs.
        nw = copy.deepcopy(self.nordwerk_doc)
        nw["installation"]["entry"]["appDomain"] = "apps.nordwerk.example.org"
        nw["installation"]["identity"]["mcpExchangeSubject"] = "system:serviceaccount:mcp-gw:mcp-exchange"
        nw_docs = render_mutated(nw)
        dep = one_by_kind(nw_docs, "Deployment")
        ctrl_c = next(c for c in dep["spec"]["template"]["spec"]["containers"] if c["name"] == "workspace-controller")
        envs = env_map(ctrl_c)
        self.assertEqual(sorted(set(envs.keys()) - self.rust_env_vars), [])
        self.assertEqual(
            envs["WORKSPACE_CONTROLLER_IDENTITY_MCP_EXCHANGE_SUBJECT"]["value"],
            "system:serviceaccount:mcp-gw:mcp-exchange",
        )
        self.assertEqual(
            envs["WORKSPACE_CONTROLLER_LOWEST_DATA_CLASS"]["value"],
            nw["installation"]["dataClasses"][0],
        )
        self.assertEqual(
            envs["WORKSPACE_CONTROLLER_HOSTED_MODEL_CLEARANCE"]["value"],
            nw["installation"]["hostedModelClearance"],
        )

        # 3. Fail-closed invalid mcpExchangeSubject cases.
        for bad_label, base_doc, mut in (
            (
                "without-core",
                self.standalone_doc,
                lambda d: d["installation"]["identity"].__setitem__(
                    "mcpExchangeSubject", "system:serviceaccount:mcp-gw:mcp-exchange"
                ),
            ),
            (
                "kube-system-sa",
                self.nordwerk_doc,
                lambda d: d["installation"]["identity"].__setitem__(
                    "mcpExchangeSubject", "system:serviceaccount:kube-system:mcp-exchange"
                ),
            ),
            (
                "collides-with-workload-subject",
                self.nordwerk_doc,
                lambda d: d["installation"]["identity"].__setitem__(
                    "mcpExchangeSubject", "system:serviceaccount:default:workload"
                ),
            ),
            (
                "collides-with-kernel-exchange-subject",
                self.nordwerk_doc,
                lambda d: d["installation"]["identity"].__setitem__(
                    "mcpExchangeSubject", "system:serviceaccount:default:kernel-exchange"
                ),
            ),
            (
                "invalid-sa-format",
                self.nordwerk_doc,
                lambda d: d["installation"]["identity"].__setitem__(
                    "mcpExchangeSubject", "not-a-serviceaccount"
                ),
            ),
        ):
            with self.subTest(bad_mcp_exchange_subject=bad_label):
                bad = copy.deepcopy(base_doc)
                mut(bad)
                with self.assertRaises(RuntimeError, msg=f"expected fail-closed for {bad_label}"):
                    render_mutated(bad)

    def test_core_host_services_controller_env_and_fail_closed(self) -> None:
        # 1. Default fixtures without hostServices omit WORKSPACE_CONTROLLER_HOST_SERVICE_AUDIENCES_JSON (zero drift).
        for label, docs in (("standalone", self.standalone_docs), ("nordwerk", self.nordwerk_docs)):
            with self.subTest(fixture_zero_drift=label):
                dep = one_by_kind(docs, "Deployment")
                ctrl_c = next(c for c in dep["spec"]["template"]["spec"]["containers"] if c["name"] == "workspace-controller")
                envs = env_map(ctrl_c)
                self.assertNotIn("WORKSPACE_CONTROLLER_HOST_SERVICE_AUDIENCES_JSON", envs)

        # 2. hostServices without any `audience` field also omits the env var (zero drift).
        nw_no_aud = copy.deepcopy(self.nordwerk_doc)
        nw_no_aud["installation"]["core"]["hostServices"] = [
            {
                "alias": "shared-helper",
                "service": "platform-mod/helper-svc",
                "port": 9443,
                "podLabels": {"app": "helper"},
            }
        ]
        dep_no_aud = one_by_kind(render_mutated(nw_no_aud), "Deployment")
        ctrl_no_aud = next(c for c in dep_no_aud["spec"]["template"]["spec"]["containers"] if c["name"] == "workspace-controller")
        self.assertNotIn("WORKSPACE_CONTROLLER_HOST_SERVICE_AUDIENCES_JSON", env_map(ctrl_no_aud))

        # 3. hostServices with `audience` entries emits canonical sorted JSON env var paired with Rust source.
        nw_aud = copy.deepcopy(self.nordwerk_doc)
        nw_aud["installation"]["core"]["hostServices"] = [
            {
                "alias": "zeta-api",
                "service": "platform-mod/zeta-svc",
                "port": 8443,
                "podLabels": {"app": "zeta"},
                "audience": "mod-zeta-api",
            },
            {
                "alias": "alpha-api",
                "service": "platform-mod/alpha-svc",
                "port": 8444,
                "podLabels": {"app": "alpha"},
                "streams": ["abrechnung"],
                "workloadNamespace": "apps",
                "audience": "mod-alpha-api",
            },
        ]
        dep_aud = one_by_kind(render_mutated(nw_aud), "Deployment")
        ctrl_aud = next(c for c in dep_aud["spec"]["template"]["spec"]["containers"] if c["name"] == "workspace-controller")
        envs = env_map(ctrl_aud)
        self.assertEqual(sorted(set(envs.keys()) - self.rust_env_vars), [])
        self.assertEqual(
            json.loads(envs["WORKSPACE_CONTROLLER_HOST_SERVICE_AUDIENCES_JSON"]["value"]),
            [
                {"alias": "alpha-api", "audience": "mod-alpha-api", "streams": ["abrechnung"], "workloadNamespace": "apps"},
                {"alias": "zeta-api", "audience": "mod-zeta-api"},
            ],
        )

        # 4. Fail-closed invalid hostServices cases (including real nordwerk core/identity/trust/entry namespaces, C1/H1/L4/L5).
        valid_hs = {
            "alias": "catalog-api",
            "service": "platform-mod/catalog-svc",
            "port": 8443,
            "podLabels": {"app": "catalog"},
            "audience": "mod-catalog-api",
        }
        nw_with_app = copy.deepcopy(self.nordwerk_doc)
        nw_with_app["installation"]["entry"]["appDomain"] = "apps.nordwerk.example.org"
        for bad_label, base_doc, bad_list in (
            ("reserved-alias-gateway", self.nordwerk_doc, [{**valid_hs, "alias": "gateway"}]),
            ("duplicate-alias", self.nordwerk_doc, [valid_hs, {**valid_hs, "audience": "mod-catalog-2"}]),
            ("service-leading-digit", self.nordwerk_doc, [{**valid_hs, "service": "platform-mod/1catalog"}]),
            ("reserved-ns-default", self.nordwerk_doc, [{**valid_hs, "service": "default/kubernetes"}]),
            ("reserved-ns-kube-system", self.nordwerk_doc, [{**valid_hs, "service": "kube-system/dns"}]),
            ("reserved-ns-stream", self.nordwerk_doc, [{**valid_hs, "service": "stream-a/svc"}]),
            ("reserved-ns-adapter", self.nordwerk_doc, [{**valid_hs, "service": "adapter-erp/proxy"}]),
            ("reserved-ns-scheduler", self.nordwerk_doc, [{**valid_hs, "service": "scheduler-main/worker"}]),
            ("nordwerk-identity-ns", self.nordwerk_doc, [{**valid_hs, "service": "id-sys/idp-http"}]),
            ("nordwerk-kernel-ns", self.nordwerk_doc, [{**valid_hs, "service": "kern-sys/kernel-api"}]),
            ("nordwerk-trust-ns", self.nordwerk_doc, [{**valid_hs, "service": "trust-root/spire-server"}]),
            ("nordwerk-gateway-ns", self.nordwerk_doc, [{**valid_hs, "service": "edge-gw/other-svc"}]),
            ("nordwerk-telemetry-ns", self.nordwerk_doc, [{**valid_hs, "service": "obs-sys/otel"}]),
            ("nordwerk-entry-ns", self.nordwerk_doc, [{**valid_hs, "service": "edge-entry/gw"}]),
            ("audience-stream-prefix", self.nordwerk_doc, [{**valid_hs, "audience": "stream-alpha"}]),
            ("audience-forgejo", self.nordwerk_doc, [{**valid_hs, "audience": "forgejo"}]),
            ("audience-kc-realm-management", self.nordwerk_doc, [{**valid_hs, "audience": "realm-management"}]),
            ("audience-equals-kernel", self.nordwerk_doc, [{**valid_hs, "audience": self.nordwerk_doc["installation"]["core"]["kernelAudience"]}]),
            ("audience-equals-controller", self.nordwerk_doc, [{**valid_hs, "audience": self.nordwerk_doc["installation"]["controller"]["identityClientId"]}]),
            ("audience-mcp-uri-undeclared", nw_with_app, [{**valid_hs, "audience": "https://ledger-mcp.apps.nordwerk.example.org/mcp"}]),
            ("duplicate-audience", self.nordwerk_doc, [valid_hs, {**valid_hs, "alias": "catalog-2"}]),
        ):
            with self.subTest(bad_ctrl_hs=bad_label):
                bad = copy.deepcopy(base_doc)
                bad["installation"]["core"]["hostServices"] = bad_list
                with self.assertRaises(RuntimeError, msg=f"expected fail-closed for {bad_label}"):
                    render_mutated(bad)

    def test_d12_identity_group_sync_envs_and_fail_closed(self) -> None:
        # 1. Default standalone rendering enables D-12 desired-set pruning with default cap 25
        #    and keeps live e_auth sync dormant (omitting e_auth env vars).
        sa_docs = render_chart(self.standalone_path, release_name="d12-default")
        sa_dep = one_by_kind(sa_docs, "Deployment")
        sa_ctrl = next(
            c for c in sa_dep["spec"]["template"]["spec"]["containers"] if c["name"] == "workspace-controller"
        )
        sa_envs = env_map(sa_ctrl)
        self.assertEqual(sorted(set(sa_envs.keys()) - self.rust_env_vars), [])
        self.assertEqual(sa_envs["WORKSPACE_CONTROLLER_IDENTITY_PRUNE_STALE_GROUPS"]["value"], "true")
        self.assertEqual(sa_envs["WORKSPACE_CONTROLLER_IDENTITY_MAX_GROUP_PRUNES_PER_PASS"]["value"], "25")
        self.assertNotIn("WORKSPACE_CONTROLLER_IDENTITY_E_AUTH_SYNC_ENABLED", sa_envs)
        self.assertNotIn("WORKSPACE_CONTROLLER_IDENTITY_MAX_MEMBERSHIP_PRUNES_PER_PASS", sa_envs)

        # 2. Kernel-integrated rendering with live e_auth sync enabled at exact upper bounds
        #    (100 / 500) renders all 4 env vars and matches Rust env-var parity.
        nw_docs = render_mutated(
            self.nordwerk_doc,
            extra_args=[
                "--set", "controller.identityGroupSync.pruneStaleGroups=true",
                "--set", "controller.identityGroupSync.maxGroupPrunesPerPass=100",
                "--set", "controller.identityGroupSync.eAuthSyncEnabled=true",
                "--set", "controller.identityGroupSync.maxMembershipPrunesPerPass=500",
            ],
        )
        nw_dep = one_by_kind(nw_docs, "Deployment")
        nw_ctrl = next(
            c for c in nw_dep["spec"]["template"]["spec"]["containers"] if c["name"] == "workspace-controller"
        )
        nw_envs = env_map(nw_ctrl)
        self.assertEqual(sorted(set(nw_envs.keys()) - self.rust_env_vars), [])
        self.assertEqual(nw_envs["WORKSPACE_CONTROLLER_IDENTITY_PRUNE_STALE_GROUPS"]["value"], "true")
        self.assertEqual(nw_envs["WORKSPACE_CONTROLLER_IDENTITY_MAX_GROUP_PRUNES_PER_PASS"]["value"], "100")
        self.assertEqual(nw_envs["WORKSPACE_CONTROLLER_IDENTITY_E_AUTH_SYNC_ENABLED"]["value"], "true")
        self.assertEqual(nw_envs["WORKSPACE_CONTROLLER_IDENTITY_MAX_MEMBERSHIP_PRUNES_PER_PASS"]["value"], "500")

        # 3. Standalone fail-closed when eAuthSyncEnabled=true without installation.core, plus bad bounds/keys.
        bad_cases = (
            ("standalone-e-auth-forbidden", self.standalone_doc, ["controller.identityGroupSync.eAuthSyncEnabled=true"], "requires installation.core"),
            ("unknown-key", self.standalone_doc, ["controller.identityGroupSync.extraKey=true"], "unexpected key"),
            ("max-group-prunes-zero", self.standalone_doc, ["controller.identityGroupSync.maxGroupPrunesPerPass=0"], "1..=100"),
            ("max-group-prunes-overflow", self.standalone_doc, ["controller.identityGroupSync.maxGroupPrunesPerPass=101"], "1..=100"),
            ("max-member-prunes-zero", self.nordwerk_doc, ["controller.identityGroupSync.maxMembershipPrunesPerPass=0"], "1..=500"),
            ("max-member-prunes-overflow", self.nordwerk_doc, ["controller.identityGroupSync.maxMembershipPrunesPerPass=501"], "1..=500"),
        )
        for label, doc, set_args, expected_err in bad_cases:
            with self.subTest(bad_identity_group_sync=label):
                extra: list[str] = []
                for arg in set_args:
                    extra.extend(["--set", arg])
                with self.assertRaises(RuntimeError, msg=f"expected fail-closed for {label}") as ctx:
                    render_mutated(doc, extra_args=extra)
                self.assertIn(expected_err, str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
