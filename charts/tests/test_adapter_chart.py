#!/usr/bin/env python3
# Feature: WS-ENT-1
"""Comprehensive offline Helm, Argo CD ApplicationSet, AppProject, PriorityClass, standalone
zero-diff, and A9 CEL ValidatingAdmissionPolicy tests for W1 binding adapters (`SPEC.md` §8.5).
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any
import unittest

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
ADAPTER_CHART_DIR = REPO_ROOT / "charts" / "adapter"
INSTALLATION_CHART_DIR = REPO_ROOT / "charts" / "installation"
FIXTURES_DIR = REPO_ROOT / "fixtures"
POLICIES_TEST_PATH = REPO_ROOT / "charts" / "tests" / "test_installation_policies.py"
ARGOCD_TEST_PATH = REPO_ROOT / "charts" / "tests" / "test_installation_argocd.py"

TEST_CTRL_DIGEST = "sha256:" + ("1" * 64)
TEST_HELPER_DIGEST = "sha256:" + ("2" * 64)


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


POLICIES_MOD = _load_module("nexus_w1_policies", POLICIES_TEST_PATH)
ARGOCD_MOD = _load_module("nexus_w1_argocd", ARGOCD_TEST_PATH)


def _helm_template(
    chart_dir: Path,
    values: dict[str, Any] | list[Path],
    *,
    release: str = "w1-test",
    extra_args: list[str] | None = None,
) -> tuple[int, list[dict[str, Any]], str]:
    cmd = ["helm", "template", release, str(chart_dir)]
    tmp_path: Path | None = None
    try:
        if isinstance(values, dict):
            with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tmp:
                yaml.safe_dump(values, tmp, sort_keys=False)
                tmp_path = Path(tmp.name)
            cmd.extend(["-f", str(tmp_path)])
        else:
            for p in values:
                cmd.extend(["-f", str(p)])
        if extra_args:
            cmd.extend(extra_args)
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            return proc.returncode, [], proc.stderr
        docs = [d for d in yaml.safe_load_all(proc.stdout) if isinstance(d, dict)]
        return 0, docs, proc.stderr
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _load_yaml(path: Path) -> dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _with_core_adapters(vocab: str) -> dict[str, Any]:
    inst = _load_yaml(FIXTURES_DIR / vocab / "installation.yaml")
    if vocab == "nordwerk":
        inst["installation"]["core"]["adapters"] = {
            "adapterChart": "oci://registry.nordwerk.example.org/charts/adapter:0.1.0@sha256:" + "1" * 64,
            "spiffeHelperImage": "registry.nordwerk.example.org/mirror/spiffe/spiffe-helper:0.12.3@sha256:" + "2" * 64,
            "podSecurityVersion": "v1.36",
            "nodeSelector": {"nw.example.org/pool": "core-adapters"},
            "tolerations": [
                {
                    "key": "nw.example.org/dedicated",
                    "operator": "Equal",
                    "value": "adapters",
                    "effect": "NoSchedule",
                }
            ],
            "declared": [{"name": "bestand-pg", "port": 8443}],
        }
    else:
        inst["installation"]["core"]["adapters"] = {
            "adapterChart": "oci://mirror.suedlicht.example.net/library/charts/adapter:0.2.0@sha256:" + "a" * 64,
            "spiffeHelperImage": "mirror.suedlicht.example.net/library/spiffe-helper:0.12.3@sha256:" + "b" * 64,
            "podSecurityVersion": "v1.35",
            "nodeSelector": {"sl.example.net/tier": "core-adapters"},
            "declared": [{"name": "ledger-pg", "port": 9443}],
        }
    return inst


def _adapter_values(vocab: str, *, lifecycle: str = "active", replicas: int = 2) -> dict[str, Any]:
    inst = _with_core_adapters(vocab)
    if vocab == "nordwerk":
        name, port = "bestand-pg", 8443
        img = "registry.nordwerk.example.org/mirror/nexus/reference-adapter:0.1.0@sha256:" + "3" * 64
        db_img = "registry.nordwerk.example.org/mirror/library/postgres:17.5-alpine@sha256:" + "4" * 64
        schema = "bestand_state"
    else:
        name, port = "ledger-pg", 9443
        img = "mirror.suedlicht.example.net/library/reference-adapter:0.1.0@sha256:" + "c" * 64
        db_img = "mirror.suedlicht.example.net/library/postgres:17.5-alpine@sha256:" + "d" * 64
        schema = "ledger_state"

    vals: dict[str, Any] = {
        "installation": inst["installation"],
        "adapter": {
            "name": name,
            "kind": "reference-pg",
            "lifecycle": lifecycle,
            "image": img,
            "port": port,
            "replicas": replicas,
            "runAsUser": 65532,
            "resources": {
                "requests": {"cpu": "50m", "memory": "64Mi", "ephemeralStorage": "32Mi"},
                "limits": {"cpu": "250m", "memory": "256Mi", "ephemeralStorage": "128Mi"},
            },
            "schema": schema,
            "databaseImage": db_img,
            "databaseTarget": {"service": f"adapter-{name}/postgres", "port": 5432},
            "databaseSecret": {"name": f"{name}-creds", "key": "url", "passwordKey": "password"},
            "databaseTlsSecret": {"name": f"{name}-tls"},
            "databaseCaConfigMap": {"name": f"{name}-ca", "key": "ca.crt"},
        },
    }
    if lifecycle == "active":
        vals.update(
            {
                "name": f"{name}-binding",
                "system": f"{name}-system",
                "level": 0,
                "backends": [{"level": 0, "adapter": name}],
                "types": [{"type": "item", "class": 0, "read": True}],
                "failure": {"timeout": 5000, "retry": {"max": 0}},
                "contract": "sha256:" + ("0" * 64),
                "keys": [
                    {
                        "id": "node-1",
                        "scheme": "ed25519",
                        "public": "22d10810db610559ff9bb65c36c44244832d024d996ed2fc1a11e34a68618add",
                        "kinds": ["gate", "checkpoint"],
                        "from": "1970-01-01T00:00:00Z",
                    }
                ],
            }
        )
    return vals


class AdapterAndInstallationW1ChartTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("helm") is None:
            raise RuntimeError("helm CLI is required for test_adapter_chart")

    def test_zero_adapter_resources_when_core_or_core_adapters_omitted(self) -> None:
        # Standalone (`core` omitted) and `nordwerk` (`core.adapters` omitted) render ZERO W1 resources.
        for fixture, extra in (
            (
                "standalone",
                [f"--set=controller.image.digest={TEST_CTRL_DIGEST}"],
            ),
            (
                "nordwerk",
                [
                    f"--set=controller.image.digest={TEST_CTRL_DIGEST}",
                    f"--set=controller.spire.helperImage.digest={TEST_HELPER_DIGEST}",
                ],
            ),
        ):
            with self.subTest(fixture=fixture):
                rc, docs, err = _helm_template(
                    INSTALLATION_CHART_DIR,
                    [
                        INSTALLATION_CHART_DIR / "ci" / "default-values.yaml",
                        FIXTURES_DIR / fixture / "installation.yaml",
                    ],
                    extra_args=extra,
                )
                self.assertEqual(rc, 0, msg=err)
                names = {(d.get("kind"), (d.get("metadata") or {}).get("name")) for d in docs}
                self.assertNotIn(("ApplicationSet", "workspace-adapters"), names)
                self.assertNotIn(("PriorityClass", "workspace-binding-adapter"), names)
                for a9_name in (
                    "workspace-admission-a9-adapter-namespaces",
                    "workspace-admission-a9-adapter-pods",
                    "workspace-admission-a9-adapter-services",
                ):
                    self.assertNotIn(("ValidatingAdmissionPolicy", a9_name), names)
                    self.assertNotIn(("ValidatingAdmissionPolicyBinding", a9_name), names)
                proj = next(
                    d
                    for d in docs
                    if d.get("kind") == "AppProject" and (d.get("metadata") or {}).get("name") == "workspace-host"
                )
                dests = [d["namespace"] for d in proj["spec"]["destinations"]]
                self.assertNotIn("adapter-*", dests)
                ns_wl = {(w["group"], w["kind"]) for w in proj["spec"]["namespaceResourceWhitelist"]}
                self.assertNotIn(("policy", "PodDisruptionBudget"), ns_wl)

    def test_charts_adapter_active_and_disabled_renders_across_disjoint_vocabularies(self) -> None:
        for vocab in ("nordwerk", "suedlicht"):
            with self.subTest(vocab=vocab):
                # Active with replicas: 2 (renders PDB + full quota + NetworkPolicies + CiliumNetworkPolicy + ClusterSPIFFEID).
                vals_active = _adapter_values(vocab, lifecycle="active", replicas=2)
                rc, docs, err = _helm_template(ADAPTER_CHART_DIR, vals_active)
                self.assertEqual(rc, 0, msg=err)
                by_kn = {(d.get("kind"), (d.get("metadata") or {}).get("name")): d for d in docs}

                name = vals_active["adapter"]["name"]
                ns = f"adapter-{name}"
                prefix = vals_active["installation"]["labelPrefix"]
                td = vals_active["installation"]["core"]["trustDomain"]

                # Namespace checks
                ns_doc = by_kn[("Namespace", ns)]
                ns_labels = ns_doc["metadata"]["labels"]
                self.assertEqual(ns_labels["pod-security.kubernetes.io/enforce"], "restricted")
                self.assertEqual(ns_labels["pod-security.kubernetes.io/audit"], "restricted")
                self.assertEqual(ns_labels["pod-security.kubernetes.io/warn"], "restricted")
                pss_ver = vals_active["installation"]["core"]["adapters"]["podSecurityVersion"]
                self.assertEqual(ns_labels["pod-security.kubernetes.io/enforce-version"], pss_ver)
                self.assertEqual(ns_labels[f"{prefix}/adapter"], name)
                self.assertEqual(ns_labels[f"{prefix}/adapter-kind"], "reference-pg")
                self.assertEqual(ns_labels[f"{prefix}/role"], "binding-adapter")
                self.assertNotIn(f"{prefix}/stream", ns_labels)
                self.assertEqual(
                    ns_doc["metadata"]["annotations"]["argocd.argoproj.io/sync-options"],
                    "Prune=false,Delete=false",
                )

                # ResourceQuota (K8s 1.29+ native-sidecar peak + reference-pg-db)
                # replicas=2 -> surge=3; adapter req=50m/64Mi, lim=250m/256Mi; helper req=10m/32Mi, lim=100m/64Mi
                # Per pod peak req CPU = max(50,10)+10 = 60m -> 3*60 + 50 (db) = 230m
                # Per pod peak lim CPU = max(250,100)+100 = 350m -> 3*350 + 500 (db) = 1550m
                # Per pod peak req Mem = max(64,32)+32 = 96Mi -> 3*96 + 128 (db) = 416Mi
                # Per pod peak lim Mem = max(256,64)+64 = 320Mi -> 3*320 + 512 (db) = 1472Mi
                quota_hard = by_kn[("ResourceQuota", "adapter-quota")]["spec"]["hard"]
                self.assertEqual(str(quota_hard["pods"]), "4")  # replicas(2) + 2
                self.assertEqual(str(quota_hard["persistentvolumeclaims"]), "0")
                self.assertEqual(str(quota_hard["services"]), "2")
                self.assertEqual(str(quota_hard["services.loadbalancers"]), "0")
                self.assertEqual(str(quota_hard["services.nodeports"]), "0")
                self.assertEqual(str(quota_hard["configmaps"]), "6")
                self.assertEqual(str(quota_hard["secrets"]), "2")
                self.assertEqual(str(quota_hard["requests.cpu"]), "230m")
                self.assertEqual(str(quota_hard["limits.cpu"]), "1550m")
                self.assertEqual(str(quota_hard["requests.memory"]), "416Mi")
                self.assertEqual(str(quota_hard["limits.memory"]), "1472Mi")

                # LimitRange (`type: Pod` max ephemeral-storage = max(128Mi + 32Mi, 1Gi) = 1Gi)
                lr_limits = by_kn[("LimitRange", "adapter-limits")]["spec"]["limits"]
                pod_lr = next(item for item in lr_limits if item["type"] == "Pod")
                self.assertEqual(pod_lr["max"]["ephemeral-storage"], "1Gi")

                # ConfigMap/adapter-config preserves level: 0 and retry.max: 0 verbatim!
                cfg_cm = by_kn[("ConfigMap", "adapter-config")]
                binding_parsed = json.loads(cfg_cm["data"]["binding.json"])
                self.assertEqual(binding_parsed["level"], 0)
                self.assertEqual(binding_parsed["failure"]["retry"]["max"], 0)
                self.assertEqual(
                    set(binding_parsed.keys()),
                    {"name", "system", "level", "backends", "types", "failure", "contract"},
                )
                keys_parsed = json.loads(cfg_cm["data"]["keys.json"])
                self.assertEqual(set(keys_parsed.keys()), {"keys"})

                # spiffe-helper omits daemon_mode
                helper_conf = by_kn[("ConfigMap", "adapter-spiffe-helper")]["data"]["helper.conf"]
                self.assertNotIn("daemon_mode", helper_conf)

                # ClusterSPIFFEID bound strictly to binding-adapter SA (never reference-pg-db)
                spiffe = by_kn[("ClusterSPIFFEID", f"workspace-adapter-{name}")]
                self.assertEqual(spiffe["spec"]["spiffeIDTemplate"], f"spiffe://{td}/adapter/{name}")
                self.assertEqual(spiffe["spec"]["workloadSelectorTemplates"], ["k8s:sa:binding-adapter"])

                # PDB rendered when replicas >= 2, omitted when replicas == 1
                self.assertIn(("PodDisruptionBudget", "binding-adapter"), by_kn)
                vals_rep1 = _adapter_values(vocab, lifecycle="active", replicas=1)
                rc1, docs1, err1 = _helm_template(ADAPTER_CHART_DIR, vals_rep1)
                self.assertEqual(rc1, 0, msg=err1)
                self.assertFalse(any(d.get("kind") == "PodDisruptionBudget" for d in docs1))

                # CiliumNetworkPolicy: exact 6 .cluster.local matchName entries, zero bare .svc, zero wildcards
                cnp = by_kn[("CiliumNetworkPolicy", "allow-adapter-dns")]
                dns_rules = cnp["spec"]["egress"][0]["toPorts"][0]["rules"]["dns"]
                match_names = [r["matchName"] for r in dns_rules]
                self.assertEqual(len(match_names), 6)
                self.assertIn(f"postgres.{ns}.svc.cluster.local", match_names)
                for mn in match_names:
                    self.assertTrue(mn.endswith(".cluster.local"))
                    self.assertFalse(mn.endswith(".svc"))
                    self.assertNotIn("*", mn)
                    self.assertLessEqual(len(mn), 253)

                # Disabled render: replicas=0, pods=0 quota, default-deny-all kept, active objects pruned
                vals_dis = _adapter_values(vocab, lifecycle="disabled", replicas=2)
                rc_d, docs_d, err_d = _helm_template(ADAPTER_CHART_DIR, vals_dis)
                self.assertEqual(rc_d, 0, msg=err_d)
                dis_kn = {(d.get("kind"), (d.get("metadata") or {}).get("name")): d for d in docs_d}
                self.assertEqual(dis_kn[("Deployment", "binding-adapter")]["spec"]["replicas"], 0)
                self.assertEqual(dis_kn[("Deployment", "reference-pg-db")]["spec"]["replicas"], 0)
                self.assertEqual(str(dis_kn[("ResourceQuota", "adapter-quota")]["spec"]["hard"]["pods"]), "0")
                self.assertEqual(str(dis_kn[("ResourceQuota", "adapter-quota")]["spec"]["hard"]["requests.cpu"]), "0")
                self.assertIn(("NetworkPolicy", "default-deny-all"), dis_kn)
                for omitted in (
                    ("ConfigMap", "adapter-config"),
                    ("ConfigMap", "adapter-spiffe-helper"),
                    ("ConfigMap", "reference-pg-init"),
                    ("ClusterSPIFFEID", f"workspace-adapter-{name}"),
                    ("PodDisruptionBudget", "binding-adapter"),
                    ("NetworkPolicy", "allow-kernel-ingress"),
                    ("NetworkPolicy", "allow-adapter-egress"),
                    ("NetworkPolicy", "allow-reference-pg-ingress"),
                    ("CiliumNetworkPolicy", "allow-adapter-dns"),
                ):
                    self.assertNotIn(omitted, dis_kn)

    def test_charts_adapter_fail_closed_refusals(self) -> None:
        base = _adapter_values("nordwerk", lifecycle="active", replicas=1)
        bad_cases: list[tuple[str, Any]] = [
            ("kind-gateway-refused", lambda v: v["adapter"].__setitem__("kind", "gateway")),
            ("level-1-refused-for-reference-pg", lambda v: v.__setitem__("level", 1)),
            ("level-missing-when-active", lambda v: v.pop("level")),
            ("keys-missing-when-active", lambda v: v.pop("keys")),
            (
                "databaseTarget-foreign-namespace",
                lambda v: v["adapter"]["databaseTarget"].__setitem__("service", "stream-versand/postgres"),
            ),
            (
                "databaseTarget-service-adapter-collision",
                lambda v: v["adapter"]["databaseTarget"].__setitem__("service", "adapter-bestand-pg/adapter"),
            ),
            (
                "databaseTarget-port-below-1024",
                lambda v: v["adapter"]["databaseTarget"].__setitem__("port", 543),
            ),
            (
                "databaseSecret-same-key-and-passwordKey",
                lambda v: v["adapter"]["databaseSecret"].__setitem__("passwordKey", "url"),
            ),
            (
                "databaseTlsSecret-collides-with-databaseSecret",
                lambda v: v["adapter"]["databaseTlsSecret"].__setitem__("name", "bestand-pg-creds"),
            ),
            (
                "databaseCaConfigMap-collides-with-adapter-config",
                lambda v: v["adapter"]["databaseCaConfigMap"].__setitem__("name", "adapter-config"),
            ),
            (
                "requests-exceed-limits-cpu",
                lambda v: v["adapter"]["resources"]["requests"].__setitem__("cpu", "500m"),
            ),
            (
                "foreign-adapter-image-registry",
                lambda v: v["adapter"].__setitem__(
                    "image", "evil.example.org/mirror/nexus/reference-adapter:0.1.0@sha256:" + "3" * 64
                ),
            ),
            (
                "zero-digest-db-image",
                lambda v: v["adapter"].__setitem__(
                    "databaseImage", "registry.nordwerk.example.org/mirror/library/postgres:17@sha256:" + "0" * 64
                ),
            ),
            (
                "nodeSelector-overlaps-shared-pool",
                lambda v: v["installation"]["core"]["adapters"].__setitem__(
                    "nodeSelector", {"nw.example.org/pool": "shared-workloads"}
                ),
            ),
        ]
        for label, mutate in bad_cases:
            with self.subTest(bad_case=label):
                mutated = copy.deepcopy(base)
                mutate(mutated)
                rc, _, stderr = _helm_template(ADAPTER_CHART_DIR, mutated)
                self.assertNotEqual(rc, 0, f"charts/adapter MUST fail closed for `{label}` (stderr={stderr})")

    def test_installation_chart_renders_appset_appproject_priorityclass_and_a9_vaps_with_cel_matrix(self) -> None:
        inst_vals = _with_core_adapters("nordwerk")
        ci_vals = _load_yaml(INSTALLATION_CHART_DIR / "ci" / "default-values.yaml")
        ci_vals["controller"]["image"]["digest"] = TEST_CTRL_DIGEST
        ci_vals["controller"].setdefault("spire", {}).setdefault("helperImage", {})["digest"] = (
            TEST_HELPER_DIGEST
        )
        merged = {**ci_vals, **inst_vals}

        rc, docs, err = _helm_template(INSTALLATION_CHART_DIR, merged)
        self.assertEqual(rc, 0, msg=err)
        by_kn = {(d.get("kind"), (d.get("metadata") or {}).get("name")): d for d in docs}

        # 1. AppProject additions
        proj = by_kn[("AppProject", "workspace-host")]
        self.assertIn("oci://registry.nordwerk.example.org/charts/adapter", proj["spec"]["sourceRepos"])
        dest_ns = {d["namespace"] for d in proj["spec"]["destinations"]}
        self.assertIn("adapter-*", dest_ns)
        ns_wl = {(w["group"], w["kind"]) for w in proj["spec"]["namespaceResourceWhitelist"]}
        self.assertIn(("policy", "PodDisruptionBudget"), ns_wl)

        # 2. PriorityClass/workspace-binding-adapter
        pc = by_kn[("PriorityClass", "workspace-binding-adapter")]
        self.assertEqual(pc["value"], 500000)

        # 3. ApplicationSet/workspace-adapters CRD schema & Argo CD Go-template identifier allow-list
        appset = by_kn[("ApplicationSet", "workspace-adapters")]
        appset_validator = ARGOCD_MOD.load_argocd_validator("argocd-applicationset-v1alpha1.openapi.json")
        appset_validator.validate(appset)
        self.assertEqual(appset["spec"]["goTemplate"], True)
        self.assertIn("missingkey=error", appset["spec"]["goTemplateOptions"])
        self.assertEqual(appset["spec"]["syncPolicy"]["preserveResourcesOnDeletion"], True)
        # Validate every Go-template action in templatePatch uses only Argo CD v3.6.1 allowed identifiers.
        patch = appset["spec"]["templatePatch"]
        self.assertIn('ne .adapter.kind "reference-pg"', patch)
        self.assertIn("ignoreMissingValueFiles: true", patch)
        for match in ARGOCD_MOD.GO_TEMPLATE_ACTION_RE.finditer(patch):
            stripped = ARGOCD_MOD.GO_TEMPLATE_STRING_RE.sub('""', match.group(1))
            for ident_m in ARGOCD_MOD.GO_TEMPLATE_IDENT_RE.finditer(stripped):
                ident = ident_m.group(1)
                self.assertIn(
                    ident,
                    ARGOCD_MOD.ARGOCD_ALLOWED_TEMPLATE_IDENTIFIERS,
                    f"disallowed Go-template identifier `{ident}` in workspace-adapters templatePatch",
                )

        # 3b. End-to-end execution of `workspace-adapters` `templatePatch` via Helm Go-template engine
        #     (with and without optional `tolerations` & `runAsUser`), feeding rendered `valuesObject`
        #     straight into `charts/adapter` + verifying fail-closed `templatePatch` refusals.
        ad_decl_active = _adapter_values("nordwerk", lifecycle="active", replicas=2)["adapter"]
        for with_opt in (False, True):
            with self.subTest(template_patch_e2e_optional_fields=with_opt):
                inst_ctx = copy.deepcopy(inst_vals["installation"])
                ad_ctx = copy.deepcopy(ad_decl_active)
                if with_opt:
                    inst_ctx["core"]["adapters"]["tolerations"] = [
                        {
                            "key": "nw.example.org/adapter",
                            "operator": "Equal",
                            "value": "dedicated",
                            "effect": "NoSchedule",
                        }
                    ]
                    ad_ctx["runAsUser"] = 65534
                else:
                    inst_ctx["core"]["adapters"].pop("tolerations", None)
                    ad_ctx.pop("runAsUser", None)
                ctx_payload = {
                    "installation": inst_ctx,
                    "adapter": ad_ctx,
                    "adapterFile": {
                        "path": {
                            "filename": "adapter.yaml",
                            "basename": ad_ctx["name"],
                            "path": f"adapters/{ad_ctx['name']}",
                        }
                    },
                }
                rendered_patch = ARGOCD_MOD.evaluate_go_template_via_helm(patch, ctx_payload)
                patch_obj = yaml.safe_load(rendered_patch)
                sources = patch_obj["spec"]["sources"]
                self.assertEqual(len(sources), 2)
                self.assertEqual(sources[0]["ref"], "declaration")
                self.assertEqual(sources[1]["helm"]["ignoreMissingValueFiles"], True)
                val_obj = sources[1]["helm"]["valuesObject"]
                # Overlay binding.json + keys.json (representing Argo CD valueFiles) and render charts/adapter!
                ad_full = _adapter_values("nordwerk", lifecycle="active", replicas=2)
                val_obj["name"] = ad_full["name"]
                val_obj["system"] = ad_full["system"]
                val_obj["level"] = ad_full["level"]
                val_obj["backends"] = ad_full["backends"]
                val_obj["types"] = ad_full["types"]
                val_obj["failure"] = ad_full["failure"]
                val_obj["contract"] = ad_full["contract"]
                val_obj["keys"] = ad_full["keys"]
                rc_tp, tp_docs, err_tp = _helm_template(ADAPTER_CHART_DIR, val_obj)
                self.assertEqual(rc_tp, 0, msg=f"charts/adapter failed on rendered templatePatch valuesObject: {err_tp}")
                self.assertTrue(any(d.get("kind") == "Deployment" and d["metadata"]["name"] == "binding-adapter" for d in tp_docs))

        for bad_label, mut_fn in (
            ("kind-gateway", lambda c: c["adapter"].__setitem__("kind", "gateway")),
            ("path-mismatch", lambda c: c["adapterFile"]["path"].__setitem__("basename", "wrong-name")),
            (
                "wildcard-toleration-no-key",
                lambda c: c["installation"]["core"]["adapters"].__setitem__(
                    "tolerations", [{"operator": "Exists", "effect": "NoSchedule"}]
                ),
            ),
            (
                "duplicate-toleration",
                lambda c: c["installation"]["core"]["adapters"].__setitem__(
                    "tolerations",
                    [
                        {"key": "nw.example.org/a", "operator": "Exists", "effect": "NoSchedule"},
                        {"key": "nw.example.org/a", "operator": "Exists", "effect": "NoSchedule"},
                    ],
                ),
            ),
        ):
            with self.subTest(template_patch_refusal=bad_label):
                bad_ctx = {
                    "installation": copy.deepcopy(inst_vals["installation"]),
                    "adapter": copy.deepcopy(ad_decl_active),
                    "adapterFile": {
                        "path": {
                            "filename": "adapter.yaml",
                            "basename": ad_decl_active["name"],
                            "path": f"adapters/{ad_decl_active['name']}",
                        }
                    },
                }
                mut_fn(bad_ctx)
                with self.assertRaises(RuntimeError, msg=f"templatePatch must fail closed on {bad_label}"):
                    ARGOCD_MOD.evaluate_go_template_via_helm(patch, bad_ctx)

        # 3c. Decimal CPU leading-zero regression tests (`0.050`, `0.08`, `0.09`, `0.008`, `1.08`)
        #     and `requests.cpu: 0.08 > limits.cpu: 0.05` refusal (catching Sprig octal int64 trap).
        for req_cpu, lim_cpu, expected_req_q, expected_lim_q in (
            # replicas=1 => (1+1)=2 peak pods + db (req 50m / lim 500m); helper (req 10m / lim 100m)
            # Peak per pod: max(ad, helper) + helper
            # req=0.050 (50m): 2*(50+10)+50 = 170m; lim=1.08 (1080m): 2*(1080+100)+500 = 2860m
            ("0.050", "1.08", "170m", "2860m"),
            # req=0.08 (80m): 2*(80+10)+50 = 230m; lim=0.09 (90m -> max(90,100)=100): 2*(100+100)+500 = 900m
            ("0.08", "0.09", "230m", "900m"),
            # req=0.008 (8m -> max(8,10)=10): 2*(10+10)+50 = 90m; lim=0.25 (250m): 2*(250+100)+500 = 1200m
            ("0.008", "0.25", "90m", "1200m"),
        ):
            with self.subTest(decimal_cpu=(req_cpu, lim_cpu)):
                v_dec = _adapter_values("nordwerk", lifecycle="active", replicas=1)
                v_dec["adapter"]["resources"]["requests"]["cpu"] = req_cpu
                v_dec["adapter"]["resources"]["limits"]["cpu"] = lim_cpu
                rc_d, docs_d, err_d = _helm_template(ADAPTER_CHART_DIR, v_dec)
                self.assertEqual(rc_d, 0, msg=err_d)
                rq_d = next(d for d in docs_d if d.get("kind") == "ResourceQuota")
                self.assertEqual(rq_d["spec"]["hard"]["requests.cpu"], expected_req_q)
                self.assertEqual(rq_d["spec"]["hard"]["limits.cpu"], expected_lim_q)

        # `requests.cpu: 0.08` > `limits.cpu: 0.05` MUST fail closed (would pass if "08" parsed as octal 0).
        v_dec_bad = _adapter_values("nordwerk", lifecycle="active", replicas=1)
        v_dec_bad["adapter"]["resources"]["requests"]["cpu"] = "0.08"
        v_dec_bad["adapter"]["resources"]["limits"]["cpu"] = "0.05"
        rc_db, _, _ = _helm_template(ADAPTER_CHART_DIR, v_dec_bad)
        self.assertNotEqual(rc_db, 0, "charts/adapter MUST reject requests.cpu 0.08 > limits.cpu 0.05")

        # Wildcard toleration in direct `charts/adapter` render MUST fail closed.
        v_tol_bad = _adapter_values("nordwerk", lifecycle="active", replicas=1)
        v_tol_bad["installation"]["core"]["adapters"]["tolerations"] = [
            {"operator": "Exists", "effect": "NoSchedule"}
        ]
        rc_tb, _, _ = _helm_template(ADAPTER_CHART_DIR, v_tol_bad)
        self.assertNotEqual(rc_tb, 0, "charts/adapter MUST reject wildcard toleration without key")

        # 4. Three single-GVK A9 ValidatingAdmissionPolicy + Binding pairs + strict K8s schema validation
        a9_names = (
            "workspace-admission-a9-adapter-namespaces",
            "workspace-admission-a9-adapter-pods",
            "workspace-admission-a9-adapter-services",
        )
        policies: dict[str, dict[str, Any]] = {}
        bindings: dict[str, dict[str, Any]] = {}
        for name in a9_names:
            pol = by_kn[("ValidatingAdmissionPolicy", name)]
            bnd = by_kn[("ValidatingAdmissionPolicyBinding", name)]
            POLICIES_MOD.jsonschema.Draft202012Validator(POLICIES_MOD.VAP_SCHEMA).validate(pol)
            POLICIES_MOD.jsonschema.Draft202012Validator(POLICIES_MOD.VAP_BINDING_SCHEMA).validate(bnd)
            # Single-GVK rule check (`pods` + `pods/ephemeralcontainers` share the same v1 Pod GVK)
            rules = pol["spec"]["matchConstraints"]["resourceRules"]
            self.assertEqual(len(rules), 1)
            base_resources = {r.split("/", 1)[0] for r in rules[0]["resources"]}
            self.assertEqual(len(base_resources), 1)
            policies[name] = pol
            bindings[name] = bnd

        # 5. Render actual charts/adapter objects and evaluate ALL THREE A9 CEL VAPs against them!
        ad_vals = _adapter_values("nordwerk", lifecycle="active", replicas=2)
        rc_a, ad_docs, err_a = _helm_template(ADAPTER_CHART_DIR, ad_vals)
        self.assertEqual(rc_a, 0, msg=err_a)
        ad_by_kn = {(d.get("kind"), (d.get("metadata") or {}).get("name")): d for d in ad_docs}

        ns_obj = ad_by_kn[("Namespace", "adapter-bestand-pg")]
        binding_pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "binding-adapter-0",
                "namespace": "adapter-bestand-pg",
                "labels": copy.deepcopy(ad_by_kn[("Deployment", "binding-adapter")]["spec"]["template"]["metadata"]["labels"]),
            },
            "spec": copy.deepcopy(ad_by_kn[("Deployment", "binding-adapter")]["spec"]["template"]["spec"]),
        }
        db_pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "reference-pg-db-0",
                "namespace": "adapter-bestand-pg",
                "labels": copy.deepcopy(ad_by_kn[("Deployment", "reference-pg-db")]["spec"]["template"]["metadata"]["labels"]),
            },
            "spec": copy.deepcopy(ad_by_kn[("Deployment", "reference-pg-db")]["spec"]["template"]["spec"]),
        }
        ad_svc = ad_by_kn[("Service", "adapter")]
        db_svc = ad_by_kn[("Service", "postgres")]

        # Positive admissions
        self.assertEqual(
            POLICIES_MOD.evaluate_admission(policies, bindings, resource="namespaces", operation="CREATE", obj=ns_obj),
            [],
        )
        self.assertEqual(
            POLICIES_MOD.evaluate_admission(
                policies, bindings, resource="pods", operation="CREATE", obj=binding_pod, namespace_obj=ns_obj
            ),
            [],
        )
        self.assertEqual(
            POLICIES_MOD.evaluate_admission(
                policies, bindings, resource="pods", operation="CREATE", obj=db_pod, namespace_obj=ns_obj
            ),
            [],
        )
        # Bound Pod UPDATE preserving spec.nodeName MUST be admitted!
        bound_old = copy.deepcopy(binding_pod)
        bound_old["spec"]["nodeName"] = "ip-10-0-1-42.eu-central-1.compute.internal"
        bound_new = copy.deepcopy(bound_old)
        self.assertEqual(
            POLICIES_MOD.evaluate_admission(
                policies,
                bindings,
                resource="pods",
                operation="UPDATE",
                obj=bound_new,
                old_obj=bound_old,
                namespace_obj=ns_obj,
            ),
            [],
        )
        self.assertEqual(
            POLICIES_MOD.evaluate_admission(
                policies, bindings, resource="services", operation="CREATE", obj=ad_svc, namespace_obj=ns_obj
            ),
            [],
        )
        self.assertEqual(
            POLICIES_MOD.evaluate_admission(
                policies, bindings, resource="services", operation="CREATE", obj=db_svc, namespace_obj=ns_obj
            ),
            [],
        )

        # Negative A9 Pod admission refusals (every single vector from SPEC.md line 627!)
        gw_ns_obj = copy.deepcopy(ns_obj)
        gw_ns_obj["metadata"]["labels"]["ws.nordwerk.example.org/adapter-kind"] = "gateway"

        pod_attacks: list[tuple[str, dict[str, Any], dict[str, Any]]] = []

        def _mut_pod(base_p: dict[str, Any], fn: Any) -> dict[str, Any]:
            p = copy.deepcopy(base_p)
            fn(p)
            return p

        pod_attacks.extend(
            [
                ("hostNetwork", _mut_pod(binding_pod, lambda p: p["spec"].__setitem__("hostNetwork", True)), ns_obj),
                (
                    "hostPath-volume",
                    _mut_pod(binding_pod, lambda p: p["spec"]["volumes"].append({"name": "hp", "hostPath": {"path": "/etc"}})),
                    ns_obj,
                ),
                (
                    "pvc-volume",
                    _mut_pod(
                        binding_pod,
                        lambda p: p["spec"]["volumes"].append({"name": "pvc", "persistentVolumeClaim": {"claimName": "x"}}),
                    ),
                    ns_obj,
                ),
                (
                    "secret-volume-on-binding-adapter",
                    _mut_pod(
                        binding_pod,
                        lambda p: p["spec"]["volumes"].append({"name": "sec", "secret": {"secretName": "creds"}}),
                    ),
                    ns_obj,
                ),
                (
                    "writable-secret-mount-on-db-init",
                    _mut_pod(
                        db_pod,
                        lambda p: p["spec"]["initContainers"][0]["volumeMounts"][0].__setitem__("readOnly", False),
                    ),
                    ns_obj,
                ),
                (
                    "secret-mount-on-db-runtime-container",
                    _mut_pod(
                        db_pod,
                        lambda p: p["spec"]["containers"][0]["volumeMounts"].append(
                            {"name": "tls-src", "mountPath": "/leak", "readOnly": True}
                        ),
                    ),
                    ns_obj,
                ),
                (
                    "csi-mount-on-binding-adapter-container",
                    _mut_pod(
                        binding_pod,
                        lambda p: p["spec"]["containers"][0]["volumeMounts"].append(
                            {"name": "spiffe-workload-socket", "mountPath": "/sock", "readOnly": True}
                        ),
                    ),
                    ns_obj,
                ),
                (
                    "writable-csi-mount-on-binding-adapter-init",
                    _mut_pod(
                        binding_pod,
                        lambda p: p["spec"]["initContainers"][0]["volumeMounts"][0].__setitem__("readOnly", False),
                    ),
                    ns_obj,
                ),
                (
                    "csi-volume-on-reference-pg-db",
                    _mut_pod(
                        db_pod,
                        lambda p: p["spec"]["volumes"].append(
                            {"name": "spiffe", "csi": {"driver": "csi.spiffe.io", "readOnly": True}}
                        ),
                    ),
                    ns_obj,
                ),
                ("reference-pg-db-in-gateway-ns", copy.deepcopy(db_pod), gw_ns_obj),
                ("secretKeyRef-in-gateway-ns", copy.deepcopy(binding_pod), gw_ns_obj),
                (
                    "added-capability",
                    _mut_pod(
                        binding_pod,
                        lambda p: p["spec"]["containers"][0]["securityContext"]["capabilities"].__setitem__(
                            "add", ["NET_BIND_SERVICE"]
                        ),
                    ),
                    ns_obj,
                ),
                (
                    "automountServiceAccountToken-true",
                    _mut_pod(binding_pod, lambda p: p["spec"].__setitem__("automountServiceAccountToken", True)),
                    ns_obj,
                ),
                (
                    "root-uid",
                    _mut_pod(binding_pod, lambda p: p["spec"]["securityContext"].__setitem__("runAsUser", 0)),
                    ns_obj,
                ),
                (
                    "unpinned-image-container",
                    _mut_pod(
                        binding_pod,
                        lambda p: p["spec"]["containers"][0].__setitem__(
                            "image", "registry.nordwerk.example.org/mirror/nexus/reference-adapter:0.1.0"
                        ),
                    ),
                    ns_obj,
                ),
                (
                    "foreign-image-initContainer",
                    _mut_pod(
                        binding_pod,
                        lambda p: p["spec"]["initContainers"][0].__setitem__(
                            "image", "evil.example.org/spiffe-helper@sha256:" + "2" * 64
                        ),
                    ),
                    ns_obj,
                ),
                (
                    "prefix-spoofed-image-ephemeralContainer",
                    _mut_pod(
                        binding_pod,
                        lambda p: p["spec"].__setitem__(
                            "ephemeralContainers",
                            [
                                {
                                    "name": "dbg",
                                    "image": "registry.nordwerk.example.org.evil.tld/dbg@sha256:" + "5" * 64,
                                }
                            ],
                        ),
                    ),
                    ns_obj,
                ),
                (
                    "wrong-nodeSelector",
                    _mut_pod(
                        binding_pod,
                        lambda p: p["spec"].__setitem__("nodeSelector", {"nw.example.org/pool": "shared-workloads"}),
                    ),
                    ns_obj,
                ),
                (
                    "wrong-priorityClassName",
                    _mut_pod(binding_pod, lambda p: p["spec"].__setitem__("priorityClassName", "workspace-workload")),
                    ns_obj,
                ),
                (
                    "wrong-serviceAccountName",
                    _mut_pod(binding_pod, lambda p: p["spec"].__setitem__("serviceAccountName", "default")),
                    ns_obj,
                ),
                (
                    "spec-nodeName-set-on-CREATE",
                    _mut_pod(binding_pod, lambda p: p["spec"].__setitem__("nodeName", "worker-1")),
                    ns_obj,
                ),
                (
                    "container-unconfined-appArmorProfile",
                    _mut_pod(
                        binding_pod,
                        lambda p: p["spec"]["containers"][0]["securityContext"].__setitem__(
                            "appArmorProfile", {"type": "Unconfined"}
                        ),
                    ),
                    ns_obj,
                ),
                (
                    "container-disallowed-seLinuxOptions-type",
                    _mut_pod(
                        binding_pod,
                        lambda p: p["spec"]["containers"][0]["securityContext"].__setitem__(
                            "seLinuxOptions", {"type": "spc_t"}
                        ),
                    ),
                    ns_obj,
                ),
                (
                    "ephemeralContainer-unconfined-appArmorProfile",
                    _mut_pod(
                        binding_pod,
                        lambda p: p["spec"].__setitem__(
                            "ephemeralContainers",
                            [
                                {
                                    "name": "dbg",
                                    "image": "registry.nordwerk.example.org/mirror/dbg:1@sha256:" + "5" * 64,
                                    "securityContext": {
                                        "allowPrivilegeEscalation": False,
                                        "readOnlyRootFilesystem": True,
                                        "runAsNonRoot": True,
                                        "capabilities": {"drop": ["ALL"]},
                                        "seccompProfile": {"type": "RuntimeDefault"},
                                        "appArmorProfile": {"type": "Unconfined"},
                                    },
                                }
                            ],
                        ),
                    ),
                    ns_obj,
                ),
                (
                    "beta-apparmor-annotation-unconfined",
                    _mut_pod(
                        binding_pod,
                        lambda p: p["metadata"].__setitem__(
                            "annotations",
                            {"container.apparmor.security.beta.kubernetes.io/adapter": "unconfined"},
                        ),
                    ),
                    ns_obj,
                ),
            ]
        )
        for label, bad_pod, target_ns in pod_attacks:
            with self.subTest(a9_pod_attack=label):
                denials = POLICIES_MOD.evaluate_admission(
                    policies, bindings, resource="pods", operation="CREATE", obj=bad_pod, namespace_obj=target_ns
                )
                self.assertTrue(denials, f"A9 MUST deny pod attack `{label}`")

        # Negative Service attack: NodePort refused
        bad_svc = copy.deepcopy(ad_svc)
        bad_svc["spec"]["type"] = "NodePort"
        self.assertTrue(
            POLICIES_MOD.evaluate_admission(
                policies, bindings, resource="services", operation="CREATE", obj=bad_svc, namespace_obj=ns_obj
            )
        )

        # Negative Namespace DELETE without deletion-approved=true refused; WITH deletion-approved=true admitted
        self.assertTrue(
            POLICIES_MOD.evaluate_admission(
                policies, bindings, resource="namespaces", operation="DELETE", old_obj=ns_obj
            )
        )
        approved_ns = copy.deepcopy(ns_obj)
        approved_ns["metadata"]["labels"]["ws.nordwerk.example.org/deletion-approved"] = "true"
        self.assertEqual(
            POLICIES_MOD.evaluate_admission(
                policies, bindings, resource="namespaces", operation="DELETE", old_obj=approved_ns
            ),
            [],
        )


if __name__ == "__main__":
    unittest.main()
