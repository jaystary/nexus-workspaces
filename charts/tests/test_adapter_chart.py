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


def _schema_pg_values(
    vocab: str = "nordwerk",
    *,
    lifecycle: str = "active",
    replicas: int = 2,
    level: int = 1,
    with_catalog: bool = True,
    with_extra_caller: bool = True,
) -> dict[str, Any]:
    inst = _with_core_adapters(vocab)
    if vocab == "nordwerk":
        name, port = "records-pg", 8444
        img = "registry.nordwerk.example.org/mirror/nexus/schema-pg-adapter:1.0.0@sha256:" + "5" * 64
        db_img = "registry.nordwerk.example.org/mirror/library/postgres:18.0-alpine@sha256:" + "6" * 64
        td = "trust.nordwerk.example.org"
    else:
        name, port = "records-pg", 9444
        img = "mirror.suedlicht.example.net/library/schema-pg-adapter:1.0.0@sha256:" + "e" * 64
        db_img = "mirror.suedlicht.example.net/library/postgres:18.0-alpine@sha256:" + "f" * 64
        td = "spiffe.suedlicht.example.net"
    inst["installation"]["core"]["adapters"]["declared"] = [{"name": name, "port": port, "kind": "schema-pg"}]

    ad: dict[str, Any] = {
        "name": name,
        "kind": "schema-pg",
        "lifecycle": lifecycle,
        "image": img,
        "port": port,
        "replicas": replicas,
        "runAsUser": 65532,
        "resources": {
            "requests": {"cpu": "50m", "memory": "64Mi", "ephemeralStorage": "64Mi"},
            "limits": {"cpu": "250m", "memory": "256Mi", "ephemeralStorage": "256Mi"},
        },
        "databaseImage": db_img,
        "databaseTarget": {"service": f"adapter-{name}/postgres", "port": 5432},
        "databaseStorage": {"size": "20Gi"},
        "databaseSecret": {"name": f"{name}-api-db", "key": "url"},
        "databaseTlsSecret": {"name": f"{name}-tls"},
        "databaseCaConfigMap": {"name": f"{name}-ca", "key": "ca.pem"},
        "schemaBundleConfigMap": {"name": f"{name}-schema-bundle", "key": "schema-bundle.json"},
        "sealSecret": {"name": f"{name}-seal-key", "key": "key"},
        "assertionKeysSecret": {"name": f"{name}-assertion-keys", "key": "keys.json"},
        "migrationSecret": {"name": f"{name}-owner-db", "key": "url", "passwordKey": "password"},
    }
    if with_catalog:
        ad["catalogBundleConfigMap"] = {"name": f"{name}-catalog-bundle", "key": "catalog.json"}
        ad["catalogSecret"] = {"name": f"{name}-catalog-writer-db", "key": "url"}
    if with_extra_caller:
        ad["extraCallers"] = [
            {
                "namespace": "ops-bridge",
                "podSelector": {"app.kubernetes.io/name": "ops-bridge"},
                "spiffeId": f"spiffe://{td}/core/ops-bridge",
            }
        ]
    vals: dict[str, Any] = {"installation": inst["installation"], "adapter": ad}
    if lifecycle == "active":
        vals.update(
            {
                "name": f"{name}-binding",
                "system": f"{name}-system",
                "level": level,
                "backends": [{"level": level, "adapter": name}],
                "types": [{"type": "Record:Entry", "class": 1, "read": True}],
                "failure": {"timeout": 5000, "retry": {"max": 0}},
                "contract": "sha256:" + ("1" * 64),
                "keys": [
                    {
                        "id": "node-1",
                        "scheme": "ed25519",
                        "public": "22d10810db610559ff9bb65c36c44244832d024d996ed2fc1a11e34a68618add",
                        "kinds": ["gate"],
                        "from": "2026-01-01T00:00:00Z",
                    }
                ],
            }
        )
    return vals


def _schema_pg_rds_values(
    vocab: str = "suedlicht",
    *,
    lifecycle: str = "active",
    replicas: int = 2,
    level: int = 2,
    hooks_enabled: bool = False,
) -> dict[str, Any]:
    inst = _with_core_adapters(vocab)
    if vocab == "nordwerk":
        name, port = "records-rds", 8445
        img = "registry.nordwerk.example.org/mirror/nexus/schema-pg-adapter:1.0.0@sha256:" + "5" * 64
        host = "db.rds.nordwerk.example.org"
    else:
        name, port = "records-rds", 9445
        img = "mirror.suedlicht.example.net/library/schema-pg-adapter:1.0.0@sha256:" + "e" * 64
        host = "db.rds.suedlicht.example.net"
    inst["installation"]["core"]["adapters"]["declared"] = [{"name": name, "port": port, "kind": "schema-pg-rds"}]

    ad: dict[str, Any] = {
        "name": name,
        "kind": "schema-pg-rds",
        "lifecycle": lifecycle,
        "image": img,
        "port": port,
        "replicas": replicas,
        "runAsUser": 65532,
        "resources": {
            "requests": {"cpu": "50m", "memory": "64Mi", "ephemeralStorage": "64Mi"},
            "limits": {"cpu": "250m", "memory": "256Mi", "ephemeralStorage": "256Mi"},
        },
        "rdsTarget": {"host": host, "port": 5432, "cidrs": ["10.77.0.0/16"]},
        "databaseSecret": {"name": "enterprise-api-db", "key": "url"},
        "databaseCaConfigMap": {"name": "enterprise-rds-ca", "key": "ca.pem"},
        "schemaBundleConfigMap": {"name": f"{name}-schema-bundle", "key": "schema-bundle.json"},
        "sealSecret": {"name": "enterprise-seal-key", "key": "key"},
        "assertionKeysSecret": {"name": f"{name}-assertion-keys", "key": "keys.json"},
    }
    if hooks_enabled:
        ad["migrationSecret"] = {"name": "enterprise-owner-db", "key": "url"}
        ad["catalogBundleConfigMap"] = {"name": f"{name}-catalog-bundle", "key": "catalog.json"}
        ad["catalogSecret"] = {"name": "catalog-writer-db", "key": "url"}
        ad["hooks"] = {"enabled": True, "migrationDeadlineSeconds": 240, "catalogSyncDeadlineSeconds": 240}
    vals: dict[str, Any] = {"installation": inst["installation"], "adapter": ad}
    if lifecycle == "active":
        vals.update(
            {
                "name": f"{name}-binding",
                "system": f"{name}-system",
                "level": level,
                "backends": [{"level": level, "adapter": name}],
                "types": [{"type": "Record:Entry", "class": 1, "read": True}],
                "failure": {"timeout": 5000, "retry": {"max": 0}},
                "contract": "sha256:" + ("2" * 64),
                "keys": [
                    {
                        "id": "node-1",
                        "scheme": "ed25519",
                        "public": "22d10810db610559ff9bb65c36c44244832d024d996ed2fc1a11e34a68618add",
                        "kinds": ["gate"],
                        "from": "2026-01-01T00:00:00Z",
                    }
                ],
            }
        )
    return vals


def _gateway_values(
    vocab: str = "nordwerk",
    *,
    lifecycle: str = "active",
    replicas: int = 1,
    level: int = 1,
) -> dict[str, Any]:
    inst = _with_core_adapters(vocab)
    if vocab == "nordwerk":
        name, port = "idp-gw", 8446
        img = "registry.nordwerk.example.org/mirror/nexus/idp-adapter:1.0.0@sha256:" + "8" * 64
        td = "trust.nordwerk.example.org"
    else:
        name, port = "mail-gw", 9446
        img = "mirror.suedlicht.example.net/library/mail-adapter:1.0.0@sha256:" + "9" * 64
        td = "spiffe.suedlicht.example.net"
    inst["installation"]["core"]["adapters"]["declared"] = [{"name": name, "port": port, "kind": "gateway"}]
    inst["installation"]["core"]["adapters"]["credentialGateway"] = {
        "service": "cred-gw/adapter-cred-gw",
        "port": 9443,
        "podSelector": {"app.kubernetes.io/name": "adapter-cred-gw"},
        "gatewayName": "adapter-cred-gw",
        "spiffeId": f"spiffe://{td}/core/cred-gw",
    }
    vals: dict[str, Any] = {
        "installation": inst["installation"],
        "adapter": {
            "name": name,
            "kind": "gateway",
            "lifecycle": lifecycle,
            "image": img,
            "port": port,
            "replicas": replicas,
            "runAsUser": 65532,
            "resources": {
                "requests": {"cpu": "50m", "memory": "64Mi", "ephemeralStorage": "128Mi"},
                "limits": {"cpu": "250m", "memory": "256Mi", "ephemeralStorage": "256Mi"},
            },
            "env": {"TARGET_REALM": vocab},
        },
    }
    if lifecycle == "active":
        vals.update(
            {
                "name": f"{name}-binding",
                "system": f"{name}-system",
                "level": level,
                "backends": [{"level": level, "adapter": name}],
                "types": [{"type": "Account:Entry", "class": 1, "read": True}],
                "failure": {"timeout": 5000, "retry": {"max": 0}},
                "contract": "sha256:" + ("3" * 64),
                "keys": [
                    {
                        "id": "node-1",
                        "scheme": "ed25519",
                        "public": "22d10810db610559ff9bb65c36c44244832d024d996ed2fc1a11e34a68618add",
                        "kinds": ["gate"],
                        "from": "2026-01-01T00:00:00Z",
                    }
                ],
            }
        )
    return vals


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
                    "workspace-admission-a9-adapter-pvcs",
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
            ("kind-undeclared-refused", lambda v: v["adapter"].__setitem__("kind", "custom-unknown")),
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
        self.assertIn('"schema-pg"', patch)
        self.assertIn('"schema-pg-rds"', patch)
        self.assertIn('"gateway"', patch)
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
            ("kind-undeclared", lambda c: c["adapter"].__setitem__("kind", "custom-unknown")),
            ("kind-gateway-without-cred-gw", lambda c: c["adapter"].__setitem__("kind", "gateway")),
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

        # 4. Four single-GVK A9 ValidatingAdmissionPolicy + Binding pairs + strict K8s schema validation
        a9_names = (
            "workspace-admission-a9-adapter-namespaces",
            "workspace-admission-a9-adapter-pods",
            "workspace-admission-a9-adapter-services",
            "workspace-admission-a9-adapter-pvcs",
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

    def test_nw1_schema_pg_rds_gateway_render_network_quota_and_a9_4_cel_matrix(self) -> None:
        """NW-1 (#149): full render, Argo CD templatePatch, NetworkPolicy/CiliumNetworkPolicy,
        ResourceQuota, and 4-policy A9 CEL positive & negative verification for `schema-pg`,
        `schema-pg-rds`, and `gateway` across disjoint vocabularies."""
        inst_vals = _with_core_adapters("nordwerk")
        inst_vals["installation"]["core"]["adapters"]["credentialGateway"] = {
            "service": "cred-gw/adapter-cred-gw",
            "port": 9443,
            "podSelector": {"app.kubernetes.io/name": "adapter-cred-gw"},
            "gatewayName": "adapter-cred-gw",
            "spiffeId": "spiffe://trust.nordwerk.example.org/core/cred-gw",
        }
        ci_vals = _load_yaml(INSTALLATION_CHART_DIR / "ci" / "default-values.yaml")
        ci_vals["controller"]["image"]["digest"] = TEST_CTRL_DIGEST
        ci_vals["controller"].setdefault("spire", {}).setdefault("helperImage", {})["digest"] = (
            TEST_HELPER_DIGEST
        )
        rc_i, inst_docs, err_i = _helm_template(INSTALLATION_CHART_DIR, {**ci_vals, **inst_vals})
        self.assertEqual(rc_i, 0, msg=err_i)
        inst_kn = {(d.get("kind"), (d.get("metadata") or {}).get("name")): d for d in inst_docs}
        patch = inst_kn[("ApplicationSet", "workspace-adapters")]["spec"]["templatePatch"]

        a9_names = (
            "workspace-admission-a9-adapter-namespaces",
            "workspace-admission-a9-adapter-pods",
            "workspace-admission-a9-adapter-services",
            "workspace-admission-a9-adapter-pvcs",
        )
        policies = {n: inst_kn[("ValidatingAdmissionPolicy", n)] for n in a9_names}
        bindings = {n: inst_kn[("ValidatingAdmissionPolicyBinding", n)] for n in a9_names}

        # --- A. kind: schema-pg (StatefulSet + bounded PVC <= 50Gi + btree_gist + post-install/post-upgrade hooks) ---
        spg_vals = _schema_pg_values("nordwerk", lifecycle="active", replicas=2, level=1)
        rc_s, spg_docs, err_s = _helm_template(ADAPTER_CHART_DIR, spg_vals)
        self.assertEqual(rc_s, 0, msg=err_s)
        spg_kn = {(d.get("kind"), (d.get("metadata") or {}).get("name")): d for d in spg_docs}

        spg_ns = spg_kn[("Namespace", "adapter-records-pg")]
        self.assertEqual(spg_ns["metadata"]["labels"]["ws.nordwerk.example.org/adapter-kind"], "schema-pg")
        self.assertNotIn("ws.nordwerk.example.org/stream", spg_ns["metadata"]["labels"])
        self.assertNotIn(("Deployment", "reference-pg-db"), spg_kn)
        sts = spg_kn[("StatefulSet", "schema-pg-db")]
        self.assertEqual(sts["spec"]["replicas"], 1)
        vct = sts["spec"]["volumeClaimTemplates"][0]
        self.assertEqual(vct["metadata"]["name"], "data")
        self.assertEqual(vct["spec"]["accessModes"], ["ReadWriteOnce"])
        self.assertEqual(vct["spec"]["resources"]["requests"]["storage"], "20Gi")
        init_cm = spg_kn[("ConfigMap", "schema-pg-init")]
        self.assertIn("CREATE EXTENSION IF NOT EXISTS btree_gist", init_cm["data"]["01-init-schema-pg.sh"])
        self.assertIn("hostssl", init_cm["data"]["01-init-schema-pg.sh"])

        # StatefulSet/schema-pg-db reads POSTGRES_PASSWORD strictly from migrationSecret (M4)
        sts_env = {e["name"]: e for e in sts["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual(
            sts_env["POSTGRES_PASSWORD"]["valueFrom"]["secretKeyRef"],
            {"name": "records-pg-owner-db", "key": "password"},
        )

        # Post-install/post-upgrade hook Jobs rendered with NV2-3 CLI, scoped Secrets, sync waves, and delete policies (M2/M4/M7)
        mig_job = spg_kn[("Job", "schema-migrate")]
        cat_job = spg_kn[("Job", "catalog-sync")]
        self.assertEqual(mig_job["metadata"]["annotations"]["helm.sh/hook"], "post-install,post-upgrade")
        self.assertEqual(cat_job["metadata"]["annotations"]["helm.sh/hook"], "post-install,post-upgrade")
        self.assertEqual(
            mig_job["metadata"]["annotations"]["helm.sh/hook-delete-policy"],
            "before-hook-creation,hook-succeeded",
        )
        self.assertEqual(
            cat_job["metadata"]["annotations"]["helm.sh/hook-delete-policy"],
            "before-hook-creation,hook-succeeded",
        )
        self.assertEqual(
            mig_job["metadata"]["annotations"]["argocd.argoproj.io/hook-delete-policy"],
            "BeforeHookCreation,HookSucceeded",
        )
        self.assertEqual(
            cat_job["metadata"]["annotations"]["argocd.argoproj.io/hook-delete-policy"],
            "BeforeHookCreation,HookSucceeded",
        )
        self.assertEqual(mig_job["spec"]["ttlSecondsAfterFinished"], 60)
        self.assertEqual(cat_job["spec"]["ttlSecondsAfterFinished"], 60)
        self.assertEqual(mig_job["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"], "1")
        self.assertEqual(cat_job["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"], "2")
        self.assertEqual(mig_job["spec"]["template"]["spec"]["serviceAccountName"], "schema-migrate")
        self.assertEqual(cat_job["spec"]["template"]["spec"]["serviceAccountName"], "catalog-sync")
        mig_args = mig_job["spec"]["template"]["spec"]["containers"][0]["args"]
        self.assertEqual(mig_args, ["schema-migrate", "/etc/adapter-schema/schema-bundle.json"])
        cat_args = cat_job["spec"]["template"]["spec"]["containers"][0]["args"]
        self.assertEqual(
            cat_args,
            ["catalog-sync", "/etc/adapter-schema/schema-bundle.json", "/etc/adapter-catalog/catalog.json"],
        )

        # M7 + M1: schema-pg with hooks.rolesPrebootstrapped=true AND fractional byte quantities (1.5Gi) renders cleanly!
        spg_frac = copy.deepcopy(spg_vals)
        spg_frac["adapter"]["databaseStorage"]["size"] = "1.5Gi"
        spg_frac["adapter"]["resources"]["requests"]["memory"] = "1.5Gi"
        spg_frac["adapter"]["resources"]["limits"]["memory"] = "2.5Gi"
        spg_frac["adapter"]["hooks"] = {"enabled": True, "rolesPrebootstrapped": True}
        rc_sf, sf_docs, err_sf = _helm_template(ADAPTER_CHART_DIR, spg_frac)
        self.assertEqual(rc_sf, 0, msg=f"fractional 1.5Gi + rolesPrebootstrapped must render cleanly (M1/M7): {err_sf}")
        sf_kn = {(d.get("kind"), (d.get("metadata") or {}).get("name")): d for d in sf_docs}
        self.assertEqual(
            sf_kn[("Job", "schema-migrate")]["spec"]["template"]["spec"]["containers"][0]["args"],
            ["schema-migrate", "--roles-prebootstrapped", "/etc/adapter-schema/schema-bundle.json"],
        )
        self.assertEqual(sf_kn[("ResourceQuota", "adapter-quota")]["spec"]["hard"]["requests.storage"], "1.5Gi")
        # Exact fractional-memory ResourceQuota math (replicas=2 -> surge=3):
        # requests: 3*(1536Mi+32Mi) + 128Mi + 2*64Mi = 4960Mi; limits: 3*(2560Mi+64Mi) + 512Mi + 2*128Mi = 8640Mi.
        self.assertEqual(sf_kn[("ResourceQuota", "adapter-quota")]["spec"]["hard"]["requests.memory"], "4960Mi")
        self.assertEqual(sf_kn[("ResourceQuota", "adapter-quota")]["spec"]["hard"]["limits.memory"], "8640Mi")

        # binding-adapter Deployment wired for serve-schema + wave 3 + extraCaller ingress + readOnly seal/assertion Secrets
        spg_dep = spg_kn[("Deployment", "binding-adapter")]
        self.assertEqual(spg_dep["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"], "3")
        spg_ctr = spg_dep["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(spg_ctr["args"][0], "serve-schema")
        spg_env = {e["name"]: e for e in spg_ctr["env"]}
        self.assertEqual(spg_env["ADAPTER_PG"]["valueFrom"]["secretKeyRef"]["name"], "records-pg-api-db")
        self.assertEqual(spg_env["PGSSLMODE"]["value"], "verify-full")
        self.assertEqual(spg_env["ADAPTER_SEAL_KEY_FILE"]["value"], "/etc/adapter-seal/key")
        self.assertEqual(spg_env["ADAPTER_ASSERTION_KEYS_FILE"]["value"], "/etc/adapter-assertion-keys/keys.json")
        self.assertEqual(
            spg_env["ADAPTER_EXTRA_CALLER_SPIFFE_IDS"]["value"],
            "spiffe://trust.nordwerk.example.org/core/ops-bridge",
        )
        ing_from = spg_kn[("NetworkPolicy", "allow-kernel-ingress")]["spec"]["ingress"][0]["from"]
        self.assertEqual(len(ing_from), 2)
        self.assertEqual(ing_from[1]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"], "ops-bridge")

        # ResourceQuota & LimitRange sizing for schema-pg (SF3)
        spg_rq = spg_kn[("ResourceQuota", "adapter-quota")]["spec"]["hard"]
        self.assertEqual(spg_rq["pods"], "6")
        self.assertEqual(spg_rq["persistentvolumeclaims"], "1")
        self.assertEqual(spg_rq["requests.storage"], "20Gi")
        self.assertEqual(spg_rq["secrets"], "6")
        self.assertEqual(spg_rq["count/statefulsets.apps"], "1")
        self.assertEqual(spg_rq["count/jobs.batch"], "2")
        spg_lr_ctr = next(
            lim for lim in spg_kn[("LimitRange", "adapter-limits")]["spec"]["limits"] if lim["type"] == "Container"
        )
        self.assertEqual(spg_lr_ctr["default"]["ephemeral-storage"], "32Mi")
        self.assertEqual(spg_lr_ctr["defaultRequest"]["ephemeral-storage"], "16Mi")

        # Evaluate ALL FOUR A9 CEL VAPs against rendered schema-pg objects
        self.assertEqual(
            POLICIES_MOD.evaluate_admission(policies, bindings, resource="namespaces", operation="CREATE", obj=spg_ns),
            [],
        )
        for pod_name, tpl in (
            ("binding-adapter-0", spg_dep["spec"]["template"]),
            ("schema-pg-db-0", sts["spec"]["template"]),
            ("schema-migrate-0", mig_job["spec"]["template"]),
            ("catalog-sync-0", cat_job["spec"]["template"]),
        ):
            pod_obj = {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": pod_name, "namespace": "adapter-records-pg", "labels": copy.deepcopy(tpl["metadata"]["labels"])},
                "spec": copy.deepcopy(tpl["spec"]),
            }
            if pod_name == "schema-pg-db-0":
                pod_obj["spec"]["volumes"].append(
                    {"name": "data", "persistentVolumeClaim": {"claimName": "data-schema-pg-db-0"}}
                )
            self.assertEqual(
                POLICIES_MOD.evaluate_admission(
                    policies, bindings, resource="pods", operation="CREATE", obj=pod_obj, namespace_obj=spg_ns
                ),
                [],
                f"A9 MUST admit valid schema-pg pod {pod_name}",
            )

        valid_pvc = {
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": "data-schema-pg-db-0", "namespace": "adapter-records-pg"},
            "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "50Gi"}}},
        }
        self.assertEqual(
            POLICIES_MOD.evaluate_admission(
                policies, bindings, resource="persistentvolumeclaims", operation="CREATE", obj=valid_pvc, namespace_obj=spg_ns
            ),
            [],
        )

        # --- B. kind: schema-pg-rds (RDS TCP 5432 egress + ESO Secrets, zero DB pod, zero PVC) ---
        rds_vals = _schema_pg_rds_values("nordwerk", lifecycle="active", replicas=2, level=2, hooks_enabled=False)
        rc_r, rds_docs, err_r = _helm_template(ADAPTER_CHART_DIR, rds_vals)
        self.assertEqual(rc_r, 0, msg=err_r)
        rds_kn = {(d.get("kind"), (d.get("metadata") or {}).get("name")): d for d in rds_docs}
        rds_ns = rds_kn[("Namespace", "adapter-records-rds")]
        self.assertEqual(rds_ns["metadata"]["labels"]["ws.nordwerk.example.org/adapter-kind"], "schema-pg-rds")
        self.assertNotIn(("Deployment", "reference-pg-db"), rds_kn)
        self.assertNotIn(("StatefulSet", "schema-pg-db"), rds_kn)
        self.assertNotIn(("Service", "postgres"), rds_kn)
        # Default hooks.enabled=false avoids dual-writer collision with host ESO/Sync hooks!
        self.assertNotIn(("ServiceAccount", "schema-migrate"), rds_kn)
        self.assertNotIn(("Job", "schema-migrate"), rds_kn)
        rds_egress = rds_kn[("NetworkPolicy", "allow-adapter-egress")]["spec"]["egress"]
        self.assertEqual(rds_egress, [{"to": [{"ipBlock": {"cidr": "10.77.0.0/16"}}], "ports": [{"protocol": "TCP", "port": 5432}]}])
        rds_dns = rds_kn[("CiliumNetworkPolicy", "allow-adapter-dns")]["spec"]["egress"][0]["toPorts"][0]["rules"]["dns"]
        rds_match_names = [r["matchName"] for r in rds_dns]
        self.assertIn("db.rds.nordwerk.example.org", rds_match_names)
        for mn in rds_match_names:
            self.assertNotIn("*", mn)
        rds_rq = rds_kn[("ResourceQuota", "adapter-quota")]["spec"]["hard"]
        self.assertEqual(rds_rq["persistentvolumeclaims"], "0")
        self.assertEqual(rds_rq["secrets"], "6")
        self.assertEqual(rds_rq["pods"], "5")
        self.assertEqual(rds_rq["count/statefulsets.apps"], "0")
        # Even with chart hooks.enabled=false (default), count/jobs.batch stays 2 so host-managed NIAC-1
        # Sync hook Jobs (`schema-migrate` + `catalog-sync`) can run inside adapter-<name> (SPEC.md §8.5).
        self.assertEqual(rds_rq["count/jobs.batch"], "2")

        # Opt-in hooks.enabled=true on schema-pg-rds renders --roles-prebootstrapped and passes A9!
        rds_hooks_vals = _schema_pg_rds_values("nordwerk", lifecycle="active", replicas=2, level=2, hooks_enabled=True)
        rc_rh, rds_h_docs, err_rh = _helm_template(ADAPTER_CHART_DIR, rds_hooks_vals)
        self.assertEqual(rc_rh, 0, msg=err_rh)
        rds_h_kn = {(d.get("kind"), (d.get("metadata") or {}).get("name")): d for d in rds_h_docs}
        self.assertEqual(
            rds_h_kn[("Job", "schema-migrate")]["spec"]["template"]["spec"]["containers"][0]["args"],
            ["schema-migrate", "--roles-prebootstrapped", "/etc/adapter-schema/schema-bundle.json"],
        )
        self.assertEqual(
            rds_h_kn[("Job", "schema-migrate")]["metadata"]["annotations"]["helm.sh/hook"],
            "post-install,post-upgrade",
        )
        self.assertEqual(
            rds_h_kn[("Deployment", "binding-adapter")]["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"],
            "3",
        )
        self.assertEqual(rds_h_kn[("ResourceQuota", "adapter-quota")]["spec"]["hard"]["count/jobs.batch"], "2")
        for pod_name, tpl in (
            ("binding-adapter-0", rds_h_kn[("Deployment", "binding-adapter")]["spec"]["template"]),
            ("schema-migrate-0", rds_h_kn[("Job", "schema-migrate")]["spec"]["template"]),
            ("catalog-sync-0", rds_h_kn[("Job", "catalog-sync")]["spec"]["template"]),
        ):
            pod_obj = {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": pod_name, "namespace": "adapter-records-rds", "labels": copy.deepcopy(tpl["metadata"]["labels"])},
                "spec": copy.deepcopy(tpl["spec"]),
            }
            self.assertEqual(
                POLICIES_MOD.evaluate_admission(
                    policies, bindings, resource="pods", operation="CREATE", obj=pod_obj, namespace_obj=rds_ns
                ),
                [],
                f"A9 MUST admit valid schema-pg-rds pod {pod_name}",
            )

        # --- C. kind: gateway (level >= 0 external protocol adapter, ZERO Secrets, credentialGateway egress) ---
        for gw_level in (0, 1):
            gw_vals = _gateway_values("nordwerk", lifecycle="active", replicas=1, level=gw_level)
            rc_g, gw_docs, err_g = _helm_template(ADAPTER_CHART_DIR, gw_vals)
            self.assertEqual(rc_g, 0, msg=err_g)
            gw_kn = {(d.get("kind"), (d.get("metadata") or {}).get("name")): d for d in gw_docs}
            gw_ns = gw_kn[("Namespace", "adapter-idp-gw")]
            self.assertEqual(gw_ns["metadata"]["labels"]["ws.nordwerk.example.org/adapter-kind"], "gateway")
            gw_dep = gw_kn[("Deployment", "binding-adapter")]
            # SF2: gateway with replicas=1 uses Recreate strategy so rollouts never overlap two emptyDir stores!
            self.assertEqual(gw_dep["spec"]["strategy"], {"type": "Recreate"})
            gw_ctr = gw_dep["spec"]["template"]["spec"]["containers"][0]
            self.assertNotIn("args", gw_ctr)
            gw_env = {e["name"]: e["value"] for e in gw_ctr["env"]}
            self.assertEqual(gw_env["ADAPTER_LISTEN"], "0.0.0.0:8446")
            self.assertEqual(gw_env["ADAPTER_BINDING"], "/etc/adapter/binding.json")
            self.assertEqual(gw_env["ADAPTER_BINDING_FILE"], "/etc/adapter/binding.json")
            self.assertEqual(gw_env["ADAPTER_KEYS"], "/etc/adapter/keys.json")
            self.assertEqual(gw_env["ADAPTER_KEYS_FILE"], "/etc/adapter/keys.json")
            self.assertEqual(gw_env["ADAPTER_STORE"], "/var/lib/adapter/idempotency.jsonl")
            self.assertEqual(gw_env["ADAPTER_CREDENTIAL_GATEWAY_URL"], "https://adapter-cred-gw.cred-gw.svc.cluster.local:9443")
            self.assertEqual(gw_env["ADAPTER_CREDENTIAL_GATEWAY_SPIFFE_ID"], "spiffe://trust.nordwerk.example.org/core/cred-gw")
            self.assertEqual(gw_env["TARGET_REALM"], "nordwerk")
            self.assertTrue(all("secret" not in v for v in gw_dep["spec"]["template"]["spec"]["volumes"]))
            gw_rq = gw_kn[("ResourceQuota", "adapter-quota")]["spec"]["hard"]
            self.assertEqual(gw_rq["secrets"], "0")
            self.assertEqual(gw_rq["persistentvolumeclaims"], "0")
            self.assertEqual(gw_rq["count/statefulsets.apps"], "0")
            self.assertEqual(gw_rq["count/jobs.batch"], "0")
            gw_egress = gw_kn[("NetworkPolicy", "allow-adapter-egress")]["spec"]["egress"]
            self.assertEqual(
                gw_egress[0]["to"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
                "cred-gw",
            )
            self.assertEqual(gw_egress[0]["ports"], [{"protocol": "TCP", "port": 9443}])
            gw_pod = {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "binding-adapter-0", "namespace": "adapter-idp-gw", "labels": copy.deepcopy(gw_dep["spec"]["template"]["metadata"]["labels"])},
                "spec": copy.deepcopy(gw_dep["spec"]["template"]["spec"]),
            }
            self.assertEqual(
                POLICIES_MOD.evaluate_admission(
                    policies, bindings, resource="pods", operation="CREATE", obj=gw_pod, namespace_obj=gw_ns
                ),
                [],
            )

        # M6: Small gateway with limits.ephemeralStorage < 32Mi (spiffe-helper's 32Mi) renders cleanly!
        gw_small = _gateway_values("nordwerk", lifecycle="active", replicas=1, level=1)
        gw_small["adapter"]["resources"]["requests"]["ephemeralStorage"] = "8Mi"
        gw_small["adapter"]["resources"]["limits"]["ephemeralStorage"] = "16Mi"
        rc_gs, gs_docs, err_gs = _helm_template(ADAPTER_CHART_DIR, gw_small)
        self.assertEqual(rc_gs, 0, msg=f"small gateway ephemeralStorage < 32Mi must render cleanly (M6): {err_gs}")
        gs_kn = {(d.get("kind"), (d.get("metadata") or {}).get("name")): d for d in gs_docs}
        gs_lr_ctr = next(
            lim for lim in gs_kn[("LimitRange", "adapter-limits")]["spec"]["limits"] if lim["type"] == "Container"
        )
        self.assertEqual(gs_lr_ctr["max"]["ephemeral-storage"], "32Mi")
        # SF2: gateway with replicas=2 keeps RollingUpdate strategy.
        gw_rep2 = _gateway_values("nordwerk", lifecycle="active", replicas=2, level=1)
        rc_g2, g2_docs, err_g2 = _helm_template(ADAPTER_CHART_DIR, gw_rep2)
        self.assertEqual(rc_g2, 0, msg=err_g2)
        g2_dep = next(d for d in g2_docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "binding-adapter")
        self.assertEqual(g2_dep["spec"]["strategy"]["type"], "RollingUpdate")

        # --- D. End-to-end Argo CD StrategicMergePatch(template, templatePatch) -> charts/adapter (M6) ---
        # Mirror Kubernetes apiserver/Argo CD StrategicMergePatch: recursively strip all `null` values in newly
        # inserted maps so `_pinned` must survive without relying on `null` tombstones!
        def _strip_nulls(obj: Any) -> Any:
            if isinstance(obj, dict):
                return {k: _strip_nulls(v) for k, v in obj.items() if v is not None}
            if isinstance(obj, list):
                return [_strip_nulls(x) for x in obj]
            return obj

        def _has_any_null(obj: Any) -> bool:
            if obj is None:
                return True
            if isinstance(obj, dict):
                return any(_has_any_null(v) for v in obj.values())
            if isinstance(obj, list):
                return any(_has_any_null(x) for x in obj)
            return False

        def _apply_smp(base_tmpl: dict[str, Any], patch_doc: dict[str, Any]) -> dict[str, Any]:
            merged = ARGOCD_MOD._deep_merge_strategic(base_tmpl, patch_doc)
            return _strip_nulls(merged)

        appset_tmpl = inst_kn[("ApplicationSet", "workspace-adapters")]["spec"]["template"]

        # Cover full optional fields, minimal declarations, explicit hook deadlines (30 & 540), and empty hooks `{}`.
        spg_min = copy.deepcopy(spg_vals)
        for opt_k in ("catalogBundleConfigMap", "catalogSecret", "hooks", "extraCallers"):
            spg_min["adapter"].pop(opt_k, None)
        spg_hooks_dl = copy.deepcopy(spg_min)
        spg_hooks_dl["adapter"]["hooks"] = {
            "enabled": True,
            "migrationDeadlineSeconds": 30,
            "catalogSyncDeadlineSeconds": 540,
            "rolesPrebootstrapped": True,
        }
        spg_hooks_empty = copy.deepcopy(spg_vals)
        spg_hooks_empty["adapter"]["hooks"] = {}
        rds_min = copy.deepcopy(rds_vals)
        for opt_k in ("migrationSecret", "catalogBundleConfigMap", "catalogSecret", "hooks", "extraCallers"):
            rds_min["adapter"].pop(opt_k, None)
        rds_hooks_dl = _schema_pg_rds_values("nordwerk", lifecycle="active", replicas=2, level=2, hooks_enabled=True)
        for opt_k in ("catalogBundleConfigMap", "catalogSecret", "extraCallers"):
            rds_hooks_dl["adapter"].pop(opt_k, None)
        rds_hooks_dl["adapter"]["hooks"] = {
            "enabled": True,
            "migrationDeadlineSeconds": 30,
            "catalogSyncDeadlineSeconds": 540,
            "rolesPrebootstrapped": True,
        }
        rds_hooks_empty = copy.deepcopy(rds_min)
        rds_hooks_empty["adapter"]["hooks"] = {}
        gw_full = _gateway_values("nordwerk", lifecycle="active", replicas=1, level=1)
        gw_min = copy.deepcopy(gw_full)
        for opt_k in ("env", "extraCallers"):
            gw_min["adapter"].pop(opt_k, None)
        gw_min["installation"].pop("controller", None)
        gw_min["installation"]["core"]["adapters"]["credentialGateway"].pop("spiffeId", None)
        spg_min_val_obj: dict[str, Any] | None = None
        spg_min_binding_doc: dict[str, Any] | None = None
        for label, src_vals in (
            ("schema-pg", spg_vals),
            ("schema-pg-minimal", spg_min),
            ("schema-pg-hooks-deadlines", spg_hooks_dl),
            ("schema-pg-hooks-empty", spg_hooks_empty),
            ("schema-pg-rds", rds_vals),
            ("schema-pg-rds-minimal", rds_min),
            ("schema-pg-rds-hooks-deadlines", rds_hooks_dl),
            ("schema-pg-rds-hooks-empty", rds_hooks_empty),
            ("gateway", gw_full),
            ("gateway-minimal", gw_min),
        ):
            with self.subTest(template_patch_kind=label):
                ctx_p = {
                    "installation": copy.deepcopy(src_vals["installation"]),
                    "adapter": copy.deepcopy(src_vals["adapter"]),
                    "adapterFile": {
                        "path": {
                            "filename": "adapter.yaml",
                            "basename": src_vals["adapter"]["name"],
                            "path": f"adapters/{src_vals['adapter']['name']}",
                        }
                    },
                }
                rendered_p = ARGOCD_MOD.evaluate_go_template_via_helm(patch, ctx_p)
                raw_patch_obj = yaml.safe_load(rendered_p)
                self.assertFalse(
                    _has_any_null(raw_patch_obj),
                    f"templatePatch for {label} MUST NOT emit null values (StrategicMergePatch strips them; M6)",
                )
                merged_app = _apply_smp(appset_tmpl, raw_patch_obj)
                val_obj = merged_app["spec"]["sources"][1]["helm"]["valuesObject"]
                if label in ("schema-pg-hooks-deadlines", "schema-pg-rds-hooks-deadlines"):
                    self.assertEqual(val_obj["adapter"]["hooks"]["enabled"], True)
                    self.assertEqual(val_obj["adapter"]["hooks"]["migrationDeadlineSeconds"], 30)
                    self.assertEqual(val_obj["adapter"]["hooks"]["catalogSyncDeadlineSeconds"], 540)
                    self.assertEqual(val_obj["adapter"]["hooks"]["rolesPrebootstrapped"], True)
                elif label in ("schema-pg-hooks-empty", "schema-pg-rds-hooks-empty"):
                    self.assertEqual(val_obj["adapter"]["hooks"], {})
                binding_doc = {
                    bkey: copy.deepcopy(src_vals[bkey])
                    for bkey in ("name", "system", "level", "backends", "types", "failure", "contract", "keys")
                }
                if label == "schema-pg-minimal":
                    spg_min_val_obj = copy.deepcopy(val_obj)
                    spg_min_binding_doc = copy.deepcopy(binding_doc)
                with tempfile.TemporaryDirectory() as td_clean:
                    b_path = Path(td_clean) / "binding.json"
                    vo_path = Path(td_clean) / "valuesObject.yaml"
                    b_path.write_text(json.dumps(binding_doc), encoding="utf-8")
                    vo_path.write_text(yaml.safe_dump(val_obj, sort_keys=False), encoding="utf-8")
                    proc_tp = subprocess.run(
                        ["helm", "template", f"tp-{label}", str(ADAPTER_CHART_DIR), "-f", str(b_path), "-f", str(vo_path)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                self.assertEqual(
                    proc_tp.returncode,
                    0,
                    msg=f"StrategicMergePatch -> charts/adapter failed for {label}: {proc_tp.stderr}",
                )

                # M6: Verify smuggled optional/sibling keys (including all 6 free-form selector maps) in
                # lower-precedence binding.json FAIL CLOSED even after null-stripping StrategicMergePatch!
                smuggle_payloads: list[tuple[str, dict[str, Any], str]] = []
                if label == "gateway-minimal":
                    smuggle_payloads.extend(
                        [
                            ("gw-min-smuggle-env", {"adapter": {"env": {"SMUGGLED_KEY": "evil"}}}, "valueFile smuggling forbidden"),
                            ("gw-min-smuggle-hooks", {"adapter": {"hooks": {"enabled": True}}}, "'not' failed"),
                            ("gw-min-smuggle-inst-controller", {"installation": {"controller": {"namespace": "rogue"}}}, "valueFile smuggling forbidden"),
                            ("gw-min-smuggle-inst-rogue", {"installation": {"rogueSection": {"x": "1"}}}, "valueFile smuggling forbidden"),
                            (
                                "gw-min-smuggle-cgw-spiffe-id",
                                {
                                    "installation": {
                                        "core": {
                                            "adapters": {
                                                "credentialGateway": {
                                                    "spiffeId": "spiffe://trust.nordwerk.example.org/core/evil"
                                                }
                                            }
                                        }
                                    }
                                },
                                "valueFile smuggling forbidden",
                            ),
                            (
                                "gw-min-smuggle-dns-pod-selector",
                                {"installation": {"host": {"dns": {"podSelector": {"evil": "yes"}}}}},
                                "valueFile smuggling forbidden",
                            ),
                            (
                                "gw-min-smuggle-cp-node-selector",
                                {"installation": {"pools": {"controlPlane": {"nodeSelector": {"evil": "yes"}}}}},
                                "valueFile smuggling forbidden",
                            ),
                            (
                                "gw-min-smuggle-shared-node-selector",
                                {"installation": {"pools": {"shared": {"nodeSelector": {"evil": "yes"}}}}},
                                "valueFile smuggling forbidden",
                            ),
                            (
                                "gw-min-smuggle-kernel-pod-selector",
                                {"installation": {"core": {"kernel": {"podSelector": {"evil": "yes"}}}}},
                                "valueFile smuggling forbidden",
                            ),
                            (
                                "gw-min-smuggle-adapter-node-selector",
                                {"installation": {"core": {"adapters": {"nodeSelector": {"evil": "yes"}}}}},
                                "valueFile smuggling forbidden",
                            ),
                            (
                                "gw-min-smuggle-cgw-pod-selector",
                                {"installation": {"core": {"adapters": {"credentialGateway": {"podSelector": {"evil": "yes"}}}}}},
                                "valueFile smuggling forbidden",
                            ),
                        ]
                    )
                elif label == "gateway":
                    smuggle_payloads.append(
                        ("gw-full-smuggle-sibling-env", {"adapter": {"env": {"SMUGGLED_SIBLING": "evil"}}}, "valueFile smuggling forbidden")
                    )
                elif label == "schema-pg-minimal":
                    smuggle_payloads.extend(
                        [
                            ("spg-min-smuggle-storage-class", {"adapter": {"databaseStorage": {"storageClassName": "evil-sc"}}}, "valueFile smuggling forbidden"),
                            ("spg-min-smuggle-hooks", {"adapter": {"hooks": {"enabled": False}}}, "valueFile smuggling forbidden"),
                            (
                                "spg-min-smuggle-catalog-pair",
                                {
                                    "adapter": {
                                        "catalogBundleConfigMap": {"name": "rogue-cat", "key": "cat.json"},
                                        "catalogSecret": {"name": "rogue-catalog-db", "key": "url"},
                                    }
                                },
                                "valueFile smuggling forbidden",
                            ),
                            ("spg-min-smuggle-cgw", {"installation": {"core": {"adapters": {"credentialGateway": {"service": "evil/gw", "port": 9443, "podSelector": {"a": "b"}, "gatewayName": "gw"}}}}}, "valueFile smuggling forbidden"),
                        ]
                    )
                elif label == "schema-pg-rds-minimal":
                    smuggle_payloads.extend(
                        [
                            (
                                "rds-min-smuggle-hooks-and-migration",
                                {
                                    "adapter": {
                                        "hooks": {"enabled": True},
                                        "migrationSecret": {"name": "rogue-owner-db", "key": "url"},
                                    }
                                },
                                "valueFile smuggling forbidden",
                            ),
                            ("rds-min-smuggle-migration-secret", {"adapter": {"migrationSecret": {"name": "rogue-owner-db", "key": "url"}}}, "valueFile smuggling forbidden"),
                            ("rds-min-smuggle-cgw", {"installation": {"core": {"adapters": {"credentialGateway": {"service": "evil/gw", "port": 9443, "podSelector": {"a": "b"}, "gatewayName": "gw"}}}}}, "valueFile smuggling forbidden"),
                        ]
                    )
                for smug_name, smug_extra, expected_smug_err in smuggle_payloads:
                    smug_b = copy.deepcopy(binding_doc)
                    smug_b.update(smug_extra)
                    with tempfile.TemporaryDirectory() as td_smug:
                        sb_path = Path(td_smug) / "binding.json"
                        svo_path = Path(td_smug) / "valuesObject.yaml"
                        sb_path.write_text(json.dumps(smug_b), encoding="utf-8")
                        svo_path.write_text(yaml.safe_dump(val_obj, sort_keys=False), encoding="utf-8")
                        proc_smug = subprocess.run(
                            ["helm", "template", "smug-test", str(ADAPTER_CHART_DIR), "-f", str(sb_path), "-f", str(svo_path)],
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                    self.assertNotEqual(
                        proc_smug.returncode,
                        0,
                        f"M6: smuggled binding.json payload `{smug_name}` MUST fail closed after StrategicMergePatch",
                    )
                    self.assertNotIn("invalid release name", proc_smug.stderr)
                    self.assertIn(
                        expected_smug_err,
                        proc_smug.stderr,
                        f"M6: `{smug_name}` failed for unexpected reason: {proc_smug.stderr}",
                    )

        # SF2 & M7/M6: templatePatch fail-closed checks on declared[] parity, closed per-kind .adapter keys,
        # selector/env null-or-empty rejection, and explicit null/non-integer/non-bool values in hooks.*.
        for tp_bad_label, tp_base, tp_mut in (
            (
                "missing-from-declared",
                spg_vals,
                lambda c: c["installation"]["core"]["adapters"].__setitem__("declared", []),
            ),
            (
                "port-mismatch-declared",
                spg_vals,
                lambda c: c["installation"]["core"]["adapters"]["declared"][0].__setitem__("port", 9999),
            ),
            (
                "kind-mismatch-declared",
                spg_vals,
                lambda c: c["installation"]["core"]["adapters"]["declared"][0].__setitem__("kind", "gateway"),
            ),
            (
                "unknown-adapter-key",
                spg_vals,
                lambda c: c["adapter"].__setitem__("unknownSmuggledKey", "boom"),
            ),
            (
                "wrong-kind-key-on-gateway",
                spg_vals,
                lambda c: (
                    c["adapter"].__setitem__("kind", "gateway"),
                    c["installation"]["core"]["adapters"]["declared"][0].__setitem__("kind", "gateway"),
                ),
            ),
            (
                "hooks-rolesPrebootstrapped-null",
                spg_vals,
                lambda c: c["adapter"].__setitem__("hooks", {"rolesPrebootstrapped": None}),
            ),
            (
                "hooks-enabled-null",
                spg_vals,
                lambda c: c["adapter"].__setitem__("hooks", {"enabled": None}),
            ),
            (
                "hooks-migrationDeadlineSeconds-null",
                spg_vals,
                lambda c: c["adapter"].__setitem__("hooks", {"migrationDeadlineSeconds": None}),
            ),
            (
                "hooks-unknown-key",
                spg_vals,
                lambda c: c["adapter"].__setitem__("hooks", {"unknownHookKey": True}),
            ),
            (
                "hooks-enabled-string-type",
                spg_vals,
                lambda c: c["adapter"].__setitem__("hooks", {"enabled": "true"}),
            ),
            (
                "hooks-migrationDeadlineSeconds-float",
                spg_vals,
                lambda c: c["adapter"].__setitem__("hooks", {"migrationDeadlineSeconds": 240.5}),
            ),
            (
                "hooks-catalogSyncDeadlineSeconds-float",
                spg_vals,
                lambda c: c["adapter"].__setitem__("hooks", {"catalogSyncDeadlineSeconds": 30.25}),
            ),
            (
                "hooks-migrationDeadlineSeconds-string",
                spg_vals,
                lambda c: c["adapter"].__setitem__("hooks", {"migrationDeadlineSeconds": "120"}),
            ),
            (
                "hooks-migrationDeadlineSeconds-bool",
                spg_vals,
                lambda c: c["adapter"].__setitem__("hooks", {"migrationDeadlineSeconds": True}),
            ),
            (
                "hooks-empty-list",
                spg_vals,
                lambda c: c["adapter"].__setitem__("hooks", []),
            ),
            (
                "installation-entry-gateway-null",
                spg_vals,
                lambda c: c["installation"].__setitem__("entry", {"gateway": None}),
            ),
            (
                "installation-core-spiffeTrustBundleConfigMap-null",
                spg_vals,
                lambda c: c["installation"]["core"].__setitem__("spiffeTrustBundleConfigMap", None),
            ),
            (
                "dns-podSelector-null-value",
                spg_vals,
                lambda c: c["installation"]["host"]["dns"]["podSelector"].__setitem__("rogue", None),
            ),
            (
                "adapter-nodeSelector-empty",
                spg_vals,
                lambda c: c["installation"]["core"]["adapters"].__setitem__("nodeSelector", {}),
            ),
            (
                "cgw-podSelector-null-value",
                gw_full,
                lambda c: c["installation"]["core"]["adapters"]["credentialGateway"]["podSelector"].__setitem__("rogue", None),
            ),
            (
                "gateway-env-null-value",
                gw_full,
                lambda c: c["adapter"].__setitem__("env", {"TARGET_REALM": "nordwerk", "SMUG": None}),
            ),
            (
                "gateway-env-empty",
                gw_full,
                lambda c: c["adapter"].__setitem__("env", {}),
            ),
        ):
            with self.subTest(template_patch_refusal=tp_bad_label):
                bad_ctx = {
                    "installation": copy.deepcopy(tp_base["installation"]),
                    "adapter": copy.deepcopy(tp_base["adapter"]),
                    "adapterFile": {
                        "path": {
                            "filename": "adapter.yaml",
                            "basename": tp_base["adapter"]["name"],
                            "path": f"adapters/{tp_base['adapter']['name']}",
                        }
                    },
                }
                tp_mut(bad_ctx)
                with self.assertRaises(Exception, msg=f"templatePatch MUST fail closed on `{tp_bad_label}`"):
                    ARGOCD_MOD.evaluate_go_template_via_helm(patch, bad_ctx)

        # Two-way selector & env pin enforcement in _helpers.tpl even under --skip-schema-validation:
        self.assertIsNotNone(spg_min_val_obj)
        self.assertIsNotNone(spg_min_binding_doc)
        assert spg_min_val_obj is not None and spg_min_binding_doc is not None
        for pin_bad_label, pin_mut, pin_err in (
            (
                "surplus-cgw-selector-pin-when-absent",
                lambda vo: vo["_pinned"]["installation"].__setitem__("credentialGatewayPodSelectorKeys", ["evil"]),
                "surplus pinned key",
            ),
            (
                "duplicate-adapter-selector-pin",
                lambda vo: vo["_pinned"]["installation"].__setitem__(
                    "adapterNodeSelectorKeys",
                    vo["_pinned"]["installation"]["adapterNodeSelectorKeys"] * 2,
                ),
                "duplicate key",
            ),
            (
                "missing-dns-selector-pin",
                lambda vo: vo["_pinned"]["installation"].pop("dnsPodSelectorKeys"),
                "is required when _pinned is present",
            ),
            (
                "surplus-env-pin-when-absent",
                lambda vo: vo["_pinned"]["adapter"].__setitem__("envKeys", ["SMUG"]),
                "surplus pinned key",
            ),
        ):
            with self.subTest(two_way_pin_refusal=pin_bad_label):
                bad_vo = copy.deepcopy(spg_min_val_obj)
                pin_mut(bad_vo)
                with tempfile.TemporaryDirectory() as td_pin:
                    pb_path = Path(td_pin) / "binding.json"
                    pvo_path = Path(td_pin) / "valuesObject.yaml"
                    pb_path.write_text(json.dumps(spg_min_binding_doc), encoding="utf-8")
                    pvo_path.write_text(yaml.safe_dump(bad_vo, sort_keys=False), encoding="utf-8")
                    proc_pin = subprocess.run(
                        [
                            "helm",
                            "template",
                            "pin-test",
                            str(ADAPTER_CHART_DIR),
                            "--skip-schema-validation",
                            "-f",
                            str(pb_path),
                            "-f",
                            str(pvo_path),
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                self.assertNotEqual(proc_pin.returncode, 0, f"{pin_bad_label} MUST fail closed")
                self.assertIn(pin_err, proc_pin.stderr, f"{pin_bad_label} unexpected error: {proc_pin.stderr}")
                self.assertIn("valueFile smuggling forbidden", proc_pin.stderr)

        # --- D2. Disabled lifecycle across schema-pg, schema-pg-rds, and gateway ---
        for dis_label, dis_vals in (
            ("schema-pg", _schema_pg_values("nordwerk", lifecycle="disabled", replicas=2, level=1)),
            ("schema-pg-rds", _schema_pg_rds_values("nordwerk", lifecycle="disabled", replicas=2, level=2, hooks_enabled=True)),
            ("gateway", _gateway_values("nordwerk", lifecycle="disabled", replicas=1, level=1)),
        ):
            with self.subTest(disabled_kind=dis_label):
                rc_d, dis_docs, err_d = _helm_template(ADAPTER_CHART_DIR, dis_vals)
                self.assertEqual(rc_d, 0, msg=err_d)
                dis_kn = {(d.get("kind"), (d.get("metadata") or {}).get("name")): d for d in dis_docs}
                self.assertEqual(dis_kn[("Deployment", "binding-adapter")]["spec"]["replicas"], 0)
                self.assertEqual(dis_kn[("ResourceQuota", "adapter-quota")]["spec"]["hard"]["pods"], "0")
                self.assertIn(("NetworkPolicy", "default-deny-all"), dis_kn)
                self.assertNotIn(("Job", "schema-migrate"), dis_kn)
                self.assertNotIn(("Job", "catalog-sync"), dis_kn)
                if dis_label == "schema-pg":
                    self.assertEqual(dis_kn[("StatefulSet", "schema-pg-db")]["spec"]["replicas"], 0)

        # --- E. Adversarial A9 & Helm fail-closed refusals (M1-M7, SF3) ---
        # M1: Non-adapter namespaces MUST pass matchConditions (even with namespaceObject=None in matchConditions).
        for ext_ns_name in ("kube-system", "default", "stream-alpha"):
            ext_ns = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ext_ns_name, "labels": {}}}
            ext_pod = {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "coredns-0", "namespace": ext_ns_name},
                "spec": {"serviceAccountName": "default", "containers": [{"name": "c", "image": "img"}]},
            }
            self.assertEqual(
                POLICIES_MOD.evaluate_admission(
                    policies, bindings, resource="pods", operation="CREATE", obj=ext_pod, namespace_obj=ext_ns
                ),
                [],
                f"A9 MUST NOT block Pods in non-adapter namespace {ext_ns_name}",
            )

        # A9 (1/4) namespace UPDATE immutability & label-strip anti-bypass (including namespaces/status & finalize, M3):
        mutated_gw_ns = copy.deepcopy(gw_ns)
        mutated_gw_ns["metadata"]["labels"]["ws.nordwerk.example.org/adapter-kind"] = "schema-pg"
        stripped_gw_ns = copy.deepcopy(gw_ns)
        stripped_gw_ns["metadata"]["labels"].pop("ws.nordwerk.example.org/adapter")
        for ns_res in ("namespaces", "namespaces/status", "namespaces/finalize"):
            self.assertTrue(
                POLICIES_MOD.evaluate_admission(
                    policies, bindings, resource=ns_res, operation="UPDATE", obj=mutated_gw_ns, old_obj=gw_ns
                ),
                f"A9 MUST deny mutating adapter-kind on {ns_res} UPDATE",
            )
            self.assertTrue(
                POLICIES_MOD.evaluate_admission(
                    policies, bindings, resource=ns_res, operation="UPDATE", obj=stripped_gw_ns, old_obj=gw_ns
                ),
                f"A9 MUST deny stripping adapter label on {ns_res} UPDATE",
            )
        unlabeled_adapter_ns = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "adapter-rogue"}}
        self.assertTrue(
            POLICIES_MOD.evaluate_admission(
                policies, bindings, resource="namespaces", operation="CREATE", obj=unlabeled_adapter_ns
            ),
            "A9 MUST deny unlabeled adapter-* namespace CREATE",
        )
        self.assertTrue(
            POLICIES_MOD.evaluate_admission(
                policies, bindings, resource="persistentvolumeclaims", operation="CREATE", obj=valid_pvc, namespace_obj=unlabeled_adapter_ns
            ),
            "A9 MUST deny PVC in unlabeled adapter-* namespace",
        )
        unrelated_ns = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default"}}
        self.assertEqual(
            POLICIES_MOD.evaluate_admission(
                policies, bindings, resource="namespaces", operation="CREATE", obj=unrelated_ns
            ),
            [],
            "A9 MUST NOT block unrelated non-adapter namespaces",
        )
        # Same adapter-kind on namespace UPDATE (e.g. adding deletion-approved) admitted!
        approved_gw_ns = copy.deepcopy(gw_ns)
        approved_gw_ns["metadata"]["labels"]["ws.nordwerk.example.org/deletion-approved"] = "true"
        self.assertEqual(
            POLICIES_MOD.evaluate_admission(
                policies, bindings, resource="namespaces", operation="UPDATE", obj=approved_gw_ns, old_obj=gw_ns
            ),
            [],
        )

        # M2: A9 PVC binder UPDATE lifecycle & exact name / storageClassName immutability
        bound_pvc = copy.deepcopy(valid_pvc)
        bound_pvc["spec"]["volumeName"] = "pv-nordwerk-001"
        self.assertEqual(
            POLICIES_MOD.evaluate_admission(
                policies, bindings, resource="persistentvolumeclaims", operation="UPDATE",
                obj=bound_pvc, old_obj=valid_pvc, namespace_obj=spg_ns,
                username="system:serviceaccount:kube-system:persistent-volume-binder",
            ),
            [],
            "A9 MUST admit initial PV bind by persistent-volume-binder",
        )
        self.assertTrue(
            POLICIES_MOD.evaluate_admission(
                policies, bindings, resource="persistentvolumeclaims", operation="UPDATE",
                obj=bound_pvc, old_obj=valid_pvc, namespace_obj=spg_ns,
                username="system:serviceaccount:adapter-records-pg:binding-adapter",
            ),
            "A9 MUST deny non-binder spoofing initial PV bind",
        )

        # A9 PVC CREATE refusals: > 50Gi, 0, ReadWriteMany, wrong name, second ordinal, volumeName set, non-schema-pg, dataSource
        for pvc_label, pvc_mut, target_ns in (
            ("over-50Gi", lambda p: p["spec"]["resources"]["requests"].__setitem__("storage", "51Gi"), spg_ns),
            ("zero-storage", lambda p: p["spec"]["resources"]["requests"].__setitem__("storage", "0"), spg_ns),
            ("rwx-mode", lambda p: p["spec"].__setitem__("accessModes", ["ReadWriteMany"]), spg_ns),
            ("wrong-name-prefix", lambda p: p["metadata"].__setitem__("name", "rogue-pvc-0"), spg_ns),
            ("second-ordinal-pvc", lambda p: p["metadata"].__setitem__("name", "data-schema-pg-db-1"), spg_ns),
            ("volumeName-on-create", lambda p: p["spec"].__setitem__("volumeName", "pv-stolen"), spg_ns),
            ("datasource-injected", lambda p: p["spec"].__setitem__("dataSource", {"kind": "VolumeSnapshot", "name": "s"}), spg_ns),
            ("pvc-in-schema-pg-rds", lambda p: None, rds_ns),
            ("pvc-in-gateway", lambda p: None, gw_ns),
        ):
            with self.subTest(a9_pvc_attack=pvc_label):
                bad_pvc = copy.deepcopy(valid_pvc)
                pvc_mut(bad_pvc)
                denials = POLICIES_MOD.evaluate_admission(
                    policies, bindings, resource="persistentvolumeclaims", operation="CREATE", obj=bad_pvc, namespace_obj=target_ns
                )
                self.assertTrue(denials, f"A9 MUST deny PVC attack `{pvc_label}`")

        # M5: A9 Pod Secret confinement refusals (positive-allowlist suffixes, imagePullSecrets, ephemeralContainers, envFrom)
        rds_ba_pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "ba-0", "namespace": "adapter-records-rds", "labels": copy.deepcopy(rds_h_kn[("Deployment", "binding-adapter")]["spec"]["template"]["metadata"]["labels"])},
            "spec": copy.deepcopy(rds_h_kn[("Deployment", "binding-adapter")]["spec"]["template"]["spec"]),
        }
        rds_mig_pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "mig-0", "namespace": "adapter-records-rds", "labels": copy.deepcopy(rds_h_kn[("Job", "schema-migrate")]["spec"]["template"]["metadata"]["labels"])},
            "spec": copy.deepcopy(rds_h_kn[("Job", "schema-migrate")]["spec"]["template"]["spec"]),
        }
        rds_cat_pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "cat-0", "namespace": "adapter-records-rds", "labels": copy.deepcopy(rds_h_kn[("Job", "catalog-sync")]["spec"]["template"]["metadata"]["labels"])},
            "spec": copy.deepcopy(rds_h_kn[("Job", "catalog-sync")]["spec"]["template"]["spec"]),
        }
        spg_db_pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "schema-pg-db-0", "namespace": "adapter-records-pg", "labels": copy.deepcopy(sts["spec"]["template"]["metadata"]["labels"])},
            "spec": copy.deepcopy(sts["spec"]["template"]["spec"]),
        }
        spg_db_pod["spec"]["volumes"].append({"name": "data", "persistentVolumeClaim": {"claimName": "data-schema-pg-db-0"}})

        for att_label, base_p, target_ns, mut in (
            (
                "binding-adapter-reads-enterprise-owner-db-env",
                rds_ba_pod,
                rds_ns,
                lambda p: p["spec"]["containers"][0]["env"][0]["valueFrom"]["secretKeyRef"].__setitem__("name", "enterprise-owner-db"),
            ),
            (
                "binding-adapter-reads-arbitrary-non-suffix-secret-env",
                rds_ba_pod,
                rds_ns,
                lambda p: p["spec"]["containers"][0]["env"][0]["valueFrom"]["secretKeyRef"].__setitem__("name", "db-mig"),
            ),
            (
                "binding-adapter-reads-catalog-writer-db-env",
                rds_ba_pod,
                rds_ns,
                lambda p: p["spec"]["containers"][0]["env"][0]["valueFrom"]["secretKeyRef"].__setitem__("name", "catalog-writer-db"),
            ),
            (
                "binding-adapter-mounts-owner-db-volume",
                rds_ba_pod,
                rds_ns,
                lambda p: p["spec"]["volumes"][-1]["secret"].__setitem__("secretName", "enterprise-owner-db"),
            ),
            (
                "binding-adapter-mounts-arbitrary-pg-cert-volume",
                rds_ba_pod,
                rds_ns,
                lambda p: p["spec"]["volumes"][-1]["secret"].__setitem__("secretName", "pg-cert"),
            ),
            (
                "binding-adapter-writable-seal-mount",
                rds_ba_pod,
                rds_ns,
                lambda p: p["spec"]["containers"][0]["volumeMounts"][-1].__setitem__("readOnly", False),
            ),
            (
                "binding-adapter-imagePullSecrets-denied",
                rds_ba_pod,
                rds_ns,
                lambda p: p["spec"].__setitem__("imagePullSecrets", [{"name": "enterprise-owner-db"}]),
            ),
            (
                "binding-adapter-ephemeralContainer-secretKeyRef-denied",
                rds_ba_pod,
                rds_ns,
                lambda p: p["spec"].__setitem__(
                    "ephemeralContainers",
                    [{"name": "dbg", "image": "img", "env": [{"name": "X", "valueFrom": {"secretKeyRef": {"name": "enterprise-owner-db", "key": "url"}}}]}],
                ),
            ),
            (
                "binding-adapter-envFrom-secretRef-denied",
                rds_ba_pod,
                rds_ns,
                lambda p: p["spec"]["containers"][0].__setitem__("envFrom", [{"secretRef": {"name": "enterprise-api-db"}}]),
            ),
            (
                "schema-migrate-mounts-assertion-keys-denied",
                rds_mig_pod,
                rds_ns,
                lambda p: p["spec"]["volumes"].append({"name": "ak", "secret": {"secretName": "records-rds-assertion-keys"}}),
            ),
            (
                "schema-migrate-reads-arbitrary-db-mig-denied",
                rds_mig_pod,
                rds_ns,
                lambda p: p["spec"]["containers"][0]["env"][0]["valueFrom"]["secretKeyRef"].__setitem__("name", "db-mig"),
            ),
            (
                "catalog-sync-reads-enterprise-owner-db-env",
                rds_cat_pod,
                rds_ns,
                lambda p: p["spec"]["containers"][0]["env"][0]["valueFrom"]["secretKeyRef"].__setitem__("name", "enterprise-owner-db"),
            ),
            (
                "catalog-sync-mounts-assertion-keys-denied",
                rds_cat_pod,
                rds_ns,
                lambda p: p["spec"]["volumes"].append({"name": "ak", "secret": {"secretName": "records-rds-assertion-keys"}}),
            ),
            (
                "schema-pg-db-reads-api-db-secret-denied",
                spg_db_pod,
                spg_ns,
                lambda p: next(
                    e for e in p["spec"]["containers"][0]["env"] if e["name"] == "POSTGRES_PASSWORD"
                )["valueFrom"]["secretKeyRef"].__setitem__("name", "records-pg-api-db"),
            ),
            (
                "schema-pg-db-mounts-second-ordinal-pvc-denied",
                spg_db_pod,
                spg_ns,
                lambda p: p["spec"]["volumes"][-1]["persistentVolumeClaim"].__setitem__("claimName", "data-schema-pg-db-1"),
            ),
            (
                "external-secrets-sa-pod-denied",
                rds_ba_pod,
                rds_ns,
                lambda p: p["spec"].__setitem__("serviceAccountName", "external-secrets"),
            ),
            (
                "ephemeralContainer-mounts-spiffe-svid-emptyDir-denied",
                rds_ba_pod,
                rds_ns,
                lambda p: p["spec"].__setitem__(
                    "ephemeralContainers",
                    [
                        {
                            "name": "dbg",
                            "image": "registry.nordwerk.example.org/mirror/nexus/schema-pg-adapter:1.0.0@sha256:" + "5" * 64,
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "runAsNonRoot": True,
                                "capabilities": {"drop": ["ALL"]},
                                "seccompProfile": {"type": "RuntimeDefault"},
                            },
                            "volumeMounts": [{"name": "spiffe-svid", "mountPath": "/steal", "readOnly": True}],
                        }
                    ],
                ),
            ),
            (
                "ephemeralContainer-mounts-tls-run-emptyDir-denied",
                spg_db_pod,
                spg_ns,
                lambda p: p["spec"].__setitem__(
                    "ephemeralContainers",
                    [
                        {
                            "name": "dbg",
                            "image": "registry.nordwerk.example.org/mirror/library/postgres:18.0-alpine@sha256:" + "6" * 64,
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "runAsNonRoot": True,
                                "capabilities": {"drop": ["ALL"]},
                                "seccompProfile": {"type": "RuntimeDefault"},
                            },
                            "volumeMounts": [{"name": "tls-run", "mountPath": "/steal", "readOnly": True}],
                        }
                    ],
                ),
            ),
            (
                "schema-pg-db-spoofs-binding-adapter-routing-label-denied",
                spg_db_pod,
                spg_ns,
                lambda p: p["metadata"]["labels"].__setitem__("app.kubernetes.io/name", "binding-adapter"),
            ),
            (
                "schema-migrate-spoofs-binding-adapter-routing-label-denied",
                rds_mig_pod,
                rds_ns,
                lambda p: p["metadata"]["labels"].__setitem__("app.kubernetes.io/name", "binding-adapter"),
            ),
            (
                "binding-adapter-spoofs-wrong-instance-label-denied",
                rds_ba_pod,
                rds_ns,
                lambda p: p["metadata"]["labels"].__setitem__("app.kubernetes.io/instance", "other-adapter"),
            ),
        ):
            with self.subTest(a9_secret_attack=att_label):
                bad_p = copy.deepcopy(base_p)
                mut(bad_p)
                self.assertTrue(
                    POLICIES_MOD.evaluate_admission(
                        policies, bindings, resource="pods", operation="CREATE", obj=bad_p, namespace_obj=target_ns
                    ),
                    f"A9 MUST deny `{att_label}`",
                )

        # Helm fail-closed refusals (including --skip-schema-validation defense in depth, M1/M4/M5/M7/SF1/SF3)
        for helm_label, base_v, mut, expected_err in (
            ("schema-pg-pvc-51Gi", spg_vals, lambda v: v["adapter"]["databaseStorage"].__setitem__("size", "51Gi"), "<= 50Gi"),
            ("schema-pg-pvc-decimal-over-50Gi", spg_vals, lambda v: v["adapter"]["databaseStorage"].__setitem__("size", "50.0000000001Gi"), "<= 50Gi"),
            ("schema-pg-pvc-int64-overflow", spg_vals, lambda v: v["adapter"]["databaseStorage"].__setitem__("size", "99999999999999999999Gi"), "overflows int64"),
            ("schema-pg-pvc-53687091201-bytes", spg_vals, lambda v: v["adapter"]["databaseStorage"].__setitem__("size", "53687091201"), "byte quantity"),
            ("gateway-limits-memory-4Ei-int64-wrap", _gateway_values("nordwerk"), lambda v: v["adapter"]["resources"]["limits"].__setitem__("memory", "4Ei"), "safe int64 ResourceQuota"),
            ("gateway-limits-cpu-19digit-cap", _gateway_values("nordwerk"), lambda v: v["adapter"]["resources"]["limits"].__setitem__("cpu", "9999999999999999999m"), "overflows safe int64"),
            ("gateway-limits-cpu-post-surge-overflow", _gateway_values("nordwerk"), lambda v: v["adapter"]["resources"]["limits"].__setitem__("cpu", "5000000000000000"), "safe int64 ResourceQuota"),
            ("schema-pg-databaseSecret-passwordKey", spg_vals, lambda v: v["adapter"]["databaseSecret"].__setitem__("passwordKey", "pw"), "passwordKey is forbidden"),
            ("schema-pg-databaseSecret-bad-suffix", spg_vals, lambda v: v["adapter"]["databaseSecret"].__setitem__("name", "records-pg-db"), "-api-db"),
            ("schema-pg-migrationSecret-bad-suffix", spg_vals, lambda v: v["adapter"]["migrationSecret"].__setitem__("name", "db-mig"), "-owner-db"),
            ("rds-wildcard-0.0.0.0/0", rds_vals, lambda v: v["adapter"]["rdsTarget"].__setitem__("cidrs", ["0.0.0.0/0"]), "private VPC CIDR"),
            ("rds-wildcard-::/0", rds_vals, lambda v: v["adapter"]["rdsTarget"].__setitem__("cidrs", ["::/0"]), "private VPC CIDR"),
            ("rds-public-split-0.0.0.0/1", rds_vals, lambda v: v["adapter"]["rdsTarget"].__setitem__("cidrs", ["0.0.0.0/1", "128.0.0.0/1"]), "private VPC CIDR"),
            ("rds-public-8.8.8.8/32", rds_vals, lambda v: v["adapter"]["rdsTarget"].__setitem__("cidrs", ["8.8.8.8/32"]), "private VPC CIDR"),
            ("rds-public-ipv6-2001:db8::/32", rds_vals, lambda v: v["adapter"]["rdsTarget"].__setitem__("cidrs", ["2001:db8::/32"]), "private VPC CIDR"),
            ("rds-non-canonical-ipv4-10.42.5.1/16", rds_vals, lambda v: v["adapter"]["rdsTarget"].__setitem__("cidrs", ["10.42.5.1/16"]), "non-zero host bits"),
            ("rds-non-canonical-ipv4-172.16.0.1/12", rds_vals, lambda v: v["adapter"]["rdsTarget"].__setitem__("cidrs", ["172.16.0.1/12"]), "non-zero host bits"),
            ("rds-non-canonical-ipv6-fd12::1/64", rds_vals, lambda v: v["adapter"]["rdsTarget"].__setitem__("cidrs", ["fd12::1/64"]), "non-zero host bits"),
            ("rds-non-canonical-ipv6-fc01::/7", rds_vals, lambda v: v["adapter"]["rdsTarget"].__setitem__("cidrs", ["fc01::/7"]), "non-zero host bits"),
            ("rds-port-5433", rds_vals, lambda v: v["adapter"]["rdsTarget"].__setitem__("port", 5433), "5432"),
            ("rds-hooks-without-migrationSecret", rds_vals, lambda v: v["adapter"].__setitem__("hooks", {"enabled": True}), "migrationSecret is required"),
            (
                "gateway-missing-credentialGateway",
                _gateway_values("nordwerk"),
                lambda v: v["installation"]["core"]["adapters"].pop("credentialGateway"),
                "credentialGateway is required",
            ),
            (
                "gateway-secret-env",
                _gateway_values("nordwerk"),
                lambda v: v["adapter"]["env"].__setitem__("API_SECRET", "leak"),
                "forbidden",
            ),
            (
                "extra-caller-controller-ns",
                spg_vals,
                lambda v: (
                    v["installation"].__setitem__("controller", {"namespace": "ws-ctrl"}),
                    v["adapter"]["extraCallers"][0].__setitem__("namespace", "ws-ctrl"),
                ),
                "forbidden",
            ),
            (
                "declared-omitted-sf1",
                spg_vals,
                lambda v: v["installation"]["core"]["adapters"].pop("declared"),
                "installation.core.adapters.declared is required",
            ),
            (
                "declared-missing-adapter-sf1",
                spg_vals,
                lambda v: v["installation"]["core"]["adapters"].__setitem__("declared", []),
                "not listed in installation.core.adapters.declared",
            ),
            (
                "declared-port-mismatch-sf1",
                spg_vals,
                lambda v: v["installation"]["core"]["adapters"]["declared"][0].__setitem__("port", 9999),
                "must match installation.core.adapters.declared",
            ),
            (
                "declared-kind-mismatch-sf1",
                spg_vals,
                lambda v: v["installation"]["core"]["adapters"]["declared"][0].__setitem__("kind", "gateway"),
                "must match installation.core.adapters.declared",
            ),
        ):
            with self.subTest(helm_refusal=helm_label):
                bad_v = copy.deepcopy(base_v)
                mut(bad_v)
                rc_b, _, err_b = _helm_template(ADAPTER_CHART_DIR, bad_v, extra_args=["--skip-schema-validation"])
                self.assertNotEqual(rc_b, 0, f"charts/adapter MUST fail closed on `{helm_label}`")
                self.assertIn(expected_err, err_b, f"`{helm_label}` failed for unexpected reason: {err_b}")

        # Schema-validated refusal for empty gateway env: {} and omitted declared[] (SF1)
        gw_empty_env = _gateway_values("nordwerk")
        gw_empty_env["adapter"]["env"] = {}
        rc_ee, _, _ = _helm_template(ADAPTER_CHART_DIR, gw_empty_env)
        self.assertNotEqual(rc_ee, 0, "charts/adapter schema MUST reject empty adapter.env: {}")
        spg_no_decl = copy.deepcopy(spg_vals)
        spg_no_decl["installation"]["core"]["adapters"].pop("declared")
        rc_nd, _, _ = _helm_template(ADAPTER_CHART_DIR, spg_no_decl)
        self.assertNotEqual(rc_nd, 0, "charts/adapter schema MUST require installation.core.adapters.declared")

    def test_catalog_bundle_omitted_key_renders_sync_bundles_and_blocks_smuggling(self) -> None:
        """Sealing charts/adapter (#209): omitting catalogBundleConfigMap.key renders single-container
        `sync-bundles /etc/adapter-schema/<schemaKey> /etc/adapter-catalog`, keeping `key`-set
        `catalog-sync` 100% backward-compatible and blocking `binding.json` key smuggling."""
        # 1. Both `schema-pg` and `schema-pg-rds` support directory-mounted `sync-bundles`.
        for kind_label, vals in (
            ("schema-pg", _schema_pg_values("nordwerk")),
            ("schema-pg-rds", _schema_pg_rds_values("suedlicht", hooks_enabled=True)),
        ):
            with self.subTest(kind=kind_label):
                vals["adapter"]["catalogBundleConfigMap"] = {"name": f"{vals['adapter']['name']}-catalog-bundles"}
                rc, docs, err = _helm_template(ADAPTER_CHART_DIR, vals)
                self.assertEqual(rc, 0, f"{kind_label} sync-bundles render failed: {err}")
                kn = {(d["kind"], d["metadata"]["name"]): d for d in docs}
                cat_job = kn[("Job", "catalog-sync")]
                containers = cat_job["spec"]["template"]["spec"]["containers"]
                self.assertEqual(len(containers), 1, "sync-bundles must stay single-container")
                self.assertEqual(
                    containers[0]["args"],
                    ["sync-bundles", "/etc/adapter-schema/schema-bundle.json", "/etc/adapter-catalog"],
                )
                mounts = {m["name"]: m["mountPath"] for m in containers[0]["volumeMounts"]}
                self.assertEqual(mounts["catalog-bundle"], "/etc/adapter-catalog")
                vols = {v["name"]: v for v in cat_job["spec"]["template"]["spec"]["volumes"]}
                self.assertEqual(
                    vols["catalog-bundle"]["configMap"]["name"],
                    f"{vals['adapter']['name']}-catalog-bundles",
                )

        # 2. Invalid explicit `key` (null, empty, path traversal) fails closed even under
        #    `--skip-schema-validation`.
        for bad_label, bad_key in (("null", None), ("empty", ""), ("traversal", "../evil.json")):
            with self.subTest(bad_catalog_key=bad_label):
                bad_v = _schema_pg_values("nordwerk")
                bad_v["adapter"]["catalogBundleConfigMap"] = {
                    "name": "records-pg-catalog-bundles",
                    "key": bad_key,
                }
                rc_b, _, err_b = _helm_template(
                    ADAPTER_CHART_DIR, bad_v, extra_args=["--skip-schema-validation"]
                )
                self.assertNotEqual(rc_b, 0, f"bad catalogBundleConfigMap.key `{bad_label}` must fail closed")

        # 3. `adapters-applicationset.yaml` emits top-level `_pinnedCatalogBundleKey: false` when
        #    `key` is omitted and `true` when set; smuggling `catalogBundleConfigMap.key` via
        #    `binding.json` fails closed even under `--skip-schema-validation`, while legacy
        #    valuesObject omitting `_pinnedCatalogBundleKey` remains backward-compatible.
        spg_sync = _schema_pg_values("nordwerk")
        spg_sync["adapter"]["catalogBundleConfigMap"] = {"name": "records-pg-catalog-bundles"}
        spg_sync["_pinnedCatalogBundleKey"] = False
        rc_ok, _, err_ok = _helm_template(ADAPTER_CHART_DIR, spg_sync)
        self.assertEqual(rc_ok, 0, f"_pinnedCatalogBundleKey=false with omitted key must pass: {err_ok}")

        smug_v = copy.deepcopy(spg_sync)
        smug_v["adapter"]["catalogBundleConfigMap"]["key"] = "smuggled.json"
        rc_smug, _, err_smug = _helm_template(
            ADAPTER_CHART_DIR, smug_v, extra_args=["--skip-schema-validation"]
        )
        self.assertNotEqual(rc_smug, 0, "smuggling catalogBundleConfigMap.key when _pinnedCatalogBundleKey=false must fail")
        self.assertIn("valueFile smuggling forbidden", err_smug)

        # Verify ApplicationSet template emits `_pinnedCatalogBundleKey` for omitted vs explicit key.
        inst_vals = _with_core_adapters("nordwerk")
        inst_vals["installation"]["core"]["adapters"]["declared"] = [
            {"name": "records-pg", "port": 8444, "kind": "schema-pg"}
        ]
        ci_vals = _load_yaml(INSTALLATION_CHART_DIR / "ci" / "default-values.yaml")
        ci_vals["controller"]["image"]["digest"] = TEST_CTRL_DIGEST
        ci_vals["controller"].setdefault("spire", {}).setdefault("helperImage", {})["digest"] = (
            TEST_HELPER_DIGEST
        )
        merged_inst = {**ci_vals, **inst_vals}
        rc_inst, inst_docs, err_inst = _helm_template(INSTALLATION_CHART_DIR, merged_inst)
        self.assertEqual(rc_inst, 0, f"installation chart render failed: {err_inst}")
        app_set = {(d["kind"], d["metadata"]["name"]): d for d in inst_docs}[("ApplicationSet", "workspace-adapters")]
        patch_src = app_set["spec"]["templatePatch"]
        self.assertIn("_pinnedCatalogBundleKey", patch_src)


if __name__ == "__main__":
    unittest.main()
