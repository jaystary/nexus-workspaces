#!/usr/bin/env python3
# Feature: WS-INST-3
"""Offline validation and hygiene tests for the declarative throwaway-host base composition."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "deploy" / "throwaway-host"
CRDS_DIR = CHART_DIR / "crds"
PROVENANCE_FILE = CHART_DIR / "crds-provenance.json"
DEPS_FILE = REPO_ROOT / "deps.txt"
MAKEFILE = REPO_ROOT / "Makefile"

DIGEST_RE = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")
ZERO_DIGEST = "sha256:" + ("0" * 64)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ALLOWED_IPV4_LITERALS = frozenset({"0.0.0.0", "127.0.0.1"})
# Secret material or PEM private keys must never appear in rendered manifests or scripts.
FORBIDDEN_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")


def _parse_deps_images() -> dict[str, str]:
    """Returns mapping of `<name>` -> `<name>:<pin>` for every image / host-service in deps.txt."""
    images: dict[str, str] = {}
    for raw in DEPS_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) != 9:
            continue
        kind, name, pin = parts[0], parts[1], parts[2]
        if kind in {"image", "host-service"}:
            images[name] = f"{name}:{pin}"
    return images


def _load_fixture_names() -> set[str]:
    names: set[str] = {"bau-eu-central-1", "unternehmen", "pilot"}
    fixtures_dir = REPO_ROOT / "fixtures"
    if fixtures_dir.is_dir():
        for nf in fixtures_dir.glob("*/names.txt"):
            for raw in nf.read_text(encoding="utf-8").splitlines():
                line = raw.strip()
                if line and not line.startswith("#"):
                    names.add(line)
    return names


def _parse_k8s_memory_mib(raw: str) -> float:
    s = str(raw).strip()
    if s.endswith("Gi"):
        return float(s[:-2]) * 1024.0
    if s.endswith("Mi"):
        return float(s[:-2])
    if s.endswith("Ki"):
        return float(s[:-2]) / 1024.0
    if s.endswith("G"):
        return float(s[:-1]) * 1000.0
    if s.endswith("M"):
        return float(s[:-1])
    raise ValueError(f"unsupported memory quantity: {raw!r}")


def _parse_k8s_cpu_milli(raw: str) -> float:
    s = str(raw).strip()
    if s.endswith("m"):
        return float(s[:-1])
    return float(s) * 1000.0


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """Strict YAML loader that fails on duplicate mapping keys (matching kubectl --validate=strict)."""


def _construct_unique_mapping(
    loader: yaml.SafeLoader, node: yaml.nodes.MappingNode, deep: bool = False
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


def _extract_pod_spec(doc: dict[str, Any]) -> dict[str, Any]:
    kind = doc.get("kind")
    spec = doc.get("spec") or {}
    if kind == "CronJob":
        return ((spec.get("jobTemplate") or {}).get("spec") or {}).get("template", {}).get("spec", {})
    return (spec.get("template") or {}).get("spec", {})


class ThrowawayBaseCompositionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("helm") is None:
            raise RuntimeError("helm CLI is required for test_throwaway_base")
        proc = subprocess.run(
            ["helm", "template", "throwaway-base", str(CHART_DIR)],
            check=True,
            capture_output=True,
            text=True,
        )
        cls.rendered_text = proc.stdout
        cls.docs: list[dict[str, Any]] = [
            d
            for d in yaml.load_all(cls.rendered_text, Loader=_UniqueKeySafeLoader)
            if isinstance(d, dict)
        ]

    def test_helm_lint_passes(self) -> None:
        proc = subprocess.run(
            ["helm", "lint", str(CHART_DIR)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + "\n" + proc.stderr)

    def test_required_base_resources_present(self) -> None:
        by_kind_name = {
            (doc.get("kind"), (doc.get("metadata") or {}).get("name"))
            for doc in self.docs
        }
        expected = {
            ("StorageClass", "local-path-retain"),
            ("Namespace", "registry-sys"),
            ("Namespace", "db-sys"),
            ("Namespace", "spire-sys"),
            ("Namespace", "git-sys"),
            ("Namespace", "id-sys"),
            ("Namespace", "argocd-sys"),
            ("Namespace", "obs-sys"),
            ("StatefulSet", "oci-registry"),
            ("StatefulSet", "postgres"),
            ("StatefulSet", "spire-server"),
            ("DaemonSet", "spire-agent"),
            ("DaemonSet", "spiffe-csi-driver"),
            ("CSIDriver", "csi.spiffe.io"),
            ("StatefulSet", "forgejo"),
            ("StatefulSet", "keycloak"),
            ("Deployment", "argocd-redis"),
            ("Deployment", "argocd-repo-server"),
            ("StatefulSet", "argocd-application-controller"),
            ("Deployment", "argocd-applicationset-controller"),
            ("Deployment", "argocd-server"),
            ("Deployment", "kube-state-metrics"),
            ("StatefulSet", "prometheus"),
        }
        missing = expected - by_kind_name
        self.assertEqual(missing, set(), f"missing base composition resources: {sorted(missing)}")

        # StorageClass must enforce local-path with Retain reclaimPolicy and WaitForFirstConsumer.
        sc = next(
            d
            for d in self.docs
            if d.get("kind") == "StorageClass" and d["metadata"]["name"] == "local-path-retain"
        )
        self.assertEqual(sc["provisioner"], "rancher.io/local-path")
        self.assertEqual(sc["reclaimPolicy"], "Retain")
        self.assertEqual(sc["volumeBindingMode"], "WaitForFirstConsumer")

        # CSIDriver csi.spiffe.io must enforce Ephemeral mounts without controller attach.
        csi = next(
            d
            for d in self.docs
            if d.get("kind") == "CSIDriver" and d["metadata"]["name"] == "csi.spiffe.io"
        )
        self.assertFalse(csi["spec"]["attachRequired"])
        self.assertTrue(csi["spec"]["podInfoOnMount"])
        self.assertEqual(csi["spec"]["volumeLifecycleModes"], ["Ephemeral"])

        # Argo CD application-controller ClusterRole must include workspace host extensions.
        argo_cr = next(
            d
            for d in self.docs
            if d.get("kind") == "ClusterRole"
            and d["metadata"]["name"] == "throwaway-argocd-application-controller"
        )
        granted = {
            (grp, res)
            for rule in argo_cr["rules"]
            for grp in rule.get("apiGroups", [])
            for res in rule.get("resources", [])
        }
        for req in (
            ("admissionregistration.k8s.io", "validatingadmissionpolicies"),
            ("admissionregistration.k8s.io", "validatingadmissionpolicybindings"),
            ("flowcontrol.apiserver.k8s.io", "flowschemas"),
            ("flowcontrol.apiserver.k8s.io", "prioritylevelconfigurations"),
            ("spire.spiffe.io", "clusterspiffeids"),
            ("gateway.networking.k8s.io", "tlsroutes"),
            ("monitoring.coreos.com", "prometheusrules"),
        ):
            self.assertIn(req, granted, f"Argo CD ClusterRole missing {req}")

    def test_all_images_digest_pinned_and_recorded_in_deps_txt(self) -> None:
        deps_images = _parse_deps_images()
        found_images: list[tuple[str, str]] = []
        for doc in self.docs:
            kind = doc.get("kind")
            if kind not in {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}:
                continue
            name = (doc.get("metadata") or {}).get("name", "<unknown>")
            pod_spec = _extract_pod_spec(doc)
            for container in (pod_spec.get("initContainers") or []) + (
                pod_spec.get("containers") or []
            ):
                img = container.get("image", "")
                found_images.append((f"{kind}/{name}:{container.get('name')}", img))

        self.assertGreaterEqual(len(found_images), 13)
        for loc, img in found_images:
            self.assertRegex(img, DIGEST_RE, f"{loc} image {img!r} is not @sha256: pinned")
            self.assertNotIn(ZERO_DIGEST, img, f"{loc} uses placeholder zero digest")
            repo = img.split("@", 1)[0].rsplit(":", 1)[0]
            self.assertIn(
                repo,
                deps_images,
                f"{loc} image repo {repo!r} missing from deps.txt",
            )
            self.assertEqual(
                img,
                deps_images[repo],
                f"{loc} image {img!r} differs from deps.txt pin {deps_images[repo]!r}",
            )

    def test_pinned_image_helper_rejects_unpinned_tag(self) -> None:
        proc = subprocess.run(
            [
                "helm",
                "template",
                "throwaway-base",
                str(CHART_DIR),
                "--set",
                "images.registry=docker.io/library/registry:3.1.2",
            ],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0, "unpinned image tag must fail closed")

    def test_single_node_lean_resource_budget(self) -> None:
        total_req_mem_mib = 0.0
        total_lim_mem_mib = 0.0
        total_req_cpu_m = 0.0
        for doc in self.docs:
            kind = doc.get("kind")
            if kind not in {"Deployment", "StatefulSet", "DaemonSet"}:
                continue
            name = doc["metadata"]["name"]
            pod_spec = doc["spec"]["template"]["spec"]
            for container in pod_spec.get("containers", []):
                res = container.get("resources") or {}
                reqs = res.get("requests") or {}
                lims = res.get("limits") or {}
                self.assertIn("cpu", reqs, f"{kind}/{name}:{container['name']} missing cpu request")
                self.assertIn(
                    "memory", reqs, f"{kind}/{name}:{container['name']} missing memory request"
                )
                self.assertIn("cpu", lims, f"{kind}/{name}:{container['name']} missing cpu limit")
                self.assertIn(
                    "memory", lims, f"{kind}/{name}:{container['name']} missing memory limit"
                )
                total_req_mem_mib += _parse_k8s_memory_mib(reqs["memory"])
                total_lim_mem_mib += _parse_k8s_memory_mib(lims["memory"])
                total_req_cpu_m += _parse_k8s_cpu_milli(reqs["cpu"])

        # Base composition must stay comfortably inside a 10 vCPU / 24 GiB single-node host,
        # leaving ~18+ GiB for kernel-node, workspace-controller, and vCluster Streams.
        self.assertLessEqual(
            total_req_mem_mib,
            4096.0,
            f"total base memory requests {total_req_mem_mib:.0f} MiB exceed lean 4 GiB request budget",
        )
        self.assertLessEqual(
            total_lim_mem_mib,
            7168.0,
            f"total base memory limits {total_lim_mem_mib:.0f} MiB exceed lean 7 GiB limit budget",
        )
        self.assertLessEqual(
            total_req_cpu_m,
            3000.0,
            f"total base CPU requests {total_req_cpu_m:.0f}m exceed lean 3 vCPU request budget",
        )

    def test_zero_committed_secrets_private_ips_or_fixture_names(self) -> None:
        # Chart templates must never render Secret objects with embedded secret material.
        for doc in self.docs:
            self.assertNotEqual(
                doc.get("kind"),
                "Secret",
                f"rendered Secret {doc.get('metadata', {}).get('name')} must be bootstrapped ephemerally, not committed",
            )

        fixture_names = _load_fixture_names()
        name_re = re.compile(
            r"(?<![a-z0-9])(?:"
            + "|".join(re.escape(n) for n in sorted(fixture_names, key=lambda s: (-len(s), s)))
            + r")(?![a-z0-9])",
            re.IGNORECASE,
        )

        # Scan every authored file under deploy/throwaway-host (excluding upstream CRDs).
        authored_files = [
            p
            for p in CHART_DIR.rglob("*")
            if p.is_file() and CRDS_DIR not in p.parents
        ]
        self.assertGreater(len(authored_files), 5)
        for path in authored_files:
            text = path.read_text(encoding="utf-8")
            rel = path.relative_to(REPO_ROOT).as_posix()
            self.assertIsNone(
                FORBIDDEN_KEY_RE.search(text),
                f"private key literal found in {rel}",
            )
            bad_ips = [
                ip for ip in IPV4_RE.findall(text) if ip not in ALLOWED_IPV4_LITERALS
            ]
            self.assertEqual(
                bad_ips,
                [],
                f"hardcoded IPv4 address(es) {bad_ips} found in {rel}",
            )
            match = name_re.search(text)
            self.assertIsNone(
                match,
                f"fixture name {match.group(0) if match else ''} leaked into {rel}",
            )

    def test_pinned_crd_provenance_checksums_match(self) -> None:
        prov = json.loads(PROVENANCE_FILE.read_text(encoding="utf-8"))
        crds_meta: dict[str, dict[str, Any]] = prov["crds"]
        disk_crds = sorted(p.name for p in CRDS_DIR.glob("*.yaml"))
        self.assertEqual(sorted(crds_meta.keys()), disk_crds)

        expected_crd_names = {
            "clusterspiffeids.spire.spiffe.io",
            "applications.argoproj.io",
            "applicationsets.argoproj.io",
            "appprojects.argoproj.io",
            "tlsroutes.gateway.networking.k8s.io",
            "prometheusrules.monitoring.coreos.com",
        }
        seen_crd_names: set[str] = set()
        for fname, meta in crds_meta.items():
            raw = (CRDS_DIR / fname).read_bytes()
            actual_sha = "sha256:" + hashlib.sha256(raw).hexdigest()
            self.assertEqual(actual_sha, meta["sha256"], f"CRD checksum mismatch for {fname}")
            doc = yaml.safe_load(raw.decode("utf-8"))
            self.assertEqual(doc.get("kind"), "CustomResourceDefinition")
            seen_crd_names.add(doc["metadata"]["name"])

        self.assertTrue(
            expected_crd_names.issubset(seen_crd_names),
            f"missing required CRDs: {sorted(expected_crd_names - seen_crd_names)}",
        )

    def test_keycloak_service_account_for_kubernetes_idp(self) -> None:
        keycloak_sas = [
            d
            for d in self.docs
            if d.get("kind") == "ServiceAccount"
            and (d.get("metadata") or {}).get("name") == "keycloak"
        ]
        self.assertEqual(len(keycloak_sas), 1, "expected exactly one ServiceAccount/keycloak")
        sa_meta = keycloak_sas[0].get("metadata") or {}
        self.assertEqual(sa_meta.get("namespace"), "id-sys")
        sa_labels = sa_meta.get("labels") or {}
        self.assertEqual(sa_labels.get("app.kubernetes.io/part-of"), "throwaway-host-base")
        self.assertEqual(sa_labels.get("app.kubernetes.io/name"), "keycloak")

        # Dedicated keycloak ServiceAccount must hold zero RoleBindings or ClusterRoleBindings
        # (including indirect User/Group grants) beyond public OIDC discovery/JWKS access.
        keycloak_bindings: list[str] = []
        for doc in self.docs:
            kind = doc.get("kind")
            if kind not in {"RoleBinding", "ClusterRoleBinding"}:
                continue
            meta = doc.get("metadata") or {}
            binding_ns = meta.get("namespace")
            binding_ref = f"{kind}/{meta.get('name', '<unknown>')}"
            for subj in doc.get("subjects") or []:
                subj_kind = subj.get("kind")
                subj_name = subj.get("name")
                subj_ns = subj.get("namespace") or binding_ns
                if subj_kind == "ServiceAccount" and subj_name == "keycloak" and subj_ns in {None, "id-sys"}:
                    keycloak_bindings.append(binding_ref)
                elif subj_kind == "User" and subj_name == "system:serviceaccount:id-sys:keycloak":
                    keycloak_bindings.append(binding_ref)
                elif subj_kind == "Group" and subj_name in {
                    "system:serviceaccounts:id-sys",
                    "system:serviceaccounts",
                    "system:authenticated",
                }:
                    keycloak_bindings.append(binding_ref)
        self.assertEqual(
            keycloak_bindings,
            [],
            f"ServiceAccount/keycloak must not have RBAC bindings: {keycloak_bindings}",
        )

        keycloak_sts = [
            d
            for d in self.docs
            if d.get("kind") == "StatefulSet"
            and (d.get("metadata") or {}).get("name") == "keycloak"
        ]
        self.assertEqual(len(keycloak_sts), 1, "expected exactly one StatefulSet/keycloak")
        self.assertEqual((keycloak_sts[0].get("metadata") or {}).get("namespace"), "id-sys")
        pod_spec = _extract_pod_spec(keycloak_sts[0])
        self.assertEqual(pod_spec.get("serviceAccountName"), "keycloak")
        self.assertIs(pod_spec.get("automountServiceAccountToken"), True)

    def test_argocd_respects_rbac_and_grants_minimal_cluster_cache_reads(self) -> None:
        argo_cms = [
            d
            for d in self.docs
            if d.get("kind") == "ConfigMap"
            and (d.get("metadata") or {}).get("name") == "argocd-cm"
        ]
        self.assertEqual(len(argo_cms), 1, "expected exactly one ConfigMap/argocd-cm")
        cm_meta = argo_cms[0].get("metadata") or {}
        self.assertEqual(cm_meta.get("namespace"), "argocd-sys")
        self.assertEqual((cm_meta.get("labels") or {}).get("app.kubernetes.io/part-of"), "argocd")
        cm_data = argo_cms[0].get("data") or {}
        self.assertEqual(
            cm_data.get("resource.respectRBAC"),
            "normal",
            "ConfigMap/argocd-cm must set resource.respectRBAC='normal' so least-privilege RBAC does not stall cluster cache sync",
        )

        argo_crs = [
            d
            for d in self.docs
            if d.get("kind") == "ClusterRole"
            and (d.get("metadata") or {}).get("name") == "throwaway-argocd-application-controller"
        ]
        self.assertEqual(
            len(argo_crs),
            1,
            "expected exactly one ClusterRole/throwaway-argocd-application-controller",
        )
        rules = argo_crs[0].get("rules") or []
        self.assertGreater(len(rules), 0)

        verbs_by_resource: dict[tuple[str, str], set[str]] = {}
        for rule in rules:
            api_groups = rule.get("apiGroups") or []
            resources = rule.get("resources") or []
            verbs = set(rule.get("verbs") or [])
            for grp in api_groups:
                self.assertNotIn(
                    "*",
                    grp,
                    f"Argo CD ClusterRole must not grant wildcard apiGroup {grp!r}: {rule}",
                )
            for res in resources:
                self.assertNotIn(
                    "*",
                    res,
                    f"Argo CD ClusterRole must not grant wildcard resource {res!r}: {rule}",
                )
            self.assertFalse(
                rule.get("resourceNames"),
                f"Argo CD ClusterRole must not restrict cluster-wide rules with resourceNames: {rule}",
            )
            self.assertFalse(
                rule.get("nonResourceURLs"),
                f"Argo CD ClusterRole must not grant nonResourceURLs: {rule}",
            )
            for grp in api_groups:
                for res in resources:
                    verbs_by_resource.setdefault((grp, res), set()).update(verbs)

        # Verify exclusive RBAC binding wiring for ServiceAccount/argocd-application-controller.
        argo_crbs = [
            d
            for d in self.docs
            if d.get("kind") == "ClusterRoleBinding"
            and (d.get("metadata") or {}).get("name") == "throwaway-argocd-application-controller"
        ]
        self.assertEqual(
            len(argo_crbs),
            1,
            "expected exactly one ClusterRoleBinding/throwaway-argocd-application-controller",
        )
        self.assertEqual(
            argo_crbs[0].get("roleRef"),
            {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "throwaway-argocd-application-controller",
            },
        )
        self.assertEqual(
            argo_crbs[0].get("subjects"),
            [
                {
                    "kind": "ServiceAccount",
                    "name": "argocd-application-controller",
                    "namespace": "argocd-sys",
                }
            ],
        )

        extra_bindings: list[str] = []
        for doc in self.docs:
            kind = doc.get("kind")
            if kind not in {"RoleBinding", "ClusterRoleBinding"}:
                continue
            meta = doc.get("metadata") or {}
            name = meta.get("name", "<unknown>")
            if kind == "ClusterRoleBinding" and name == "throwaway-argocd-application-controller":
                continue
            binding_ns = meta.get("namespace")
            binding_ref = f"{kind}/{name}"
            for subj in doc.get("subjects") or []:
                subj_kind = subj.get("kind")
                subj_name = subj.get("name")
                subj_ns = subj.get("namespace") or binding_ns
                if (
                    subj_kind == "ServiceAccount"
                    and subj_name == "argocd-application-controller"
                    and subj_ns in {None, "argocd-sys"}
                ):
                    extra_bindings.append(binding_ref)
                elif (
                    subj_kind == "User"
                    and subj_name
                    == "system:serviceaccount:argocd-sys:argocd-application-controller"
                ):
                    extra_bindings.append(binding_ref)
                elif subj_kind == "Group" and subj_name in {
                    "system:serviceaccounts:argocd-sys",
                    "system:serviceaccounts",
                    "system:authenticated",
                }:
                    extra_bindings.append(binding_ref)
        self.assertEqual(
            extra_bindings,
            [],
            f"unexpected secondary RBAC bindings for argocd-application-controller: {extra_bindings}",
        )

        # Verify workload wiring and config-checksum rollout annotations on controller & server.
        argo_ctrl = next(
            d
            for d in self.docs
            if d.get("kind") == "StatefulSet"
            and (d.get("metadata") or {}).get("name") == "argocd-application-controller"
        )
        self.assertEqual((argo_ctrl.get("metadata") or {}).get("namespace"), "argocd-sys")
        self.assertEqual(
            _extract_pod_spec(argo_ctrl).get("serviceAccountName"),
            "argocd-application-controller",
        )
        ctrl_annotations = (
            ((argo_ctrl.get("spec") or {}).get("template") or {}).get("metadata") or {}
        ).get("annotations") or {}
        ctrl_checksum = ctrl_annotations.get("checksum/config", "")
        self.assertRegex(
            ctrl_checksum,
            r"^[0-9a-f]{64}$",
            "StatefulSet/argocd-application-controller must annotate a sha256 checksum/config for helm upgrade rollouts",
        )

        argo_srv = next(
            d
            for d in self.docs
            if d.get("kind") == "Deployment"
            and (d.get("metadata") or {}).get("name") == "argocd-server"
        )
        srv_annotations = (
            ((argo_srv.get("spec") or {}).get("template") or {}).get("metadata") or {}
        ).get("annotations") or {}
        self.assertEqual(
            srv_annotations.get("checksum/config"),
            ctrl_checksum,
            "Deployment/argocd-server checksum/config must match StatefulSet/argocd-application-controller",
        )

        # Discovery, resource-tree, and health-check reads must be strictly read-only.
        expected_readonly = (
            ("", "endpoints"),
            ("", "nodes"),
            ("", "persistentvolumes"),
            ("apps", "controllerrevisions"),
            ("discovery.k8s.io", "endpointslices"),
            ("events.k8s.io", "events"),
            ("storage.k8s.io", "storageclasses"),
            ("snapshot.storage.k8s.io", "volumesnapshotclasses"),
            ("snapshot.storage.k8s.io", "volumesnapshotcontents"),
            ("apiextensions.k8s.io", "customresourcedefinitions"),
            ("gateway.networking.k8s.io", "gatewayclasses"),
            ("node.k8s.io", "runtimeclasses"),
        )
        for key in expected_readonly:
            self.assertIn(key, verbs_by_resource, f"Argo CD ClusterRole missing discovery read {key}")
            self.assertEqual(
                verbs_by_resource[key],
                {"get", "list", "watch"},
                f"Argo CD ClusterRole discovery resource {key} must be strictly read-only, got {sorted(verbs_by_resource[key])}",
            )

        # Workspace, snapshot, CNI, and gateway sync resources must remain writable.
        expected_managed = (
            ("batch", "jobs"),
            ("batch", "cronjobs"),
            ("cilium.io", "ciliumnetworkpolicies"),
            ("gateway.networking.k8s.io", "tlsroutes"),
            ("gateway.networking.k8s.io", "gateways"),
            ("gateway.networking.k8s.io", "httproutes"),
            ("agentgateway.dev", "agentgatewaypolicies"),
            ("snapshot.storage.k8s.io", "volumesnapshots"),
        )
        for key in expected_managed:
            self.assertIn(key, verbs_by_resource, f"Argo CD ClusterRole missing managed resource {key}")
            self.assertEqual(
                verbs_by_resource[key],
                {"*"},
                f"Argo CD ClusterRole managed resource {key} must grant write sync verbs, got {sorted(verbs_by_resource[key])}",
            )

    def test_makefile_declares_throwaway_base_targets(self) -> None:
        text = MAKEFILE.read_text(encoding="utf-8")
        self.assertIn("throwaway-base-up:", text)
        self.assertIn("throwaway-base-down:", text)
        self.assertIn("deploy/throwaway-host/scripts/up.sh", text)
        self.assertIn("deploy/throwaway-host/scripts/down.sh", text)

    def test_forgejo_enables_native_authorized_integration_for_identity_ns(self) -> None:
        fg = next(
            d
            for d in self.docs
            if d.get("kind") == "StatefulSet" and d["metadata"]["name"] == "forgejo"
        )
        envs = {
            e["name"]: e.get("value")
            for e in fg["spec"]["template"]["spec"]["containers"][0]["env"]
        }
        self.assertEqual(envs.get("SSL_CERT_FILE"), "/etc/git-ca/ca.pem")
        self.assertEqual(envs.get("FORGEJO__authorized_integration__ALLOW_LOCALNETWORKS"), "false")
        self.assertEqual(
            envs.get("FORGEJO__authorized_integration__ALLOWED_DOMAINS"),
            "keycloak.id-sys.svc.cluster.local,keycloak.id-sys.svc",
        )
        for bad_domains in (
            " ",
            "*.svc",
            "keycloak.id-sys.svc,",
            ",keycloak.id-sys.svc",
            "keycloak.id-sys.svc extra",
            ".".join(["a" * 63] * 4),
        ):
            with self.subTest(bad_domains=bad_domains):
                with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as vf:
                    vf.write(f"forgejo:\n  authorizedIntegrationAllowedDomains: {json.dumps(bad_domains)}\n")
                    vf_path = vf.name
                try:
                    proc = subprocess.run(
                        ["helm", "template", "throwaway-base", str(CHART_DIR), "-f", vf_path],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                finally:
                    Path(vf_path).unlink(missing_ok=True)
                self.assertNotEqual(proc.returncode, 0, msg=f"expected helm fail-closed for {bad_domains!r}")


if __name__ == "__main__":
    unittest.main()
