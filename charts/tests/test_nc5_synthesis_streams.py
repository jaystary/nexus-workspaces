#!/usr/bin/env python3
# Feature: WS-NC-5
"""Offline Helm, JSON Schema, PSA restricted, and ApplicationSet parity tests for NC-5 synthesis & ocr-worker Streams (#166)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
from typing import Any
import unittest

import jsonschema
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = REPO_ROOT / "fixtures" / "nc5-synthesis"
SCHEMAS_DIR = REPO_ROOT / "schemas"
PARITY_TEST_PATH = REPO_ROOT / "charts" / "tests" / "test_applicationset_vcluster_parity.py"
BOUNDARY_TEST_PATH = REPO_ROOT / "charts" / "tests" / "test_boundary.py"
INSTALL_TEST_PATH = REPO_ROOT / "charts" / "tests" / "test_installation_argocd.py"
OCR_VERIFY_PATH = REPO_ROOT / "harness" / "probes" / "zero_egress_ocr" / "verify.py"


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


BOUNDARY = _load_module("nexus_nc5_boundary", BOUNDARY_TEST_PATH)
PARITY = _load_module("nexus_nc5_parity", PARITY_TEST_PATH)
INSTALL = _load_module("nexus_nc5_install", INSTALL_TEST_PATH)
OCR_VERIFY = _load_module("nexus_nc5_ocr_verify", OCR_VERIFY_PATH)


def _load_yaml(path: Path) -> dict[str, Any]:
    parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise AssertionError(f"expected YAML mapping in {path}")
    return parsed


def _validate_schema(schema_name: str, doc: dict[str, Any]) -> None:
    schema = json.loads((SCHEMAS_DIR / schema_name).read_text(encoding="utf-8"))
    jsonschema.validate(instance=doc, schema=schema)


def _collect_backend_ref_names(node: Any) -> set[str]:
    names: set[str] = set()
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "backendRefs" and isinstance(v, list):
                for br in v:
                    if isinstance(br, dict) and isinstance(br.get("name"), str):
                        names.add(br["name"])
            else:
                names.update(_collect_backend_ref_names(v))
    elif isinstance(node, list):
        for item in node:
            names.update(_collect_backend_ref_names(item))
    return names


class Nc5SynthesisStreamsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.inst_path = FIXTURE_DIR / "installation.yaml"
        cls.tomb_path = FIXTURE_DIR / "tombstones.yaml"
        cls.budgets_path = FIXTURE_DIR / "budgets.yaml"
        cls.inst_doc = _load_yaml(cls.inst_path)
        cls.tomb_doc = _load_yaml(cls.tomb_path)
        cls.budgets_doc = _load_yaml(cls.budgets_path)
        cls.stream_paths = {
            name: FIXTURE_DIR / "streams" / f"{name}.yaml"
            for name in ("synth-normal", "synth-vertraulich", "ocr-worker")
        }
        cls.stream_docs = {name: _load_yaml(p) for name, p in cls.stream_paths.items()}

    def test_all_nc5_declarations_pass_unchanged_json_schemas(self) -> None:
        _validate_schema("installation.schema.json", self.inst_doc)
        _validate_schema("tombstones.schema.json", self.tomb_doc)
        _validate_schema("budgets.schema.json", self.budgets_doc)
        for name, doc in self.stream_docs.items():
            with self.subTest(stream=name):
                _validate_schema("stream.schema.json", doc)

    def test_synth_normal_and_synth_vertraulich_kata_and_hosted_model_isolation(self) -> None:
        # 1. synth-normal (dataClass: normal <= hostedModelClearance: normal)
        _, normal_docs = BOUNDARY.render_boundary(
            [self.inst_path, self.stream_paths["synth-normal"]],
            release_name="synth-normal",
        )
        normal_routes = [d for d in normal_docs if d.get("kind") == "HTTPRoute"]
        normal_backends = _collect_backend_ref_names(normal_routes)
        self.assertIn("ew-hosted-models", normal_backends)
        self.assertIn("ew-self-hosted-models", normal_backends)

        normal_nodepools = [d for d in normal_docs if d.get("kind") == "NodePool"]
        self.assertEqual(len(normal_nodepools), 1)
        np_reqs = normal_nodepools[0]["spec"]["template"]["spec"]["requirements"]
        self.assertTrue(
            any(
                r.get("key") == "karpenter.k8s.aws/instance-family" and r.get("values") == ["m7i"]
                for r in np_reqs
            ),
            msg=f"expected sandboxedInstanceFamilies=[m7i] on Kata NodePool, got {np_reqs}",
        )
        self.assertEqual(
            normal_nodepools[0]["spec"]["template"]["spec"]["nodeClassRef"]["name"],
            "ew-ec2-kata",
        )

        # 2. synth-vertraulich (dataClass: vertraulich > hostedModelClearance: normal)
        raw_vert, vert_docs = BOUNDARY.render_boundary(
            [self.inst_path, self.stream_paths["synth-vertraulich"]],
            release_name="synth-vertraulich",
        )
        self.assertNotIn(
            "ew-hosted-models",
            raw_vert,
            msg="synth-vertraulich must never reference hostedBackend anywhere in rendered manifests",
        )
        vert_routes = [d for d in vert_docs if d.get("kind") == "HTTPRoute"]
        vert_backends = _collect_backend_ref_names(vert_routes)
        self.assertIn("ew-self-hosted-models", vert_backends)
        self.assertNotIn("ew-hosted-models", vert_backends)

        # Explicit 403 AgentgatewayPolicy blocking /v1/hosted on BOTH external and internal gateways
        for pol_name in (
            "workspace-synth-vertraulich-hosted-deny",
            "workspace-internal-deny-synth-vertraulich",
        ):
            deny_policies = [
                d
                for d in vert_docs
                if d.get("kind") == "AgentgatewayPolicy"
                and d.get("metadata", {}).get("name") == pol_name
            ]
            self.assertEqual(len(deny_policies), 1, msg=f"expected explicit 403 {pol_name} AgentgatewayPolicy")
            self.assertEqual(deny_policies[0]["spec"]["traffic"]["directResponse"]["status"], 403)

        # 3. Verify vcluster-values enforces runtimeClassName: kata for both synthesis Streams
        for sname in ("synth-normal", "synth-vertraulich"):
            with self.subTest(stream=sname):
                _, vc_vals = BOUNDARY.render_vcluster_values(
                    [self.inst_path, self.stream_paths[sname]],
                    release_name=sname,
                )
                self.assertEqual(
                    vc_vals["sync"]["toHost"]["pods"]["runtimeClassName"],
                    "kata",
                    msg=f"expected runtimeClassName='kata' for {sname}",
                )
                self.assertEqual(
                    vc_vals["sync"]["toHost"]["pods"]["priorityClassName"],
                    "workspace-workload",
                )

    def test_ocr_worker_push_broker_zero_egress_isolation(self) -> None:
        _, docs = BOUNDARY.render_boundary(
            [self.inst_path, self.stream_paths["ocr-worker"]],
            release_name="ocr-worker",
        )
        ns_docs = [d for d in docs if d.get("kind") == "Namespace"]
        self.assertEqual(len(ns_docs), 1)
        self.assertEqual(
            ns_docs[0]["metadata"]["labels"].get("ws.eichenwerk.example.org/isolation-profile"),
            "zero-egress-push-broker",
        )

        # Standard NetworkPolicies: default-deny-all + allow-push-broker-ingress; ZERO workload egress/DNS rules!
        netpols = {d["metadata"]["name"]: d for d in docs if d.get("kind") == "NetworkPolicy"}
        self.assertIn("default-deny-all", netpols)
        self.assertIn("allow-push-broker-ingress", netpols)
        for forbidden_np in (
            "allow-workload-dns",
            "allow-egress-gateway",
            "allow-egress-kernel",
            "allow-egress-telemetry",
            "allow-workload-intra-stream",
        ):
            self.assertNotIn(
                forbidden_np,
                netpols,
                msg=f"zero-egress ocr-worker must not render NetworkPolicy `{forbidden_np}`",
            )

        ingress_np = netpols["allow-push-broker-ingress"]["spec"]
        self.assertEqual(ingress_np["policyTypes"], ["Ingress"])
        self.assertEqual(ingress_np["ingress"][0]["ports"], [{"protocol": "TCP", "port": 8443}])
        peer = ingress_np["ingress"][0]["from"][0]
        self.assertEqual(peer["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"], "adapter-doc-intake")
        self.assertEqual(peer["podSelector"]["matchLabels"], {"app.kubernetes.io/name": "doc-intake"})

        # CiliumNetworkPolicy: egress MUST be empty []
        cnps = {d["metadata"]["name"]: d for d in docs if d.get("kind") == "CiliumNetworkPolicy"}
        self.assertIn("allow-push-broker-isolation", cnps)
        cnp_spec = cnps["allow-push-broker-isolation"]["spec"]
        self.assertEqual(cnp_spec.get("egress"), [], msg="ocr-worker CiliumNetworkPolicy must declare egress: []")

        # SPIFFE allowlist ConfigMap
        cms = {d["metadata"]["name"]: d for d in docs if d.get("kind") == "ConfigMap"}
        self.assertIn("push-broker-authz", cms)
        self.assertEqual(
            json.loads(cms["push-broker-authz"]["data"]["allowed-caller-spiffe-ids.json"]),
            ["spiffe://trust.eichenwerk.example.org/adapter/doc-intake"],
        )
        profile = json.loads(cms["push-broker-authz"]["data"]["profile.json"])
        self.assertIs(profile["zeroEgress"], True)
        self.assertEqual(profile["ingressPort"], 8443)

        # ZERO HTTPRoute / AgentgatewayPolicy (modelTokensPerDay: 0, usesKernel: false)
        self.assertEqual([d for d in docs if d.get("kind") == "HTTPRoute"], [])
        self.assertEqual([d for d in docs if d.get("kind") == "AgentgatewayPolicy"], [])

        # Kata NodePool + runtimeClassName: kata
        _, vc_vals = BOUNDARY.render_vcluster_values(
            [self.inst_path, self.stream_paths["ocr-worker"]],
            release_name="ocr-worker",
        )
        self.assertEqual(vc_vals["sync"]["toHost"]["pods"]["runtimeClassName"], "kata")

    def test_applicationset_and_vcluster_values_strict_parity_for_all_nc5_streams(self) -> None:
        appset = PARITY.render_appset_from_inst_dict(self.inst_doc, release_name="par-nc5")
        schema = json.loads(PARITY.VCLUSTER_VALUES_SCHEMA_PATH.read_text(encoding="utf-8"))
        for sname, sdoc in self.stream_docs.items():
            with self.subTest(stream=sname):
                app = INSTALL.render_generated_application(
                    appset,
                    self.inst_doc,
                    sdoc,
                    f"{sname}.yaml",
                )
                appset_vc = app["spec"]["sources"][0]["helm"]["valuesObject"]
                chart_vc = PARITY.render_vcluster_values_from_dicts(self.inst_doc, sdoc)
                diffs = PARITY.diff_recursive(appset_vc, chart_vc)
                self.assertEqual(
                    diffs,
                    [],
                    msg=f"{sname}: ApplicationSet valuesObject diverged from charts/vcluster-values:\n"
                    + "\n".join(diffs),
                )
                jsonschema.validate(instance=appset_vc, schema=schema)

    def test_ocr_worker_reference_deployment_passes_restricted_pss_and_manifest_audit(self) -> None:
        dep_doc = _load_yaml(FIXTURE_DIR / "workloads" / "ocr-worker-deployment.yaml")
        self.assertEqual(dep_doc["kind"], "Deployment")
        pod_spec = dep_doc["spec"]["template"]["spec"]
        self.assertIs(pod_spec.get("automountServiceAccountToken"), False)

        violations = PARITY.audit_pod_spec_restricted_pss(pod_spec, label="ocr-worker-deployment")
        self.assertEqual(violations, [], msg=f"PSS restricted violations: {violations}")

        containers = pod_spec["containers"]
        self.assertEqual(len(containers), 1)
        c = containers[0]
        self.assertRegex(c["image"], r"@sha256:[0-9a-f]{64}$")
        self.assertIs(c["securityContext"].get("readOnlyRootFilesystem"), True)
        self.assertEqual(c["securityContext"].get("runAsUser"), 65532)
        env_map = {e["name"]: e["value"] for e in c["env"]}
        self.assertEqual(env_map.get("OCR_VERIFY_DIGESTS_ON_BOOT"), "true")
        self.assertEqual(env_map.get("OCR_ZERO_EGRESS"), "true")

        # Verify RollingUpdate strategy (maxSurge: 0) prevents quota deadlock during image/weights
        # rollouts, (replicas + maxSurge) * limits stays strictly below the medium workload quota
        # (leaving Kata overhead.podFixed headroom), and per-pod ephemeral-storage fits within the
        # rendered boundary LimitRange Pod max.
        strategy = dep_doc["spec"]["strategy"]
        self.assertEqual(strategy["type"], "RollingUpdate")
        max_surge = strategy["rollingUpdate"]["maxSurge"]
        self.assertEqual(max_surge, 0)
        self.assertEqual(strategy["rollingUpdate"]["maxUnavailable"], 1)

        replicas = dep_doc["spec"]["replicas"]
        self.assertEqual(replicas, 2)
        peak_pods = replicas + max_surge
        lim_cpu = int(c["resources"]["limits"]["cpu"])
        lim_mem_bytes = BOUNDARY._parse_byte_quantity(c["resources"]["limits"]["memory"])
        lim_eph_bytes = BOUNDARY._parse_byte_quantity(c["resources"]["limits"]["ephemeral-storage"])
        med_quota = self.inst_doc["installation"]["sizes"]["medium"]["workloads"]
        self.assertLess(peak_pods * lim_cpu, int(med_quota["cpu"]))
        self.assertLess(peak_pods * lim_mem_bytes, BOUNDARY._parse_byte_quantity(med_quota["memory"]))

        _, ocr_boundary_docs = BOUNDARY.render_boundary(
            [self.inst_path, self.stream_paths["ocr-worker"]],
            release_name="ocr-worker",
        )
        limit_ranges = [d for d in ocr_boundary_docs if d.get("kind") == "LimitRange"]
        self.assertEqual(len(limit_ranges), 1)
        pod_limits = [
            item for item in limit_ranges[0]["spec"]["limits"] if item.get("type") == "Pod"
        ]
        self.assertEqual(len(pod_limits), 1)
        max_pod_eph = BOUNDARY._parse_byte_quantity(pod_limits[0]["max"]["ephemeral-storage"])
        total_container_eph = sum(
            BOUNDARY._parse_byte_quantity(cnt["resources"]["limits"]["ephemeral-storage"])
            for cnt in containers
        )
        self.assertLessEqual(
            total_container_eph,
            max_pod_eph,
            msg=f"ocr-worker pod ephemeral-storage limit ({total_container_eph}) exceeds LimitRange max ({max_pod_eph})",
        )

        manifest = json.loads(
            (FIXTURE_DIR / "workloads" / "ocr-models-manifest.json").read_text(encoding="utf-8")
        )
        self.assertEqual(OCR_VERIFY.validate_model_manifest(manifest), [])


if __name__ == "__main__":
    unittest.main()
