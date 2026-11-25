#!/usr/bin/env python3
# Feature: WS-INST-4, WS-ENT-1
"""Offline validation, schema compliance, Helm rendering, and hygiene tests for throwaway core/controller."""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import py_compile
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Any
import unittest
import urllib.parse

from jsonschema import Draft202012Validator
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPLOY_DIR = REPO_ROOT / "deploy" / "throwaway-host"
SCRIPTS_DIR = DEPLOY_DIR / "scripts"
SCHEMAS_DIR = REPO_ROOT / "schemas"
CHARTS_DIR = REPO_ROOT / "charts"
DEPS_FILE = REPO_ROOT / "deps.txt"
MAKEFILE = REPO_ROOT / "Makefile"
KERNEL_PIN_FILE = REPO_ROOT / "fixtures" / "kernel-contract" / "kernel-pin.json"

# Exact `definitions.image` regex from `nexus_v2` `kernel/deploy/values.schema.json` (digest-only, no tag).
KERNEL_SCHEMA_IMAGE_RE = re.compile(
    r"^[a-z0-9]([-a-z0-9._]*[a-z0-9])?(:[0-9]+)?(/[a-z0-9]([-a-z0-9._]*[a-z0-9])?)*@sha256:[0-9a-f]{64}$"
)
KERNEL_SCHEMA_FACTORY_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
KERNEL_SCHEMA_ENDPOINT_RE = re.compile(r"^[a-z0-9]([-a-z0-9.]*[a-z0-9])?:[0-9]{1,5}$")
KERNEL_SCHEMA_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$")
HOME_PATH_RE = re.compile(r"(?:/Users/|/home/)[A-Za-z0-9._-]+")
ZERO_DIGEST = "sha256:" + ("0" * 64)
TEST_CTRL_DIGEST = "sha256:" + ("1" * 64)


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """Strict YAML loader that fails on duplicate mapping keys."""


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


def _load_yaml(path: Path) -> Any:
    return yaml.load(path.read_text(encoding="utf-8"), Loader=_UniqueKeySafeLoader)


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _parse_deps_pins() -> dict[str, str]:
    pins: dict[str, str] = {}
    for raw in DEPS_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) != 9:
            continue
        kind, name, pin = parts[0], parts[1], parts[2]
        if kind in {"image", "host-service"}:
            pins[name] = pin
    return pins


def _origin(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlsplit(url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return parsed.scheme, (parsed.hostname or ""), port


def _validate_kernel_values_constraints(kv: dict[str, Any]) -> list[str]:
    """Validates key nexus_v2 kernel/deploy/values.schema.json constraints; returns error list."""
    errs: list[str] = []
    svid = (kv.get("secrets") or {}).get("svid", "")
    helper = (kv.get("spire") or {}).get("helper", "")
    if bool(svid) == bool(helper):
        errs.append("oneOf violated: exactly one of secrets.svid or spire.helper must be non-empty")
    if helper and not KERNEL_SCHEMA_IMAGE_RE.match(helper):
        errs.append(f"spire.helper must be digest-only image ref: {helper!r}")
    issuer = (kv.get("installation") or {}).get("issuer", "")
    ek_url = (kv.get("edgeKeys") or {}).get("url", "")
    if not issuer.startswith("https://") or not ek_url.startswith("https://") or _origin(issuer) != _origin(ek_url):
        errs.append("edgeKeys.url must match installation.issuer exact HTTPS origin")
    egress = kv.get("egress") or {}
    for req_group in ("database", "dns", "issuer", "keyService"):
        if not egress.get(req_group):
            errs.append(f"egress.{req_group} must contain at least one rule")
    return errs


def _load_oci_push_module() -> Any:
    oci_push_path = SCRIPTS_DIR / "oci-push.py"
    prev_no_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location("throwaway_oci_push", oci_push_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.dont_write_bytecode = prev_no_bytecode


class _FakeRegistryClient:
    """In-memory stand-in matching RegistryClient's push_blob / push_manifest interface."""

    def __init__(self) -> None:
        self.blobs: dict[str, bytes] = {}
        self.manifests: dict[tuple[str, str], tuple[str, bytes]] = {}

    def push_blob(self, repo: str, expected_digest: str, data: bytes) -> str:
        actual = "sha256:" + hashlib.sha256(data).hexdigest()
        if actual != expected_digest:
            raise RuntimeError(f"blob digest mismatch: {actual} != {expected_digest}")
        self.blobs[expected_digest] = data
        return "uploaded"

    def push_manifest(self, repo: str, reference: str, media_type: str, raw_bytes: bytes) -> str:
        digest = "sha256:" + hashlib.sha256(raw_bytes).hexdigest()
        self.manifests[(repo, reference)] = (media_type, raw_bytes)
        return digest


def _write_synthetic_oci_tar(path: Path, *, corrupt_manifest: bool = False) -> str:
    layer1 = b"fake-distroless-base-layer"
    layer2 = b"fake-app-layer"
    l1_dig = "sha256:" + hashlib.sha256(layer1).hexdigest()
    l2_dig = "sha256:" + hashlib.sha256(layer2).hexdigest()
    cfg = {
        "architecture": "amd64",
        "os": "linux",
        "config": {"User": "65532:65532", "Env": ["PATH=/bin"]},
        "rootfs": {"type": "layers", "diff_ids": [l1_dig, l2_dig]},
        "history": [
            {"created": "1970-01-01T00:00:00Z", "created_by": "base"},
            {"created": "1970-01-01T00:00:00Z", "created_by": "app"},
        ],
    }
    cfg_bytes = json.dumps(cfg, separators=(",", ":"), sort_keys=True).encode("utf-8")
    cfg_dig = "sha256:" + hashlib.sha256(cfg_bytes).hexdigest()
    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": cfg_dig,
            "size": len(cfg_bytes),
        },
        "layers": [
            {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": l1_dig, "size": len(layer1)},
            {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": l2_dig, "size": len(layer2)},
        ],
    }
    man_bytes = json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode("utf-8")
    man_dig = "sha256:" + hashlib.sha256(man_bytes).hexdigest()
    stored_man_bytes = (man_bytes + b" ") if corrupt_manifest else man_bytes
    idx = {
        "schemaVersion": 2,
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": man_dig,
                "size": len(man_bytes),
            }
        ],
    }
    idx_bytes = json.dumps(idx, separators=(",", ":"), sort_keys=True).encode("utf-8")

    with tarfile.open(path, "w") as tf:
        for name, payload in (
            ("index.json", idx_bytes),
            (f"blobs/sha256/{man_dig.split(':', 1)[1]}", stored_man_bytes),
            (f"blobs/sha256/{cfg_dig.split(':', 1)[1]}", cfg_bytes),
            (f"blobs/sha256/{l1_dig.split(':', 1)[1]}", layer1),
            (f"blobs/sha256/{l2_dig.split(':', 1)[1]}", layer2),
        ):
            ti = tarfile.TarInfo(name)
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
    return man_dig


class ThrowawayCoreAndControllerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("helm") is None:
            raise RuntimeError("helm CLI is required for test_throwaway_core")
        cls.kernel_vals = _load_yaml(DEPLOY_DIR / "kernel-values.yaml")
        cls.inst_doc = _load_yaml(DEPLOY_DIR / "installation-kernel.yaml")
        cls.ctrl_vals = _load_yaml(DEPLOY_DIR / "controller-values.yaml")
        cls.stream_kern = _load_yaml(DEPLOY_DIR / "stream-kernel.yaml")
        cls.stream_stand = _load_yaml(DEPLOY_DIR / "stream-standalone.yaml")
        cls.deps_pins = _parse_deps_pins()
        cls.kernel_pin = json.loads(KERNEL_PIN_FILE.read_text(encoding="utf-8"))

    def test_kernel_values_satisfies_nexus_v2_schema_and_contract(self) -> None:
        kv = self.kernel_vals
        allowed_top = {
            "installation",
            "forge",
            "streams",
            "signer",
            "declarations",
            "image",
            "imagePullPolicy",
            "input",
            "replicas",
            "port",
            "resources",
            "shutdown",
            "migration",
            "secrets",
            "spire",
            "objectStore",
            "edgeKeys",
            "telemetry",
            "callers",
            "egress",
        }
        required_top = {
            "installation",
            "forge",
            "streams",
            "signer",
            "declarations",
            "image",
            "migration",
            "secrets",
            "spire",
            "edgeKeys",
            "callers",
            "egress",
        }
        self.assertTrue(required_top.issubset(kv.keys()))
        self.assertTrue(set(kv.keys()).issubset(allowed_top))

        # Image and spire.helper must match kernel/deploy/values.schema.json digest-only regex.
        self.assertRegex(kv["image"], KERNEL_SCHEMA_IMAGE_RE)
        self.assertNotIn(ZERO_DIGEST, kv["image"])
        expected_kernel_digest = self.kernel_pin["binaries"]["image_manifest_digest"]
        self.assertEqual(
            kv["image"].split("@", 1)[1],
            expected_kernel_digest,
            "kernel-values.yaml image digest must match fixtures/kernel-contract/kernel-pin.json",
        )

        # Exclusive SVID mode: spire.helper enabled and secrets.svid empty.
        self.assertEqual(kv["secrets"]["svid"], "")
        self.assertRegex(kv["spire"]["helper"], KERNEL_SCHEMA_IMAGE_RE)
        expected_helper_digest = self.deps_pins["ghcr.io/spiffe/spiffe-helper"].split("@", 1)[1]
        self.assertEqual(kv["spire"]["helper"].split("@", 1)[1], expected_helper_digest)
        self.assertEqual(kv["spire"]["driver"], "csi.spiffe.io")
        self.assertEqual(kv["spire"]["socket"], "spire-agent.sock")

        # Distinct DB credentials + mandatory CA Secret for TLS verify-full.
        self.assertNotEqual(kv["secrets"]["database"], kv["secrets"]["migration"])
        self.assertRegex(kv["secrets"]["database"], KERNEL_SCHEMA_NAME_RE)
        self.assertRegex(kv["secrets"]["migration"], KERNEL_SCHEMA_NAME_RE)
        self.assertRegex(kv["secrets"]["databaseCa"], KERNEL_SCHEMA_NAME_RE)
        self.assertEqual(kv["migration"]["role"], "kern_node")

        # Installation identity, factory, and canonical usageKinds.
        inst = kv["installation"]
        self.assertRegex(inst["trustDomain"], KERNEL_SCHEMA_NAME_RE)
        self.assertRegex(inst["factory"], KERNEL_SCHEMA_FACTORY_RE)
        self.assertNotIn(".", inst["factory"])
        self.assertNotEqual(inst["controller"], inst["kernel"])
        self.assertFalse(inst["controller"].startswith("stream/"))
        self.assertFalse(inst["kernel"].startswith("stream/"))
        self.assertEqual(
            inst["usageKinds"],
            {
                "host-cpu": "mcpu-s",
                "host-memory": "mib-s",
                "host-storage": "gib-h",
                "host-node": "node-s",
            },
        )

        # edgeKeys.url must stay on the exact HTTPS origin of installation.issuer.
        self.assertTrue(inst["issuer"].startswith("https://"))
        self.assertTrue(kv["edgeKeys"]["url"].startswith("https://"))
        self.assertEqual(_origin(inst["issuer"]), _origin(kv["edgeKeys"]["url"]))
        self.assertRegex(kv["edgeKeys"]["roots"], KERNEL_SCHEMA_NAME_RE)
        self.assertGreaterEqual(kv["edgeKeys"]["everyMs"], 1)

        # Signer & forge endpoints + canonical SHA-256 declaration digests.
        self.assertRegex(kv["signer"]["endpoint"], KERNEL_SCHEMA_ENDPOINT_RE)
        self.assertRegex(kv["forge"]["endpoint"], KERNEL_SCHEMA_ENDPOINT_RE)
        self.assertEqual(
            kv["declarations"]["gate"]["digest"],
            _canonical_sha256(kv["declarations"]["gate"]["rules"]),
            "declarations.gate.digest must equal canonical SHA-256 of declarations.gate.rules",
        )
        gate_classes = kv["declarations"]["gate"]["rules"]["classes"]
        self.assertEqual(gate_classes.get("enterprise/*"), 3)
        self.assertEqual(gate_classes.get("kernel/enterprise.generated.yaml"), 2)
        self.assertEqual(gate_classes.get("adapters/*/adapter.yaml"), 3)
        self.assertEqual(gate_classes.get("adapters/*/binding.json"), 2)
        self.assertEqual(gate_classes.get("adapters/*/keys.json"), 2)
        self.assertEqual(
            kv["declarations"]["keys"]["digest"],
            _canonical_sha256(kv["declarations"]["keys"]["list"]),
            "declarations.keys.digest must equal canonical SHA-256 of declarations.keys.list",
        )

        # Required egress peer groups and post-DNAT Forgejo port coverage (3000 + 443).
        egress = kv["egress"]
        for req_group in ("database", "dns", "issuer", "keyService", "forge"):
            self.assertGreaterEqual(len(egress[req_group]), 1, f"egress.{req_group} must be non-empty")
        forge_ports = {p["port"] for rule in egress["forge"] for p in rule["ports"]}
        self.assertTrue({3000, 443}.issubset(forge_ports))

        # Callers allow both workspace-controller and synced workload pods in kernel-integrated Streams.
        caller_labels = [
            ((c.get("namespaceSelector") or {}).get("matchLabels") or {}) for c in kv["callers"]
        ]
        self.assertIn({"kubernetes.io/metadata.name": "ws-ctrl"}, caller_labels)
        self.assertIn({"ws.throwaway.example.invalid/uses-kernel": "true"}, caller_labels)
        stream_caller = next(
            c
            for c in kv["callers"]
            if ((c.get("namespaceSelector") or {}).get("matchLabels") or {}).get(
                "ws.throwaway.example.invalid/uses-kernel"
            )
            == "true"
        )
        self.assertEqual(
            (stream_caller.get("podSelector") or {}).get("matchExpressions"),
            [{"key": "vcluster.loft.sh/managed-by", "operator": "Exists"}],
        )

        # Positive constraint check + planted-fault negative checks on values.schema.json rules.
        self.assertEqual(_validate_kernel_values_constraints(kv), [])

        bad_oneof = copy.deepcopy(kv)
        bad_oneof["secrets"]["svid"] = "duplicate-svid-secret"
        self.assertTrue(
            any("oneOf" in e for e in _validate_kernel_values_constraints(bad_oneof))
        )

        bad_origin = copy.deepcopy(kv)
        bad_origin["edgeKeys"]["url"] = "https://other.id-sys.svc.cluster.local:8443/certs"
        self.assertTrue(
            any("origin" in e for e in _validate_kernel_values_constraints(bad_origin))
        )

        bad_egress = copy.deepcopy(kv)
        bad_egress["egress"]["database"] = []
        self.assertTrue(
            any("egress.database" in e for e in _validate_kernel_values_constraints(bad_egress))
        )

    def test_installation_and_stream_declarations_match_schemas_and_core(self) -> None:
        inst_schema = json.loads((SCHEMAS_DIR / "installation.schema.json").read_text(encoding="utf-8"))
        stream_schema = json.loads((SCHEMAS_DIR / "stream.schema.json").read_text(encoding="utf-8"))
        Draft202012Validator(inst_schema).validate(self.inst_doc)
        Draft202012Validator(stream_schema).validate(self.stream_kern)
        Draft202012Validator(stream_schema).validate(self.stream_stand)

        self.assertTrue(self.stream_kern["stream"]["usesKernel"])
        self.assertFalse(self.stream_stand["stream"]["usesKernel"])

        # Cross-file alignment between kernel-values.yaml, installation-kernel.yaml, controller-values.yaml.
        kv_inst = self.kernel_vals["installation"]
        ws_inst = self.inst_doc["installation"]
        ws_core = ws_inst["core"]
        self.assertEqual(ws_inst["factory"], kv_inst["factory"])
        self.assertEqual(ws_inst["identity"]["issuer"], kv_inst["issuer"])
        self.assertEqual(ws_core["trustDomain"], kv_inst["trustDomain"])
        self.assertEqual(ws_core["kernelAudience"], kv_inst["audience"])
        self.assertEqual(
            ws_core["kernelSpiffeId"],
            f"spiffe://{kv_inst['trustDomain']}/{kv_inst['kernel']}",
        )
        self.assertEqual(
            ws_core["controllerSpiffeId"],
            f"spiffe://{kv_inst['trustDomain']}/{kv_inst['controller']}",
        )
        ws_usage = {v["name"]: v["unit"] for v in ws_core["usageKinds"].values()}
        self.assertEqual(ws_usage, kv_inst["usageKinds"])

        # W1 (SPEC.md §8.5): exact {name, port} set parity between throwaway kernel-values.yaml
        # egress.adapters (sole throwaway-host writer) and installation-kernel.yaml core.adapters.declared.
        def _extract_kernel_egress_adapters(
            egress_rules: list[dict[str, Any]], label_prefix: str, inst_name: str
        ) -> set[tuple[str, int]]:
            extracted: set[tuple[str, int]] = set()
            for rule in egress_rules:
                peers = rule.get("to") or []
                ports = rule.get("ports") or []
                if len(peers) != 1 or len(ports) != 1:
                    raise AssertionError(
                        f"egress.adapters rule must declare exactly one peer and one TCP port: {rule!r}"
                    )
                peer = peers[0]
                ns_labels = (peer.get("namespaceSelector") or {}).get("matchLabels") or {}
                pod_labels = (peer.get("podSelector") or {}).get("matchLabels") or {}
                port_entry = ports[0]
                if port_entry.get("protocol", "TCP") != "TCP":
                    raise AssertionError(f"egress.adapters port must be TCP: {port_entry!r}")
                port = port_entry.get("port")
                adapter_name = ns_labels.get(f"{label_prefix}/adapter")
                expected_ns = f"adapter-{adapter_name}" if adapter_name else ""
                if (
                    not adapter_name
                    or ns_labels.get("kubernetes.io/metadata.name") != expected_ns
                    or ns_labels.get(f"{label_prefix}/installation") != inst_name
                    or pod_labels.get("app.kubernetes.io/name") != "binding-adapter"
                    or pod_labels.get("app.kubernetes.io/instance") != adapter_name
                    or pod_labels.get(f"{label_prefix}/adapter") != adapter_name
                    or not isinstance(port, int)
                    or not (1024 <= port <= 65535)
                ):
                    raise AssertionError(
                        f"egress.adapters rule does not match W1 canonical selector/port contract: {rule!r}"
                    )
                pair = (adapter_name, port)
                if pair in extracted:
                    raise AssertionError(f"duplicate egress.adapters entry: {pair!r}")
                extracted.add(pair)
            return extracted

        def _extract_declared_adapters(core_cfg: dict[str, Any]) -> set[tuple[str, int]]:
            adapters_cfg = core_cfg.get("adapters")
            if not adapters_cfg:
                return set()
            return {(d["name"], d["port"]) for d in adapters_cfg.get("declared") or []}

        label_prefix = ws_inst["labelPrefix"]
        inst_name = ws_inst["name"]
        kernel_adapters = _extract_kernel_egress_adapters(
            self.kernel_vals["egress"].get("adapters") or [], label_prefix, inst_name
        )
        declared_adapters = _extract_declared_adapters(ws_core)
        self.assertEqual(
            kernel_adapters,
            declared_adapters,
            "deploy/throwaway-host/kernel-values.yaml egress.adapters must match installation-kernel.yaml core.adapters.declared",
        )

        # Positive synthetic W1 adapter pair + planted-fault mismatch must fail parity check.
        synthetic_egress = [
            {
                "to": [
                    {
                        "namespaceSelector": {
                            "matchLabels": {
                                "kubernetes.io/metadata.name": "adapter-sample-pg",
                                f"{label_prefix}/installation": inst_name,
                                f"{label_prefix}/adapter": "sample-pg",
                            }
                        },
                        "podSelector": {
                            "matchLabels": {
                                "app.kubernetes.io/name": "binding-adapter",
                                "app.kubernetes.io/instance": "sample-pg",
                                f"{label_prefix}/adapter": "sample-pg",
                            }
                        },
                    }
                ],
                "ports": [{"port": 9443, "protocol": "TCP"}],
            }
        ]
        self.assertEqual(
            _extract_kernel_egress_adapters(synthetic_egress, label_prefix, inst_name),
            {("sample-pg", 9443)},
        )
        self.assertNotEqual(
            _extract_kernel_egress_adapters(synthetic_egress, label_prefix, inst_name),
            declared_adapters,
            "planted egress.adapters entry without matching core.adapters.declared must be detected",
        )

        # W31: every ring image authority must match installation.registry.url authority.
        reg_authority = urllib.parse.urlsplit(ws_inst["registry"]["url"]).netloc
        for ring_id, ring in ws_inst["rings"].items():
            for img_key, img_ref in ring["images"].items():
                self.assertTrue(
                    img_ref.startswith(f"{reg_authority}/"),
                    f"ring {ring_id} image {img_key} ({img_ref}) must mirror under {reg_authority} (W31)",
                )

        helper_pin = self.deps_pins["ghcr.io/spiffe/spiffe-helper"]
        helper_tag, helper_digest = helper_pin.split("@", 1)
        ctrl_helper = self.ctrl_vals["controller"]["spire"]["helperImage"]
        self.assertEqual(ctrl_helper["tag"], helper_tag)
        self.assertEqual(ctrl_helper["digest"], helper_digest)

    def test_charts_installation_and_boundary_render_cleanly_for_throwaway_files(self) -> None:
        proc = subprocess.run(
            [
                "helm",
                "template",
                "throwaway-inst",
                str(CHARTS_DIR / "installation"),
                "-f",
                str(DEPLOY_DIR / "installation-kernel.yaml"),
                "-f",
                str(DEPLOY_DIR / "controller-values.yaml"),
                "--set",
                f"controller.image.digest={TEST_CTRL_DIGEST}",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        inst_docs = [
            d
            for d in yaml.load_all(proc.stdout, Loader=_UniqueKeySafeLoader)
            if isinstance(d, dict)
        ]
        by_kind_name = {
            (d.get("kind"), (d.get("metadata") or {}).get("name")): d for d in inst_docs
        }
        ctrl_deploy = by_kind_name[("Deployment", "workspace-controller")]
        self.assertEqual(ctrl_deploy["spec"]["replicas"], 2)
        self.assertIn(("ClusterSPIFFEID", "workspace-controller"), by_kind_name)
        self.assertIn(("ValidatingAdmissionPolicy", "workspace-admission-a5-task-label"), by_kind_name)
        self.assertIn(
            ("ValidatingAdmissionPolicy", "workspace-admission-delivery-secrets"), by_kind_name
        )
        prom_rule = by_kind_name[("PrometheusRule", "workspace-host-ceiling-alerts")]
        self.assertEqual(prom_rule["metadata"]["namespace"], "obs-sys")

        # Render charts/boundary + charts/vcluster-values for both Kernel-Integrated and Standalone Streams.
        for stream_file, expected_uses_kernel in (
            ("stream-kernel.yaml", "true"),
            ("stream-standalone.yaml", "false"),
        ):
            b_proc = subprocess.run(
                [
                    "helm",
                    "template",
                    "throwaway-stream",
                    str(CHARTS_DIR / "boundary"),
                    "-f",
                    str(DEPLOY_DIR / "installation-kernel.yaml"),
                    "-f",
                    str(DEPLOY_DIR / stream_file),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            b_docs = [
                d
                for d in yaml.load_all(b_proc.stdout, Loader=_UniqueKeySafeLoader)
                if isinstance(d, dict)
            ]
            ns_doc = next(d for d in b_docs if d.get("kind") == "Namespace")
            labels = ns_doc["metadata"]["labels"]
            self.assertEqual(labels["ws.throwaway.example.invalid/installation"], "throwaway-host")
            self.assertEqual(labels["ws.throwaway.example.invalid/uses-kernel"], expected_uses_kernel)

            spiffe_ids = [d for d in b_docs if d.get("kind") == "ClusterSPIFFEID"]
            stream_name = "kern01" if expected_uses_kernel == "true" else "stand01"
            self.assertEqual(len(spiffe_ids), 1)
            self.assertEqual(
                spiffe_ids[0]["spec"]["spiffeIDTemplate"],
                f"spiffe://throwaway.example.invalid/stream/{stream_name}",
            )

            netpols = [d for d in b_docs if d.get("kind") == "NetworkPolicy"]
            has_kernel_egress = any(
                (peer.get("namespaceSelector") or {}).get("matchLabels", {}).get(
                    "kubernetes.io/metadata.name"
                )
                == "ws-core"
                and (peer.get("podSelector") or {}).get("matchLabels", {}).get(
                    "app.kubernetes.io/name"
                )
                == "nexus-kernel"
                for np in netpols
                for rule in (np.get("spec") or {}).get("egress") or []
                for peer in rule.get("to") or []
            )
            if expected_uses_kernel == "true":
                self.assertTrue(
                    has_kernel_egress,
                    "usesKernel: true must permit NetworkPolicy egress to ws-core nexus-kernel pods",
                )
            else:
                self.assertFalse(
                    has_kernel_egress,
                    "usesKernel: false must not grant NetworkPolicy egress to ws-core nexus-kernel pods",
                )

            vc_proc = subprocess.run(
                [
                    "helm",
                    "template",
                    "throwaway-vc",
                    str(CHARTS_DIR / "vcluster-values"),
                    "-f",
                    str(DEPLOY_DIR / "installation-kernel.yaml"),
                    "-f",
                    str(DEPLOY_DIR / stream_file),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertEqual(vc_proc.returncode, 0)

    def test_scripts_syntax_oci_helper_and_makefile_targets(self) -> None:
        for script in ("core-up.sh", "core-down.sh"):
            proc = subprocess.run(
                ["bash", "-n", str(SCRIPTS_DIR / script)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)

        oci_push_path = SCRIPTS_DIR / "oci-push.py"
        with tempfile.TemporaryDirectory() as td:
            py_compile.compile(
                str(oci_push_path),
                cfile=str(Path(td) / "oci_push.pyc"),
                doraise=True,
            )

        # Verify core-up.sh registry proxy image matches deps.txt pin.
        up_text = (SCRIPTS_DIR / "core-up.sh").read_text(encoding="utf-8")
        expected_reg_img = "docker.io/library/registry:" + self.deps_pins["docker.io/library/registry"]
        self.assertIn(expected_reg_img, up_text)

        # Verify oci-push.py deterministic layer builder, push-archive, and package-binary fail-closed paths.
        mod = _load_oci_push_module()
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            sample = td_path / "dummy-bin"
            sample.write_bytes(b"deterministic-payload")
            layer_a = mod._build_binary_layer(sample, "/usr/local/bin/dummy-bin")
            layer_b = mod._build_binary_layer(sample, "/usr/local/bin/dummy-bin")
            self.assertEqual(layer_a, layer_b, "OCI binary layer build must be deterministic")

            # RegistryClient.push_blob fails closed on digest mismatch before touching network.
            dummy_ca = td_path / "ca.pem"
            dummy_ca.write_text("", encoding="utf-8")
            fake_rc = mod.RegistryClient.__new__(mod.RegistryClient)
            with self.assertRaisesRegex(RuntimeError, "blob digest mismatch"):
                fake_rc.push_blob("nexus/test", ZERO_DIGEST, b"payload")

            # cmd_push_archive succeeds on valid archive and rejects tampered manifest digest.
            good_tar = td_path / "good.tar"
            good_digest = _write_synthetic_oci_tar(good_tar, corrupt_manifest=False)
            fake_client = _FakeRegistryClient()
            mod.cmd_push_archive(
                fake_client,
                argparse.Namespace(
                    archive=good_tar,
                    repo="nexus/kernel-node",
                    tag="test",
                    expected_digest=good_digest,
                ),
            )
            self.assertIn(("nexus/kernel-node", "test"), fake_client.manifests)

            bad_tar = td_path / "bad.tar"
            _write_synthetic_oci_tar(bad_tar, corrupt_manifest=True)
            with self.assertRaisesRegex(RuntimeError, "archive manifest digest mismatch"):
                mod.cmd_push_archive(
                    _FakeRegistryClient(),
                    argparse.Namespace(
                        archive=bad_tar,
                        repo="nexus/kernel-node",
                        tag="test",
                        expected_digest="",
                    ),
                )

            # cmd_package_binary succeeds and fails closed on binary SHA-256 mismatch.
            pkg_client = _FakeRegistryClient()
            good_sha = hashlib.sha256(sample.read_bytes()).hexdigest()
            mod.cmd_package_binary(
                pkg_client,
                argparse.Namespace(
                    base_archive=good_tar,
                    binary=sample,
                    dest="/usr/local/bin/dummy-bin",
                    repo="nexus/dummy",
                    tag="0.1.0",
                    cmd=["serve"],
                    arch="amd64",
                    expected_bin_sha256=good_sha,
                ),
            )
            self.assertIn(("nexus/dummy", "0.1.0"), pkg_client.manifests)

            with self.assertRaisesRegex(RuntimeError, "binary SHA-256 mismatch"):
                mod.cmd_package_binary(
                    _FakeRegistryClient(),
                    argparse.Namespace(
                        base_archive=good_tar,
                        binary=sample,
                        dest="/usr/local/bin/dummy-bin",
                        repo="nexus/dummy",
                        tag="0.1.0",
                        cmd=[],
                        arch="amd64",
                        expected_bin_sha256="0" * 64,
                    ),
                )

        # Verify zero developer home paths in all WS-INST-4 throwaway artifacts and docs.
        for path in (
            DEPLOY_DIR / "kernel-values.yaml",
            DEPLOY_DIR / "installation-kernel.yaml",
            DEPLOY_DIR / "controller-values.yaml",
            DEPLOY_DIR / "stream-kernel.yaml",
            DEPLOY_DIR / "stream-standalone.yaml",
            SCRIPTS_DIR / "core-up.sh",
            SCRIPTS_DIR / "core-down.sh",
            SCRIPTS_DIR / "oci-push.py",
            REPO_ROOT / "docs" / "walkthrough.md",
            MAKEFILE,
        ):
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(
                HOME_PATH_RE.search(text),
                f"developer home path leaked into {path.relative_to(REPO_ROOT)}",
            )

        mk = MAKEFILE.read_text(encoding="utf-8")
        self.assertIn("throwaway-core-up:", mk)
        self.assertIn("throwaway-core-down:", mk)
        self.assertIn("deploy/throwaway-host/scripts/core-up.sh", mk)
        self.assertIn("deploy/throwaway-host/scripts/core-down.sh", mk)

    def test_oci_push_handles_multi_arch_oci_image_index(self) -> None:
        mod = _load_oci_push_module()

        def _build_platform_manifest(arch: str, payload_bytes: bytes) -> tuple[str, bytes, list[tuple[str, bytes]]]:
            layer_dig = "sha256:" + hashlib.sha256(payload_bytes).hexdigest()
            cfg_bytes = json.dumps(
                {"architecture": arch, "os": "linux", "rootfs": {"type": "layers", "diff_ids": [layer_dig]}},
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
            cfg_dig = "sha256:" + hashlib.sha256(cfg_bytes).hexdigest()
            man = {
                "schemaVersion": 2,
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg_dig, "size": len(cfg_bytes)},
                "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layer_dig, "size": len(payload_bytes)}],
            }
            man_bytes = json.dumps(man, separators=(",", ":"), sort_keys=True).encode("utf-8")
            man_dig = "sha256:" + hashlib.sha256(man_bytes).hexdigest()
            return man_dig, man_bytes, [(cfg_dig, cfg_bytes), (layer_dig, payload_bytes), (man_dig, man_bytes)]

        amd_dig, amd_bytes, amd_blobs = _build_platform_manifest("amd64", b"amd64-kernel-layer")
        arm_dig, arm_bytes, arm_blobs = _build_platform_manifest("arm64", b"arm64-kernel-layer")
        img_index = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": amd_dig,
                    "size": len(amd_bytes),
                    "platform": {"architecture": "amd64", "os": "linux"},
                },
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": arm_dig,
                    "size": len(arm_bytes),
                    "platform": {"architecture": "arm64", "os": "linux"},
                },
            ],
        }
        img_idx_bytes = json.dumps(img_index, separators=(",", ":"), sort_keys=True).encode("utf-8")
        img_idx_dig = "sha256:" + hashlib.sha256(img_idx_bytes).hexdigest()
        top_idx_bytes = json.dumps(
            {
                "schemaVersion": 2,
                "manifests": [
                    {
                        "mediaType": "application/vnd.oci.image.index.v1+json",
                        "digest": img_idx_dig,
                        "size": len(img_idx_bytes),
                    }
                ],
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")

        class _MultiArchFakeRegistry:
            def __init__(self) -> None:
                self.blobs: dict[tuple[str, str], bytes] = {}
                self.manifests: dict[tuple[str, str], tuple[str, bytes]] = {}

            def push_blob(self, repo: str, digest: str, data: bytes) -> None:
                self.blobs[(repo, digest)] = data

            def push_manifest(self, repo: str, ref: str, media_type: str, data: bytes) -> str:
                self.manifests[(repo, ref)] = (media_type, data)
                return "sha256:" + hashlib.sha256(data).hexdigest()

        with tempfile.TemporaryDirectory() as td:
            tar_path = Path(td) / "kernel-multiarch.tar"
            with tarfile.open(tar_path, "w") as tf:
                entries: list[tuple[str, bytes]] = [
                    ("index.json", top_idx_bytes),
                    (f"blobs/sha256/{img_idx_dig.split(':', 1)[1]}", img_idx_bytes),
                ]
                for dig, raw in (*amd_blobs, *arm_blobs):
                    entries.append((f"blobs/sha256/{dig.split(':', 1)[1]}", raw))
                for name, raw in entries:
                    ti = tarfile.TarInfo(name)
                    ti.size = len(raw)
                    tf.addfile(ti, io.BytesIO(raw))

            fake_rc = _MultiArchFakeRegistry()
            mod.cmd_push_archive(
                fake_rc,
                argparse.Namespace(
                    archive=tar_path,
                    repo="nexus/kernel-node",
                    tag="c39c41cb",
                    expected_digest=img_idx_dig,
                ),
            )
            self.assertIn(("nexus/kernel-node", amd_dig), fake_rc.manifests)
            self.assertIn(("nexus/kernel-node", arm_dig), fake_rc.manifests)
            self.assertIn(("nexus/kernel-node", "c39c41cb"), fake_rc.manifests)
            top_mt, top_raw = fake_rc.manifests[("nexus/kernel-node", "c39c41cb")]
            self.assertEqual(top_mt, "application/vnd.oci.image.index.v1+json")
            self.assertEqual("sha256:" + hashlib.sha256(top_raw).hexdigest(), img_idx_dig)

            # Wrong expected_digest fails closed.
            with self.assertRaisesRegex(RuntimeError, "does not match expected"):
                mod.cmd_push_archive(
                    _MultiArchFakeRegistry(),
                    argparse.Namespace(
                        archive=tar_path,
                        repo="nexus/kernel-node",
                        tag="c39c41cb",
                        expected_digest="sha256:" + "0" * 64,
                    ),
                )


if __name__ == "__main__":
    unittest.main()
