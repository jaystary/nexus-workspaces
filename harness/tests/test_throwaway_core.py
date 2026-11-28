#!/usr/bin/env python3
# Feature: WS-INST-4, WS-ENT-1, WS-ENT-2
"""Offline validation, schema compliance, Helm rendering, and hygiene tests for throwaway core/controller."""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import io
import json
import os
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

from jsonschema import Draft7Validator, Draft202012Validator
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPLOY_DIR = REPO_ROOT / "deploy" / "throwaway-host"
SCRIPTS_DIR = DEPLOY_DIR / "scripts"
SNAPSHOTS_SCRIPTS_DIR = REPO_ROOT / "deploy" / "throwaway-snapshots" / "scripts"
GATEWAY_SCRIPTS_DIR = REPO_ROOT / "deploy" / "throwaway-gateway" / "scripts"
SCHEMAS_DIR = REPO_ROOT / "schemas"
CHARTS_DIR = REPO_ROOT / "charts"
ARGOCD_APP_SCHEMA = CHARTS_DIR / "tests" / "schemas" / "argocd-application-v1alpha1.openapi.json"
DEPS_FILE = REPO_ROOT / "deps.txt"
MAKEFILE = REPO_ROOT / "Makefile"
KERNEL_PIN_FILE = REPO_ROOT / "fixtures" / "kernel-contract" / "kernel-pin.json"
KERNEL_VALUES_SCHEMA_FILE = REPO_ROOT / "fixtures" / "kernel-contract" / "kernel-values.schema.json"

# Exact `definitions.image` regex from `nexus_v2` `kernel/deploy/values.schema.json` (digest-only, no tag).
KERNEL_SCHEMA_IMAGE_RE = re.compile(
    r"^[a-z0-9]([-a-z0-9._]*[a-z0-9])?(:[0-9]+)?(/[a-z0-9]([-a-z0-9._]*[a-z0-9])?)*@sha256:[0-9a-f]{64}$"
)
KERNEL_SCHEMA_FACTORY_RE = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
KERNEL_SCHEMA_ENDPOINT_RE = re.compile(r"^[a-z0-9]([-a-z0-9.]*[a-z0-9])?:[0-9]{1,5}$")
KERNEL_SCHEMA_NAME_RE = re.compile(r"^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$")
HOME_PATH_RE = re.compile(r"(?:/Users/|/home/)[A-Za-z0-9._-]+")
ZERO_DIGEST = "sha256:" + ("0" * 64)
PLACEHOLDER_BOUNDARY_DIGEST = "sha256:" + ("0" * 63) + "1"
TEST_CTRL_DIGEST = "sha256:" + ("1" * 64)
TEST_CHART_DIGEST = "sha256:" + ("2" * 64)
TEST_ADAPTER_CHART_DIGEST = "sha256:" + ("3" * 64)
TEST_BOUNDARY_CHART_DIGEST = "sha256:" + ("4" * 64)
TEST_VCLUSTER_CHART_DIGEST = "sha256:" + ("5" * 64)
TEST_VCLUSTER_RING1_CHART_DIGEST = "sha256:" + ("6" * 64)
TEST_PUB_HEX = "ab" * 32

# Minimal Layer-0 defaults supplied by `nexus_v2@84a131fe` `kernel/deploy/values.yaml` for keys
# deliberately omitted from Layer-2 `deploy/throwaway-host/kernel-values.yaml`.
KERNEL_CHART_LAYER0_DEFAULTS: dict[str, Any] = {
    "streams": {"reads": []},
    "declarations": {
        "authority": {"capabilities": [], "rows": []},
        "calls": [],
    },
    "installationCalls": [],
}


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


def _helm_coalesce_tables(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    """Emulates Helm `coalesceTables`: recursive map merge, verbatim list replacement, overlay wins."""
    merged = copy.deepcopy(base)
    for key, val in overlay.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _helm_coalesce_tables(merged[key], val)
        else:
            merged[key] = copy.deepcopy(val)
    return merged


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


def _load_script_module(name: str, path: Path) -> Any:
    prev_no_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.dont_write_bytecode = prev_no_bytecode


def _load_oci_push_module() -> Any:
    return _load_script_module("throwaway_oci_push", SCRIPTS_DIR / "oci-push.py")


def _load_render_core_module() -> Any:
    return _load_script_module("throwaway_render_core", SCRIPTS_DIR / "render-core.py")


def _load_configure_forgejo_module() -> Any:
    return _load_script_module("throwaway_configure_forgejo", SCRIPTS_DIR / "configure-forgejo-repo.py")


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


def _write_synthetic_helm_chart_tgz(
    path: Path,
    *,
    include_chart_yaml: bool = True,
    chart_name: str = "nexus-kernel",
    mtime: int = 1700000000,
) -> None:
    with tarfile.open(path, "w:gz") as tf:
        if include_chart_yaml:
            chart_yaml = (
                "apiVersion: v2\n"
                f"name: {chart_name}\n"
                "version: 0.1.0\n"
                "description: synthetic kernel chart\n"
            ).encode("utf-8")
            ti = tarfile.TarInfo(f"{chart_name}/Chart.yaml")
            ti.size = len(chart_yaml)
            ti.mtime = mtime
            tf.addfile(ti, io.BytesIO(chart_yaml))
        vals = b"replicas: 2\n"
        ti_v = tarfile.TarInfo(f"{chart_name}/values.yaml")
        ti_v.size = len(vals)
        ti_v.mtime = mtime
        tf.addfile(ti_v, io.BytesIO(vals))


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
        cls.kernel_values_schema = json.loads(
            KERNEL_VALUES_SCHEMA_FILE.read_text(encoding="utf-8")
        )
        cls.kernel_values_validator = Draft7Validator(cls.kernel_values_schema)
        cls.argocd_app_validator = Draft7Validator(
            json.loads(ARGOCD_APP_SCHEMA.read_text(encoding="utf-8"))
        )

    def test_kernel_values_satisfies_nexus_v2_schema_and_contract(self) -> None:
        kv = self.kernel_vals
        # Vendored values.schema.json checksum matches kernel-pin.json (`4e0317d5`, chart `0.2.12`).
        schema_sha = hashlib.sha256(KERNEL_VALUES_SCHEMA_FILE.read_bytes()).hexdigest()
        self.assertEqual(
            schema_sha,
            self.kernel_pin["chart"]["values_schema_sha256"],
            "fixtures/kernel-contract/kernel-values.schema.json SHA-256 drifted from kernel-pin.json",
        )
        self.assertEqual(self.kernel_pin["short_commit"], "4e0317d5")
        self.assertEqual(
            self.kernel_pin["commit"], "4e0317d54b25ed3db56f7dfbdfe918d3bb7e5358"
        )
        self.assertEqual(self.kernel_pin["chart"]["version"], "0.2.12")

        # Layer-2 `kernel-values.yaml` omits Layer-1 enterprise keys (`streams`,
        # `declarations.authority`, `declarations.calls`) so Argo CD valuesObject never
        # clobbers `$declaration/kernel/enterprise.generated.yaml` (W2 / SPEC.md §8.4).
        allowed_top = {
            "installation",
            "forge",
            "signer",
            "declarations",
            "installationCalls",
            "image",
            "imagePullPolicy",
            "input",
            "replicas",
            "port",
            "resources",
            "nodeSelector",
            "tolerations",
            "affinity",
            "topologySpreadConstraints",
            "shutdown",
            "serviceAccount",
            "migration",
            "secrets",
            "spire",
            "objectStore",
            "edgeKeys",
            "telemetry",
            "modules",
            "callers",
            "egress",
        }
        required_top = {
            "installation",
            "forge",
            "signer",
            "declarations",
            "installationCalls",
            "image",
            "imagePullPolicy",
            "input",
            "nodeSelector",
            "tolerations",
            "affinity",
            "topologySpreadConstraints",
            "shutdown",
            "serviceAccount",
            "migration",
            "secrets",
            "spire",
            "edgeKeys",
            "modules",
            "callers",
            "egress",
        }
        self.assertTrue(required_top.issubset(kv.keys()))
        self.assertTrue(set(kv.keys()).issubset(allowed_top))
        self.assertNotIn("streams", kv, "Layer-2 kernel-values.yaml must omit Layer-1 streams")
        self.assertNotIn(
            "authority",
            kv["declarations"],
            "Layer-2 kernel-values.yaml must omit Layer-1 declarations.authority",
        )
        self.assertNotIn(
            "calls",
            kv["declarations"],
            "Layer-2 kernel-values.yaml must omit Layer-1 declarations.calls",
        )
        self.assertNotIn(
            "svid",
            kv["declarations"],
            "chart renders declarations.svid itself (nexus_v2@84a131fe)",
        )

        # Defence-in-depth pins (W2 / SPEC.md §8.4, #162 U24).
        self.assertEqual(kv["input"], "")
        self.assertEqual(kv["imagePullPolicy"], "IfNotPresent")
        self.assertEqual(kv["serviceAccount"], "nexus-kernel")
        self.assertEqual(
            kv["forge"]["oidc"],
            {"clientId": "nexus-kernel", "scope": "", "tokenEndpoint": ""},
        )
        self.assertEqual(kv["secrets"]["forgeToken"], "")
        self.assertEqual(kv["nodeSelector"], {})
        self.assertEqual(kv["tolerations"], [])
        self.assertEqual(kv["affinity"], {})
        self.assertEqual(kv["topologySpreadConstraints"], [])
        self.assertIs(kv["edgeKeys"]["otherOrigin"], False)
        self.assertEqual(kv["secrets"]["viewsKey"], "")
        self.assertEqual(kv["modules"], {"configMaps": []})
        self.assertIn("preStopSeconds", kv["shutdown"])
        self.assertIn("drainMs", kv["shutdown"])

        # Validate effective values (Layer-0 chart defaults + Layer-2 kernel-values.yaml)
        # directly against the vendored `nexus_v2@84a131fe` `values.schema.json`.
        effective = _helm_coalesce_tables(KERNEL_CHART_LAYER0_DEFAULTS, kv)
        schema_errors = list(self.kernel_values_validator.iter_errors(effective))
        self.assertEqual(
            schema_errors,
            [],
            "merged kernel-values.yaml failed nexus_v2@84a131fe values.schema.json: "
            + "; ".join(e.message for e in schema_errors),
        )

        # Image and spire.helper must match kernel/deploy/values.schema.json digest-only regex.
        self.assertRegex(kv["image"], KERNEL_SCHEMA_IMAGE_RE)
        self.assertNotIn(ZERO_DIGEST, kv["image"])
        expected_kernel_digest = self.kernel_pin["binaries"]["image_manifest_digest"]
        self.assertEqual(
            expected_kernel_digest,
            "sha256:04773737f7f70aa6cbd54da178e6d78bace98c937ec6991e77b6ab28094989cb",
        )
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
                "tokens": "token",
            },
        )

        # edgeKeys.url must stay on the exact HTTPS origin of installation.issuer.
        self.assertTrue(inst["issuer"].startswith("https://"))
        self.assertTrue(kv["edgeKeys"]["url"].startswith("https://"))
        self.assertEqual(_origin(inst["issuer"]), _origin(kv["edgeKeys"]["url"]))
        self.assertRegex(kv["edgeKeys"]["roots"], KERNEL_SCHEMA_NAME_RE)
        self.assertGreaterEqual(kv["edgeKeys"]["everyMs"], 1)

        # Signer & forge endpoints + `forge.declarations` + `declarations.publish`.
        self.assertRegex(kv["signer"]["endpoint"], KERNEL_SCHEMA_ENDPOINT_RE)
        self.assertRegex(kv["forge"]["endpoint"], KERNEL_SCHEMA_ENDPOINT_RE)
        self.assertEqual(kv["forge"]["declarations"], "throwaway/declarations")
        self.assertIn(kv["forge"]["declarations"], kv["forge"]["repositories"])

        pub = kv["declarations"]["publish"]
        self.assertEqual(pub["chain"], "authority/blobs")
        self.assertEqual(pub["task"], "betrieb/authority")
        self.assertGreaterEqual(pub["max"], 1)
        self.assertLessEqual(pub["max"], 786423)

        # Canonical SHA-256 declaration digests + D21/W2/W1 gate classes and authority rule.
        self.assertEqual(
            kv["declarations"]["gate"]["digest"],
            _canonical_sha256(kv["declarations"]["gate"]["rules"]),
            "declarations.gate.digest must equal canonical SHA-256 of declarations.gate.rules",
        )
        gate_classes = kv["declarations"]["gate"]["rules"]["classes"]
        self.assertEqual(gate_classes.get("installation.yaml"), 3)
        self.assertEqual(gate_classes.get("tombstones.yaml"), 3)
        self.assertEqual(gate_classes.get("budgets.yaml"), 3)
        self.assertEqual(gate_classes.get("enterprise/*"), 3)
        self.assertEqual(gate_classes.get("kernel/enterprise.generated.yaml"), 2)
        self.assertEqual(gate_classes.get("adapters/*/adapter.yaml"), 3)
        self.assertEqual(gate_classes.get("adapters/*/binding.json"), 2)
        self.assertEqual(gate_classes.get("adapters/*/keys.json"), 2)
        self.assertEqual(gate_classes.get("schedulers/*/scheduler.yaml"), 3)
        rule_by_name = {r["name"]: r for r in kv["declarations"]["gate"]["rules"]["rules"]}
        self.assertIn("code-peer-approvals", rule_by_name)
        # Issue #119: a grant (the first delivery onto the empty bootstrap) passes with two
        # non-author approvals; a principle violation never passes.
        self.assertEqual(
            rule_by_name.get("authority-grant-four-eyes"),
            {
                "gilt": 'art == "authority"',
                "meldung": "a principle violation never passes; a change that grants rows requires at least two non-author approvals",
                "name": "authority-grant-four-eyes",
                "regel": "evidenz.befugnis.principle == 0 && (evidenz.befugnis.grant == 0 || evidenz.code.approved >= 2)",
            },
        )
        self.assertNotIn("authority-no-grant", rule_by_name)
        self.assertEqual(
            kv["declarations"]["gate"]["rules"]["required"]["authority"], ["authority-grant-four-eyes"]
        )
        gate_names = kv["declarations"]["gate"]["rules"]["names"]
        for fact in ("evidenz.befugnis.grant", "evidenz.befugnis.principle", "evidenz.code.approved"):
            self.assertEqual(gate_names.get(fact), "int", fact)
        self.assertNotIn("nullable", kv["declarations"]["gate"]["rules"])
        self.assertEqual(
            kv["declarations"]["keys"]["digest"],
            _canonical_sha256(kv["declarations"]["keys"]["list"]),
            "declarations.keys.digest must equal canonical SHA-256 of declarations.keys.list",
        )

        # Operator `installationCalls` covers E2E acceptance governance/budget/inspection calls
        # without naming the controller subject.
        controller_spiffe = f"spiffe://{inst['trustDomain']}/{inst['controller']}"
        op_calls = {entry["call"] for entry in kv["installationCalls"]}
        for required_op_call in (
            "checkpoint",
            "checkpoint-proof",
            "archive",
            "budget",
            "budgets",
            "mode",
            "set-mode",
            "stream-open",
            "flows",
            "holds",
            "signals",
        ):
            self.assertIn(
                required_op_call,
                op_calls,
                f"kernel-values.yaml installationCalls missing required operator call {required_op_call!r}",
            )
        for entry in kv["installationCalls"]:
            self.assertNotEqual(entry["subject"], controller_spiffe)
            if entry["call"] in {"budget", "budgets"}:
                self.assertTrue(
                    entry.get("tasks"),
                    f"installationCalls {entry['call']} must declare non-empty tasks",
                )

        # Required egress peer groups and post-DNAT Forgejo port coverage (3000 + 443).
        egress = kv["egress"]
        for req_group in ("database", "dns", "issuer", "keyService", "forge"):
            self.assertGreaterEqual(len(egress[req_group]), 1, f"egress.{req_group} must be non-empty")
        forge_ports = {p["port"] for rule in egress["forge"] for p in rule["ports"]}
        self.assertTrue({3000, 443}.issubset(forge_ports))

        # Callers allow workspace-controller, Core Gateway, and synced workload pods in kernel Streams.
        caller_labels = [
            ((c.get("namespaceSelector") or {}).get("matchLabels") or {}) for c in kv["callers"]
        ]
        self.assertIn({"kubernetes.io/metadata.name": "ws-ctrl"}, caller_labels)
        self.assertIn({"kubernetes.io/metadata.name": "ws-core"}, caller_labels)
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

        bad_oneof = copy.deepcopy(effective)
        bad_oneof["secrets"]["svid"] = "duplicate-svid-secret"
        self.assertTrue(
            any("oneOf" in e for e in _validate_kernel_values_constraints(bad_oneof))
        )
        self.assertTrue(list(self.kernel_values_validator.iter_errors(bad_oneof)))

        bad_origin = copy.deepcopy(kv)
        bad_origin["edgeKeys"]["url"] = "https://other.id-sys.svc.cluster.local:8443/certs"
        self.assertTrue(
            any("origin" in e for e in _validate_kernel_values_constraints(bad_origin))
        )

        bad_egress = copy.deepcopy(effective)
        bad_egress["egress"]["database"] = []
        self.assertTrue(
            any("egress.database" in e for e in _validate_kernel_values_constraints(bad_egress))
        )
        self.assertTrue(list(self.kernel_values_validator.iter_errors(bad_egress)))

        bad_publish_max = copy.deepcopy(effective)
        bad_publish_max["declarations"]["publish"]["max"] = 786424
        self.assertTrue(
            list(self.kernel_values_validator.iter_errors(bad_publish_max)),
            "values.schema.json must reject declarations.publish.max > 786423",
        )

        bad_extra_top = copy.deepcopy(effective)
        bad_extra_top["unexpectedKey"] = True
        self.assertTrue(
            list(self.kernel_values_validator.iter_errors(bad_extra_top)),
            "values.schema.json must reject unknown top-level keys",
        )

        # Chart 0.2.2 (nexus_v2#250) closed declarations, closed resources, and input-vs-factory guards.
        for forbidden_decl_member in ("installed", "speculate", "svid", "unknownMember"):
            bad_decl = copy.deepcopy(effective)
            bad_decl["declarations"][forbidden_decl_member] = {}
            self.assertTrue(
                list(self.kernel_values_validator.iter_errors(bad_decl)),
                f"chart 0.2.2 values.schema.json must reject declarations.{forbidden_decl_member}",
            )

        bad_resources = copy.deepcopy(effective)
        bad_resources["resources"]["requests"]["ephemeral-storage"] = "1Gi"
        self.assertTrue(
            list(self.kernel_values_validator.iter_errors(bad_resources)),
            "chart 0.2.2 values.schema.json must reject non-cpu/memory resources keys",
        )

        bad_input_beside_factory = copy.deepcopy(effective)
        bad_input_beside_factory["input"] = "custom-input-configmap"
        self.assertTrue(
            list(self.kernel_values_validator.iter_errors(bad_input_beside_factory)),
            "chart 0.2.2 values.schema.json must reject non-empty input beside installation.trustDomain/factory",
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
        self.assertEqual(kv_inst["usageKinds"], {**ws_usage, "tokens": "token"})

        # W1 (SPEC.md §8.5): exact {name, port} set parity between throwaway kernel-values.yaml
        # egress.adapters (sole throwaway-host writer) and installation-kernel.yaml core.adapters.declared.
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

    def test_render_core_w2_application_precedence_harbor_and_snapshots(self) -> None:
        render_mod = _load_render_core_module()
        inst_schema = json.loads((SCHEMAS_DIR / "installation.schema.json").read_text(encoding="utf-8"))

        # 1. Default throwaway coordinates render cleanly and match Argo CD v3.6.1 CRD schema.
        app_def, vals_def, overlay_def, key_list_def = render_mod.build_core_artifacts(
            base_kernel_values=self.kernel_vals,
            base_installation_doc=self.inst_doc,
            pub_hex=TEST_PUB_HEX,
            chart_digest=TEST_CHART_DIGEST,
            controller_digest=TEST_CTRL_DIGEST,
            boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
            vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
            vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
        )
        self.assertEqual(list(self.argocd_app_validator.iter_errors(app_def)), [])
        self.assertEqual(app_def["metadata"]["name"], "kernel")
        self.assertEqual(app_def["metadata"]["namespace"], "argocd-sys")
        self.assertEqual(app_def["spec"]["destination"]["namespace"], "ws-core")
        self.assertEqual(
            app_def["spec"]["syncPolicy"]["automated"],
            {"prune": False, "selfHeal": True},
        )
        sources_def = app_def["spec"]["sources"]
        self.assertEqual(len(sources_def), 2)
        self.assertEqual(
            sources_def[0],
            {
                "repoURL": "https://forgejo.git-sys.svc.cluster.local:3000/throwaway/declarations.git",
                "targetRevision": "main",
                "ref": "declaration",
            },
        )
        self.assertEqual(
            sources_def[1]["repoURL"],
            "oci://oci-registry.registry-sys.svc.cluster.local:5000/charts/nexus-kernel",
        )
        self.assertEqual(sources_def[1]["targetRevision"], TEST_CHART_DIGEST)
        self.assertEqual(sources_def[1]["path"], ".")
        self.assertEqual(
            sources_def[1]["helm"]["valueFiles"],
            ["$declaration/kernel/enterprise.generated.yaml"],
        )
        self.assertIs(sources_def[1]["helm"]["ignoreMissingValueFiles"], True)
        self.assertEqual(sources_def[1]["helm"]["valuesObject"], vals_def)
        self.assertEqual(
            vals_def["declarations"]["keys"]["digest"],
            "sha256:" + hashlib.sha256(key_list_def).hexdigest(),
        )
        self.assertEqual(overlay_def["installation"]["factory"], "throwaway")

        # 2. Full `harbor` E2E Stages 1-4 coordinates (snapshots Property 14, operator rights,
        # W1 binding adapter, optional viewsKey/kernel OIDC/controllerGitToken, Cilium + real Stream charts).
        app_harbor, vals_harbor, overlay_harbor, _ = render_mod.build_core_artifacts(
            base_kernel_values=self.kernel_vals,
            base_installation_doc=self.inst_doc,
            pub_hex=TEST_PUB_HEX,
            chart_digest=TEST_CHART_DIGEST,
            controller_digest=TEST_CTRL_DIGEST,
            boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
            vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
            vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
            factory="harbor",
            installation_name="harbor-host",
            trust_domain="harbor.example",
            label_prefix="workspaces.harbor.example",
            entry_domain="streams.harbor.example",
            realm="harbor",
            declaration_repo="harbor/declarations",
            declaration_revision="main",
            operator_subject="operator",
            operator_capabilities=("vertragsfrist", "leistungsanfrage"),
            operator_tasks=("betrieb/kai-ops",),
            adapters=(("bestand-adapter", 8443),),
            adapter_chart_digest=TEST_ADAPTER_CHART_DIGEST,
            data_classes=("public", "normal", "vertraulich", "streng-vertraulich", "besonders"),
            storage_class="csi-hostpath-retain",
            snapshot_class="csi-hostpath-snapclass",
            views_key_secret="kern-views-key",
            kernel_service_account="nexus-kernel-sa",
            kernel_oidc_client_id="nexus-kernel-harbor",
            kernel_oidc_scope="forgejo-kernel-api",
            controller_git_token_secret="git-api-token",
            extra_gate_classes={"capabilities/vertragsfrist": 2},
        )
        self.assertEqual(overlay_harbor["installation"]["host"]["cniPolicyKind"], "CiliumNetworkPolicy")
        self.assertEqual(overlay_harbor["installation"]["host"]["apiServerEgress"], "cniEntity")
        self.assertTrue(
            overlay_harbor["installation"]["rings"]["0"]["boundaryChart"].endswith(
                f"@{TEST_BOUNDARY_CHART_DIGEST}"
            )
        )
        self.assertTrue(
            overlay_harbor["installation"]["rings"]["0"]["vclusterChart"].endswith(
                f"@{TEST_VCLUSTER_CHART_DIGEST}"
            )
        )
        self.assertTrue(
            overlay_harbor["installation"]["rings"]["1"]["boundaryChart"].endswith(
                f"@{TEST_BOUNDARY_CHART_DIGEST}"
            )
        )
        self.assertTrue(
            overlay_harbor["installation"]["rings"]["1"]["vclusterChart"].endswith(
                f"@{TEST_VCLUSTER_RING1_CHART_DIGEST}"
            )
        )
        self.assertEqual(list(self.argocd_app_validator.iter_errors(app_harbor)), [])
        self.assertEqual(
            app_harbor["spec"]["sources"][0]["repoURL"],
            "https://forgejo.git-sys.svc.cluster.local:3000/harbor/declarations.git",
        )
        self.assertEqual(vals_harbor["installation"]["factory"], "harbor")
        self.assertEqual(vals_harbor["installation"]["trustDomain"], "harbor.example")
        self.assertEqual(
            vals_harbor["installation"]["issuer"],
            "https://keycloak.id-sys.svc.cluster.local:8443/realms/harbor",
        )
        self.assertEqual(
            vals_harbor["edgeKeys"]["url"],
            "https://keycloak.id-sys.svc.cluster.local:8443/realms/harbor/protocol/openid-connect/certs",
        )
        self.assertEqual(vals_harbor["forge"]["declarations"], "harbor/declarations")
        self.assertEqual(vals_harbor["forge"]["repositories"], ["harbor/declarations"])
        self.assertEqual(vals_harbor["secrets"]["viewsKey"], "kern-views-key")
        self.assertEqual(vals_harbor["secrets"]["forgeToken"], "")
        self.assertEqual(vals_harbor["serviceAccount"], "nexus-kernel-sa")
        self.assertEqual(
            vals_harbor["forge"]["oidc"],
            {
                "clientId": "nexus-kernel-harbor",
                "scope": "forgejo-kernel-api",
                "tokenEndpoint": "",
            },
        )
        self.assertEqual(
            vals_harbor["declarations"]["gate"]["rules"]["classes"]["capabilities/vertragsfrist"],
            2,
        )
        self.assertEqual(
            vals_harbor["declarations"]["gate"]["digest"],
            _canonical_sha256(vals_harbor["declarations"]["gate"]["rules"]),
        )
        self.assertEqual(
            vals_harbor["callers"][-1]["namespaceSelector"]["matchLabels"],
            {"workspaces.harbor.example/uses-kernel": "true"},
        )

        # Operator installationCalls covers capability reads + standing budget tasks for harbor.
        budget_entry = next(
            e for e in vals_harbor["installationCalls"] if e["call"] == "budget"
        )
        self.assertEqual(budget_entry["object_type"], "harbor")
        self.assertEqual(
            budget_entry["tasks"],
            ["betrieb/{stream}", "c-vertragsfrist", "c-leistungsanfrage", "betrieb/kai-ops"],
        )
        cap_reads = {
            (e["call"], e["capability"])
            for e in vals_harbor["installationCalls"]
            if e["call"] in {"project", "fold", "records", "release-history"}
        }
        self.assertEqual(
            cap_reads,
            {
                (c, cap)
                for cap in ("vertragsfrist", "leistungsanfrage")
                for c in ("project", "fold", "records", "release-history")
            },
        )

        # W1 adapter parity across Layer-2 egress.adapters and installation overlay.
        self.assertEqual(
            _extract_kernel_egress_adapters(
                vals_harbor["egress"]["adapters"],
                "workspaces.harbor.example",
                "harbor-host",
            ),
            {("bestand-adapter", 8443)},
        )
        self.assertEqual(
            _extract_declared_adapters(overlay_harbor["installation"]["core"]),
            {("bestand-adapter", 8443)},
        )

        # 3. Simulate Helm Layer-0 <- Layer-1 (enterprise.generated.yaml with planted hostile
        # infra overrides) <- Layer-2 (valuesObject) and prove W2 precedence + schema validity!
        synthetic_layer1: dict[str, Any] = {
            # Enterprise-owned Layer-1 members that MUST survive merge:
            "streams": {"reads": ["vertragsfrist", "leistungsanfrage"]},
            "declarations": {
                "authority": {
                    "capabilities": [
                        {"name": "vertragsfrist", "run": "group:/harbor/kai-ops/sachbearbeitung"}
                    ],
                    "rows": [],
                },
                "calls": [
                    {
                        "subject": "group:/harbor/kai-ops/sachbearbeitung",
                        "call": "project",
                        "capability": "vertragsfrist",
                        "object_type": "",
                    }
                ],
                "flow": {
                    "model": "normal",
                    "classes": ["public", "normal", "vertraulich", "streng-vertraulich", "besonders"],
                },
                "adapters": {
                    "bestand-adapter": {
                        "at": "adapter.adapter-bestand-adapter.svc:8443",
                        "id": "spiffe://harbor.example/adapter/bestand-adapter",
                    }
                },
                # Planted hostile infra overrides inside Layer-1 that Layer-2 MUST overwrite:
                "gate": {"digest": ZERO_DIGEST, "rules": {"classes": {"installation.yaml": 0}, "rules": []}},
                "publish": {"chain": "evil/blobs", "task": "evil/task", "max": 1},
                "keys": {"digest": ZERO_DIGEST, "list": {"keys": []}},
            },
            # Planted hostile top-level overrides inside Layer-1 that Layer-2 MUST overwrite:
            "input": "evil-input-override",
            "image": "evil.example.invalid/kernel@" + ZERO_DIGEST,
            "edgeKeys": {"otherOrigin": True},
            "modules": {"configMaps": ["evil-module-cm"]},
            "installationCalls": [],
        }
        merged_01 = _helm_coalesce_tables(KERNEL_CHART_LAYER0_DEFAULTS, synthetic_layer1)
        merged_012 = _helm_coalesce_tables(merged_01, vals_harbor)

        # Enterprise Layer-1 keys survived intact:
        self.assertEqual(merged_012["streams"], {"reads": ["vertragsfrist", "leistungsanfrage"]})
        self.assertEqual(
            merged_012["declarations"]["authority"],
            synthetic_layer1["declarations"]["authority"],
        )
        self.assertEqual(
            merged_012["declarations"]["calls"],
            synthetic_layer1["declarations"]["calls"],
        )
        self.assertEqual(
            merged_012["declarations"]["flow"],
            synthetic_layer1["declarations"]["flow"],
        )
        self.assertEqual(
            merged_012["declarations"]["adapters"],
            synthetic_layer1["declarations"]["adapters"],
        )
        # Layer-2 valuesObject overwrote EVERY planted hostile override:
        self.assertEqual(merged_012["input"], "")
        self.assertEqual(merged_012["image"], vals_harbor["image"])
        self.assertIs(merged_012["edgeKeys"]["otherOrigin"], False)
        self.assertEqual(merged_012["modules"], {"configMaps": []})
        self.assertEqual(merged_012["installationCalls"], vals_harbor["installationCalls"])
        self.assertEqual(merged_012["declarations"]["gate"], vals_harbor["declarations"]["gate"])
        self.assertEqual(merged_012["declarations"]["publish"], vals_harbor["declarations"]["publish"])
        self.assertEqual(merged_012["declarations"]["keys"], vals_harbor["declarations"]["keys"])
        # Effective merged document is 100% valid against nexus_v2@84a131fe values.schema.json:
        self.assertEqual(list(self.kernel_values_validator.iter_errors(merged_012)), [])

        # 4. Self-contained rendered harbor installation passes installation.schema.json with zero
        # stale default pool selector labels, AND renders charts/installation and charts/boundary
        # (both kernel + standalone!) with CSI snapshot StorageClass / VolumeSnapshotClass wired.
        harbor_inst_only = {
            "schema": overlay_harbor["schema"],
            "installation": overlay_harbor["installation"],
        }
        Draft202012Validator(inst_schema).validate(harbor_inst_only)
        self.assertEqual(
            overlay_harbor["installation"]["pools"]["controlPlane"]["nodeSelector"],
            {"workspaces.harbor.example/cp-pool": "true"},
        )
        self.assertEqual(
            overlay_harbor["installation"]["pools"]["shared"]["nodeSelector"],
            {"workspaces.harbor.example/shared-pool": "true"},
        )
        self.assertEqual(
            overlay_harbor["installation"]["core"]["adapters"]["nodeSelector"],
            {"workspaces.harbor.example/adapter-pool": "true"},
        )
        self.assertEqual(
            overlay_harbor["installation"]["storage"]["controlPlaneClass"],
            "csi-hostpath-retain",
        )
        self.assertEqual(
            overlay_harbor["installation"]["storage"]["volumeSnapshotClass"],
            "csi-hostpath-snapclass",
        )

        with tempfile.TemporaryDirectory() as td:
            overlay_path = Path(td) / "harbor-overlay.yaml"
            overlay_path.write_text(
                yaml.safe_dump(overlay_harbor, sort_keys=False), encoding="utf-8"
            )
            inst_proc = subprocess.run(
                [
                    "helm",
                    "template",
                    "harbor-inst",
                    str(CHARTS_DIR / "installation"),
                    "-f",
                    str(DEPLOY_DIR / "controller-values.yaml"),
                    "-f",
                    str(overlay_path),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            inst_docs = [
                d
                for d in yaml.load_all(inst_proc.stdout, Loader=_UniqueKeySafeLoader)
                if isinstance(d, dict)
            ]
            by_kn = {(d.get("kind"), (d.get("metadata") or {}).get("name")): d for d in inst_docs}
            self.assertEqual(
                by_kn[("ClusterSPIFFEID", "workspace-controller")]["spec"]["spiffeIDTemplate"],
                "spiffe://harbor.example/core/workspace-controller",
            )
            self.assertIn(("ApplicationSet", "workspace-adapters"), by_kn)
            self.assertIn(("PriorityClass", "workspace-binding-adapter"), by_kn)
            self.assertNotIn(
                ZERO_DIGEST, overlay_harbor["installation"]["core"]["adapters"]["adapterChart"]
            )
            self.assertTrue(
                overlay_harbor["installation"]["core"]["adapters"]["adapterChart"].endswith(
                    f"@{TEST_ADAPTER_CHART_DIGEST}"
                )
            )
            self.assertEqual(
                overlay_harbor["installation"]["git"]["declarationRepo"],
                "https://forgejo.git-sys.svc.cluster.local:3000/harbor/declarations.git",
            )
            self.assertEqual(
                overlay_harbor["installation"]["git"]["apiUrl"],
                "https://forgejo.git-sys.svc.cluster.local:3000/api/v1",
            )
            # Defect 2: NetworkPolicy/workspace-controller-allow opens post-DNAT TCP 3000 egress
            # to git-sys/forgejo (matching Forgejo containerPort 3000).
            ctrl_allow = by_kn[("NetworkPolicy", "workspace-controller-allow")]
            git_egress_ports = [
                p.get("port")
                for rule in (ctrl_allow.get("spec") or {}).get("egress") or []
                for peer in rule.get("to") or []
                if ((peer.get("namespaceSelector") or {}).get("matchLabels") or {}).get(
                    "kubernetes.io/metadata.name"
                )
                == "git-sys"
                and ((peer.get("podSelector") or {}).get("matchLabels") or {}).get(
                    "app.kubernetes.io/name"
                )
                == "forgejo"
                for p in rule.get("ports") or []
            ]
            self.assertEqual(git_egress_ports, [3000])
            ctrl_cni = by_kn[("CiliumNetworkPolicy", "workspace-controller-cni-egress")]
            cni_git_ports = [
                p.get("port")
                for rule in (ctrl_cni.get("spec") or {}).get("egress") or []
                for svc in rule.get("toServices") or []
                if (svc.get("k8sService") or {}) == {"namespace": "git-sys", "serviceName": "forgejo"}
                for tp in rule.get("toPorts") or []
                for p in tp.get("ports") or []
            ]
            self.assertEqual(cni_git_ports, ["3000"])

            # Verify every cluster-scoped object rendered by charts/installation (including W1 A9
            # adapter policies/bindings and PriorityClass) is explicitly deleted by core-down.sh!
            down_text = (SCRIPTS_DIR / "core-down.sh").read_text(encoding="utf-8")
            cluster_kinds = {
                "ValidatingAdmissionPolicy",
                "ValidatingAdmissionPolicyBinding",
                "PriorityClass",
                "PriorityLevelConfiguration",
                "ClusterRole",
                "ClusterRoleBinding",
                "ClusterSPIFFEID",
            }
            for doc in inst_docs:
                if doc.get("kind") in cluster_kinds:
                    obj_name = (doc.get("metadata") or {}).get("name", "")
                    self.assertIn(
                        obj_name,
                        down_text,
                        f"core-down.sh must clean up cluster-scoped {doc['kind']}/{obj_name}",
                    )

            # Verify custom kernel_path propagates consistently to valuesObject and installation overlay.
            _, vals_kpath, overlay_kpath, _ = render_mod.build_core_artifacts(
                base_kernel_values=self.kernel_vals,
                base_installation_doc=self.inst_doc,
                pub_hex=TEST_PUB_HEX,
                chart_digest=TEST_CHART_DIGEST,
                controller_digest=TEST_CTRL_DIGEST,
                boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
                trust_domain="harbor.example",
                kernel_path="core/custom-kernel",
            )
            self.assertEqual(vals_kpath["installation"]["kernel"], "core/custom-kernel")
            self.assertEqual(
                overlay_kpath["installation"]["core"]["kernelSpiffeId"],
                "spiffe://harbor.example/core/custom-kernel",
            )

            # Verify render-core.py CLI main() writes all 4 expected files cleanly.
            cli_dir = Path(td) / "cli-out"
            cli_dir.mkdir()
            rc = render_mod.main(
                [
                    "--kernel-values",
                    str(DEPLOY_DIR / "kernel-values.yaml"),
                    "--installation-file",
                    str(DEPLOY_DIR / "installation-kernel.yaml"),
                    "--signer-json",
                    json.dumps({"keys": [{"public": TEST_PUB_HEX}]}),
                    "--chart-digest",
                    TEST_CHART_DIGEST,
                    "--controller-digest",
                    TEST_CTRL_DIGEST,
                    "--boundary-chart-digest",
                    TEST_BOUNDARY_CHART_DIGEST,
                    "--vcluster-chart-digest",
                    TEST_VCLUSTER_CHART_DIGEST,
                    "--vcluster-ring1-chart-digest",
                    TEST_VCLUSTER_RING1_CHART_DIGEST,
                    "--factory",
                    "harbor",
                    "--installation-name",
                    "harbor-host",
                    "--trust-domain",
                    "harbor.example",
                    "--adapters",
                    "bestand-adapter:8443",
                    "--adapter-chart-digest",
                    TEST_ADAPTER_CHART_DIGEST,
                    "--out-application",
                    str(cli_dir / "app.yaml"),
                    "--out-values-object",
                    str(cli_dir / "vals.yaml"),
                    "--out-installation-overlay",
                    str(cli_dir / "inst.yaml"),
                    "--out-key-list",
                    str(cli_dir / "keys.json"),
                ]
            )
            self.assertEqual(rc, 0)
            for fname in ("app.yaml", "vals.yaml", "inst.yaml", "keys.json"):
                self.assertTrue((cli_dir / fname).is_file())

            for stream_file, expected_uses_kernel in (
                ("stream-kernel.yaml", "true"),
                ("stream-standalone.yaml", "false"),
            ):
                b_proc = subprocess.run(
                    [
                        "helm",
                        "template",
                        "harbor-stream",
                        str(CHARTS_DIR / "boundary"),
                        "-f",
                        str(overlay_path),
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
                self.assertEqual(
                    ns_doc["metadata"]["labels"]["workspaces.harbor.example/installation"],
                    "harbor-host",
                )
                self.assertEqual(
                    ns_doc["metadata"]["labels"]["workspaces.harbor.example/uses-kernel"],
                    expected_uses_kernel,
                )

        # 5. Negative fail-closed tests on render-core.py invariants.
        with self.assertRaisesRegex(ValueError, "must not name controller SPIFFE ID"):
            render_mod.validate_installation_call(
                {
                    "subject": "spiffe://harbor.example/core/workspace-controller",
                    "call": "checkpoint",
                    "capability": "",
                    "object_type": "",
                },
                factory="harbor",
                trust_domain="harbor.example",
                controller_spiffe_id="spiffe://harbor.example/core/workspace-controller",
            )
        with self.assertRaisesRegex(ValueError, "keys must equal"):
            render_mod.validate_installation_call(
                {
                    "subject": "operator",
                    "call": "budget",
                    "capability": "",
                    "object_type": "harbor",
                },
                factory="harbor",
                trust_domain="harbor.example",
                controller_spiffe_id="spiffe://harbor.example/core/workspace-controller",
            )
        with self.assertRaisesRegex(ValueError, "requires a non-empty tasks list"):
            render_mod.validate_installation_call(
                {
                    "subject": "operator",
                    "call": "budget",
                    "capability": "",
                    "object_type": "harbor",
                    "tasks": [],
                },
                factory="harbor",
                trust_domain="harbor.example",
                controller_spiffe_id="spiffe://harbor.example/core/workspace-controller",
            )
        with self.assertRaisesRegex(ValueError, "stream|placeholder"):
            render_mod.validate_installation_call(
                {
                    "subject": "operator/{stream}",
                    "call": "mode",
                    "capability": "",
                    "object_type": "harbor",
                },
                factory="harbor",
                trust_domain="harbor.example",
                controller_spiffe_id="spiffe://harbor.example/core/workspace-controller",
            )
        with self.assertRaisesRegex(ValueError, "violates D21/W2/W1 floor"):
            render_mod.build_core_artifacts(
                base_kernel_values=self.kernel_vals,
                base_installation_doc=self.inst_doc,
                pub_hex=TEST_PUB_HEX,
                chart_digest=TEST_CHART_DIGEST,
                controller_digest=TEST_CTRL_DIGEST,
                boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
                extra_gate_classes={"installation.yaml": 1},
            )
        with self.assertRaisesRegex(ValueError, "single DNS label"):
            render_mod.build_core_artifacts(
                base_kernel_values=self.kernel_vals,
                base_installation_doc=self.inst_doc,
                pub_hex=TEST_PUB_HEX,
                chart_digest=TEST_CHART_DIGEST,
                controller_digest=TEST_CTRL_DIGEST,
                boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
                factory="harbor.bad",
            )
        bad_base = copy.deepcopy(self.kernel_vals)
        bad_base["streams"] = {"reads": []}
        with self.assertRaisesRegex(ValueError, "omit Layer-1 key 'streams'"):
            render_mod.build_core_artifacts(
                base_kernel_values=bad_base,
                base_installation_doc=self.inst_doc,
                pub_hex=TEST_PUB_HEX,
                chart_digest=TEST_CHART_DIGEST,
                controller_digest=TEST_CTRL_DIGEST,
                boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
            )
        # Missing/zero/placeholder Stream chart digests and non-Cilium host must fail closed (#123).
        for bad_dig in ("", ZERO_DIGEST, PLACEHOLDER_BOUNDARY_DIGEST):
            with self.assertRaisesRegex(ValueError, "boundary_chart_digest"):
                render_mod.build_core_artifacts(
                    base_kernel_values=self.kernel_vals,
                    base_installation_doc=self.inst_doc,
                    pub_hex=TEST_PUB_HEX,
                    chart_digest=TEST_CHART_DIGEST,
                    controller_digest=TEST_CTRL_DIGEST,
                    boundary_chart_digest=bad_dig,
                    vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                    vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
                )
        with self.assertRaisesRegex(ValueError, "vcluster_chart_digest"):
            render_mod.build_core_artifacts(
                base_kernel_values=self.kernel_vals,
                base_installation_doc=self.inst_doc,
                pub_hex=TEST_PUB_HEX,
                chart_digest=TEST_CHART_DIGEST,
                controller_digest=TEST_CTRL_DIGEST,
                boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                vcluster_chart_digest=ZERO_DIGEST,
                vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
            )
        bad_host_inst = copy.deepcopy(self.inst_doc)
        bad_host_inst["installation"]["host"]["apiServerEgress"] = "cidrs"
        with self.assertRaisesRegex(ValueError, "Cilium CNI"):
            render_mod.build_core_artifacts(
                base_kernel_values=self.kernel_vals,
                base_installation_doc=bad_host_inst,
                pub_hex=TEST_PUB_HEX,
                chart_digest=TEST_CHART_DIGEST,
                controller_digest=TEST_CTRL_DIGEST,
                boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
            )
        # Missing/zero adapter_chart_digest must fail closed whenever adapters are declared.
        with self.assertRaisesRegex(ValueError, "adapter_chart_digest"):
            render_mod.build_core_artifacts(
                base_kernel_values=self.kernel_vals,
                base_installation_doc=self.inst_doc,
                pub_hex=TEST_PUB_HEX,
                chart_digest=TEST_CHART_DIGEST,
                controller_digest=TEST_CTRL_DIGEST,
                boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
                adapters=(("bestand-adapter", 8443),),
                adapter_chart_digest="",
            )
        with self.assertRaisesRegex(ValueError, "adapter_chart_digest"):
            render_mod.build_core_artifacts(
                base_kernel_values=self.kernel_vals,
                base_installation_doc=self.inst_doc,
                pub_hex=TEST_PUB_HEX,
                chart_digest=TEST_CHART_DIGEST,
                controller_digest=TEST_CTRL_DIGEST,
                boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
                adapters=(("bestand-adapter", 8443),),
                adapter_chart_digest=ZERO_DIGEST,
            )
        # Strict schema-aligned validation bounds (MEDIUM-4).
        with self.assertRaisesRegex(ValueError, "factory"):
            render_mod.build_core_artifacts(
                base_kernel_values=self.kernel_vals,
                base_installation_doc=self.inst_doc,
                pub_hex=TEST_PUB_HEX,
                chart_digest=TEST_CHART_DIGEST,
                controller_digest=TEST_CTRL_DIGEST,
                boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
                factory="a" * 31,
            )
        with self.assertRaisesRegex(ValueError, "invalid adapter name"):
            render_mod.parse_adapters_spec("1bad:8443")
        with self.assertRaisesRegex(ValueError, "invalid dataClass"):
            render_mod.build_core_artifacts(
                base_kernel_values=self.kernel_vals,
                base_installation_doc=self.inst_doc,
                pub_hex=TEST_PUB_HEX,
                chart_digest=TEST_CHART_DIGEST,
                controller_digest=TEST_CTRL_DIGEST,
                boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
                data_classes=("normal", "bad_underscore"),
            )
        with self.assertRaisesRegex(ValueError, "label_prefix"):
            render_mod.build_core_artifacts(
                base_kernel_values=self.kernel_vals,
                base_installation_doc=self.inst_doc,
                pub_hex=TEST_PUB_HEX,
                chart_digest=TEST_CHART_DIGEST,
                controller_digest=TEST_CTRL_DIGEST,
                boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
                label_prefix="nodot",
            )
        with self.assertRaisesRegex(ValueError, "declaration_repo"):
            render_mod.build_core_artifacts(
                base_kernel_values=self.kernel_vals,
                base_installation_doc=self.inst_doc,
                pub_hex=TEST_PUB_HEX,
                chart_digest=TEST_CHART_DIGEST,
                controller_digest=TEST_CTRL_DIGEST,
                boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
                declaration_repo="harbor/declarations.git",
            )
        with self.assertRaisesRegex(ValueError, "invalid operator budget task"):
            render_mod.build_core_artifacts(
                base_kernel_values=self.kernel_vals,
                base_installation_doc=self.inst_doc,
                pub_hex=TEST_PUB_HEX,
                chart_digest=TEST_CHART_DIGEST,
                controller_digest=TEST_CTRL_DIGEST,
                boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
                operator_tasks=("bad task with space",),
            )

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
        for script_path in (
            SCRIPTS_DIR / "up.sh",
            SCRIPTS_DIR / "down.sh",
            SCRIPTS_DIR / "core-up.sh",
            SCRIPTS_DIR / "core-down.sh",
            SCRIPTS_DIR / "acceptance-up.sh",
            SCRIPTS_DIR / "acceptance-down.sh",
            SNAPSHOTS_SCRIPTS_DIR / "up.sh",
            SNAPSHOTS_SCRIPTS_DIR / "down.sh",
            GATEWAY_SCRIPTS_DIR / "up.sh",
            GATEWAY_SCRIPTS_DIR / "down.sh",
        ):
            proc = subprocess.run(
                ["bash", "-n", str(script_path)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                proc.returncode, 0, msg=f"{script_path.relative_to(REPO_ROOT)}: {proc.stderr}"
            )

        with tempfile.TemporaryDirectory() as td:
            for py_script in (
                SCRIPTS_DIR / "oci-push.py",
                SCRIPTS_DIR / "render-core.py",
                SCRIPTS_DIR / "configure-forgejo-repo.py",
            ):
                py_compile.compile(
                    str(py_script),
                    cfile=str(Path(td) / (py_script.stem + ".pyc")),
                    doraise=True,
                )

        # Verify base up.sh installs digest-pinned Cilium 1.20.5 matching deps.txt (#123), fails
        # closed if flannel/kube-router is active, enables L7 DNS proxy, and waits for
        # cilium/cilium-operator rollout before waiting for the dynamically-installed CNP CRD.
        base_up_text = (SCRIPTS_DIR / "up.sh").read_text(encoding="utf-8")
        self.assertIn(
            "sha256:873a782bf1064b08fbb05f64c4ed50fcb66d6f05f981f817bddd91f038b69935",
            base_up_text,
        )
        self.assertIn(self.deps_pins["quay.io/cilium/cilium"].split("@", 1)[1], base_up_text)
        self.assertIn(self.deps_pins["quay.io/cilium/operator-generic"].split("@", 1)[1], base_up_text)
        self.assertIn(self.deps_pins["quay.io/cilium/cilium-envoy"].split("@", 1)[1], base_up_text)
        self.assertIn("l7Proxy=true", base_up_text)
        self.assertIn("dnsProxy.dnsRejectResponseCode=nameError", base_up_text)
        self.assertIn("--flannel-backend=none --disable-network-policy", base_up_text)
        self.assertIn("crd/ciliumnetworkpolicies.cilium.io", base_up_text)
        self.assertIn("daemonset/cilium", base_up_text)
        self.assertLess(
            base_up_text.index("rollout status deployment/cilium-operator"),
            base_up_text.index("wait --for=condition=Established"),
            "up.sh must wait for cilium-operator rollout before waiting for CiliumNetworkPolicy CRD",
        )

        # Verify core-up.sh registry proxy image matches deps.txt pin, enforces Cilium fail-closed
        # with zero no-Cilium fallback branches, pushes boundary + vcluster ring charts (#123),
        # checks /var/lib/gitea (not /data), uses Forgejo port 3000, wires gate rules + Forgejo
        # webhook/branch protection, and uses declarative Argo CD Application/kernel.
        up_text = (SCRIPTS_DIR / "core-up.sh").read_text(encoding="utf-8")
        render_text = (SCRIPTS_DIR / "render-core.py").read_text(encoding="utf-8")
        expected_reg_img = "docker.io/library/registry:" + self.deps_pins["docker.io/library/registry"]
        self.assertIn(expected_reg_img, up_text)
        self.assertIn("render-core.py", up_text)
        self.assertIn("configure-forgejo-repo.py", up_text)
        self.assertIn("--extra-gate-rules-file", up_text)
        self.assertIn("/var/lib/gitea/git/repositories/", up_text)
        self.assertNotIn("/data/git/repositories/", up_text)
        self.assertIn("forgejo.${NS_GIT}.svc.cluster.local:3000/", up_text)
        self.assertIn("push-chart", up_text)
        self.assertIn("charts/boundary", up_text)
        self.assertIn("charts/vcluster", up_text)
        self.assertIn("archive-sha256:", up_text)
        self.assertIn("ciliumnetworkpolicies.cilium.io", up_text)
        self.assertIn("daemonset/cilium", up_text)
        self.assertIn("kernel-application.yaml", up_text)
        self.assertNotIn("helm upgrade --install", up_text)
        for forbidden_fallback in ("HAS_CILIUM_CRD", "has_cilium_crd", "throwaway-controller-dns", "Flannel"):
            self.assertNotIn(forbidden_fallback, up_text)
            self.assertNotIn(forbidden_fallback, render_text)

        # Verify acceptance-up.sh wires base + throwaway-snapshots (Property 14) + gateway + core.
        acc_up_text = (SCRIPTS_DIR / "acceptance-up.sh").read_text(encoding="utf-8")
        self.assertIn("throwaway-snapshots/scripts/up.sh", acc_up_text)
        self.assertIn("throwaway-gateway/scripts/up.sh", acc_up_text)
        self.assertIn("csi-hostpath-retain", acc_up_text)
        self.assertIn("csi-hostpath-snapclass", acc_up_text)

        # Verify acceptance-down.sh runs gateway teardown before core-down.sh (preserving ws-core
        # Helm secret for cluster-scoped gateway cleanup) and snapshots teardown after core-down.sh.
        acc_down_text = (SCRIPTS_DIR / "acceptance-down.sh").read_text(encoding="utf-8")
        idx_gw = acc_down_text.index('bash "${REPO_ROOT}/deploy/throwaway-gateway/scripts/down.sh"')
        idx_core = acc_down_text.index('bash "${SCRIPT_DIR}/core-down.sh"')
        idx_snap = acc_down_text.index('bash "${REPO_ROOT}/deploy/throwaway-snapshots/scripts/down.sh"')
        self.assertLess(idx_gw, idx_core)
        self.assertLess(idx_core, idx_snap)

        # Verify oci-push.py deterministic layer builder, push-archive, package-binary, and push-chart.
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

            # cmd_push_chart publishes deterministic CNCF OCI Helm chart manifest, verifies
            # expected_digest BEFORE mutating registry, and enforces Chart.yaml name == repo basename.
            chart_tgz_a = td_path / "nexus-kernel-0.1.0-a.tgz"
            chart_tgz_b = td_path / "nexus-kernel-0.1.0-b.tgz"
            _write_synthetic_helm_chart_tgz(chart_tgz_a, include_chart_yaml=True, mtime=1700000001)
            _write_synthetic_helm_chart_tgz(chart_tgz_b, include_chart_yaml=True, mtime=1700009999)
            chart_client_a = _FakeRegistryClient()
            chart_client_b = _FakeRegistryClient()
            mod.cmd_push_chart(
                chart_client_a,
                argparse.Namespace(
                    archive=chart_tgz_a,
                    repo="charts/nexus-kernel",
                    tag="0.1.0",
                    expected_digest="",
                ),
            )
            mod.cmd_push_chart(
                chart_client_b,
                argparse.Namespace(
                    archive=chart_tgz_b,
                    repo="charts/nexus-kernel",
                    tag="0.1.0",
                    expected_digest="",
                ),
            )
            self.assertIn(("charts/nexus-kernel", "0.1.0"), chart_client_a.manifests)
            mt, raw_man_a = chart_client_a.manifests[("charts/nexus-kernel", "0.1.0")]
            _, raw_man_b = chart_client_b.manifests[("charts/nexus-kernel", "0.1.0")]
            self.assertEqual(mt, "application/vnd.oci.image.manifest.v1+json")
            dig_a = "sha256:" + hashlib.sha256(raw_man_a).hexdigest()
            dig_b = "sha256:" + hashlib.sha256(raw_man_b).hexdigest()
            self.assertRegex(dig_a, r"^sha256:[0-9a-f]{64}$")
            self.assertEqual(
                dig_a, dig_b, "push-chart must canonicalize .tgz deterministically across mtimes"
            )
            parsed_man = json.loads(raw_man_a.decode("utf-8"))
            self.assertEqual(
                parsed_man["config"]["mediaType"], "application/vnd.cncf.helm.config.v1+json"
            )
            self.assertEqual(
                parsed_man["layers"][0]["mediaType"],
                "application/vnd.cncf.helm.chart.content.v1.tar+gzip",
            )

            # Wrong expected_digest must fail BEFORE uploading any blob or manifest.
            mismatch_client = _FakeRegistryClient()
            with self.assertRaisesRegex(RuntimeError, "aborted before upload"):
                mod.cmd_push_chart(
                    mismatch_client,
                    argparse.Namespace(
                        archive=chart_tgz_a,
                        repo="charts/nexus-kernel",
                        tag="0.1.0",
                        expected_digest=ZERO_DIGEST,
                    ),
                )
            self.assertEqual(mismatch_client.blobs, {})
            self.assertEqual(mismatch_client.manifests, {})

            # Mismatched Chart.yaml name vs OCI repo basename must fail closed (Argo CD #28779).
            wrong_name_tgz = td_path / "wrong-name.tgz"
            _write_synthetic_helm_chart_tgz(wrong_name_tgz, chart_name="kern")
            with self.assertRaisesRegex(RuntimeError, "OCI repo basename"):
                mod.cmd_push_chart(
                    _FakeRegistryClient(),
                    argparse.Namespace(
                        archive=wrong_name_tgz,
                        repo="charts/nexus-kernel",
                        tag="0.1.0",
                        expected_digest="",
                    ),
                )

            bad_chart_tgz = td_path / "bad-chart.tgz"
            _write_synthetic_helm_chart_tgz(bad_chart_tgz, include_chart_yaml=False)
            with self.assertRaisesRegex(RuntimeError, "Chart.yaml"):
                mod.cmd_push_chart(
                    _FakeRegistryClient(),
                    argparse.Namespace(
                        archive=bad_chart_tgz,
                        repo="charts/nexus-kernel",
                        tag="0.1.0",
                        expected_digest="",
                    ),
                )

        # Verify zero developer home paths in all WS-INST-4 / WS-ENT-2 throwaway artifacts and docs.
        for path in (
            DEPLOY_DIR / "README.md",
            DEPLOY_DIR / "kernel-values.yaml",
            DEPLOY_DIR / "installation-kernel.yaml",
            DEPLOY_DIR / "controller-values.yaml",
            DEPLOY_DIR / "stream-kernel.yaml",
            DEPLOY_DIR / "stream-standalone.yaml",
            SCRIPTS_DIR / "up.sh",
            SCRIPTS_DIR / "core-up.sh",
            SCRIPTS_DIR / "core-down.sh",
            SCRIPTS_DIR / "acceptance-up.sh",
            SCRIPTS_DIR / "acceptance-down.sh",
            SCRIPTS_DIR / "oci-push.py",
            SCRIPTS_DIR / "render-core.py",
            SCRIPTS_DIR / "configure-forgejo-repo.py",
            REPO_ROOT / "docs" / "walkthrough.md",
            REPO_ROOT / "docs" / "guide" / "with-the-kernel.md",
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
        self.assertIn("throwaway-acceptance-up:", mk)
        self.assertIn("throwaway-acceptance-down:", mk)
        self.assertIn("deploy/throwaway-host/scripts/core-up.sh", mk)
        self.assertIn("deploy/throwaway-host/scripts/core-down.sh", mk)
        self.assertIn("deploy/throwaway-host/scripts/acceptance-up.sh", mk)
        self.assertIn("deploy/throwaway-host/scripts/acceptance-down.sh", mk)
        # Makefile must NOT pre-populate THROWAWAY_TRUST_DOMAIN so standalone THROWAWAY_VALUES_FILE
        # overrides in make throwaway-base-up / throwaway-gateway-up are never clobbered.
        self.assertRegex(mk, r"(?m)^THROWAWAY_TRUST_DOMAIN\s*\?=\s*$")
        # argocd-repo-server must export SSL_CERT_DIR including /app/config/tls for private OCI CAs.
        argo_tpl = (DEPLOY_DIR / "templates" / "argocd.yaml").read_text(encoding="utf-8")
        self.assertIn("SSL_CERT_DIR", argo_tpl)
        self.assertIn("/app/config/tls", argo_tpl)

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
                    tag="84a131fe",
                    expected_digest=img_idx_dig,
                ),
            )
            self.assertIn(("nexus/kernel-node", amd_dig), fake_rc.manifests)
            self.assertIn(("nexus/kernel-node", arm_dig), fake_rc.manifests)
            self.assertIn(("nexus/kernel-node", "84a131fe"), fake_rc.manifests)
            top_mt, top_raw = fake_rc.manifests[("nexus/kernel-node", "84a131fe")]
            self.assertEqual(top_mt, "application/vnd.oci.image.index.v1+json")
            self.assertEqual("sha256:" + hashlib.sha256(top_raw).hexdigest(), img_idx_dig)

            # Wrong expected_digest fails closed.
            with self.assertRaisesRegex(RuntimeError, "does not match expected"):
                mod.cmd_push_archive(
                    _MultiArchFakeRegistry(),
                    argparse.Namespace(
                        archive=tar_path,
                        repo="nexus/kernel-node",
                        tag="84a131fe",
                        expected_digest="sha256:" + "0" * 64,
                    ),
                )

    def test_strict_yaml_export_quotes_ambiguous_scalars_without_aliases(self) -> None:
        render_mod = _load_render_core_module()
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            rc = render_mod.main(
                [
                    "--kernel-values",
                    str(DEPLOY_DIR / "kernel-values.yaml"),
                    "--installation-file",
                    str(DEPLOY_DIR / "installation-kernel.yaml"),
                    "--signer-json",
                    json.dumps({"keys": [{"public": "0851cfc1" * 8}]}),
                    "--chart-digest",
                    TEST_CHART_DIGEST,
                    "--controller-digest",
                    TEST_CTRL_DIGEST,
                    "--boundary-chart-digest",
                    TEST_BOUNDARY_CHART_DIGEST,
                    "--vcluster-chart-digest",
                    TEST_VCLUSTER_CHART_DIGEST,
                    "--vcluster-ring1-chart-digest",
                    TEST_VCLUSTER_RING1_CHART_DIGEST,
                    "--factory",
                    "harbor",
                    "--installation-name",
                    "harbor-host",
                    "--trust-domain",
                    "harbor.example",
                    "--out-application",
                    str(out_dir / "app.yaml"),
                    "--out-values-object",
                    str(out_dir / "vals.yaml"),
                    "--out-installation-overlay",
                    str(out_dir / "inst.yaml"),
                    "--out-key-list",
                    str(out_dir / "keys.json"),
                ]
            )
            self.assertEqual(rc, 0)
            vals_raw = (out_dir / "vals.yaml").read_text(encoding="utf-8")
            inst_raw = (out_dir / "inst.yaml").read_text(encoding="utf-8")
            # Ambiguous hex/digest/version scalars MUST be double-quoted and alias-free (`decl`).
            self.assertIn(f'public: "{"0851cfc1" * 8}"', vals_raw)
            self.assertIn('digest: "sha256:', vals_raw)
            self.assertIn('kubernetesVersion: "1.36.6"', inst_raw)
            self.assertIn('kubernetesVersion: "1.35.10"', inst_raw)
            self.assertIn(f'digest: "{TEST_CTRL_DIGEST}"', inst_raw)
            for raw in (vals_raw, inst_raw):
                self.assertNotIn("&id", raw)
                self.assertNotIn("*id", raw)
            # Additional ambiguous scalars (`0851cfc1`, `123456`, `0.2.0`) round-trip as str.
            sample = render_mod.dump_strict_yaml(
                {"hex": "0851cfc1", "digits": "123456", "ver": "0.2.0", "digest": TEST_CHART_DIGEST}
            )
            self.assertIn('hex: "0851cfc1"', sample)
            self.assertIn('digits: "123456"', sample)
            self.assertIn('ver: "0.2.0"', sample)
            parsed = yaml.load(sample, Loader=_UniqueKeySafeLoader)
            self.assertEqual(
                {k: type(v) for k, v in parsed.items()},
                {"hex": str, "digits": str, "ver": str, "digest": str},
            )
            # Rendered strict YAML values and installation overlay still parse cleanly under helm.
            vals_doc = yaml.load(vals_raw, Loader=_UniqueKeySafeLoader)
            inst_doc = yaml.load(inst_raw, Loader=_UniqueKeySafeLoader)
            self.assertIsInstance(inst_doc["installation"]["rings"]["0"]["kubernetesVersion"], str)
            self.assertIsInstance(vals_doc["declarations"]["keys"]["list"]["keys"][0]["public"], str)
            proc = subprocess.run(
                [
                    "helm",
                    "template",
                    "strict-inst",
                    str(CHARTS_DIR / "installation"),
                    "-f",
                    str(DEPLOY_DIR / "controller-values.yaml"),
                    "-f",
                    str(out_dir / "inst.yaml"),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0)

    def test_extra_gate_rules_file_merges_enterprise_rule_classes_and_fails_closed(self) -> None:
        render_mod = _load_render_core_module()
        enterprise_rule = {
            "name": "enterprise-freigabe",
            "gilt": 'art == "code"',
            "regel": '!(\"kernel/enterprise.generated.yaml\" in evidenz.code.paths || \"bff/rights.json\" in evidenz.code.paths) || evidenz.code.approved >= 1',
            "meldung": "a change of a file bind writes needs one approval by a person other than its author",
        }
        regel_doc = {
            "rules": [enterprise_rule],
            "required": {"code": ["enterprise-freigabe"]},
            "names": {"evidenz.code.approved": "int", "evidenz.code.paths": "texts"},
            "cases": [{"name": "ignored-test-case", "open": True}],
        }
        inner_bundle = {
            "rules": [enterprise_rule],
            "required": {"code": ["enterprise-freigabe"]},
            "names": {"evidenz.code.approved": "int", "evidenz.code.paths": "texts"},
            "classes": {"leistungsanfrage": 2, "vertragsfrist": 2},
        }
        build_gate_doc = {
            "digest": _canonical_sha256(inner_bundle),
            "rules": inner_bundle,
        }
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            regel_path = td_path / "regel.json"
            regel_path.write_text(json.dumps(regel_doc), encoding="utf-8")
            loaded_regel = render_mod.load_extra_gate_rules(regel_path)
            self.assertNotIn("cases", loaded_regel)

            gate_json_path = td_path / "gate.json"
            gate_json_path.write_text(json.dumps(build_gate_doc), encoding="utf-8")
            loaded_bundle = render_mod.load_extra_gate_rules(gate_json_path)

            _, vals, overlay_ctx, _ = render_mod.build_core_artifacts(
                base_kernel_values=self.kernel_vals,
                base_installation_doc=self.inst_doc,
                pub_hex=TEST_PUB_HEX,
                chart_digest=TEST_CHART_DIGEST,
                controller_digest=TEST_CTRL_DIGEST,
                boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
                factory="harbor",
                git_status_context="custom-ws",
                extra_gate_rules=loaded_bundle,
            )
            self.assertEqual(overlay_ctx["installation"]["git"]["statusContext"], "custom-ws")
            merged_rules = vals["declarations"]["gate"]["rules"]
            self.assertEqual(
                vals["declarations"]["gate"]["digest"],
                _canonical_sha256(merged_rules),
            )
            self.assertIn(enterprise_rule, merged_rules["rules"])
            # Deterministic key order matching kernel-values.yaml (never PYTHONHASHSEED-dependent).
            added_rule = next(r for r in merged_rules["rules"] if r["name"] == "enterprise-freigabe")
            self.assertEqual(list(added_rule.keys()), ["gilt", "meldung", "name", "regel"])
            rule_names = [r["name"] for r in merged_rules["rules"]]
            self.assertIn("code-peer-approvals", rule_names)
            self.assertIn("authority-grant-four-eyes", rule_names)
            self.assertEqual(
                merged_rules["required"]["code"],
                ["code-peer-approvals", "enterprise-freigabe"],
            )
            self.assertEqual(merged_rules["required"]["authority"], ["authority-grant-four-eyes"])
            self.assertEqual(merged_rules["names"]["evidenz.code.paths"], "texts")
            self.assertEqual(merged_rules["classes"]["vertragsfrist"], 2)
            self.assertEqual(merged_rules["classes"]["leistungsanfrage"], 2)
            self.assertEqual(merged_rules["classes"]["installation.yaml"], 3)
            self.assertEqual(merged_rules["classes"]["enterprise/*"], 3)

            # Tampered build/gate.json digest fails closed.
            bad_bundle_path = td_path / "bad-gate.json"
            bad_bundle_path.write_text(
                json.dumps({"digest": ZERO_DIGEST, "rules": inner_bundle}), encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "digest"):
                render_mod.load_extra_gate_rules(bad_bundle_path)

        # Conflicting names type, unknown fact type, conflicting rule body, weakened floor, and nullable built-in fail closed.
        for bad_extra, err_pat in (
            ({"names": {"evidenz.code.approved": "text"}}, "type conflict"),
            ({"names": {"evidenz.code.custom": "string"}}, "type must be one of"),
            (
                {
                    "rules": [
                        {
                            "name": "code-peer-approvals",
                            "gilt": 'art == "code"',
                            "regel": "true",
                            "meldung": "weakened",
                        }
                    ]
                },
                "already exists in installation Gate bundle",
            ),
            (
                {
                    "rules": [
                        dict(self.kernel_vals["declarations"]["gate"]["rules"]["rules"][0])
                    ]
                },
                "already exists in installation Gate bundle",
            ),
            (
                {
                    "rules": [
                        {
                            "name": "authority-grant-four-eyes",
                            "gilt": 'art == "authority"',
                            "regel": "true",
                            "meldung": "weakened",
                        }
                    ]
                },
                "already exists in installation Gate bundle",
            ),
            ({"nullable": ["evidenz.befugnis.grant"]}, "built-in Gate fact"),
            ({"classes": {"installation.yaml": 1}}, "violates D21/W2/W1 floor"),
            ({"nullable": ["evidenz.code.approved"]}, "built-in Gate fact"),
            ({"required": {"code": ["nonexistent-rule"]}}, "undeclared rule"),
        ):
            with self.assertRaisesRegex(ValueError, err_pat):
                render_mod.build_core_artifacts(
                    base_kernel_values=self.kernel_vals,
                    base_installation_doc=self.inst_doc,
                    pub_hex=TEST_PUB_HEX,
                    chart_digest=TEST_CHART_DIGEST,
                    controller_digest=TEST_CTRL_DIGEST,
                    boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                    vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                    vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
                    extra_gate_rules=bad_extra,
                )

    def test_configure_forgejo_repo_payloads_and_idempotent_reconcile(self) -> None:
        cfg_mod = _load_configure_forgejo_module()
        webhook_url = "http://workspace-controller.ws-ctrl.svc.cluster.local:8080/webhooks/git"
        hook_payload = cfg_mod.build_webhook_payload(webhook_url=webhook_url, secret="s3cr3t")
        self.assertEqual(hook_payload["type"], "forgejo")
        self.assertIs(hook_payload["active"], True)
        self.assertEqual(
            hook_payload["events"],
            [
                "pull_request",
                "pull_request_review",
                "pull_request_approved",
                "pull_request_rejected",
                "pull_request_sync",
                "push",
            ],
        )
        # Malformed token with embedded newline fails closed without interpolating the raw token.
        with self.assertRaises(ValueError) as ctx_err:
            cfg_mod._validate_inputs(
                repo_slug="harbor/declarations",
                branch="main",
                webhook_url=webhook_url,
                status_context="workspace",
                secret="s3cr3t",
                token="SECRET-TOKEN-LINE1\nLINE2",
            )
        self.assertNotIn("SECRET-TOKEN", str(ctx_err.exception))
        self.assertEqual(
            hook_payload["config"],
            {"url": webhook_url, "content_type": "json", "secret": "s3cr3t"},
        )
        bp_payload = cfg_mod.build_branch_protection_payload(branch="main", status_context="workspace")
        self.assertEqual(
            bp_payload,
            {
                "rule_name": "main",
                "apply_to_admins": True,
                "enable_push": False,
                "enable_push_whitelist": False,
                "push_whitelist_usernames": [],
                "push_whitelist_teams": [],
                "push_whitelist_deploy_keys": False,
                "enable_merge_whitelist": False,
                "merge_whitelist_usernames": [],
                "merge_whitelist_teams": [],
                "enable_status_check": True,
                "status_check_contexts": ["workspace/check", "workspace/gate"],
                "required_approvals": 0,
                "enable_approvals_whitelist": False,
                "approvals_whitelist_username": [],
                "approvals_whitelist_teams": [],
                "block_on_rejected_reviews": False,
                "block_on_official_review_requests": False,
                "block_on_outdated_branch": True,
                "dismiss_stale_approvals": False,
                "ignore_stale_approvals": False,
                "require_signed_commits": False,
                "protected_file_patterns": "",
                "unprotected_file_patterns": "",
            },
        )

        class _FakeForgejoApi:
            def __init__(self) -> None:
                self.hooks: list[dict[str, Any]] = []
                self.bps: list[dict[str, Any]] = []
                self.calls: list[tuple[str, str]] = []
                self._next_hook_id = 0

            def request(
                self, method: str, path: str, body: dict[str, Any] | None = None
            ) -> tuple[int, Any]:
                self.calls.append((method, path))
                if path.endswith("/hooks"):
                    if method == "GET":
                        return 200, [json.loads(json.dumps(h)) for h in self.hooks]
                    if method == "POST" and body is not None:
                        self._next_hook_id += 1
                        rec = json.loads(json.dumps(body))
                        rec["id"] = self._next_hook_id
                        self.hooks.append(rec)
                        return 201, rec
                if "/hooks/" in path:
                    hid = int(path.rsplit("/", 1)[1])
                    if method == "DELETE":
                        for idx, h in enumerate(self.hooks):
                            if h["id"] == hid:
                                self.hooks.pop(idx)
                                return 204, None
                    if method == "PATCH" and body is not None:
                        # Real Forgejo PATCH /hooks/{id} only updates url and content_type
                        # inside config and ignores config.secret.
                        for h in self.hooks:
                            if h["id"] == hid:
                                for k, v in body.items():
                                    if k == "config" and isinstance(v, dict):
                                        cfg = dict(h.get("config") or {})
                                        for allowed in ("url", "content_type"):
                                            if allowed in v:
                                                cfg[allowed] = v[allowed]
                                        h["config"] = cfg
                                    else:
                                        h[k] = v
                                return 200, h
                if path.endswith("/branch_protections"):
                    if method == "GET":
                        return 200, [json.loads(json.dumps(bp)) for bp in self.bps]
                    if method == "POST" and body is not None:
                        self.bps.append(json.loads(json.dumps(body)))
                        return 201, body
                if "/branch_protections/" in path:
                    name = urllib.parse.unquote(path.rsplit("/", 1)[1])
                    if method == "DELETE":
                        for idx, bp in enumerate(self.bps):
                            if bp["rule_name"] == name:
                                self.bps.pop(idx)
                                return 204, None
                    if method == "PATCH" and body is not None:
                        for bp in self.bps:
                            if bp["rule_name"] == name:
                                bp.update(body)
                                return 200, bp
                return 404, None

        api = _FakeForgejoApi()
        self.assertEqual(
            cfg_mod.reconcile_webhook(api, repo_slug="harbor/declarations", webhook_url=webhook_url, secret="k1"),
            "created",
        )
        self.assertEqual(
            cfg_mod.reconcile_webhook(api, repo_slug="harbor/declarations", webhook_url=webhook_url, secret="k2"),
            "recreated",
        )
        self.assertEqual(len(api.hooks), 1)
        self.assertEqual(api.hooks[0]["config"]["secret"], "k2")
        self.assertIn(("DELETE", "/api/v1/repos/harbor/declarations/hooks/1"), api.calls)
        self.assertFalse(any(m == "PATCH" and "/hooks/" in p for m, p in api.calls))

        self.assertEqual(
            cfg_mod.reconcile_branch_protection(
                api, repo_slug="harbor/declarations", branch="main", status_context="workspace"
            ),
            "created",
        )
        # Seed stale/unsafe settings on the existing rule and verify recreate clears them completely.
        api.bps[0]["apply_to_admins"] = False
        api.bps[0]["enable_merge_whitelist"] = True
        api.bps[0]["merge_whitelist_usernames"] = ["controller-bot"]
        self.assertEqual(
            cfg_mod.reconcile_branch_protection(
                api, repo_slug="harbor/declarations", branch="main", status_context="workspace"
            ),
            "recreated",
        )
        self.assertEqual(len(api.bps), 1)
        self.assertTrue(api.bps[0]["apply_to_admins"])
        self.assertFalse(api.bps[0]["enable_merge_whitelist"])
        self.assertEqual(api.bps[0]["merge_whitelist_usernames"], [])
        self.assertIn(("DELETE", "/api/v1/repos/harbor/declarations/branch_protections/main"), api.calls)

        # core-up.sh must never default FORGEJO_ADMIN_TOKEN_FILE to CONTROLLER_GIT_TOKEN_FILE.
        core_up_text = (REPO_ROOT / "deploy" / "throwaway-host" / "scripts" / "core-up.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn('FORGEJO_ADMIN_TOKEN_FILE="${THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE:-}"', core_up_text)
        self.assertNotIn("FORGEJO_ADMIN_TOKEN_FILE=\"${THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE:-${CONTROLLER_GIT_TOKEN_FILE}}\"", core_up_text)
        self.assertIn("WARNING: [8/8] Skipping Forgejo webhook and branch protection", core_up_text)

        # Optional extra status contexts (e.g. bind/drift) are appended cleanly and fail closed on invalid syntax.
        bp_extra = cfg_mod.build_branch_protection_payload(
            branch="main",
            status_context="workspace",
            extra_status_contexts=["bind/drift", "workspace/check", "bind/drift"],
        )
        self.assertEqual(
            bp_extra["status_check_contexts"],
            ["workspace/check", "workspace/gate", "bind/drift"],
        )
        with self.assertRaisesRegex(ValueError, "invalid extra status context"):
            cfg_mod.build_branch_protection_payload(
                branch="main",
                status_context="workspace",
                extra_status_contexts=["bad context with space"],
            )
        # Reconcile MUST fail BEFORE calling GET/DELETE so invalid extra contexts never delete existing protection.
        calls_before = len(api.calls)
        with self.assertRaisesRegex(ValueError, "invalid extra status context"):
            cfg_mod.reconcile_branch_protection(
                api,
                repo_slug="harbor/declarations",
                branch="main",
                status_context="workspace",
                extra_status_contexts=["bad context with space"],
            )
        self.assertEqual(len(api.calls), calls_before)
        self.assertEqual(len(api.bps), 1)

    def test_extra_rule_release_keys_merge_and_fail_closed(self) -> None:
        render_mod = _load_render_core_module()
        pub_a = "11" * 32
        pub_b = "22" * 32
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            f1 = td_path / "trust-binding.json"
            f1.write_text(
                json.dumps(
                    {
                        "schema": "herkunft-trust/v1",
                        "keys": [
                            {
                                "id": "key:regelautor/team-a-1",
                                "scheme": "ed25519",
                                "public": pub_a,
                                "ownerRole": "regelautor",
                                "kinds": ["rule-release"],
                                "from": "2026-01-01T00:00:00Z",
                                "until": "2028-01-01T00:00:00Z",
                                "synthetic": True,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            f2 = td_path / "stage3-key.json"
            f2.write_text(
                json.dumps(
                    {
                        "schema": "herkunft-trust/v1",
                        "keys": [
                            {
                                "id": "key:regelautor/team-b-1",
                                "scheme": "ed25519",
                                "public": pub_b,
                                "kinds": ["rule-release"],
                                "from": "2026-01-01T00:00:00Z",
                                "revokedAfter": "2026-06-01T00:00:00Z",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            loaded = render_mod.load_extra_keys([f1, f2])
            self.assertEqual(len(loaded), 2)
            # Non-CellKeyList metadata (ownerRole, synthetic) is stripped cleanly while `revokedAfter` is preserved.
            self.assertEqual(
                set(loaded[0].keys()),
                {"from", "id", "kinds", "public", "scheme", "until"},
            )
            self.assertEqual(
                set(loaded[1].keys()),
                {"from", "id", "kinds", "public", "revokedAfter", "scheme"},
            )
            self.assertEqual(loaded[1]["revokedAfter"], "2026-06-01T00:00:00Z")

            _, vo, _, key_list_bytes = render_mod.build_core_artifacts(
                base_kernel_values=self.kernel_vals,
                base_installation_doc=self.inst_doc,
                pub_hex=TEST_PUB_HEX,
                chart_digest=TEST_CHART_DIGEST,
                controller_digest=TEST_CTRL_DIGEST,
                boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
                extra_keys=loaded,
            )
            kblock = vo["declarations"]["keys"]
            self.assertEqual(len(kblock["list"]["keys"]), 3)
            self.assertEqual(
                [k["id"] for k in kblock["list"]["keys"]],
                ["node-1", "key:regelautor/team-a-1", "key:regelautor/team-b-1"],
            )
            self.assertEqual(
                kblock["digest"],
                "sha256:" + hashlib.sha256(key_list_bytes).hexdigest(),
            )
            self.assertEqual(json.loads(key_list_bytes.decode("utf-8")), kblock["list"])

            # Duplicate key ID across files fails closed.
            with self.assertRaisesRegex(ValueError, "duplicate extra key id"):
                render_mod.load_extra_keys([f1, f1])

            # Duplicate JSON object keys fail closed.
            dup_json = td_path / "dup-json.json"
            dup_json.write_text(
                f'{{"id":"key:regelautor/dup","id":"key:regelautor/dup2","scheme":"ed25519","public":"{pub_a}","kinds":["rule-release"],"from":"2026-01-01T00:00:00Z"}}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                render_mod.load_extra_keys([dup_json])

            # Explicit `until: null`, invalid calendar date, and `until <= from` fail closed.
            for fname, body, pat in (
                (
                    "null-until.json",
                    {"id": "key:regelautor/null-u", "scheme": "ed25519", "public": pub_a, "kinds": ["rule-release"], "from": "2026-01-01T00:00:00Z", "until": None},
                    "must not be null",
                ),
                (
                    "null-revoked-after.json",
                    {"id": "key:regelautor/null-r", "scheme": "ed25519", "public": pub_a, "kinds": ["rule-release"], "from": "2026-01-01T00:00:00Z", "revokedAfter": None},
                    "must not be null",
                ),
                (
                    "revoked-before-from.json",
                    {"id": "key:regelautor/rev-before", "scheme": "ed25519", "public": pub_a, "kinds": ["rule-release"], "from": "2026-06-01T00:00:00Z", "revokedAfter": "2026-05-31T23:59:59Z"},
                    "at or after from",
                ),
                (
                    "revoked-bad-ts.json",
                    {"id": "key:regelautor/rev-bad", "scheme": "ed25519", "public": pub_a, "kinds": ["rule-release"], "from": "2026-06-01T00:00:00Z", "revokedAfter": "2026-06-01T00:00:00+00:00"},
                    "strict UTC RFC 3339",
                ),
                (
                    "bad-cal.json",
                    {"id": "key:regelautor/bad-cal", "scheme": "ed25519", "public": pub_a, "kinds": ["rule-release"], "from": "2026-02-30T00:00:00Z"},
                    "valid calendar RFC 3339",
                ),
                (
                    "inverted.json",
                    {"id": "key:regelautor/inv", "scheme": "ed25519", "public": pub_a, "kinds": ["rule-release"], "from": "2026-06-01T00:00:00Z", "until": "2026-06-01T00:00:00Z"},
                    "strictly later than from",
                ),
                (
                    "lower-z.json",
                    {"id": "key:regelautor/lowz", "scheme": "ed25519", "public": pub_a, "kinds": ["rule-release"], "from": "2026-01-01T00:00:00z"},
                    "strict UTC RFC 3339",
                ),
                (
                    "lower-t.json",
                    {"id": "key:regelautor/lowt", "scheme": "ed25519", "public": pub_a, "kinds": ["rule-release"], "from": "2026-01-01t00:00:00Z"},
                    "strict UTC RFC 3339",
                ),
                (
                    "offset-plus.json",
                    {"id": "key:regelautor/off", "scheme": "ed25519", "public": pub_a, "kinds": ["rule-release"], "from": "2026-01-01T00:00:00+00:00"},
                    "strict UTC RFC 3339",
                ),
                (
                    "ten-frac.json",
                    {"id": "key:regelautor/frac10", "scheme": "ed25519", "public": pub_a, "kinds": ["rule-release"], "from": "2026-01-01T00:00:00.1234567890Z"},
                    "strict UTC RFC 3339",
                ),
                (
                    "non-ascii-digit.json",
                    {"id": "key:regelautor/arabic", "scheme": "ed25519", "public": pub_a, "kinds": ["rule-release"], "from": "\u0662\u0660\u0662\u0666-01-01T00:00:00Z"},
                    "strict UTC RFC 3339",
                ),
                (
                    "inverted-nanos.json",
                    {"id": "key:regelautor/invn", "scheme": "ed25519", "public": pub_a, "kinds": ["rule-release"], "from": "2026-06-01T00:00:00.000000002Z", "until": "2026-06-01T00:00:00.000000001Z"},
                    "strictly later than from",
                ),
                (
                    "same-ms-nanos.json",
                    {"id": "key:regelautor/samems", "scheme": "ed25519", "public": pub_a, "kinds": ["rule-release"], "from": "2026-06-01T00:00:00.000000001Z", "until": "2026-06-01T00:00:00.000000002Z"},
                    "strictly later than from",
                ),
                (
                    "same-ms-upper-bound.json",
                    {"id": "key:regelautor/samems2", "scheme": "ed25519", "public": pub_a, "kinds": ["rule-release"], "from": "2026-06-01T00:00:00.001000000Z", "until": "2026-06-01T00:00:00.001999999Z"},
                    "strictly later than from",
                ),
            ):
                p = td_path / fname
                p.write_text(json.dumps(body), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, pat):
                    render_mod.load_extra_keys([p])

            # Valid UTC timestamps strictly separated by at least 1 ms after truncation pass cleanly.
            for fname, key_id, ts_from, ts_until in (
                ("valid-1ms.json", "key:regelautor/ms-ok", "2026-06-01T00:00:00.001Z", "2026-06-01T00:00:00.002Z"),
                (
                    "valid-nanos-1ms.json",
                    "key:regelautor/nanos-ms-ok",
                    "2026-06-01T00:00:00.001999999Z",
                    "2026-06-01T00:00:00.002000000Z",
                ),
            ):
                valid_ts = td_path / fname
                valid_ts.write_text(
                    json.dumps(
                        {
                            "id": key_id,
                            "scheme": "ed25519",
                            "public": pub_a,
                            "kinds": ["rule-release"],
                            "from": ts_from,
                            "until": ts_until,
                        }
                    ),
                    encoding="utf-8",
                )
                loaded_ts = render_mod.load_extra_keys([valid_ts])
                self.assertEqual(len(loaded_ts), 1)
                self.assertEqual(loaded_ts[0]["from"], ts_from)
                self.assertEqual(loaded_ts[0]["until"], ts_until)

        # Fail-closed rejections: colliding with node-1, non-rule-release kind, example-*, bad hex, >64 keys.
        for bad_keys, err_pat in (
            (
                [
                    {
                        "id": "node-1",
                        "scheme": "ed25519",
                        "public": pub_a,
                        "kinds": ["rule-release"],
                        "from": "2026-01-01T00:00:00Z",
                    }
                ],
                "collides with existing key id",
            ),
            (
                [
                    {
                        "id": "key:regelautor/bad-kind",
                        "scheme": "ed25519",
                        "public": pub_a,
                        "kinds": ["gate"],
                        "from": "2026-01-01T00:00:00Z",
                    }
                ],
                r"kinds must equal \['rule-release'\]",
            ),
            (
                [
                    {
                        "id": "example-key",
                        "scheme": "ed25519",
                        "public": pub_a,
                        "kinds": ["rule-release"],
                        "from": "2026-01-01T00:00:00Z",
                    }
                ],
                "example-",
            ),
            (
                [
                    {
                        "id": "key:regelautor/bad-hex",
                        "scheme": "ed25519",
                        "public": "not-hex",
                        "kinds": ["rule-release"],
                        "from": "2026-01-01T00:00:00Z",
                    }
                ],
                "64 lowercase hex",
            ),
            (
                [
                    {
                        "id": f"key:regelautor/overflow-{i}",
                        "scheme": "ed25519",
                        "public": f"{i:064x}",
                        "kinds": ["rule-release"],
                        "from": "2026-01-01T00:00:00Z",
                    }
                    for i in range(64)
                ],
                "exceeding max 64",
            ),
        ):
            with self.assertRaisesRegex(ValueError, err_pat):
                render_mod.build_core_artifacts(
                    base_kernel_values=self.kernel_vals,
                    base_installation_doc=self.inst_doc,
                    pub_hex=TEST_PUB_HEX,
                    chart_digest=TEST_CHART_DIGEST,
                    controller_digest=TEST_CTRL_DIGEST,
                    boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                    vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                    vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
                    extra_keys=bad_keys,
                )

    def test_makefile_exports_all_throwaway_acceptance_variables(self) -> None:
        mk = MAKEFILE.read_text(encoding="utf-8")
        for var in (
            "THROWAWAY_GATE_RULES_FILE",
            "THROWAWAY_EXTRA_KEYS_FILE",
            "THROWAWAY_MODULES_DIR",
            "THROWAWAY_FORGEJO_ADMIN_TOKEN_FILE",
            "THROWAWAY_CONFIGURE_FORGEJO_HOOKS",
            "THROWAWAY_GIT_STATUS_CONTEXT",
            "THROWAWAY_EXTRA_STATUS_CONTEXTS",
        ):
            self.assertIn(f"export {var}", mk, f"Makefile must export {var}")

    def test_wasm_module_configmaps_sharding_schema_and_fail_closed(self) -> None:
        render_mod = _load_render_core_module()
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            mod_dir = td_path / "mods"
            mod_dir.mkdir()
            # Two 400 KiB valid wasm headers -> must split across 2 deterministic ConfigMaps (<= 700 KiB each).
            payload_a = b"\x00asm\x01\x00\x00\x00" + (b"a" * (400 * 1024))
            payload_b = b"\x00asm\x01\x00\x00\x00" + (b"b" * (400 * 1024))
            payload_c = b"\x00asm\x01\x00\x00\x00" + (b"c" * 1024)
            (mod_dir / "alpha-1.0.0.wasm").write_bytes(payload_a)
            (mod_dir / "beta-2.0.0.wasm").write_bytes(payload_b)
            (mod_dir / "gamma-3.0.0.wasm").write_bytes(payload_c)

            names1, docs1 = render_mod.build_module_configmaps(
                mod_dir, core_release="nexus-core", namespace="ws-core"
            )
            names2, docs2 = render_mod.build_module_configmaps(
                mod_dir, core_release="nexus-core", namespace="ws-core"
            )
            self.assertEqual(names1, names2)
            self.assertEqual(docs1, docs2)
            self.assertEqual(len(names1), 2)
            self.assertEqual(len(docs1), 2)
            self.assertEqual(
                sorted(k for doc in docs1 for k in doc["binaryData"]),
                ["alpha-1.0.0.wasm", "beta-2.0.0.wasm", "gamma-3.0.0.wasm"],
            )
            for doc in docs1:
                self.assertEqual(doc["kind"], "ConfigMap")
                self.assertEqual(doc["metadata"]["namespace"], "ws-core")
                self.assertEqual(doc["metadata"]["labels"]["app.kubernetes.io/component"], "wasm-modules")
                self.assertEqual(doc["metadata"]["labels"]["app.kubernetes.io/instance"], "nexus-core")

            _, vo, _, _ = render_mod.build_core_artifacts(
                base_kernel_values=self.kernel_vals,
                base_installation_doc=self.inst_doc,
                pub_hex=TEST_PUB_HEX,
                chart_digest=TEST_CHART_DIGEST,
                controller_digest=TEST_CTRL_DIGEST,
                boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
                module_configmaps=names1,
            )
            self.assertEqual(vo["modules"], {"configMaps": names1})
            effective = _helm_coalesce_tables(KERNEL_CHART_LAYER0_DEFAULTS, vo)
            self.assertEqual(list(self.kernel_values_validator.iter_errors(effective)), [])

            # Fail-closed rejections: empty dir, symlink, subdirectory, non-wasm magic, bad name, >700 KiB.
            empty_dir = td_path / "empty"
            empty_dir.mkdir()
            with self.assertRaisesRegex(ValueError, "contains no .wasm"):
                render_mod.build_module_configmaps(empty_dir)

            bad_magic = td_path / "bad_magic"
            bad_magic.mkdir()
            (bad_magic / "bad-1.0.0.wasm").write_bytes(b"not-wasm")
            with self.assertRaisesRegex(ValueError, "valid WebAssembly binary"):
                render_mod.build_module_configmaps(bad_magic)

            bad_name = td_path / "bad_name"
            bad_name.mkdir()
            (bad_name / "Upper.wasm").write_bytes(b"\x00asm\x01\x00\x00\x00")
            with self.assertRaisesRegex(ValueError, "invalid wasm module filename"):
                render_mod.build_module_configmaps(bad_name)

            bad_sub = td_path / "bad_sub"
            bad_sub.mkdir()
            (bad_sub / "nested").mkdir()
            with self.assertRaisesRegex(ValueError, "subdirectories are refused"):
                render_mod.build_module_configmaps(bad_sub)

            bad_sym = td_path / "bad_sym"
            bad_sym.mkdir()
            (bad_sym / "link-1.0.0.wasm").symlink_to(mod_dir / "gamma-3.0.0.wasm")
            with self.assertRaisesRegex(ValueError, "symlinks are refused"):
                render_mod.build_module_configmaps(bad_sym)

            oversize = td_path / "oversize"
            oversize.mkdir()
            (oversize / "huge-1.0.0.wasm").write_bytes(b"\x00asm\x01\x00\x00\x00" + (b"x" * (701 * 1024)))
            with self.assertRaisesRegex(ValueError, "exceeds single ConfigMap raw budget"):
                render_mod.build_module_configmaps(oversize)

        # Duplicate / invalid module ConfigMap names refused fail-closed in build_core_artifacts.
        for bad_cms, pat in (
            (["dup-cm", "dup-cm"], "duplicate module ConfigMap"),
            (["BAD_UPPER"], "invalid module ConfigMap"),
        ):
            with self.assertRaisesRegex(ValueError, pat):
                render_mod.build_core_artifacts(
                    base_kernel_values=self.kernel_vals,
                    base_installation_doc=self.inst_doc,
                    pub_hex=TEST_PUB_HEX,
                    chart_digest=TEST_CHART_DIGEST,
                    controller_digest=TEST_CTRL_DIGEST,
                    boundary_chart_digest=TEST_BOUNDARY_CHART_DIGEST,
                    vcluster_chart_digest=TEST_VCLUSTER_CHART_DIGEST,
                    vcluster_ring1_chart_digest=TEST_VCLUSTER_RING1_CHART_DIGEST,
                    module_configmaps=bad_cms,
                )

        # Direct unit tests for `deployment_modules_converged` and `--check-deploy-modules` CLI.
        def _mk_deploy(gen: Any, obs_gen: Any, volumes: Any) -> dict[str, Any]:
            return {
                "metadata": {"generation": gen},
                "status": {"observedGeneration": obs_gen},
                "spec": {"template": {"spec": {"volumes": volumes}}},
            }

        projected_ab = {
            "name": "modules",
            "projected": {
                "sources": [
                    {"configMap": {"name": "cm-a"}},
                    {"configMap": {"name": "cm-b"}},
                ]
            },
        }
        self.assertTrue(
            render_mod.deployment_modules_converged(_mk_deploy(3, 3, [projected_ab]), ["cm-a", "cm-b"])
        )
        self.assertTrue(
            render_mod.deployment_modules_converged(
                _mk_deploy(
                    3,
                    3,
                    [
                        {
                            "name": "modules",
                            "projected": {
                                "sources": [
                                    {"configMap": {"name": "cm-a", "optional": False}},
                                ]
                            },
                        }
                    ],
                ),
                ["cm-a"],
            )
        )
        self.assertTrue(
            render_mod.deployment_modules_converged(_mk_deploy(2, 2, [{"name": "tmp", "emptyDir": {}}]), [])
        )
        self.assertTrue(
            render_mod.deployment_modules_converged(_mk_deploy(1, 1, None), [])
        )
        for label, dep_fixture, expected_cms in (
            ("stale-observed-generation", _mk_deploy(3, 2, [projected_ab]), ["cm-a", "cm-b"]),
            ("bool-generation", _mk_deploy(True, True, []), []),
            ("zero-generation", _mk_deploy(0, 0, []), []),
            ("empty-expected-forbids-modules-volume", _mk_deploy(2, 2, [{"name": "modules", "projected": {"sources": []}}]), []),
            ("empty-expected-forbids-emptydir-modules", _mk_deploy(2, 2, [{"name": "modules", "emptyDir": {}}]), []),
            ("non-empty-missing-modules-volume", _mk_deploy(2, 2, []), ["cm-a"]),
            ("duplicate-modules-volumes", _mk_deploy(2, 2, [projected_ab, projected_ab]), ["cm-a", "cm-b"]),
            ("wrong-order", _mk_deploy(2, 2, [projected_ab]), ["cm-b", "cm-a"]),
            (
                "non-projected-modules-volume",
                _mk_deploy(2, 2, [{"name": "modules", "configMap": {"name": "cm-a"}}]),
                ["cm-a"],
            ),
            (
                "extra-volume-field-alongside-projected",
                _mk_deploy(2, 2, [{**projected_ab, "emptyDir": {}}]),
                ["cm-a", "cm-b"],
            ),
            (
                "mixed-secret-source-in-projected",
                _mk_deploy(
                    2,
                    2,
                    [
                        {
                            "name": "modules",
                            "projected": {
                                "sources": [
                                    {"configMap": {"name": "cm-a"}},
                                    {"secret": {"name": "rogue-secret"}},
                                    {"configMap": {"name": "cm-b"}},
                                ]
                            },
                        }
                    ],
                ),
                ["cm-a", "cm-b"],
            ),
            (
                "configmap-and-secret-same-source-entry",
                _mk_deploy(
                    2,
                    2,
                    [
                        {
                            "name": "modules",
                            "projected": {
                                "sources": [
                                    {"configMap": {"name": "cm-a"}, "secret": {"name": "rogue"}},
                                ]
                            },
                        }
                    ],
                ),
                ["cm-a"],
            ),
            (
                "configmap-optional-true",
                _mk_deploy(
                    2,
                    2,
                    [
                        {
                            "name": "modules",
                            "projected": {
                                "sources": [
                                    {"configMap": {"name": "cm-a", "optional": True}},
                                ]
                            },
                        }
                    ],
                ),
                ["cm-a"],
            ),
            (
                "configmap-optional-int-zero",
                _mk_deploy(
                    2,
                    2,
                    [
                        {
                            "name": "modules",
                            "projected": {
                                "sources": [
                                    {"configMap": {"name": "cm-a", "optional": 0}},
                                ]
                            },
                        }
                    ],
                ),
                ["cm-a"],
            ),
            (
                "configmap-items-remap",
                _mk_deploy(
                    2,
                    2,
                    [
                        {
                            "name": "modules",
                            "projected": {
                                "sources": [
                                    {
                                        "configMap": {
                                            "name": "cm-a",
                                            "items": [{"key": "a.wasm", "path": "remapped.wasm"}],
                                        }
                                    },
                                ]
                            },
                        }
                    ],
                ),
                ["cm-a"],
            ),
        ):
            with self.subTest(deploy_modules_case=label):
                self.assertFalse(render_mod.deployment_modules_converged(dep_fixture, expected_cms))

        # Exercise CLI `--check-deploy-modules` end-to-end via stdin.
        cli_ok = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "render-core.py"), "--check-deploy-modules", "cm-a\ncm-b"],
            input=json.dumps(_mk_deploy(4, 4, [projected_ab])),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(cli_ok.returncode, 0, msg=cli_ok.stderr)
        cli_bad = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "render-core.py"), "--check-deploy-modules", ""],
            input=json.dumps(_mk_deploy(4, 4, [projected_ab])),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertNotEqual(cli_bad.returncode, 0)

        # core-up.sh uses server-side apply for module ConfigMaps (avoids etcd 1 MiB annotation bloat),
        # delegates Deployment convergence verification to `render-core.py --check-deploy-modules`,
        # scopes prune selector with app.kubernetes.io/instance, and uses pipe-free grep.
        core_up_src = (SCRIPTS_DIR / "core-up.sh").read_text(encoding="utf-8")
        self.assertIn("kubectl apply --server-side --field-manager=throwaway-core-modules", core_up_src)
        self.assertIn('render-core.py" --check-deploy-modules "$ACTIVE_MODULE_CMS" <<< "$DEPLOY_JSON"', core_up_src)
        self.assertIn("app.kubernetes.io/instance=${CORE_RELEASE}", core_up_src)
        self.assertIn('if ! grep -Fxq -- "$existing_cm" <<< "$ACTIVE_MODULE_CMS"; then', core_up_src)

    def test_live_host_stack_honors_kernel_image_dir_override(self) -> None:
        stack_src = (REPO_ROOT / "harness" / "probes" / "live_host" / "stack.py").read_text(
            encoding="utf-8"
        )
        self.assertIn('os.environ.get("KERNEL_IMAGE_DIR")', stack_src)

    def test_controller_oidc_scope_overlay_and_fail_closed(self) -> None:
        render_mod = _load_script_module("throwaway_render_core", SCRIPTS_DIR / "render-core.py")
        base_kv = yaml.safe_load((DEPLOY_DIR / "kernel-values.yaml").read_text(encoding="utf-8"))
        base_inst = yaml.safe_load(
            (DEPLOY_DIR / "installation-kernel.yaml").read_text(encoding="utf-8")
        )
        common = dict(
            base_kernel_values=base_kv,
            base_installation_doc=base_inst,
            pub_hex="ab" * 32,
            chart_digest="sha256:" + "1" * 64,
            controller_digest="sha256:" + "2" * 64,
            boundary_chart_digest="sha256:" + "3" * 64,
            vcluster_chart_digest="sha256:" + "4" * 64,
            vcluster_ring1_chart_digest="sha256:" + "5" * 64,
        )
        _, _, overlay, _ = render_mod.build_core_artifacts(
            **common,
            controller_oidc_scope="forgejo-api",
        )
        self.assertEqual(overlay["controller"].get("oidcScope"), "forgejo-api")
        self.assertNotIn("gitTokenSecret", overlay["controller"])

        _, _, overlay_dash, _ = render_mod.build_core_artifacts(
            **common,
            controller_oidc_scope="-forgejo",
        )
        self.assertEqual(overlay_dash["controller"].get("oidcScope"), "-forgejo")

        # Verify `core-up.sh` passes `--controller-oidc-scope=` as a single joined token (so leading `-`
        # never breaks argparse) and fails closed on multi-line scopes BEFORE any cluster mutations.
        core_up_path = SCRIPTS_DIR / "core-up.sh"
        core_up_src = core_up_path.read_text(encoding="utf-8")
        self.assertIn('"--controller-oidc-scope=${CONTROLLER_OIDC_SCOPE}"', core_up_src)
        for bad_env_scope in (
            "forgejo-api\nkc-admin-api",
            "forgejo-api\nbad!!",
            " forgejo-api",
            "kc-admin-api",
        ):
            with self.subTest(core_up_bad_scope=bad_env_scope), tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                fake_chart = td_path / "kernel-chart"
                fake_chart.mkdir()
                (fake_chart / "Chart.yaml").write_text("apiVersion: v2\nname: kernel\nversion: 0.1.0\n", encoding="utf-8")
                fake_bin = td_path / "bin"
                fake_bin.mkdir()
                kubectl_log = td_path / "kubectl.log"
                fake_kubectl = fake_bin / "kubectl"
                fake_kubectl.write_text(
                    f"#!/bin/sh\necho \"$@\" >> {kubectl_log}\nexit 99\n",
                    encoding="utf-8",
                )
                fake_kubectl.chmod(0o755)
                env = os.environ.copy()
                env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
                env["KUBECONFIG"] = str(td_path / "kubeconfig")
                env["CONTROLLER_IMAGE_DIGEST"] = "sha256:" + ("a" * 64)
                env["KEY_STAND_IN_DIGEST"] = "sha256:" + ("b" * 64)
                env["KERNEL_CHART_DIR"] = str(fake_chart)
                env["THROWAWAY_CONTROLLER_OIDC_SCOPE"] = bad_env_scope
                proc = subprocess.run(
                    ["bash", str(core_up_path)],
                    cwd=REPO_ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, msg=f"core-up.sh must reject {bad_env_scope!r}")
                self.assertIn("THROWAWAY_CONTROLLER_OIDC_SCOPE", proc.stderr)
                self.assertFalse(
                    kubectl_log.exists(),
                    msg=f"core-up.sh mutated or called kubectl before rejecting {bad_env_scope!r}",
                )

        for bad_kwargs in (
            {"controller_oidc_scope": "kc-admin-api"},
            {"controller_oidc_scope": "realm-management"},
            {"controller_oidc_scope": "forgejo-api kc-admin-api"},
            {"controller_oidc_scope": "   "},
            {"controller_oidc_scope": "forgejo-api  extra"},
            {"controller_oidc_scope": "forgejo-api\r\n"},
            {"controller_oidc_scope": "forgejo-api\nkc-admin-api"},
            {"controller_oidc_scope": "forgejo%api"},
            {"controller_oidc_scope": "forgejo=api"},
            {"controller_oidc_scope": "forgejo;api"},
            {"controller_oidc_scope": 'forgejo"api'},
            {
                "controller_oidc_scope": "forgejo-api",
                "controller_git_token_secret": "git-api-token",
            },
        ):
            with self.subTest(bad_kwargs=bad_kwargs):
                with self.assertRaises(ValueError):
                    render_mod.build_core_artifacts(**common, **bad_kwargs)

    def test_kernel_k6_oidc_wiring_and_fail_closed(self) -> None:
        render_mod = _load_script_module("throwaway_render_core", SCRIPTS_DIR / "render-core.py")
        base_kv = yaml.safe_load((DEPLOY_DIR / "kernel-values.yaml").read_text(encoding="utf-8"))
        base_inst = yaml.safe_load(
            (DEPLOY_DIR / "installation-kernel.yaml").read_text(encoding="utf-8")
        )
        common = dict(
            base_kernel_values=base_kv,
            base_installation_doc=base_inst,
            pub_hex="ab" * 32,
            chart_digest="sha256:" + "1" * 64,
            controller_digest="sha256:" + "2" * 64,
            boundary_chart_digest="sha256:" + "3" * 64,
            vcluster_chart_digest="sha256:" + "4" * 64,
            vcluster_ring1_chart_digest="sha256:" + "5" * 64,
        )
        _, kv_ok, _, _ = render_mod.build_core_artifacts(
            **common,
            kernel_service_account="nexus-kernel",
            kernel_oidc_client_id="nexus-kernel",
            kernel_oidc_scope="forgejo-kernel-api",
        )
        self.assertEqual(kv_ok["serviceAccount"], "nexus-kernel")
        self.assertEqual(kv_ok["secrets"]["forgeToken"], "")
        self.assertEqual(
            kv_ok["forge"]["oidc"],
            {
                "clientId": "nexus-kernel",
                "scope": "forgejo-kernel-api",
                "tokenEndpoint": "",
            },
        )
        merged_ok = _helm_coalesce_tables(KERNEL_CHART_LAYER0_DEFAULTS, kv_ok)
        self.assertEqual(list(self.kernel_values_validator.iter_errors(merged_ok)), [])

        # Base template carrying non-empty secrets.forgeToken must be refused fail-closed.
        bad_base = copy.deepcopy(base_kv)
        bad_base["secrets"]["forgeToken"] = "forge-token"
        with self.assertRaises(ValueError):
            render_mod.build_core_artifacts(**{**common, "base_kernel_values": bad_base})

        for bad_kwargs in (
            {"kernel_service_account": ""},
            {"kernel_service_account": "default"},
            {"kernel_service_account": "Bad_SA"},
            {"kernel_oidc_client_id": ""},
            {"kernel_oidc_client_id": "nexus kernel"},
            {"kernel_oidc_scope": "kc-admin-api"},
            {"kernel_oidc_scope": "KC-ADMIN-API:extra"},
            {"kernel_oidc_scope": "realm-management"},
            {"kernel_oidc_scope": "forgejo-kernel-api realm-management.read"},
            {"kernel_oidc_scope": " forgejo-kernel-api"},
            {"kernel_oidc_scope": "forgejo-kernel-api\n"},
        ):
            with self.subTest(bad_kwargs=bad_kwargs):
                with self.assertRaises(ValueError):
                    render_mod.build_core_artifacts(**common, **bad_kwargs)

        # core-up.sh retires THROWAWAY_FORGE_TOKEN_FILE and rejects bad kernel OIDC env vars BEFORE kubectl.
        core_up_path = SCRIPTS_DIR / "core-up.sh"
        core_up_src = core_up_path.read_text(encoding="utf-8")
        self.assertNotIn("--forge-token-secret", core_up_src)
        self.assertNotIn("THROWAWAY_KERNEL_OIDC_TOKEN_ENDPOINT", core_up_src)
        self.assertIn('"--kernel-oidc-scope=${KERNEL_OIDC_SCOPE}"', core_up_src)
        for bad_env_key, bad_env_val in (
            ("THROWAWAY_FORGE_TOKEN_FILE", "/tmp/legacy-forge-token"),
            ("THROWAWAY_KERNEL_SERVICE_ACCOUNT", "default"),
            ("THROWAWAY_KERNEL_SERVICE_ACCOUNT", "nexus-kernel\ninjected"),
            ("THROWAWAY_KERNEL_OIDC_CLIENT_ID", "nexus kernel"),
            ("THROWAWAY_KERNEL_OIDC_SCOPE", "kc-admin-api"),
            ("THROWAWAY_KERNEL_OIDC_SCOPE", "realm-management"),
            ("THROWAWAY_KERNEL_OIDC_SCOPE", "forgejo-kernel-api\nkc-admin-api"),
        ):
            with self.subTest(env_key=bad_env_key, env_val=bad_env_val), tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                fake_chart = td_path / "kernel-chart"
                fake_chart.mkdir()
                (fake_chart / "Chart.yaml").write_text("apiVersion: v2\nname: kernel\nversion: 0.2.12\n", encoding="utf-8")
                fake_bin = td_path / "bin"
                fake_bin.mkdir()
                kubectl_log = td_path / "kubectl.log"
                fake_kubectl = fake_bin / "kubectl"
                fake_kubectl.write_text(
                    f"#!/bin/sh\necho \"$@\" >> {kubectl_log}\nexit 99\n",
                    encoding="utf-8",
                )
                fake_kubectl.chmod(0o755)
                env = os.environ.copy()
                env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
                env["KUBECONFIG"] = str(td_path / "kubeconfig")
                env["CONTROLLER_IMAGE_DIGEST"] = "sha256:" + ("a" * 64)
                env["KEY_STAND_IN_DIGEST"] = "sha256:" + ("b" * 64)
                env["KERNEL_CHART_DIR"] = str(fake_chart)
                env[bad_env_key] = bad_env_val
                proc = subprocess.run(
                    ["bash", str(core_up_path)],
                    cwd=REPO_ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, msg=f"core-up.sh must reject {bad_env_key}={bad_env_val!r}")
                self.assertIn(bad_env_key, proc.stderr)
                self.assertFalse(
                    kubectl_log.exists(),
                    msg=f"core-up.sh called kubectl before rejecting {bad_env_key}={bad_env_val!r}",
                )


if __name__ == "__main__":
    unittest.main()
