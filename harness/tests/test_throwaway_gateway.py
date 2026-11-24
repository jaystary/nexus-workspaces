#!/usr/bin/env python3
# Feature: WS2c
"""Offline checks for the throwaway-host Core Gateway add-on (deploy/throwaway-gateway)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "deploy" / "throwaway-gateway"
DEPS_FILE = REPO_ROOT / "deps.txt"
MAKEFILE = REPO_ROOT / "Makefile"
TEST_BOUNDARY_COMPLETE = REPO_ROOT / "charts" / "tests" / "test_boundary_complete.py"

DIGEST_RE = re.compile(r"^[^@\s]+@sha256:[0-9a-f]{64}$")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _load_boundary_complete() -> Any:
    spec = importlib.util.spec_from_file_location("nexus_ws2c_bc", TEST_BOUNDARY_COMPLETE)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {TEST_BOUNDARY_COMPLETE}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _deps_images() -> dict[str, str]:
    images: dict[str, str] = {}
    for raw in DEPS_FILE.read_text(encoding="utf-8").splitlines():
        parts = [p.strip() for p in raw.split("|")]
        if raw.lstrip().startswith("#") or len(parts) != 9 or parts[0] != "image":
            continue
        images[parts[1]] = f"{parts[1]}:{parts[2]}"
    return images


class ThrowawayGatewayAddonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("helm") is None:
            raise RuntimeError("helm CLI is required for harness/tests/test_throwaway_gateway.py")
        cls.bc = _load_boundary_complete()
        cls.params_validator = cls.bc.load_crd_validator("agentgateway-agentgatewayparameters.yaml", "v1alpha1")
        cls.backend_validator = cls.bc.load_crd_validator("agentgateway-agentgatewaybackends.yaml", "v1alpha1")
        cls.policy_validator = cls.bc.AGENTGATEWAY_POLICY_CRD_VALIDATOR
        cls.httproute_validator = cls.bc.HTTPROUTE_CRD_VALIDATOR

    def test_crd_provenance_and_sha256_digests_match_disk_exactly(self) -> None:
        prov_path = CHART_DIR / "crds-provenance.json"
        prov = json.loads(prov_path.read_text(encoding="utf-8"))
        self.assertEqual(prov.get("feature"), "WS2c")
        crds_meta = prov["crds"]
        disk_files = sorted(p.name for p in (CHART_DIR / "crds").glob("*.yaml"))
        self.assertEqual(sorted(crds_meta.keys()), disk_files)
        self.assertEqual(len(disk_files), 6)
        for fname, entry in crds_meta.items():
            actual = "sha256:" + hashlib.sha256((CHART_DIR / "crds" / fname).read_bytes()).hexdigest()
            self.assertEqual(actual, entry["sha256"], f"CRD digest mismatch for {fname}")
            self.assertEqual(entry["license"], "Apache-2.0")

    def test_helm_lint_render_crd_schemas_spiffe_2a_and_deps_digests(self) -> None:
        lint = subprocess.run(["helm", "lint", str(CHART_DIR)], capture_output=True, text=True, check=False)
        self.assertEqual(lint.returncode, 0, f"helm lint failed:\n{lint.stdout}\n{lint.stderr}")

        tmpl = subprocess.run(
            ["helm", "template", "throwaway-gateway", str(CHART_DIR)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(tmpl.returncode, 0, f"helm template failed:\n{tmpl.stderr}")
        docs = [d for d in yaml.safe_load_all(tmpl.stdout) if d is not None]
        self.assertGreaterEqual(len(docs), 20)

        # Validate every rendered gateway CRD against pinned v1.7.0 OpenAPI schemas.
        for doc in docs:
            kind = doc.get("kind")
            if kind == "AgentgatewayParameters":
                self.assertEqual(list(self.params_validator.iter_errors(doc)), [])
            elif kind == "AgentgatewayBackend":
                self.assertEqual(list(self.backend_validator.iter_errors(doc)), [])
            elif kind == "AgentgatewayPolicy":
                self.assertEqual(list(self.policy_validator.iter_errors(doc)), [])
            elif kind == "HTTPRoute":
                self.assertEqual(list(self.httproute_validator.iter_errors(doc)), [])

        # Verify every container image and AgentgatewayParameters proxy image is digest-pinned and matches deps.txt.
        deps_imgs = _deps_images()
        seen_imgs: set[str] = set()
        for doc in docs:
            if doc.get("kind") == "Deployment":
                for ctr in doc["spec"]["template"]["spec"]["containers"]:
                    img = ctr["image"]
                    self.assertRegex(img, DIGEST_RE)
                    repo = img.split(":", 1)[0]
                    self.assertIn(repo, deps_imgs, f"image repo {repo!r} missing from deps.txt")
                    self.assertEqual(img, deps_imgs[repo], f"image {img!r} drifted from deps.txt")
                    seen_imgs.add(repo)
                    sc = ctr.get("securityContext") or {}
                    self.assertIs(sc.get("allowPrivilegeEscalation"), False)
                    self.assertIs(sc.get("readOnlyRootFilesystem"), True)
                    self.assertEqual((sc.get("capabilities") or {}).get("drop"), ["ALL"])
            elif doc.get("kind") == "AgentgatewayParameters":
                im = doc["spec"]["image"]
                full = f"{im['registry']}/{im['repository']}:{im['tag']}@{im['digest']}"
                self.assertRegex(full, DIGEST_RE)
                repo = f"{im['registry']}/{im['repository']}"
                self.assertEqual(full, deps_imgs[repo])
                seen_imgs.add(repo)
                self.assertIs(doc["spec"]["spiffe"]["enabled"], True)

        self.assertEqual(
            seen_imgs,
            {
                "cr.agentgateway.dev/controller",
                "cr.agentgateway.dev/agentgateway",
                "docker.io/envoyproxy/ratelimit",
                "docker.io/valkey/valkey",
                "docker.io/library/python",
            },
        )

        # Verify GatewayClass uses agentgateway v1.7.0's exact controllerName and ClusterSPIFFEIDs carry DNS SANs.
        gw_classes = [d for d in docs if d.get("kind") == "GatewayClass"]
        self.assertEqual(len(gw_classes), 1)
        self.assertEqual(gw_classes[0]["spec"]["controllerName"], "agentgateway.dev/agentgateway")
        spiffe_ids = {d["metadata"]["name"]: d for d in docs if d.get("kind") == "ClusterSPIFFEID"}
        self.assertIn("model-gateway.ws-core.svc.cluster.local", spiffe_ids["throwaway-model-gateway"]["spec"]["dnsNameTemplates"])
        self.assertIn("gateway.workspace.svc", spiffe_ids["throwaway-model-gateway"]["spec"]["dnsNameTemplates"])
        self.assertIn("model-gateway-internal.ws-core.svc.cluster.local", spiffe_ids["throwaway-model-gateway-internal"]["spec"]["dnsNameTemplates"])

        # Verify strict SPIFFE-only 2A Gateway (only stream-mtls listener, zero fallback listener) and W9 separation.
        gws = {d["metadata"]["name"]: d for d in docs if d.get("kind") == "Gateway"}
        self.assertEqual(set(gws.keys()), {"model-gateway", "model-gateway-internal"})
        stream_listeners = gws["model-gateway"]["spec"]["listeners"]
        self.assertEqual(len(stream_listeners), 1)
        self.assertEqual(stream_listeners[0]["name"], "stream-mtls")
        self.assertEqual(
            stream_listeners[0]["tls"],
            {"mode": "Terminate", "options": {"agentgateway.dev/tls-certificate-source": "SPIFFE"}},
        )
        internal_listeners = gws["model-gateway-internal"]["spec"]["listeners"]
        self.assertEqual(len(internal_listeners), 1)
        self.assertEqual(internal_listeners[0]["name"], "kernel-mtls")
        self.assertEqual(
            internal_listeners[0]["tls"],
            {"mode": "Terminate", "options": {"agentgateway.dev/tls-certificate-source": "SPIFFE"}},
        )

        # Verify zero fixture names, zero host IPv4 literals (ignoring 0.0.0.0 bind), zero private keys.
        for path in sorted(CHART_DIR.rglob("*")):
            if not path.is_file() or path.parent.name == "crds":
                continue
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("PRIVATE KEY", text)
            for forbidden in ("nordwerk", "suedlicht", "lagerplanung", "versand"):
                self.assertNotIn(forbidden, text.lower(), f"W7 fixture name {forbidden!r} in {path}")
            for ip in IPV4_RE.findall(text):
                self.assertEqual(ip, "0.0.0.0", f"unexpected IPv4 {ip!r} in {path}")

        # Verify Makefile exposes throwaway-gateway-up / throwaway-gateway-down.
        mk = MAKEFILE.read_text(encoding="utf-8")
        self.assertIn("throwaway-gateway-up:", mk)
        self.assertIn("throwaway-gateway-down:", mk)


if __name__ == "__main__":
    unittest.main()
