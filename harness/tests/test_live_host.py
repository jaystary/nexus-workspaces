#!/usr/bin/env python3
# Feature: WS8a, WS8b, WS8c
"""Offline tests of the live host probe (harness/probes/live_host): its host file and the kernel input
it builds with the pin's builder, so a change of the pin's inputs fails `make pre-ci`, not a live run."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

import yaml

from harness.probes.e2e_kernel.pki import EphemeralE2ePki
from harness.probes.live_host.proofs import WS8B_ROWS
from harness.probes.live_host.stack import Host, kernel_node_input

HOST_FILE = Path(__file__).resolve().parents[1] / "probes" / "live_host" / "throwaway-host.yaml"


class LiveHostTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.doc = yaml.safe_load(HOST_FILE.read_text(encoding="utf-8"))

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _load(self, **changes: object) -> Host:
        path = self.dir / "host.yaml"
        path.write_text(yaml.safe_dump({**self.doc, **changes}), encoding="utf-8")
        return Host.load(path)

    def test_kernel_node_input_of_the_pin_names_the_rows_the_proofs_use(self) -> None:
        host = Host.load(HOST_FILE)
        pki = EphemeralE2ePki.generate(
            self.dir, trust_domain=host.trust_domain, stream_name=host.stream, oidc_issuer=host.issuer, oidc_audience="nexus-kernel"
        )
        node_input, key_list = kernel_node_input(host, pki, repo_slug=f"{host.prefix}org/declarations", node_public_hex="00" * 32)
        rows = {(c["call"], c["subject"]) for c in node_input["calls"]}
        for call, subject in WS8B_ROWS:
            self.assertIn((call, pki.controller_svid_id if subject == "controller" else subject), rows)
        self.assertEqual(node_input["forge"]["name"], host.forge_host)
        self.assertTrue(key_list)

        planted, _ = kernel_node_input(
            host, pki, repo_slug=f"{host.prefix}org/declarations", node_public_hex="00" * 32, plants=frozenset({"row-quiesce"})
        )
        self.assertNotIn("stream-quiesce", {c["call"] for c in planted["calls"]})

    def test_host_file_refuses_empty_prefix_and_system_or_base_namespaces(self) -> None:
        with self.assertRaisesRegex(ValueError, "prefix"):
            self._load(prefix="")
        # ("default" holds no '-', so no prefix admits it.)
        for namespace in ("kube-system", self.doc["forgejo"]["namespace"], self.doc["prometheus"]["namespace"]):
            pre = namespace.split("-")[0] + "-"
            names = {"stream": f"{pre}hold", "installation": f"{pre}live", "factory": f"{pre}factory"}
            with self.assertRaisesRegex(ValueError, "system or base namespace", msg=namespace):
                self._load(namespace=namespace, prefix=pre, **names)
        forgejo = {k: v for k, v in self.doc["forgejo"].items() if k != "targetPort"}
        with self.assertRaisesRegex(ValueError, "targetPort"):
            self._load(forgejo=forgejo)


if __name__ == "__main__":
    unittest.main()
