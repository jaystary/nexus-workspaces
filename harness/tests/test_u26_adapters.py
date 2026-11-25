#!/usr/bin/env python3
# Feature: WS-ENT-1
"""Offline dry-run, `--host <file>` loading, and planted-fault tests for Proof H (`U26`)."""

from __future__ import annotations

import copy
from dataclasses import asdict
import json
from pathlib import Path
import shutil
import tempfile
import unittest

import yaml

from harness.probes.adapters import u26_binding_adapter as u26


class U26BindingAdapterProbeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("helm") is None:
            raise RuntimeError("helm CLI is required for test_u26_adapters")

    def test_dry_run_passes_all_five_proof_h_checks_and_emits_report(self) -> None:
        cfg = u26.default_dry_run_config()
        report = u26.run_dry_run(cfg)
        self.assertTrue(report.passed, f"U26 dry-run failed: {report.checks}")
        self.assertEqual(report.proof, "H-U26")
        self.assertEqual(report.mode, "dry-run")
        self.assertEqual(report.namespace, "adapter-probe-ref-pg")
        self.assertEqual(
            [c.check_id for c in report.checks],
            list(u26.PROOF_H_CHECK_IDS),
        )
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "u26-report.json"
            rc = u26.main(["--dry-run", "--adapter-name", "demo-pg", "--adapter-port", "8443", "--report-out", str(out_path)])
            self.assertEqual(rc, 0)
            parsed = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertTrue(parsed["passed"])
            self.assertEqual(parsed["adapter"], "demo-pg")
            self.assertEqual(parsed["namespace"], "adapter-demo-pg")

    def test_host_file_loader_and_live_requires_host_fail_closed(self) -> None:
        base = asdict(u26.default_dry_run_config())
        with tempfile.TemporaryDirectory() as td:
            host_yaml = Path(td) / "host.yaml"
            host_yaml.write_text(yaml.safe_dump(base, sort_keys=False), encoding="utf-8")
            loaded = u26.load_config_from_host_file(host_yaml)
            self.assertEqual(loaded, u26.default_dry_run_config())

            out_path = Path(td) / "report.json"
            rc = u26.main(["--dry-run", "--host", str(host_yaml), "--report-out", str(out_path)])
            self.assertEqual(rc, 0)

            bad_extra = Path(td) / "bad-extra.yaml"
            bad_extra.write_text(yaml.safe_dump({**base, "rogue": 1}), encoding="utf-8")
            with self.assertRaises(ValueError):
                u26.load_config_from_host_file(bad_extra)

        with self.assertRaises(SystemExit):
            u26.main([])

        # Verify probe source carries zero bash-only `/dev/tcp` traps.
        src = Path(u26.__file__).read_text(encoding="utf-8")
        self.assertNotIn("/dev/tcp/", src)

    def test_planted_faults_in_rendered_manifests_are_caught_fail_closed(self) -> None:
        cfg = u26.default_dry_run_config()
        active_docs = u26.render_adapter_manifests(cfg, lifecycle="active")
        disabled_docs = u26.render_adapter_manifests(cfg, lifecycle="disabled")

        # Fault (a): planting a secret volume on Deployment/binding-adapter fails check (a).
        bad_a = copy.deepcopy(active_docs)
        ad_dep = next(d for d in bad_a if d.get("kind") == "Deployment" and d["metadata"]["name"] == "binding-adapter")
        ad_dep["spec"]["template"]["spec"]["volumes"].append({"name": "leaked", "secret": {"secretName": "creds"}})
        checks_a = {c.check_id: c.passed for c in u26.verify_rendered_invariants(cfg, bad_a, disabled_docs)}
        self.assertFalse(checks_a["u26_a_secret_env_tls_verify_full_and_zero_db_svid"])

        # Fault (c): adding a wildcard DNS matchName in CiliumNetworkPolicy fails check (c).
        bad_c = copy.deepcopy(active_docs)
        cnp = next(d for d in bad_c if d.get("kind") == "CiliumNetworkPolicy")
        cnp["spec"]["egress"][0]["toPorts"][0]["rules"]["dns"].append({"matchName": "*.example.org"})
        checks_c = {c.check_id: c.passed for c in u26.verify_rendered_invariants(cfg, bad_c, disabled_docs)}
        self.assertFalse(checks_c["u26_c_adapter_and_db_egress_isolation_enforced"])

        # Fault (d): replacing kernel ingress with a Stream namespace fails check (d).
        bad_d = copy.deepcopy(active_docs)
        kern_np = next(d for d in bad_d if d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == "allow-kernel-ingress")
        kern_np["spec"]["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"] = "stream-probe"
        checks_d = {c.check_id: c.passed for c in u26.verify_rendered_invariants(cfg, bad_d, disabled_docs)}
        self.assertFalse(checks_d["u26_d_stream_ingress_refused_and_non_kernel_mtls_rejected"])

        # Fault (e): leaving ClusterSPIFFEID present in disabled render fails check (e).
        bad_e = copy.deepcopy(disabled_docs)
        spiffe_doc = next(d for d in active_docs if d.get("kind") == "ClusterSPIFFEID")
        bad_e.append(copy.deepcopy(spiffe_doc))
        checks_e = {c.check_id: c.passed for c in u26.verify_rendered_invariants(cfg, active_docs, bad_e)}
        self.assertFalse(checks_e["u26_e_disable_teardown_and_zero_leaked_resources"])

    def test_config_validation_refuses_invalid_inputs_fail_closed(self) -> None:
        base = asdict(u26.default_dry_run_config())
        bad_cases = [
            ("overlong-name", {"adapter_name": "a" * 46}),
            ("privileged-port", {"adapter_port": 443}),
            ("privileged-db-port", {"database_port": 80}),
            ("db-service-adapter-collision", {"database_service": "adapter"}),
            ("zero-digest-image", {"adapter_image": "reg.example/img:1@sha256:" + "0" * 64}),
            ("same-tls-and-db-secret", {"db_tls_secret_name": base["db_secret_name"]}),
            ("ca-cm-collision", {"db_ca_configmap_name": "reference-pg-init"}),
            ("empty-node-selector", {"node_selector": {}}),
        ]
        for label, overrides in bad_cases:
            with self.subTest(bad_config=label):
                cfg = u26.U26Config(**{**base, **overrides})
                with self.assertRaises(ValueError):
                    cfg.validate()


if __name__ == "__main__":
    unittest.main()
