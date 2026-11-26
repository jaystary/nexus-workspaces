#!/usr/bin/env python3
# Feature: WS10a, WS8a, WS8b, WS8c
"""Offline unit and dry-run verification suite for harness/probes/e2e_kernel (runs in make pre-ci)."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any
import unittest
from unittest import mock
from urllib.parse import urlencode

import jsonschema
import yaml

from harness.probes.e2e_kernel.__main__ import main as e2e_cli_main
from harness.probes.e2e_kernel.kernel_client import (
    CAPABILITY_NAME,
    NO_READS_SUBJECT,
    OPERATOR_SUBJECT,
    build_native_kernel_node_input,
    capability_version_digest,
    subject_answer_digest,
)
from harness.probes.e2e_kernel.mocks import (
    MockForgejoServer,
    MockPodUsageSample,
    MockPrometheusServer,
    MockPullRequest,
)
from harness.probes.e2e_kernel.models import (
    DualPlaneE2eReport,
    E2eConfig,
    PINNED_KERNEL_COMMIT,
    ProcessEntry,
    TrackReport,
    compute_teardown_diff,
    measure_and_verify_kernel_pin,
    process_matches_binary,
    resolve_kernel_artifacts,
)
from harness.probes.e2e_kernel.pki import (
    canonical_gate_request_key,
    canonical_json_bytes,
    canonical_sha256_ref,
    compute_webhook_hmac_header,
    verify_c2sp_checkpoint_note,
)
from harness.probes.e2e_kernel.runner import DualPlaneE2eRunner, KERNEL_PHASES, STANDALONE_STEPS
from harness.probes.e2e_kernel.sandbox import (
    REPO_ROOT,
    build_synthetic_installation_doc,
    build_synthetic_stream_doc,
    rewrite_kubeconfig_local,
)


class TestE2eKernelOffline(unittest.TestCase):
    """Strictly offline verification of WS-INT-3 dual-plane harness contracts and mocks."""

    def test_dry_run_dual_standalone_and_kernel_plans(self) -> None:
        for mode, expected_tracks in (
            ("dual", ["standalone", "kernel-integrated"]),
            ("standalone", ["standalone"]),
            ("kernel", ["kernel-integrated"]),
        ):
            with self.subTest(mode=mode):
                cfg = E2eConfig(mode=mode, namespace="e2e-dry", dry_run=True, require_e2e_namespace_prefix=True)
                report = DualPlaneE2eRunner(cfg).run()
                self.assertEqual(report.status, "DRY_RUN", report.format_summary())
                self.assertEqual(report.pinned_kernel_commit, PINNED_KERNEL_COMMIT)
                self.assertIsNotNone(report.kernel_pin)
                assert report.kernel_pin is not None
                self.assertTrue(report.kernel_pin.verified)
                self.assertEqual([t.track_id for t in report.tracks], expected_tracks)
                for track in report.tracks:
                    if track.track_id == "standalone":
                        self.assertEqual(len(track.phases), len(STANDALONE_STEPS))
                        self.assertTrue(track.metadata.get("zeroKernel"))
                    else:
                        self.assertEqual(len(track.phases), len(KERNEL_PHASES))
                        self.assertTrue(track.metadata.get("kernelPinVerified"))
                parsed = json.loads(report.to_json())
                self.assertEqual(parsed["schema"], "workspaces-e2e/v1")
                self.assertTrue(parsed["kernelPinMeasurement"]["verified"])
                self.assertIn("verified=True", report.format_summary())

    def test_cli_dry_run_exits_zero_and_fails_nonzero_on_corrupt_pin(self) -> None:
        rc = e2e_cli_main(["--dry-run", "--mode", "dual", "--namespace", "e2e-dry", "--require-e2e-namespace-prefix"])
        self.assertEqual(rc, 0)

        # Point 11: positive control (unmodified external kernel-pin copy passes & writes report)
        # AND negative control (mutated subset_sha256 fails specifically on `openapi.subset_sha256 mismatch`).
        with tempfile.TemporaryDirectory(prefix="ws-e2e-badpin-") as tmpdir:
            tmp = Path(tmpdir)
            orig = json.loads((REPO_ROOT / "fixtures" / "kernel-contract" / "kernel-pin.json").read_text(encoding="utf-8"))
            good_pin = tmp / "good-pin.json"
            good_pin.write_text(json.dumps(orig), encoding="utf-8")
            good_report_out = tmp / "good-report.json"
            rc_good = e2e_cli_main(
                [
                    "--dry-run",
                    "--mode",
                    "kernel",
                    "--namespace",
                    "e2e-dry",
                    "--kernel-pin",
                    str(good_pin),
                    "--report-out",
                    str(good_report_out),
                ]
            )
            self.assertEqual(rc_good, 0)
            self.assertTrue(good_report_out.is_file())

            orig["openapi"]["subset_sha256"] = "0" * 64
            bad_pin = tmp / "bad-pin.json"
            bad_pin.write_text(json.dumps(orig), encoding="utf-8")
            bad_report = DualPlaneE2eRunner(
                E2eConfig(mode="kernel", namespace="e2e-dry", dry_run=True, kernel_pin_path=bad_pin)
            ).run()
            self.assertEqual(bad_report.status, "FAIL")
            self.assertIsNotNone(bad_report.kernel_pin)
            assert bad_report.kernel_pin is not None
            self.assertTrue(
                any("openapi.subset_sha256 mismatch" in e for e in bad_report.kernel_pin.errors),
                f"expected subset_sha256 mismatch error, got {bad_report.kernel_pin.errors}",
            )
            rc_bad = e2e_cli_main(["--dry-run", "--mode", "kernel", "--namespace", "e2e-dry", "--kernel-pin", str(bad_pin)])
            self.assertEqual(rc_bad, 1)

    def test_config_rejects_system_namespaces_non_e2e_prefix_and_dotted_factory(self) -> None:
        for bad_ns in ("default", "kube-system", "kube-public", "kube-node-lease"):
            with self.assertRaises(ValueError):
                E2eConfig(namespace=bad_ns, dry_run=False).validate()
        # Point 5: enforce ^e2e-* prefix when require_e2e_namespace_prefix=True.
        with self.assertRaises(ValueError):
            E2eConfig(namespace="prod-workload", dry_run=False, require_e2e_namespace_prefix=True).validate()
        E2eConfig(namespace="e2e-slot-3", dry_run=False, require_e2e_namespace_prefix=True).validate()
        with self.assertRaises(ValueError):
            E2eConfig(namespace="sandbox-ok", factory_name="a.b", dry_run=True).validate()
        with self.assertRaises(ValueError):
            E2eConfig(mode="unknown", dry_run=True).validate()

    def test_kernel_pin_measurement_fails_closed_on_binary_hash_mismatch_and_supports_handover_dir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-e2e-binpin-") as tmpdir:
            tmp = Path(tmpdir)
            fake_node = tmp / "kernel-node"
            fake_worker = tmp / "kernel-worker"
            fake_standin = tmp / "key-stand-in"
            fake_oa = tmp / "openapi.json"
            fake_node.write_bytes(b"not-the-real-kernel-node")
            fake_worker.write_bytes(b"not-the-real-kernel-worker")
            fake_standin.write_bytes(b"not-the-real-key-stand-in")
            fake_oa.write_bytes(b'{"openapi":"3.1.0"}')

            m = measure_and_verify_kernel_pin(
                kernel_node_bin=fake_node,
                kernel_worker_bin=fake_worker,
                key_stand_in_bin=fake_standin,
                openapi_json=fake_oa,
                require_binaries=True,
                require_worker=True,
                require_openapi=True,
            )
            self.assertFalse(m.verified)
            self.assertTrue(any("kernel_node_sha256" in e for e in m.errors))
            self.assertTrue(any("kernel_worker_sha256" in e for e in m.errors))
            self.assertTrue(any("key_stand_in_sha256" in e for e in m.errors))
            self.assertTrue(any("openapi.sha256 mismatch" in e for e in m.errors))
            self.assertEqual(m.kernel_node_sha256, hashlib.sha256(b"not-the-real-kernel-node").hexdigest())
            self.assertEqual(m.kernel_worker_sha256, hashlib.sha256(b"not-the-real-kernel-worker").hexdigest())

            # Explicit bare-binary pin with different hashes fails closed specifically on mismatch.
            orig = json.loads((REPO_ROOT / "fixtures" / "kernel-contract" / "kernel-pin.json").read_text(encoding="utf-8"))
            mismatch_doc = json.loads(json.dumps(orig))
            mismatch_doc["binaries"]["kernel_node_sha256"] = "a" * 64
            mismatch_doc["binaries"]["kernel_worker_sha256"] = "b" * 64
            mismatch_doc["binaries"]["key_stand_in_sha256"] = "c" * 64
            mismatch_pin = tmp / "mismatch-pin.json"
            mismatch_pin.write_text(json.dumps(mismatch_doc), encoding="utf-8")
            m_bad = measure_and_verify_kernel_pin(
                pin_path=mismatch_pin,
                kernel_node_bin=fake_node,
                kernel_worker_bin=fake_worker,
                key_stand_in_bin=fake_standin,
                openapi_json=fake_oa,
                require_binaries=True,
                require_worker=True,
                require_openapi=True,
            )
            self.assertFalse(m_bad.verified)
            self.assertTrue(any("kernel_node_sha256 mismatch" in e for e in m_bad.errors))
            self.assertTrue(any("kernel_worker_sha256 mismatch" in e for e in m_bad.errors))
            self.assertTrue(any("key_stand_in_sha256 mismatch" in e for e in m_bad.errors))
            self.assertTrue(any("openapi.sha256 mismatch" in e for e in m_bad.errors))

            # Synthetic handover directory + matching custom pin passes cleanly.
            orig["binaries"]["kernel_node_sha256"] = hashlib.sha256(fake_node.read_bytes()).hexdigest()
            orig["binaries"]["kernel_worker_sha256"] = hashlib.sha256(fake_worker.read_bytes()).hexdigest()
            orig["binaries"]["key_stand_in_sha256"] = hashlib.sha256(fake_standin.read_bytes()).hexdigest()
            orig["openapi"]["sha256"] = hashlib.sha256(fake_oa.read_bytes()).hexdigest()
            custom_pin = tmp / "handover-pin.json"
            custom_pin.write_text(json.dumps(orig), encoding="utf-8")

            cfg = E2eConfig(
                mode="kernel",
                namespace="e2e-handover",
                dry_run=True,
                kernel_handover_dir=tmp,
                kernel_pin_path=custom_pin,
            )
            hdir, kn, ks, kw, oa = resolve_kernel_artifacts(cfg, allow_default_handover_dir=False)
            self.assertEqual(hdir, tmp)
            self.assertEqual((kn, ks, kw, oa), (fake_node, fake_standin, fake_worker, fake_oa))
            ok_report = DualPlaneE2eRunner(cfg).run()
            self.assertEqual(ok_report.status, "DRY_RUN", ok_report.format_summary())
            assert ok_report.kernel_pin is not None
            self.assertTrue(ok_report.kernel_pin.verified)
            self.assertEqual(ok_report.kernel_pin.kernel_worker_sha256, orig["binaries"]["kernel_worker_sha256"])
            self.assertIn("worker_sha=", ok_report.format_summary())

            # Mutating kernel-worker after pinning fails closed in dry-run too.
            fake_worker.write_bytes(b"tampered-worker")
            bad_report = DualPlaneE2eRunner(cfg).run()
            self.assertEqual(bad_report.status, "FAIL")
            assert bad_report.kernel_pin is not None
            self.assertTrue(any("kernel_worker_sha256 mismatch" in e for e in bad_report.kernel_pin.errors))

            # Malformed multi-arch platform digest in kernel-pin.json fails closed.
            bad_plat_doc = json.loads(custom_pin.read_text(encoding="utf-8"))
            bad_plat_doc["binaries"]["image_platform_digests"]["linux/arm64"] = "sha256:not-hex"
            bad_plat_pin = tmp / "bad-plat-pin.json"
            bad_plat_pin.write_text(json.dumps(bad_plat_doc), encoding="utf-8")
            bad_plat_m = measure_and_verify_kernel_pin(pin_path=bad_plat_pin)
            self.assertFalse(bad_plat_m.verified)
            self.assertTrue(any("image_platform_digests" in e for e in bad_plat_m.errors))

    def test_synthetic_declarations_satisfy_draft_2020_12_schemas(self) -> None:
        inst_schema = json.loads((REPO_ROOT / "schemas" / "installation.schema.json").read_text(encoding="utf-8"))
        stream_schema = json.loads((REPO_ROOT / "schemas" / "stream.schema.json").read_text(encoding="utf-8"))
        inst_val = jsonschema.Draft202012Validator(inst_schema)
        stream_val = jsonschema.Draft202012Validator(stream_schema)

        for with_core in (False, True):
            doc = build_synthetic_installation_doc(
                installation_name="kestrel-sa" if not with_core else "kestrel-kn",
                factory_name="kestrel",
                label_prefix="e2e.kestrel.example.org",
                entry_domain="streams.kestrel.example.org",
                delivery_namespace="e2e-delivery",
                controller_namespace="e2e-ctrl",
                controller_sa="ws-controller-e2e",
                repo_slug="Kestrel-Org/Declarations",
                with_core=with_core,
                trust_domain="kestrel.example.org",
            )
            self.assertEqual(list(inst_val.iter_errors(doc)), [])
            stream_doc = build_synthetic_stream_doc(stream_name="sa-test01", uses_kernel=with_core)
            self.assertEqual(list(stream_val.iter_errors(stream_doc)), [])

    def test_canonical_json_gate_key_and_hmac_determinism(self) -> None:
        self.assertEqual(canonical_json_bytes({"b": 2, "a": [True, None, "x"]}), b'{"a":[true,null,"x"],"b":2}')
        with self.assertRaises(ValueError):
            canonical_json_bytes({"bad": 1.5})

        req = {
            "kind": "code",
            "factory": "kestrel",
            "stream": "kn-1",
            "task": "betrieb/kn-1",
            "objects": ["streams/kn-1.yaml"],
            "body": {
                "repository": "Kestrel-Org/Declarations",
                "pull_request": 101,
                "base_sha": "1" * 40,
                "head_sha": "2" * 40,
            },
            "time": 1_795_496_810_479,
        }
        k1 = canonical_gate_request_key(req, "spiffe://kestrel.example.org/controller/workspace")
        k2 = canonical_gate_request_key(req, "spiffe://kestrel.example.org/controller/workspace")
        k_other = canonical_gate_request_key(req, "spiffe://kestrel.example.org/stream/kn-1")
        self.assertTrue(k1.startswith("sha256:") and len(k1) == 71)
        self.assertEqual(k1, k2)
        self.assertNotEqual(k1, k_other)

        sig = compute_webhook_hmac_header(b"unit-secret", b'{"pull_request":{"number":1}}')
        self.assertTrue(sig.startswith("sha256=") and len(sig) == 71)
        self.assertTrue(subject_answer_digest("e2e-reviewer").startswith("hmac-sha256:"))

    def test_native_kernel_node_input_contains_all_1f31601_wires_without_shim(self) -> None:
        edge_keys = {"keys": [{"alg": "EdDSA", "crv": "Ed25519", "kid": "k1", "kty": "OKP", "use": "sig", "x": "AAAA"}]}
        node_input, key_list = build_native_kernel_node_input(
            factory="kestrel",
            trust_domain="kestrel.example.org",
            kernel_svid="spiffe://kestrel.example.org/kernel/node",
            controller_svid="spiffe://kestrel.example.org/controller/workspace",
            gateway_svid="spiffe://kestrel.example.org/core/gateway",
            stream_svid_pattern="spiffe://kestrel.example.org/stream/{stream}",
            spiffe_bundle_path="/tmp/bundle.pem",
            kernel_cert_path="/tmp/kernel.pem",
            kernel_key_path="/tmp/kernel.key",
            svid_dir_path="/tmp/svid",
            forge_repo_slug="Kestrel-Org/Declarations",
            forge_endpoint="127.0.0.1:18443",
            edge_issuer="https://id.kestrel.example.org/realms/kestrel",
            edge_audience="nexus-kernel",
            edge_keys=edge_keys,
            key_service_endpoint="127.0.0.1:19000",
            node_public_hex="ab" * 32,
        )
        # Verify #137 workloads, #138 usage_kinds, #139 chains.stream, #140 forge.repositories,
        # #170 top-level spiffe_id, #173 N55d read-right least privilege, and Phase 5 capability.
        self.assertEqual(node_input["spiffe_id"], "spiffe://kestrel.example.org/kernel/node")
        self.assertEqual(node_input["workloads"]["trust_domain"], "kestrel.example.org")
        self.assertEqual(node_input["forge"]["repositories"], ["Kestrel-Org/Declarations"])
        self.assertEqual(node_input["chains"]["stream"], "stream/{factory}/{stream}")
        self.assertIn("host_cpu", node_input["usage_kinds"])
        self.assertEqual(node_input["capabilities"][0]["name"], CAPABILITY_NAME)
        self.assertEqual(node_input["gate"]["digest"], canonical_sha256_ref(node_input["gate"]["rules"]))
        self.assertEqual(node_input["keys"]["digest"], canonical_sha256_ref(key_list))
        self.assertTrue(capability_version_digest().startswith("sha256:"))
        call_names = {c["call"] for c in node_input["calls"]}
        self.assertTrue(
            {"gate", "usage-append", "budgets", "stream-open", "stream-quiesce", "stream-resume", "authorize", "holds", "unused", "checkpoint"}.issubset(call_names)
        )
        # Point 8 + N55d: least-privilege controller SPIFFE subject holds ONLY the 5 controller calls
        # (NO `budgets`, and ZERO read rows `project`/`fold`/`records`/`mode`).
        ctrl_id = "spiffe://kestrel.example.org/controller/workspace"
        ctrl_calls = {c["call"] for c in node_input["calls"] if c["subject"] == ctrl_id}
        self.assertEqual(ctrl_calls, {"gate", "usage-append", "stream-open", "stream-quiesce", "stream-resume"})
        self.assertTrue({"project", "fold", "records", "mode"}.isdisjoint(ctrl_calls))
        # Stream-bound workload pattern holds ONLY Stream-scoped reads (`project`, `fold`, `records`), NEVER `mode` or `gate`.
        stream_pattern = "spiffe://kestrel.example.org/stream/{stream}"
        stream_calls = {c["call"] for c in node_input["calls"] if c["subject"] == stream_pattern}
        self.assertEqual(stream_calls, {"project", "fold", "records"})
        # Negative-control subject holds zero call rows.
        self.assertEqual([c for c in node_input["calls"] if c["subject"] == NO_READS_SUBJECT], [])
        op_calls = {c["call"] for c in node_input["calls"] if c["subject"] == OPERATOR_SUBJECT}
        self.assertIn("budgets", op_calls)
        self.assertIn("checkpoint", op_calls)
        # Point 9: D21 Class 3 rule requires 2 peer approvals for klasse >= 3.
        rules_by_name = {r["name"]: r for r in node_input["gate"]["rules"]["rules"]}
        self.assertIn("workspace-class3-two-approvals", rules_by_name)
        self.assertIn("klasse >= 3", rules_by_name["workspace-class3-two-approvals"]["gilt"])
        self.assertIn("evidenz.code.approved >= 2", rules_by_name["workspace-class3-two-approvals"]["regel"])

    def test_c2sp_checkpoint_note_ed25519_verification_and_tamper_rejection(self) -> None:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        except ImportError:
            self.skipTest("cryptography not installed in offline environment")

        origin = "kestrel.example.org/journal"
        priv = Ed25519PrivateKey.generate()
        pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        root_b64 = base64.b64encode(b"\x11" * 32).decode("ascii")
        body = f"{origin}\n42\n{root_b64}\n1795496810479\n"
        key_hash = hashlib.sha256(origin.encode("utf-8") + b"\n\x01" + pub_bytes).digest()[:4]
        sig = priv.sign(body.encode("utf-8"))
        sig_b64 = base64.b64encode(key_hash + sig).decode("ascii")
        note = f"{body}\n\u2014 {origin} {sig_b64}\n"

        ok, detail = verify_c2sp_checkpoint_note(note, origin, pub_bytes.hex())
        self.assertTrue(ok, detail)

        tampered = note.replace("\n42\n", "\n43\n")
        ok_bad, _ = verify_c2sp_checkpoint_note(tampered, origin, pub_bytes.hex())
        self.assertFalse(ok_bad)

    def test_mock_forgejo_and_prometheus_http_roundtrips(self) -> None:
        forge = MockForgejoServer(repo_slug="Kestrel-Org/Declarations")
        forge.register_commit_tree("1" * 40, {"installation.yaml": "schema: workspaces/v1\n", "streams/kn-1.yaml": "schema: workspaces/v1\n"})
        forge.register_pr(
            MockPullRequest(
                number=7,
                base_ref="main",
                base_sha="1" * 40,
                head_sha="2" * 40,
                reviews=[{"id": 1, "user": {"login": "rev"}, "state": "APPROVED", "commit_id": "2" * 40, "dismissed": False, "official": True, "stale": False}],
                commits=[{"sha": "2" * 40, "commit": {"verification": {"verified": True}}}],
                files=[{"filename": "streams/kn-1.yaml"}],
                extra_statuses=[{"context": "ci", "status": "success"}],
            )
        )
        forge.start()
        prom = MockPrometheusServer()
        prom.set_samples(
            [
                MockPodUsageSample(
                    namespace="stream-kn-1",
                    pod_name="vc-kn-1-0",
                    cpu_seconds="3.6",
                    memory_byte_seconds="104857600",
                    labels={"e2e.kestrel.example.org/task": "betrieb"},
                )
            ]
        )
        prom.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", forge.port, timeout=5.0)
            conn.request("GET", "/api/v1/repos/Kestrel-Org/Declarations/pulls/7")
            r = conn.getresponse()
            self.assertEqual(r.status, 200)
            self.assertEqual(json.loads(r.read())["number"], 7)

            conn.request("GET", "/api/v1/repos/Kestrel-Org/Declarations/git/trees/" + ("1" * 40))
            r_tree = conn.getresponse()
            self.assertEqual(r_tree.status, 200)
            tree_doc = json.loads(r_tree.read())
            self.assertFalse(tree_doc["truncated"])

            body = json.dumps({"context": "workspace/check", "state": "success", "description": "ok"}).encode()
            conn.request("POST", "/api/v1/repos/Kestrel-Org/Declarations/statuses/" + ("2" * 40), body=body, headers={"Content-Length": str(len(body))})
            r_post = conn.getresponse()
            self.assertEqual(r_post.status, 201)
            posted_check_id = json.loads(r_post.read())["id"]

            conn.request("GET", "/api/v1/repos/Kestrel-Org/Declarations/commits/" + ("2" * 40) + "/status?limit=50")
            r_st = conn.getresponse()
            self.assertEqual(r_st.status, 200)
            st_doc = json.loads(r_st.read())
            self.assertEqual(st_doc["state"], "success")
            ctxs = {s["context"]: s["status"] for s in st_doc["statuses"]}
            ids_before = {s["context"]: s["id"] for s in st_doc["statuses"]}
            self.assertEqual(ctxs, {"ci": "success", "workspace/check": "success"})
            self.assertEqual(ids_before["workspace/check"], posted_check_id)

            # Adding an alphabetically earlier failing status keeps existing IDs stable and updates combined state.
            fail_body = json.dumps({"context": "aa-lint", "state": "failure", "description": "lint failed"}).encode()
            conn.request("POST", "/api/v1/repos/Kestrel-Org/Declarations/statuses/" + ("2" * 40), body=fail_body, headers={"Content-Length": str(len(fail_body))})
            r_post_fail = conn.getresponse()
            self.assertEqual(r_post_fail.status, 201)
            posted_fail_id = json.loads(r_post_fail.read())["id"]

            conn.request("GET", "/api/v1/repos/Kestrel-Org/Declarations/commits/" + ("2" * 40) + "/status?limit=50")
            r_st2 = conn.getresponse()
            self.assertEqual(r_st2.status, 200)
            st_doc2 = json.loads(r_st2.read())
            self.assertEqual(st_doc2["state"], "failure")
            ids_after = {s["context"]: s["id"] for s in st_doc2["statuses"]}
            self.assertEqual(ids_after["ci"], ids_before["ci"])
            self.assertEqual(ids_after["workspace/check"], posted_check_id)
            self.assertEqual(ids_after["aa-lint"], posted_fail_id)
            conn.close()

            self.assertTrue(prom.base_url.endswith("/api/v1/query"))
            pconn = http.client.HTTPConnection("127.0.0.1", prom.port, timeout=5.0)
            q = urlencode({"query": 'sum by (pod) (increase(container_cpu_usage_seconds_total{namespace="stream-kn-1"}[1h]))', "time": "1700000000"})
            pconn.request("GET", f"/api/v1/query?{q}")
            pr = pconn.getresponse()
            self.assertEqual(pr.status, 200)
            pdoc = json.loads(pr.read())
            self.assertEqual(pdoc["data"]["result"][0]["value"][1], "3.6")
            pconn.close()
        finally:
            forge.stop()
            prom.stop()

    def test_missing_container_runtime_is_a_visible_skip_or_a_failure_when_required(self) -> None:
        reason = "no container runtime: `docker` is not on PATH"
        unused: dict[str, Any] = dict(
            tmp=Path("."), suffix="", pki=None, ctrl_env={}, kubeconfig=Path("."), controller_bin=Path("."),
            kernel_node_bin=Path("."), key_stand_in_bin=Path("."), base_decl={}, kn_stream="", changed={},
        )
        with mock.patch("harness.probes.e2e_kernel.runner.container_runtime_missing", return_value=reason):
            local = DualPlaneE2eRunner(E2eConfig(namespace="e2e-dry", dry_run=True))._run_real_forgejo_phase(**unused)
            required = DualPlaneE2eRunner(
                E2eConfig(namespace="e2e-dry", dry_run=True, require_container_runtime=True)
            )._run_real_forgejo_phase(**unused)
        self.assertEqual((local.status, local.detail), ("SKIPPED", reason))
        self.assertEqual(required.status, "FAIL")
        self.assertEqual([(c.name, c.passed) for c in required.checks], [("container_runtime_available", False)])

        # A skip is its own result: never PASS, with its reason in the summary; a failure still wins.
        passed = TrackReport(track_id="standalone", title="s", status="PASS", elapsed_ms=0)
        skipped = TrackReport(track_id="kernel-integrated", title="k", status="SKIPPED", elapsed_ms=0, phases=(local,))
        report = DualPlaneE2eReport.build(mode="dual", dry_run=False, namespace="e2e-x", elapsed_ms=0, tracks=[passed, skipped])
        self.assertEqual(report.status, "SKIPPED")
        self.assertIn(f"SKIPPED: {reason}", report.format_summary())
        failed = TrackReport(track_id="standalone", title="s", status="FAIL", elapsed_ms=0)
        self.assertEqual(
            DualPlaneE2eReport.build(mode="dual", dry_run=False, namespace="e2e-x", elapsed_ms=0, tracks=[failed, skipped]).status,
            "FAIL",
        )

    def test_forgejo_container_removed_on_interrupt_and_on_failing_teardown(self) -> None:
        runner = DualPlaneE2eRunner(E2eConfig(namespace="e2e-dry", dry_run=True, require_container_runtime=True))
        for start_error, stop_error, raised in (
            (KeyboardInterrupt(), None, KeyboardInterrupt),
            (RuntimeError("start failed"), subprocess.TimeoutExpired("kernel-node", 8), subprocess.TimeoutExpired),
        ):
            with self.subTest(raised=raised.__name__), tempfile.TemporaryDirectory() as tmp, mock.patch(
                "harness.probes.e2e_kernel.runner.container_runtime_missing", return_value=""
            ), mock.patch("harness.probes.e2e_kernel.runner.RealForgejo") as forge_cls, mock.patch(
                "harness.probes.e2e_kernel.runner._stop_process", side_effect=stop_error
            ):
                forge_cls.return_value.start.side_effect = start_error
                with self.assertRaises(raised):
                    runner._run_real_forgejo_phase(
                        tmp=Path(tmp), suffix="t", pki=mock.MagicMock(), ctrl_env={}, kubeconfig=Path(tmp),
                        controller_bin=Path(tmp), kernel_node_bin=Path(tmp), key_stand_in_bin=Path(tmp),
                        base_decl={}, kn_stream="kn", changed={},
                    )
                forge_cls.return_value.remove.assert_called_once()

    def test_mock_forgejo_pages_lists_like_forgejo(self) -> None:
        # Reference: Forgejo 17.0.1 run with `MAX_RESPONSE_ITEMS=2`, so pages are cut below `limit`.
        head = "2" * 40
        forge = MockForgejoServer(repo_slug="Kestrel-Org/Declarations", max_page_size=2)
        forge.register_pr(
            MockPullRequest(
                number=7,
                base_ref="main",
                base_sha="1" * 40,
                head_sha=head,
                reviews=[{"id": i, "user": {"login": f"rev-{i}"}, "state": "APPROVED", "commit_id": head} for i in range(5)],
                commits=[{"sha": f"{i:040x}", "commit": {"verification": {"verified": True}}} for i in range(3)],
                files=[{"filename": f"streams/s{i}.yaml"} for i in range(3)],
                extra_statuses=[{"context": f"ci-{i}", "status": "success"} for i in range(3)],
            )
        )
        forge.start()
        prefix = "/api/v1/repos/Kestrel-Org/Declarations"

        def get(target: str) -> tuple[str | None, object]:
            conn = http.client.HTTPConnection("127.0.0.1", forge.port, timeout=5.0)
            try:
                conn.request("GET", prefix + target)
                resp = conn.getresponse()
                return resp.getheader("X-Total-Count"), json.loads(resp.read())
            finally:
                conn.close()

        def read_all(path: str, pick=lambda doc: doc) -> tuple[list, int]:
            # As the paging kernel reads: `page`/`limit`, at most 20 pages, ends on the total or an empty page.
            items: list = []
            sep = "&" if "?" in path else "?"
            for page in range(1, 21):
                total, doc = get(f"{path}{sep}page={page}&limit=50")
                got = pick(doc) or []
                items.extend(got)
                if not got or (total is not None and len(items) >= int(total)):
                    return items, page
            self.fail(f"{path} did not end within 20 pages")

        try:
            reviews, pages = read_all("/pulls/7/reviews")
            self.assertEqual(([r["id"] for r in reviews], pages), ([0, 1, 2, 3, 4], 3))
            commits, _ = read_all("/pulls/7/commits?verification=true&files=false")
            self.assertEqual([c["sha"] for c in commits], [f"{i:040x}" for i in range(3)])
            files, _ = read_all("/pulls/7/files")
            self.assertEqual([f["filename"] for f in files], [f"streams/s{i}.yaml" for i in range(3)])
            statuses, pages = read_all(f"/commits/{head}/status", pick=lambda doc: doc["statuses"])
            self.assertEqual(([s["context"] for s in statuses], pages), (["ci-0", "ci-1", "ci-2"], 2))
            status_ids = [s.get("id") for s in statuses]
            self.assertTrue(all(isinstance(i, int) and i >= 1 for i in status_ids), f"status ids invalid: {status_ids}")
            self.assertEqual(len(set(status_ids)), len(status_ids), "paged status ids must be unique for pinned kernel")

            # A page shorter than `limit` is not the end; the total says more follows.
            total, first = get("/pulls/7/reviews?page=1&limit=50")
            self.assertEqual((total, len(first)), ("5", 2))
            # Past the end as Forgejo 17 answers: `[]` with the total, `null` for files, a combined status without total.
            self.assertEqual(get("/pulls/7/reviews?page=9&limit=50"), ("5", []))
            self.assertEqual(get("/pulls/7/files?page=9&limit=50"), ("3", None))
            total, empty_status = get(f"/commits/{head}/status?page=9&limit=50")
            self.assertIsNone(total)
            self.assertEqual((empty_status["total_count"], empty_status["statuses"]), (0, None))
        finally:
            forge.stop()

    def test_teardown_diff_detects_leaked_resources_and_processes(self) -> None:
        base_res = {("ConfigMap", "kube-root-ca.crt"): {}}
        base_procs = [ProcessEntry(1, "bwrap", "bwrap")]

        clean = compute_teardown_diff(base_res, dict(base_res), base_procs, list(base_procs))
        self.assertTrue(clean.ok)
        self.assertEqual(clean.leaked_resources, ())
        self.assertEqual(clean.leaked_processes, ())

        dirty_res = {("ConfigMap", "kube-root-ca.crt"): {}, ("Lease", "vcluster-vc-leak-controller"): {}}
        dirty_procs = [
            ProcessEntry(1, "bwrap", "bwrap"),
            ProcessEntry(50, "python3", "python3 -m harness.probes.e2e_kernel --kernel-node-bin /opt/kernel-node"),
            ProcessEntry(99, "kernel-node", "/opt/kernel-node --listen 127.0.0.1:0"),
        ]
        dirty = compute_teardown_diff(base_res, dirty_res, base_procs, dirty_procs)
        self.assertFalse(dirty.ok)
        self.assertEqual(dirty.leaked_resources, (("Lease", "vcluster-vc-leak-controller"),))
        self.assertEqual([p.pid for p in dirty.leaked_processes], [99])
        self.assertFalse(
            process_matches_binary(
                ProcessEntry(50, "python3", "python3 --kernel-node-bin /opt/kernel-node"),
                "kernel-node",
            )
        )
        self.assertTrue(
            process_matches_binary(
                ProcessEntry(99, "kernel-node", "/opt/kernel-node --listen 127.0.0.1:0"),
                "kernel-node",
            )
        )
        scan_err = compute_teardown_diff(
            base_res,
            dict(base_res),
            base_procs,
            list(base_procs),
            scan_errors=["ps failed (rc=1): permission denied"],
        )
        self.assertFalse(scan_err.ok)
        self.assertEqual(len(scan_err.scan_errors), 1)

    def test_rewrite_kubeconfig_local_strips_tls_server_name(self) -> None:
        raw = yaml.safe_dump(
            {
                "apiVersion": "v1",
                "clusters": [{"name": "vc", "cluster": {"server": "https://vc-x.agent3.svc:443", "tls-server-name": "old"}}],
                "users": [],
            }
        )
        rewritten = yaml.safe_load(rewrite_kubeconfig_local(raw, local_port=16443))
        self.assertEqual(rewritten["clusters"][0]["cluster"]["server"], "https://127.0.0.1:16443")
        self.assertNotIn("tls-server-name", rewritten["clusters"][0]["cluster"])


if __name__ == "__main__":
    unittest.main()
