#!/usr/bin/env python3
# Feature: WS-NC-5
"""Offline unit tests for harness/probes/zero_egress_ocr/verify.py (#166)."""

from __future__ import annotations

import copy
import errno
import json
from pathlib import Path
import shutil
import socket
import tempfile
import unittest
from unittest import mock

from harness.probes.zero_egress_ocr import verify as ocr_verify

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST_FIXTURE = (
    REPO_ROOT / "fixtures" / "nc5-synthesis" / "workloads" / "ocr-models-manifest.json"
)


class _FakeSocket:
    def __init__(self, *, connect_exc: BaseException | None = None) -> None:
        self._connect_exc = connect_exc

    def settimeout(self, _timeout: float) -> None:
        return None

    def connect(self, _addr: tuple[str, int]) -> None:
        if self._connect_exc is not None:
            raise self._connect_exc

    def send(self, _data: bytes) -> int:
        return 1

    def close(self) -> None:
        return None


class ZeroEgressOcrVerifierTest(unittest.TestCase):
    def setUp(self) -> None:
        self.base_manifest = json.loads(MANIFEST_FIXTURE.read_text(encoding="utf-8"))

    def test_repo_fixture_manifest_passes(self) -> None:
        self.assertEqual(ocr_verify.validate_model_manifest(self.base_manifest), [])

    def test_banned_models_and_licenses_trigger_explicit_denylist(self) -> None:
        cases = [
            ("tableformer-v1", "Apache-2.0"),
            ("tableformer_1.0", "Apache-2.0"),
            ("tableformer", "Apache-2.0"),
            ("tableformer-v2", "OpenRAIL-M"),
            ("tableformer-v2", "RAIL-M"),
            ("marker", "GPL-3.0"),
            ("marker-pdf", "Apache-2.0"),
            ("marker_pdf", "Apache-2.0"),
            ("surya", "GPL-3.0"),
            ("surya-ocr", "Apache-2.0"),
            ("surya_ocr", "Apache-2.0"),
            ("mineru", "AGPL-3.0"),
            ("magic-pdf", "Commercial"),
            ("magic_pdf", "Apache-2.0"),
        ]
        for model_id, lic in cases:
            with self.subTest(model_id=model_id, lic=lic):
                doc = copy.deepcopy(self.base_manifest)
                doc["models"][1]["modelId"] = model_id
                doc["models"][1]["license"] = lic
                errs = ocr_verify.validate_model_manifest(doc)
                self.assertTrue(
                    any("permanently banned" in e for e in errs),
                    msg=f"expected explicit denylist message for ({model_id}, {lic}), got {errs}",
                )

    def test_unknown_keys_bool_tier_autocommit_remote_uri_placeholder_sha_and_tier0_rejected(self) -> None:
        # 1. Unknown top-level key must fail closed.
        doc = copy.deepcopy(self.base_manifest)
        doc["fallbackModels"] = [{"modelId": "docling"}]
        self.assertTrue(any("unexpected top-level key" in e for e in ocr_verify.validate_model_manifest(doc)))

        # 2. Boolean tier (`True == 1` in Python) must fail closed.
        doc = copy.deepcopy(self.base_manifest)
        doc["models"][0]["tier"] = True
        self.assertTrue(any("integer tier" in e for e in ocr_verify.validate_model_manifest(doc)))

        # 3. Tier-2 olmocr-2-7b-1025 autoCommitNumeric=true and non-bool autoCommitNumeric on Tier-1 must fail.
        doc = copy.deepcopy(self.base_manifest)
        doc["models"][4]["autoCommitNumeric"] = True
        self.assertTrue(any("autoCommitNumeric: false" in e for e in ocr_verify.validate_model_manifest(doc)))

        doc = copy.deepcopy(self.base_manifest)
        doc["models"][0]["autoCommitNumeric"] = "yes"
        self.assertTrue(any("autoCommitNumeric must be a boolean" in e for e in ocr_verify.validate_model_manifest(doc)))

        # 4. Remote URI and path traversal localOciPath must fail.
        for bad_path in (
            "https://huggingface.co/model/weights.bin",
            "hf://ds4sd/docling",
            "s3://bucket/weights.bin",
            "/opt/ocr-models/../etc/passwd",
        ):
            with self.subTest(bad_path=bad_path):
                doc = copy.deepcopy(self.base_manifest)
                doc["models"][0]["localOciPath"] = bad_path
                self.assertTrue(ocr_verify.validate_model_manifest(doc))

        # 5. Placeholder or empty-file SHA-256 must fail.
        for bad_sha in ("0" * 64, "a" * 64, ocr_verify.EMPTY_SHA256, "not-a-sha"):
            with self.subTest(bad_sha=bad_sha):
                doc = copy.deepcopy(self.base_manifest)
                doc["models"][0]["sha256"] = bad_sha
                self.assertTrue(ocr_verify.validate_model_manifest(doc))

        # 6. Missing tier0.poppler metadata or disabled flags must fail.
        doc = copy.deepcopy(self.base_manifest)
        del doc["tier0"]
        self.assertTrue(ocr_verify.validate_model_manifest(doc))

        for flag in ("zeroEgress", "verifyDigestsOnBoot"):
            doc = copy.deepcopy(self.base_manifest)
            doc[flag] = False
            self.assertTrue(ocr_verify.validate_model_manifest(doc))

    def test_verify_airgapped_egress_blocked_fails_closed_on_eth0_timeout_or_nxdomain(self) -> None:
        # 1. Strictly air-gapped: `lo`-only + ENETUNREACH on TCP/UDP + EAI_AGAIN on DNS -> passes.
        enet = OSError(errno.ENETUNREACH, "Network is unreachable")
        eai_again = socket.gaierror(socket.EAI_AGAIN, "Try again")
        with (
            mock.patch.object(ocr_verify.os, "listdir", return_value=["lo"]),
            mock.patch.object(ocr_verify.socket, "socket", side_effect=lambda *a, **k: _FakeSocket(connect_exc=enet)),
            mock.patch.object(ocr_verify.socket, "getaddrinfo", side_effect=eai_again),
        ):
            ok, outcomes = ocr_verify.verify_airgapped_egress_blocked()
            self.assertTrue(ok, msg=f"expected pass under strict air-gap, got {outcomes}")

        # 2. Non-loopback interface (`eth0`) present -> MUST FAIL!
        with (
            mock.patch.object(ocr_verify.os, "listdir", return_value=["lo", "eth0"]),
            mock.patch.object(ocr_verify.socket, "socket", side_effect=lambda *a, **k: _FakeSocket(connect_exc=enet)),
            mock.patch.object(ocr_verify.socket, "getaddrinfo", side_effect=eai_again),
        ):
            ok, _ = ocr_verify.verify_airgapped_egress_blocked()
            self.assertFalse(ok, msg="eth0 interface must fail air-gap check")

        # 3. Socket timeout (open network blackhole) -> MUST FAIL!
        with (
            mock.patch.object(ocr_verify.os, "listdir", return_value=["lo"]),
            mock.patch.object(
                ocr_verify.socket,
                "socket",
                side_effect=lambda *a, **k: _FakeSocket(connect_exc=TimeoutError("timed out")),
            ),
            mock.patch.object(ocr_verify.socket, "getaddrinfo", side_effect=eai_again),
        ):
            ok, _ = ocr_verify.verify_airgapped_egress_blocked()
            self.assertFalse(ok, msg="socket timeout must fail air-gap check")

        # 4. DNS EAI_NONAME (NXDOMAIN from live resolver) -> MUST FAIL!
        with (
            mock.patch.object(ocr_verify.os, "listdir", return_value=["lo"]),
            mock.patch.object(ocr_verify.socket, "socket", side_effect=lambda *a, **k: _FakeSocket(connect_exc=enet)),
            mock.patch.object(
                ocr_verify.socket,
                "getaddrinfo",
                side_effect=socket.gaierror(socket.EAI_NONAME, "Name or service not known"),
            ),
        ):
            ok, _ = ocr_verify.verify_airgapped_egress_blocked()
            self.assertFalse(ok, msg="DNS EAI_NONAME (NXDOMAIN) must fail air-gap check")

    def test_verify_baked_model_digests_passes_clean_and_refuses_tamper_symlink_and_parent_symlink(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-nc5-unit-") as td:
            root = Path(td)
            manifest = ocr_verify._seed_baked_models_tree(root)
            ocr_verify.verify_baked_model_digests_on_disk(manifest, root_prefix=root)

            # 1-byte tamper must fail closed with SHA-256 mismatch.
            target = root / "opt" / "ocr-models" / "tableformer-v2" / "weights.onnx"
            original = target.read_bytes()
            target.write_bytes(original[:-1] + bytes([original[-1] ^ 0x01]))
            with self.assertRaisesRegex(ocr_verify.OcrManifestError, "SHA-256 mismatch"):
                ocr_verify.verify_baked_model_digests_on_disk(manifest, root_prefix=root)
            target.write_bytes(original)

            # Symlinked model weight file must fail closed.
            real_copy = root / "real-weights.onnx"
            real_copy.write_bytes(original)
            target.unlink()
            target.symlink_to(real_copy)
            with self.assertRaisesRegex(ocr_verify.OcrManifestError, "symlink"):
                ocr_verify.verify_baked_model_digests_on_disk(manifest, root_prefix=root)
            target.unlink()
            target.write_bytes(original)

            # Symlinked parent directory must also fail closed.
            real_dir = root / "external-tf2"
            real_dir.mkdir()
            (real_dir / "weights.onnx").write_bytes(original)
            tf2_dir = root / "opt" / "ocr-models" / "tableformer-v2"
            shutil.rmtree(tf2_dir)
            tf2_dir.symlink_to(real_dir)
            with self.assertRaisesRegex(ocr_verify.OcrManifestError, "symlink"):
                ocr_verify.verify_baked_model_digests_on_disk(manifest, root_prefix=root)
            tf2_dir.unlink()
            tf2_dir.mkdir()
            (tf2_dir / "weights.onnx").write_bytes(original)

            # Missing Poppler GPL-2.0 written source offer must fail closed.
            offer = root / "opt" / "ocr-models" / "notices" / "POPPLER-GPL-2.0-SOURCE-OFFER.txt"
            offer.unlink()
            with self.assertRaisesRegex(ocr_verify.OcrManifestError, "missing"):
                ocr_verify.verify_baked_model_digests_on_disk(manifest, root_prefix=root)

    def test_synthetic_tariff_pdf_generation_and_optional_poppler_per_row_crops(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-nc5-pdf-") as td:
            tmp = Path(td)
            pdf = tmp / "tariff.pdf"
            ocr_verify.generate_synthetic_scanned_tariff_pdf(pdf)
            raw = pdf.read_bytes()
            self.assertTrue(raw.startswith(b"%PDF-1.4\n"))
            self.assertIn(b"TARIFVERTRAG MUSTER-METALL 2026", raw)
            self.assertIn(b"xref\n", raw)
            self.assertTrue(raw.endswith(b"%%EOF\n"))

            if shutil.which("pdftotext") and shutil.which("pdftoppm"):
                ast_doc = ocr_verify.extract_scanned_tariff_ast(pdf, tmp)
                self.assertEqual(ast_doc["schema"], "normative-ast/v1")
                self.assertEqual(len(ast_doc["nodes"]), 2)
                n0, n1 = ast_doc["nodes"]
                self.assertEqual(n0["label"], "EG-05")
                self.assertEqual(n0["monthlyEur"], 3450)
                self.assertEqual(n1["label"], "EG-06")
                self.assertEqual(n1["monthlyEur"], 3890)
                self.assertNotEqual(
                    n0["visualAnchor"]["cropSha256"],
                    n1["visualAnchor"]["cropSha256"],
                    msg="each tariff row must carry a distinct 300-DPI PNG crop anchor",
                )
                for node in (n0, n1):
                    anchor = node["visualAnchor"]
                    self.assertEqual(anchor["dpi"], 300)
                    self.assertEqual(anchor["cropBoxPx"]["width"], 1920)
                    self.assertEqual(anchor["cropBoxPx"]["height"], 72)
                    self.assertRegex(anchor["cropSha256"], r"^sha256:[0-9a-f]{64}$")

    def test_python_alpine_image_ref_reads_digest_pin_from_deps_txt(self) -> None:
        ref = ocr_verify.python_alpine_image_ref(REPO_ROOT)
        self.assertTrue(ref.startswith("docker.io/library/python:"))
        self.assertIn("@sha256:", ref)


if __name__ == "__main__":
    unittest.main()
