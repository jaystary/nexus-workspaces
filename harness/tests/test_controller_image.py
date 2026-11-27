# Feature: WS-INST-1
"""Offline tests for two-build controller OCI archive digest comparison and planted-layer refusal."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
OCI_DIGESTS_PATH = REPO_ROOT / "controller" / "scripts" / "oci_digests.py"


def _load_oci_digests():
    spec = importlib.util.spec_from_file_location("oci_digests", OCI_DIGESTS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sha256_digest(payload: bytes) -> str:
    return f"sha256:{hashlib.sha256(payload).hexdigest()}"


def _write_synthetic_oci_tar(
    dest: Path,
    *,
    layers: list[bytes],
    corrupt_layer_index: int | None = None,
) -> None:
    blobs: dict[str, bytes] = {}
    layer_descs = []
    for idx, content in enumerate(layers):
        digest = _sha256_digest(content)
        stored = content + b"-tampered" if corrupt_layer_index == idx else content
        blobs[digest] = stored
        layer_descs.append(
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": digest,
                "size": len(content),
            }
        )

    config_bytes = json.dumps(
        {
            "architecture": "amd64",
            "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": [_sha256_digest(c) for c in layers]},
        },
        sort_keys=True,
    ).encode("utf-8")
    config_digest = _sha256_digest(config_bytes)
    blobs[config_digest] = config_bytes

    manifest_bytes = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": len(config_bytes),
            },
            "layers": layer_descs,
        },
        sort_keys=True,
    ).encode("utf-8")
    manifest_digest = _sha256_digest(manifest_bytes)
    blobs[manifest_digest] = manifest_bytes

    index_bytes = json.dumps(
        {
            "schemaVersion": 2,
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": manifest_digest,
                    "size": len(manifest_bytes),
                    "platform": {"os": "linux", "architecture": "amd64"},
                }
            ],
        },
        sort_keys=True,
    ).encode("utf-8")

    with tarfile.open(dest, "w") as tf:
        for name, data in [("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'), ("index.json", index_bytes)]:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        for digest, data in sorted(blobs.items()):
            hex_part = digest.split(":", 1)[1]
            info = tarfile.TarInfo(name=f"blobs/sha256/{hex_part}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


class ControllerImageDigestComparisonTest(unittest.TestCase):
    def test_identical_oci_archives_pass(self) -> None:
        mod = _load_oci_digests()
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "build-1.oci.tar"
            b = Path(tmp) / "build-2.oci.tar"
            layers = [b"distroless-base-layer", b"workspace-controller-binary"]
            _write_synthetic_oci_tar(a, layers=layers)
            _write_synthetic_oci_tar(b, layers=layers)

            matched, diffs, records = mod.compare_oci_archives(a, b)
            self.assertTrue(matched)
            self.assertEqual(diffs, [])
            self.assertGreaterEqual(len(records), 5)
            self.assertEqual(mod.main([str(a), str(b)]), 0)

    def test_planted_nondeterministic_layer_fails_closed(self) -> None:
        mod = _load_oci_digests()
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "build-1.oci.tar"
            b = Path(tmp) / "build-2.oci.tar"
            _write_synthetic_oci_tar(
                a, layers=[b"distroless-base-layer", b"workspace-controller-binary", b"nonce-1"]
            )
            _write_synthetic_oci_tar(
                b, layers=[b"distroless-base-layer", b"workspace-controller-binary", b"nonce-2"]
            )

            matched, diffs, _ = mod.compare_oci_archives(a, b)
            self.assertFalse(matched)
            joined = "\n".join(diffs)
            self.assertIn("layer[2]", joined)
            self.assertIn("manifest", joined)
            self.assertEqual(mod.main([str(a), str(b)]), 1)

    def test_corrupt_blob_digest_fails_closed(self) -> None:
        mod = _load_oci_digests()
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "build-1.oci.tar"
            b = Path(tmp) / "build-2.oci.tar"
            layers = [b"distroless-base-layer", b"workspace-controller-binary"]
            _write_synthetic_oci_tar(a, layers=layers)
            _write_synthetic_oci_tar(b, layers=layers, corrupt_layer_index=1)

            with self.assertRaisesRegex(ValueError, "corrupt OCI blob"):
                mod.compare_oci_archives(a, b)
            self.assertEqual(mod.main([str(a), str(b)]), 1)

    def test_build_script_supports_planted_nondeterministic_layer_and_two_builds(self) -> None:
        script = (REPO_ROOT / "controller" / "scripts" / "build-reproducible-image.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn("build_one 1", script)
        self.assertIn("build_one 2", script)
        self.assertIn("oci_digests.py", script)
        self.assertIn("--plant-nondeterministic", script)
        self.assertIn("rm -f \"$OUT_PATH\"", script)


if __name__ == "__main__":
    unittest.main()
