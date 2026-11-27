# Feature: WS-INST-1
"""Offline tests for two-build controller OCI archive digest comparison, edge cases, and build script behavior."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
OCI_DIGESTS_PATH = REPO_ROOT / "controller" / "scripts" / "oci_digests.py"
BUILD_SCRIPT_PATH = REPO_ROOT / "controller" / "scripts" / "build-reproducible-image.sh"


def _load_oci_digests():
    spec = importlib.util.spec_from_file_location("oci_digests", OCI_DIGESTS_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sha256_digest(payload: bytes) -> str:
    return f"sha256:{hashlib.sha256(payload).hexdigest()}"


def _make_manifest_blob(layers: list[bytes], blobs: dict[str, bytes], corrupt_layer_index: int | None = None) -> tuple[str, bytes]:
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
    return manifest_digest, manifest_bytes


def _write_synthetic_oci_tar(
    dest: Path,
    *,
    layers: list[bytes],
    corrupt_layer_index: int | None = None,
    include_oci_layout: bool = True,
    oci_layout_bytes: bytes = b'{"imageLayoutVersion":"1.0.0"}',
    duplicate_member: bool = False,
) -> None:
    blobs: dict[str, bytes] = {}
    manifest_digest, manifest_bytes = _make_manifest_blob(layers, blobs, corrupt_layer_index=corrupt_layer_index)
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
        entries: list[tuple[str, bytes]] = []
        if include_oci_layout:
            entries.append(("oci-layout", oci_layout_bytes))
        entries.append(("index.json", index_bytes))
        if duplicate_member:
            entries.append(("./index.json", index_bytes))
        for name, data in entries:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        for digest, data in sorted(blobs.items()):
            hex_part = digest.split(":", 1)[1]
            info = tarfile.TarInfo(name=f"blobs/sha256/{hex_part}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


def _write_nested_index_oci_tar(
    dest: Path,
    *,
    child_layer_sets: list[list[bytes]],
) -> None:
    blobs: dict[str, bytes] = {}
    child_descs = []
    for layers in child_layer_sets:
        m_digest, m_bytes = _make_manifest_blob(layers, blobs)
        child_descs.append(
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": m_digest,
                "size": len(m_bytes),
                "platform": {"os": "linux", "architecture": "amd64"},
            }
        )
    nested_index = json.dumps({"schemaVersion": 2, "manifests": child_descs}, sort_keys=True).encode("utf-8")
    nested_digest = _sha256_digest(nested_index)
    blobs[nested_digest] = nested_index

    root_index = json.dumps(
        {
            "schemaVersion": 2,
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.index.v1+json",
                    "digest": nested_digest,
                    "size": len(nested_index),
                }
            ],
        },
        sort_keys=True,
    ).encode("utf-8")

    with tarfile.open(dest, "w") as tf:
        for name, data in [("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'), ("index.json", root_index)]:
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
            self.assertGreaterEqual(len(records), 6)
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

    def test_missing_or_invalid_oci_layout_empty_nested_index_and_duplicate_members_fail_closed(self) -> None:
        mod = _load_oci_digests()
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Missing oci-layout.
            missing_layout = Path(tmp) / "missing-layout.oci.tar"
            _write_synthetic_oci_tar(missing_layout, layers=[b"layer-a"], include_oci_layout=False)
            with self.assertRaisesRegex(ValueError, "oci-layout"):
                mod.inspect_oci_archive(missing_layout)

            # 2. Wrong imageLayoutVersion.
            bad_layout = Path(tmp) / "bad-layout.oci.tar"
            _write_synthetic_oci_tar(
                bad_layout, layers=[b"layer-a"], oci_layout_bytes=b'{"imageLayoutVersion":"2.0.0"}'
            )
            with self.assertRaisesRegex(ValueError, "imageLayoutVersion"):
                mod.inspect_oci_archive(bad_layout)

            # 3. Duplicate tar member.
            dup_tar = Path(tmp) / "dup.oci.tar"
            _write_synthetic_oci_tar(dup_tar, layers=[b"layer-a"], duplicate_member=True)
            with self.assertRaisesRegex(ValueError, "duplicate entry"):
                mod.inspect_oci_archive(dup_tar)

            # 4. Empty nested OCI index.
            empty_index = Path(tmp) / "empty-index.oci.tar"
            _write_nested_index_oci_tar(empty_index, child_layer_sets=[])
            with self.assertRaisesRegex(ValueError, "non-empty manifests list"):
                mod.inspect_oci_archive(empty_index)

    def test_colliding_platform_descriptors_are_both_compared_without_overwrite(self) -> None:
        mod = _load_oci_digests()
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "multi-a.oci.tar"
            b = Path(tmp) / "multi-b.oci.tar"
            # Two descriptors share linux/amd64; only the earlier descriptor differs.
            _write_nested_index_oci_tar(a, child_layer_sets=[[b"first-a"], [b"second-same"]])
            _write_nested_index_oci_tar(b, child_layer_sets=[[b"first-b"], [b"second-same"]])

            matched, diffs, _ = mod.compare_oci_archives(a, b)
            self.assertFalse(matched)
            self.assertTrue(any("linux/amd64[0]" in d for d in diffs), diffs)

    def test_build_script_isolates_builders_and_removes_output_on_planted_mismatch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-build-stub-") as tmp:
            tmp_path = Path(tmp)
            stub_bin = tmp_path / "bin"
            stub_bin.mkdir()
            log_path = tmp_path / "docker.log"
            out_path = tmp_path / "out" / "workspace-controller.oci.tar"
            buildx_dir = tmp_path / "buildx"
            buildx_dir.mkdir()

            stub_docker = stub_bin / "docker"
            stub_docker.write_text(
                f"""#!{sys.executable}
import hashlib, io, json, os, pathlib, sys, tarfile

log_file = pathlib.Path(os.environ["STUB_DOCKER_LOG"])
args = sys.argv[1:]
with log_file.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")

if args[:2] == ["buildx", "version"]:
    print("github.com/docker/buildx v0.39.0 deadbeef")
    sys.exit(0)
if args[:2] == ["buildx", "create"]:
    sys.exit(0)
if args[:2] == ["buildx", "rm"]:
    sys.exit(0)
if args[:1] == ["rm"] or args[:2] == ["volume", "rm"]:
    sys.exit(0)
if args[:2] == ["buildx", "build"]:
    dest = None
    ctx = pathlib.Path(args[-1])
    for idx, tok in enumerate(args):
        if tok == "--output" and idx + 1 < len(args):
            for part in args[idx + 1].split(","):
                if part.startswith("dest="):
                    dest = pathlib.Path(part[len("dest="):])
    assert dest is not None
    planted = ctx / ".planted-nondeterministic-layer"
    layers = [b"base-layer", b"controller-binary"]
    if planted.is_file():
        layers.append(planted.read_bytes())
    blobs = {{}}
    layer_descs = []
    for content in layers:
        d = "sha256:" + hashlib.sha256(content).hexdigest()
        blobs[d] = content
        layer_descs.append({{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": d, "size": len(content)}})
    cfg = json.dumps({{"architecture": "amd64", "os": "linux", "rootfs": {{"type": "layers", "diff_ids": [x["digest"] for x in layer_descs]}}}}, sort_keys=True).encode("utf-8")
    cfg_d = "sha256:" + hashlib.sha256(cfg).hexdigest()
    blobs[cfg_d] = cfg
    man = json.dumps({{"schemaVersion": 2, "config": {{"digest": cfg_d, "size": len(cfg)}}, "layers": layer_descs}}, sort_keys=True).encode("utf-8")
    man_d = "sha256:" + hashlib.sha256(man).hexdigest()
    blobs[man_d] = man
    idx_b = json.dumps({{"schemaVersion": 2, "manifests": [{{"digest": man_d, "size": len(man), "platform": {{"os": "linux", "architecture": "amd64"}}}}]}}, sort_keys=True).encode("utf-8")
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(dest, "w") as tf:
        for name, data in [("oci-layout", b'{{"imageLayoutVersion":"1.0.0"}}'), ("index.json", idx_b)]:
            info = tarfile.TarInfo(name=name); info.size = len(data); tf.addfile(info, io.BytesIO(data))
        for d, data in sorted(blobs.items()):
            info = tarfile.TarInfo(name="blobs/sha256/" + d.split(":", 1)[1]); info.size = len(data); tf.addfile(info, io.BytesIO(data))
    sys.exit(0)
sys.exit(1)
""",
                encoding="utf-8",
            )
            stub_docker.chmod(stub_docker.stat().st_mode | stat.S_IXUSR)

            env = os.environ.copy()
            env["PATH"] = f"{stub_bin}:{env.get('PATH', '')}"
            env["STUB_DOCKER_LOG"] = str(log_path)
            env["BUILDX_VERSION"] = "0.39.0"
            env["BUILDX_DIR"] = str(buildx_dir)
            env["BUILDKIT_IMAGE"] = "docker.io/moby/buildkit:v0.35.0@sha256:" + ("a" * 64)
            env["CONTROLLER_IMAGE_OUT"] = str(out_path)

            # 1. Reproducible two-build happy path: distinct builders, builder 1 removed before builder 2 created.
            proc_ok = subprocess.run(
                ["sh", str(BUILD_SCRIPT_PATH)],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
            self.assertTrue(out_path.is_file())
            calls = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
            events = [
                (c[1], c[c.index("--name") + 1] if "--name" in c else c[-1])
                for c in calls
                if len(c) >= 3 and c[0] == "buildx" and c[1] in {"create", "rm"}
            ]
            self.assertEqual(len(events), 4, events)
            self.assertEqual(events[0][0], "create")
            self.assertEqual(events[1][0], "rm")
            self.assertEqual(events[2][0], "create")
            self.assertEqual(events[3][0], "rm")
            self.assertEqual(events[0][1], events[1][1])
            self.assertEqual(events[2][1], events[3][1])
            self.assertNotEqual(events[0][1], events[2][1])

            # 2. Planted non-deterministic layer: fails closed (exit 1), removes pre-existing OUT_PATH, cleans both builders.
            log_path.unlink()
            proc_bad = subprocess.run(
                ["sh", str(BUILD_SCRIPT_PATH), "--plant-nondeterministic"],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_bad.returncode, 1, proc_bad.stdout + proc_bad.stderr)
            self.assertFalse(out_path.exists())
            calls_bad = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
            rm_builders = [c[-1] for c in calls_bad if len(c) >= 4 and c[:3] == ["buildx", "rm", "-f"]]
            self.assertEqual(len(set(rm_builders)), 2, rm_builders)


if __name__ == "__main__":
    unittest.main()
