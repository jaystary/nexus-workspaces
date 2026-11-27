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
    oci_layout_name: str = "oci-layout",
    oci_layout_bytes: bytes = b'{"imageLayoutVersion":"1.0.0"}',
    duplicate_member: bool = False,
    index_schema_version: object = 2,
    manifest_schema_version: object = 2,
    root_size_override: object | None = None,
    config_size_override: object | None = None,
    layer_size_override: object | None = None,
    extra_entries: list[tuple[str, bytes]] | None = None,
    extra_tarinfos: list[tuple[tarfile.TarInfo, bytes | None]] | None = None,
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
                "size": layer_size_override if (layer_size_override is not None and idx == 0) else len(content),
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

    manifest_doc: dict[str, object] = {
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config_digest,
            "size": config_size_override if config_size_override is not None else len(config_bytes),
        },
        "layers": layer_descs,
    }
    if manifest_schema_version is not None:
        manifest_doc["schemaVersion"] = manifest_schema_version
    manifest_bytes = json.dumps(manifest_doc, sort_keys=True).encode("utf-8")
    manifest_digest = _sha256_digest(manifest_bytes)
    blobs[manifest_digest] = manifest_bytes

    index_doc: dict[str, object] = {
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": manifest_digest,
                "size": root_size_override if root_size_override is not None else len(manifest_bytes),
                "platform": {"os": "linux", "architecture": "amd64"},
            }
        ],
    }
    if index_schema_version is not None:
        index_doc["schemaVersion"] = index_schema_version
    index_bytes = json.dumps(index_doc, sort_keys=True).encode("utf-8")

    with tarfile.open(dest, "w") as tf:
        entries: list[tuple[str, bytes]] = []
        if include_oci_layout:
            entries.append((oci_layout_name, oci_layout_bytes))
        entries.append(("index.json", index_bytes))
        if duplicate_member:
            entries.append(("./index.json", index_bytes))
        if extra_entries:
            entries.extend(extra_entries)
        for name, data in entries:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        for digest, data in sorted(blobs.items()):
            hex_part = digest.split(":", 1)[1]
            info = tarfile.TarInfo(name=f"blobs/sha256/{hex_part}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        if extra_tarinfos:
            for info, payload in extra_tarinfos:
                if payload is None:
                    tf.addfile(info)
                else:
                    info.size = len(payload)
                    tf.addfile(info, io.BytesIO(payload))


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

    def test_tar_path_hygiene_unreferenced_members_schema_version_and_sizes_fail_closed(self) -> None:
        mod = _load_oci_digests()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # 1. Parent traversal `../oci-layout` fails closed.
            trav = tmp_path / "traversal.oci.tar"
            _write_synthetic_oci_tar(trav, layers=[b"a"], oci_layout_name="../oci-layout")
            with self.assertRaisesRegex(ValueError, "invalid path segment"):
                mod.inspect_oci_archive(trav)

            # 2. Absolute path `/oci-layout` fails closed.
            abs_tar = tmp_path / "absolute.oci.tar"
            _write_synthetic_oci_tar(abs_tar, layers=[b"a"], oci_layout_name="/oci-layout")
            with self.assertRaisesRegex(ValueError, "absolute member path"):
                mod.inspect_oci_archive(abs_tar)

            # 3. Leading dot `.oci-layout` is NOT silently stripped to `oci-layout`.
            dot_tar = tmp_path / "leading-dot.oci.tar"
            _write_synthetic_oci_tar(dot_tar, layers=[b"a"], oci_layout_name=".oci-layout")
            with self.assertRaisesRegex(ValueError, "missing required entry: oci-layout"):
                mod.inspect_oci_archive(dot_tar)

            # 4. Symlink tar member fails closed.
            sym_info = tarfile.TarInfo(name="extra-link")
            sym_info.type = tarfile.SYMTYPE
            sym_info.linkname = "oci-layout"
            sym_tar = tmp_path / "symlink.oci.tar"
            _write_synthetic_oci_tar(sym_tar, layers=[b"a"], extra_tarinfos=[(sym_info, None)])
            with self.assertRaisesRegex(ValueError, "unsupported non-regular entry"):
                mod.inspect_oci_archive(sym_tar)

            # 5. File/directory path collision (directory `oci-layout/` vs file `oci-layout`).
            dir_info = tarfile.TarInfo(name="oci-layout/")
            dir_info.type = tarfile.DIRTYPE
            col_tar = tmp_path / "collision-dir.oci.tar"
            _write_synthetic_oci_tar(col_tar, layers=[b"a"], extra_tarinfos=[(dir_info, None)])
            with self.assertRaisesRegex(ValueError, "file/directory collision"):
                mod.inspect_oci_archive(col_tar)

            # 6. File/directory ancestor collision (regular file `blobs` vs `blobs/sha256/...`).
            col_anc = tmp_path / "collision-anc.oci.tar"
            _write_synthetic_oci_tar(col_anc, layers=[b"a"], extra_entries=[("blobs", b"not-a-dir")])
            with self.assertRaisesRegex(ValueError, "file/directory collision"):
                mod.inspect_oci_archive(col_anc)

            # 7. Unreferenced extra file fails closed.
            extra_file = tmp_path / "extra-file.oci.tar"
            _write_synthetic_oci_tar(extra_file, layers=[b"a"], extra_entries=[("extra.txt", b"surprise")])
            with self.assertRaisesRegex(ValueError, "unreferenced or unexpected entries"):
                mod.inspect_oci_archive(extra_file)

            # 8. Unreferenced extra blob under blobs/sha256/ fails closed.
            unused_blob = b"orphan-blob"
            unused_hex = hashlib.sha256(unused_blob).hexdigest()
            extra_blob = tmp_path / "extra-blob.oci.tar"
            _write_synthetic_oci_tar(
                extra_blob, layers=[b"a"], extra_entries=[(f"blobs/sha256/{unused_hex}", unused_blob)]
            )
            with self.assertRaisesRegex(ValueError, "unreferenced or unexpected entries"):
                mod.inspect_oci_archive(extra_blob)

            # 9. Invalid/missing/bool schemaVersion in index.json or manifest fails closed.
            for label, kwargs in (
                ("index-v1", {"index_schema_version": 1}),
                ("index-missing", {"index_schema_version": None}),
                ("index-bool", {"index_schema_version": True}),
                ("manifest-v1", {"manifest_schema_version": 1}),
                ("manifest-missing", {"manifest_schema_version": None}),
            ):
                p = tmp_path / f"sv-{label}.oci.tar"
                _write_synthetic_oci_tar(p, layers=[b"a"], **kwargs)
                with self.subTest(schema_case=label), self.assertRaisesRegex(ValueError, "schemaVersion == 2"):
                    mod.inspect_oci_archive(p)

            # 10. Wrong or bool descriptor size on root/config/layer fails closed.
            for label, kwargs in (
                ("root-wrong", {"root_size_override": 1}),
                ("root-bool", {"root_size_override": True}),
                ("config-wrong", {"config_size_override": 0}),
                ("layer-wrong", {"layer_size_override": 999}),
                ("layer-bool", {"layer_size_override": False}),
            ):
                p = tmp_path / f"size-{label}.oci.tar"
                _write_synthetic_oci_tar(p, layers=[b"alpha"], **kwargs)
                with self.subTest(size_case=label), self.assertRaisesRegex(ValueError, "size"):
                    mod.inspect_oci_archive(p)

    def test_build_script_isolates_builders_preserves_output_and_handles_create_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-build-stub-") as tmp:
            tmp_path = Path(tmp)
            stub_bin = tmp_path / "bin"
            stub_bin.mkdir()
            log_path = tmp_path / "docker.log"
            out_path = tmp_path / "out" / "workspace-controller.oci.tar"
            buildx_dir = tmp_path / "buildx"
            plugin_path = buildx_dir / "cli-plugins" / "docker-buildx"
            comma_tmpdir = tmp_path / "tmp,with,comma"
            comma_tmpdir.mkdir()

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
    sys.exit(1 if os.environ.get("STUB_FAIL_CREATE") == "1" else 0)
if args[:3] == ["buildx", "inspect", "--bootstrap"]:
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
    assert "," not in str(dest), f"dest must not contain commas: {{dest}}"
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
            env["TMPDIR"] = str(comma_tmpdir)

            # 0. Missing pinned plugin under $BUILDX_DIR/cli-plugins/docker-buildx fails closed before calling docker buildx.
            proc_missing_plugin = subprocess.run(
                ["sh", str(BUILD_SCRIPT_PATH)],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_missing_plugin.returncode, 1)
            self.assertIn("docker-buildx plugin is missing", proc_missing_plugin.stderr)
            self.assertFalse(log_path.exists())

            plugin_path.parent.mkdir(parents=True, exist_ok=True)
            plugin_path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            plugin_path.chmod(0o755)

            # 1. Reproducible two-build happy path (including comma-containing TMPDIR): distinct builders,
            #    explicit inspect --bootstrap, build --builder matching live builder, builder 1 removed before builder 2 created.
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
            events = []
            for c in calls:
                if len(c) >= 3 and c[0] == "buildx":
                    if c[1] == "create":
                        events.append(("create", c[c.index("--name") + 1]))
                    elif c[1] == "inspect" and "--bootstrap" in c:
                        events.append(("bootstrap", c[-1]))
                    elif c[1] == "build":
                        events.append(("build", c[c.index("--builder") + 1]))
                    elif c[1] == "rm":
                        events.append(("rm", c[-1]))
            self.assertEqual(len(events), 8, events)
            b1 = events[0][1]
            b2 = events[4][1]
            self.assertNotEqual(b1, b2)
            self.assertEqual(
                events,
                [
                    ("create", b1),
                    ("bootstrap", b1),
                    ("build", b1),
                    ("rm", b1),
                    ("create", b2),
                    ("bootstrap", b2),
                    ("build", b2),
                    ("rm", b2),
                ],
            )

            # 2. Planted non-deterministic layer: fails closed (exit 1), preserves pre-existing OUT_PATH untouched, cleans both builders.
            sentinel = b"pre-existing-verified-oci-archive"
            out_path.write_bytes(sentinel)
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
            self.assertEqual(out_path.read_bytes(), sentinel)
            calls_bad = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
            rm_builders = [c[-1] for c in calls_bad if len(c) >= 4 and c[:3] == ["buildx", "rm", "-f"]]
            self.assertEqual(len(set(rm_builders)), 2, rm_builders)

            # 3. Failed `docker buildx create` (e.g. colliding existing builder) NEVER invokes rm/container/volume deletion.
            log_path.unlink()
            env_fail = env.copy()
            env_fail["STUB_FAIL_CREATE"] = "1"
            proc_create_fail = subprocess.run(
                ["sh", str(BUILD_SCRIPT_PATH)],
                cwd=REPO_ROOT,
                env=env_fail,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_create_fail.returncode, 1)
            calls_fail = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
            destructive = [
                c
                for c in calls_fail
                if (len(c) >= 2 and c[:2] == ["buildx", "rm"])
                or (len(c) >= 1 and c[0] == "rm")
                or (len(c) >= 2 and c[:2] == ["volume", "rm"])
            ]
            self.assertEqual(destructive, [], calls_fail)


if __name__ == "__main__":
    unittest.main()
