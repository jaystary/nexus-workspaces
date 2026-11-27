#!/usr/bin/env python3
# Feature: WS-INST-1
"""Extracts and compares OCI image archive digests fail-closed for reproducible build proofs."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import tarfile
from typing import Any


def _normalize_tar_member_name(raw_name: str, *, is_dir: bool) -> str:
    """Strictly validates and normalizes an OCI tar member path without stripping arbitrary dots."""
    if not raw_name or "\x00" in raw_name:
        raise ValueError(f"OCI archive contains empty or NUL member name: {raw_name!r}")
    if raw_name.startswith("/"):
        raise ValueError(f"OCI archive contains absolute member path: {raw_name!r}")

    cleaned = raw_name
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]

    if is_dir:
        cleaned = cleaned.rstrip("/")
        if cleaned in {"", "."}:
            return ""
    elif cleaned in {"", "."} or cleaned.endswith("/"):
        raise ValueError(f"OCI archive contains invalid file path: {raw_name!r}")

    parts = cleaned.split("/")
    for part in parts:
        if part in {"", ".", ".."}:
            raise ValueError(f"OCI archive contains invalid path segment in member: {raw_name!r}")
    return "/".join(parts)


def _ancestors(path: str) -> list[str]:
    parts = path.split("/")
    return ["/".join(parts[:i]) for i in range(1, len(parts))]


def _index_tar_members(tf: tarfile.TarFile) -> dict[str, tarfile.TarInfo]:
    """Builds a normalized regular-file lookup table and rejects duplicates, collisions, traversal, and non-regular members."""
    members: dict[str, tarfile.TarInfo] = {}
    dir_paths: set[str] = set()

    for member in tf.getmembers():
        if member.isdir():
            cleaned = _normalize_tar_member_name(member.name, is_dir=True)
            if not cleaned:
                continue
            if cleaned in members:
                raise ValueError(f"OCI archive contains file/directory collision: {cleaned}")
            for anc in _ancestors(cleaned):
                if anc in members:
                    raise ValueError(f"OCI archive contains file/directory collision: {anc} vs {cleaned}")
            dir_paths.add(cleaned)
            continue

        if not member.isreg():
            raise ValueError(
                f"OCI archive contains unsupported non-regular entry {member.name!r} (type={member.type!r})"
            )

        cleaned = _normalize_tar_member_name(member.name, is_dir=False)
        if cleaned in members:
            raise ValueError(f"OCI archive contains duplicate entry: {cleaned}")
        if cleaned in dir_paths:
            raise ValueError(f"OCI archive contains file/directory collision: {cleaned}")
        for anc in _ancestors(cleaned):
            if anc in members:
                raise ValueError(f"OCI archive contains file/directory collision: {anc} vs {cleaned}")
        for existing_dir in dir_paths:
            if existing_dir.startswith(f"{cleaned}/"):
                raise ValueError(f"OCI archive contains file/directory collision: {cleaned} vs {existing_dir}")
        members[cleaned] = member

    return members


def _read_member(
    tf: tarfile.TarFile,
    members: dict[str, tarfile.TarInfo],
    visited_members: set[str],
    name: str,
) -> bytes:
    member = members.get(name)
    if member is None:
        raise ValueError(f"OCI archive missing required entry: {name}")
    if not member.isreg():
        raise ValueError(f"OCI archive entry is not a regular file: {name}")
    fh = tf.extractfile(member)
    if fh is None:
        raise ValueError(f"OCI archive entry is not a regular file: {name}")
    visited_members.add(name)
    return fh.read()


def _verify_blob(
    tf: tarfile.TarFile,
    members: dict[str, tarfile.TarInfo],
    visited_members: set[str],
    digest: Any,
) -> bytes:
    if not isinstance(digest, str) or not digest.startswith("sha256:"):
        raise ValueError(f"unsupported or missing sha256 digest: {digest!r}")
    hex_digest = digest[len("sha256:") :]
    if len(hex_digest) != 64 or any(c not in "0123456789abcdef" for c in hex_digest):
        raise ValueError(f"malformed sha256 digest: {digest!r}")
    blob = _read_member(tf, members, visited_members, f"blobs/sha256/{hex_digest}")
    actual = hashlib.sha256(blob).hexdigest()
    if actual != hex_digest:
        raise ValueError(
            f"corrupt OCI blob {digest}: actual sha256 is sha256:{actual}"
        )
    return blob


def _verify_descriptor_blob(
    tf: tarfile.TarFile,
    members: dict[str, tarfile.TarInfo],
    visited_members: set[str],
    descriptor: dict[str, Any],
    label: str,
) -> tuple[str, bytes]:
    digest = descriptor.get("digest")
    size = descriptor.get("size")
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise ValueError(f"{label} missing valid non-negative integer size: {size!r}")
    blob = _verify_blob(tf, members, visited_members, digest)
    if len(blob) != size:
        raise ValueError(
            f"{label} size mismatch for {digest}: descriptor declares {size} bytes, actual blob is {len(blob)} bytes"
        )
    assert isinstance(digest, str)
    return digest, blob


def _require_schema_version_2(payload: dict[str, Any], label: str) -> None:
    sv = payload.get("schemaVersion")
    if isinstance(sv, bool) or sv != 2:
        raise ValueError(f"{label} must have schemaVersion == 2 (got {sv!r})")


def _append_unique(records: list[tuple[str, str]], seen_keys: set[str], key: str, digest: str) -> None:
    if key in seen_keys:
        raise ValueError(f"duplicate OCI digest record key: {key}")
    seen_keys.add(key)
    records.append((key, digest))


def _extract_manifest_records(
    tf: tarfile.TarFile,
    members: dict[str, tarfile.TarInfo],
    visited_members: set[str],
    descriptor: dict[str, Any],
    prefix: str,
    records: list[tuple[str, str]],
    seen_keys: set[str],
) -> int:
    digest, blob = _verify_descriptor_blob(tf, members, visited_members, descriptor, f"{prefix} descriptor")
    payload = json.loads(blob.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"OCI JSON blob {digest} must be an object")
    _require_schema_version_2(payload, f"OCI JSON blob {digest}")

    if "manifests" in payload:
        raw_children = payload.get("manifests")
        if not isinstance(raw_children, list) or not raw_children:
            raise ValueError(f"OCI index {digest} must contain a non-empty manifests list")
        for idx, child in enumerate(raw_children):
            if not isinstance(child, dict):
                raise ValueError(f"OCI child manifest descriptor at index {idx} is not an object")
        _append_unique(records, seen_keys, f"{prefix}.index", digest)
        child_list = sorted(
            raw_children,
            key=lambda m: (
                str((m.get("platform") or {}).get("os", "")) if isinstance(m.get("platform"), dict) else "",
                str((m.get("platform") or {}).get("architecture", "")) if isinstance(m.get("platform"), dict) else "",
                str((m.get("platform") or {}).get("variant", "")) if isinstance(m.get("platform"), dict) else "",
                str(m.get("digest", "")),
            ),
        )
        image_manifests = 0
        for idx, child in enumerate(child_list):
            plat = child.get("platform")
            if isinstance(plat, dict) and plat.get("os") and plat.get("architecture"):
                label = f"{plat['os']}/{plat['architecture']}"
                if plat.get("variant"):
                    label = f"{label}/{plat['variant']}"
                child_prefix = f"{prefix}.{label}[{idx}]"
            else:
                child_prefix = f"{prefix}.manifest[{idx}]"
            image_manifests += _extract_manifest_records(
                tf, members, visited_members, child, child_prefix, records, seen_keys
            )
        if image_manifests < 1:
            raise ValueError(f"OCI index {digest} contains no verified image manifests")
        return image_manifests

    _append_unique(records, seen_keys, f"{prefix}.manifest", digest)
    config = payload.get("config")
    if not isinstance(config, dict):
        raise ValueError(f"OCI manifest {digest} missing config descriptor")
    config_digest, _ = _verify_descriptor_blob(
        tf, members, visited_members, config, f"OCI manifest {digest} config"
    )
    _append_unique(records, seen_keys, f"{prefix}.config", config_digest)

    layers = payload.get("layers")
    if not isinstance(layers, list) or not layers:
        raise ValueError(f"OCI manifest {digest} missing layers list")
    for idx, layer in enumerate(layers):
        if not isinstance(layer, dict):
            raise ValueError(f"OCI manifest {digest} layer[{idx}] is not an object")
        layer_digest, _ = _verify_descriptor_blob(
            tf, members, visited_members, layer, f"OCI manifest {digest} layer[{idx}]"
        )
        _append_unique(records, seen_keys, f"{prefix}.layer[{idx}]", layer_digest)
    return 1


def inspect_oci_archive(archive_path: Path) -> list[tuple[str, str]]:
    """Returns canonical ordered (key, sha256:...) digest entries after verifying oci-layout and every archive member."""
    if not archive_path.is_file():
        raise ValueError(f"OCI archive does not exist: {archive_path}")

    with tarfile.open(archive_path, "r:*") as tf:
        members = _index_tar_members(tf)
        visited_members: set[str] = set()

        layout_bytes = _read_member(tf, members, visited_members, "oci-layout")
        layout_doc = json.loads(layout_bytes.decode("utf-8"))
        if not isinstance(layout_doc, dict) or layout_doc.get("imageLayoutVersion") != "1.0.0":
            raise ValueError("oci-layout must be a JSON object with imageLayoutVersion == '1.0.0'")

        index_bytes = _read_member(tf, members, visited_members, "index.json")
        index_doc = json.loads(index_bytes.decode("utf-8"))
        if not isinstance(index_doc, dict):
            raise ValueError("index.json must be a JSON object")
        _require_schema_version_2(index_doc, "index.json")
        manifests = index_doc.get("manifests")
        if not isinstance(manifests, list) or not manifests:
            raise ValueError("index.json must contain a non-empty manifests list")

        records: list[tuple[str, str]] = []
        seen_keys: set[str] = set()
        _append_unique(records, seen_keys, "oci-layout", f"sha256:{hashlib.sha256(layout_bytes).hexdigest()}")
        _append_unique(records, seen_keys, "index.json", f"sha256:{hashlib.sha256(index_bytes).hexdigest()}")

        image_manifests = 0
        for idx, desc in enumerate(manifests):
            if not isinstance(desc, dict):
                raise ValueError(f"index.json manifests[{idx}] is not an object")
            image_manifests += _extract_manifest_records(
                tf, members, visited_members, desc, f"root[{idx}]", records, seen_keys
            )
        if image_manifests < 1:
            raise ValueError("OCI archive contains no verified image manifests")

        unreferenced = sorted(set(members) - visited_members)
        if unreferenced:
            raise ValueError(
                f"OCI archive contains unreferenced or unexpected entries: {', '.join(unreferenced)}"
            )
        return records


def compare_oci_archives(first: Path, second: Path) -> tuple[bool, list[str], list[tuple[str, str]]]:
    """Compares two OCI archives by verified layout, index, manifest, config, and layer digests."""
    first_records = inspect_oci_archive(first)
    second_records = inspect_oci_archive(second)
    diffs: list[str] = []

    first_map: dict[str, str] = {}
    for key, val in first_records:
        if key in first_map:
            raise ValueError(f"duplicate OCI digest record key in build 1: {key}")
        first_map[key] = val

    second_map: dict[str, str] = {}
    for key, val in second_records:
        if key in second_map:
            raise ValueError(f"duplicate OCI digest record key in build 2: {key}")
        second_map[key] = val

    all_keys = sorted(set(first_map) | set(second_map))
    for key in all_keys:
        v1 = first_map.get(key)
        v2 = second_map.get(key)
        if v1 != v2:
            diffs.append(f"{key}: build-1={v1 or '<missing>'} build-2={v2 or '<missing>'}")
    if len(first_records) != len(second_records) and not diffs:
        diffs.append(f"record count mismatch: build-1={len(first_records)} build-2={len(second_records)}")
    return (not diffs), diffs, first_records


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare two OCI image archives by verified layout, index, manifest, config, and layer digests."
    )
    parser.add_argument("first", type=Path, help="First OCI archive (.tar)")
    parser.add_argument("second", type=Path, help="Second OCI archive (.tar)")
    args = parser.parse_args(argv)

    try:
        matched, diffs, records = compare_oci_archives(args.first, args.second)
    except Exception as exc:  # noqa: BLE001
        print(f"controller-image: OCI digest inspection failed: {exc}", file=sys.stderr)
        return 1

    for key, digest in records:
        print(f"controller-image: {key} {digest}")

    if not matched:
        print("controller-image: reproducibility check FAILED — builds produced different digests:", file=sys.stderr)
        for line in diffs:
            print(f"  {line}", file=sys.stderr)
        return 1

    print("controller-image: reproducibility check PASSED (all OCI layout, index, manifest, config, and layer digests match)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
