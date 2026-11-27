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


def _read_member(tf: tarfile.TarFile, name: str) -> bytes:
    cleaned = name.lstrip("./")
    for candidate in (cleaned, f"./{cleaned}"):
        try:
            member = tf.getmember(candidate)
        except KeyError:
            continue
        fh = tf.extractfile(member)
        if fh is None:
            raise ValueError(f"OCI archive entry is not a regular file: {candidate}")
        return fh.read()
    raise ValueError(f"OCI archive missing required entry: {cleaned}")


def _verify_blob(tf: tarfile.TarFile, digest: str) -> bytes:
    if not isinstance(digest, str) or not digest.startswith("sha256:"):
        raise ValueError(f"unsupported or missing sha256 digest: {digest!r}")
    hex_digest = digest[len("sha256:") :]
    if len(hex_digest) != 64 or any(c not in "0123456789abcdef" for c in hex_digest):
        raise ValueError(f"malformed sha256 digest: {digest!r}")
    blob = _read_member(tf, f"blobs/sha256/{hex_digest}")
    actual = hashlib.sha256(blob).hexdigest()
    if actual != hex_digest:
        raise ValueError(
            f"corrupt OCI blob {digest}: actual sha256 is sha256:{actual}"
        )
    return blob


def _extract_manifest_records(
    tf: tarfile.TarFile,
    descriptor: dict[str, Any],
    prefix: str,
    records: list[tuple[str, str]],
) -> None:
    digest = descriptor.get("digest")
    blob = _verify_blob(tf, digest)
    payload = json.loads(blob.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"OCI JSON blob {digest} must be an object")

    if isinstance(payload.get("manifests"), list):
        records.append((f"{prefix}.index", digest))
        child_list = sorted(
            payload["manifests"],
            key=lambda m: (
                str((m.get("platform") or {}).get("os", "")),
                str((m.get("platform") or {}).get("architecture", "")),
                str((m.get("platform") or {}).get("variant", "")),
                str(m.get("digest", "")),
            ),
        )
        for idx, child in enumerate(child_list):
            if not isinstance(child, dict):
                raise ValueError(f"OCI child manifest descriptor at index {idx} is not an object")
            plat = child.get("platform") or {}
            if isinstance(plat, dict) and plat.get("os") and plat.get("architecture"):
                label = f"{plat['os']}/{plat['architecture']}"
                if plat.get("variant"):
                    label = f"{label}/{plat['variant']}"
            else:
                label = f"manifest[{idx}]"
            _extract_manifest_records(tf, child, f"{prefix}.{label}", records)
        return

    records.append((f"{prefix}.manifest", digest))
    config = payload.get("config")
    if not isinstance(config, dict) or not isinstance(config.get("digest"), str):
        raise ValueError(f"OCI manifest {digest} missing config descriptor")
    _verify_blob(tf, config["digest"])
    records.append((f"{prefix}.config", config["digest"]))

    layers = payload.get("layers")
    if not isinstance(layers, list) or not layers:
        raise ValueError(f"OCI manifest {digest} missing layers list")
    for idx, layer in enumerate(layers):
        if not isinstance(layer, dict) or not isinstance(layer.get("digest"), str):
            raise ValueError(f"OCI manifest {digest} layer[{idx}] missing digest")
        _verify_blob(tf, layer["digest"])
        records.append((f"{prefix}.layer[{idx}]", layer["digest"]))


def inspect_oci_archive(archive_path: Path) -> list[tuple[str, str]]:
    """Returns canonical ordered (key, sha256:...) digest entries after verifying every blob."""
    if not archive_path.is_file():
        raise ValueError(f"OCI archive does not exist: {archive_path}")

    with tarfile.open(archive_path, "r:*") as tf:
        index_bytes = _read_member(tf, "index.json")
        index_doc = json.loads(index_bytes.decode("utf-8"))
        if not isinstance(index_doc, dict):
            raise ValueError("index.json must be a JSON object")
        manifests = index_doc.get("manifests")
        if not isinstance(manifests, list) or not manifests:
            raise ValueError("index.json must contain a non-empty manifests list")

        records: list[tuple[str, str]] = [
            ("index.json", f"sha256:{hashlib.sha256(index_bytes).hexdigest()}")
        ]
        for idx, desc in enumerate(manifests):
            if not isinstance(desc, dict):
                raise ValueError(f"index.json manifests[{idx}] is not an object")
            _extract_manifest_records(tf, desc, f"root[{idx}]", records)
        return records


def compare_oci_archives(first: Path, second: Path) -> tuple[bool, list[str], list[tuple[str, str]]]:
    """Compares two OCI archives by verified index, manifest, config, and layer digests."""
    first_records = inspect_oci_archive(first)
    second_records = inspect_oci_archive(second)
    diffs: list[str] = []

    first_map = dict(first_records)
    second_map = dict(second_records)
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
        description="Compare two OCI image archives by verified index, manifest, config, and layer digests."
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

    print("controller-image: reproducibility check PASSED (all OCI index, manifest, config, and layer digests match)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
