#!/usr/bin/env python3
# Feature: WS-UX-3 — Hybrid Desktop Coding-Harness Runtime (WS-UX-5, #193)
"""Fail-closed build-time installer for an optional SHA-256-verified extra coding-agent CLI archive."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile

MAX_EXTRA_AGENT_BYTES = 128 * 1024 * 1024  # 128 MiB hard extraction cap
MAX_EXTRA_ARCHIVE_BYTES = 256 * 1024 * 1024  # 256 MiB hard download cap
BIN_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
RESERVED_BIN_NAMES = frozenset(
    {
        "pi",
        "nexus-exec",
        "git-credential-nexus",
        "nexus-gateway-token",
        "sh",
        "ash",
        "bash",
        "zsh",
        "env",
        "git",
        "node",
        "nodejs",
        "rg",
        "tmux",
        "python",
        "python3",
    }
)


def _select_arch_value(arch: str, generic: str, amd64: str, arm64: str) -> str:
    if arch == "amd64":
        return amd64 or generic
    if arch == "arm64":
        return arm64 or generic
    return generic


def _is_valid_executable_header(header: bytes) -> bool:
    return header.startswith(b"\x7fELF") or header.startswith(b"#!")


def install_from_archive(
    archive_path: Path,
    *,
    bin_name: str,
    expected_sha256: str,
    dest_dir: Path,
    existing_bin_dir: Path = Path("/usr/local/bin"),
    max_bytes: int = MAX_EXTRA_AGENT_BYTES,
) -> Path:
    """Verifies SHA-256, archive safety, ELF/#! header, size cap, and non-overwrite before installing."""
    if not BIN_NAME_RE.fullmatch(bin_name):
        raise ValueError(f"invalid EXTRA_AGENT_BIN: {bin_name!r}")
    if bin_name in RESERVED_BIN_NAMES:
        raise FileExistsError(f"refusing to overwrite reserved harness binary {bin_name!r}")
    if not SHA256_RE.fullmatch(expected_sha256):
        raise ValueError(f"invalid 64-hex EXTRA_AGENT_TARBALL_SHA256: {expected_sha256!r}")

    if (existing_bin_dir / bin_name).exists() or (existing_bin_dir / bin_name).is_symlink():
        raise FileExistsError(f"refusing to overwrite existing binary {existing_bin_dir / bin_name}")

    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / bin_name
    if dest.exists() or dest.is_symlink():
        raise FileExistsError(f"refusing to overwrite existing destination {dest}")

    h = hashlib.sha256()
    with archive_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    got_sha = h.hexdigest()
    if got_sha != expected_sha256.lower():
        raise ValueError(f"extra agent sha256 mismatch for {bin_name}: expected {expected_sha256.lower()}, got {got_sha}")

    with tarfile.open(archive_path, "r:*") as tf:
        members = tf.getmembers()
        candidates: list[tarfile.TarInfo] = []
        for m in members:
            if m.issym() or m.islnk() or m.isdev() or m.isfifo():
                raise ValueError(f"unsafe link/device member in extra agent archive: {m.name!r}")
            if "\x00" in m.name or "\\" in m.name:
                raise ValueError(f"unsafe control/backslash member in extra agent archive: {m.name!r}")
            parts = PurePosixPath(m.name).parts
            if not parts or parts[0] == "/" or ".." in parts:
                raise ValueError(f"unsafe path traversal member in extra agent archive: {m.name!r}")
            if m.isfile():
                candidates.append(m)
        if not candidates:
            raise ValueError("extra agent archive contains no regular files")

        exact = [m for m in candidates if PurePosixPath(m.name).name == bin_name]
        if len(exact) == 1:
            chosen = exact[0]
        elif len(candidates) == 1:
            chosen = candidates[0]
        else:
            exec_only = [m for m in candidates if (m.mode & 0o111) != 0]
            if len(exec_only) == 1:
                chosen = exec_only[0]
            else:
                raise ValueError(
                    f"unable to unambiguously pick binary {bin_name!r} from archive members {[m.name for m in candidates]}"
                )

        if chosen.size <= 0 or chosen.size > max_bytes:
            raise ValueError(f"extra agent binary size {chosen.size} outside 1..{max_bytes} bytes")

        src = tf.extractfile(chosen)
        if src is None:
            raise ValueError(f"failed to read archive member {chosen.name!r}")

        header = src.read(4)
        if not _is_valid_executable_header(header):
            raise ValueError(f"extra agent binary {bin_name!r} must start with ELF magic or #! shebang")

        tmp_dest = dest_dir / f".{bin_name}.tmp.{os.getpid()}"
        written = len(header)
        try:
            with tmp_dest.open("wb") as out:
                out.write(header)
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_bytes:
                        raise ValueError(f"extra agent binary exceeded max size {max_bytes} bytes during extraction")
                    out.write(chunk)
            os.chmod(tmp_dest, 0o755)
            os.replace(tmp_dest, dest)
        except Exception:
            tmp_dest.unlink(missing_ok=True)
            raise
    return dest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fail-closed SHA-256 extra coding-agent installer")
    parser.add_argument("--target-arch", default="")
    parser.add_argument("--dest-dir", required=True)
    parser.add_argument("--existing-bin-dir", default="/usr/local/bin")
    parser.add_argument("--bin-name", default="")
    parser.add_argument("--url", default="")
    parser.add_argument("--url-amd64", default="")
    parser.add_argument("--url-arm64", default="")
    parser.add_argument("--sha256", default="")
    parser.add_argument("--sha256-amd64", default="")
    parser.add_argument("--sha256-arm64", default="")
    args = parser.parse_args(argv)

    arch = args.target_arch.strip()
    bin_name = args.bin_name.strip()
    url_gen, url_amd64, url_arm64 = args.url.strip(), args.url_amd64.strip(), args.url_arm64.strip()
    sha_gen, sha_amd64, sha_arm64 = args.sha256.strip(), args.sha256_amd64.strip(), args.sha256_arm64.strip()

    any_set = any((bin_name, url_gen, url_amd64, url_arm64, sha_gen, sha_amd64, sha_arm64))
    if not any_set:
        return 0

    url = _select_arch_value(arch, url_gen, url_amd64, url_arm64)
    sha = _select_arch_value(arch, sha_gen, sha_amd64, sha_arm64)
    if not bin_name or not BIN_NAME_RE.fullmatch(bin_name):
        sys.exit(f"error: invalid EXTRA_AGENT_BIN: {bin_name!r}")
    if not url or not url.startswith("https://"):
        sys.exit(f"error: missing or non-HTTPS extra agent tarball URL for arch={arch!r}")
    if not sha or not SHA256_RE.fullmatch(sha):
        sys.exit(f"error: missing or invalid 64-hex EXTRA_AGENT_TARBALL_SHA256 for arch={arch!r}")

    with tempfile.TemporaryDirectory(prefix="nexus-extra-agent-") as tmp:
        archive = Path(tmp) / "agent.tar.gz"
        subprocess.run(
            [
                "curl",
                "-fsSL",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--max-filesize",
                str(MAX_EXTRA_ARCHIVE_BYTES),
                "--retry",
                "3",
                "--retry-delay",
                "2",
                "-o",
                str(archive),
                "--",
                url,
            ],
            check=True,
        )
        install_from_archive(
            archive,
            bin_name=bin_name,
            expected_sha256=sha,
            dest_dir=Path(args.dest_dir),
            existing_bin_dir=Path(args.existing_bin_dir),
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
