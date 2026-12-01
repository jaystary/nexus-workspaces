#!/usr/bin/env python3
# Feature: WS-UX-3 — Hybrid Desktop Coding-Harness Runtime (WS-UX-5, #193)
"""Fail-closed build-time installer and declarative pin validator for extra coding-agent CLIs."""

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
from urllib.parse import urlsplit

# 512 MiB hard extraction cap (measured rust-v0.172.0 static musl ELF sizes:
# 321,244,472 bytes on x86_64 and 314,123,416 bytes on aarch64).
MAX_EXTRA_AGENT_BYTES = 512 * 1024 * 1024
MAX_EXTRA_ARCHIVE_BYTES = 256 * 1024 * 1024  # 256 MiB hard download cap
BIN_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
ALL_ZERO_SHA256 = "0" * 64
# Strict printable-ASCII allowlist excluding whitespace, quotes, shell metacharacters, globs, and non-ASCII.
ENV_VALUE_ALLOWED_RE = re.compile(r"^[A-Za-z0-9._:/@%+=,~-]+$")
ELF_MACHINE_BY_ARCH: dict[str, int] = {
    "amd64": 0x3E,  # EM_X86_64
    "arm64": 0xB7,  # EM_AARCH64
}
ALLOWED_AGENT_ENV_KEYS: tuple[str, ...] = (
    "EXTRA_AGENT_BIN",
    "EXTRA_AGENT_TARBALL_URL",
    "EXTRA_AGENT_TARBALL_URL_AMD64",
    "EXTRA_AGENT_TARBALL_URL_ARM64",
    "EXTRA_AGENT_TARBALL_SHA256",
    "EXTRA_AGENT_TARBALL_SHA256_AMD64",
    "EXTRA_AGENT_TARBALL_SHA256_ARM64",
)
ALLOWED_AGENT_ENV_KEY_SET: frozenset[str] = frozenset(ALLOWED_AGENT_ENV_KEYS)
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


def _normalize_platform_arch(platform_spec: str) -> str:
    raw = platform_spec.strip().lower()
    if not raw:
        raise ValueError("empty platform specification")
    parts = [p for p in raw.split("/") if p]
    if len(parts) == 1:
        arch = parts[0]
    elif len(parts) >= 2:
        arch = parts[1]
    else:
        raise ValueError(f"invalid platform specification: {platform_spec!r}")
    if arch in {"amd64", "x86_64"}:
        return "amd64"
    if arch in {"arm64", "aarch64"}:
        return "arm64"
    return arch


def _parse_platforms(platforms: str) -> list[str]:
    if not platforms.strip():
        return ["amd64", "arm64"]
    arches: list[str] = []
    for item in platforms.split(","):
        norm = _normalize_platform_arch(item)
        if norm not in arches:
            arches.append(norm)
    return arches


def _validate_https_url(url: str, label: str) -> None:
    if not url or not ENV_VALUE_ALLOWED_RE.fullmatch(url):
        raise ValueError(f"unsafe characters in {label}: {url!r}")
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise ValueError(f"missing or non-HTTPS {label}: {url!r}")


def _validate_sha256(digest: str, label: str) -> str:
    if not SHA256_RE.fullmatch(digest):
        raise ValueError(f"invalid 64-hex {label}: {digest!r}")
    lowered = digest.lower()
    if lowered == ALL_ZERO_SHA256:
        raise ValueError(f"placeholder all-zero {label} is forbidden")
    return lowered


def parse_agent_env_file(env_path: Path) -> dict[str, str]:
    """Strictly parses a tracked `EXTRA_AGENT_*` pin file with zero shell evaluation."""
    if env_path.is_symlink() or not env_path.is_file():
        raise ValueError(f"agent env file must be a regular non-symlink file: {env_path}")
    text = env_path.read_text(encoding="utf-8")
    parsed: dict[str, str] = {}
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in raw_line:
            raise ValueError(f"{env_path}:{line_no}: expected KEY=VALUE line")
        key, val = raw_line.split("=", 1)
        if key != key.strip() or key not in ALLOWED_AGENT_ENV_KEY_SET:
            raise ValueError(f"{env_path}:{line_no}: unsupported agent env key {key!r}")
        if key in parsed:
            raise ValueError(f"{env_path}:{line_no}: duplicate agent env key {key!r}")
        if not val or not ENV_VALUE_ALLOWED_RE.fullmatch(val):
            raise ValueError(f"{env_path}:{line_no}: invalid or unsafe value for {key}")
        parsed[key] = val
    if not parsed:
        raise ValueError(f"agent env file contains no EXTRA_AGENT_* assignments: {env_path}")
    return parsed


def validate_extra_agent_config(
    config: dict[str, str],
    *,
    platforms: str = "linux/amd64,linux/arm64",
    require_configured: bool = False,
) -> dict[str, str]:
    """Validates an extra-agent pin mapping fail-closed across all requested target platforms."""
    unknown = sorted(set(config) - ALLOWED_AGENT_ENV_KEY_SET)
    if unknown:
        raise ValueError(f"unsupported extra agent key(s): {unknown}")

    cleaned: dict[str, str] = {}
    for key in ALLOWED_AGENT_ENV_KEYS:
        raw_val = config.get(key, "")
        if not isinstance(raw_val, str):
            raise ValueError(f"non-string value for {key}")
        if raw_val:
            if not ENV_VALUE_ALLOWED_RE.fullmatch(raw_val):
                raise ValueError(f"unsafe characters in {key}")
            cleaned[key] = raw_val

    if not cleaned:
        if require_configured:
            raise ValueError("extra agent configuration must define EXTRA_AGENT_BIN, URL, and SHA-256")
        return {}

    bin_name = cleaned.get("EXTRA_AGENT_BIN", "")
    if not bin_name or not BIN_NAME_RE.fullmatch(bin_name):
        raise ValueError(f"invalid EXTRA_AGENT_BIN: {bin_name!r}")
    if bin_name in RESERVED_BIN_NAMES:
        raise FileExistsError(f"refusing to overwrite reserved harness binary {bin_name!r}")

    for url_key in ("EXTRA_AGENT_TARBALL_URL", "EXTRA_AGENT_TARBALL_URL_AMD64", "EXTRA_AGENT_TARBALL_URL_ARM64"):
        if url_key in cleaned:
            _validate_https_url(cleaned[url_key], url_key)

    for sha_key in (
        "EXTRA_AGENT_TARBALL_SHA256",
        "EXTRA_AGENT_TARBALL_SHA256_AMD64",
        "EXTRA_AGENT_TARBALL_SHA256_ARM64",
    ):
        if sha_key in cleaned:
            cleaned[sha_key] = _validate_sha256(cleaned[sha_key], sha_key)

    url_gen = cleaned.get("EXTRA_AGENT_TARBALL_URL", "")
    url_amd64 = cleaned.get("EXTRA_AGENT_TARBALL_URL_AMD64", "")
    url_arm64 = cleaned.get("EXTRA_AGENT_TARBALL_URL_ARM64", "")
    sha_gen = cleaned.get("EXTRA_AGENT_TARBALL_SHA256", "")
    sha_amd64 = cleaned.get("EXTRA_AGENT_TARBALL_SHA256_AMD64", "")
    sha_arm64 = cleaned.get("EXTRA_AGENT_TARBALL_SHA256_ARM64", "")

    for arch in _parse_platforms(platforms):
        arch_url = _select_arch_value(arch, url_gen, url_amd64, url_arm64)
        arch_sha = _select_arch_value(arch, sha_gen, sha_amd64, sha_arm64)
        if not arch_url:
            raise ValueError(f"missing EXTRA_AGENT_TARBALL_URL for target arch={arch!r}")
        if not arch_sha:
            raise ValueError(f"missing EXTRA_AGENT_TARBALL_SHA256 for target arch={arch!r}")

    return cleaned


def _validate_executable_header(header: bytes, *, bin_name: str, target_arch: str = "") -> None:
    if header.startswith(b"#!"):
        return
    if not header.startswith(b"\x7fELF"):
        raise ValueError(f"extra agent binary {bin_name!r} must start with ELF magic or #! shebang")
    norm_arch = _normalize_platform_arch(target_arch) if target_arch.strip() else ""
    expected_machine = ELF_MACHINE_BY_ARCH.get(norm_arch)
    if expected_machine is None:
        return
    if len(header) < 20:
        raise ValueError(f"extra agent ELF binary {bin_name!r} header is truncated ({len(header)} bytes)")
    elf_class = header[4]
    elf_data = header[5]
    if elf_class != 2 or elf_data != 1:
        raise ValueError(
            f"extra agent ELF binary {bin_name!r} must be 64-bit little-endian (class={elf_class}, data={elf_data})"
        )
    machine = int.from_bytes(header[18:20], "little")
    if machine != expected_machine:
        raise ValueError(
            f"extra agent ELF machine mismatch for {bin_name!r} on arch={norm_arch!r}: "
            f"expected 0x{expected_machine:02x}, got 0x{machine:02x}"
        )


def install_from_archive(
    archive_path: Path,
    *,
    bin_name: str,
    expected_sha256: str,
    dest_dir: Path,
    existing_bin_dir: Path = Path("/usr/local/bin"),
    max_bytes: int = MAX_EXTRA_AGENT_BYTES,
    target_arch: str = "",
) -> Path:
    """Verifies SHA-256, archive safety, ELF/#! header (and e_machine), size cap, and non-overwrite."""
    if not BIN_NAME_RE.fullmatch(bin_name):
        raise ValueError(f"invalid EXTRA_AGENT_BIN: {bin_name!r}")
    if bin_name in RESERVED_BIN_NAMES:
        raise FileExistsError(f"refusing to overwrite reserved harness binary {bin_name!r}")
    expected_lower = _validate_sha256(expected_sha256, "EXTRA_AGENT_TARBALL_SHA256")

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
    if got_sha != expected_lower:
        raise ValueError(f"extra agent sha256 mismatch for {bin_name}: expected {expected_lower}, got {got_sha}")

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

        header = src.read(20)
        _validate_executable_header(header, bin_name=bin_name, target_arch=target_arch)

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
    parser.add_argument("--validate-env-file", default="")
    parser.add_argument("--validate-ambient-env", action="store_true")
    parser.add_argument("--emit-env", action="store_true")
    parser.add_argument("--platforms", default="linux/amd64,linux/arm64")
    parser.add_argument("--target-arch", default="")
    parser.add_argument("--dest-dir", default="")
    parser.add_argument("--existing-bin-dir", default="/usr/local/bin")
    parser.add_argument("--bin-name", default="")
    parser.add_argument("--url", default="")
    parser.add_argument("--url-amd64", default="")
    parser.add_argument("--url-arm64", default="")
    parser.add_argument("--sha256", default="")
    parser.add_argument("--sha256-amd64", default="")
    parser.add_argument("--sha256-arm64", default="")
    args = parser.parse_args(argv)

    if args.validate_env_file and args.validate_ambient_env:
        sys.exit("error: --validate-env-file and --validate-ambient-env are mutually exclusive")

    if args.validate_env_file:
        try:
            raw_cfg = parse_agent_env_file(Path(args.validate_env_file))
            validated = validate_extra_agent_config(
                raw_cfg, platforms=args.platforms, require_configured=True
            )
        except (OSError, ValueError, FileExistsError) as exc:
            sys.exit(f"error: {exc}")
        if args.emit_env:
            for key in ALLOWED_AGENT_ENV_KEYS:
                if key in validated:
                    print(f"{key}={validated[key]}")
        else:
            print(f"verified extra agent pin {validated['EXTRA_AGENT_BIN']} ({args.validate_env_file})")
        return 0

    if args.validate_ambient_env:
        ambient = {key: os.environ.get(key, "") for key in ALLOWED_AGENT_ENV_KEYS}
        try:
            validated = validate_extra_agent_config(
                ambient, platforms=args.platforms, require_configured=False
            )
        except (ValueError, FileExistsError) as exc:
            sys.exit(f"error: {exc}")
        if args.emit_env:
            for key in ALLOWED_AGENT_ENV_KEYS:
                if key in validated:
                    print(f"{key}={validated[key]}")
        elif validated:
            print(f"verified ambient extra agent pin {validated['EXTRA_AGENT_BIN']}")
        return 0

    if not args.dest_dir:
        sys.exit("error: --dest-dir is required unless --validate-env-file or --validate-ambient-env is used")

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
    try:
        _validate_https_url(url, f"extra agent tarball URL for arch={arch!r}")
        sha = _validate_sha256(sha, f"EXTRA_AGENT_TARBALL_SHA256 for arch={arch!r}")
    except ValueError as exc:
        sys.exit(f"error: {exc}")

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
            target_arch=arch,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
