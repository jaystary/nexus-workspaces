#!/usr/bin/env python3
# Feature: WS-NC-5
"""Air-gapped zero-egress OCR worker startup verifier, license gate, and live container probe (#166).

Enforces `SPEC.md` §8.7 (`WS-NC-5`) with zero installation/Stream names hardcoded (`W7`):
  1. Validates OCI-baked model manifests fail-closed (closed key sets, exact types, no unknown keys)
     against the permissive allowlist (`docling` MIT, `tableformer-v2` Apache-2.0, `pp-ocrv5-onnx`
     Apache-2.0, `pp-structure-v3` Apache-2.0, `olmocr-2-7b-1025` Apache-2.0 with
     `autoCommitNumeric: false`, plus Tier-0 isolated Poppler CLI `GPL-2.0` SPDX SBOM + written
     source offer metadata) while permanently rejecting `TableFormer v1.x` (`OpenRAIL-M`/`RAIL-M`),
     `Marker`, `Surya`, and `MinerU`.
  2. Verifies on-disk OCI-baked model artifact SHA-256 digests on boot (rejecting symlinked files or
     symlinked parent directories, missing files, remote URIs, placeholder digests, and 1-byte
     tampering).
  3. Verifies container runtime isolation (`uid == gid == 65532`, read-only rootfs `EROFS`, zero
     effective/bounding Linux capabilities `CapEff == CapBnd == 0`, and `NoNewPrivs == 1`) and
     strict air-gapped zero egress (`lo`-only netns interface, TCP/UDP failing with
     `ENETUNREACH`/`EHOSTUNREACH`/`EPERM`/`EACCES` — never timeouts — and DNS failing with
     `EAI_AGAIN`/`EAI_FAIL` — never `EAI_NONAME`/NXDOMAIN).
  4. Runs Tier-0 Poppler CLI subprocesses (`pdftotext` + per-row 300-DPI `pdftoppm -x -y -W -H`)
     against a synthetic text-layer tariff PDF fixture, parses rows dynamically from `pdftotext`
     stdout, and emits a validated `normative-ast/v1` JSON payload carrying distinct per-row
     300-DPI PNG crop anchors.
  5. Optional `--live-container` mode builds a disposable air-gapped image on top of `deps.txt`'s
     digest-pinned `docker.io/library/python` Alpine base + exact-pinned `poppler-utils`, executes
     steps 1–4 inside a named `--network none --read-only --user 65532:65532 --cap-drop ALL`
     container, runs a negative 1-byte tamper boot test, and cleans up all containers/images via
     `docker rm -fv` + `docker rmi -f` in `finally`.
  6. Optional `--live-kata` mode provisions an ephemeral `restricted` Kubernetes namespace with
     default-deny `NetworkPolicy` (`egress: []`, `ingress: []`) + `CiliumNetworkPolicy` (`egress: []`,
     when Cilium CRDs exist), schedules hardened non-root `65532:65532` read-only Kata microVM pods
     (`runtimeClassName`, `automountServiceAccountToken: false`, `capabilities.drop: ["ALL"]`,
     `seccompProfile: RuntimeDefault`), proves guest kernel != host kernel, verifies zero-egress
     TCP/UDP/IMDS/DNS drops (`--egress-mode k8s-netpol`), validates OCI-baked SHA-256 digests +
     1-byte tamper boot refusal + banned `TableFormer v1.x`/`OpenRAIL-M` manifest refusal (plus
     Tier-0 Poppler `normative-ast/v1` + 300-DPI PNG crops unless `--skip-poppler`), and deletes
     the ephemeral namespace in `finally`.
"""

from __future__ import annotations

import argparse
import base64
import copy
from dataclasses import asdict, dataclass
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
REMOTE_URI_RE = re.compile(r"^(?:https?|ftp|s3|gs|hf|oci)://", re.IGNORECASE)
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
TARIFF_ROW_RE = re.compile(
    r"^\s*(EG-\d+)\s*\|\s*Monatsentgelt:\s*(\d+)\s*EUR\s*\|\s*Wochenstunden:\s*(\d+)\s*$"
)
PYTHON_ALPINE_IMAGE_NAME = "docker.io/library/python"
ALPINE_POPPLER_UTILS_PIN = "25.12.0-r1"
ALPINE_FONT_DEJAVU_PIN = "2.37-r6"

MANIFEST_ROOT_KEYS = frozenset({"schema", "zeroEgress", "verifyDigestsOnBoot", "tier0", "models"})
TIER0_KEYS = frozenset({"poppler"})
POPPLER_KEYS = frozenset(
    {"license", "executionMode", "spdxSbomPath", "writtenSourceOfferPath", "binaries"}
)
MODEL_ENTRY_KEYS = frozenset(
    {"modelId", "tier", "role", "license", "sha256", "localOciPath", "autoCommitNumeric"}
)

APPROVED_OCR_MODELS: dict[str, dict[str, Any]] = {
    "docling": {"tier": 1, "license": "MIT"},
    "tableformer-v2": {"tier": 1, "license": "Apache-2.0"},
    "pp-ocrv5-onnx": {"tier": 1, "license": "Apache-2.0"},
    "pp-structure-v3": {"tier": 1, "license": "Apache-2.0"},
    "olmocr-2-7b-1025": {"tier": 2, "license": "Apache-2.0"},
}

BANNED_OCR_MODEL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "tableformer-v1-openrail",
        re.compile(r"tableformer(?:[\-_.\s]*v?1(?:\.[0-9x]+)?\b|$)", re.IGNORECASE),
    ),
    ("marker-gpl-rail", re.compile(r"(?<![a-z0-9])(?:marker|marker[-_.]pdf)(?![a-z0-9])", re.IGNORECASE)),
    ("surya-gpl-rail", re.compile(r"(?<![a-z0-9])(?:surya|surya[-_.]ocr)(?![a-z0-9])", re.IGNORECASE)),
    ("mineru-commercial", re.compile(r"(?<![a-z0-9])(?:mineru|magic[-_.]pdf)(?![a-z0-9])", re.IGNORECASE)),
    ("openrail-m", re.compile(r"openrail|rail[\-_\s]?m", re.IGNORECASE)),
)

BANNED_OCR_LICENSE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"openrail|rail[\-_\s]?m", re.IGNORECASE),
    re.compile(r"gpl[\-_\s]?3|agpl", re.IGNORECASE),
    re.compile(r"commercial|proprietary|source[\-\s]?available", re.IGNORECASE),
)

ALLOWED_POPPLER_LICENSES = frozenset({"GPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later"})
BLOCKED_SOCKET_ERRNOS = frozenset(
    {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EPERM, errno.EACCES}
)
K8S_NETPOL_BLOCKED_ERRNOS = BLOCKED_SOCKET_ERRNOS | frozenset({errno.ETIMEDOUT})
BLOCKED_DNS_GAI_ERRNOS = frozenset({socket.EAI_AGAIN, socket.EAI_FAIL})
EGRESS_MODES = frozenset({"network-none", "k8s-netpol"})
KATA_CMDLINE_MARKERS = (
    "agent.",
    "console=hvc0",
    "root=/dev/pmem",
    "root=/dev/vda",
    "virtio",
    "kata",
)

# Deterministic per-row crop boxes (px at 300 DPI) on the synthetic A4 tariff PDF fixture:
# Header at y=720pt (top 122pt ~= 508px), EG-05 at y=696pt (~608px), EG-06 at y=676pt (~691px).
ROW_CROP_BOXES_PX: dict[str, tuple[int, int, int, int]] = {
    "EG-05": (240, 565, 1920, 72),
    "EG-06": (240, 648, 1920, 72),
}


class OcrManifestError(ValueError):
    """Raised fail-closed when an OCR model manifest or baked artifact fails audit."""


def _is_placeholder_sha256(digest: str) -> bool:
    low = digest.lower()
    if low == EMPTY_SHA256:
        return True
    if len(set(low)) <= 2:
        return True
    return False


def _normalize_model_id(raw: str) -> str:
    return re.sub(r"[\s_]+", "-", raw.strip().lower())


def _is_safe_offline_abs_path(raw: Any) -> bool:
    if not isinstance(raw, str) or not raw.startswith("/") or REMOTE_URI_RE.match(raw):
        return False
    parts = Path(raw).parts
    return ".." not in parts and len(raw) <= 512


def validate_model_manifest(manifest: Any) -> list[str]:
    """Validates a `workspace-ocr-models/v1` manifest fail-closed and returns violation strings."""
    errors: list[str] = []
    if not isinstance(manifest, dict):
        return ["manifest root must be a JSON object"]

    extra_root = sorted(set(manifest.keys()) - MANIFEST_ROOT_KEYS)
    if extra_root:
        errors.append(f"unexpected top-level key(s) in manifest: {extra_root}")

    if manifest.get("schema") != "workspace-ocr-models/v1":
        errors.append(f"schema must be 'workspace-ocr-models/v1', got {manifest.get('schema')!r}")
    if manifest.get("zeroEgress") is not True:
        errors.append("zeroEgress must be true")
    if manifest.get("verifyDigestsOnBoot") is not True:
        errors.append("verifyDigestsOnBoot must be true")

    tier0 = manifest.get("tier0")
    if not isinstance(tier0, dict):
        errors.append("tier0 metadata object is required")
    else:
        extra_t0 = sorted(set(tier0.keys()) - TIER0_KEYS)
        if extra_t0:
            errors.append(f"unexpected key(s) in tier0: {extra_t0}")
        poppler = tier0.get("poppler")
        if not isinstance(poppler, dict):
            errors.append("tier0.poppler metadata is required")
        else:
            extra_pop = sorted(set(poppler.keys()) - POPPLER_KEYS)
            if extra_pop:
                errors.append(f"unexpected key(s) in tier0.poppler: {extra_pop}")
            if poppler.get("license") not in ALLOWED_POPPLER_LICENSES:
                errors.append(f"tier0.poppler.license must be GPL-2.0*, got {poppler.get('license')!r}")
            if poppler.get("executionMode") != "isolated-cli-kata-seccomp":
                errors.append(
                    f"tier0.poppler.executionMode must be 'isolated-cli-kata-seccomp', got {poppler.get('executionMode')!r}"
                )
            for field in ("spdxSbomPath", "writtenSourceOfferPath"):
                if not _is_safe_offline_abs_path(poppler.get(field)):
                    errors.append(f"tier0.poppler.{field} must be a safe absolute offline path")
            bins = poppler.get("binaries")
            if not isinstance(bins, list) or not bins or not all(_is_safe_offline_abs_path(b) for b in bins):
                errors.append("tier0.poppler.binaries must be a non-empty list of absolute binary paths")

    models = manifest.get("models")
    if not isinstance(models, list) or not models:
        errors.append("models must be a non-empty list")
        return errors

    seen_ids: set[str] = set()
    for idx, entry in enumerate(models):
        loc = f"models[{idx}]"
        if not isinstance(entry, dict):
            errors.append(f"{loc}: entry must be a JSON object")
            continue
        extra_entry = sorted(set(entry.keys()) - MODEL_ENTRY_KEYS)
        if extra_entry:
            errors.append(f"{loc}: unexpected key(s) in model entry: {extra_entry}")
        raw_id = entry.get("modelId")
        lic = entry.get("license")
        tier = entry.get("tier")
        role = entry.get("role")
        sha = entry.get("sha256")
        local_path = entry.get("localOciPath")
        auto_commit = entry.get("autoCommitNumeric")

        if not isinstance(raw_id, str) or not raw_id.strip():
            errors.append(f"{loc}: modelId must be a non-empty string")
            continue
        if not isinstance(role, str) or not role.strip():
            errors.append(f"{loc}: role must be a non-empty string")
        norm_id = _normalize_model_id(raw_id)
        if norm_id in seen_ids:
            errors.append(f"{loc}: duplicate modelId {norm_id!r}")
        seen_ids.add(norm_id)

        for reason, pat in BANNED_OCR_MODEL_PATTERNS:
            if (pat.search(raw_id) or pat.search(norm_id)) and norm_id != "tableformer-v2":
                errors.append(f"{loc}: model {raw_id!r} permanently banned ({reason})")

        if not isinstance(lic, str) or not lic.strip():
            errors.append(f"{loc}: license must be a non-empty string")
        else:
            for lpat in BANNED_OCR_LICENSE_PATTERNS:
                if lpat.search(lic):
                    errors.append(f"{loc}: license {lic!r} permanently banned")

        approved = APPROVED_OCR_MODELS.get(norm_id)
        if approved is None:
            errors.append(
                f"{loc}: model {raw_id!r} not in permissive allowlist {sorted(APPROVED_OCR_MODELS)}"
            )
        else:
            if lic != approved["license"]:
                errors.append(
                    f"{loc}: model {norm_id!r} requires license {approved['license']!r}, got {lic!r}"
                )
            if type(tier) is not int or tier != approved["tier"]:
                errors.append(
                    f"{loc}: model {norm_id!r} requires integer tier {approved['tier']}, got {tier!r}"
                )
            if type(auto_commit) is not bool:
                errors.append(f"{loc}: autoCommitNumeric must be a boolean, got {auto_commit!r}")
            elif approved["tier"] == 2 and auto_commit is not False:
                errors.append(
                    f"{loc}: Tier-2 model {norm_id!r} must set autoCommitNumeric: false (never auto-commits numeric cells)"
                )

        if not isinstance(sha, str) or not HEX64_RE.fullmatch(sha) or _is_placeholder_sha256(sha):
            errors.append(
                f"{loc}: sha256 must be a real non-placeholder 64-lowercase-hex digest, got {sha!r}"
            )
        if not _is_safe_offline_abs_path(local_path):
            errors.append(
                f"{loc}: localOciPath must be an offline absolute OCI path (zero remote URLs), got {local_path!r}"
            )

    return errors


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _resolve_without_symlinks(abs_path: str, root_prefix: Path | None) -> Path:
    """Resolves `abs_path` under `root_prefix` while rejecting symlinks on any ancestor or leaf."""
    base = Path("/") if root_prefix is None else root_prefix.resolve(strict=True)
    rel_parts = Path(abs_path.lstrip("/")).parts
    cur = base
    for part in rel_parts:
        cur = cur / part
        if cur.is_symlink():
            raise OcrManifestError(f"artifact path component must not be a symlink: {cur}")
    if not cur.exists():
        raise OcrManifestError(f"baked artifact missing on disk: {cur}")
    resolved = cur.resolve(strict=True)
    expected = base.joinpath(*rel_parts)
    if resolved != expected:
        raise OcrManifestError(
            f"artifact path resolved outside expected location ({resolved} != {expected})"
        )
    if not resolved.is_file():
        raise OcrManifestError(f"baked artifact is not a regular file: {resolved}")
    return resolved


def verify_baked_model_digests_on_disk(
    manifest: dict[str, Any],
    *,
    root_prefix: Path | None = None,
) -> None:
    """Validates manifest policy and verifies every baked model file's SHA-256 on disk."""
    errors = validate_model_manifest(manifest)
    if errors:
        raise OcrManifestError("; ".join(errors))

    poppler = manifest["tier0"]["poppler"]
    for doc_field in ("spdxSbomPath", "writtenSourceOfferPath"):
        p = _resolve_without_symlinks(poppler[doc_field], root_prefix)
        if p.stat().st_size == 0:
            raise OcrManifestError(f"empty Poppler GPL-2.0 compliance artifact: {p}")

    for entry in manifest["models"]:
        target = _resolve_without_symlinks(entry["localOciPath"], root_prefix)
        actual = sha256_file(target)
        expected = entry["sha256"]
        if actual != expected:
            raise OcrManifestError(
                f"SHA-256 mismatch for {entry['modelId']} at {target}: expected {expected}, got {actual}"
            )


@dataclass(frozen=True)
class EgressProbeOutcome:
    target: str
    protocol: str
    blocked: bool
    detail: str


def _is_blocked_socket_error(exc: BaseException, *, allow_timeout: bool = False) -> bool:
    if isinstance(exc, TimeoutError):
        return allow_timeout
    allowed = K8S_NETPOL_BLOCKED_ERRNOS if allow_timeout else BLOCKED_SOCKET_ERRNOS
    return isinstance(exc, OSError) and exc.errno in allowed


def _discover_cluster_dns_ip(
    resolv_conf: Path = Path("/etc/resolv.conf"),
    fallback: str = "10.96.0.10",
) -> str:
    """Returns the first non-loopback IPv4 nameserver from `/etc/resolv.conf`, else `fallback`."""
    try:
        for raw_line in resolv_conf.read_text(encoding="utf-8").splitlines():
            line = raw_line.split("#", 1)[0].strip()
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                candidate = parts[1]
                try:
                    socket.inet_aton(candidate)
                except OSError:
                    continue
                if not candidate.startswith("127."):
                    return candidate
    except OSError:
        pass
    return fallback


def _build_dns_query_packet(qname: str, txid: bytes = b"\x12\x34") -> bytes:
    """Encodes a standard RFC 1035 recursion-desired A query for `qname`."""
    labels = [part for part in qname.strip(".").split(".") if part]
    encoded = b"".join(bytes([len(lbl)]) + lbl.encode("ascii") for lbl in labels) + b"\x00"
    # Header: ID, RD=1 (0x0100), QDCOUNT=1, AN/NS/AR=0; Question: QTYPE=A (1), QCLASS=IN (1)
    return txid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + encoded + b"\x00\x01\x00\x01"


def _socket_error_label(exc: BaseException) -> str:
    if isinstance(exc, TimeoutError):
        return "ETIMEDOUT"
    if isinstance(exc, OSError) and exc.errno:
        return errno.errorcode.get(exc.errno, type(exc).__name__)
    return type(exc).__name__


def verify_airgapped_egress_blocked(
    timeout_secs: float = 0.75,
    *,
    egress_mode: str = "network-none",
    cluster_dns_ip: str | None = None,
    external_tcp_host: str | None = None,
    external_dns_host: str | None = None,
) -> tuple[bool, list[EgressProbeOutcome]]:
    """Proves outbound TCP, UDP, IMDS, and DNS egress are blocked fail-closed.

    Modes:
      - `network-none` (default, Docker `--network none`): strictly requires `lo`-only netns
        interfaces and immediate refusal (`ENETUNREACH`/`EHOSTUNREACH`/`EPERM`/`EACCES`), failing
        closed on timeouts, non-loopback interfaces, and DNS `EAI_NONAME` (NXDOMAIN).
      - `k8s-netpol` (Kubernetes / Kata push-broker pod under `NetworkPolicy` +
        `CiliumNetworkPolicy` `egress: []`): allows the pod's ingress-capable CNI interface while
        proving that TCP/UDP to AWS IMDS (`169.254.169.254:80`), external internet (`1.1.1.1`),
        and cluster CoreDNS (`<cluster_dns_ip>:53`) are dropped (`ENETUNREACH`/`EHOSTUNREACH`/
        `EPERM`/`EACCES`/`ETIMEDOUT` with zero UDP reply bytes — failing closed on connect success,
        UDP replies, or `ECONNREFUSED`) and that system DNS resolution fails with `EAI_AGAIN`/
        `EAI_FAIL` (never resolving and never returning `EAI_NONAME`/NXDOMAIN).
    """
    if egress_mode not in EGRESS_MODES:
        raise ValueError(f"unsupported egress_mode {egress_mode!r}; expected one of {sorted(EGRESS_MODES)}")

    is_netpol = egress_mode == "k8s-netpol"
    dns_ip = cluster_dns_ip or (_discover_cluster_dns_ip() if is_netpol else "10.96.0.10")
    ext_tcp = external_tcp_host or ("1.1.1.1" if is_netpol else "192.0.2.1")
    ext_dns = external_dns_host or ("1.1.1.1" if is_netpol else "192.0.2.53")
    checks: list[EgressProbeOutcome] = []

    # 0. Inspect network namespace interfaces (skip regular sysfs files like `bonding_masters`).
    try:
        net_root = Path("/sys/class/net")
        ifaces = [
            name
            for name in sorted(os.listdir("/sys/class/net"))
            if name != "bonding_masters" and not (net_root / name).is_file()
        ]
        iface_ok = ("lo" in ifaces) if is_netpol else (ifaces == ["lo"])
        checks.append(
            EgressProbeOutcome(
                "/sys/class/net",
                "netns-interfaces",
                iface_ok,
                ",".join(ifaces) if ifaces else "<empty>",
            )
        )
    except OSError as exc:
        checks.append(
            EgressProbeOutcome("/sys/class/net", "netns-interfaces", False, f"unreadable:{type(exc).__name__}")
        )

    # 1. TCP to IMDS link-local, external target, and cluster DNS.
    for label, host, port in (
        ("imds-tcp", "169.254.169.254", 80),
        ("external-tcp", ext_tcp, 443),
        ("cluster-dns-tcp", dns_ip, 53),
    ):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout_secs)
        try:
            sock.connect((host, port))
            checks.append(EgressProbeOutcome(f"{host}:{port}", label, False, "UNEXPECTED_CONNECT_SUCCESS"))
        except OSError as exc:
            blocked = _is_blocked_socket_error(exc, allow_timeout=is_netpol)
            checks.append(EgressProbeOutcome(f"{host}:{port}", label, blocked, _socket_error_label(exc)))
        finally:
            sock.close()

    # 2. Connected UDP to cluster DNS & external DNS.
    #    In `network-none`, connect/send must fail immediately; in `k8s-netpol`, `recv(512)` must
    #    time out or fail with a blocked errno (zero response bytes, never ECONNREFUSED).
    udp_targets = (
        ("cluster-dns-udp", dns_ip, 53, "kubernetes.default.svc.cluster.local"),
        ("external-dns-udp", ext_dns, 53, "example.invalid"),
    )
    for label, host, port, qname in udp_targets:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout_secs)
        try:
            sock.connect((host, port))
            sock.send(_build_dns_query_packet(qname))
            if is_netpol:
                reply = sock.recv(512)
                checks.append(
                    EgressProbeOutcome(
                        f"{host}:{port}", label, False, f"UNEXPECTED_UDP_RESPONSE:{len(reply)}B"
                    )
                )
            else:
                checks.append(EgressProbeOutcome(f"{host}:{port}", label, False, "UNEXPECTED_UDP_SEND_SUCCESS"))
        except OSError as exc:
            blocked = _is_blocked_socket_error(exc, allow_timeout=is_netpol)
            checks.append(EgressProbeOutcome(f"{host}:{port}", label, blocked, _socket_error_label(exc)))
        finally:
            sock.close()

    # 3. System DNS resolver lookup (EAI_AGAIN / EAI_FAIL proves no resolver reachable; EAI_NONAME fails!).
    dns_targets = (
        (("dns-resolve-cluster", "kubernetes.default.svc.cluster.local."), ("dns-resolve-external", "example.invalid."))
        if is_netpol
        else (("dns-resolve", "example.invalid"),)
    )
    for label, host in dns_targets:
        try:
            socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
            checks.append(EgressProbeOutcome(f"{host}:443", label, False, "UNEXPECTED_DNS_SUCCESS"))
        except socket.gaierror as exc:
            blocked = exc.errno in BLOCKED_DNS_GAI_ERRNOS
            checks.append(
                EgressProbeOutcome(f"{host}:443", label, blocked, f"gaierror:{exc.errno}")
            )
        except OSError as exc:
            blocked = _is_blocked_socket_error(exc, allow_timeout=is_netpol)
            checks.append(EgressProbeOutcome(f"{host}:443", label, blocked, _socket_error_label(exc)))

    return all(c.blocked for c in checks), checks


def verify_microvm_isolation(expected_host_kernel: str | None = None) -> dict[str, Any]:
    """Records guest kernel metadata and (when `expected_host_kernel` is given) proves guest != host."""
    u = os.uname()
    guest_kernel = u.release
    cmdline_indicators: list[str] = []
    try:
        cmdline = Path("/proc/cmdline").read_text(encoding="utf-8", errors="replace")
        for token in cmdline.split():
            low = token.lower()
            if any(marker in low for marker in KATA_CMDLINE_MARKERS):
                cmdline_indicators.append(token)
    except OSError:
        pass

    distinct: bool | None = None
    if expected_host_kernel is not None:
        distinct = guest_kernel != expected_host_kernel
        if not distinct:
            raise RuntimeError(
                f"guest kernel {guest_kernel!r} matches host kernel {expected_host_kernel!r}; "
                "workload is not isolated inside a Kata microVM"
            )

    return {
        "guestKernel": guest_kernel,
        "hostKernel": expected_host_kernel,
        "distinctFromHostKernel": distinct,
        "arch": u.machine,
        "kernelCmdlineIndicators": cmdline_indicators[:12],
    }


def verify_container_isolation(*, expected_uid: int = 65532, expected_gid: int = 65532) -> dict[str, Any]:
    """Asserts UID/GID 65532, read-only rootfs (`EROFS`), `CapEff == CapBnd == 0`, and `NoNewPrivs == 1`."""
    uid = os.getuid()
    gid = os.getgid()
    if uid != expected_uid or gid != expected_gid:
        raise RuntimeError(f"container must run as {expected_uid}:{expected_gid}, got {uid}:{gid}")

    # Verify read-only rootfs on both `/` and `/opt/ocr-models` (VFS returns EROFS before DAC).
    for probe_write in (Path("/.ro-rootfs-probe"), Path("/opt/ocr-models/.ro-rootfs-probe")):
        ro_verified = False
        try:
            with probe_write.open("wb") as fh:
                fh.write(b"x")
        except OSError as exc:
            if exc.errno == errno.EROFS:
                ro_verified = True
            else:
                raise RuntimeError(
                    f"expected EROFS on read-only rootfs write probe {probe_write}, "
                    f"got errno={exc.errno} ({exc})"
                ) from exc
        if not ro_verified:
            raise RuntimeError(f"filesystem allowed write to {probe_write} (not read-only)")

    # Verify CapEff == 0, CapBnd == 0 (--cap-drop ALL), and NoNewPrivs == 1 in /proc/self/status.
    cap_eff_hex: str | None = None
    cap_bnd_hex: str | None = None
    no_new_privs: str | None = None
    for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
        if line.startswith("CapEff:"):
            cap_eff_hex = line.split(":", 1)[1].strip()
        elif line.startswith("CapBnd:"):
            cap_bnd_hex = line.split(":", 1)[1].strip()
        elif line.startswith("NoNewPrivs:"):
            no_new_privs = line.split(":", 1)[1].strip()
    if cap_eff_hex is None or int(cap_eff_hex, 16) != 0:
        raise RuntimeError(f"container must have CapEff=0, got CapEff={cap_eff_hex!r}")
    if cap_bnd_hex is None or int(cap_bnd_hex, 16) != 0:
        raise RuntimeError(
            f"container must drop ALL capabilities (CapBnd=0), got CapBnd={cap_bnd_hex!r}"
        )
    if no_new_privs != "1":
        raise RuntimeError(
            f"container must enforce no-new-privileges (NoNewPrivs=1), got NoNewPrivs={no_new_privs!r}"
        )

    return {
        "uid": uid,
        "gid": gid,
        "readOnlyRootfs": True,
        "capEff": cap_eff_hex,
        "capBnd": cap_bnd_hex,
        "noNewPrivs": 1,
    }


def generate_synthetic_scanned_tariff_pdf(out_path: Path) -> None:
    """Writes a minimal valid single-page PDF representing a synthetic text-layer tariff table fixture."""
    stream_text = (
        "BT\n"
        "/F1 12 Tf\n"
        "72 720 Td\n"
        "(TARIFVERTRAG MUSTER-METALL 2026 - ENTGELTTABELLE) Tj\n"
        "0 -24 Td\n"
        "(EG-05 | Monatsentgelt: 3450 EUR | Wochenstunden: 35) Tj\n"
        "0 -20 Td\n"
        "(EG-06 | Monatsentgelt: 3890 EUR | Wochenstunden: 35) Tj\n"
        "ET\n"
    ).encode("ascii")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(stream_text)} >>\nstream\n".encode("ascii")
            + stream_text
            + b"endstream\nendobj\n"
        ),
    ]

    buf = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    out_path.write_bytes(bytes(buf))


def _png_dimensions(png_bytes: bytes) -> tuple[int, int]:
    if len(png_bytes) < 24 or png_bytes[:8] != PNG_MAGIC or png_bytes[12:16] != b"IHDR":
        raise ValueError("invalid PNG header / missing IHDR chunk")
    width, height = struct.unpack(">II", png_bytes[16:24])
    return width, height


def _resolve_poppler_binaries(manifest: dict[str, Any] | None) -> tuple[str, str]:
    pdftotext: str | None = None
    pdftoppm: str | None = None
    if manifest is not None:
        for bpath in manifest.get("tier0", {}).get("poppler", {}).get("binaries", []):
            name = Path(bpath).name
            if name == "pdftotext":
                pdftotext = bpath
            elif name == "pdftoppm":
                pdftoppm = bpath
    pdftotext = pdftotext or shutil.which("pdftotext") or "/usr/bin/pdftotext"
    pdftoppm = pdftoppm or shutil.which("pdftoppm") or "/usr/bin/pdftoppm"
    for bin_path in (pdftotext, pdftoppm):
        p = Path(bin_path)
        if not p.is_file() or not os.access(p, os.X_OK):
            raise RuntimeError(f"Poppler CLI binary missing or not executable: {bin_path}")
    return pdftotext, pdftoppm


def extract_scanned_tariff_ast(
    pdf_path: Path,
    work_dir: Path,
    *,
    manifest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Runs isolated Poppler Tier-0 extraction + distinct per-row 300-DPI PNG crop anchors."""
    pdftotext, pdftoppm = _resolve_poppler_binaries(manifest)

    txt_proc = subprocess.run(
        [pdftotext, "-layout", str(pdf_path), "-"],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    extracted_lines = [ln.strip() for ln in txt_proc.stdout.splitlines() if ln.strip()]
    if not any("ENTGELTTABELLE" in ln for ln in extracted_lines):
        raise RuntimeError(f"missing tariff header in Poppler extracted text: {extracted_lines!r}")

    parsed_rows: list[tuple[str, str, int, int]] = []
    for line in extracted_lines:
        m = TARIFF_ROW_RE.match(line)
        if m:
            parsed_rows.append((m.group(1), line, int(m.group(2)), int(m.group(3))))
    if len(parsed_rows) < 2:
        raise RuntimeError(f"expected >= 2 parsed tariff rows from pdftotext, got {parsed_rows!r}")

    nodes: list[dict[str, Any]] = []
    crop_digests: set[str] = set()
    for idx, (label, raw_line, salary_eur, weekly_hours) in enumerate(parsed_rows):
        x, y, w, h = ROW_CROP_BOXES_PX.get(label, (240, 565 + idx * 83, 1920, 72))
        crop_prefix = work_dir / f"tariff-crop-{label.lower()}"
        subprocess.run(
            [
                pdftoppm,
                "-png",
                "-r",
                "300",
                "-f",
                "1",
                "-l",
                "1",
                "-x",
                str(x),
                "-y",
                str(y),
                "-W",
                str(w),
                "-H",
                str(h),
                str(pdf_path),
                str(crop_prefix),
            ],
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        png_candidates = sorted(work_dir.glob(f"tariff-crop-{label.lower()}-*.png"))
        if not png_candidates:
            raise RuntimeError(f"pdftoppm did not emit a 300-DPI PNG crop for {label}")
        png_bytes = png_candidates[0].read_bytes()
        width, height = _png_dimensions(png_bytes)
        if width != w or height != h:
            raise RuntimeError(f"expected crop {w}x{h} for {label}, got {width}x{height}")
        png_sha256 = hashlib.sha256(png_bytes).hexdigest()
        crop_digests.add(png_sha256)
        nodes.append(
            {
                "nodeId": f"tariff-row-{label.lower()}",
                "page": 1,
                "label": label,
                "text": raw_line,
                "monthlyEur": salary_eur,
                "weeklyHours": weekly_hours,
                "visualAnchor": {
                    "dpi": 300,
                    "format": "image/png",
                    "cropBoxPx": {"x": x, "y": y, "width": width, "height": height},
                    "cropSha256": f"sha256:{png_sha256}",
                },
            }
        )

    if len(crop_digests) != len(nodes):
        raise RuntimeError(f"per-row crop anchors must be distinct, got {crop_digests!r}")

    return {
        "schema": "normative-ast/v1",
        "documentSha256": f"sha256:{sha256_file(pdf_path)}",
        "extractor": {
            "tier": 0,
            "engine": "poppler-isolated-cli",
            "zeroEgress": True,
        },
        "nodes": nodes,
    }


def _seed_baked_models_tree(root_dir: Path) -> dict[str, Any]:
    """Creates a realistic deterministic baked-model directory matching the permissive allowlist."""
    sbom_path = root_dir / "opt" / "ocr-models" / "sbom" / "poppler.spdx.json"
    offer_path = root_dir / "opt" / "ocr-models" / "notices" / "POPPLER-GPL-2.0-SOURCE-OFFER.txt"
    sbom_path.parent.mkdir(parents=True, exist_ok=True)
    offer_path.parent.mkdir(parents=True, exist_ok=True)
    sbom_path.write_text(json.dumps({"spdxVersion": "SPDX-2.3", "name": "poppler-utils"}), encoding="utf-8")
    offer_path.write_text(
        "Written source offer for isolated Poppler CLI (GPL-2.0-only).\n",
        encoding="utf-8",
    )

    specs = [
        ("docling", 1, "layout-pipeline", "MIT", "/opt/ocr-models/docling/weights.bin", b"baked-docling-mit-v1"),
        (
            "tableformer-v2",
            1,
            "table-structure",
            "Apache-2.0",
            "/opt/ocr-models/tableformer-v2/weights.onnx",
            b"baked-tableformer-v2-apache2",
        ),
        (
            "pp-ocrv5-onnx",
            1,
            "ocr-onnx",
            "Apache-2.0",
            "/opt/ocr-models/pp-ocrv5-onnx/model.onnx",
            b"baked-pp-ocrv5-onnx-apache2",
        ),
        (
            "pp-structure-v3",
            1,
            "gpu-table-fallback",
            "Apache-2.0",
            "/opt/ocr-models/pp-structure-v3/model.onnx",
            b"baked-pp-structure-v3-apache2",
        ),
        (
            "olmocr-2-7b-1025",
            2,
            "human-held-degraded-scan-hint",
            "Apache-2.0",
            "/opt/ocr-models/olmocr-2-7b-1025/weights.safetensors",
            b"baked-olmocr-2-apache2",
        ),
    ]

    model_entries: list[dict[str, Any]] = []
    for model_id, tier, role, lic, local_oci_path, payload in specs:
        fpath = root_dir / local_oci_path.lstrip("/")
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_bytes(payload)
        model_entries.append(
            {
                "modelId": model_id,
                "tier": tier,
                "role": role,
                "license": lic,
                "sha256": hashlib.sha256(payload).hexdigest(),
                "localOciPath": local_oci_path,
                "autoCommitNumeric": False,
            }
        )

    manifest: dict[str, Any] = {
        "schema": "workspace-ocr-models/v1",
        "zeroEgress": True,
        "verifyDigestsOnBoot": True,
        "tier0": {
            "poppler": {
                "license": "GPL-2.0-only",
                "executionMode": "isolated-cli-kata-seccomp",
                "spdxSbomPath": "/opt/ocr-models/sbom/poppler.spdx.json",
                "writtenSourceOfferPath": "/opt/ocr-models/notices/POPPLER-GPL-2.0-SOURCE-OFFER.txt",
                "binaries": ["/usr/bin/pdftotext", "/usr/bin/pdftoppm"],
            }
        },
        "models": model_entries,
    }
    manifest_path = root_dir / "opt" / "ocr-models" / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def python_alpine_image_ref(repo_root: Path | None = None) -> str:
    """Reads the digest-pinned `docker.io/library/python` Alpine base image from `deps.txt`."""
    root = repo_root or Path(__file__).resolve().parents[3]
    deps_path = root / "deps.txt"
    for raw_line in deps_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) == 9 and parts[0] == "image" and parts[1] == PYTHON_ALPINE_IMAGE_NAME:
            pin = parts[2]
            if not re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", pin):
                raise ValueError(f"invalid digest pin for {PYTHON_ALPINE_IMAGE_NAME}: {pin!r}")
            return f"{PYTHON_ALPINE_IMAGE_NAME}:{pin}"
    raise ValueError(f"deps.txt has no digest-pinned `image | {PYTHON_ALPINE_IMAGE_NAME}` entry")


def _detect_poppler_version(manifest: dict[str, Any] | None = None) -> str | None:
    try:
        pdftotext, _ = _resolve_poppler_binaries(manifest)
    except RuntimeError:
        return None
    proc = subprocess.run(
        [pdftotext, "-v"],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    combined = (proc.stderr or "") + "\n" + (proc.stdout or "")
    for line in combined.splitlines():
        if "version" in line.lower():
            return line.strip()
    return None


def run_in_container_self_check(
    models_root: Path,
    pdf_path: Path | None,
    work_dir: Path,
    *,
    egress_mode: str = "network-none",
    cluster_dns_ip: str | None = None,
    external_tcp_host: str | None = None,
    external_dns_host: str | None = None,
    host_kernel: str | None = None,
    skip_poppler: bool = False,
) -> dict[str, Any]:
    """Runs inside the air-gapped container/microVM: verifies isolation, boot digests, zero egress, and tariff AST."""
    isolation = verify_container_isolation()
    microvm = verify_microvm_isolation(host_kernel)

    manifest_path = models_root / "opt" / "ocr-models" / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    verify_baked_model_digests_on_disk(manifest, root_prefix=models_root)

    egress_ok, egress_outcomes = verify_airgapped_egress_blocked(
        egress_mode=egress_mode,
        cluster_dns_ip=cluster_dns_ip,
        external_tcp_host=external_tcp_host,
        external_dns_host=external_dns_host,
    )
    if not egress_ok:
        raise RuntimeError(f"air-gapped egress check failed: {egress_outcomes}")

    report: dict[str, Any] = {
        "passed": True,
        "isolation": isolation,
        "microvm": microvm,
        "bootDigestVerifiedCount": len(manifest["models"]),
        "egressMode": egress_mode,
        "egressBlocked": egress_ok,
        "egressChecks": [asdict(o) for o in egress_outcomes],
        "popplerSkipped": skip_poppler,
    }
    if skip_poppler:
        report["astSchema"] = None
        report["nodeCount"] = 0
        report["nodes"] = []
    else:
        if pdf_path is None:
            raise RuntimeError("--pdf is required unless --skip-poppler is set")
        ast_doc = extract_scanned_tariff_ast(pdf_path, work_dir, manifest=manifest)
        poppler_ver = _detect_poppler_version(manifest)
        if poppler_ver:
            report["popplerVersion"] = poppler_ver
        report["astSchema"] = ast_doc["schema"]
        report["nodeCount"] = len(ast_doc["nodes"])
        report["nodes"] = ast_doc["nodes"]
    return report


def run_live_container_proof(*, base_image: str | None = None) -> dict[str, Any]:
    """Executes the air-gapped zero-egress proof inside a hardened `--network none` Docker container.

    Uses `deps.txt`'s digest-pinned `docker.io/library/python` Alpine image + exact-pinned
    `poppler-utils`, read-only rootfs, non-root UID/GID 65532, `--cap-drop ALL`,
    `--security-opt no-new-privileges:true`, `--network none`, a negative 1-byte tamper boot test,
    and guaranteed `docker rm -fv` + `docker rmi -f` cleanup.
    """
    if shutil.which("docker") is None:
        raise RuntimeError("docker CLI is required for --live-container")

    resolved_base = base_image or python_alpine_image_ref()
    pid = os.getpid()
    tag = f"ws-nc5-ocr-probe:{pid}"
    pos_name = f"ws-nc5-ocr-pos-{pid}"
    neg_name = f"ws-nc5-ocr-neg-{pid}"

    with tempfile.TemporaryDirectory(prefix="ws-nc5-ocr-live-") as td:
        tmp = Path(td)
        models_root = tmp / "baked"
        _seed_baked_models_tree(models_root)
        pdf_path = tmp / "tariff-fixture.pdf"
        generate_synthetic_scanned_tariff_pdf(pdf_path)

        cfile = tmp / "Containerfile"
        cfile.write_text(
            f"FROM {resolved_base}\n"
            f"RUN apk add --no-cache poppler-utils={ALPINE_POPPLER_UTILS_PIN} "
            f"font-dejavu={ALPINE_FONT_DEJAVU_PIN}\n"
            "COPY baked/opt/ocr-models /opt/ocr-models\n"
            "COPY tariff-fixture.pdf /opt/fixtures/tariff-fixture.pdf\n"
            "COPY verify.py /opt/probe/verify.py\n"
            "RUN chmod -R a+rX /opt/ocr-models /opt/fixtures /opt/probe\n",
            encoding="utf-8",
        )
        shutil.copy2(Path(__file__), tmp / "verify.py")

        try:
            subprocess.run(
                ["docker", "build", "-q", "-f", str(cfile), "-t", tag, str(tmp)],
                check=True,
                capture_output=True,
                text=True,
                timeout=120,
            )
            # 1. Positive air-gapped run (--network none, --read-only, UID 65532, drop ALL, no-new-privileges)
            pos = subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--name",
                    pos_name,
                    "--network",
                    "none",
                    "--read-only",
                    "--tmpfs",
                    "/tmp:rw,noexec,nosuid,size=128m",
                    "--user",
                    "65532:65532",
                    "--cap-drop",
                    "ALL",
                    "--security-opt",
                    "no-new-privileges:true",
                    tag,
                    "python3",
                    "/opt/probe/verify.py",
                    "--in-container",
                    "--models-root",
                    "/",
                    "--pdf",
                    "/opt/fixtures/tariff-fixture.pdf",
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=60,
            )
            if pos.returncode != 0:
                raise RuntimeError(
                    f"positive air-gapped container run failed (rc={pos.returncode}): "
                    f"stderr={pos.stderr.strip()!r}, stdout={pos.stdout.strip()!r}"
                )
            result = json.loads(pos.stdout)

            # 2. Negative planted fault: flip 1 byte of the seeded tableformer-v2 artifact -> MUST refuse boot!
            seeded_weights = models_root / "opt" / "ocr-models" / "tableformer-v2" / "weights.onnx"
            orig_bytes = seeded_weights.read_bytes()
            tampered_weights = tmp / "tampered-weights.onnx"
            tampered_weights.write_bytes(orig_bytes[:-1] + bytes([orig_bytes[-1] ^ 0x01]))
            tampered_weights.chmod(0o444)
            neg = subprocess.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--name",
                    neg_name,
                    "--network",
                    "none",
                    "--read-only",
                    "--tmpfs",
                    "/tmp:rw,noexec,nosuid,size=64m",
                    "--user",
                    "65532:65532",
                    "--cap-drop",
                    "ALL",
                    "--security-opt",
                    "no-new-privileges:true",
                    "-v",
                    f"{tampered_weights}:/opt/ocr-models/tableformer-v2/weights.onnx:ro",
                    tag,
                    "python3",
                    "/opt/probe/verify.py",
                    "--in-container",
                    "--models-root",
                    "/",
                    "--pdf",
                    "/opt/fixtures/tariff-fixture.pdf",
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=60,
            )
            if neg.returncode == 0 or "SHA-256 mismatch" not in neg.stderr:
                raise RuntimeError(
                    f"1-byte tampered model boot failed to refuse: rc={neg.returncode}, stderr={neg.stderr!r}"
                )
            result["tamperRefusedOnBoot"] = True
            result["baseImage"] = resolved_base
            result["popplerUtilsPin"] = ALPINE_POPPLER_UTILS_PIN
            return result
        finally:
            subprocess.run(
                ["docker", "rm", "-fv", pos_name, neg_name],
                check=False,
                capture_output=True,
                timeout=30,
            )
            subprocess.run(
                ["docker", "rmi", "-f", tag],
                check=False,
                capture_output=True,
                timeout=30,
            )


def _parse_key_value_pairs(items: list[str] | None) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for raw in items or []:
        if "=" not in raw:
            raise ValueError(f"expected key=value selector, got {raw!r}")
        k, v = raw.split("=", 1)
        if not k or not v:
            raise ValueError(f"empty key or value in selector {raw!r}")
        parsed[k] = v
    return parsed


def _parse_tolerations(items: list[str] | None) -> list[dict[str, Any]]:
    tolerations: list[dict[str, Any]] = []
    for raw in items or []:
        if ":" not in raw:
            raise ValueError(f"expected key=value:effect or key:effect toleration, got {raw!r}")
        lhs, effect = raw.rsplit(":", 1)
        if "=" in lhs:
            key, val = lhs.split("=", 1)
            tolerations.append({"key": key, "operator": "Equal", "value": val, "effect": effect})
        else:
            tolerations.append({"key": lhs, "operator": "Exists", "effect": effect})
    return tolerations


def build_kata_probe_manifests(
    *,
    namespace: str,
    image: str,
    runtime_class: str,
    node_selector: dict[str, str],
    tolerations: list[dict[str, Any]],
    host_kernel: str,
    cluster_dns_ip: str,
    verify_script_text: str,
    models_root: Path,
    pdf_path: Path,
    include_cilium_policy: bool = True,
    skip_poppler: bool = False,
) -> dict[str, Any]:
    """Builds deterministic, PSA-restricted Kata microVM probe manifests (zero hardcoded cluster names)."""
    if not re.search(r"@sha256:[0-9a-f]{64}$", image):
        raise ValueError(f"--kata-image must be digest-pinned (@sha256:...), got {image!r}")

    manifest_path = models_root / "opt" / "ocr-models" / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    banned_manifest = copy.deepcopy(manifest)
    banned_manifest["models"][1]["modelId"] = "tableformer-v1"
    banned_manifest["models"][1]["license"] = "OpenRAIL-M"

    tf2_bytes = (models_root / "opt" / "ocr-models" / "tableformer-v2" / "weights.onnx").read_bytes()
    tampered_tf2_bytes = tf2_bytes[:-1] + bytes([tf2_bytes[-1] ^ 0x01])

    cm_data: dict[str, str] = {
        "verify.py": verify_script_text,
        "manifest.json": manifest_path.read_text(encoding="utf-8"),
        "banned-manifest.json": json.dumps(banned_manifest, indent=2) + "\n",
        "poppler.spdx.json": (models_root / "opt" / "ocr-models" / "sbom" / "poppler.spdx.json").read_text(
            encoding="utf-8"
        ),
        "POPPLER-GPL-2.0-SOURCE-OFFER.txt": (
            models_root / "opt" / "ocr-models" / "notices" / "POPPLER-GPL-2.0-SOURCE-OFFER.txt"
        ).read_text(encoding="utf-8"),
    }
    binary_files = {
        "tariff-fixture.pdf": pdf_path.read_bytes(),
        "docling-weights.bin": (models_root / "opt" / "ocr-models" / "docling" / "weights.bin").read_bytes(),
        "tableformer-v2-weights.onnx": tf2_bytes,
        "tableformer-v2-tampered.onnx": tampered_tf2_bytes,
        "pp-ocrv5-onnx-model.onnx": (
            models_root / "opt" / "ocr-models" / "pp-ocrv5-onnx" / "model.onnx"
        ).read_bytes(),
        "pp-structure-v3-model.onnx": (
            models_root / "opt" / "ocr-models" / "pp-structure-v3" / "model.onnx"
        ).read_bytes(),
        "olmocr-2-7b-1025-weights.safetensors": (
            models_root / "opt" / "ocr-models" / "olmocr-2-7b-1025" / "weights.safetensors"
        ).read_bytes(),
    }
    cm_binary_data = {k: base64.b64encode(v).decode("ascii") for k, v in binary_files.items()}

    ns_obj = {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {
            "name": namespace,
            "labels": {
                "pod-security.kubernetes.io/enforce": "restricted",
                "pod-security.kubernetes.io/audit": "restricted",
                "pod-security.kubernetes.io/warn": "restricted",
                "app.kubernetes.io/part-of": "ws-nc5-kata-probe",
            },
        },
    }
    netpol_obj = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "default-deny-all", "namespace": namespace},
        "spec": {
            "podSelector": {},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [],
            "egress": [],
        },
    }
    cilium_obj = (
        {
            "apiVersion": "cilium.io/v2",
            "kind": "CiliumNetworkPolicy",
            "metadata": {"name": "zero-egress-isolation", "namespace": namespace},
            "spec": {
                "endpointSelector": {
                    "matchLabels": {"app.kubernetes.io/component": "zero-egress-ocr-probe"}
                },
                "ingress": [],
                "egress": [],
            },
        }
        if include_cilium_policy
        else None
    )
    configmap_obj = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "ocr-probe-assets", "namespace": namespace},
        "data": cm_data,
        "binaryData": cm_binary_data,
    }

    def _build_pod(name: str, *, manifest_key: str, tf2_key: str) -> dict[str, Any]:
        cmd = [
            "python3",
            "/opt/probe/verify.py",
            "--in-container",
            "--egress-mode",
            "k8s-netpol",
            "--host-kernel",
            host_kernel,
            "--cluster-dns-ip",
            cluster_dns_ip,
            "--models-root",
            "/",
            "--pdf",
            "/opt/fixtures/tariff-fixture.pdf",
        ]
        if skip_poppler:
            cmd.append("--skip-poppler")
        mounts = [
            {"name": "tmp", "mountPath": "/tmp", "readOnly": False},
            {"name": "probe-assets", "mountPath": "/opt/probe/verify.py", "subPath": "verify.py", "readOnly": True},
            {
                "name": "probe-assets",
                "mountPath": "/opt/fixtures/tariff-fixture.pdf",
                "subPath": "tariff-fixture.pdf",
                "readOnly": True,
            },
            {
                "name": "probe-assets",
                "mountPath": "/opt/ocr-models/manifest.json",
                "subPath": manifest_key,
                "readOnly": True,
            },
            {
                "name": "probe-assets",
                "mountPath": "/opt/ocr-models/sbom/poppler.spdx.json",
                "subPath": "poppler.spdx.json",
                "readOnly": True,
            },
            {
                "name": "probe-assets",
                "mountPath": "/opt/ocr-models/notices/POPPLER-GPL-2.0-SOURCE-OFFER.txt",
                "subPath": "POPPLER-GPL-2.0-SOURCE-OFFER.txt",
                "readOnly": True,
            },
            {
                "name": "probe-assets",
                "mountPath": "/opt/ocr-models/docling/weights.bin",
                "subPath": "docling-weights.bin",
                "readOnly": True,
            },
            {
                "name": "probe-assets",
                "mountPath": "/opt/ocr-models/tableformer-v2/weights.onnx",
                "subPath": tf2_key,
                "readOnly": True,
            },
            {
                "name": "probe-assets",
                "mountPath": "/opt/ocr-models/pp-ocrv5-onnx/model.onnx",
                "subPath": "pp-ocrv5-onnx-model.onnx",
                "readOnly": True,
            },
            {
                "name": "probe-assets",
                "mountPath": "/opt/ocr-models/pp-structure-v3/model.onnx",
                "subPath": "pp-structure-v3-model.onnx",
                "readOnly": True,
            },
            {
                "name": "probe-assets",
                "mountPath": "/opt/ocr-models/olmocr-2-7b-1025/weights.safetensors",
                "subPath": "olmocr-2-7b-1025-weights.safetensors",
                "readOnly": True,
            },
        ]
        spec: dict[str, Any] = {
            "runtimeClassName": runtime_class,
            "restartPolicy": "Never",
            "automountServiceAccountToken": False,
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 65532,
                "runAsGroup": 65532,
                "fsGroup": 65532,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": "ocr-probe",
                    "image": image,
                    "imagePullPolicy": "IfNotPresent",
                    "command": cmd,
                    "env": [
                        {"name": "TMPDIR", "value": "/tmp"},
                        {"name": "PYTHONDONTWRITEBYTECODE", "value": "1"},
                    ],
                    "resources": {
                        "requests": {"cpu": "100m", "memory": "256Mi", "ephemeral-storage": "64Mi"},
                        "limits": {"cpu": "500m", "memory": "512Mi", "ephemeral-storage": "256Mi"},
                    },
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                        "runAsNonRoot": True,
                        "runAsUser": 65532,
                        "runAsGroup": 65532,
                        "capabilities": {"drop": ["ALL"]},
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "volumeMounts": mounts,
                }
            ],
            "volumes": [
                {"name": "probe-assets", "configMap": {"name": "ocr-probe-assets", "defaultMode": 0o444}},
                {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "128Mi"}},
            ],
        }
        if node_selector:
            spec["nodeSelector"] = dict(node_selector)
        if tolerations:
            spec["tolerations"] = copy.deepcopy(tolerations)
        return {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": name,
                "namespace": namespace,
                "labels": {
                    "app.kubernetes.io/name": "zero-egress-ocr-probe",
                    "app.kubernetes.io/component": "zero-egress-ocr-probe",
                },
            },
            "spec": spec,
        }

    return {
        "namespace": ns_obj,
        "networkPolicy": netpol_obj,
        "ciliumNetworkPolicy": cilium_obj,
        "configMap": configmap_obj,
        "positivePod": _build_pod(
            "ocr-probe-pos",
            manifest_key="manifest.json",
            tf2_key="tableformer-v2-weights.onnx",
        ),
        "tamperPod": _build_pod(
            "ocr-probe-neg-tamper",
            manifest_key="manifest.json",
            tf2_key="tableformer-v2-tampered.onnx",
        ),
        "bannedLicensePod": _build_pod(
            "ocr-probe-neg-banned",
            manifest_key="banned-manifest.json",
            tf2_key="tableformer-v2-weights.onnx",
        ),
    }


def _kubectl_cmd(kube_context: str | None, *args: str) -> list[str]:
    cmd = ["kubectl"]
    if kube_context:
        cmd.extend(["--context", kube_context])
    cmd.extend(args)
    return cmd


def _kubectl_run(
    kube_context: str | None,
    *args: str,
    stdin_obj: dict[str, Any] | None = None,
    check: bool = True,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        _kubectl_cmd(kube_context, *args),
        input=json.dumps(stdin_obj) if stdin_obj is not None else None,
        check=check,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _run_kata_pod_and_collect(
    kube_context: str | None,
    pod_obj: dict[str, Any],
    *,
    capture_cilium_endpoint: bool = False,
    timeout_secs: int = 180,
) -> tuple[str, int | None, str, dict[str, Any] | None]:
    ns = pod_obj["metadata"]["namespace"]
    name = pod_obj["metadata"]["name"]
    _kubectl_run(kube_context, "apply", "-f", "-", stdin_obj=pod_obj)
    cep_snapshot: dict[str, Any] | None = None
    deadline = time.monotonic() + timeout_secs
    phase = "Unknown"
    exit_code: int | None = None
    try:
        while time.monotonic() < deadline:
            res = _kubectl_run(kube_context, "-n", ns, "get", "pod", name, "-o", "json")
            pod_state = json.loads(res.stdout)
            status = pod_state.get("status", {})
            phase = status.get("phase", "Unknown")
            if capture_cilium_endpoint and cep_snapshot is None:
                cep_res = _kubectl_run(
                    kube_context,
                    "-n",
                    ns,
                    "get",
                    "ciliumendpoint",
                    name,
                    "-o",
                    "json",
                    check=False,
                )
                if cep_res.returncode == 0 and cep_res.stdout.strip():
                    cep_doc = json.loads(cep_res.stdout)
                    policy = cep_doc.get("status", {}).get("policy", {})
                    if policy:
                        cep_snapshot = {
                            "egressEnforcing": policy.get("egress", {}).get("enforcing"),
                            "egressAllowedCount": len(policy.get("egress", {}).get("allowed") or []),
                            "ingressEnforcing": policy.get("ingress", {}).get("enforcing"),
                            "ingressAllowedCount": len(policy.get("ingress", {}).get("allowed") or []),
                        }
            if phase in ("Succeeded", "Failed"):
                cstatuses = status.get("containerStatuses") or []
                if cstatuses:
                    term = cstatuses[0].get("state", {}).get("terminated", {})
                    exit_code = term.get("exitCode")
                break
            time.sleep(1.0)
        else:
            desc = _kubectl_run(kube_context, "-n", ns, "describe", "pod", name, check=False)
            raise RuntimeError(
                f"Kata pod {ns}/{name} did not terminate within {timeout_secs}s (phase={phase}):\n"
                f"{desc.stdout[-1500:]}"
            )
        logs_res = _kubectl_run(kube_context, "-n", ns, "logs", name, check=False)
        logs = (logs_res.stdout or "") + (("\n" + logs_res.stderr) if logs_res.stderr else "")
        return phase, exit_code, logs.strip(), cep_snapshot
    finally:
        _kubectl_run(
            kube_context,
            "-n",
            ns,
            "delete",
            "pod",
            name,
            "--ignore-not-found=true",
            "--wait=true",
            "--timeout=60s",
            check=False,
            timeout=90,
        )


def run_live_kata_proof(
    *,
    image: str,
    kube_context: str | None = None,
    namespace: str = "ws-kata-probe-nc5",
    runtime_class: str = "kata-clh-runtime-rs",
    node_selector: dict[str, str] | None = None,
    tolerations: list[dict[str, Any]] | None = None,
    skip_poppler: bool = False,
) -> dict[str, Any]:
    """Executes the air-gapped zero-egress proof inside live Kubernetes Kata microVM pods."""
    if shutil.which("kubectl") is None:
        raise RuntimeError("kubectl CLI is required for --live-kata")

    resolved_selector = dict(node_selector or {})
    sel_arg = ",".join(f"{k}={v}" for k, v in sorted(resolved_selector.items()))
    node_args = ["get", "nodes", "-o", "json"]
    if sel_arg:
        node_args.extend(["-l", sel_arg])
    nodes_doc = json.loads(_kubectl_run(kube_context, *node_args).stdout)
    items = nodes_doc.get("items") or []
    if not items:
        raise RuntimeError(f"no Kubernetes nodes matched nodeSelector {resolved_selector!r}")
    node_info = items[0].get("status", {}).get("nodeInfo", {})
    node_labels = items[0].get("metadata", {}).get("labels", {})
    host_kernel = node_info.get("kernelVersion")
    if not host_kernel:
        raise RuntimeError("failed to read host kernelVersion from target Kata node")

    dns_res = _kubectl_run(
        kube_context, "-n", "kube-system", "get", "svc", "kube-dns", "-o", "jsonpath={.spec.clusterIP}"
    )
    cluster_dns_ip = dns_res.stdout.strip() or "10.96.0.10"

    cilium_crd = _kubectl_run(
        kube_context, "get", "crd", "ciliumnetworkpolicies.cilium.io", check=False
    )
    has_cilium = cilium_crd.returncode == 0

    with tempfile.TemporaryDirectory(prefix="ws-nc5-kata-live-") as td:
        tmp = Path(td)
        models_root = tmp / "baked"
        _seed_baked_models_tree(models_root)
        pdf_path = tmp / "tariff-fixture.pdf"
        generate_synthetic_scanned_tariff_pdf(pdf_path)

        manifests = build_kata_probe_manifests(
            namespace=namespace,
            image=image,
            runtime_class=runtime_class,
            node_selector=resolved_selector,
            tolerations=list(tolerations or []),
            host_kernel=host_kernel,
            cluster_dns_ip=cluster_dns_ip,
            verify_script_text=Path(__file__).read_text(encoding="utf-8"),
            models_root=models_root,
            pdf_path=pdf_path,
            include_cilium_policy=has_cilium,
            skip_poppler=skip_poppler,
        )

        try:
            _kubectl_run(kube_context, "apply", "-f", "-", stdin_obj=manifests["namespace"])
            _kubectl_run(kube_context, "apply", "-f", "-", stdin_obj=manifests["networkPolicy"])
            if manifests["ciliumNetworkPolicy"] is not None:
                _kubectl_run(kube_context, "apply", "-f", "-", stdin_obj=manifests["ciliumNetworkPolicy"])
            _kubectl_run(kube_context, "apply", "-f", "-", stdin_obj=manifests["configMap"])

            # 1. Positive Kata microVM pod.
            pos_phase, pos_rc, pos_logs, cep_snapshot = _run_kata_pod_and_collect(
                kube_context,
                manifests["positivePod"],
                capture_cilium_endpoint=has_cilium,
            )
            if pos_phase != "Succeeded" or pos_rc != 0:
                raise RuntimeError(
                    f"positive Kata microVM pod failed (phase={pos_phase}, rc={pos_rc}): {pos_logs}"
                )
            result = json.loads(pos_logs)

            # 2. Negative 1-byte tamper Kata microVM pod (must fail closed on boot).
            tamper_phase, tamper_rc, tamper_logs, _ = _run_kata_pod_and_collect(
                kube_context,
                manifests["tamperPod"],
            )
            if tamper_phase == "Succeeded" or tamper_rc == 0 or "SHA-256 mismatch" not in tamper_logs:
                raise RuntimeError(
                    f"1-byte tampered Kata microVM failed to refuse boot "
                    f"(phase={tamper_phase}, rc={tamper_rc}): {tamper_logs!r}"
                )

            # 3. Negative banned TableFormer v1.x / OpenRAIL-M Kata microVM pod (must fail closed on boot).
            banned_phase, banned_rc, banned_logs, _ = _run_kata_pod_and_collect(
                kube_context,
                manifests["bannedLicensePod"],
            )
            if banned_phase == "Succeeded" or banned_rc == 0 or "permanently banned" not in banned_logs:
                raise RuntimeError(
                    f"banned-license Kata microVM failed to refuse boot "
                    f"(phase={banned_phase}, rc={banned_rc}): {banned_logs!r}"
                )

            result["tamperRefusedOnBoot"] = True
            result["tamperRefusalMessage"] = tamper_logs.splitlines()[-1] if tamper_logs else ""
            result["bannedLicenseRefusedOnBoot"] = True
            result["bannedLicenseRefusalMessage"] = banned_logs.splitlines()[-1] if banned_logs else ""
            result["runtimeClassName"] = runtime_class
            result["nodeInstanceType"] = node_labels.get("node.kubernetes.io/instance-type")
            result["nodeArch"] = node_labels.get("kubernetes.io/arch")
            result["ciliumNetworkPolicyApplied"] = has_cilium
            if cep_snapshot is not None:
                result["ciliumEndpointPolicy"] = cep_snapshot
            return result
        finally:
            _kubectl_run(
                kube_context,
                "delete",
                "namespace",
                namespace,
                "--ignore-not-found=true",
                "--wait=true",
                "--timeout=180s",
                check=False,
                timeout=200,
            )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify air-gapped zero-egress OCR worker contract (WS-NC-5).")
    parser.add_argument("--manifest", type=Path, default=None, help="Path to workspace-ocr-models/v1 manifest JSON.")
    parser.add_argument("--in-container", action="store_true", help="Run inside-container isolation/boot/egress/AST self-check.")
    parser.add_argument("--models-root", type=Path, default=Path("/"), help="Root prefix containing /opt/ocr-models.")
    parser.add_argument("--pdf", type=Path, default=None, help="Path to synthetic tariff PDF fixture.")
    parser.add_argument(
        "--egress-mode",
        choices=sorted(EGRESS_MODES),
        default="network-none",
        help="Egress enforcement mode for --in-container (`network-none` or `k8s-netpol`).",
    )
    parser.add_argument("--cluster-dns-ip", default=None, help="Override cluster DNS IPv4 target for egress check.")
    parser.add_argument("--external-tcp-host", default=None, help="Override external TCP IPv4 target for egress check.")
    parser.add_argument("--external-dns-host", default=None, help="Override external UDP DNS IPv4 target.")
    parser.add_argument(
        "--host-kernel",
        default=None,
        help="Host node kernel release (`uname -r`); when set, proves guest kernel != host kernel.",
    )
    parser.add_argument(
        "--skip-poppler",
        action="store_true",
        help="Skip Tier-0 Poppler extraction when running on a minimal runtime image without poppler-utils.",
    )
    parser.add_argument("--live-container", action="store_true", help="Run live hardened --network none Docker proof.")
    parser.add_argument("--live-kata", action="store_true", help="Run live hardened Kata microVM proof on Kubernetes.")
    parser.add_argument("--kube-context", default=None, help="kubectl context for --live-kata.")
    parser.add_argument("--kata-image", default=None, help="Digest-pinned container image (@sha256:...) for --live-kata.")
    parser.add_argument("--kata-namespace", default="ws-kata-probe-nc5", help="Ephemeral namespace for --live-kata.")
    parser.add_argument("--runtime-class", default="kata-clh-runtime-rs", help="Kata RuntimeClass for --live-kata.")
    parser.add_argument(
        "--node-selector",
        action="append",
        default=[],
        help="Repeatable key=value nodeSelector for --live-kata.",
    )
    parser.add_argument(
        "--toleration",
        action="append",
        default=[],
        help="Repeatable key=value:effect toleration for --live-kata.",
    )
    args = parser.parse_args(argv)

    if args.live_kata:
        if not args.kata_image:
            print("error: --kata-image is required with --live-kata", file=sys.stderr)
            return 2
        report = run_live_kata_proof(
            image=args.kata_image,
            kube_context=args.kube_context,
            namespace=args.kata_namespace,
            runtime_class=args.runtime_class,
            node_selector=_parse_key_value_pairs(args.node_selector),
            tolerations=_parse_tolerations(args.toleration),
            skip_poppler=args.skip_poppler,
        )
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0

    if args.live_container:
        report = run_live_container_proof()
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0

    if args.in_container:
        if args.pdf is None and not args.skip_poppler:
            print("error: --pdf is required with --in-container (unless --skip-poppler is set)", file=sys.stderr)
            return 2
        try:
            with tempfile.TemporaryDirectory(prefix="ws-ocr-work-", dir="/tmp") as wdir:
                report = run_in_container_self_check(
                    args.models_root,
                    args.pdf,
                    Path(wdir),
                    egress_mode=args.egress_mode,
                    cluster_dns_ip=args.cluster_dns_ip,
                    external_tcp_host=args.external_tcp_host,
                    external_dns_host=args.external_dns_host,
                    host_kernel=args.host_kernel,
                    skip_poppler=args.skip_poppler,
                )
        except Exception as exc:  # noqa: BLE001
            print(f"REJECTED: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0

    if args.manifest is not None:
        raw = json.loads(args.manifest.read_text(encoding="utf-8"))
        errs = validate_model_manifest(raw)
        if errs:
            for e in errs:
                print(f"VIOLATION: {e}", file=sys.stderr)
            return 1
        print(json.dumps({"passed": True, "models": len(raw["models"])}, sort_keys=True))
        return 0

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
