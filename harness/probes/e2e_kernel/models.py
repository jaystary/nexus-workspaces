# Feature: WS10a, WS8a, WS8b, WS8c
"""Structured configuration, phase results, teardown diffs, and report models for WS-INT-3."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Mapping, Sequence


REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_KERNEL_PIN_PATH = REPO_ROOT / "fixtures" / "kernel-contract" / "kernel-pin.json"
DEFAULT_KERNEL_HANDOVER_ROOT = Path("/opt/nexus-kernel")
PINNED_KERNEL_COMMIT = "4e0317d54b25ed3db56f7dfbdfe918d3bb7e5358"
PINNED_KERNEL_SHORT = "4e0317d5"
PINNED_VCLUSTER_VERSION = "0.38.0"

VALID_MODES: frozenset[str] = frozenset({"dual", "standalone", "kernel"})
E2E_NAMESPACE_PREFIX_RE = re.compile(r"^e2e-[a-z0-9]([-a-z0-9]{0,57}[a-z0-9])?$")
DNS_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SHA256_REF_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def sha256_file(path: Path) -> str:
    """Computes the lowercase 64-hex SHA-256 digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_kernel_pin(pin_path: Path | None = None) -> dict[str, Any]:
    """Loads and structurally validates `fixtures/kernel-contract/kernel-pin.json`."""
    target = pin_path or DEFAULT_KERNEL_PIN_PATH
    doc = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError(f"kernel pin {target} must be a JSON object")
    commit = str(doc.get("commit", ""))
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError(f"kernel pin commit invalid: {commit!r}")
    oa = doc.get("openapi") or {}
    bins = doc.get("binaries") or {}
    for label, val in (
        ("openapi.sha256", oa.get("sha256")),
        ("openapi.subset_sha256", oa.get("subset_sha256")),
    ):
        if not isinstance(val, str) or not HEX64_RE.fullmatch(val):
            raise ValueError(f"kernel pin {label} must be 64 lowercase hex chars, got {val!r}")
    for label, val in (
        ("binaries.kernel_node_sha256", bins.get("kernel_node_sha256")),
        ("binaries.kernel_worker_sha256", bins.get("kernel_worker_sha256")),
        ("binaries.key_stand_in_sha256", bins.get("key_stand_in_sha256")),
        ("binaries.decl_sha256", bins.get("decl_sha256")),
    ):
        if val is not None and (not isinstance(val, str) or not HEX64_RE.fullmatch(val)):
            raise ValueError(f"kernel pin {label} must be 64 lowercase hex chars or null, got {val!r}")
    img_digest = bins.get("image_manifest_digest")
    if not isinstance(img_digest, str) or not SHA256_REF_RE.fullmatch(img_digest):
        raise ValueError(f"kernel pin binaries.image_manifest_digest must match sha256:<64-hex>, got {img_digest!r}")
    plat_digests = bins.get("image_platform_digests")
    if not isinstance(plat_digests, dict):
        raise ValueError("kernel pin binaries.image_platform_digests must be a JSON object")
    for plat in ("linux/amd64", "linux/arm64"):
        p_val = plat_digests.get(plat)
        if not isinstance(p_val, str) or not SHA256_REF_RE.fullmatch(p_val):
            raise ValueError(f"kernel pin binaries.image_platform_digests[{plat!r}] invalid: {p_val!r}")
    return doc


@dataclass(frozen=True)
class KernelPinMeasurement:
    """Measured SHA-256 digests of kernel binaries and optional openapi.json vs kernel-pin.json."""

    pinned_commit: str
    kernel_node_sha256: str = ""
    kernel_worker_sha256: str = ""
    key_stand_in_sha256: str = ""
    openapi_sha256: str = ""
    subset_sha256: str = ""
    verified: bool = False
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "pinnedCommit": self.pinned_commit,
            "kernelNodeSha256": self.kernel_node_sha256,
            "kernelWorkerSha256": self.kernel_worker_sha256,
            "keyStandInSha256": self.key_stand_in_sha256,
            "openapiSha256": self.openapi_sha256,
            "subsetSha256": self.subset_sha256,
            "verified": self.verified,
            "errors": list(self.errors),
        }


def measure_and_verify_kernel_pin(
    *,
    pin_path: Path | None = None,
    kernel_node_bin: Path | None = None,
    kernel_worker_bin: Path | None = None,
    key_stand_in_bin: Path | None = None,
    openapi_json: Path | None = None,
    require_binaries: bool = False,
    require_worker: bool = False,
    require_openapi: bool = False,
) -> KernelPinMeasurement:
    """Measures real SHA-256 digests of kernel artifacts against `kernel-pin.json` (fail-closed)."""
    target = pin_path or DEFAULT_KERNEL_PIN_PATH
    try:
        pin = load_kernel_pin(target)
    except Exception as exc:  # noqa: BLE001
        return KernelPinMeasurement(
            pinned_commit="",
            verified=False,
            errors=(f"kernel-pin load failed: {exc}",),
        )

    errors: list[str] = []
    commit = str(pin["commit"])
    oa = pin["openapi"]
    bins = pin["binaries"]

    # Always measure the checked-in OpenAPI subset digest against `openapi.subset_sha256`.
    raw_subset = Path(str(oa.get("subset_path", "fixtures/kernel-contract/gate-openapi-subset.json")))
    sibling_subset = target.parent / raw_subset.name
    if sibling_subset.is_file():
        subset_path = sibling_subset
    elif raw_subset.is_absolute():
        subset_path = raw_subset
    else:
        subset_path = REPO_ROOT / raw_subset
    subset_sha = ""
    if not subset_path.is_file():
        errors.append(f"missing subset file: {subset_path.name}")
    else:
        subset_sha = sha256_file(subset_path)
        if subset_sha != oa["subset_sha256"]:
            errors.append(f"openapi.subset_sha256 mismatch: expected {oa['subset_sha256']}, got {subset_sha}")

    kn_sha = ""
    kw_sha = ""
    ks_sha = ""
    oa_sha = ""

    if kernel_node_bin is not None:
        if not kernel_node_bin.is_file():
            errors.append("kernel_node_bin does not exist")
        else:
            kn_sha = sha256_file(kernel_node_bin)
            expected_kn = bins.get("kernel_node_sha256")
            if expected_kn is None:
                errors.append(f"kernel_node_sha256 not pinned for commit {commit} (image-only pin)")
            elif kn_sha != expected_kn:
                errors.append(f"kernel_node_sha256 mismatch: expected {expected_kn}, got {kn_sha}")
    elif require_binaries:
        errors.append("kernel_node_bin not provided")

    if kernel_worker_bin is not None:
        if not kernel_worker_bin.is_file():
            errors.append("kernel_worker_bin does not exist")
        else:
            kw_sha = sha256_file(kernel_worker_bin)
            expected_kw = bins.get("kernel_worker_sha256")
            if expected_kw is None:
                errors.append(f"kernel_worker_sha256 not pinned for commit {commit} (image-only pin)")
            elif kw_sha != expected_kw:
                errors.append(f"kernel_worker_sha256 mismatch: expected {expected_kw}, got {kw_sha}")
    elif require_worker:
        errors.append("kernel_worker_bin not provided")

    if key_stand_in_bin is not None:
        if not key_stand_in_bin.is_file():
            errors.append("key_stand_in_bin does not exist")
        else:
            ks_sha = sha256_file(key_stand_in_bin)
            expected_ks = bins.get("key_stand_in_sha256")
            if expected_ks is None:
                errors.append(f"key_stand_in_sha256 not pinned for commit {commit} (image-only pin)")
            elif ks_sha != expected_ks:
                errors.append(f"key_stand_in_sha256 mismatch: expected {expected_ks}, got {ks_sha}")
    elif require_binaries:
        errors.append("key_stand_in_bin not provided")

    if openapi_json is not None:
        if not openapi_json.is_file():
            errors.append("openapi_json does not exist")
        else:
            oa_sha = sha256_file(openapi_json)
            if oa_sha != oa["sha256"]:
                errors.append(f"openapi.sha256 mismatch: expected {oa['sha256']}, got {oa_sha}")
    elif require_openapi:
        errors.append("openapi_json not provided")

    return KernelPinMeasurement(
        pinned_commit=commit,
        kernel_node_sha256=kn_sha,
        kernel_worker_sha256=kw_sha,
        key_stand_in_sha256=ks_sha,
        openapi_sha256=oa_sha,
        subset_sha256=subset_sha,
        verified=len(errors) == 0,
        errors=tuple(errors),
    )


def resolve_kernel_artifacts(
    config: E2eConfig,
    *,
    allow_default_handover_dir: bool = True,
) -> tuple[Path | None, Path | None, Path | None, Path | None, Path | None]:
    """Resolves (handover_dir, kernel_node, key_stand_in, kernel_worker, openapi_json) from config and kernel-pin.json."""
    handover_dir: Path | None = config.kernel_handover_dir
    if handover_dir is None and allow_default_handover_dir and config.kernel_node_bin is None and config.key_stand_in_bin is None:
        try:
            pin = load_kernel_pin(config.kernel_pin_path)
            root = Path(str((pin.get("binaries") or {}).get("handover_root") or DEFAULT_KERNEL_HANDOVER_ROOT))
            commit = str(pin["commit"])
        except Exception:  # noqa: BLE001
            root = DEFAULT_KERNEL_HANDOVER_ROOT
            commit = PINNED_KERNEL_COMMIT
        candidate = root / commit
        if candidate.is_dir():
            handover_dir = candidate

    kn = config.kernel_node_bin or (handover_dir / "kernel-node" if handover_dir is not None else None)
    ks = config.key_stand_in_bin or (handover_dir / "key-stand-in" if handover_dir is not None else None)

    kw = config.kernel_worker_bin
    if kw is None and handover_dir is not None:
        kw = handover_dir / "kernel-worker"
    elif kw is None and kn is not None and (kn.parent / "kernel-worker").is_file():
        kw = kn.parent / "kernel-worker"

    oa = config.openapi_json
    if oa is None and handover_dir is not None:
        oa = handover_dir / "openapi.json"
    elif oa is None and kn is not None and (kn.parent / "openapi.json").is_file():
        oa = kn.parent / "openapi.json"

    return handover_dir, kn, ks, kw, oa


@dataclass(frozen=True)
class E2eConfig:
    """Execution parameters for the dual-plane live E2E runner."""

    mode: str = "dual"
    namespace: str = ""
    kube_context: str | None = None
    controller_bin: Path | None = None
    kernel_handover_dir: Path | None = None
    kernel_node_bin: Path | None = None
    kernel_worker_bin: Path | None = None
    key_stand_in_bin: Path | None = None
    openapi_json: Path | None = None
    kernel_pin_path: Path | None = None
    report_out: Path | None = None
    dry_run: bool = False
    require_e2e_namespace_prefix: bool = False
    require_container_runtime: bool = False
    timeout_seconds: int = 240
    factory_name: str = "kestrel"
    label_prefix: str = "e2e.kestrel.example.org"
    entry_domain: str = "streams.kestrel.example.org"
    trust_domain: str = "kestrel.example.org"
    delivery_namespace: str = "e2e-delivery"
    controller_namespace: str = "e2e-ctrl"
    controller_sa: str = "ws-controller-e2e"
    repo_slug: str = "Kestrel-Org/Declarations"

    def validate(self) -> None:
        if self.mode not in VALID_MODES:
            raise ValueError(f"mode must be one of {sorted(VALID_MODES)}, got {self.mode!r}")
        if not self.dry_run and not self.namespace.strip():
            raise ValueError("namespace is required for live execution")
        if self.namespace in {"default", "kube-system", "kube-public", "kube-node-lease"}:
            raise ValueError(f"refusing forbidden system namespace {self.namespace!r}")
        if self.namespace:
            if not DNS_LABEL_RE.fullmatch(self.namespace):
                raise ValueError(f"invalid DNS label namespace {self.namespace!r}")
            if self.require_e2e_namespace_prefix and not E2E_NAMESPACE_PREFIX_RE.fullmatch(self.namespace):
                raise ValueError(
                    f"namespace {self.namespace!r} must match ^e2e-[a-z0-9]([-a-z0-9]{{0,57}}[a-z0-9])?$"
                )
        if "." in self.factory_name or "/" in self.factory_name or not self.factory_name:
            raise ValueError(f"invalid factory_name {self.factory_name!r}")
        if self.timeout_seconds < 30:
            raise ValueError("timeout_seconds must be >= 30")


@dataclass(frozen=True)
class CheckRecord:
    """One atomic verification check inside a phase."""

    name: str
    passed: bool
    detail: str = ""
    elapsed_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "passed": self.passed,
            "detail": self.detail,
            "elapsedMs": self.elapsed_ms,
        }


@dataclass(frozen=True)
class PhaseResult:
    """Structured outcome of a single numbered step or phase."""

    phase_id: str
    title: str
    status: str  # PASS | FAIL | DRY_RUN | SKIPPED
    elapsed_ms: int
    checks: tuple[CheckRecord, ...] = ()
    detail: str = ""

    def __post_init__(self) -> None:
        if self.status not in {"PASS", "FAIL", "DRY_RUN", "SKIPPED"}:
            raise ValueError(f"invalid phase status {self.status!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "phaseId": self.phase_id,
            "title": self.title,
            "status": self.status,
            "elapsedMs": self.elapsed_ms,
            "detail": self.detail,
            "checks": [c.to_dict() for c in self.checks],
        }


@dataclass(frozen=True)
class ProcessEntry:
    """Minimal process identity snapshot for leak and isolation audits."""

    pid: int
    comm: str
    args: str

    def to_dict(self) -> dict[str, Any]:
        return {"pid": self.pid, "comm": self.comm, "args": self.args}


@dataclass(frozen=True)
class TeardownDiff:
    """Zero-leak comparison against the Phase 0 / Step 1 baseline."""

    ok: bool
    leaked_resources: tuple[tuple[str, str], ...] = ()
    leaked_processes: tuple[ProcessEntry, ...] = ()
    scan_errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "leakedResources": [
                {"kind": kind, "name": name} for kind, name in self.leaked_resources
            ],
            "leakedProcesses": [p.to_dict() for p in self.leaked_processes],
            "scanErrors": list(self.scan_errors),
        }


def process_matches_binary(entry: ProcessEntry, binary: str) -> bool:
    """Returns True when `entry` is an actual running `binary` process, not a parent CLI flag."""
    if entry.comm == binary or (len(binary) > 15 and entry.comm == binary[:15]):
        return True
    parts = entry.args.strip().split()
    if not parts:
        return False
    argv0_base = Path(parts[0]).name
    return argv0_base == binary


def compute_teardown_diff(
    baseline_resources: Mapping[tuple[str, str], Any],
    final_resources: Mapping[tuple[str, str], Any],
    baseline_processes: Sequence[ProcessEntry],
    final_processes: Sequence[ProcessEntry],
    *,
    watched_binaries: Sequence[str] = (
        "kernel-node",
        "key-stand-in",
        "workspace-controller",
        "kubectl",
    ),
    scan_errors: Sequence[str] = (),
) -> TeardownDiff:
    """Computes exact resource and watched-process leaks relative to baseline."""
    leaked_res = tuple(sorted(set(final_resources.keys()) - set(baseline_resources.keys())))
    baseline_pids = {p.pid for p in baseline_processes}
    leaked_procs = tuple(
        sorted(
            (
                p
                for p in final_processes
                if p.pid not in baseline_pids
                and any(process_matches_binary(p, tok) for tok in watched_binaries)
            ),
            key=lambda p: (p.comm, p.pid),
        )
    )
    errs = tuple(scan_errors)
    ok = len(leaked_res) == 0 and len(leaked_procs) == 0 and len(errs) == 0
    return TeardownDiff(
        ok=ok,
        leaked_resources=leaked_res,
        leaked_processes=leaked_procs,
        scan_errors=errs,
    )


@dataclass(frozen=True)
class TrackReport:
    """Complete execution report for one track (Standalone or Kernel-Integrated)."""

    track_id: str
    title: str
    status: str  # PASS | FAIL | DRY_RUN | SKIPPED
    elapsed_ms: int
    phases: tuple[PhaseResult, ...] = ()
    teardown: TeardownDiff | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "trackId": self.track_id,
            "title": self.title,
            "status": self.status,
            "elapsedMs": self.elapsed_ms,
            "metadata": dict(self.metadata),
            "phases": [p.to_dict() for p in self.phases],
            "teardown": self.teardown.to_dict() if self.teardown is not None else None,
        }


@dataclass(frozen=True)
class DualPlaneE2eReport:
    """Top-level report covering Standalone and/or Kernel-Integrated E2E tracks."""

    schema: str
    generated_at: str
    mode: str
    dry_run: bool
    namespace: str
    pinned_kernel_commit: str
    pinned_vcluster_version: str
    status: str  # PASS | FAIL | DRY_RUN | SKIPPED
    elapsed_ms: int
    tracks: tuple[TrackReport, ...]
    kernel_pin: KernelPinMeasurement | None = None

    @classmethod
    def build(
        cls,
        *,
        mode: str,
        dry_run: bool,
        namespace: str,
        elapsed_ms: int,
        tracks: Sequence[TrackReport],
        kernel_pin: KernelPinMeasurement | None = None,
    ) -> DualPlaneE2eReport:
        if dry_run:
            overall = "DRY_RUN" if tracks and all(t.status in {"DRY_RUN", "PASS"} for t in tracks) else "FAIL"
        else:
            statuses = {t.status for t in tracks}
            overall = "FAIL" if not tracks or not statuses <= {"PASS", "SKIPPED"} else ("SKIPPED" if "SKIPPED" in statuses else "PASS")
        commit = (kernel_pin.pinned_commit if kernel_pin and kernel_pin.pinned_commit else "") or PINNED_KERNEL_COMMIT
        return cls(
            schema="workspaces-e2e/v1",
            generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            mode=mode,
            dry_run=dry_run,
            namespace=namespace,
            pinned_kernel_commit=commit,
            pinned_vcluster_version=PINNED_VCLUSTER_VERSION,
            status=overall,
            elapsed_ms=elapsed_ms,
            tracks=tuple(tracks),
            kernel_pin=kernel_pin,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "generatedAt": self.generated_at,
            "mode": self.mode,
            "dryRun": self.dry_run,
            "namespace": self.namespace,
            "pinnedKernelCommit": self.pinned_kernel_commit,
            "pinnedVclusterVersion": self.pinned_vcluster_version,
            "kernelPinMeasurement": self.kernel_pin.to_dict() if self.kernel_pin is not None else None,
            "status": self.status,
            "elapsedMs": self.elapsed_ms,
            "tracks": [t.to_dict() for t in self.tracks],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=False) + "\n"

    def format_summary(self) -> str:
        pin_info = f"kernel_pin={self.pinned_kernel_commit[:8]}"
        if self.kernel_pin is not None:
            pin_info += f" verified={self.kernel_pin.verified}"
            if self.kernel_pin.kernel_node_sha256:
                pin_info += f" node_sha={self.kernel_pin.kernel_node_sha256[:12]}"
            if self.kernel_pin.kernel_worker_sha256:
                pin_info += f" worker_sha={self.kernel_pin.kernel_worker_sha256[:12]}"
            if self.kernel_pin.key_stand_in_sha256:
                pin_info += f" standin_sha={self.kernel_pin.key_stand_in_sha256[:12]}"
        lines = [
            f"WS-INT-3 Dual-Plane E2E Report [{self.status}] (mode={self.mode}, dry_run={self.dry_run}, ns={self.namespace}, {self.elapsed_ms}ms)",
            f"  {pin_info} vcluster={self.pinned_vcluster_version}",
        ]
        for track in self.tracks:
            lines.append(f"  Track {track.track_id} ({track.title}): {track.status} ({track.elapsed_ms}ms)")
            for phase in track.phases:
                passed = sum(1 for c in phase.checks if c.passed)
                total = len(phase.checks)
                lines.append(
                    f"    - [{phase.status}] {phase.phase_id}: {phase.title} "
                    f"({passed}/{total} checks, {phase.elapsed_ms}ms)"
                )
                if phase.status == "FAIL":
                    for chk in phase.checks:
                        if not chk.passed:
                            lines.append(f"        FAIL {chk.name}: {chk.detail}")
                    if phase.detail:
                        lines.append(f"        DETAIL: {phase.detail}")
                elif phase.status == "SKIPPED":
                    lines.append(f"        SKIPPED: {phase.detail}")
            if track.teardown is not None:
                td = track.teardown
                lines.append(
                    f"    - Teardown: ok={td.ok} leaked_resources={len(td.leaked_resources)} "
                    f"leaked_processes={len(td.leaked_processes)} scan_errors={len(td.scan_errors)}"
                )
        return "\n".join(lines)
